//! Zero-dependency MQTT v3.1.1 client & Home Assistant Auto-Discovery integration.
//!
//! Features:
//! - Pure-Rust, 100% safe MQTT v3.1.1 over `std::net::TcpStream` (no extra crate bloat).
//! - Non-blocking `try_send` from IPMI worker threads so broker outages never stall fan control.
//! - Strictly credential-free payloads: never publishes iDRAC IPs, usernames, or passwords.
//! - MQTT Last Will & Testament (`offline` retained) + clean shutdown `offline` + `DISCONNECT`.
//! - MQTT `SUBSCRIBE` support for:
//!   1. External thermal sensors (GPU/NVMe/HDD/HBA temps published to broker topics).
//!   2. Opt-in Home Assistant bi-directional profile `select` (`mqtt.allow_control: true`).

use crate::config::{
    BmcVendor, ExternalSensorFormat, ExternalSensorSource, MqttConfig, ServerConfig,
};
use crate::controller::log_line;
use crate::external::{parse_external_temp, ExternalTempStore};
use crate::schedule::{OverrideMode, OverrideStore};
use crate::telemetry::{compute_socket_skew_c, HostTickSnapshot};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MQTT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MQTT_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MQTT_KEEPALIVE_SECS: u16 = 60;
const MQTT_PING_INTERVAL: Duration = Duration::from_secs(25);
const MQTT_CHANNEL_CAPACITY: usize = 128;

fn now_epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Convert a server or fan sensor name into a Home Assistant-safe lowercase slug (`[a-z0-9_]`).
pub fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_underscore = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

/// Encode an MQTT v3.1.1 variable-byte Remaining Length field.
pub fn encode_remaining_length(mut len: usize, out: &mut Vec<u8>) -> Result<(), String> {
    if len > 268_435_455 {
        return Err(format!("MQTT packet remaining length too large: {len}"));
    }
    loop {
        let mut encoded_byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            encoded_byte |= 0x80;
        }
        out.push(encoded_byte);
        if len == 0 {
            break;
        }
    }
    Ok(())
}

fn encode_utf8_field(s: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len())
        .map_err(|_| format!("MQTT string exceeds 65535 bytes: {}", bytes.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Build an MQTT v3.1.1 `CONNECT` packet with clean session, LWT, and optional credentials.
pub fn build_connect_packet(
    client_id: &str,
    keep_alive_secs: u16,
    will_topic: &str,
    will_payload: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::with_capacity(128);
    // Protocol Name "MQTT" + Protocol Level 4 (v3.1.1)
    encode_utf8_field("MQTT", &mut body)?;
    body.push(0x04);

    let mut connect_flags: u8 = 0x02; // Clean Session
    connect_flags |= 0x04; // Will Flag
    connect_flags |= 0x20; // Will Retain
    if username.is_some() {
        connect_flags |= 0x80;
    }
    if password.is_some() {
        connect_flags |= 0x40;
    }
    body.push(connect_flags);
    body.extend_from_slice(&keep_alive_secs.to_be_bytes());

    // Payload order per MQTT 3.1.1 §3.1.3: Client ID, Will Topic, Will Message, Username, Password
    encode_utf8_field(client_id, &mut body)?;
    encode_utf8_field(will_topic, &mut body)?;
    encode_utf8_field(will_payload, &mut body)?;
    if let Some(user) = username {
        encode_utf8_field(user, &mut body)?;
    }
    if let Some(pass) = password {
        encode_utf8_field(pass, &mut body)?;
    }

    let mut packet = Vec::with_capacity(body.len() + 5);
    packet.push(0x10); // CONNECT
    encode_remaining_length(body.len(), &mut packet)?;
    packet.extend_from_slice(&body);
    Ok(packet)
}

/// Validate a 4-byte MQTT v3.1.1 `CONNACK` response.
pub fn parse_connack(bytes: &[u8; 4]) -> Result<(), String> {
    if bytes[0] != 0x20 || bytes[1] != 0x02 {
        return Err(format!(
            "unexpected MQTT CONNACK header: [{:#04x}, {:#04x}]",
            bytes[0], bytes[1]
        ));
    }
    match bytes[3] {
        0x00 => Ok(()),
        0x01 => Err("MQTT broker refused connection: unacceptable protocol version".to_string()),
        0x02 => Err("MQTT broker refused connection: client identifier rejected".to_string()),
        0x03 => Err("MQTT broker refused connection: server unavailable".to_string()),
        0x04 => Err("MQTT broker refused connection: bad username or password".to_string()),
        0x05 => Err("MQTT broker refused connection: not authorized".to_string()),
        code => Err(format!("MQTT broker refused connection: code {code}")),
    }
}

/// Build an MQTT v3.1.1 QoS 0 `PUBLISH` packet.
pub fn build_publish_packet(topic: &str, payload: &[u8], retain: bool) -> Result<Vec<u8>, String> {
    let mut body = Vec::with_capacity(topic.len() + 2 + payload.len());
    encode_utf8_field(topic, &mut body)?;
    body.extend_from_slice(payload);

    let mut packet = Vec::with_capacity(body.len() + 5);
    packet.push(if retain { 0x31 } else { 0x30 });
    encode_remaining_length(body.len(), &mut packet)?;
    packet.extend_from_slice(&body);
    Ok(packet)
}

/// Build an MQTT v3.1.1 `SUBSCRIBE` (QoS 0) packet for one or more topic filters.
pub fn build_subscribe_packet(packet_id: u16, topics: &[&str]) -> Result<Vec<u8>, String> {
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&packet_id.to_be_bytes());
    for topic in topics {
        encode_utf8_field(topic, &mut body)?;
        body.push(0x00); // QoS 0
    }
    let mut packet = Vec::with_capacity(body.len() + 5);
    packet.push(0x82); // SUBSCRIBE with required fixed flags 0b0010
    encode_remaining_length(body.len(), &mut packet)?;
    packet.extend_from_slice(&body);
    Ok(packet)
}

/// Decode complete MQTT packets from `buf`, returning any `(topic, payload)` PUBLISH messages
/// and draining consumed bytes from `buf`.
pub fn drain_incoming_mqtt_publishes(buf: &mut Vec<u8>) -> Vec<(String, String)> {
    let mut publishes = Vec::new();
    let mut cursor = 0usize;

    while cursor + 2 <= buf.len() {
        let header = buf[cursor];
        let mut mult = 1usize;
        let mut rem_len = 0usize;
        let mut idx = cursor + 1;
        let mut complete_len = false;
        while idx < buf.len() && idx <= cursor + 4 {
            let byte = buf[idx];
            rem_len += usize::from(byte & 0x7F) * mult;
            idx += 1;
            if (byte & 0x80) == 0 {
                complete_len = true;
                break;
            }
            mult *= 128;
        }
        if !complete_len {
            break;
        }
        let packet_end = idx + rem_len;
        if packet_end > buf.len() {
            break;
        }

        let pkt_type = header & 0xF0;
        if pkt_type == 0x30 && rem_len >= 2 {
            let topic_len = usize::from(u16::from_be_bytes([buf[idx], buf[idx + 1]]));
            let topic_start = idx + 2;
            let topic_end = topic_start + topic_len;
            if topic_end <= packet_end {
                let qos = (header & 0x06) >> 1;
                let payload_start = if qos > 0 { topic_end + 2 } else { topic_end };
                if payload_start <= packet_end {
                    let topic = String::from_utf8_lossy(&buf[topic_start..topic_end]).into_owned();
                    let payload =
                        String::from_utf8_lossy(&buf[payload_start..packet_end]).into_owned();
                    publishes.push((topic, payload));
                }
            }
        }

        cursor = packet_end;
    }

    if cursor > 0 {
        buf.drain(..cursor);
    }
    publishes
}

fn availability_topic(cfg: &MqttConfig) -> String {
    format!("{}/status", cfg.topic_prefix)
}

/// Home Assistant MQTT birth/will topic (`<discovery_prefix>/status`).
pub fn ha_birth_topic(cfg: &MqttConfig) -> String {
    format!("{}/status", cfg.discovery_prefix)
}

pub fn server_state_topic(cfg: &MqttConfig, server_name: &str) -> String {
    format!(
        "{}/servers/{}/state",
        cfg.topic_prefix,
        slugify(server_name)
    )
}

pub fn server_profile_command_topic(cfg: &MqttConfig, server_name: &str) -> String {
    format!(
        "{}/servers/{}/profile/set",
        cfg.topic_prefix,
        slugify(server_name)
    )
}

fn device_object_for_vendor(server_name: &str, server_slug: &str, vendor: BmcVendor) -> Value {
    let (name, manufacturer, model) = match vendor {
        BmcVendor::Dell => (
            format!("Dell Fan Controller ({server_name})"),
            "Dell (dell-multi-fan-controller)",
            "PowerEdge iDRAC Fan Controller",
        ),
        BmcVendor::Supermicro => (
            format!("Supermicro Fan Controller ({server_name})"),
            "Supermicro (dell-multi-fan-controller)",
            "Supermicro IPMI Fan Controller (Experimental)",
        ),
        BmcVendor::Generic => (
            format!("IPMI BMC Monitor ({server_name})"),
            "Generic IPMI 2.0 (dell-multi-fan-controller)",
            "Generic IPMI 2.0 Read-Only Monitor",
        ),
    };
    json!({
        "identifiers": [format!("dmfc_{server_slug}")],
        "name": name,
        "manufacturer": manufacturer,
        "model": model,
        "sw_version": env!("CARGO_PKG_VERSION"),
    })
}

/// Build retained Home Assistant MQTT Auto-Discovery `(topic, json_payload)` pairs for one server.
/// Strictly credential-free (never includes iDRAC host, username, or password).
pub fn build_server_discovery_messages(
    cfg: &MqttConfig,
    server_name: &str,
) -> Vec<(String, String)> {
    build_server_discovery_messages_for_vendor(cfg, server_name, false, false, BmcVendor::Dell)
}

/// Build HA discovery messages tailored to `monitor_only`, `poll_power_watts`, and `cfg.allow_control`.
pub fn build_server_discovery_messages_for_server(
    cfg: &MqttConfig,
    server_name: &str,
    monitor_only: bool,
    poll_power_watts: bool,
) -> Vec<(String, String)> {
    build_server_discovery_messages_for_vendor(
        cfg,
        server_name,
        monitor_only,
        poll_power_watts,
        BmcVendor::Dell,
    )
}

/// Build HA discovery messages with vendor-appropriate device metadata (`Dell` or `Supermicro`).
pub fn build_server_discovery_messages_for_vendor(
    cfg: &MqttConfig,
    server_name: &str,
    monitor_only: bool,
    poll_power_watts: bool,
    vendor: BmcVendor,
) -> Vec<(String, String)> {
    build_server_discovery_messages_full(
        cfg,
        server_name,
        monitor_only,
        poll_power_watts,
        false,
        vendor,
    )
}

/// Build HA discovery messages including optional chassis PSU health binary sensor.
pub fn build_server_discovery_messages_full(
    cfg: &MqttConfig,
    server_name: &str,
    monitor_only: bool,
    poll_power_watts: bool,
    poll_chassis_health: bool,
    vendor: BmcVendor,
) -> Vec<(String, String)> {
    let slug = slugify(server_name);
    let node_id = format!("dmfc_{slug}");
    let state_topic = server_state_topic(cfg, server_name);
    let avail_topic = availability_topic(cfg);
    let device = device_object_for_vendor(server_name, &slug, vendor);

    struct EntitySpec {
        component: &'static str,
        object_id: &'static str,
        name: &'static str,
        value_template: &'static str,
        unit: Option<&'static str>,
        device_class: Option<&'static str>,
        state_class: Option<&'static str>,
        icon: Option<&'static str>,
        entity_category: Option<&'static str>,
        active_control_only: bool,
    }

    let specs = [
        EntitySpec {
            component: "sensor",
            object_id: "cpu_temp",
            name: "CPU Temperature",
            value_template: "{{ value_json.cpu_temp_c }}",
            unit: Some("°C"),
            device_class: Some("temperature"),
            state_class: Some("measurement"),
            icon: None,
            entity_category: None,
            active_control_only: false,
        },
        EntitySpec {
            component: "sensor",
            object_id: "cpu_socket_skew",
            name: "CPU Socket Skew",
            value_template: "{{ value_json.cpu_socket_skew_c }}",
            unit: Some("°C"),
            // Omit `temperature` device_class for deltas so Imperial (°F) HA instances do not
            // convert a 5°C skew into an absolute 41°F reading.
            device_class: None,
            state_class: Some("measurement"),
            icon: Some("mdi:thermometer-lines"),
            entity_category: Some("diagnostic"),
            active_control_only: false,
        },
        EntitySpec {
            component: "sensor",
            object_id: "inlet_temp",
            name: "Inlet Temperature",
            value_template: "{{ value_json.inlet_temp_c }}",
            unit: Some("°C"),
            device_class: Some("temperature"),
            state_class: Some("measurement"),
            icon: None,
            entity_category: None,
            active_control_only: false,
        },
        EntitySpec {
            component: "sensor",
            object_id: "exhaust_temp",
            name: "Exhaust Temperature",
            value_template: "{{ value_json.exhaust_temp_c }}",
            unit: Some("°C"),
            device_class: Some("temperature"),
            state_class: Some("measurement"),
            icon: None,
            entity_category: None,
            active_control_only: false,
        },
        EntitySpec {
            component: "sensor",
            object_id: "fan_duty",
            name: "Fan Duty",
            value_template: "{{ value_json.fan_pct }}",
            unit: Some("%"),
            device_class: None,
            state_class: Some("measurement"),
            icon: Some("mdi:fan"),
            entity_category: None,
            active_control_only: true,
        },
        EntitySpec {
            component: "sensor",
            object_id: "max_fan_rpm",
            name: "Max Fan RPM",
            value_template: "{{ value_json.max_fan_rpm }}",
            unit: Some("RPM"),
            device_class: None,
            state_class: Some("measurement"),
            icon: Some("mdi:fan"),
            entity_category: None,
            active_control_only: false,
        },
        EntitySpec {
            component: "sensor",
            object_id: "failed_fans",
            name: "Failed Fans",
            value_template: "{{ value_json.failed_fans_count }}",
            unit: None,
            device_class: None,
            state_class: Some("measurement"),
            icon: Some("mdi:fan-alert"),
            entity_category: Some("diagnostic"),
            active_control_only: false,
        },
        EntitySpec {
            component: "sensor",
            object_id: "band_index",
            name: "Active Band",
            value_template: "{{ value_json.band_index }}",
            unit: None,
            device_class: None,
            state_class: None,
            icon: Some("mdi:stairs"),
            entity_category: Some("diagnostic"),
            active_control_only: true,
        },
        EntitySpec {
            component: "sensor",
            object_id: "mode",
            name: "Control Mode",
            value_template: "{{ value_json.mode }}",
            unit: None,
            device_class: None,
            state_class: None,
            icon: Some("mdi:tune"),
            entity_category: Some("diagnostic"),
            active_control_only: false,
        },
        EntitySpec {
            component: "sensor",
            object_id: "adaptive_damping",
            name: "Adaptive Damping Level",
            value_template: "{{ value_json.adaptive_damping_level }}",
            unit: None,
            device_class: None,
            state_class: None,
            icon: Some("mdi:sine-wave"),
            entity_category: Some("diagnostic"),
            active_control_only: true,
        },
        EntitySpec {
            component: "binary_sensor",
            object_id: "inlet_boost",
            name: "Inlet Boost Active",
            value_template: "{{ value_json.inlet_boost }}",
            unit: None,
            device_class: None,
            state_class: None,
            icon: Some("mdi:weather-sunny-alert"),
            entity_category: Some("diagnostic"),
            active_control_only: true,
        },
        EntitySpec {
            component: "binary_sensor",
            object_id: "emergency",
            name: "Thermal Emergency",
            value_template: "{{ value_json.emergency }}",
            unit: None,
            device_class: Some("heat"),
            state_class: None,
            icon: None,
            entity_category: None,
            active_control_only: false,
        },
        EntitySpec {
            component: "binary_sensor",
            object_id: "reachable",
            name: if vendor == BmcVendor::Dell {
                "iDRAC Reachable"
            } else {
                "BMC Reachable"
            },
            value_template: "{{ value_json.online }}",
            unit: None,
            device_class: Some("connectivity"),
            state_class: None,
            icon: None,
            entity_category: Some("diagnostic"),
            active_control_only: false,
        },
        EntitySpec {
            component: "binary_sensor",
            object_id: "host_power",
            name: "Host Power",
            value_template: "{{ value_json.chassis_power_on }}",
            unit: None,
            device_class: Some("power"),
            state_class: None,
            icon: None,
            entity_category: None,
            active_control_only: false,
        },
    ];

    let mut messages = Vec::with_capacity(specs.len() + 2);
    for spec in specs {
        if monitor_only && spec.active_control_only {
            continue;
        }
        let topic = format!(
            "{}/{}/{}/{}/config",
            cfg.discovery_prefix, spec.component, node_id, spec.object_id
        );
        let mut payload = Map::new();
        payload.insert("name".into(), Value::from(spec.name));
        payload.insert("has_entity_name".into(), Value::from(true));
        payload.insert(
            "unique_id".into(),
            Value::from(format!("{node_id}_{}", spec.object_id)),
        );
        payload.insert("state_topic".into(), Value::from(state_topic.clone()));
        payload.insert("value_template".into(), Value::from(spec.value_template));
        payload.insert(
            "availability_topic".into(),
            Value::from(avail_topic.clone()),
        );
        payload.insert("payload_available".into(), Value::from("online"));
        payload.insert("payload_not_available".into(), Value::from("offline"));
        if let Some(u) = spec.unit {
            payload.insert("unit_of_measurement".into(), Value::from(u));
        }
        if let Some(dc) = spec.device_class {
            payload.insert("device_class".into(), Value::from(dc));
        }
        if let Some(sc) = spec.state_class {
            payload.insert("state_class".into(), Value::from(sc));
        }
        if let Some(ic) = spec.icon {
            payload.insert("icon".into(), Value::from(ic));
        }
        if let Some(cat) = spec.entity_category {
            payload.insert("entity_category".into(), Value::from(cat));
        }
        if spec.component == "binary_sensor" {
            payload.insert("payload_on".into(), Value::from("ON"));
            payload.insert("payload_off".into(), Value::from("OFF"));
        }
        payload.insert("device".into(), device.clone());
        messages.push((topic, Value::Object(payload).to_string()));
    }

    if poll_power_watts {
        let topic = format!(
            "{}/sensor/{}/power_watts/config",
            cfg.discovery_prefix, node_id
        );
        let payload = json!({
            "name": "Power Consumption",
            "has_entity_name": true,
            "unique_id": format!("{node_id}_power_watts"),
            "state_topic": state_topic,
            "value_template": "{{ value_json.power_watts }}",
            "unit_of_measurement": "W",
            "device_class": "power",
            "state_class": "measurement",
            "availability_topic": avail_topic,
            "payload_available": "online",
            "payload_not_available": "offline",
            "device": device,
        });
        messages.push((topic, payload.to_string()));
    }

    if poll_chassis_health {
        let topic = format!(
            "{}/binary_sensor/{}/psu_health/config",
            cfg.discovery_prefix, node_id
        );
        let payload = json!({
            "name": "PSU Health",
            "has_entity_name": true,
            "unique_id": format!("{node_id}_psu_health"),
            "state_topic": state_topic,
            "value_template": "{{ value_json.psu_problem }}",
            "device_class": "problem",
            "entity_category": "diagnostic",
            "payload_on": "ON",
            "payload_off": "OFF",
            "availability_topic": avail_topic,
            "payload_available": "online",
            "payload_not_available": "offline",
            "device": device,
        });
        messages.push((topic, payload.to_string()));
    }

    if cfg.allow_control && !monitor_only {
        let topic = format!("{}/select/{}/profile/config", cfg.discovery_prefix, node_id);
        let cmd_topic = server_profile_command_topic(cfg, server_name);
        let auto_label = match vendor {
            BmcVendor::Dell => "Dell Auto",
            BmcVendor::Supermicro | BmcVendor::Generic => "BMC Auto",
        };
        let payload = json!({
            "name": "Fan Profile",
            "has_entity_name": true,
            "unique_id": format!("{node_id}_profile"),
            "state_topic": state_topic,
            "value_template": "{{ value_json.profile }}",
            "command_topic": cmd_topic,
            "options": ["Normal", "Quiet", "Turbo", auto_label],
            "icon": "mdi:fan-auto",
            "availability_topic": avail_topic,
            "payload_available": "online",
            "payload_not_available": "offline",
            "device": device,
        });
        messages.push((topic, payload.to_string()));
    }

    messages
}

/// Build Home Assistant MQTT Auto-Discovery messages for one configured fan zone
/// (Fan Duty `%` for all zones, plus driving Temperature `°C` for independent zones).
pub fn build_zone_discovery_messages_for_vendor(
    cfg: &MqttConfig,
    server_name: &str,
    zone_name: &str,
    independent: bool,
    vendor: BmcVendor,
) -> Vec<(String, String)> {
    let srv_slug = slugify(server_name);
    let zone_slug = slugify(zone_name);
    let node_id = format!("dmfc_{srv_slug}");
    let state_topic = server_state_topic(cfg, server_name);
    let avail_topic = availability_topic(cfg);
    let device = device_object_for_vendor(server_name, &srv_slug, vendor);

    let mut messages = Vec::with_capacity(if independent { 2 } else { 1 });

    let duty_obj_id = format!("zone_{zone_slug}_duty");
    let duty_topic = format!(
        "{}/sensor/{}/{}/config",
        cfg.discovery_prefix, node_id, duty_obj_id
    );
    let duty_payload = json!({
        "name": format!("{zone_name} Fan Duty"),
        "has_entity_name": true,
        "unique_id": format!("{node_id}_{duty_obj_id}"),
        "state_topic": state_topic,
        "value_template": format!("{{{{ value_json.zones.{zone_slug}.fan_pct | default(none) if value_json.zones is mapping and value_json.zones.{zone_slug} is mapping else none }}}}"),
        "unit_of_measurement": "%",
        "state_class": "measurement",
        "icon": "mdi:fan",
        "availability_topic": avail_topic,
        "payload_available": "online",
        "payload_not_available": "offline",
        "device": device,
    });
    messages.push((duty_topic, duty_payload.to_string()));

    if independent {
        let temp_obj_id = format!("zone_{zone_slug}_temp");
        let temp_topic = format!(
            "{}/sensor/{}/{}/config",
            cfg.discovery_prefix, node_id, temp_obj_id
        );
        let temp_payload = json!({
            "name": format!("{zone_name} Temperature"),
            "has_entity_name": true,
            "unique_id": format!("{node_id}_{temp_obj_id}"),
            "state_topic": state_topic,
            "value_template": format!("{{{{ value_json.zones.{zone_slug}.temp_c | default(none) if value_json.zones is mapping and value_json.zones.{zone_slug} is mapping else none }}}}"),
            "unit_of_measurement": "°C",
            "device_class": "temperature",
            "state_class": "measurement",
            "availability_topic": avail_topic,
            "payload_available": "online",
            "payload_not_available": "offline",
            "device": device,
        });
        messages.push((temp_topic, temp_payload.to_string()));
    }

    messages
}

/// Build a Home Assistant MQTT Auto-Discovery message for an individual chassis fan RPM sensor.
pub fn build_fan_discovery_message(
    cfg: &MqttConfig,
    server_name: &str,
    fan_name: &str,
) -> (String, String) {
    build_fan_discovery_message_for_vendor(cfg, server_name, fan_name, BmcVendor::Dell)
}

pub fn build_fan_discovery_message_for_vendor(
    cfg: &MqttConfig,
    server_name: &str,
    fan_name: &str,
    vendor: BmcVendor,
) -> (String, String) {
    let srv_slug = slugify(server_name);
    let fan_slug = slugify(fan_name);
    let node_id = format!("dmfc_{srv_slug}");
    let object_id = format!("fan_{fan_slug}");
    let topic = format!(
        "{}/sensor/{}/{}/config",
        cfg.discovery_prefix, node_id, object_id
    );
    let payload = json!({
        "name": format!("{fan_name} RPM"),
        "has_entity_name": true,
        "unique_id": format!("{node_id}_{object_id}"),
        "state_topic": server_state_topic(cfg, server_name),
        "value_template": format!("{{{{ value_json.fans.{fan_slug} | default(none) if value_json.fans is mapping else none }}}}"),
        "unit_of_measurement": "RPM",
        "state_class": "measurement",
        "icon": "mdi:fan",
        "availability_topic": availability_topic(cfg),
        "payload_available": "online",
        "payload_not_available": "offline",
        "device": device_object_for_vendor(server_name, &srv_slug, vendor),
    });
    (topic, payload.to_string())
}

#[derive(Debug, Clone)]
enum MqttUpdate {
    Tick {
        server_name: String,
        state_json: String,
        fan_names: Vec<String>,
        zones: Vec<(String, bool)>,
    },
    Error {
        server_name: String,
    },
}

/// Cloneable, non-blocking handle used by per-host control workers to push telemetry to MQTT.
#[derive(Clone)]
pub struct MqttPublisher {
    tx: SyncSender<MqttUpdate>,
}

impl MqttPublisher {
    pub fn publish_tick(
        &self,
        server_name: &str,
        snapshot: &HostTickSnapshot,
        emergency_threshold_c: i32,
    ) {
        let is_active = snapshot.mode == "static" || snapshot.mode == "dell-dynamic";
        let emergency = snapshot.mode == "dell-dynamic"
            || snapshot.reason.contains("emergency")
            || snapshot
                .cpu_temp_c
                .is_some_and(|t| t >= emergency_threshold_c);

        let mut fans_map = BTreeMap::new();
        let mut fan_names = Vec::with_capacity(snapshot.fans.len());
        for fan in &snapshot.fans {
            fans_map.insert(slugify(&fan.name), fan.rpm);
            fan_names.push(fan.name.clone());
        }

        let profile = snapshot
            .active_override
            .clone()
            .unwrap_or_else(|| "Normal".to_string());

        let chassis_power_on: Option<&str> = match snapshot.chassis_power.as_deref() {
            Some("on") => Some("ON"),
            Some("off") => Some("OFF"),
            _ if snapshot.cpu_temp_c.is_some() => Some("ON"),
            _ => None,
        };

        let mut zones_map = serde_json::Map::new();
        let mut zone_metas = Vec::with_capacity(snapshot.zones.len());
        for z in &snapshot.zones {
            zone_metas.push((z.name.clone(), z.independent));
            zones_map.insert(
                slugify(&z.name),
                json!({
                    "fan_id": z.fan_id,
                    "independent": z.independent,
                    "fan_pct": z.fan_pct,
                    "temp_c": z.temp_c,
                    "stale": z.stale,
                }),
            );
        }

        let (psu_ok, psu_problem): (Option<&str>, Option<&str>) =
            match snapshot.chassis_health.as_ref().and_then(|c| c.psu_healthy) {
                Some(true) => (Some("ON"), Some("OFF")),
                Some(false) => (Some("OFF"), Some("ON")),
                None => (None, None),
            };

        let mut payload = json!({
            "cpu_temp_c": snapshot.cpu_temp_c,
            "cpu_temps_c": snapshot.cpu_temps_c,
            "cpu_socket_skew_c": compute_socket_skew_c(&snapshot.cpu_temps_c),
            "inlet_temp_c": snapshot.inlet_temp_c,
            "exhaust_temp_c": snapshot.exhaust_temp_c,
            "power_watts": snapshot.power_watts,
            "fan_pct": if is_active { Some(snapshot.fan_pct) } else { None },
            "max_fan_rpm": snapshot.max_fan_rpm,
            "failed_fans_count": snapshot.failed_fans.len(),
            "band_index": if is_active { Some(snapshot.band_index) } else { None },
            "mode": snapshot.mode,
            "reason": snapshot.reason,
            "profile": profile,
            "adaptive_damping_level": snapshot.adaptive_damping_level,
            "reversals_1h": snapshot.reversals_1h,
            "inlet_boost": if snapshot.inlet_boost_active { "ON" } else { "OFF" },
            "emergency": if emergency { "ON" } else { "OFF" },
            "online": "ON",
            "chassis_power": snapshot.chassis_power,
            "chassis_power_on": chassis_power_on,
            "psu_ok": psu_ok,
            "psu_problem": psu_problem,
            "fans": fans_map,
        });
        if !zones_map.is_empty() {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("zones".to_string(), Value::Object(zones_map));
            }
        }

        // Never block an IPMI thermal control worker if the MQTT broker is down or slow.
        let _ = self.tx.try_send(MqttUpdate::Tick {
            server_name: server_name.to_string(),
            state_json: payload.to_string(),
            fan_names,
            zones: zone_metas,
        });
    }

    pub fn publish_error(&self, server_name: &str) {
        let _ = self.tx.try_send(MqttUpdate::Error {
            server_name: server_name.to_string(),
        });
    }
}

struct MqttSession {
    stream: TcpStream,
    last_tx: Instant,
    rx_buf: Vec<u8>,
    next_pkt_id: u16,
}

impl MqttSession {
    fn connect(cfg: &MqttConfig) -> Result<Self, String> {
        let target = format!("{}:{}", cfg.host, cfg.port);
        let addrs: Vec<_> = target
            .to_socket_addrs()
            .map_err(|e| format!("failed to resolve MQTT broker '{target}': {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("MQTT broker '{target}' resolved to no addresses"));
        }

        let mut last_err = String::new();
        let mut stream_opt = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, MQTT_CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let mut stream = stream_opt
            .ok_or_else(|| format!("unable to connect to MQTT broker '{target}': {last_err}"))?;

        let _ = stream.set_read_timeout(Some(MQTT_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(MQTT_IO_TIMEOUT));
        let _ = stream.set_nodelay(true);

        let will_topic = availability_topic(cfg);
        let connect_pkt = build_connect_packet(
            &cfg.client_id,
            MQTT_KEEPALIVE_SECS,
            &will_topic,
            "offline",
            cfg.username.as_deref(),
            cfg.password.as_ref().map(|p| p.expose()),
        )?;
        stream
            .write_all(&connect_pkt)
            .map_err(|e| format!("MQTT CONNECT write failed: {e}"))?;

        let mut connack = [0u8; 4];
        stream
            .read_exact(&mut connack)
            .map_err(|e| format!("MQTT CONNACK read failed: {e}"))?;
        parse_connack(&connack)?;

        Ok(Self {
            stream,
            last_tx: Instant::now(),
            rx_buf: Vec::new(),
            next_pkt_id: 1,
        })
    }

    fn publish(&mut self, topic: &str, payload: &str, retain: bool) -> Result<(), String> {
        let pkt = build_publish_packet(topic, payload.as_bytes(), retain)?;
        self.stream
            .write_all(&pkt)
            .map_err(|e| format!("MQTT PUBLISH failed: {e}"))?;
        self.last_tx = Instant::now();
        Ok(())
    }

    fn subscribe(&mut self, topics: &[&str]) -> Result<(), String> {
        if topics.is_empty() {
            return Ok(());
        }
        let pkt_id = self.next_pkt_id;
        self.next_pkt_id = self.next_pkt_id.wrapping_add(1).max(1);
        let pkt = build_subscribe_packet(pkt_id, topics)?;
        self.stream
            .write_all(&pkt)
            .map_err(|e| format!("MQTT SUBSCRIBE failed: {e}"))?;
        self.last_tx = Instant::now();
        Ok(())
    }

    /// Non-blocking read of any pending incoming MQTT broker frames (PUBLISH / PINGRESP / SUBACK).
    fn poll_incoming(&mut self) -> Result<Vec<(String, String)>, String> {
        let _ = self.stream.set_nonblocking(true);
        let mut chunk = [0u8; 1024];
        let mut closed = false;
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&chunk[..n]);
                    if self.rx_buf.len() > 65_536 {
                        self.rx_buf.clear();
                        break;
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        let _ = self.stream.set_nonblocking(false);
        let _ = self.stream.set_read_timeout(Some(MQTT_IO_TIMEOUT));
        if closed {
            return Err("MQTT broker closed connection".to_string());
        }
        Ok(drain_incoming_mqtt_publishes(&mut self.rx_buf))
    }

    fn ping(&mut self) -> Result<(), String> {
        self.stream
            .write_all(&[0xC0, 0x00])
            .map_err(|e| format!("MQTT PINGREQ failed: {e}"))?;
        self.last_tx = Instant::now();
        Ok(())
    }

    fn graceful_disconnect(mut self, cfg: &MqttConfig, publish_offline: bool) {
        if publish_offline {
            let _ = self.publish(&availability_topic(cfg), "offline", true);
        }
        let _ = self.stream.write_all(&[0xE0, 0x00]); // DISCONNECT
        let _ = self.stream.flush();
    }
}

/// Spawn the background Home Assistant MQTT Auto-Discovery publisher thread.
pub fn spawn_mqtt_publisher(
    cfg: MqttConfig,
    servers: Vec<ServerConfig>,
    stop_flag: Arc<AtomicBool>,
) -> (MqttPublisher, JoinHandle<()>) {
    spawn_mqtt_publisher_with_offline_flag(cfg, servers, stop_flag, Arc::new(AtomicBool::new(true)))
}

/// Spawn the background MQTT publisher with explicit control over whether shutdown publishes
/// a retained `offline` availability status.
pub fn spawn_mqtt_publisher_with_offline_flag(
    cfg: MqttConfig,
    servers: Vec<ServerConfig>,
    stop_flag: Arc<AtomicBool>,
    publish_offline_on_stop: Arc<AtomicBool>,
) -> (MqttPublisher, JoinHandle<()>) {
    spawn_mqtt_client_full(
        cfg,
        servers,
        stop_flag,
        publish_offline_on_stop,
        None,
        None,
        120,
    )
}

/// Spawn full MQTT publisher + subscriber (external sensor topics & optional HA profile control).
pub fn spawn_mqtt_client_full(
    cfg: MqttConfig,
    servers: Vec<ServerConfig>,
    stop_flag: Arc<AtomicBool>,
    publish_offline_on_stop: Arc<AtomicBool>,
    external_store: Option<ExternalTempStore>,
    override_store: Option<OverrideStore>,
    override_ttl_minutes: u64,
) -> (MqttPublisher, JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel::<MqttUpdate>(MQTT_CHANNEL_CAPACITY);

    struct ServerMeta {
        name: String,
        monitor_only: bool,
        poll_power_watts: bool,
        poll_chassis_health: bool,
        bmc_vendor: BmcVendor,
    }
    let server_metas: Vec<ServerMeta> = servers
        .iter()
        .map(|s| ServerMeta {
            name: s.name.clone(),
            monitor_only: s.monitor_only,
            poll_power_watts: s.poll_power_watts,
            poll_chassis_health: s.poll_chassis_health,
            bmc_vendor: s.bmc_vendor,
        })
        .collect();
    let vendor_by_server: HashMap<String, BmcVendor> = server_metas
        .iter()
        .map(|m| (m.name.clone(), m.bmc_vendor))
        .collect();

    // Map subscribed MQTT topics -> (server_name, sensor_name, optional json_path).
    let mut ext_topic_map: HashMap<String, Vec<(String, String, Option<String>)>> = HashMap::new();
    for srv in &servers {
        for ext in &srv.external_sensors {
            if let ExternalSensorSource::Mqtt {
                ref topic,
                ref json_path,
            } = ext.source
            {
                ext_topic_map.entry(topic.clone()).or_default().push((
                    srv.name.clone(),
                    ext.name.clone(),
                    json_path.clone(),
                ));
            }
        }
    }

    // Map HA profile command topics -> server_name (only when opt-in `allow_control: true`).
    let mut cmd_topic_map: HashMap<String, String> = HashMap::new();
    if cfg.allow_control {
        for srv in &servers {
            if !srv.monitor_only {
                cmd_topic_map.insert(
                    server_profile_command_topic(&cfg, &srv.name),
                    srv.name.clone(),
                );
            }
        }
    }

    // Pre-seed known fan_zones from config so HA auto-discovers zone entities immediately on connect.
    let mut initial_zones: HashMap<String, HashMap<String, bool>> = HashMap::new();
    for srv in &servers {
        let entry = initial_zones.entry(srv.name.clone()).or_default();
        for z in &srv.fan_zones {
            entry.insert(z.display_name(), z.is_independent());
        }
    }

    let birth_topic = ha_birth_topic(&cfg);
    let mut sub_topics: Vec<String> = ext_topic_map
        .keys()
        .chain(cmd_topic_map.keys())
        .cloned()
        .collect();
    if !sub_topics.contains(&birth_topic) {
        sub_topics.push(birth_topic.clone());
    }

    fn publish_full_discovery(
        sess: &mut MqttSession,
        cfg: &MqttConfig,
        server_metas: &[ServerMeta],
        discovered_fans: &HashMap<String, HashSet<String>>,
        discovered_zones: &HashMap<String, HashMap<String, bool>>,
        latest_state_by_server: &HashMap<String, String>,
    ) -> bool {
        if sess
            .publish(&availability_topic(cfg), "online", true)
            .is_err()
        {
            return false;
        }
        for meta in server_metas {
            for (topic, payload) in build_server_discovery_messages_full(
                cfg,
                &meta.name,
                meta.monitor_only,
                meta.poll_power_watts,
                meta.poll_chassis_health,
                meta.bmc_vendor,
            ) {
                if sess.publish(&topic, &payload, true).is_err() {
                    return false;
                }
            }
            if cfg.publish_individual_fans {
                if let Some(fans) = discovered_fans.get(&meta.name) {
                    for fan_name in fans {
                        let (topic, payload) = build_fan_discovery_message_for_vendor(
                            cfg,
                            &meta.name,
                            fan_name,
                            meta.bmc_vendor,
                        );
                        if sess.publish(&topic, &payload, true).is_err() {
                            return false;
                        }
                    }
                }
            }
            if let Some(zones) = discovered_zones.get(&meta.name) {
                for (zone_name, &independent) in zones {
                    for (topic, payload) in build_zone_discovery_messages_for_vendor(
                        cfg,
                        &meta.name,
                        zone_name,
                        independent,
                        meta.bmc_vendor,
                    ) {
                        if sess.publish(&topic, &payload, true).is_err() {
                            return false;
                        }
                    }
                }
            }
            if let Some(state_json) = latest_state_by_server.get(&meta.name) {
                if sess
                    .publish(&server_state_topic(cfg, &meta.name), state_json, true)
                    .is_err()
                {
                    return false;
                }
            }
        }
        true
    }

    let handle = thread::spawn(move || {
        let mut session: Option<MqttSession> = None;
        let mut backoff_secs: u64 = 2;
        let mut next_retry = Instant::now();
        let mut disconnect_logged = false;

        let mut latest_state_by_server: HashMap<String, String> = HashMap::new();
        let mut discovered_fans: HashMap<String, HashSet<String>> = HashMap::new();
        let mut discovered_zones: HashMap<String, HashMap<String, bool>> = initial_zones;

        while !stop_flag.load(Ordering::SeqCst) {
            if session.is_none() && Instant::now() >= next_retry {
                match MqttSession::connect(&cfg) {
                    Ok(mut sess) => {
                        log_line(&format!(
                            "MQTT connected to {}:{} (Home Assistant discovery prefix '{}')",
                            cfg.host, cfg.port, cfg.discovery_prefix
                        ));
                        backoff_secs = 2;
                        disconnect_logged = false;

                        let mut init_ok = true;
                        if !sub_topics.is_empty() {
                            let refs: Vec<&str> = sub_topics.iter().map(String::as_str).collect();
                            if sess.subscribe(&refs).is_err() {
                                init_ok = false;
                            }
                        }

                        if init_ok {
                            init_ok = publish_full_discovery(
                                &mut sess,
                                &cfg,
                                &server_metas,
                                &discovered_fans,
                                &discovered_zones,
                                &latest_state_by_server,
                            );
                        }

                        if init_ok {
                            session = Some(sess);
                        } else {
                            if !disconnect_logged {
                                log_line(
                                    "Warning: MQTT initial discovery publish failed; retrying in background",
                                );
                                disconnect_logged = true;
                            }
                            next_retry = Instant::now() + Duration::from_secs(backoff_secs);
                            backoff_secs = (backoff_secs * 2).min(30);
                        }
                    }
                    Err(err) => {
                        if !disconnect_logged {
                            log_line(&format!(
                                "Warning: {err}. Fan control continues; retrying MQTT in background."
                            ));
                            disconnect_logged = true;
                        }
                        next_retry = Instant::now() + Duration::from_secs(backoff_secs);
                        backoff_secs = (backoff_secs * 2).min(30);
                    }
                }
            }

            // Poll incoming subscribed MQTT messages (HA birth, external sensors, HA profile commands).
            let mut drop_session = false;
            if let Some(ref mut sess) = session {
                match sess.poll_incoming() {
                    Ok(messages) => {
                        let now = now_epoch_seconds();
                        for (topic, payload) in messages {
                            if topic == birth_topic && payload.trim().eq_ignore_ascii_case("online")
                            {
                                log_line(
                                    "Home Assistant MQTT birth detected; re-publishing discovery and latest state.",
                                );
                                if !publish_full_discovery(
                                    sess,
                                    &cfg,
                                    &server_metas,
                                    &discovered_fans,
                                    &discovered_zones,
                                    &latest_state_by_server,
                                ) {
                                    drop_session = true;
                                    break;
                                }
                                continue;
                            }
                            if let Some(bindings) = ext_topic_map.get(&topic) {
                                if let Some(ref store) = external_store {
                                    for (srv_name, sensor_name, json_path) in bindings {
                                        let fmt = if json_path.is_some()
                                            || payload.trim_start().starts_with('{')
                                        {
                                            ExternalSensorFormat::Json
                                        } else {
                                            ExternalSensorFormat::Plain
                                        };
                                        if let Ok(temp_c) = parse_external_temp(
                                            &payload,
                                            fmt,
                                            None,
                                            json_path.as_deref(),
                                        ) {
                                            store.record(srv_name, sensor_name, temp_c, now);
                                        }
                                    }
                                }
                            }
                            if let Some(srv_name) = cmd_topic_map.get(&topic) {
                                if let Some(ref ov_store) = override_store {
                                    match OverrideMode::parse_profile(&payload) {
                                        Ok(mode) => {
                                            ov_store.set(
                                                srv_name,
                                                mode,
                                                override_ttl_minutes.saturating_mul(60),
                                                now,
                                                "mqtt-ha",
                                            );
                                            let vendor = vendor_by_server
                                                .get(srv_name)
                                                .copied()
                                                .unwrap_or(BmcVendor::Dell);
                                            let profile_label = mode.as_label_for_vendor(vendor);
                                            log_line(&format!(
                                                "[{srv_name}] MQTT profile override set to '{profile_label}' (TTL {}m)",
                                                override_ttl_minutes
                                            ));
                                            // Immediately reflect the new profile in retained state so HA's
                                            // `select` entity updates without waiting for the next poll tick.
                                            if let Some(prev_json) =
                                                latest_state_by_server.get(srv_name).cloned()
                                            {
                                                if let Ok(mut parsed) =
                                                    serde_json::from_str::<Value>(&prev_json)
                                                {
                                                    if let Some(obj) = parsed.as_object_mut() {
                                                        obj.insert(
                                                            "profile".into(),
                                                            Value::from(profile_label),
                                                        );
                                                        let updated = parsed.to_string();
                                                        latest_state_by_server.insert(
                                                            srv_name.clone(),
                                                            updated.clone(),
                                                        );
                                                        if sess
                                                            .publish(
                                                                &server_state_topic(&cfg, srv_name),
                                                                &updated,
                                                                true,
                                                            )
                                                            .is_err()
                                                        {
                                                            drop_session = true;
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            log_line(&format!(
                                                "Warning: [{srv_name}] ignored invalid MQTT profile command ({err})"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => {
                        drop_session = true;
                    }
                }
            }
            if drop_session {
                if !disconnect_logged {
                    log_line("Warning: MQTT broker disconnected; reconnecting in background.");
                    disconnect_logged = true;
                }
                session = None;
                next_retry = Instant::now() + Duration::from_secs(backoff_secs);
                backoff_secs = (backoff_secs * 2).min(30);
            }

            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(update) => {
                    let (server_name, mut state_json, fan_names, zones) = match update {
                        MqttUpdate::Tick {
                            server_name,
                            state_json,
                            fan_names,
                            zones,
                        } => (server_name, state_json, fan_names, zones),
                        MqttUpdate::Error { server_name } => {
                            let err_json = json!({
                                "cpu_temp_c": null,
                                "cpu_temps_c": {},
                                "cpu_socket_skew_c": null,
                                "inlet_temp_c": null,
                                "exhaust_temp_c": null,
                                "power_watts": null,
                                "fan_pct": null,
                                "max_fan_rpm": null,
                                "failed_fans_count": null,
                                "band_index": null,
                                "mode": "error",
                                "reason": "ipmi-error",
                                "profile": null,
                                "adaptive_damping_level": null,
                                "reversals_1h": null,
                                "inlet_boost": "OFF",
                                "emergency": "OFF",
                                "online": "OFF",
                                "chassis_power": null,
                                "chassis_power_on": null,
                                "fans": {},
                                "zones": {},
                            })
                            .to_string();
                            (server_name, err_json, Vec::new(), Vec::new())
                        }
                    };

                    let vendor = vendor_by_server
                        .get(&server_name)
                        .copied()
                        .unwrap_or(BmcVendor::Dell);
                    if vendor == BmcVendor::Supermicro && state_json.contains("\"Dell Auto\"") {
                        if let Ok(mut parsed) = serde_json::from_str::<Value>(&state_json) {
                            if parsed.get("profile").and_then(Value::as_str) == Some("Dell Auto") {
                                if let Some(obj) = parsed.as_object_mut() {
                                    obj.insert("profile".into(), Value::from("BMC Auto"));
                                    state_json = parsed.to_string();
                                }
                            }
                        }
                    }

                    latest_state_by_server.insert(server_name.clone(), state_json.clone());
                    let entry = discovered_fans.entry(server_name.clone()).or_default();
                    let mut newly_discovered = Vec::new();
                    if cfg.publish_individual_fans {
                        for fan_name in fan_names {
                            if entry.insert(fan_name.clone()) {
                                newly_discovered.push(fan_name);
                            }
                        }
                    }

                    let zone_entry = discovered_zones.entry(server_name.clone()).or_default();
                    let mut newly_discovered_zones = Vec::new();
                    for (zone_name, independent) in zones {
                        let changed = match zone_entry.get(&zone_name).copied() {
                            Some(prev_ind) => prev_ind != independent,
                            None => true,
                        };
                        if changed {
                            zone_entry.insert(zone_name.clone(), independent);
                            newly_discovered_zones.push((zone_name, independent));
                        }
                    }

                    if let Some(ref mut sess) = session {
                        let mut ok = true;
                        for fan_name in newly_discovered {
                            let (topic, payload) = build_fan_discovery_message_for_vendor(
                                &cfg,
                                &server_name,
                                &fan_name,
                                vendor,
                            );
                            if sess.publish(&topic, &payload, true).is_err() {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            for (zone_name, independent) in newly_discovered_zones {
                                for (topic, payload) in build_zone_discovery_messages_for_vendor(
                                    &cfg,
                                    &server_name,
                                    &zone_name,
                                    independent,
                                    vendor,
                                ) {
                                    if sess.publish(&topic, &payload, true).is_err() {
                                        ok = false;
                                        break;
                                    }
                                }
                                if !ok {
                                    break;
                                }
                            }
                        }
                        if ok
                            && sess
                                .publish(&server_state_topic(&cfg, &server_name), &state_json, true)
                                .is_err()
                        {
                            ok = false;
                        }
                        if !ok {
                            if !disconnect_logged {
                                log_line("Warning: MQTT publish lost connection; reconnecting in background.");
                                disconnect_logged = true;
                            }
                            session = None;
                            next_retry = Instant::now() + Duration::from_secs(backoff_secs);
                            backoff_secs = (backoff_secs * 2).min(30);
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(ref mut sess) = session {
                        if sess.last_tx.elapsed() >= MQTT_PING_INTERVAL && sess.ping().is_err() {
                            if !disconnect_logged {
                                log_line(
                                    "Warning: MQTT keepalive failed; reconnecting in background.",
                                );
                                disconnect_logged = true;
                            }
                            session = None;
                            next_retry = Instant::now() + Duration::from_secs(backoff_secs);
                            backoff_secs = (backoff_secs * 2).min(30);
                        }
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }

        if let Some(sess) = session {
            sess.graceful_disconnect(&cfg, publish_offline_on_stop.load(Ordering::SeqCst));
        }
    });

    (MqttPublisher { tx }, handle)
}
