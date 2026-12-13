//! Zero-dependency MQTT v3.1.1 publisher & Home Assistant Auto-Discovery integration.
//!
//! Design invariants:
//! - 100% safe Rust using `std::net::TcpStream` (no extra crate bloat).
//! - Non-blocking `try_send` from IPMI worker threads so broker outages never stall fan control.
//! - Strictly credential-free payloads: never publishes iDRAC IPs, usernames, or passwords.
//! - Uses MQTT Last Will & Testament (`offline` retained) + clean shutdown `offline` + `DISCONNECT`.

use crate::config::{MqttConfig, ServerConfig};
use crate::controller::log_line;
use crate::telemetry::{compute_socket_skew_c, HostTickSnapshot};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MQTT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MQTT_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MQTT_KEEPALIVE_SECS: u16 = 60;
const MQTT_PING_INTERVAL: Duration = Duration::from_secs(25);
const MQTT_CHANNEL_CAPACITY: usize = 128;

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

fn availability_topic(cfg: &MqttConfig) -> String {
    format!("{}/status", cfg.topic_prefix)
}

pub fn server_state_topic(cfg: &MqttConfig, server_name: &str) -> String {
    format!(
        "{}/servers/{}/state",
        cfg.topic_prefix,
        slugify(server_name)
    )
}

fn device_object(server_name: &str, server_slug: &str) -> Value {
    json!({
        "identifiers": [format!("dmfc_{server_slug}")],
        "name": format!("Dell Fan Controller ({server_name})"),
        "manufacturer": "Dell (dell-multi-fan-controller)",
        "model": "PowerEdge iDRAC Fan Controller",
        "sw_version": env!("CARGO_PKG_VERSION"),
    })
}

/// Build retained Home Assistant MQTT Auto-Discovery `(topic, json_payload)` pairs for one server.
/// Strictly credential-free (never includes iDRAC host, username, or password).
pub fn build_server_discovery_messages(
    cfg: &MqttConfig,
    server_name: &str,
) -> Vec<(String, String)> {
    let slug = slugify(server_name);
    let node_id = format!("dmfc_{slug}");
    let state_topic = server_state_topic(cfg, server_name);
    let avail_topic = availability_topic(cfg);
    let device = device_object(server_name, &slug);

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
        },
        EntitySpec {
            component: "binary_sensor",
            object_id: "reachable",
            name: "iDRAC Reachable",
            value_template: "{{ value_json.online }}",
            unit: None,
            device_class: Some("connectivity"),
            state_class: None,
            icon: None,
            entity_category: Some("diagnostic"),
        },
    ];

    let mut messages = Vec::with_capacity(specs.len());
    for spec in specs {
        let topic = format!(
            "{}/{}/{}/{}/config",
            cfg.discovery_prefix, spec.component, node_id, spec.object_id
        );
        let mut payload = Map::new();
        payload.insert("name".into(), Value::from(spec.name));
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
    messages
}

/// Build a Home Assistant MQTT Auto-Discovery message for an individual chassis fan RPM sensor.
pub fn build_fan_discovery_message(
    cfg: &MqttConfig,
    server_name: &str,
    fan_name: &str,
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
        "unique_id": format!("{node_id}_{object_id}"),
        "state_topic": server_state_topic(cfg, server_name),
        "value_template": format!("{{{{ value_json.fans.{fan_slug} | default(none) }}}}"),
        "unit_of_measurement": "RPM",
        "state_class": "measurement",
        "icon": "mdi:fan",
        "availability_topic": availability_topic(cfg),
        "payload_available": "online",
        "payload_not_available": "offline",
        "device": device_object(server_name, &srv_slug),
    });
    (topic, payload.to_string())
}

#[derive(Debug, Clone)]
enum MqttUpdate {
    Tick {
        server_name: String,
        state_json: String,
        fan_names: Vec<String>,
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

        let payload = json!({
            "cpu_temp_c": snapshot.cpu_temp_c,
            "cpu_temps_c": snapshot.cpu_temps_c,
            "cpu_socket_skew_c": compute_socket_skew_c(&snapshot.cpu_temps_c),
            "inlet_temp_c": snapshot.inlet_temp_c,
            "exhaust_temp_c": snapshot.exhaust_temp_c,
            "fan_pct": if is_active { Some(snapshot.fan_pct) } else { None },
            "max_fan_rpm": snapshot.max_fan_rpm,
            "band_index": if is_active { Some(snapshot.band_index) } else { None },
            "mode": snapshot.mode,
            "reason": snapshot.reason,
            "adaptive_damping_level": snapshot.adaptive_damping_level,
            "reversals_1h": snapshot.reversals_1h,
            "emergency": if emergency { "ON" } else { "OFF" },
            "online": "ON",
            "fans": fans_map,
        });

        // Never block an IPMI thermal control worker if the MQTT broker is down or slow.
        let _ = self.tx.try_send(MqttUpdate::Tick {
            server_name: server_name.to_string(),
            state_json: payload.to_string(),
            fan_names,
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

    fn ping(&mut self) -> Result<(), String> {
        self.stream
            .write_all(&[0xC0, 0x00])
            .map_err(|e| format!("MQTT PINGREQ failed: {e}"))?;
        self.last_tx = Instant::now();
        // Best-effort non-blocking drain of any pending PINGRESP bytes so socket buffer stays clear.
        let _ = self.stream.set_nonblocking(true);
        let mut sink = [0u8; 32];
        let _ = self.stream.read(&mut sink);
        let _ = self.stream.set_nonblocking(false);
        let _ = self.stream.set_read_timeout(Some(MQTT_IO_TIMEOUT));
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
/// a retained `offline` availability status (set to `false` during HA failback so a demoting
/// standby does not overwrite the recovering primary's `online` availability).
pub fn spawn_mqtt_publisher_with_offline_flag(
    cfg: MqttConfig,
    servers: Vec<ServerConfig>,
    stop_flag: Arc<AtomicBool>,
    publish_offline_on_stop: Arc<AtomicBool>,
) -> (MqttPublisher, JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel::<MqttUpdate>(MQTT_CHANNEL_CAPACITY);
    let server_names: Vec<String> = servers.into_iter().map(|s| s.name).collect();

    let handle = thread::spawn(move || {
        let mut session: Option<MqttSession> = None;
        let mut backoff_secs: u64 = 2;
        let mut next_retry = Instant::now();
        let mut disconnect_logged = false;

        let mut latest_state_by_server: HashMap<String, String> = HashMap::new();
        let mut discovered_fans: HashMap<String, HashSet<String>> = HashMap::new();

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

                        let mut init_ok = sess
                            .publish(&availability_topic(&cfg), "online", true)
                            .is_ok();

                        if init_ok {
                            for name in &server_names {
                                for (topic, payload) in build_server_discovery_messages(&cfg, name)
                                {
                                    if sess.publish(&topic, &payload, true).is_err() {
                                        init_ok = false;
                                        break;
                                    }
                                }
                                if !init_ok {
                                    break;
                                }
                                if cfg.publish_individual_fans {
                                    if let Some(fans) = discovered_fans.get(name) {
                                        for fan_name in fans {
                                            let (topic, payload) =
                                                build_fan_discovery_message(&cfg, name, fan_name);
                                            if sess.publish(&topic, &payload, true).is_err() {
                                                init_ok = false;
                                                break;
                                            }
                                        }
                                    }
                                }
                                if init_ok {
                                    if let Some(state_json) = latest_state_by_server.get(name) {
                                        if sess
                                            .publish(
                                                &server_state_topic(&cfg, name),
                                                state_json,
                                                true,
                                            )
                                            .is_err()
                                        {
                                            init_ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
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

            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(update) => {
                    let (server_name, state_json, fan_names) = match update {
                        MqttUpdate::Tick {
                            server_name,
                            state_json,
                            fan_names,
                        } => (server_name, state_json, fan_names),
                        MqttUpdate::Error { server_name } => {
                            let err_json = json!({
                                "mode": "error",
                                "reason": "ipmi-error",
                                "emergency": "OFF",
                                "online": "OFF",
                            })
                            .to_string();
                            (server_name, err_json, Vec::new())
                        }
                    };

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

                    if let Some(ref mut sess) = session {
                        let mut ok = true;
                        for fan_name in newly_discovered {
                            let (topic, payload) =
                                build_fan_discovery_message(&cfg, &server_name, &fan_name);
                            if sess.publish(&topic, &payload, true).is_err() {
                                ok = false;
                                break;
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
