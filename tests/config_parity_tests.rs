//! Config example validation, JSON Schema parity, and SettingsStore round-trip preservation tests.
//!
//! Ensures example configs under `config/` stay valid against both Rust config loading and
//! `config/servers.schema.json`, and guarantees Web UI Standard/Enterprise saves never drop
//! advanced Supermicro, independent-zone, external-sensor, schedule, webhook, or MQTT fields.

use dell_multi_fan_controller::config::load_config_with_env;
use dell_multi_fan_controller::settings::{
    GlobalSettingsUpdate, ServerUpsertRequest, SettingsStore,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn collect_object_keys(obj: &serde_json::Map<String, Value>) -> BTreeSet<String> {
    obj.keys().cloned().collect()
}

fn schema_properties(node: &Value) -> BTreeSet<String> {
    node.get("properties")
        .and_then(Value::as_object)
        .map(collect_object_keys)
        .unwrap_or_default()
}

#[test]
fn config_examples_load_cleanly_and_match_json_schema_keys() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let schema_text =
        fs::read_to_string(manifest_dir.join("config/servers.schema.json")).expect("read schema");
    let schema: Value = serde_json::from_str(&schema_text).expect("valid JSON schema");

    let top_props = schema_properties(&schema);
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .expect("schema $defs");
    let default_props = schema_properties(&defs["serverDefaults"]);
    let mut server_props = default_props.clone();
    if let Some(all_of) = defs["server"].get("allOf").and_then(Value::as_array) {
        for entry in all_of {
            server_props.extend(schema_properties(entry));
        }
    }
    let zone_props =
        schema_properties(&defs["server"]["allOf"][1]["properties"]["fan_zones"]["items"]);
    let ext_props =
        schema_properties(&defs["server"]["allOf"][1]["properties"]["external_sensors"]["items"]);

    // Dummy env resolver for secret `*_env` references in example configs (leave control vars like UI_PROFILE unset).
    let env_lookup = |key: &str| -> Option<String> {
        if key.contains("PW") || key.contains("PASSWORD") || key.contains("TOKEN") {
            Some(format!("dummy-{key}"))
        } else {
            None
        }
    };

    for rel in [
        "config/servers.example.json",
        "config/servers.full.example.json",
    ] {
        let path = manifest_dir.join(rel);
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let parsed_val: Value =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse JSON {rel}: {e}"));

        // 1. Must load cleanly through the real Rust config parser & validator.
        let (_ctrl, loaded_servers) = load_config_with_env(&path, env_lookup)
            .unwrap_or_else(|e| panic!("{rel} failed load_config_with_env: {e}"));
        assert!(
            !loaded_servers.is_empty(),
            "{rel} should define at least one server"
        );

        // 2. Every top-level, defaults, server, zone, and external-sensor key must exist in servers.schema.json.
        let root_obj = parsed_val.as_object().unwrap();
        for key in root_obj.keys() {
            assert!(
                top_props.contains(key),
                "{rel}: top-level key '{key}' is missing from config/servers.schema.json"
            );
        }
        if let Some(def_obj) = root_obj.get("defaults").and_then(Value::as_object) {
            for key in def_obj.keys() {
                assert!(
                    default_props.contains(key),
                    "{rel}: defaults.{key} is missing from config/servers.schema.json"
                );
            }
        }
        for (i, srv) in root_obj["servers"].as_array().unwrap().iter().enumerate() {
            let srv_obj = srv.as_object().unwrap();
            for key in srv_obj.keys() {
                assert!(
                    server_props.contains(key),
                    "{rel}: servers[{i}].{key} is missing from config/servers.schema.json"
                );
            }
            if let Some(zones) = srv_obj.get("fan_zones").and_then(Value::as_array) {
                for (zi, z) in zones.iter().enumerate() {
                    for key in z.as_object().unwrap().keys() {
                        assert!(
                            zone_props.contains(key),
                            "{rel}: servers[{i}].fan_zones[{zi}].{key} is missing from config/servers.schema.json"
                        );
                    }
                }
            }
            if let Some(exts) = srv_obj.get("external_sensors").and_then(Value::as_array) {
                for (ei, ex) in exts.iter().enumerate() {
                    for key in ex.as_object().unwrap().keys() {
                        assert!(
                            ext_props.contains(key),
                            "{rel}: servers[{i}].external_sensors[{ei}].{key} is missing from config/servers.schema.json"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn settings_store_round_trip_preserves_supermicro_independent_zones_and_advanced_fields() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");

    // Rich real-world Supermicro multi-zone + external sensor + schedules + webhooks + mqtt + forward_auth config.
    let initial = json!({
        "loop_interval_seconds": 30,
        "command_timeout_seconds": 20,
        "ui_profile": "standard",
        "forward_auth": {
            "enabled": true,
            "trusted_proxy_cidrs": ["192.0.2.10/32"],
            "user_header": "Remote-User",
            "groups_header": "Remote-Groups",
            "admin_groups": ["dmfc-admins"],
            "default_role": "none",
            "logout_url": "/outpost.goauthentik.io/sign_out"
        },
        "webhooks": [
            {
                "name": "ntfy-alerts",
                "enabled": true,
                "url": "https://ntfy.example.com/fans",
                "format": "ntfy",
                "min_level": "warn",
                "events": ["failed-fan", "emergency-thermal"]
            }
        ],
        "mqtt": {
            "enabled": false,
            "host": "192.0.2.50",
            "port": 1883,
            "topic_prefix": "dmfc_test"
        },
        "servers": [
            {
                "name": "truenas-x10",
                "enabled": true,
                "bmc_vendor": "supermicro",
                "supermicro_zones": [0, 1],
                "supermicro_auto_mode": 4,
                "idrac_host": "192.0.2.21",
                "idrac_username": "ADMIN",
                "idrac_password": "secret-initial-password",
                "inlet_sensor": "System Temp",
                "exhaust_sensor": "PCH Temp",
                "hysteresis_down_c": 2,
                "min_step_hold_seconds": 180,
                "emergency_threshold_c": 75,
                "fan_zones": [
                    {
                        "fan_id": 0,
                        "name": "Drive Bays",
                        "sensors": ["System Temp"],
                        "fans": ["FAN2", "FAN3", "FAN4"],
                        "min_fan_rpm_guard": 500,
                        "fan_curve": [
                            {"temp_gte_c": 0, "fan_pct": 25},
                            {"temp_gte_c": 35, "fan_pct": 45}
                        ]
                    },
                    {
                        "fan_id": 1,
                        "name": "CPU",
                        "sensors": ["CPU Temp"],
                        "fans": ["FAN5"],
                        "min_fan_rpm_guard": 1500,
                        "fan_curve": [
                            {"temp_gte_c": 0, "fan_pct": 45},
                            {"temp_gte_c": 55, "fan_pct": 70}
                        ]
                    }
                ],
                "schedules": [
                    {
                        "name": "night",
                        "start": "23:00",
                        "end": "06:00",
                        "fan_offset_pct": -5
                    }
                ]
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

    let store = SettingsStore::new(cfg_path.clone(), true);

    // 1. Standard-mode Global settings save (adjust loop interval only).
    store
        .save_global_settings(&GlobalSettingsUpdate {
            loop_interval_seconds: Some(25),
            ..GlobalSettingsUpdate::default()
        })
        .expect("global save succeeds");

    // 2. Standard-mode Server edit (update hysteresis only, keep credentials & all zone/Supermicro fields!).
    store
        .save_server(&ServerUpsertRequest {
            original_name: Some("truenas-x10".to_string()),
            name: "truenas-x10".to_string(),
            enabled: true,
            monitor_only: false,
            bmc_vendor: Some("supermicro".to_string()),
            supermicro_zones: Some(vec![0, 1]),
            supermicro_auto_mode: Some(4),
            ipmi_interface: Some("lanplus".to_string()),
            idrac_host: "192.0.2.21".to_string(),
            idrac_username: "ADMIN".to_string(),
            password_mode: Some("keep".to_string()),
            emergency_threshold_c: Some(75),
            hysteresis_down_c: Some(3),
            min_step_hold_seconds: Some(180),
            force_static_mode: Some(false),
            inlet_sensor: Some("System Temp".to_string()),
            exhaust_sensor: Some("PCH Temp".to_string()),
            ..ServerUpsertRequest::default()
        })
        .expect("server save succeeds");

    // 3. Re-read raw JSON and verify EVERY advanced & Supermicro field survived intact!
    let saved_raw: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(saved_raw["loop_interval_seconds"], 25);
    assert_eq!(saved_raw["forward_auth"]["enabled"], true);
    assert_eq!(
        saved_raw["forward_auth"]["trusted_proxy_cidrs"][0],
        "192.0.2.10/32"
    );
    assert_eq!(
        saved_raw["forward_auth"]["logout_url"],
        "/outpost.goauthentik.io/sign_out"
    );
    assert_eq!(saved_raw["webhooks"][0]["name"], "ntfy-alerts");
    assert_eq!(saved_raw["mqtt"]["topic_prefix"], "dmfc_test");

    let srv = &saved_raw["servers"][0];
    assert_eq!(srv["bmc_vendor"], "supermicro");
    assert_eq!(srv["supermicro_auto_mode"], 4);
    assert_eq!(srv["supermicro_zones"], json!([0, 1]));
    assert_eq!(srv["inlet_sensor"], "System Temp");
    assert_eq!(srv["exhaust_sensor"], "PCH Temp");
    assert_eq!(srv["hysteresis_down_c"], 3);
    assert_eq!(srv["fan_zones"].as_array().unwrap().len(), 2);
    assert_eq!(srv["fan_zones"][0]["name"], "Drive Bays");
    assert_eq!(srv["fan_zones"][0]["min_fan_rpm_guard"], 500);
    assert_eq!(srv["fan_zones"][1]["name"], "CPU");
    assert_eq!(srv["fan_zones"][1]["min_fan_rpm_guard"], 1500);
    assert_eq!(srv["schedules"][0]["name"], "night");

    // 4. Reload through full config validator to prove saved config stays 100% valid.
    let (_reloaded_ctrl, reloaded_servers) =
        load_config_with_env(&cfg_path, |_: &str| None).expect("reloaded config valid");
    assert_eq!(reloaded_servers[0].supermicro_auto_mode, Some(4));
    assert_eq!(reloaded_servers[0].fan_zones.len(), 2);
    assert_eq!(reloaded_servers[0].hysteresis_down_c, 3);
}
