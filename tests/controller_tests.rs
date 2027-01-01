use dell_multi_fan_controller::advisor::{
    backtest_curve, compute_curve_advice, compute_thermal_health_hints, to_fan_bands,
    ThermalHealthSample, ThermalSample,
};
use dell_multi_fan_controller::auth::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, decrypt_secret_value,
    encrypt_secret_value, hex_decode, hex_encode, hmac_sha256, pbkdf2_hmac_sha256, sha256,
    AuthManager,
};
use dell_multi_fan_controller::config::{
    load_config_metadata_only, load_config_with_env, mqtt_config_from_env, parse_raw_sequences,
    BmcVendor, ControlStrategy, ControllerConfig, CurveInterpolation, DebugLogMode,
    ExternalSensorConfig, ExternalSensorFormat, ExternalSensorSource, ExtraSdrSensorConfig,
    FanBand, FanZoneConfig, HaConfig, HaRole, IpmiInterface, IpmiPrivilegeLevel, MqttConfig,
    PidConfig, SecretString, ServerConfig, WebhookConfig, WebhookFormat,
};
use dell_multi_fan_controller::controller::{
    apply_inlet_boost, apply_inlet_boost_with_hysteresis, apply_shutdown_safety,
    apply_shutdown_safety_parallel, apply_shutdown_safety_with_states, build_hunting_suggestion,
    compute_pid_fan_pct, control_server, control_server_full, control_server_with_snapshot,
    effective_damping, effective_predictive_temp, initial_state, interpolate_curve_fan_pct,
    mark_state_for_reinit, maybe_change_band, rotated_log_path, update_temp_slope, ControlMode,
    DebugLogger, ServerState,
};
use dell_multi_fan_controller::external::{
    decode_http_response, evaluate_external_sensors, fetch_url_body, parse_external_temp,
    ExternalTempStore,
};
use dell_multi_fan_controller::ha::{
    parse_http_url, probe_primary_healthz, HaCoordinator, HaTransition,
};
use dell_multi_fan_controller::ipmi::{
    apply_supermicro_static, build_ipmitool_args, effective_supermicro_auto_mode,
    find_available_user_slot, generate_ipmi_password, is_raw_fan_control_rejected,
    parse_chassis_power_status, parse_fan_rpms, parse_fan_sensors, parse_ipmi_user_list,
    parse_power_watts, parse_supermicro_fan_mode, parse_temperature_sensors, parse_temperatures,
    provision_dedicated_idrac_user, supermicro_mode_name, ChassisPowerState, IpmiRunner,
};
use dell_multi_fan_controller::mqtt::{
    build_connect_packet, build_fan_discovery_message, build_fan_discovery_message_for_vendor,
    build_publish_packet, build_server_discovery_messages,
    build_server_discovery_messages_for_server, build_server_discovery_messages_for_vendor,
    build_subscribe_packet, drain_incoming_mqtt_publishes, encode_remaining_length, ha_birth_topic,
    parse_connack, server_profile_command_topic, server_state_topic, slugify,
    spawn_mqtt_client_full, spawn_mqtt_publisher,
};
use dell_multi_fan_controller::probe::{
    assess_manual_fan_support, parse_pcie_response_status, run_probe, sanitize_command_error,
    scrub_text,
};
use dell_multi_fan_controller::schedule::{
    active_schedule_at, parse_hhmm, OverrideMode, OverrideStore, ScheduleRule,
};
use dell_multi_fan_controller::settings::{ServerUpsertRequest, SettingsStore, TestServerRequest};
use dell_multi_fan_controller::summary::summarize_log_path;
use dell_multi_fan_controller::telemetry::TelemetryState;
use dell_multi_fan_controller::web::{
    build_demo_fixture, route_request, route_request_full, route_request_with_body,
    spawn_web_server, tick_demo_state_with_overrides, HttpRequestMeta, WebContext,
};
use dell_multi_fan_controller::webhooks::{
    build_curl_stdin_config, build_webhook_payload, post_webhook, spawn_webhook_dispatcher,
    AlertEvent,
};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::sync::{Arc, RwLock};
use tempfile::TempDir;

const SAMPLE_TEMP_SDR: &str = "\
Inlet Temp       | 04h | ok  |  7.1 | 23 degrees C
Exhaust Temp     | 01h | ok  |  7.1 | 31 degrees C
Temp             | 0Eh | ok  |  3.1 | 54 degrees C
Temp             | 0Fh | ok  |  3.2 | 58 degrees C
";

const POWERED_OFF_TEMP_SDR: &str = "\
Inlet Temp       | 04h | ok  |  7.1 | 22 degrees C
Exhaust Temp     | 01h | ok  |  7.1 | 24 degrees C
Temp             | 0Eh | ns  |  3.1 | No Reading
Temp             | 0Fh | ns  |  3.2 | No Reading
";

const SAMPLE_FAN_SDR: &str = "\
Fan1             | 30h | ok  |  7.1 | 3600 RPM
Fan2             | 31h | ok  |  7.1 | 3720 RPM
Fan3             | 32h | ok  |  7.1 | 3480 RPM
";

struct MockIpmi {
    responses: Mutex<VecDeque<Result<String, String>>>,
    calls: Mutex<Vec<(String, Vec<String>, u64)>>,
    settle_delays_ms: Mutex<Vec<u64>>,
}

impl MockIpmi {
    fn from_outputs(outputs: &[&str]) -> Self {
        Self {
            responses: Mutex::new(outputs.iter().map(|s| Ok((*s).to_string())).collect()),
            calls: Mutex::new(Vec::new()),
            settle_delays_ms: Mutex::new(Vec::new()),
        }
    }

    fn from_results(results: Vec<Result<&str, &str>>) -> Self {
        Self {
            responses: Mutex::new(
                results
                    .into_iter()
                    .map(|r| r.map(str::to_string).map_err(str::to_string))
                    .collect(),
            ),
            calls: Mutex::new(Vec::new()),
            settle_delays_ms: Mutex::new(Vec::new()),
        }
    }

    fn recorded_args(&self) -> Vec<Vec<String>> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, args, _)| args.clone())
            .collect()
    }

    fn recorded_delays_ms(&self) -> Vec<u64> {
        self.settle_delays_ms.lock().unwrap().clone()
    }
}

impl IpmiRunner for MockIpmi {
    fn run(
        &self,
        server: &ServerConfig,
        args: &[&str],
        timeout_seconds: u64,
    ) -> Result<String, String> {
        self.calls.lock().unwrap().push((
            server.name.clone(),
            args.iter().map(|s| (*s).to_string()).collect(),
            timeout_seconds,
        ));
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Ok(String::new()))
    }

    fn settle_delay(&self, duration: std::time::Duration) {
        self.settle_delays_ms
            .lock()
            .unwrap()
            .push(duration.as_millis() as u64);
    }
}

fn make_server() -> ServerConfig {
    ServerConfig {
        name: "test-server".to_string(),
        enabled: true,
        monitor_only: false,
        idrac_host: "192.0.2.10".to_string(),
        idrac_username: "root".to_string(),
        idrac_password: SecretString::new("secret-password"),
        hysteresis_down_c: 2,
        min_step_hold_seconds: 180,
        emergency_threshold_c: 72,
        emergency_release_delta_c: 4,
        reassert_static_every_loops: 3,
        force_static_mode: true,
        shutdown_fan_pct: Some(25),
        max_fan_rpm_guard: Some(9000),
        auto_damp_hunting: true,
        fan_curve: vec![
            FanBand {
                temp_gte_c: 0,
                fan_pct: 10,
            },
            FanBand {
                temp_gte_c: 55,
                fan_pct: 15,
            },
            FanBand {
                temp_gte_c: 65,
                fan_pct: 25,
            },
        ],
        ..ServerConfig::default()
    }
}

#[test]
fn test_parse_temperatures_cpu_entity() {
    let (cpu_temps, all_temps) = parse_temperatures(SAMPLE_TEMP_SDR);
    assert_eq!(cpu_temps, vec![54, 58]);
    assert_eq!(all_temps.len(), 4);
}

#[test]
fn test_parse_temperatures_powered_off_returns_empty_cpu() {
    let (cpu_temps, all_temps) = parse_temperatures(POWERED_OFF_TEMP_SDR);
    assert!(cpu_temps.is_empty());
    assert_eq!(all_temps.len(), 2);
}

#[test]
fn test_parse_temperatures_fallback_and_negative() {
    let sdr = "\
Inlet Temp | 04h | ok | 7.1 | -2 degrees C
Board Temp | 0Ah | ok | 7.1 | 41 degrees C
Exhaust    | 01h | ok | 7.1 | 28 degrees C
";
    let (cpu_temps, all_temps) = parse_temperatures(sdr);
    assert_eq!(cpu_temps, vec![41]);
    assert_eq!(all_temps.len(), 3);
    assert_eq!(all_temps[0], ("Inlet Temp".to_string(), -2));
}

#[test]
fn test_parse_fan_rpms() {
    let fans = parse_fan_rpms(SAMPLE_FAN_SDR);
    assert_eq!(
        fans,
        vec![
            ("Fan1".to_string(), 3600),
            ("Fan2".to_string(), 3720),
            ("Fan3".to_string(), 3480),
        ]
    );
}

#[test]
fn test_parse_raw_sequences_valid_and_invalid() {
    let valid = vec![vec![
        "0x30".to_string(),
        "0xCE".to_string(),
        "0x00".to_string(),
    ]];
    let parsed = parse_raw_sequences(Some(&valid), "srv").unwrap();
    assert_eq!(parsed, vec![vec!["0x30", "0xce", "0x00"]]);

    let invalid = vec![vec!["0x30".to_string(), "nothex".to_string()]];
    assert!(parse_raw_sequences(Some(&invalid), "srv").is_err());
}

#[test]
fn test_startup_init_returns_matching_band() {
    let srv = make_server();
    let state = initial_state(&srv);
    let (idx, reason) = maybe_change_band(&srv, &state, 40, 1000.0);
    assert_eq!(idx, 0);
    assert_eq!(reason, "startup-init");
}

#[test]
fn test_step_up_is_immediate() {
    let srv = make_server();
    let state = ServerState {
        mode: ControlMode::Static,
        band_index: 0,
        fan_pct: 10,
        last_change_epoch: 1000.0,
        loops_since_reassert: 0,
        initialized: true,
        ..ServerState::default()
    };
    let (idx, reason) = maybe_change_band(&srv, &state, 66, 1005.0);
    assert_eq!(idx, 2);
    assert_eq!(reason, "band up");
}

#[test]
fn test_step_down_requires_hysteresis_and_dwell() {
    let mut srv = make_server();
    srv.hysteresis_down_c = 2;
    srv.min_step_hold_seconds = 180;
    let state = ServerState {
        mode: ControlMode::Static,
        band_index: 2,
        fan_pct: 25,
        last_change_epoch: 1000.0,
        loops_since_reassert: 0,
        initialized: true,
        ..ServerState::default()
    };

    // Within hysteresis window (65 - 2 = 63; 64 is too warm)
    assert_eq!(
        maybe_change_band(&srv, &state, 64, 1500.0),
        (2, "hold down")
    );

    // Cool enough (63C), but dwell timer not elapsed (only 60s)
    assert_eq!(
        maybe_change_band(&srv, &state, 63, 1060.0),
        (2, "hold down")
    );

    // Both hysteresis (<=63C) and dwell (>=180s) satisfied
    assert_eq!(
        maybe_change_band(&srv, &state, 63, 1180.0),
        (1, "band down")
    );
}

#[test]
fn test_load_config_env_and_file_passwords() {
    let tmp = TempDir::new().unwrap();
    let pw_file = tmp.path().join("pw.txt");
    fs::write(&pw_file, "file-secret\n").unwrap();

    let cfg_path = tmp.path().join("servers.json");
    let cfg_data = json!({
        "loop_interval_seconds": 30,
        "command_timeout_seconds": 20,
        "max_runtime_minutes": 0,
        "servers": [
            {
                "name": "env-host",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password_env": "TEST_IDRAC_PW",
                "force_static_mode": true,
                "shutdown_fan_pct": 25,
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            },
            {
                "name": "file-host",
                "idrac_host": "192.0.2.11",
                "idrac_username": "root",
                "idrac_password_file": pw_file.to_str().unwrap(),
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 15}]
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_data).unwrap()).unwrap();

    let mut env_map = HashMap::new();
    env_map.insert("TEST_IDRAC_PW".to_string(), "env-secret".to_string());
    let (ctrl, servers) = load_config_with_env(&cfg_path, |k| env_map.get(k).cloned()).unwrap();

    assert_eq!(ctrl.loop_interval_seconds, 30);
    assert_eq!(servers[0].idrac_password.expose(), "env-secret");
    assert!(servers[0].force_static_mode);
    assert_eq!(servers[0].shutdown_fan_pct, Some(25));
    assert_eq!(servers[1].idrac_password.expose(), "file-secret");
    assert!(!servers[1].force_static_mode);
}

#[test]
fn test_load_config_backward_compat_inline_password_and_force_static() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");
    let cfg_data = json!({
        "loop_interval_seconds": 30,
        "command_timeout_seconds": 20,
        "max_runtime_minutes": 0,
        "_notes": "extra fields are ignored cleanly",
        "servers": [
            {
                "name": "legacy-host",
                "enabled": true,
                "idrac_host": "192.0.2.20",
                "idrac_username": "root",
                "idrac_password": "inline-secret-password",
                "force_static_mode": true,
                "fan_curve": [
                    {"temp_gte_c": 60, "fan_pct": 20},
                    {"temp_gte_c": 0, "fan_pct": 10}
                ]
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_data).unwrap()).unwrap();

    let (_ctrl, servers) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].idrac_password.expose(), "inline-secret-password");
    assert!(servers[0].force_static_mode);
    assert_eq!(servers[0].shutdown_fan_pct, None);
    // Bands are automatically sorted ascending by temp_gte_c
    assert_eq!(servers[0].fan_curve[0].temp_gte_c, 0);
    assert_eq!(servers[0].fan_curve[1].temp_gte_c, 60);
    // SecretString redacts passwords in Debug output
    let dbg = format!("{:?}", servers[0]);
    assert!(!dbg.contains("inline-secret-password"));
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn test_invalid_shutdown_fan_pct_raises() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");
    let cfg_data = json!({
        "servers": [
            {
                "name": "bad-host",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "shutdown_fan_pct": 150,
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_data).unwrap()).unwrap();

    let err = load_config_with_env(&cfg_path, |_| None).unwrap_err();
    assert!(err.contains("shutdown_fan_pct"));
}

#[test]
fn test_example_config_is_valid() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("config")
        .join("servers.example.json");
    let (ctrl, servers) = load_config_with_env(&example_path, |k| {
        if k == "IDRAC_PW_COMPUTE_01" {
            Some("example-secret".to_string())
        } else {
            None
        }
    })
    .unwrap();

    assert_eq!(ctrl.loop_interval_seconds, 30);
    assert_eq!(servers.len(), 3);
    assert!(servers[0].enabled);
    assert!(!servers[0].monitor_only);
    assert!(!servers[1].enabled);
    assert!(!servers[2].enabled);
    assert!(servers[2].monitor_only);
    assert!(servers[2].fan_curve.is_empty());
}

#[test]
fn test_ipmitool_args_use_env_not_argv_password() {
    let mut srv = make_server();
    srv.idrac_password = SecretString::new("super-secret-value");

    let cmd = build_ipmitool_args(&srv, &["sdr", "type", "temperature"]);
    assert!(cmd.iter().any(|a| a == "-E"));
    assert!(!cmd.iter().any(|a| a == "-P"));
    assert!(!cmd.iter().any(|a| a.contains("super-secret-value")));
}

#[test]
fn test_startup_writes_static_immediately_even_in_band_zero() {
    let srv = make_server();
    let state = initial_state(&srv);
    let cool_sdr = "Temp | 0Eh | ok | 3.1 | 40 degrees C\n";
    let mock = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);

    let new_state = control_server(&mock, &srv, &state, 20, &mut logger, 1000.0).unwrap();

    assert!(new_state.initialized);
    assert_eq!(new_state.band_index, 0);
    assert_eq!(new_state.fan_pct, 10);

    let calls = mock.recorded_args();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[2], vec!["raw", "0x30", "0x30", "0x01", "0x00"]);
    assert_eq!(
        calls[3],
        vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x0a"]
    );
}

#[test]
fn test_powered_off_host_skips_writes() {
    let srv = make_server();
    let state = initial_state(&srv);
    let mock = MockIpmi::from_outputs(&[POWERED_OFF_TEMP_SDR, "", "Chassis Power is off\n"]);
    let mut logger = DebugLogger::new(None);

    let new_state = control_server(&mock, &srv, &state, 20, &mut logger, 1000.0).unwrap();

    assert_eq!(new_state, state);
    let calls = mock.recorded_args();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2], vec!["chassis", "power", "status"]);
    assert!(
        !calls
            .iter()
            .any(|c| c.first().map(String::as_str) == Some("raw")),
        "powered-off host must perform 0 raw fan writes"
    );
}

#[test]
fn test_emergency_force_static_uses_top_band() {
    let mut srv = make_server();
    srv.force_static_mode = true;
    srv.emergency_threshold_c = 72;
    let state = ServerState {
        mode: ControlMode::Static,
        band_index: 0,
        fan_pct: 10,
        last_change_epoch: 100.0,
        loops_since_reassert: 0,
        initialized: true,
        ..ServerState::default()
    };
    let hot_sdr = "Temp | 0Eh | ok | 3.1 | 75 degrees C\n";
    let mock = MockIpmi::from_outputs(&[hot_sdr, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);

    let new_state = control_server(&mock, &srv, &state, 20, &mut logger, 200.0).unwrap();

    assert_eq!(new_state.mode, ControlMode::Static);
    assert_eq!(new_state.fan_pct, 25);
    assert_eq!(
        mock.recorded_args()[3],
        vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x19"]
    );
}

#[test]
fn test_emergency_dynamic_mode_and_recovery() {
    let mut srv = make_server();
    srv.force_static_mode = false;
    srv.emergency_threshold_c = 72;
    srv.emergency_release_delta_c = 4;

    let state = ServerState {
        mode: ControlMode::Static,
        band_index: 1,
        fan_pct: 15,
        last_change_epoch: 100.0,
        loops_since_reassert: 0,
        initialized: true,
        ..ServerState::default()
    };
    let hot_sdr = "Temp | 0Eh | ok | 3.1 | 73 degrees C\n";
    let warm_sdr = "Temp | 0Eh | ok | 3.1 | 70 degrees C\n";
    let cool_sdr = "Temp | 0Eh | ok | 3.1 | 68 degrees C\n";
    let mut logger = DebugLogger::new(None);

    let mock_enter = MockIpmi::from_outputs(&[hot_sdr, SAMPLE_FAN_SDR, ""]);
    let state = control_server(&mock_enter, &srv, &state, 20, &mut logger, 200.0).unwrap();
    assert_eq!(state.mode, ControlMode::DellDynamic);
    assert_eq!(
        mock_enter.recorded_args()[2],
        vec!["raw", "0x30", "0x30", "0x01", "0x01"]
    );

    // Still above release temp (68C) -> stays dell-dynamic
    let mock_wait = MockIpmi::from_outputs(&[warm_sdr, SAMPLE_FAN_SDR]);
    let state = control_server(&mock_wait, &srv, &state, 20, &mut logger, 230.0).unwrap();
    assert_eq!(state.mode, ControlMode::DellDynamic);

    // At release temp (68C) -> exits back to static
    let mock_exit = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR, "", ""]);
    let state = control_server(&mock_exit, &srv, &state, 20, &mut logger, 260.0).unwrap();
    assert_eq!(state.mode, ControlMode::Static);
    assert_eq!(state.fan_pct, 25);
}

#[test]
fn test_rpm_guard_triggers_immediate_reassert() {
    let mut srv = make_server();
    srv.max_fan_rpm_guard = Some(8000);
    srv.reassert_static_every_loops = 10;
    let state = ServerState {
        mode: ControlMode::Static,
        band_index: 0,
        fan_pct: 10,
        last_change_epoch: 100.0,
        loops_since_reassert: 0,
        initialized: true,
        ..ServerState::default()
    };
    let cool_sdr = "Temp | 0Eh | ok | 3.1 | 40 degrees C\n";
    let runaway_fan_sdr = "Fan1 | 30h | ok | 7.1 | 11500 RPM\n";
    let mock = MockIpmi::from_outputs(&[cool_sdr, runaway_fan_sdr, "", ""]);
    let mut logger = DebugLogger::new(None);

    let new_state = control_server(&mock, &srv, &state, 20, &mut logger, 200.0).unwrap();

    assert_eq!(new_state.loops_since_reassert, 0);
    assert_eq!(mock.recorded_args().len(), 4);
}

#[test]
fn test_periodic_reassert_triggers_after_configured_loops() {
    let mut srv = make_server();
    srv.reassert_static_every_loops = 2;
    let state = ServerState {
        mode: ControlMode::Static,
        band_index: 0,
        fan_pct: 10,
        last_change_epoch: 100.0,
        loops_since_reassert: 1,
        initialized: true,
        ..ServerState::default()
    };
    let cool_sdr = "Temp | 0Eh | ok | 3.1 | 40 degrees C\n";
    let mock = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);

    let new_state = control_server(&mock, &srv, &state, 20, &mut logger, 200.0).unwrap();
    assert_eq!(new_state.loops_since_reassert, 0);
    assert_eq!(mock.recorded_args().len(), 4);
}

#[test]
fn test_pre_static_raw_commands_optional_vs_required() {
    let mut srv = make_server();
    srv.pre_static_raw_commands = vec![vec!["0x30".into(), "0xce".into(), "0x00".into()]];
    srv.pre_static_raw_required = false;

    let state = initial_state(&srv);
    let cool_sdr = "Temp | 0Eh | ok | 3.1 | 40 degrees C\n";
    let mut logger = DebugLogger::new(None);

    // Optional pre-static failure logs and still applies manual static writes
    let mock_opt = MockIpmi::from_results(vec![
        Ok(cool_sdr),
        Ok(SAMPLE_FAN_SDR),
        Err("unsupported OEM command"),
        Ok(""),
        Ok(""),
    ]);
    let next = control_server(&mock_opt, &srv, &state, 20, &mut logger, 100.0).unwrap();
    assert!(next.initialized);
    assert_eq!(mock_opt.recorded_args().len(), 5);

    // Required pre-static failure aborts the cycle before manual static writes
    srv.pre_static_raw_required = true;
    let mock_req = MockIpmi::from_results(vec![
        Ok(cool_sdr),
        Ok(SAMPLE_FAN_SDR),
        Err("unsupported OEM command"),
    ]);
    let err = control_server(&mock_req, &srv, &state, 20, &mut logger, 100.0).unwrap_err();
    assert!(err.contains("pre-static-raw-failed"));
    assert_eq!(mock_req.recorded_args().len(), 3);
}

#[test]
fn test_shutdown_safety_profiles() {
    let mut srv_static_custom = make_server();
    srv_static_custom.name = "s1".to_string();
    srv_static_custom.force_static_mode = true;
    srv_static_custom.shutdown_fan_pct = Some(30);

    let mut srv_static_floor = make_server();
    srv_static_floor.name = "s2".to_string();
    srv_static_floor.force_static_mode = true;
    srv_static_floor.shutdown_fan_pct = None;

    let mut srv_dynamic = make_server();
    srv_dynamic.name = "s3".to_string();
    srv_dynamic.force_static_mode = false;

    let mock = MockIpmi::from_outputs(&["", "", "", "", ""]);
    apply_shutdown_safety(
        &mock,
        &[srv_static_custom, srv_static_floor, srv_dynamic],
        20,
    );

    assert_eq!(
        mock.recorded_args(),
        vec![
            vec!["raw", "0x30", "0x30", "0x01", "0x00"],
            vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x1e"], // 30%
            vec!["raw", "0x30", "0x30", "0x01", "0x00"],
            vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x0a"], // 10% floor
            vec!["raw", "0x30", "0x30", "0x01", "0x01"],         // Dell dynamic
        ]
    );
}

#[test]
fn test_debug_logger_writes_jsonl_and_handles_errors_gracefully() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("nested").join("events.jsonl");

    let srv = make_server();
    let state = initial_state(&srv);
    let cool_sdr = "Temp | 0Eh | ok | 3.1 | 40 degrees C\n";
    let mock = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(Some(log_file.to_string_lossy().to_string()));

    control_server(&mock, &srv, &state, 20, &mut logger, 1000.0).unwrap();

    let content = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["server"], "test-server");
    assert_eq!(parsed["mode"], "static");
    assert_eq!(parsed["reason"], "startup-init");
    assert_eq!(parsed["fan_pct"], 10);

    // Pointing debug log path at an existing directory must fail gracefully without crashing
    let mut bad_logger = DebugLogger::new(Some(tmp.path().to_string_lossy().to_string()));
    let mock2 = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR, "", ""]);
    let res = control_server(&mock2, &srv, &state, 20, &mut bad_logger, 1000.0);
    assert!(res.is_ok());
}

const SAMPLE_MC_INFO: &str = "\
Device ID                 : 32
Device Revision           : 1
Firmware Revision         : 2.86
IPMI Version              : 2.0
Manufacturer ID           : 674
Manufacturer Name         : DELL Inc
Product ID                : 256 (0x0100)
Product Name              : Unknown (0x100)
Device Available          : yes
System GUID               : 44454c4c-5300-1039-805a-b7c04f314132
Aux Firmware Rev Info     :
    0x00
    0x00
    0x00
    0x00
";

const SAMPLE_FRU_PRINT: &str = "\
FRU Device Description : Builtin FRU Device (ID 0)
 Chassis Type          : Rack Mount Chassis
 Chassis Part Number   : 0ABCD1
 Chassis Serial        : CHASSIS-SER-9999
 Board Mfg Date        : Mon Jan 01 12:00:00 2018
 Board Mfg             : DELL
 Board Product         : PowerEdge R730xd
 Board Serial          : CN0ABC123456789
 Board Part Number     : 072T6DA03
 Product Manufacturer  : DELL
 Product Name          : PowerEdge R730xd
 Product Version       : 01
 Product Serial        : 7X9Z1A2
 Product Asset Tag     : CORP-ASSET-42
 Product Extra         : owner@example.com 203.0.113.55 aa:bb:cc:dd:ee:ff
";

#[test]
fn test_probe_is_strictly_read_only_and_parses_all_fields() {
    let srv = make_server();
    let mock = MockIpmi::from_outputs(&[
        SAMPLE_MC_INFO,
        SAMPLE_FRU_PRINT,
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        " 16 05 00 00 00 05 00 01 00 00\n",
    ]);

    let report = run_probe(&mock, &srv, 20);
    assert!(report.has_any_data());
    assert_eq!(report.succeeded_commands, 5);
    assert_eq!(report.detected_cpu_temps, vec![54, 58]);
    assert_eq!(report.all_temp_sensor_count, 4);
    assert_eq!(report.fan_rpm_count, 3);
    assert_eq!(report.fan_rpm_min, Some(3480));
    assert_eq!(report.fan_rpm_max, Some(3720));
    assert_eq!(
        report.aux_firmware_rev.as_deref(),
        Some("0x00 0x00 0x00 0x00")
    );
    assert!(report.pcie_response_status.starts_with("disabled / off"));

    // Verify strictly read-only IPMI commands were invoked (no 0x30 0x30 or 0x30 0xce 0x00 writes)
    let calls = mock.recorded_args();
    assert_eq!(
        calls,
        vec![
            vec!["mc", "info"],
            vec!["fru", "print", "0"],
            vec!["sdr", "type", "temperature"],
            vec!["sdr", "type", "fan"],
            vec!["raw", "0x30", "0xce", "0x01", "0x16", "0x05", "0x00", "0x00", "0x00"],
        ]
    );

    let md = report.to_markdown("Host #1");
    assert!(md.contains("PowerEdge R730xd"));
    assert!(md.contains("2.86"));
    assert!(md.contains("54C, 58C"));
    assert!(md.contains("3480-3720 RPM"));
    assert!(md.contains("disabled / off"));
    // Plain ASCII dash only (no en-dash) and no duplicate "Unknown (0x100)" Product Name row
    assert!(!md.contains('\u{2013}'));
    assert!(!md.contains("Unknown (0x100)"));
    assert_eq!(md.matches("| Product Name |").count(), 1);
}

#[test]
fn test_probe_scrubs_service_tags_serials_ips_macs_emails_and_credentials() {
    let mut srv = make_server();
    srv.name = "dc1-prod-node".to_string();
    srv.idrac_host = "198.51.100.44".to_string();
    srv.idrac_username = "ops_ipmi_admin".to_string();
    srv.idrac_password = SecretString::new("top-secret-pw-99");

    // Inject sensitive values even into allowlisted fields and SDR rows to verify defense in depth.
    let hostile_fru = format!(
        "{SAMPLE_FRU_PRINT}\
 Product Name          : PowerEdge R730xd (198.51.100.44 00:11:22:33:44:55 ops_ipmi_admin top-secret-pw-99)\n"
    );
    let hostile_sdr = "\
Banner: connected to 198.51.100.44 as ops_ipmi_admin
Temp dc1-prod-node | 0Eh | ok  |  3.1 | 54 degrees C
";

    let mock = MockIpmi::from_outputs(&[
        SAMPLE_MC_INFO,
        &hostile_fru,
        hostile_sdr,
        SAMPLE_FAN_SDR,
        " 16 05 00 00 00 05 00 00 00 00\n",
    ]);

    let report = run_probe(&mock, &srv, 20);
    let md = report.to_markdown("Host #1");

    for forbidden in [
        "7X9Z1A2",
        "CN0ABC123456789",
        "CHASSIS-SER-9999",
        "CORP-ASSET-42",
        "44454c4c-5300-1039-805a-b7c04f314132",
        "owner@example.com",
        "203.0.113.55",
        "aa:bb:cc:dd:ee:ff",
        "198.51.100.44",
        "00:11:22:33:44:55",
        "ops_ipmi_admin",
        "top-secret-pw-99",
        "dc1-prod-node",
        "Banner:",
        "Mon Jan 01",
    ] {
        assert!(
            !md.contains(forbidden),
            "scrubbed report must not contain '{forbidden}'\n---\n{md}"
        );
    }

    // Verify secondary scrubber handles IPv6 and hyphenated MACs too
    let scrubbed = scrub_text(
        "host fe80::1234:abcd mac aa-bb-cc-dd-ee-ff mail admin@example.org",
        &[],
    );
    assert!(scrubbed.contains("[REDACTED-IP]"));
    assert!(scrubbed.contains("[REDACTED-MAC]"));
    assert!(scrubbed.contains("[REDACTED-EMAIL]"));
    assert!(!scrubbed.contains("fe80::1234:abcd"));
    assert!(!scrubbed.contains("aa-bb-cc-dd-ee-ff"));
    assert!(!scrubbed.contains("admin@example.org"));
}

#[test]
fn test_probe_sanitizes_command_errors_without_leaking_stderr_or_ip() {
    let mut srv = make_server();
    srv.idrac_host = "198.51.100.99".to_string();
    srv.idrac_username = "ops_admin".to_string();

    let mock = MockIpmi::from_results(vec![
        Err("ipmitool failed rc=1 stderr=Error: Unable to establish IPMI v2 / RMCP+ session to 198.51.100.99 for user ops_admin"),
        Err("ipmitool timed out after 20s cmd=ipmitool -I lanplus -H 198.51.100.99 -U ops_admin -E fru print 0"),
        Ok(POWERED_OFF_TEMP_SDR),
        Ok(""),
        Err("ipmitool failed rc=1 stderr=Unable to send RAW command (rsp=0xc1)"),
    ]);

    let report = run_probe(&mock, &srv, 20);
    assert!(report.has_any_data());
    let md = report.to_markdown("Host #1");

    assert!(md.contains("command failed (rc=1)"));
    assert!(md.contains("timed out"));
    assert!(md.contains("controller would skip host as powered off"));
    assert!(md.contains("No Reading"));
    assert!(!md.contains("198.51.100.99"));
    assert!(!md.contains("ops_admin"));
    assert!(!md.contains("RMCP+ session"));
}

#[test]
fn test_probe_pcie_response_parser() {
    assert!(
        parse_pcie_response_status(" 16 05 00 00 00 05 00 01 00 00 ").starts_with("disabled / off")
    );
    assert!(
        parse_pcie_response_status("16 05 00 00 00 05 00 00 00 00").starts_with("enabled / active")
    );
    assert_eq!(parse_pcie_response_status("aa bb cc"), "raw: aa bb cc");
    assert_eq!(parse_pcie_response_status(""), "unrecognized response");
}

#[test]
fn test_debug_logger_rotation_enforces_size_and_max_files() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("events.jsonl");

    // Tiny 220-byte limit forces rotation across several writes with max 2 backups.
    let mut logger = DebugLogger::with_options(
        Some(log_file.to_string_lossy().to_string()),
        220,
        2,
        DebugLogMode::All,
    );

    let srv = make_server();
    let mut state = initial_state(&srv);
    for tick in 0..8 {
        let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
        state = control_server(
            &mock,
            &srv,
            &state,
            20,
            &mut logger,
            1000.0 + (tick as f64) * 30.0,
        )
        .unwrap();
    }

    assert!(log_file.is_file());
    assert!(rotated_log_path(&log_file, 1).is_file());
    assert!(rotated_log_path(&log_file, 2).is_file());
    assert!(!rotated_log_path(&log_file, 3).exists());

    // Every rotated file must contain valid JSONL lines
    for p in [
        log_file.clone(),
        rotated_log_path(&log_file, 1),
        rotated_log_path(&log_file, 2),
    ] {
        let text = fs::read_to_string(&p).unwrap();
        assert!(!text.trim().is_empty());
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["server"], "test-server");
        }
    }
}

#[test]
fn test_debug_logger_changes_mode_suppresses_steady_holds() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("changes.jsonl");

    let mut srv = make_server();
    srv.reassert_static_every_loops = 10;

    let mut logger = DebugLogger::with_options(
        Some(log_file.to_string_lossy().to_string()),
        10 * 1024 * 1024,
        3,
        DebugLogMode::Changes,
    );

    let cool_sdr =
        "Inlet Temp | 04h | ok | 7.1 | 23 degrees C\nTemp | 0Eh | ok | 3.1 | 40 degrees C\n";
    let hot_sdr =
        "Inlet Temp | 04h | ok | 7.1 | 24 degrees C\nTemp | 0Eh | ok | 3.1 | 60 degrees C\n";

    // Tick 1: startup-init -> logged
    let m1 = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR, "", ""]);
    let st = control_server(&m1, &srv, &initial_state(&srv), 20, &mut logger, 100.0).unwrap();

    // Tick 2: steady hold band -> suppressed
    let m2 = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR]);
    let st = control_server(&m2, &srv, &st, 20, &mut logger, 130.0).unwrap();

    // Tick 3: steady hold band -> suppressed
    let m3 = MockIpmi::from_outputs(&[cool_sdr, SAMPLE_FAN_SDR]);
    let st = control_server(&m3, &srv, &st, 20, &mut logger, 160.0).unwrap();

    // Tick 4: band up -> logged
    let m4 = MockIpmi::from_outputs(&[hot_sdr, SAMPLE_FAN_SDR, "", ""]);
    let _st = control_server(&m4, &srv, &st, 20, &mut logger, 190.0).unwrap();

    // Error event -> logged
    logger.write_error_event(
        &srv.name,
        "ipmitool timed out after 20s cmd=ipmitool -H 198.51.100.55 -U root -E sdr",
    );

    let text = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["reason"], "startup-init");
    assert_eq!(lines[1]["reason"], "band up");
    assert_eq!(lines[2]["mode"], "error");
    assert_eq!(lines[2]["error"], "timed out");
    // Ensure IP never leaked into error event
    assert!(!text.contains("198.51.100.55"));
}

#[test]
fn test_telemetry_includes_inlet_and_exhaust_temps() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("ambient.jsonl");
    let mut logger = DebugLogger::new(Some(log_file.to_string_lossy().to_string()));

    let srv = make_server();
    let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    control_server(&mock, &srv, &initial_state(&srv), 20, &mut logger, 100.0).unwrap();

    let text = fs::read_to_string(&log_file).unwrap();
    let rec: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(rec["temp_c"], 58);
    assert_eq!(rec["inlet_temp_c"], 23);
    assert_eq!(rec["exhaust_temp_c"], 31);
}

#[test]
fn test_summarize_log_reads_rotated_files_scrubs_names_and_flags_hunting() {
    let tmp = TempDir::new().unwrap();
    let base_log = tmp.path().join("controller.jsonl");
    let backup_log = rotated_log_path(&base_log, 1);

    let private_name = "prod-dc1-node.internal";

    // Older rotated file (.1) with 4 rapid band transitions over 15 min
    let older_lines = [
        json!({"ts":"2026-12-13 10:00:00","server":private_name,"mode":"static","reason":"startup-init","temp_c":52,"inlet_temp_c":22,"exhaust_temp_c":30,"fan_pct":10,"band_index":0,"max_fan_rpm":3200}),
        json!({"ts":"2026-12-13 10:05:00","server":private_name,"mode":"static","reason":"band up","temp_c":58,"inlet_temp_c":23,"exhaust_temp_c":32,"fan_pct":15,"band_index":1,"max_fan_rpm":4100}),
        json!({"ts":"2026-12-13 10:10:00","server":private_name,"mode":"static","reason":"band down","temp_c":52,"inlet_temp_c":23,"exhaust_temp_c":31,"fan_pct":10,"band_index":0,"max_fan_rpm":3250}),
        json!({"ts":"2026-12-13 10:15:00","server":private_name,"mode":"static","reason":"band up","temp_c":59,"inlet_temp_c":24,"exhaust_temp_c":33,"fan_pct":15,"band_index":1,"max_fan_rpm":4200}),
    ];
    fs::write(
        &backup_log,
        older_lines
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    // Current file with hold-down, RPM guard, emergency, skip, error, and a malformed line
    let current_lines = [
        json!({"ts":"2026-12-13 10:20:00","server":private_name,"mode":"static","reason":"hold down","temp_c":54,"inlet_temp_c":23,"exhaust_temp_c":31,"fan_pct":15,"band_index":1,"max_fan_rpm":4150}).to_string(),
        json!({"ts":"2026-12-13 10:25:00","server":private_name,"mode":"static","reason":"hold band-rpm-guard-reassert","temp_c":56,"inlet_temp_c":23,"exhaust_temp_c":32,"fan_pct":15,"band_index":1,"max_fan_rpm":9500}).to_string(),
        json!({"ts":"2026-12-13 10:30:00","server":private_name,"mode":"static","reason":"emergency-static-hold","temp_c":74,"inlet_temp_c":25,"exhaust_temp_c":36,"fan_pct":25,"band_index":2,"max_fan_rpm":6800}).to_string(),
        json!({"ts":"2026-12-13 10:35:00","server":private_name,"mode":"skip","reason":"no-cpu-sensors","inlet_temp_c":21,"exhaust_temp_c":24,"max_fan_rpm":2400}).to_string(),
        json!({"ts":"2026-12-13 10:40:00","server":private_name,"mode":"error","reason":"ipmi-error","error":"ipmitool timed out after 20s to 198.51.100.77"}).to_string(),
        "not-valid-json".to_string(),
    ];
    fs::write(&base_log, current_lines.join("\n") + "\n").unwrap();

    let mut cfg_srv = make_server();
    cfg_srv.name = private_name.to_string();
    cfg_srv.idrac_host = "198.51.100.77".to_string();
    cfg_srv.idrac_password = SecretString::new("my-live-secret");

    let summary = summarize_log_path(&base_log).unwrap();
    assert_eq!(summary.files_read, 2);
    assert_eq!(summary.parsed_events, 9);
    assert_eq!(summary.malformed_lines, 1);
    assert_eq!(summary.host_count(), 1);

    let md = summary.to_markdown(Some(&[cfg_srv]));
    assert!(md.contains("#### Host #1"));
    assert!(md.contains("40m"));
    assert!(md.contains("`7 active`, `1 skipped`, `1 errors`"));
    assert!(md.contains("21C-25C"));
    assert!(md.contains("24C-36C"));
    assert!(!md.contains('\u{2013}'));
    assert!(md.contains("rpm_guard=9000 RPM"));
    assert!(!md.contains("Some("));
    assert!(md.contains("1 hold-down saves"));
    assert!(md.contains("1 emergency"));
    assert!(md.contains("1 RPM-guard reasserts"));
    assert!(md.contains("timed out: 1"));
    assert!(md.contains("Sanitized curve profile"));
    assert!(md.contains("0C->10%, 55C->15%, 65C->25%"));

    // Privacy assertions: zero leaks of private server name, IP, or password
    for secret in [private_name, "198.51.100.77", "my-live-secret"] {
        assert!(!md.contains(secret), "summary leaked '{secret}':\n{md}");
    }
}

#[test]
fn test_config_debug_log_options_and_metadata_only_loader() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("config")
        .join("servers.example.json");
    // Metadata-only load succeeds without setting any password env vars
    let (ctrl, servers) = load_config_metadata_only(&example_path).unwrap();
    assert_eq!(ctrl.debug_log_max_mb, 10);
    assert_eq!(ctrl.debug_log_max_files, 3);
    assert_eq!(ctrl.debug_log_mode, DebugLogMode::All);
    assert_eq!(servers.len(), 3);

    // Invalid debug_log_mode fails clearly
    let tmp = TempDir::new().unwrap();
    let bad_cfg = tmp.path().join("bad.json");
    fs::write(
        &bad_cfg,
        json!({
            "debug_log_mode": "verbose",
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&bad_cfg, |_| None).unwrap_err();
    assert!(err.contains("debug_log_mode"));
}

fn make_controller_config() -> ControllerConfig {
    ControllerConfig {
        web_ui_bind: "127.0.0.1:0".to_string(),
        config_watch_seconds: 0,
        ..ControllerConfig::default()
    }
}

#[test]
fn test_web_ui_routes_are_read_only_and_never_expose_secrets() {
    let mut srv = make_server();
    srv.name = "rack-node-01".to_string();
    srv.idrac_host = "198.51.100.88".to_string();
    srv.idrac_username = "secret_bmc_user".to_string();
    srv.idrac_password = SecretString::new("ultra-secret-pw");

    let ctrl = make_controller_config();
    let mut telemetry = TelemetryState::new(&ctrl, &[srv.clone()], 900.0, false);

    let mock_tick = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (_next, snap) = control_server_with_snapshot(
        &mock_tick,
        &srv,
        &initial_state(&srv),
        20,
        &mut logger,
        1000.0,
    )
    .unwrap();
    telemetry.record_tick(&srv.name, snap, 1000.0);

    let ctx = WebContext::read_only(
        Arc::new(RwLock::new(telemetry)),
        Arc::new(vec![srv]),
        20,
        false,
    );
    let noop_runner = MockIpmi::from_outputs(&[]);

    // Root HTML serves dark-mode-by-default UI with light mode toggle & GitHub modal
    let root = route_request("GET", "/", &ctx, &noop_runner);
    assert_eq!(root.status_code, 200);
    let html = String::from_utf8(root.body).unwrap();
    assert!(html.contains("data-theme=\"dark\""));
    assert!(html.contains("id=\"btn-animations\""));
    assert!(html.contains("dmfc-animations"));
    assert!(html.contains("Light Mode"));
    assert!(html.contains("id=\"btn-contribute\""));
    assert!(html.contains("Diagnostics"));

    // Strictly read-only: POST must be rejected with 405
    let post = route_request("POST", "/api/status", &ctx, &noop_runner);
    assert_eq!(post.status_code, 405);

    // /api/status includes fans & temps but NEVER exposes idrac_host, username, or password
    let status = route_request("GET", "/api/status", &ctx, &noop_runner);
    assert_eq!(status.status_code, 200);
    let status_text = String::from_utf8(status.body).unwrap();
    for secret in ["198.51.100.88", "secret_bmc_user", "ultra-secret-pw"] {
        assert!(
            !status_text.contains(secret),
            "/api/status must not expose '{secret}'"
        );
    }
    let parsed: serde_json::Value = serde_json::from_str(&status_text).unwrap();
    assert_eq!(parsed["servers"][0]["fans"].as_array().unwrap().len(), 3);
    assert_eq!(parsed["servers"][0]["cpu_temp_c"], 58);
    assert_eq!(parsed["servers"][0]["inlet_temp_c"], 23);

    // /api/history works for valid index and returns 404 for out-of-range
    let hist_ok = route_request(
        "GET",
        "/api/history?server=0&minutes=60",
        &ctx,
        &noop_runner,
    );
    assert_eq!(hist_ok.status_code, 200);
    let hist_404 = route_request(
        "GET",
        "/api/history?server=99&minutes=60",
        &ctx,
        &noop_runner,
    );
    assert_eq!(hist_404.status_code, 404);

    // /api/events returns timeline
    let events = route_request("GET", "/api/events", &ctx, &noop_runner);
    assert_eq!(events.status_code, 200);
}

#[test]
fn test_web_ui_probe_and_summary_endpoints_return_scrubbed_markdown() {
    let mut srv = make_server();
    srv.name = "private-prod-server".to_string();
    srv.idrac_host = "198.51.100.77".to_string();
    srv.idrac_password = SecretString::new("super-secret-pass");

    let ctrl = make_controller_config();
    let mut telemetry = TelemetryState::new(&ctrl, &[srv.clone()], 900.0, false);
    let mock_tick = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (_next, snap) = control_server_with_snapshot(
        &mock_tick,
        &srv,
        &initial_state(&srv),
        20,
        &mut logger,
        1000.0,
    )
    .unwrap();
    telemetry.record_tick(&srv.name, snap, 1000.0);

    let ctx = WebContext::read_only(
        Arc::new(RwLock::new(telemetry)),
        Arc::new(vec![srv]),
        20,
        false,
    );

    let probe_mock = MockIpmi::from_outputs(&[
        SAMPLE_MC_INFO,
        SAMPLE_FRU_PRINT,
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        " 16 05 00 00 00 05 00 01 00 00\n",
    ]);
    let probe_resp = route_request("GET", "/api/probe/0", &ctx, &probe_mock);
    assert_eq!(probe_resp.status_code, 200);
    let probe_json: serde_json::Value = serde_json::from_slice(&probe_resp.body).unwrap();
    assert_eq!(probe_json["model"], "PowerEdge R730xd");
    assert_eq!(probe_json["idrac"], "iDRAC firmware 2.86");
    let probe_md = probe_json["markdown"].as_str().unwrap();
    for forbidden in [
        "7X9Z1A2",
        "198.51.100.77",
        "super-secret-pass",
        "private-prod-server",
    ] {
        assert!(!probe_md.contains(forbidden));
    }

    let summary_resp = route_request("GET", "/api/summary", &ctx, &probe_mock);
    assert_eq!(summary_resp.status_code, 200);
    let summary_json: serde_json::Value = serde_json::from_slice(&summary_resp.body).unwrap();
    let summary_md = summary_json["markdown"].as_str().unwrap();
    assert!(summary_md.contains("#### Host #1"));
    assert!(!summary_md.contains("private-prod-server"));
    assert!(!summary_md.contains("super-secret-pass"));
}

#[test]
fn test_web_ui_live_tcp_server_serves_and_stops_cleanly() {
    let (_ctrl, servers, state) = build_demo_fixture();
    let ctx = Arc::new(WebContext::read_only(
        Arc::new(RwLock::new(state)),
        Arc::new(servers),
        20,
        true,
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_web_server("127.0.0.1:0", ctx, Arc::clone(&stop)).unwrap();

    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();

    assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(raw.contains("X-Frame-Options: SAMEORIGIN"));
    assert!(raw.contains("X-Content-Type-Options: nosniff"));
    assert!(raw.contains("\"status\":\"ok\""));

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[test]
fn test_config_web_ui_defaults_and_disable_toggle() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");
    fs::write(
        &cfg_path,
        json!({
            "web_ui_enabled": false,
            "web_ui_bind": "127.0.0.1:9090",
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();

    let (ctrl, _) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert!(!ctrl.web_ui_enabled);
    assert_eq!(ctrl.web_ui_bind, "127.0.0.1:9090");

    // Default when omitted in existing v1.x configs: enabled on 0.0.0.0:8080
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("config")
        .join("servers.example.json");
    let (default_ctrl, _) = load_config_metadata_only(&example_path).unwrap();
    assert!(default_ctrl.web_ui_enabled);
    assert_eq!(default_ctrl.web_ui_bind, "0.0.0.0:8080");
}

#[test]
fn test_demo_fixture_populates_servers_fans_history_and_warnings() {
    let (_ctrl, servers, state) = build_demo_fixture();
    assert_eq!(servers.len(), 4);
    assert!(!servers[0].monitor_only);
    assert!(servers[2].monitor_only);
    assert_eq!(state.servers[0].fans.len(), 6);
    assert_eq!(state.servers[1].fans.len(), 6);
    assert_eq!(state.servers[2].fans.len(), 6);
    assert_eq!(state.servers[2].mode, "monitor-only");
    assert!(state.servers[0].history.len() >= 120);
    assert!(state.servers[2].history.len() >= 120);
    assert!(!state.servers[1].warnings.is_empty());
}

#[test]
fn test_probe_disambiguates_non_unknown_bmc_product_name() {
    let srv = make_server();
    let mc_named = "\
Firmware Revision : 2.86
Product Name      : iDRAC8 Enterprise
";
    let mock = MockIpmi::from_outputs(&[
        mc_named,
        SAMPLE_FRU_PRINT,
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        " 16 05 00 00 00 05 00 01 00 00\n",
    ]);

    let md = run_probe(&mock, &srv, 20).to_markdown("Host #1");
    assert!(md.contains("| Product Name | `PowerEdge R730xd` |"));
    assert!(md.contains("| BMC Product Name | `iDRAC8 Enterprise` |"));
}

#[test]
fn test_summarize_log_handles_rfc3339_tz_change_and_none_rpm_guard() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("tz_shift.jsonl");

    // 18:00:00+00:00 (UTC) and 13:30:00-05:00 (EST) are exactly 30 minutes apart!
    let lines = [
        json!({"ts":"2026-12-13T18:00:00+00:00","server":"s1","mode":"static","reason":"startup-init","temp_c":50,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        json!({"ts":"2026-12-13T13:30:00-05:00","server":"s1","mode":"static","reason":"hold band","temp_c":52,"fan_pct":10,"band_index":0,"max_fan_rpm":3100}).to_string(),
    ];
    fs::write(&log_file, lines.join("\n") + "\n").unwrap();

    let mut srv = make_server();
    srv.name = "s1".to_string();
    srv.max_fan_rpm_guard = None;

    let md = summarize_log_path(&log_file)
        .unwrap()
        .to_markdown(Some(&[srv]));
    assert!(
        md.contains("`30m`"),
        "expected exact 30m span across UTC->EST TZ switch:\n{md}"
    );
    assert!(md.contains("rpm_guard=none"));
    assert!(!md.contains("rpm_guard=None"));
}

#[test]
fn test_shutdown_safety_preserves_active_fan_pct_when_omitted() {
    // Warm host with force_static_mode: true and shutdown_fan_pct: None preserves active fan_pct (35%)
    // instead of dropping to fan_curve[0] (10%).
    let mut warm_host = make_server();
    warm_host.name = "warm-node".to_string();
    warm_host.force_static_mode = true;
    warm_host.shutdown_fan_pct = None;

    let mut uninit_host = make_server();
    uninit_host.name = "cold-node".to_string();
    uninit_host.force_static_mode = true;
    uninit_host.shutdown_fan_pct = None;

    let mut explicit_host = make_server();
    explicit_host.name = "explicit-node".to_string();
    explicit_host.force_static_mode = true;
    explicit_host.shutdown_fan_pct = Some(30);

    let mut states = HashMap::new();
    states.insert(
        "warm-node".to_string(),
        ServerState {
            mode: ControlMode::Static,
            band_index: 2,
            fan_pct: 35,
            initialized: true,
            ..ServerState::default()
        },
    );
    // cold-node has initialized=false, so it falls back to fan_curve[0] (10%).
    states.insert("cold-node".to_string(), initial_state(&uninit_host));
    states.insert(
        "explicit-node".to_string(),
        ServerState {
            mode: ControlMode::Static,
            band_index: 2,
            fan_pct: 45,
            initialized: true,
            ..ServerState::default()
        },
    );

    let mock = MockIpmi::from_outputs(&["", "", "", "", "", ""]);
    apply_shutdown_safety_with_states(
        &mock,
        &[warm_host, uninit_host, explicit_host],
        Some(&states),
        20,
    );

    let args = mock.recorded_args();
    assert_eq!(args.len(), 6);
    // warm-node: 35% = 0x23
    assert_eq!(args[1], vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x23"]);
    // cold-node: 10% = 0x0a
    assert_eq!(args[3], vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x0a"]);
    // explicit-node: explicit 30% = 0x1e overrides active 45%
    assert_eq!(args[5], vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x1e"]);
}

#[test]
fn test_apply_shutdown_safety_parallel_covers_all_hosts() {
    let mut s1 = make_server();
    s1.name = "node-a".to_string();
    s1.force_static_mode = true;
    s1.shutdown_fan_pct = None;

    let mut s2 = make_server();
    s2.name = "node-b".to_string();
    s2.force_static_mode = false;

    let mut states = HashMap::new();
    states.insert(
        "node-a".to_string(),
        ServerState {
            fan_pct: 28,
            initialized: true,
            ..ServerState::default()
        },
    );

    let mock = MockIpmi::from_outputs(&["", "", ""]);
    apply_shutdown_safety_parallel(&mock, &[s1, s2], &states, 20);

    let calls = mock.calls.lock().unwrap();
    // node-a gets 2 static commands (0x01 0x00 + 0x02 0xff 0x1c); node-b gets 1 dynamic command (0x01 0x01)
    assert_eq!(calls.len(), 3);
    assert!(
        calls
            .iter()
            .any(|(name, args, _)| name == "node-a"
                && args.last().map(String::as_str) == Some("0x1c"))
    );
    assert!(
        calls
            .iter()
            .any(|(name, args, _)| name == "node-b"
                && args.last().map(String::as_str) == Some("0x01"))
    );
}

#[test]
fn test_gradual_step_down_respects_max_step_down_bands() {
    let mut srv = make_server();
    srv.hysteresis_down_c = 2;
    srv.min_step_hold_seconds = 60;
    srv.max_step_down_bands = Some(1);
    srv.fan_curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 10,
        },
        FanBand {
            temp_gte_c: 55,
            fan_pct: 15,
        },
        FanBand {
            temp_gte_c: 62,
            fan_pct: 22,
        },
        FanBand {
            temp_gte_c: 68,
            fan_pct: 32,
        },
    ];

    // Step-up from Band 0 to Band 3 is STILL immediate (never throttled by max_step_down_bands).
    let state_b0 = ServerState {
        band_index: 0,
        fan_pct: 10,
        last_change_epoch: 100.0,
        initialized: true,
        ..ServerState::default()
    };
    assert_eq!(
        maybe_change_band(&srv, &state_b0, 70, 105.0),
        (3, "band up")
    );

    // Step-down from Band 3 when CPU drops to 40C (Band 0 desired) caps at Band 2 (3 - 1 = 2).
    let state_b3 = ServerState {
        band_index: 3,
        fan_pct: 32,
        last_change_epoch: 100.0,
        initialized: true,
        ..ServerState::default()
    };
    assert_eq!(
        maybe_change_band(&srv, &state_b3, 40, 200.0),
        (2, "band down")
    );

    // Next dwell interval: Band 2 -> Band 1.
    let state_b2 = ServerState {
        band_index: 2,
        fan_pct: 22,
        last_change_epoch: 200.0,
        initialized: true,
        ..ServerState::default()
    };
    assert_eq!(
        maybe_change_band(&srv, &state_b2, 40, 300.0),
        (1, "band down")
    );
}

#[test]
fn test_monotonic_ramp_does_not_trigger_hunting_or_damping() {
    let mut srv = make_server();
    srv.hysteresis_down_c = 2;
    srv.min_step_hold_seconds = 60;
    srv.auto_damp_hunting = true;

    let mut state = initial_state(&srv);
    let mut logger = DebugLogger::new(None);
    let mut telemetry =
        TelemetryState::new(&make_controller_config(), &[srv.clone()], 1000.0, false);

    // Startup at Band 0 (45C), then ramp up 0 -> 1 -> 2, then cool smoothly 2 -> 1 -> 0.
    // That is only 1 direction reversal (up -> down at peak), NOT hunting.
    let script = [
        (45, 1000.0, true), // startup-init -> B0
        (58, 1030.0, true), // up -> B1
        (67, 1060.0, true), // up -> B2
        (60, 1200.0, true), // down -> B1 (1 reversal)
        (45, 1400.0, true), // down -> B0 (same direction, still 1 reversal)
    ];

    for (temp, now, writes_static) in script {
        let sdr = format!("Temp | 0Eh | ok | 3.1 | {temp} degrees C\n");
        let mock = if writes_static {
            MockIpmi::from_outputs(&[&sdr, SAMPLE_FAN_SDR, "", ""])
        } else {
            MockIpmi::from_outputs(&[&sdr, SAMPLE_FAN_SDR])
        };
        let (next, snap) =
            control_server_with_snapshot(&mock, &srv, &state, 20, &mut logger, now).unwrap();
        state = next;
        telemetry.record_tick(&srv.name, snap, now);
    }

    assert_eq!(state.adaptive_damping_level, 0);
    assert_eq!(state.recent_reversals.len(), 1);
    assert!(
        telemetry.servers[0].warnings.is_empty(),
        "monotonic ramp should not trigger hunting warning: {:?}",
        telemetry.servers[0].warnings
    );
}

#[test]
fn test_adaptive_anti_hunting_activates_keeps_step_up_immediate_and_decays() {
    let mut srv = make_server();
    srv.hysteresis_down_c = 2;
    srv.min_step_hold_seconds = 60;
    srv.auto_damp_hunting = true;

    let mut state = initial_state(&srv);
    let mut logger = DebugLogger::new(None);

    // Startup at Band 0 (45C)
    let mut run_step = |temp: i32, now: f64, s: &ServerState| {
        let sdr = format!("Temp | 0Eh | ok | 3.1 | {temp} degrees C\n");
        let mock = MockIpmi::from_outputs(&[&sdr, SAMPLE_FAN_SDR, "", ""]);
        control_server_with_snapshot(&mock, &srv, s, 20, &mut logger, now).unwrap()
    };

    let (next, _) = run_step(45, 1000.0, &state);
    state = next;
    // B0 -> B1 (up)
    let (next, _) = run_step(56, 1030.0, &state);
    state = next;
    // B1 -> B0 (down -> reversal #1)
    let (next, _) = run_step(52, 1100.0, &state);
    state = next;
    // B0 -> B1 (up -> reversal #2)
    let (next, _) = run_step(56, 1130.0, &state);
    state = next;
    // B1 -> B0 (down -> reversal #3 => Level 1 adaptive damping activates!)
    let (next, snap_l1) = run_step(52, 1200.0, &state);
    state = next;
    assert_eq!(state.adaptive_damping_level, 1);
    assert_eq!(snap_l1.effective_hysteresis_c, 3); // 2 + 1
    assert_eq!(snap_l1.effective_dwell_seconds, 120); // 60 * 2

    // Step-UP is STILL immediate even under Level 1 damping!
    let (next, snap_up) = run_step(56, 1210.0, &state);
    state = next;
    assert_eq!(state.band_index, 1);
    assert_eq!(snap_up.reason, "band up");

    // Step-DOWN at 53C (which passed baseline 55-2=53C) is now HELD under L1 (55-3=52C)!
    assert_eq!(
        maybe_change_band(&srv, &state, 53, 1500.0),
        (1, "hold down")
    );
    // Step-DOWN at 52C after only 80s (which passed baseline 60s) is HELD under L1 (120s)!
    assert_eq!(
        maybe_change_band(&srv, &state, 52, 1290.0),
        (1, "hold down")
    );

    // Push one more reversal (#5) to hit Level 2 damping (+2C, 3x dwell).
    let (next, _) = run_step(51, 1400.0, &state);
    state = next;
    assert_eq!(state.adaptive_damping_level, 2);
    assert_eq!(effective_damping(&srv, 2), (4, 180));

    // Verify concrete suggestion for Band 0 (0C floor) does NOT suggest a bogus 27C band,
    // while Band 1 (55C) <-> Band 2 (65C) DOES suggest midpoint {"temp_gte_c": 60, "fan_pct": 20}.
    let suggestion = build_hunting_suggestion(&srv, &state.recent_reversals).unwrap();
    assert!(
        suggestion.contains("hysteresis_down_c"),
        "expected hysteresis recommendation: {suggestion}"
    );
    assert!(
        suggestion.contains("min_step_hold_seconds"),
        "expected dwell recommendation: {suggestion}"
    );
    assert!(
        !suggestion.contains("intermediate band"),
        "should not suggest midpoint against 0C catch-all band: {suggestion}"
    );
    let mut mid_reversals = VecDeque::new();
    mid_reversals.push_back((100.0, 1, 2));
    mid_reversals.push_back((200.0, 1, 2));
    mid_reversals.push_back((300.0, 1, 2));
    let mid_suggestion = build_hunting_suggestion(&srv, &mid_reversals).unwrap();
    assert!(
        mid_suggestion.contains("{\"temp_gte_c\": 60, \"fan_pct\": 20}"),
        "expected midpoint band between 55C->15% and 65C->25%: {mid_suggestion}"
    );

    // After > 60 minutes of calm (> 3600s later), reversals expire and damping decays back to L0.
    let (next, snap_calm) = run_step(45, 5200.0, &state);
    state = next;
    assert_eq!(state.adaptive_damping_level, 0);
    assert_eq!(snap_calm.effective_hysteresis_c, 2);
    assert_eq!(snap_calm.effective_dwell_seconds, 60);
}

#[test]
fn test_adaptive_anti_hunting_can_be_disabled() {
    let mut srv = make_server();
    srv.hysteresis_down_c = 2;
    srv.min_step_hold_seconds = 60;
    srv.auto_damp_hunting = false;

    let mut state = initial_state(&srv);
    let mut logger = DebugLogger::new(None);
    let mut run_step = |temp: i32, now: f64, s: &ServerState| {
        let sdr = format!("Temp | 0Eh | ok | 3.1 | {temp} degrees C\n");
        let mock = MockIpmi::from_outputs(&[&sdr, SAMPLE_FAN_SDR, "", ""]);
        control_server_with_snapshot(&mock, &srv, s, 20, &mut logger, now)
            .unwrap()
            .0
    };

    state = run_step(45, 1000.0, &state);
    state = run_step(56, 1030.0, &state);
    state = run_step(52, 1100.0, &state);
    state = run_step(56, 1130.0, &state);
    state = run_step(52, 1200.0, &state);
    assert_eq!(state.recent_reversals.len(), 3);
    assert_eq!(state.adaptive_damping_level, 0);
}

#[test]
fn test_config_parses_v14_fields_and_rejects_zero_max_step_down() {
    let tmp = TempDir::new().unwrap();

    // Valid config with max_step_down_bands: 1 and auto_damp_hunting: false
    let valid_path = tmp.path().join("valid.json");
    fs::write(
        &valid_path,
        json!({
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "max_step_down_bands": 1,
                "auto_damp_hunting": false,
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let (_ctrl, servers) = load_config_with_env(&valid_path, |_| None).unwrap();
    assert_eq!(servers[0].max_step_down_bands, Some(1));
    assert!(!servers[0].auto_damp_hunting);

    // Invalid config with max_step_down_bands: 0
    let invalid_path = tmp.path().join("invalid.json");
    fs::write(
        &invalid_path,
        json!({
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "max_step_down_bands": 0,
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&invalid_path, |_| None).unwrap_err();
    assert!(err.contains("max_step_down_bands"));
}

#[test]
fn test_prometheus_metrics_endpoint_is_valid_and_credential_free() {
    let mut srv = make_server();
    srv.name = "node-metrics".to_string();
    srv.idrac_host = "198.51.100.77".to_string();
    srv.idrac_username = "idrac-admin-secret".to_string();
    srv.idrac_password = SecretString::new("super-secret-pw-999");

    let ctrl = make_controller_config();
    let mut state = TelemetryState::new(&ctrl, &[srv.clone()], 1000.0, false);

    let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (_next, snap) =
        control_server_with_snapshot(&mock, &srv, &initial_state(&srv), 20, &mut logger, 1010.0)
            .unwrap();
    state.record_tick(&srv.name, snap, 1010.0);

    let ctx = WebContext::read_only(Arc::new(RwLock::new(state)), Arc::new(vec![srv]), 20, false);

    let noop = MockIpmi::from_outputs(&[]);
    let resp = route_request("GET", "/metrics", &ctx, &noop);
    assert_eq!(resp.status_code, 200);
    assert!(resp.content_type.starts_with("text/plain; version=0.0.4"));
    let body = String::from_utf8(resp.body).unwrap();

    // Expected core Prometheus gauges and counters
    assert!(body.contains("dmfc_up "));
    assert!(body.contains("dmfc_uptime_seconds "));
    assert!(body.contains("dmfc_server_cpu_temp_celsius{server=\"node-metrics\"} 58\n"));
    assert!(body.contains("dmfc_server_inlet_temp_celsius{server=\"node-metrics\"} 23\n"));
    assert!(body.contains("dmfc_server_exhaust_temp_celsius{server=\"node-metrics\"} 31\n"));
    assert!(body.contains("dmfc_server_fan_duty_percent{server=\"node-metrics\"} 15\n"));
    assert!(body.contains("dmfc_server_fan_rpm{server=\"node-metrics\",fan=\"Fan1\"} 3600\n"));
    assert!(body.contains("dmfc_server_adaptive_damping_level{server=\"node-metrics\"} 0\n"));
    assert!(body.contains("dmfc_server_ipmi_errors_total{server=\"node-metrics\"} 0\n"));

    // Strict credential & host privacy check
    assert!(!body.contains("198.51.100.77"));
    assert!(!body.contains("idrac-admin-secret"));
    assert!(!body.contains("super-secret-pw-999"));
}

#[test]
fn test_healthz_reports_200_active_and_503_stale() {
    let srv = make_server();
    let mut ctrl = make_controller_config();
    ctrl.loop_interval_seconds = 30;
    ctrl.command_timeout_seconds = 20;

    // 1. Freshly started (within startup grace): healthy (200)
    let state_fresh = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);
    assert!(state_fresh.liveness_check(1010.0).0);

    // 2. Active tick completed recently: healthy (200)
    let mut state_active = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);
    state_active.last_activity_epoch = 1500.0;
    assert!(state_active.liveness_check(1550.0).0);

    // 3. Stale beyond max(30*4, 20*2, 120) = 120s: unhealthy (503)
    let (healthy, details) = state_active.liveness_check(1700.0);
    assert!(!healthy);
    assert_eq!(details["stale_threshold_seconds"], 120);

    // Verify HTTP route returns 503 when TelemetryState is stale
    let stale_state = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1.0, false);
    let ctx = WebContext::read_only(
        Arc::new(RwLock::new(stale_state)),
        Arc::new(vec![srv]),
        20,
        false,
    );
    let noop = MockIpmi::from_outputs(&[]);
    let resp = route_request("GET", "/healthz", &ctx, &noop);
    assert_eq!(resp.status_code, 503);
    let body = String::from_utf8(resp.body).unwrap();
    assert!(body.contains("\"status\":\"stale\""));
}

#[test]
fn test_summarize_log_detects_reversals_and_emits_tuning_suggestion() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("hunt.jsonl");

    // 4 reversals between Band 0 and Band 1 within 15 minutes
    let lines = [
        json!({"ts":"2026-12-13T18:00:00+00:00","server":"s1","mode":"static","reason":"startup-init","temp_c":50,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        json!({"ts":"2026-12-13T18:02:00+00:00","server":"s1","mode":"static","reason":"band up","temp_c":56,"fan_pct":15,"band_index":1,"max_fan_rpm":3600}).to_string(),
        json!({"ts":"2026-12-13T18:04:00+00:00","server":"s1","mode":"static","reason":"band down","temp_c":52,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        json!({"ts":"2026-12-13T18:06:00+00:00","server":"s1","mode":"static","reason":"band up","temp_c":56,"fan_pct":15,"band_index":1,"max_fan_rpm":3600}).to_string(),
        json!({"ts":"2026-12-13T18:08:00+00:00","server":"s1","mode":"static","reason":"band down","temp_c":52,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        json!({"ts":"2026-12-13T18:10:00+00:00","server":"s1","mode":"static","reason":"band up","temp_c":56,"fan_pct":15,"band_index":1,"max_fan_rpm":3600}).to_string(),
    ];
    fs::write(&log_file, lines.join("\n") + "\n").unwrap();

    let mut srv = make_server();
    srv.name = "s1".to_string();

    let md = summarize_log_path(&log_file)
        .unwrap()
        .to_markdown(Some(&[srv]));
    assert!(
        md.contains("`4` reversals - possible band hunting"),
        "expected reversal counter in summary:\n{md}"
    );
    assert!(
        md.contains("**Tuning suggestion:**"),
        "expected concrete tuning hint in summary:\n{md}"
    );
}

#[test]
fn test_reboot_skip_forces_immediate_static_reinit_on_return() {
    let mut srv = make_server();
    srv.reassert_static_every_loops = 10;
    let mut logger = DebugLogger::new(None);

    // 1. Host is up and initialized in Band 1 (58C -> 15%).
    let active_state = ServerState {
        mode: ControlMode::Static,
        band_index: 1,
        fan_pct: 15,
        last_change_epoch: 1000.0,
        loops_since_reassert: 1,
        initialized: true,
        ..ServerState::default()
    };

    // 2. Host reboots / powers off (CPU sensors unavailable -> mode=skip).
    let mock_off = MockIpmi::from_outputs(&[POWERED_OFF_TEMP_SDR, "", "Chassis Power is off\n"]);
    let (after_skip, snap_skip) =
        control_server_with_snapshot(&mock_off, &srv, &active_state, 20, &mut logger, 1030.0)
            .unwrap();
    assert_eq!(snap_skip.mode, "skip");
    assert_eq!(snap_skip.reason, "host-powered-off");
    assert_eq!(snap_skip.idrac_reachable, Some(true));
    assert_eq!(snap_skip.chassis_power.as_deref(), Some("off"));
    assert!(
        !after_skip.initialized,
        "skip must clear initialized so post-reboot return re-asserts static mode immediately"
    );
    assert_eq!(after_skip.fan_pct, 15);
    assert_eq!(mock_off.recorded_args().len(), 3); // Read-only SDR + chassis power status, 0 raw fan writes
    assert_eq!(
        mock_off.recorded_args()[2],
        vec!["chassis", "power", "status"]
    );

    // 3. Host boots back up in the SAME band (58C -> Band 1).
    // Even though reassert_static_every_loops=10 and desired==current band, it MUST write static immediately!
    let mock_boot = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let (after_boot, snap_boot) =
        control_server_with_snapshot(&mock_boot, &srv, &after_skip, 20, &mut logger, 1090.0)
            .unwrap();
    assert!(after_boot.initialized);
    assert_eq!(snap_boot.reason, "startup-init");
    assert_eq!(snap_boot.band_index, 1);
    assert_eq!(snap_boot.fan_pct, 15);
    assert_eq!(mock_boot.recorded_args().len(), 4);
    assert_eq!(
        mock_boot.recorded_args()[2],
        vec!["raw", "0x30", "0x30", "0x01", "0x00"]
    );
    assert_eq!(
        mock_boot.recorded_args()[3],
        vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x0f"]
    );
}

#[test]
fn test_mark_state_for_reinit_preserves_fan_pct_and_clears_initialized() {
    let mut state = ServerState {
        mode: ControlMode::Static,
        band_index: 2,
        fan_pct: 32,
        last_change_epoch: 500.0,
        loops_since_reassert: 4,
        initialized: true,
        ..ServerState::default()
    };
    mark_state_for_reinit(&mut state);
    assert!(!state.initialized);
    assert_eq!(state.loops_since_reassert, 0);
    assert_eq!(state.fan_pct, 32);
    assert_eq!(state.band_index, 2);
}

#[test]
fn test_mqtt_config_parsing_env_secret_and_validation() {
    let tmp = TempDir::new().unwrap();

    // 1. Valid enabled MQTT block with password_env
    let valid_path = tmp.path().join("mqtt_ok.json");
    fs::write(
        &valid_path,
        json!({
            "mqtt": {
                "enabled": true,
                "host": "192.0.2.50",
                "port": 1883,
                "username": "ha_user",
                "password_env": "MQTT_PW_TEST",
                "discovery_prefix": "/homeassistant/",
                "topic_prefix": "/dmfc_test/"
            },
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let (ctrl, _) = load_config_with_env(&valid_path, |k| {
        if k == "MQTT_PW_TEST" {
            Some("mqtt-super-secret".to_string())
        } else {
            None
        }
    })
    .unwrap();
    let mqtt = ctrl.mqtt.expect("mqtt config should be present");
    assert!(mqtt.enabled);
    assert_eq!(mqtt.host, "192.0.2.50");
    assert_eq!(mqtt.port, 1883);
    assert_eq!(mqtt.discovery_prefix, "homeassistant");
    assert_eq!(mqtt.topic_prefix, "dmfc_test");
    assert_eq!(
        mqtt.password.as_ref().map(|p| p.expose()),
        Some("mqtt-super-secret")
    );
    // SecretString redaction in Debug output
    let dbg = format!("{mqtt:?}");
    assert!(!dbg.contains("mqtt-super-secret"));
    assert!(dbg.contains("[REDACTED]"));

    // Metadata-only loader works without MQTT_PW_TEST env var set
    let (meta_ctrl, _) = load_config_metadata_only(&valid_path).unwrap();
    assert!(meta_ctrl.mqtt.is_some());

    // 2. Rejects password without username
    let bad_auth = tmp.path().join("mqtt_bad_auth.json");
    fs::write(
        &bad_auth,
        json!({
            "mqtt": {
                "enabled": true,
                "host": "192.0.2.50",
                "password": "secret"
            },
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&bad_auth, |_| None).unwrap_err();
    assert!(err.contains("mqtt.username"));

    // 3. Rejects empty host when enabled
    let bad_host = tmp.path().join("mqtt_bad_host.json");
    fs::write(
        &bad_host,
        json!({
            "mqtt": { "enabled": true, "host": "   " },
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&bad_host, |_| None).unwrap_err();
    assert!(err.contains("mqtt.host"));
}

#[test]
fn test_mqtt_slugify_and_wire_encoding() {
    assert_eq!(slugify("Compute-1U 01"), "compute_1u_01");
    assert_eq!(slugify("Fan1A"), "fan1a");
    assert_eq!(slugify("___"), "unknown");

    // MQTT 3.1.1 Remaining Length boundaries
    let mut b1 = Vec::new();
    encode_remaining_length(127, &mut b1).unwrap();
    assert_eq!(b1, vec![0x7f]);

    let mut b2 = Vec::new();
    encode_remaining_length(128, &mut b2).unwrap();
    assert_eq!(b2, vec![0x80, 0x01]);

    let mut b3 = Vec::new();
    encode_remaining_length(16_384, &mut b3).unwrap();
    assert_eq!(b3, vec![0x80, 0x80, 0x01]);

    // CONNECT packet structure & CONNACK validation
    let pkt = build_connect_packet(
        "dmfc-test",
        60,
        "dell_fan_controller/status",
        "offline",
        Some("user"),
        Some("pass"),
    )
    .unwrap();
    assert_eq!(pkt[0], 0x10);
    assert!(pkt.windows(4).any(|w| w == b"MQTT"));

    assert!(parse_connack(&[0x20, 0x02, 0x00, 0x00]).is_ok());
    let err = parse_connack(&[0x20, 0x02, 0x00, 0x04]).unwrap_err();
    assert!(err.contains("bad username or password"));
}

#[test]
fn test_mqtt_discovery_payloads_are_valid_ha_schema_and_credential_free() {
    let mqtt_cfg = MqttConfig {
        enabled: true,
        host: "192.0.2.50".to_string(),
        port: 1883,
        username: Some("ha_user".to_string()),
        password: Some(SecretString::new("mqtt-secret-pw")),
        discovery_prefix: "homeassistant".to_string(),
        topic_prefix: "dell_fan_controller".to_string(),
        client_id: "dmfc-test".to_string(),
        publish_individual_fans: true,
        allow_control: false,
    };

    let msgs = build_server_discovery_messages(&mqtt_cfg, "compute-1u-01");
    assert_eq!(msgs.len(), 14);
    assert!(msgs
        .iter()
        .any(|(topic, _)| topic
            == "homeassistant/binary_sensor/dmfc_compute_1u_01/host_power/config"));

    for (topic, body) in &msgs {
        assert!(topic.starts_with("homeassistant/"));
        assert!(topic.ends_with("/config"));
        let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed["has_entity_name"], true);
        if topic.ends_with("/cpu_socket_skew/config") {
            assert!(
                parsed.get("device_class").is_none(),
                "cpu_socket_skew must not use temperature device_class (prevents wrong F conversion)"
            );
        }
        assert!(parsed["unique_id"]
            .as_str()
            .unwrap()
            .starts_with("dmfc_compute_1u_01_"));
        assert_eq!(
            parsed["state_topic"],
            server_state_topic(&mqtt_cfg, "compute-1u-01")
        );
        assert_eq!(parsed["availability_topic"], "dell_fan_controller/status");
        assert_eq!(parsed["device"]["identifiers"][0], "dmfc_compute_1u_01");
        assert!(!body.contains("mqtt-secret-pw"));
        assert!(!body.contains("ha_user"));
    }

    let (fan_topic, fan_body) = build_fan_discovery_message(&mqtt_cfg, "compute-1u-01", "Fan1A");
    assert_eq!(
        fan_topic,
        "homeassistant/sensor/dmfc_compute_1u_01/fan_fan1a/config"
    );
    let fan_json: serde_json::Value = serde_json::from_str(&fan_body).unwrap();
    assert_eq!(fan_json["has_entity_name"], true);
    assert_eq!(fan_json["unit_of_measurement"], "RPM");
    assert!(fan_json["value_template"]
        .as_str()
        .unwrap()
        .contains("value_json.fans.fan1a"));
    assert!(fan_json["value_template"]
        .as_str()
        .unwrap()
        .contains("value_json.fans is mapping"));
}

#[test]
fn test_mqtt_live_mock_broker_connect_discovery_state_and_clean_disconnect() {
    use std::net::TcpListener;
    use std::time::Duration;

    fn read_varint(stream: &mut TcpStream) -> Option<usize> {
        let mut mult: usize = 1;
        let mut val: usize = 0;
        for _ in 0..4 {
            let mut b = [0u8; 1];
            stream.read_exact(&mut b).ok()?;
            val += usize::from(b[0] & 0x7f) * mult;
            if b[0] & 0x80 == 0 {
                return Some(val);
            }
            mult *= 128;
        }
        None
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let broker_handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        // 1. Expect CONNECT
        let mut hdr = [0u8; 1];
        sock.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 0x10, "expected MQTT CONNECT");
        let rem = read_varint(&mut sock).unwrap();
        let mut connect_body = vec![0u8; rem];
        sock.read_exact(&mut connect_body).unwrap();
        // Reply CONNACK (accepted)
        sock.write_all(&[0x20, 0x02, 0x00, 0x00]).unwrap();

        // 2. Capture all PUBLISH packets until DISCONNECT
        let mut published: Vec<(String, String, bool)> = Vec::new();
        let mut saw_disconnect = false;
        while sock.read_exact(&mut hdr).is_ok() {
            let ptype = hdr[0] & 0xf0;
            let retain = (hdr[0] & 0x01) != 0;
            let Some(len) = read_varint(&mut sock) else {
                break;
            };
            let mut body = vec![0u8; len];
            if len > 0 && sock.read_exact(&mut body).is_err() {
                break;
            }
            match ptype {
                0x30 => {
                    let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let topic = String::from_utf8(body[2..2 + tlen].to_vec()).unwrap();
                    let payload = String::from_utf8(body[2 + tlen..].to_vec()).unwrap();
                    published.push((topic, payload, retain));
                }
                0xC0 => {
                    let _ = sock.write_all(&[0xD0, 0x00]); // PINGRESP
                }
                0xE0 => {
                    saw_disconnect = true;
                    break;
                }
                _ => {}
            }
        }
        (published, saw_disconnect)
    });

    let mut srv = make_server();
    srv.name = "compute-1u-01".to_string();
    srv.idrac_host = "198.51.100.77".to_string();
    srv.idrac_username = "secret_idrac_user".to_string();
    srv.idrac_password = SecretString::new("secret_idrac_pw");

    let mqtt_cfg = MqttConfig {
        enabled: true,
        host: "127.0.0.1".to_string(),
        port,
        username: Some("ha".to_string()),
        password: Some(SecretString::new("mqtt_pw")),
        discovery_prefix: "homeassistant".to_string(),
        topic_prefix: "dell_fan_controller".to_string(),
        client_id: "dmfc-integration-test".to_string(),
        publish_individual_fans: true,
        allow_control: false,
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (publisher, mqtt_handle) =
        spawn_mqtt_publisher(mqtt_cfg, vec![srv.clone()], Arc::clone(&stop));

    // Produce a real HostTickSnapshot via control_server_with_snapshot
    let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (_next, snap) =
        control_server_with_snapshot(&mock, &srv, &initial_state(&srv), 20, &mut logger, 1000.0)
            .unwrap();
    publisher.publish_tick(&srv.name, &snap, srv.emergency_threshold_c);

    // Give background thread time to connect, publish discovery + state, then stop cleanly
    std::thread::sleep(Duration::from_millis(350));
    stop.store(true, Ordering::SeqCst);
    mqtt_handle.join().unwrap();

    let (published, saw_disconnect) = broker_handle.join().unwrap();
    assert!(saw_disconnect, "expected clean MQTT DISCONNECT on shutdown");

    // Verify availability online -> offline (both retained)
    assert!(published
        .iter()
        .any(|(t, p, r)| t == "dell_fan_controller/status" && p == "online" && *r));
    assert!(published
        .iter()
        .any(|(t, p, r)| t == "dell_fan_controller/status" && p == "offline" && *r));

    // Verify base + dynamic fan discovery configs were published retained
    assert!(published
        .iter()
        .any(|(t, _, r)| { t == "homeassistant/sensor/dmfc_compute_1u_01/cpu_temp/config" && *r }));
    assert!(published.iter().any(|(t, _, r)| {
        t == "homeassistant/binary_sensor/dmfc_compute_1u_01/emergency/config" && *r
    }));
    assert!(published
        .iter()
        .any(|(t, _, r)| { t == "homeassistant/sensor/dmfc_compute_1u_01/fan_fan1/config" && *r }));

    // Verify retained state JSON & strict credential redaction
    let state_payload = published
        .iter()
        .find(|(t, _, r)| t == "dell_fan_controller/servers/compute_1u_01/state" && *r)
        .map(|(_, p, _)| p.clone())
        .expect("expected retained server state publish");
    let state_json: serde_json::Value = serde_json::from_str(&state_payload).unwrap();
    assert_eq!(state_json["cpu_temp_c"], 58);
    assert_eq!(state_json["inlet_temp_c"], 23);
    assert_eq!(state_json["exhaust_temp_c"], 31);
    assert_eq!(state_json["fan_pct"], 15);
    assert_eq!(state_json["fans"]["fan1"], 3600);
    assert_eq!(state_json["emergency"], "OFF");
    assert_eq!(state_json["online"], "ON");

    for (_, payload, _) in &published {
        assert!(!payload.contains("198.51.100.77"));
        assert!(!payload.contains("secret_idrac_user"));
        assert!(!payload.contains("secret_idrac_pw"));
        assert!(!payload.contains("mqtt_pw"));
    }
}

#[test]
fn test_ha_config_parsing_env_override_and_validation() {
    let tmp = TempDir::new().unwrap();

    // 1. Standalone default when ha block is omitted
    let base_path = tmp.path().join("base.json");
    fs::write(
        &base_path,
        json!({
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let (ctrl_default, _) = load_config_with_env(&base_path, |_| None).unwrap();
    assert_eq!(ctrl_default.ha.role, HaRole::Standalone);
    assert_eq!(ctrl_default.ha.failover_after_seconds, 90);

    // 2. Shared servers.json overridden to standby via HA_ROLE + HA_PRIMARY_URL env vars
    let (ctrl_env, _) = load_config_with_env(&base_path, |k| match k {
        "HA_ROLE" => Some("standby".to_string()),
        "HA_PRIMARY_URL" => Some("http://192.0.2.50:8080/healthz".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(ctrl_env.ha.role, HaRole::Standby);
    assert_eq!(
        ctrl_env.ha.primary_url.as_deref(),
        Some("http://192.0.2.50:8080/healthz")
    );

    // 3. Rejects standby without primary_url
    let err = load_config_with_env(&base_path, |k| {
        if k == "HA_ROLE" {
            Some("standby".to_string())
        } else {
            None
        }
    })
    .unwrap_err();
    assert!(err.contains("primary_url"));

    // 4. Rejects https:// URL or failover_after_seconds < 5
    let bad_https = tmp.path().join("bad_https.json");
    fs::write(
        &bad_https,
        json!({
            "ha": {
                "role": "standby",
                "primary_url": "https://192.0.2.50:8080/healthz"
            },
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&bad_https, |_| None).unwrap_err();
    assert!(err.contains("http://"));
}

#[test]
fn test_ha_url_parser_handles_ipv4_ipv6_default_port_and_path() {
    assert_eq!(
        parse_http_url("http://192.0.2.50:8080/healthz").unwrap(),
        ("192.0.2.50".to_string(), 8080, "/healthz".to_string())
    );
    assert_eq!(
        parse_http_url("http://192.0.2.50").unwrap(),
        ("192.0.2.50".to_string(), 80, "/healthz".to_string())
    );
    assert_eq!(
        parse_http_url("http://[::1]:9090/custom/health").unwrap(),
        ("::1".to_string(), 9090, "/custom/health".to_string())
    );
    assert!(parse_http_url("http://user:pass@192.0.2.50:8080/healthz").is_err());
}

#[test]
fn test_ha_coordinator_failover_flap_rejection_and_failback() {
    let cfg = HaConfig {
        role: HaRole::Standby,
        primary_url: Some("http://192.0.2.50:8080/healthz".to_string()),
        check_interval_seconds: 15,
        failover_after_seconds: 90,
        failback_delay_seconds: 60,
        primary_timeout_seconds: 5,
    };
    let mut ha = HaCoordinator::new(&cfg);
    assert!(!ha.is_active());
    assert_eq!(ha.failover_count(), 0);

    // Primary healthy -> stays hot standby
    assert_eq!(ha.observe(100.0, true), HaTransition::None);
    assert!(!ha.is_active());

    // Brief 45s outage (below 90s threshold) -> does NOT flap
    assert_eq!(ha.observe(115.0, false), HaTransition::None);
    assert_eq!(ha.observe(160.0, false), HaTransition::None);
    assert_eq!(ha.observe(175.0, true), HaTransition::None);
    assert!(!ha.is_active());

    // Sustained outage >= 90s -> promotes to Active
    assert_eq!(ha.observe(200.0, false), HaTransition::None);
    assert_eq!(ha.observe(260.0, false), HaTransition::None);
    assert_eq!(ha.observe(290.0, false), HaTransition::PromoteToActive);
    assert!(ha.is_active());
    assert_eq!(ha.failover_count(), 1);

    // Brief 30s healthy blip -> stays Active (below 60s failback delay)
    assert_eq!(ha.observe(305.0, true), HaTransition::None);
    assert_eq!(ha.observe(335.0, true), HaTransition::None);
    assert_eq!(ha.observe(350.0, false), HaTransition::None);
    assert!(ha.is_active());

    // Sustained primary recovery >= 60s -> demotes cleanly back to Hot Standby
    assert_eq!(ha.observe(400.0, true), HaTransition::None);
    assert_eq!(ha.observe(430.0, true), HaTransition::None);
    assert_eq!(ha.observe(460.0, true), HaTransition::DemoteToStandby);
    assert!(!ha.is_active());
    assert_eq!(ha.failover_count(), 1);
}

#[test]
fn test_ha_live_http_probe_against_mock_primary_200_and_503() {
    use std::net::TcpListener;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_handle = std::thread::spawn(move || {
        // First request -> 200 OK; second request -> 503 Service Unavailable
        for status in ["200 OK", "503 Service Unavailable"] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf);
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let url = format!("http://127.0.0.1:{port}/healthz");
    assert!(probe_primary_healthz(&url, Duration::from_secs(2)).is_ok());
    let err = probe_primary_healthz(&url, Duration::from_secs(2)).unwrap_err();
    assert!(err.contains("503"));

    server_handle.join().unwrap();
}

#[test]
fn test_ha_standby_healthz_metrics_and_status_never_leak_primary_url() {
    let srv = make_server();
    let mut ctrl = make_controller_config();
    ctrl.ha = HaConfig {
        role: HaRole::Standby,
        primary_url: Some("http://198.51.100.99:8080/healthz".to_string()),
        check_interval_seconds: 15,
        failover_after_seconds: 90,
        failback_delay_seconds: 60,
        primary_timeout_seconds: 5,
    };

    let mut telemetry = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1.0, false);
    telemetry.update_ha_status(false, Some(true), 0, 5000.0);

    // Even long after startup with 0 IPMI ticks, hot-standby /healthz MUST return 200 ("standby")
    let ctx = WebContext::read_only(
        Arc::new(RwLock::new(telemetry)),
        Arc::new(vec![srv]),
        20,
        false,
    );
    let noop = MockIpmi::from_outputs(&[]);

    let health = route_request("GET", "/healthz", &ctx, &noop);
    assert_eq!(health.status_code, 200);
    let health_body = String::from_utf8(health.body).unwrap();
    assert!(health_body.contains("\"status\":\"standby\""));
    assert!(!health_body.contains("198.51.100.99"));

    let metrics = route_request("GET", "/metrics", &ctx, &noop);
    assert_eq!(metrics.status_code, 200);
    let metrics_body = String::from_utf8(metrics.body).unwrap();
    assert!(metrics_body.contains("dmfc_ha_active 0\n"));
    assert!(metrics_body.contains("dmfc_ha_role{role=\"standby\"} 1\n"));
    assert!(metrics_body.contains("dmfc_ha_primary_healthy 1\n"));
    assert!(metrics_body.contains("dmfc_ha_failovers_total 0\n"));
    assert!(!metrics_body.contains("198.51.100.99"));

    let status = route_request("GET", "/api/status", &ctx, &noop);
    assert_eq!(status.status_code, 200);
    let status_body = String::from_utf8(status.body).unwrap();
    assert!(status_body.contains("\"role\":\"standby\""));
    assert!(status_body.contains("HOT STANDBY"));
    assert!(!status_body.contains("198.51.100.99"));
}

#[test]
fn test_summarize_log_sliding_window_prevents_false_hunting_and_formats_standby_cleanly() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("soak_calm.jsonl");

    // 4 reversals spread gently over 5 hours (1 reversal every ~75 min -> peak 1/hr, NOT hunting!)
    // Plus a startup-init restart in the middle and a powered-off host with constant 24C inlet.
    let lines = [
        json!({"ts":"2026-12-13T10:00:00+00:00","server":"calm-host","mode":"static","reason":"startup-init","temp_c":50,"inlet_temp_c":24,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        json!({"ts":"2026-12-13T10:10:00+00:00","server":"calm-host","mode":"static","reason":"band up","temp_c":56,"inlet_temp_c":24,"fan_pct":15,"band_index":1,"max_fan_rpm":3600}).to_string(),
        json!({"ts":"2026-12-13T11:25:00+00:00","server":"calm-host","mode":"static","reason":"band down","temp_c":52,"inlet_temp_c":24,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        // Container upgrade restart should reset step direction
        json!({"ts":"2026-12-13T12:00:00+00:00","server":"calm-host","mode":"static","reason":"startup-init","temp_c":52,"inlet_temp_c":24,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        json!({"ts":"2026-12-13T12:40:00+00:00","server":"calm-host","mode":"static","reason":"band up","temp_c":56,"inlet_temp_c":24,"fan_pct":15,"band_index":1,"max_fan_rpm":3600}).to_string(),
        json!({"ts":"2026-12-13T14:00:00+00:00","server":"calm-host","mode":"static","reason":"band down","temp_c":52,"inlet_temp_c":24,"fan_pct":10,"band_index":0,"max_fan_rpm":3000}).to_string(),
        json!({"ts":"2026-12-13T15:15:00+00:00","server":"calm-host","mode":"static","reason":"band up","temp_c":56,"inlet_temp_c":24,"fan_pct":15,"band_index":1,"max_fan_rpm":3600}).to_string(),
        // Powered-off host (0 active ticks) with constant 24C inlet temp
        json!({"ts":"2026-12-13T10:00:00+00:00","server":"off-host","mode":"skip","reason":"no-cpu-sensors","inlet_temp_c":24}).to_string(),
        json!({"ts":"2026-12-13T15:15:00+00:00","server":"off-host","mode":"skip","reason":"no-cpu-sensors","inlet_temp_c":24}).to_string(),
    ];
    fs::write(&log_file, lines.join("\n") + "\n").unwrap();

    let mut s1 = make_server();
    s1.name = "calm-host".to_string();
    let mut s2 = make_server();
    s2.name = "off-host".to_string();

    let md = summarize_log_path(&log_file)
        .unwrap()
        .to_markdown(Some(&[s1, s2]));

    // Calm host over 5h has peak < 3 reversals/hr -> MUST NOT flag hunting or emit tuning suggestion!
    assert!(
        !md.contains("possible band hunting"),
        "calm host spread over 5h must not false-positive hunting:\n{md}"
    );
    assert!(
        !md.contains("**Tuning suggestion:**"),
        "calm host spread over 5h must not emit tuning suggestion:\n{md}"
    );
    // Constant ambient temp formats as `24C`, not `24C-24C`
    assert!(md.contains("| Inlet / ambient temp | `24C` |"));
    assert!(!md.contains("24C-24C"));
    // Powered-off host has blank line between table and Sanitized curve profile
    assert!(
        md.contains("| Safety events | `0 emergency`, `0 RPM-guard reasserts` |\n\n- **Sanitized curve profile:**"),
        "expected blank line between table and profile on 0-active host:\n{md}"
    );
}

#[test]
fn test_predictive_dt_dt_preemptively_steps_up_on_fast_spike_and_stays_quiet_when_flat() {
    let mut srv = make_server();
    srv.predictive_lead_seconds = 30;
    // Curve: 0C->10%, 55C->15%, 65C->25%

    let mut logger = DebugLogger::new(None);
    // 1. Startup steady at 45C (Band 0, 10%)
    let mock1 = MockIpmi::from_outputs(&[
        "Temp | 0Eh | ok | 3.1 | 45 degrees C\n",
        SAMPLE_FAN_SDR,
        "",
        "",
    ]);
    let (st1, _) =
        control_server_with_snapshot(&mock1, &srv, &initial_state(&srv), 20, &mut logger, 1000.0)
            .unwrap();
    assert_eq!(st1.band_index, 0);

    // 2. Rapid spike 45C -> 53C in 30s (+16C/min -> EMA 0.4 * 16 = +6.4C/min -> +3C lead -> 56C >= 55C -> Band 1!)
    let mock2 = MockIpmi::from_outputs(&[
        "Temp | 0Eh | ok | 3.1 | 53 degrees C\n",
        SAMPLE_FAN_SDR,
        "",
        "",
    ]);
    let (st2, snap2) =
        control_server_with_snapshot(&mock2, &srv, &st1, 20, &mut logger, 1030.0).unwrap();
    assert_eq!(st2.band_index, 1);
    assert_eq!(st2.fan_pct, 15);
    assert_eq!(snap2.reason, "predictive band up");
    assert!(snap2.temp_slope_c_per_min > 5.0);

    // Direct helper check: flat or cooling slope never adds lead boost
    assert_eq!(effective_predictive_temp(53, 0.0, 30), 53);
    assert_eq!(effective_predictive_temp(53, -4.0, 30), 53);
    assert_eq!(update_temp_slope(&st1, 45, 1030.0), 0.0);
}

#[test]
fn test_inlet_temp_boost_raises_fan_floor_and_releases_when_ambient_cools() {
    let mut srv = make_server();
    srv.inlet_temp_boost_threshold_c = Some(30);
    srv.inlet_fan_offset_pct = 6;
    let mut logger = DebugLogger::new(None);

    // Hot room (Inlet 32C >= 30C) while CPU is cool (42C -> Band 0 base 10% + 6% = 16%)
    let hot_room_sdr = "\
Inlet Temp       | 04h | ok  |  7.1 | 32 degrees C
Temp             | 0Eh | ok  |  3.1 | 42 degrees C
";
    let mock_hot = MockIpmi::from_outputs(&[hot_room_sdr, SAMPLE_FAN_SDR, "", ""]);
    let (st_hot, snap_hot) = control_server_with_snapshot(
        &mock_hot,
        &srv,
        &initial_state(&srv),
        20,
        &mut logger,
        1000.0,
    )
    .unwrap();
    assert_eq!(st_hot.fan_pct, 16);
    assert!(snap_hot.inlet_boost_active);
    assert!(snap_hot.reason.contains("inlet-boost"));

    // Room cools back down (Inlet 24C < 30C) -> returns cleanly to 10%
    let cool_room_sdr = "\
Inlet Temp       | 04h | ok  |  7.1 | 24 degrees C
Temp             | 0Eh | ok  |  3.1 | 42 degrees C
";
    let mock_cool = MockIpmi::from_outputs(&[cool_room_sdr, SAMPLE_FAN_SDR, "", ""]);
    let (st_cool, snap_cool) =
        control_server_with_snapshot(&mock_cool, &srv, &st_hot, 20, &mut logger, 1030.0).unwrap();
    assert_eq!(st_cool.fan_pct, 10);
    assert!(!snap_cool.inlet_boost_active);

    // Clamps cleanly at 100%
    assert_eq!(apply_inlet_boost(&srv, 98, Some(35)), (100, true));
}

#[test]
fn test_bounded_pid_mode_smoothly_tracks_target_temp_within_bounds() {
    let pid = PidConfig {
        target_temp_c: 58,
        min_fan_pct: 12,
        max_fan_pct: 55,
        deadband_c: 2,
        kp: 1.2,
        ki: 0.04,
        kd: 0.35,
        max_step_up_pct: 8,
        max_step_down_pct: 2,
    };
    let mut srv = make_server();
    srv.control_strategy = ControlStrategy::Pid;
    srv.pid = Some(pid.clone());
    srv.fan_curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 12,
        },
        FanBand {
            temp_gte_c: 72,
            fan_pct: 55,
        },
    ];
    let mut logger = DebugLogger::new(None);

    // 1. Startup at 50C (below 58C target) -> starts at min_fan_pct (12%)
    let m1 = MockIpmi::from_outputs(&[
        "Temp | 0Eh | ok | 3.1 | 50 degrees C\n",
        SAMPLE_FAN_SDR,
        "",
        "",
    ]);
    let (st1, snap1) =
        control_server_with_snapshot(&m1, &srv, &initial_state(&srv), 20, &mut logger, 1000.0)
            .unwrap();
    assert_eq!(st1.fan_pct, 12);
    assert_eq!(snap1.reason, "startup-init");

    // 2. Inside deadband (59C, within 58 +/- 2C) -> holds steady at 12%
    let (pct_hold, _, reason_hold) = compute_pid_fan_pct(&pid, &st1, 59, 0.0, 30.0);
    assert_eq!(pct_hold, 12);
    assert_eq!(reason_hold, "pid-hold");

    // 3. Hotter than target (64C -> +6C error) -> smoothly steps up (capped by max_step_up_pct=8)
    let m2 = MockIpmi::from_outputs(&[
        "Temp | 0Eh | ok | 3.1 | 64 degrees C\n",
        SAMPLE_FAN_SDR,
        "",
        "",
    ]);
    let (st2, snap2) =
        control_server_with_snapshot(&m2, &srv, &st1, 20, &mut logger, 1030.0).unwrap();
    assert!(st2.fan_pct > 12 && st2.fan_pct <= 20);
    assert_eq!(snap2.reason, "pid-up");

    // 4. Cool well below target (46C) -> steps down gently by at most max_step_down_pct (2%)
    let (pct_down, _, reason_down) = compute_pid_fan_pct(&pid, &st2, 46, -1.0, 30.0);
    assert_eq!(reason_down, "pid-down");
    assert_eq!(st2.fan_pct - pct_down, 2);
}

#[test]
fn test_curve_advisor_learns_cooling_gain_and_emits_safe_5_band_curve() {
    let srv = make_server(); // floor = 10%, emergency = 72C
    let mut samples = Vec::new();
    // Simulate realistic cooling physics: +5% fan drops CPU ~3C two ticks later
    for cycle in 0..8 {
        let base_c = 48 + (cycle % 3) * 2;
        samples.push(ThermalSample {
            cpu_temp_c: base_c + 4,
            inlet_temp_c: Some(23),
            fan_pct: 10,
        });
        samples.push(ThermalSample {
            cpu_temp_c: base_c + 4,
            inlet_temp_c: Some(23),
            fan_pct: 18,
        });
        samples.push(ThermalSample {
            cpu_temp_c: base_c,
            inlet_temp_c: Some(23),
            fan_pct: 18,
        });
    }

    let advice = compute_curve_advice(&srv, &samples).expect("expected curve advice");
    assert_eq!(advice.suggested_curve.len(), 5);
    assert_eq!(advice.suggested_curve[0].temp_gte_c, 0);
    // Must never lower the user's configured floor (10%)
    assert_eq!(advice.suggested_curve[0].fan_pct, 10);
    assert!(advice.summary.contains("Replay:"));
    assert!(advice.suggested_backtest.avg_fan_pct >= 10.0);
    // Must be strictly ascending temperatures and duties
    let bands = to_fan_bands(&advice);
    for pair in bands.windows(2) {
        assert!(pair[1].temp_gte_c > pair[0].temp_gte_c);
        assert!(pair[1].fan_pct > pair[0].fan_pct);
    }
    assert!(advice.suggested_json.starts_with('['));
}

#[test]
fn test_telemetry_hot_reload_updates_curve_without_losing_history() {
    let srv = make_server();
    let ctrl = make_controller_config();
    let mut telemetry = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);

    let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (_, snap) =
        control_server_with_snapshot(&mock, &srv, &initial_state(&srv), 20, &mut logger, 1010.0)
            .unwrap();
    telemetry.record_tick(&srv.name, snap, 1010.0);
    assert_eq!(telemetry.servers[0].history.len(), 1);

    let mut updated = srv.clone();
    updated.hysteresis_down_c = 4;
    updated.fan_curve.push(FanBand {
        temp_gte_c: 70,
        fan_pct: 40,
    });
    telemetry.apply_hot_reload_configs(&[updated], 1020.0);

    // History preserved, curve updated in-place, reload timeline event recorded
    assert_eq!(telemetry.servers[0].history.len(), 1);
    assert_eq!(telemetry.servers[0].hysteresis_down_c, 4);
    assert_eq!(telemetry.servers[0].fan_curve.len(), 4);
    assert!(telemetry
        .events
        .iter()
        .any(|e| e.reason == "config-hot-reload"));
}

#[test]
fn test_webhook_live_http_post_formats_cooldown_and_token_header() {
    use std::net::TcpListener;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_handle = std::thread::spawn(move || {
        let mut received = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).unwrap_or(0);
            received.push(String::from_utf8_lossy(&buf[..n]).to_string());
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
        }
        received
    });

    let hook = WebhookConfig {
        name: "test-hook".to_string(),
        enabled: true,
        url: format!("http://127.0.0.1:{port}/alerts"),
        format: WebhookFormat::Gotify,
        cooldown_seconds: 300,
        timeout_seconds: 3,
        auth_header: None,
        token: Some(SecretString::new("gotify-secret-tok")),
        user_key: None,
        chat_id: None,
        min_level: "info".to_string(),
        events: Vec::new(),
    };

    // Direct synchronous POST check
    let status = post_webhook(
        &hook,
        &AlertEvent {
            event_key: "thermal-emergency".to_string(),
            level: "crit".to_string(),
            server: "compute-1u-01".to_string(),
            title: "Emergency".to_string(),
            message: "CPU hit 76C".to_string(),
            bypass_cooldown: false,
        },
    )
    .unwrap();
    assert_eq!(status, 200);

    // Background dispatcher cooldown check: 2 identical alerts inside cooldown -> only 1 delivered!
    let stop = Arc::new(AtomicBool::new(false));
    let (dispatcher, handle) = spawn_webhook_dispatcher(vec![hook], Arc::clone(&stop)).unwrap();
    let ev = AlertEvent {
        event_key: "rpm-guard".to_string(),
        level: "warn".to_string(),
        server: "compute-1u-01".to_string(),
        title: "RPM Guard".to_string(),
        message: "RPM > 9000".to_string(),
        bypass_cooldown: false,
    };
    dispatcher.send(ev.clone());
    dispatcher.send(ev); // suppressed by 300s cooldown
    std::thread::sleep(Duration::from_millis(300));
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();

    let received = server_handle.join().unwrap();
    assert_eq!(received.len(), 2);
    assert!(received[0].contains("X-Gotify-Key: gotify-secret-tok"));
    assert!(received[0].contains("\"priority\":8"));
    assert!(received[1].contains("\"priority\":5"));
}

#[test]
fn test_v17_config_parsing_pid_predictive_inlet_and_webhooks() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("v17.json");
    fs::write(
        &cfg_path,
        json!({
            "config_watch_seconds": 10,
            "webhooks": [{
                "name": "lan-ntfy",
                "enabled": true,
                "url": "http://192.0.2.60:8080/dell-fans",
                "format": "ntfy",
                "token_env": "NTFY_TOK"
            }],
            "servers": [{
                "name": "pid-server",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "control_strategy": "pid",
                "predictive_lead_seconds": 30,
                "inlet_temp_boost_threshold_c": 30,
                "inlet_fan_offset_pct": 8,
                "pid": {
                    "target_temp_c": 58,
                    "min_fan_pct": 12,
                    "max_fan_pct": 55
                }
            }]
        })
        .to_string(),
    )
    .unwrap();

    let (ctrl, servers) = load_config_with_env(&cfg_path, |k| {
        if k == "NTFY_TOK" {
            Some("Bearer tok123".to_string())
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(ctrl.config_watch_seconds, 10);
    assert_eq!(ctrl.webhooks.len(), 1);
    assert_eq!(ctrl.webhooks[0].format, WebhookFormat::Ntfy);
    assert_eq!(servers[0].control_strategy, ControlStrategy::Pid);
    assert_eq!(servers[0].predictive_lead_seconds, 30);
    assert_eq!(servers[0].inlet_temp_boost_threshold_c, Some(30));
    assert_eq!(servers[0].inlet_fan_offset_pct, 8);
    // Synthesized 2-band fallback curve when fan_curve omitted in PID mode
    assert_eq!(servers[0].fan_curve.len(), 2);
    assert_eq!(servers[0].fan_curve[0].fan_pct, 12);
    assert_eq!(servers[0].fan_curve[1].fan_pct, 55);
}

#[test]
fn test_parse_temperature_sensors_normalizes_dell_sockets_and_disambiguates() {
    // 1. Standard Dell PowerEdge dual-socket generic "Temp" sensors with entities 3.1 / 3.2
    let (cpu_sensors, all_temps) = parse_temperature_sensors(SAMPLE_TEMP_SDR);
    assert_eq!(
        cpu_sensors,
        vec![("CPU1".to_string(), 54), ("CPU2".to_string(), 58)]
    );
    assert_eq!(all_temps.len(), 4);

    // 2. Named iDRAC9-style CPU sensors stay intact
    let named_sdr = "\
Inlet Temp       | 04h | ok  |  7.1 | 22 degrees C
CPU1 Temp        | 0Eh | ok  |  3.1 | 50 degrees C
CPU2 Temp        | 0Fh | ok  |  3.2 | 61 degrees C
";
    let (named_cpu, _) = parse_temperature_sensors(named_sdr);
    assert_eq!(
        named_cpu,
        vec![("CPU1 Temp".to_string(), 50), ("CPU2 Temp".to_string(), 61)]
    );

    // 3. Duplicate non-generic CPU names are deterministically disambiguated
    let dup_sdr = "\
CPU Temp         | 0Eh | ok  |  3.1 | 52 degrees C
CPU Temp         | 0Fh | ok  |  3.2 | 64 degrees C
";
    let (dup_cpu, _) = parse_temperature_sensors(dup_sdr);
    assert_eq!(
        dup_cpu,
        vec![
            ("CPU Temp 1".to_string(), 52),
            ("CPU Temp 2".to_string(), 64)
        ]
    );

    // 4. Powered-off server with no active CPU readings
    let (off_cpu, _) = parse_temperature_sensors(POWERED_OFF_TEMP_SDR);
    assert!(off_cpu.is_empty());
}

#[test]
fn test_per_cpu_temps_exposed_in_jsonl_status_and_prometheus_metrics() {
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("telemetry.jsonl");
    let srv = make_server();

    let dual_socket_sdr = "\
Inlet Temp       | 04h | ok  |  7.1 | 23 degrees C
Exhaust Temp     | 01h | ok  |  7.1 | 35 degrees C
Temp             | 0Eh | ok  |  3.1 | 67 degrees C
Temp             | 0Fh | ok  |  3.2 | 59 degrees C
";
    let runner = MockIpmi::from_outputs(&[dual_socket_sdr, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(Some(log_path.to_string_lossy().to_string()));
    let state = initial_state(&srv);

    let (_next, snap) =
        control_server_with_snapshot(&runner, &srv, &state, 20, &mut logger, 1_700_000_000.0)
            .unwrap();

    // Control metric remains max(cpu_temps) = 67C (Band 2 -> 25%)
    assert_eq!(snap.cpu_temp_c, Some(67));
    assert_eq!(snap.fan_pct, 25);
    assert_eq!(snap.cpu_temps_c.get("CPU1"), Some(&67));
    assert_eq!(snap.cpu_temps_c.get("CPU2"), Some(&59));

    // Verify JSONL contains cpu_temps_c alongside temp_c
    let content = fs::read_to_string(&log_path).unwrap();
    let row: serde_json::Value = serde_json::from_str(content.lines().next().unwrap()).unwrap();
    assert_eq!(row["temp_c"], 67);
    assert_eq!(row["cpu_temps_c"]["CPU1"], 67);
    assert_eq!(row["cpu_temps_c"]["CPU2"], 59);

    // Verify TelemetryState (/api/status & /metrics)
    let ctrl = ControllerConfig {
        web_ui_bind: "127.0.0.1:8080".to_string(),
        config_watch_seconds: 0,
        ..ControllerConfig::default()
    };
    let mut telemetry =
        TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1_699_999_900.0, false);
    telemetry.record_tick(&srv.name, snap, 1_700_000_000.0);

    let status = telemetry.status_json(1_700_000_005.0);
    let host_json = &status["servers"][0];
    assert_eq!(host_json["cpu_temp_c"], 67);
    assert_eq!(host_json["cpu_temps_c"]["CPU1"], 67);
    assert_eq!(host_json["cpu_temps_c"]["CPU2"], 59);
    assert_eq!(host_json["cpu_socket_skew_c"], 8);
    assert_eq!(
        host_json["thermal_health_hints"].as_array().unwrap().len(),
        0
    );

    let metrics = telemetry.prometheus_metrics(1_700_000_005.0);
    assert!(metrics.contains(
        "dmfc_server_cpu_sensor_temp_celsius{server=\"test-server\",sensor=\"CPU1\"} 67"
    ));
    assert!(metrics.contains(
        "dmfc_server_cpu_sensor_temp_celsius{server=\"test-server\",sensor=\"CPU2\"} 59"
    ));
    assert!(metrics.contains("dmfc_server_cpu_socket_skew_celsius{server=\"test-server\"} 8"));
    assert!(!metrics.contains("192.0.2.10"));
    assert!(!metrics.contains("secret-password"));
}

#[test]
fn test_thermal_health_hint_sustained_socket_skew_thresholds() {
    use std::collections::BTreeMap;

    // 1. 8C skew over 45 minutes -> below conservative 10C threshold -> 0 hints
    let mild_skew: Vec<ThermalHealthSample> = (0..16)
        .map(|i| ThermalHealthSample {
            epoch: 1_700_000_000.0 + (i as f64) * 180.0,
            cpu_temp_c: 67,
            cpu_temps_c: BTreeMap::from([("CPU1".into(), 67), ("CPU2".into(), 59)]),
            inlet_temp_c: Some(23),
            fan_pct: Some(20),
        })
        .collect();
    assert!(compute_thermal_health_hints(&mild_skew).is_empty());

    // 2. 12C skew but only 15 minutes span -> below 30m minimum -> 0 hints
    let brief_skew: Vec<ThermalHealthSample> = (0..15)
        .map(|i| ThermalHealthSample {
            epoch: 1_700_000_000.0 + (i as f64) * 60.0,
            cpu_temp_c: 70,
            cpu_temps_c: BTreeMap::from([("CPU1".into(), 70), ("CPU2".into(), 58)]),
            inlet_temp_c: Some(23),
            fan_pct: Some(25),
        })
        .collect();
    assert!(compute_thermal_health_hints(&brief_skew).is_empty());

    // 3. Sustained 11C skew across 45 minutes -> informational cpu-socket-skew hint
    let sustained_skew: Vec<ThermalHealthSample> = (0..16)
        .map(|i| ThermalHealthSample {
            epoch: 1_700_000_000.0 + (i as f64) * 180.0,
            cpu_temp_c: 69,
            cpu_temps_c: BTreeMap::from([("CPU1".into(), 69), ("CPU2".into(), 58)]),
            inlet_temp_c: Some(23),
            fan_pct: Some(25),
        })
        .collect();
    let hints = compute_thermal_health_hints(&sustained_skew);
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].code, "cpu-socket-skew");
    assert_eq!(hints[0].median_skew_c, Some(11));
    assert!(hints[0].message.contains("CPU1 hotter than CPU2"));
    assert!(hints[0].message.contains("thermal paste"));

    // 4. Verify live TelemetryState seeds hint from JSONL without incrementing fleet warning_count
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("skew.jsonl");
    let mut lines = String::new();
    for i in 0..16 {
        let min = i * 3;
        let hr = 12 + (min / 60);
        let mm = min % 60;
        lines.push_str(&format!(
            "{{\"ts\":\"2026-12-13T{hr:02}:{mm:02}:00Z\",\"server\":\"test-server\",\"mode\":\"static\",\"reason\":\"hold band\",\"temp_c\":70,\"cpu_temps_c\":{{\"CPU1\":70,\"CPU2\":58}},\"inlet_temp_c\":23,\"fan_pct\":25,\"band_index\":2}}\n"
        ));
    }
    fs::write(&log_path, &lines).unwrap();

    let srv = make_server();
    let ctrl = ControllerConfig {
        web_ui_bind: "127.0.0.1:8080".to_string(),
        config_watch_seconds: 0,
        ..ControllerConfig::default()
    };
    let mut telemetry =
        TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1_700_000_000.0, false);
    telemetry.seed_from_jsonl_path(&log_path);
    assert_eq!(telemetry.servers[0].thermal_health_hints.len(), 1);
    assert!(telemetry.servers[0].warnings.is_empty());
    let status = telemetry.status_json(1_700_001_000.0);
    assert_eq!(status["fleet"]["warning_count"], 0);
}

#[test]
fn test_thermal_health_hint_high_cpu_inlet_delta_only_at_high_duty() {
    use std::collections::BTreeMap;

    // 1. High delta (48C) at quiet 22% fan duty -> normal quiet 1U operation -> 0 hints
    let quiet_warm: Vec<ThermalHealthSample> = (0..15)
        .map(|i| ThermalHealthSample {
            epoch: 1_700_000_000.0 + (i as f64) * 180.0,
            cpu_temp_c: 68,
            cpu_temps_c: BTreeMap::from([("CPU1".into(), 68)]),
            inlet_temp_c: Some(20),
            fan_pct: Some(22),
        })
        .collect();
    assert!(compute_thermal_health_hints(&quiet_warm).is_empty());

    // 2. High delta (51C) while fans work hard at 62% duty for 42m -> informational hint
    let struggling: Vec<ThermalHealthSample> = (0..15)
        .map(|i| ThermalHealthSample {
            epoch: 1_700_000_000.0 + (i as f64) * 180.0,
            cpu_temp_c: 74,
            cpu_temps_c: BTreeMap::from([("CPU1".into(), 74)]),
            inlet_temp_c: Some(23),
            fan_pct: Some(62),
        })
        .collect();
    let hints = compute_thermal_health_hints(&struggling);
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].code, "high-thermal-delta");
    assert_eq!(hints[0].median_delta_c, Some(51));
    assert!(hints[0].message.contains("+51C"));
    assert!(hints[0].message.contains("62%"));
}

#[test]
fn test_summarize_log_per_socket_table_and_thermal_health_hint() {
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("dual-socket.jsonl");
    let mut lines = String::new();
    for i in 0..16 {
        let min = i * 3;
        let hr = 10 + (min / 60);
        let mm = min % 60;
        lines.push_str(&format!(
            "{{\"ts\":\"2026-12-13T{hr:02}:{mm:02}:00Z\",\"server\":\"internal-r630-prod\",\"mode\":\"static\",\"reason\":\"hold band\",\"temp_c\":71,\"cpu_temps_c\":{{\"CPU1\":71,\"CPU2\":59}},\"inlet_temp_c\":24,\"fan_pct\":20,\"band_index\":2,\"max_fan_rpm\":4800}}\n"
        ));
    }
    fs::write(&log_path, &lines).unwrap();

    let summary = summarize_log_path(&log_path).unwrap();
    let md = summary.to_markdown(None);
    assert!(md.contains("#### Host #1"));
    assert!(!md.contains("internal-r630-prod"));
    assert!(md.contains(
        "| CPU sockets (p50 / max) | `CPU1: 71C / 71C · CPU2: 59C / 59C (skew p50 12C, max 12C)` |"
    ));
    assert!(md.contains("- **Thermal health hint:** Sustained +12C CPU socket skew detected (CPU1 hotter than CPU2 across 45m)"));
}

#[test]
fn test_config_monitor_only_allows_omitted_fan_curve_and_preserves_optional_bands() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("monitor.json");
    let cfg = json!({
        "servers": [
            {
                "name": "idrac9-observe",
                "enabled": true,
                "monitor_only": true,
                "idrac_host": "192.0.2.20",
                "idrac_username": "root",
                "idrac_password_env": "PW_MON",
                "emergency_threshold_c": 78
            },
            {
                "name": "idrac8-paused-observe",
                "enabled": true,
                "monitor_only": true,
                "idrac_host": "192.0.2.21",
                "idrac_username": "root",
                "idrac_password_env": "PW_MON",
                "fan_curve": [
                    { "temp_gte_c": 60, "fan_pct": 25 },
                    { "temp_gte_c": 0, "fan_pct": 12 }
                ]
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let (_ctrl, servers) = load_config_with_env(&cfg_path, |k| {
        (k == "PW_MON").then(|| "pw-secret".to_string())
    })
    .unwrap();

    assert_eq!(servers.len(), 2);
    assert!(servers[0].monitor_only);
    assert!(servers[0].fan_curve.is_empty());
    assert_eq!(servers[0].emergency_threshold_c, 78);

    assert!(servers[1].monitor_only);
    assert_eq!(servers[1].fan_curve.len(), 2);
    assert_eq!(servers[1].fan_curve[0].temp_gte_c, 0);
    assert_eq!(servers[1].fan_curve[1].temp_gte_c, 60);

    // Non-monitor_only hosts must still require a non-empty fan_curve in curve mode
    let invalid_path = tmp.path().join("missing-curve.json");
    let bad = json!({
        "servers": [
            {
                "name": "active-no-curve",
                "enabled": true,
                "idrac_host": "192.0.2.22",
                "idrac_username": "root",
                "idrac_password": "pw"
            }
        ]
    });
    fs::write(&invalid_path, serde_json::to_string(&bad).unwrap()).unwrap();
    let err = load_config_with_env(&invalid_path, |_| None).unwrap_err();
    assert!(err.contains("fan_curve is empty"));
}

#[test]
fn test_monitor_only_performs_zero_ipmi_writes_during_control_emergency_and_shutdown() {
    let mut mon = make_server();
    mon.name = "r740-idrac9".to_string();
    mon.monitor_only = true;
    mon.fan_curve = Vec::new();
    mon.emergency_threshold_c = 75;
    mon.pre_static_raw_commands = vec![vec!["0x30".into(), "0xce".into()]];

    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("mon.jsonl");
    let mut logger = DebugLogger::new(Some(log_file.to_string_lossy().to_string()));
    let state = initial_state(&mon);
    assert_eq!(state.mode, ControlMode::MonitorOnly);

    let hot_sdr = "\
Inlet Temp       | 04h | ok  |  7.1 | 24 degrees C
Exhaust Temp     | 01h | ok  |  7.1 | 38 degrees C
Temp             | 0Eh | ok  |  3.1 | 77 degrees C
Temp             | 0Fh | ok  |  3.2 | 73 degrees C
";
    let mock = MockIpmi::from_outputs(&[
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        hot_sdr,
        SAMPLE_FAN_SDR,
        POWERED_OFF_TEMP_SDR,
        SAMPLE_FAN_SDR,
        "Chassis Power is off\n",
    ]);

    // 1. Normal tick
    let (st1, snap1) =
        control_server_with_snapshot(&mock, &mon, &state, 20, &mut logger, 1000.0).unwrap();
    assert_eq!(st1.mode, ControlMode::MonitorOnly);
    assert_eq!(snap1.mode, "monitor-only");
    assert_eq!(snap1.reason, "monitor-only");
    assert_eq!(snap1.cpu_temp_c, Some(58));
    assert_eq!(snap1.max_fan_rpm, Some(3720));

    // 2. Thermal emergency threshold exceeded — still 0 IPMI writes, sets monitor-emergency
    let (st2, snap2) =
        control_server_with_snapshot(&mock, &mon, &st1, 20, &mut logger, 1030.0).unwrap();
    assert_eq!(st2.mode, ControlMode::MonitorOnly);
    assert_eq!(snap2.mode, "monitor-only");
    assert_eq!(snap2.reason, "monitor-emergency");
    assert_eq!(snap2.cpu_temp_c, Some(77));

    // 3. Powered off host — skips cleanly even with empty fan_curve
    let (_st3, snap3) =
        control_server_with_snapshot(&mock, &mon, &st2, 20, &mut logger, 1060.0).unwrap();
    assert_eq!(snap3.mode, "skip");
    assert_eq!(snap3.reason, "host-powered-off");
    assert_eq!(snap3.idrac_reachable, Some(true));
    assert_eq!(snap3.chassis_power.as_deref(), Some("off"));
    assert_eq!(snap3.band_floor_c, 0);

    // Strictly read-only: only sdr reads + chassis power status, zero `raw` commands
    let calls = mock.recorded_args();
    assert_eq!(calls.len(), 7);
    assert!(calls
        .iter()
        .all(|c| c[0] == "sdr" || c == &vec!["chassis", "power", "status"]));

    // Verify JSONL omits fan_pct/band_index while recording temps and RPM
    let jsonl = fs::read_to_string(&log_file).unwrap();
    let rows: Vec<serde_json::Value> = jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["mode"], "monitor-only");
    assert_eq!(rows[0]["temp_c"], 58);
    assert!(rows[0].get("fan_pct").is_none());
    assert!(rows[0].get("band_index").is_none());
    assert_eq!(rows[1]["reason"], "monitor-emergency");
    assert_eq!(rows[1]["threshold_c"], 75);

    // 4. Shutdown safety skips monitor_only host completely (0 IPMI writes) while still handling active host
    let active = make_server();
    let shutdown_mock = MockIpmi::from_outputs(&["", "", ""]);
    let mut states = HashMap::new();
    states.insert(mon.name.clone(), st2);
    states.insert(active.name.clone(), initial_state(&active));
    apply_shutdown_safety_parallel(&shutdown_mock, &[mon.clone(), active.clone()], &states, 20);
    let shutdown_calls = shutdown_mock.calls.lock().unwrap();
    assert!(
        shutdown_calls
            .iter()
            .all(|(name, _, _)| name == &active.name),
        "monitor_only host must never receive IPMI shutdown writes: {shutdown_calls:?}"
    );
    assert_eq!(shutdown_calls.len(), 2);
}

#[test]
fn test_monitor_only_telemetry_prometheus_and_summary() {
    let mut mon = make_server();
    mon.name = "r740-monitor".to_string();
    mon.monitor_only = true;
    mon.fan_curve = Vec::new();
    mon.emergency_threshold_c = 75;

    let ctrl = ControllerConfig {
        web_ui_bind: "127.0.0.1:8080".to_string(),
        config_watch_seconds: 0,
        ..ControllerConfig::default()
    };

    let mut telemetry = TelemetryState::new(&ctrl, std::slice::from_ref(&mon), 900.0, false);
    let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR]);
    let mut logger = DebugLogger::buffered();
    let state = initial_state(&mon);
    let (_next, snap) =
        control_server_with_snapshot(&mock, &mon, &state, 20, &mut logger, 1000.0).unwrap();
    telemetry.record_tick(&mon.name, snap, 1000.0);
    telemetry.refresh_curve_advice(&mon);

    let status = telemetry.status_json(1010.0);
    assert_eq!(status["fleet"]["active_servers"], 1);
    assert_eq!(status["fleet"]["monitor_only_servers"], 1);
    assert!(status["fleet"]["avg_fan_pct"].is_null());
    assert_eq!(status["servers"][0]["monitor_only"], true);
    assert_eq!(status["servers"][0]["mode"], "monitor-only");
    assert!(status["servers"][0]["curve_advice"].is_null());

    let metrics = telemetry.prometheus_metrics(1010.0);
    assert!(metrics.contains("dmfc_server_monitor_only{server=\"r740-monitor\"} 1"));
    assert!(metrics.contains("dmfc_server_mode{server=\"r740-monitor\",mode=\"monitor-only\"} 1"));
    assert!(metrics.contains("dmfc_server_cpu_temp_celsius{server=\"r740-monitor\"} 58"));
    assert!(metrics.contains("dmfc_server_max_fan_rpm{server=\"r740-monitor\"} 3720"));
    assert!(!metrics.contains("dmfc_server_fan_duty_percent{server=\"r740-monitor\"}"));
    assert!(!metrics.contains("dmfc_server_band_index{server=\"r740-monitor\"}"));

    // Summary report formats monitor-only cleanly without band-transition noise
    let summary_md = telemetry.build_scrubbed_summary(std::slice::from_ref(&mon));
    assert!(summary_md.contains("`1 monitor-only`"));
    assert!(summary_md.contains("- **Sanitized profile:** `monitor-only`"));
    assert!(!summary_md.contains("| Band transitions |"));
    assert!(!summary_md.contains("r740-monitor"));
}

#[test]
fn test_raw_0x30_0x30_rejection_produces_actionable_sanitized_hint() {
    assert!(is_raw_fan_control_rejected(
        "ipmitool failed rc=1 stderr=Unable to send RAW command (channel=0x0 netfn=0x30 lun=0x0 cmd=0x30 rsp=0xd4): Insufficient privilege level"
    ));
    assert!(is_raw_fan_control_rejected(
        "ipmitool failed rc=1 stderr=Unable to send RAW command (rsp=0xc1): Invalid command"
    ));
    assert!(!is_raw_fan_control_rejected(
        "ipmitool timed out after 20s cmd=ipmitool -I lanplus -H 192.0.2.10"
    ));

    let srv = make_server();
    let mock = MockIpmi::from_results(vec![
        Ok(SAMPLE_TEMP_SDR),
        Ok(SAMPLE_FAN_SDR),
        Err("ipmitool failed rc=1 stderr=Unable to send RAW command to 192.0.2.10 (rsp=0xd4): Insufficient privilege level"),
    ]);
    let mut logger = DebugLogger::buffered();
    let err =
        control_server(&mock, &srv, &initial_state(&srv), 20, &mut logger, 1000.0).unwrap_err();
    assert!(err.contains("manual fan control (0x30 0x30) rejected"));
    assert!(err.contains("monitor_only"));

    // Sanitized error for JSONL / Web UI keeps actionable hint without leaking IP or raw stderr
    let sanitized = sanitize_command_error(&err);
    assert!(sanitized.contains("manual fan control (0x30 0x30) rejected"));
    assert!(sanitized.contains("monitor_only: true"));
    assert!(!sanitized.contains("192.0.2.10"));
    assert!(!sanitized.contains("Insufficient privilege"));
}

#[test]
fn test_probe_assesses_idrac7_idrac8_idrac9_and_idrac10_firmware() {
    let r730_fru = vec![("Product Name".into(), "PowerEdge R730xd".into())];
    let r740_fru = vec![("Product Name".into(), "PowerEdge R740".into())];
    let r770_fru = vec![("Product Name".into(), "PowerEdge R770".into())];
    let r720_fru = vec![("Product Name".into(), "PowerEdge R720".into())];

    assert!(
        assess_manual_fan_support(&[("Firmware Revision".into(), "2.86".into())], &r730_fru)
            .starts_with("supported (iDRAC7/iDRAC8")
    );

    assert!(
        assess_manual_fan_support(&[("Firmware Revision".into(), "1.66".into())], &r720_fru)
            .starts_with("supported (iDRAC7/iDRAC8")
    );

    assert!(
        assess_manual_fan_support(&[("Firmware Revision".into(), "3.30".into())], &r740_fru)
            .starts_with("supported (iDRAC9 firmware 3.30")
    );

    assert!(
        assess_manual_fan_support(&[("Firmware Revision".into(), "3.34".into())], &r740_fru)
            .starts_with("likely blocked (iDRAC9 firmware 3.34")
    );

    assert!(
        assess_manual_fan_support(&[("Firmware Revision".into(), "7.00".into())], &r740_fru)
            .starts_with("likely blocked (iDRAC9 firmware 7.00")
    );

    assert!(
        assess_manual_fan_support(&[("Firmware Revision".into(), "1.20".into())], &r770_fru)
            .starts_with("likely blocked (iDRAC10 firmware 1.20")
    );

    // End-to-end read-only probe against iDRAC9 7.00 emits blocked assessment + actionable note
    let srv = make_server();
    let mc_idrac9 = "\
Device ID                 : 32
Firmware Revision         : 7.00
IPMI Version              : 2.0
Manufacturer Name         : DELL Inc
Product Name              : Unknown (0x100)
";
    let fru_r740 = "\
 Chassis Type          : Rack Mount Chassis
 Board Mfg             : DELL
 Board Product         : PowerEdge R740
 Product Manufacturer  : DELL
 Product Name          : PowerEdge R740
";
    let mock = MockIpmi::from_results(vec![
        Ok(mc_idrac9),
        Ok(fru_r740),
        Ok(SAMPLE_TEMP_SDR),
        Ok(SAMPLE_FAN_SDR),
        Err("ipmitool failed rc=1 stderr=Unable to send RAW command (rsp=0xc1)"),
    ]);
    let report = run_probe(&mock, &srv, 20);
    assert!(report.manual_fan_support.starts_with("likely blocked"));
    let md = report.to_markdown("Host #1");
    assert!(md.contains("Manual IPMI fan control (`0x30 0x30`)"));
    assert!(md.contains("likely blocked (iDRAC9 firmware 7.00"));
    assert!(md.contains("\"monitor_only\": true"));
    assert!(md.contains("COMPATIBILITY.md"));
}

// ---------------------------------------------------------------------------
// Regression & Homelab Enhancement Tests (bug-class guards + all new features)
// ---------------------------------------------------------------------------

#[test]
fn test_inlet_boost_hysteresis_prevents_1c_boundary_oscillation() {
    // Regression guard: previously inlet boost toggled on/off on every 1C jitter at threshold.
    let mut srv = make_server();
    srv.inlet_temp_boost_threshold_c = Some(30);
    srv.inlet_boost_release_delta_c = 2;
    srv.inlet_fan_offset_pct = 5;

    // Below threshold while inactive -> stays inactive
    let (pct, active) = apply_inlet_boost_with_hysteresis(&srv, 15, Some(29), false);
    assert_eq!(pct, 15);
    assert!(!active);

    // Hits 30C -> activates boost (+5%)
    let (pct, active) = apply_inlet_boost_with_hysteresis(&srv, 15, Some(30), false);
    assert_eq!(pct, 20);
    assert!(active);

    // Drops 1C to 29C -> MUST remain latched active until <= 28C (30 - 2)
    let (pct, active) = apply_inlet_boost_with_hysteresis(&srv, 15, Some(29), true);
    assert_eq!(pct, 20);
    assert!(active);

    // Drops to 28C -> releases cleanly
    let (pct, active) = apply_inlet_boost_with_hysteresis(&srv, 15, Some(28), true);
    assert_eq!(pct, 15);
    assert!(!active);

    // Verify end-to-end latching inside control_server across 30C -> 29C -> 28C ticks
    let sdr_30 = "\
Inlet Temp       | 04h | ok  |  7.1 | 30 degrees C
Temp             | 0Eh | ok  |  3.1 | 58 degrees C
";
    let sdr_29 = "\
Inlet Temp       | 04h | ok  |  7.1 | 29 degrees C
Temp             | 0Eh | ok  |  3.1 | 58 degrees C
";
    let sdr_28 = "\
Inlet Temp       | 04h | ok  |  7.1 | 28 degrees C
Temp             | 0Eh | ok  |  3.1 | 58 degrees C
";
    let mock = MockIpmi::from_outputs(&[
        sdr_30,
        SAMPLE_FAN_SDR,
        "",
        "",
        sdr_29,
        SAMPLE_FAN_SDR,
        sdr_28,
        SAMPLE_FAN_SDR,
        "",
        "",
    ]);
    let mut logger = DebugLogger::new(None);
    let st0 = initial_state(&srv);
    let st1 = control_server(&mock, &srv, &st0, 20, &mut logger, 1000.0).unwrap();
    assert!(st1.inlet_boost_active);
    assert_eq!(st1.fan_pct, 20);

    // 29C tick: stays latched at 20%, zero extra IPMI write needed!
    let st2 = control_server(&mock, &srv, &st1, 20, &mut logger, 1030.0).unwrap();
    assert!(st2.inlet_boost_active);
    assert_eq!(st2.fan_pct, 20);

    // 28C tick: releases boost cleanly back to 15%
    let st3 = control_server(&mock, &srv, &st2, 20, &mut logger, 1060.0).unwrap();
    assert!(!st3.inlet_boost_active);
    assert_eq!(st3.fan_pct, 15);
}

#[test]
fn test_reason_matching_captures_predictive_pid_linear_and_inlet_boost_across_logs_metrics_and_summary(
) {
    // Regression guard: previously DebugLogMode::Changes, TelemetryState, and summary.rs
    // only matched exact "step-up" / "step-down", silently dropping "predictive-step-up",
    // "pid-up", "pid-down", "linear-up", "linear-down", and "step-up+inlet-boost".
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("changes.jsonl");
    let mut logger = DebugLogger::with_options(
        Some(log_path.to_string_lossy().to_string()),
        10 * 1024 * 1024,
        3,
        DebugLogMode::Changes,
    );

    let srv = make_server();
    let ctrl = ControllerConfig::default();
    let mut tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1700000000.0, false);

    let reasons = [
        ("predictive band up", 25u8, 2usize, 62),
        ("band up+inlet-boost", 30u8, 2usize, 63),
        ("pid-up", 35u8, 2usize, 66),
        ("linear-up", 38u8, 2usize, 67),
        ("band down+inlet-boost", 20u8, 1usize, 58),
        ("pid-down", 18u8, 1usize, 56),
        ("linear-down", 15u8, 1usize, 54),
        ("hold band", 15u8, 1usize, 54), // should NOT be logged in Changes mode
    ];

    for (i, (reason, fan_pct, band_index, temp)) in reasons.iter().enumerate() {
        let rec = json!({
            "ts": format!("2026-04-01T12:00:{:02}Z", i * 5),
            "server": srv.name,
            "mode": "static",
            "reason": reason,
            "fan_pct": fan_pct,
            "band_index": band_index,
            "temp_c": temp,
            "cpu_temps_c": {"CPU 1": temp},
            "inlet_temp_c": 24,
            "exhaust_temp_c": 34,
            "rpm_min": 3600,
            "rpm_max": 3720,
        });
        logger.write_event(rec.as_object().unwrap().clone());

        let snap = dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: (*reason).to_string(),
            cpu_temp_c: Some(*temp),
            inlet_temp_c: Some(24),
            exhaust_temp_c: Some(34),
            fan_pct: *fan_pct,
            band_index: *band_index,
            ..Default::default()
        };
        tel.record_tick(&srv.name, snap, 1700000000.0 + (i as f64) * 30.0);
    }

    // 1) DebugLogMode::Changes must have logged all 7 non-hold transitions and skipped "hold band"
    let log_content = fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = log_content.lines().collect();
    assert_eq!(
        lines.len(),
        7,
        "expected 7 transition rows in Changes mode, got:\n{log_content}"
    );
    assert!(!log_content.contains("\"hold band\""));
    assert!(log_content.contains("\"predictive band up\""));
    assert!(log_content.contains("\"pid-up\""));
    assert!(log_content.contains("\"linear-down\""));

    // 2) Prometheus metrics must count all 4 ups and 3 downs
    let prom = tel.prometheus_metrics(1700000300.0);
    assert!(
        prom.contains(
            "dmfc_server_band_transitions_total{server=\"test-server\",direction=\"up\"} 4"
        ),
        "expected 4 ups in Prometheus:\n{prom}"
    );
    assert!(
        prom.contains(
            "dmfc_server_band_transitions_total{server=\"test-server\",direction=\"down\"} 3"
        ),
        "expected 3 downs in Prometheus:\n{prom}"
    );

    // 3) Summary report must count all 4 ups and 3 downs as real transitions
    let summary_md = summarize_log_path(&log_path)
        .unwrap()
        .to_markdown(Some(&[srv]));
    assert!(
        summary_md.contains("`4 up`, `3 down`"),
        "expected '`4 up`, `3 down`' in summary:\n{summary_md}"
    );
}

#[test]
fn test_config_rejects_duplicate_server_names_inverted_curves_and_unsafe_pid_target() {
    let tmp = TempDir::new().unwrap();

    // 1) Duplicate server names
    let dup_path = tmp.path().join("dup.json");
    fs::write(
        &dup_path,
        json!({
            "servers": [
                {
                    "name": "node-01",
                    "idrac_host": "192.0.2.10",
                    "idrac_username": "root",
                    "idrac_password": "pw",
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
                },
                {
                    "name": "node-01",
                    "idrac_host": "192.0.2.11",
                    "idrac_username": "root",
                    "idrac_password": "pw",
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&dup_path, |_| None).unwrap_err();
    assert!(
        err.to_ascii_lowercase().contains("duplicate"),
        "unexpected error: {err}"
    );

    // 2) Duplicate temp_gte_c threshold
    let dup_band = tmp.path().join("dup_band.json");
    fs::write(
        &dup_band,
        json!({
            "servers": [{
                "name": "node-01",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [
                    {"temp_gte_c": 0, "fan_pct": 10},
                    {"temp_gte_c": 60, "fan_pct": 20},
                    {"temp_gte_c": 60, "fan_pct": 30}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&dup_band, |_| None).unwrap_err();
    assert!(
        err.contains("duplicate temp_gte_c"),
        "unexpected error: {err}"
    );

    // 3) Decreasing fan_pct on a hotter band
    let inverted = tmp.path().join("inverted.json");
    fs::write(
        &inverted,
        json!({
            "servers": [{
                "name": "node-01",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [
                    {"temp_gte_c": 0, "fan_pct": 25},
                    {"temp_gte_c": 65, "fan_pct": 15}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&inverted, |_| None).unwrap_err();
    assert!(err.contains("non-decreasing"), "unexpected error: {err}");

    // 4) PID target_temp_c >= emergency_threshold_c
    let bad_pid = tmp.path().join("bad_pid.json");
    fs::write(
        &bad_pid,
        json!({
            "servers": [{
                "name": "node-01",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "control_strategy": "pid",
                "emergency_threshold_c": 75,
                "pid": { "target_temp_c": 75, "min_fan_pct": 10, "max_fan_pct": 60 }
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&bad_pid, |_| None).unwrap_err();
    assert!(err.contains("target_temp_c"), "unexpected error: {err}");

    // 5) Webhook URL validation must report webhooks[...].url, NEVER "ha.primary_url"!
    let bad_hook = tmp.path().join("bad_hook.json");
    fs::write(
        &bad_hook,
        json!({
            "webhooks": [{
                "name": "alerts",
                "enabled": true,
                "url": "ftp://192.0.2.50/notify"
            }],
            "servers": [{
                "name": "node-01",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&bad_hook, |_| None).unwrap_err();
    assert!(
        err.contains("webhooks[alerts].url"),
        "unexpected error: {err}"
    );
    assert!(
        !err.contains("ha.primary_url"),
        "leaked ha.primary_url: {err}"
    );
}

#[test]
fn test_hot_reload_updates_web_context_summary_and_pid_metadata() {
    // Regression guard: previously WebContext held a startup-only snapshot of servers,
    // causing /api/summary and /api/probe to serve stale curves after config hot-reload.
    let mut srv_v1 = make_server();
    srv_v1.name = "node-01".to_string();
    let ctrl = ControllerConfig::default();

    let mut live_map = HashMap::new();
    live_map.insert(srv_v1.name.clone(), srv_v1.clone());
    let live_configs = Arc::new(RwLock::new(live_map));

    let mut tel = TelemetryState::new(&ctrl, &[srv_v1.clone()], 1000.0, false);
    tel.record_tick(
        &srv_v1.name,
        dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: "startup-init".to_string(),
            cpu_temp_c: Some(50),
            inlet_temp_c: Some(22),
            exhaust_temp_c: Some(30),
            fan_pct: 12,
            band_index: 0,
            max_fan_rpm: Some(3600),
            ..Default::default()
        },
        1030.0,
    );
    let telemetry = Arc::new(RwLock::new(tel));

    let mut ctx = WebContext::read_only(
        Arc::clone(&telemetry),
        Arc::new(vec![srv_v1.clone()]),
        20,
        false,
    );
    ctx.live_configs = Some(Arc::clone(&live_configs));
    let mock = MockIpmi::from_outputs(&[]);

    // Before hot-reload: stepped curve profile appears in /api/summary
    let resp1 = route_request("GET", "/api/summary", &ctx, &mock);
    assert_eq!(resp1.status_code, 200);
    let body1 = String::from_utf8(resp1.body).unwrap();
    assert!(body1.contains("0C->10%, 55C->15%"));

    // Simulate config hot-reload switching node-01 to PID control
    let mut srv_v2 = srv_v1;
    srv_v2.control_strategy = ControlStrategy::Pid;
    srv_v2.pid = Some(PidConfig {
        target_temp_c: 64,
        deadband_c: 2,
        kp: 1.0,
        ki: 0.02,
        kd: 0.5,
        min_fan_pct: 12,
        max_fan_pct: 55,
        max_step_up_pct: 8,
        max_step_down_pct: 2,
    });
    live_configs
        .write()
        .unwrap()
        .insert(srv_v2.name.clone(), srv_v2.clone());
    telemetry
        .write()
        .unwrap()
        .apply_hot_reload_configs(&[srv_v2], 1060.0);

    // After hot-reload: /api/summary reflects live PID config and /api/status exposes PID metadata
    let resp2 = route_request("GET", "/api/summary", &ctx, &mock);
    assert_eq!(resp2.status_code, 200);
    let body2 = String::from_utf8(resp2.body).unwrap();
    assert!(
        body2.contains("Sanitized PID profile:") && body2.contains("target=64C"),
        "expected updated PID profile in /api/summary:\n{body2}"
    );
    assert!(!body2.contains("Curve Advisor"));

    let status_resp = route_request("GET", "/api/status", &ctx, &mock);
    let status_json: serde_json::Value = serde_json::from_slice(&status_resp.body).unwrap();
    assert_eq!(status_json["servers"][0]["control_strategy"], "pid");
    assert_eq!(status_json["servers"][0]["pid_target_temp_c"], 64);
    assert_eq!(status_json["servers"][0]["pid_min_fan_pct"], 12);
    assert_eq!(status_json["servers"][0]["pid_max_fan_pct"], 55);
}

#[test]
fn test_prometheus_exposes_standby_mode_and_new_homelab_metrics() {
    // Regression guard: previously dmfc_server_mode omitted mode="standby", so Grafana/Prom
    // showed 0 across all mode series for powered-off hosts.
    let srv = make_server();
    let ctrl = ControllerConfig::default();
    let mut tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);

    // Powered-off standby tick
    tel.record_tick(
        &srv.name,
        dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "standby".to_string(),
            reason: "no-cpu-sensors".to_string(),
            ..Default::default()
        },
        1010.0,
    );
    let prom_standby = tel.prometheus_metrics(1015.0);
    assert!(
        prom_standby.contains("dmfc_server_mode{server=\"test-server\",mode=\"standby\"} 1"),
        "missing mode=standby=1:\n{prom_standby}"
    );

    // Active tick with new homelab metrics (power, failed fans, exhaust boost, schedule, override, external sensor)
    tel.record_tick(
        &srv.name,
        dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: "hold band".to_string(),
            cpu_temp_c: Some(61),
            fan_pct: 25,
            failed_fans: vec!["Fan2".to_string()],
            power_watts: Some(184),
            exhaust_boost_active: true,
            active_schedule: Some("quiet-night".to_string()),
            active_override: Some("turbo".to_string()),
            external_sensors: vec![
                dell_multi_fan_controller::external::ExternalSensorStatus {
                    name: "gpu0".to_string(),
                    temp_c: Some(68),
                    stale: false,
                    required_fan_pct: 30,
                    emergency: false,
                },
                dell_multi_fan_controller::external::ExternalSensorStatus {
                    name: "nvme".to_string(),
                    temp_c: None,
                    stale: true,
                    required_fan_pct: 35,
                    emergency: false,
                },
            ],
            ..Default::default()
        },
        1030.0,
    );

    let prom = tel.prometheus_metrics(1035.0);
    assert!(prom.contains("dmfc_server_mode{server=\"test-server\",mode=\"standby\"} 0"));
    assert!(prom.contains("dmfc_server_failed_fans{server=\"test-server\"} 1"));
    assert!(prom.contains("dmfc_server_power_watts{server=\"test-server\"} 184"));
    assert!(prom.contains("dmfc_server_exhaust_boost_active{server=\"test-server\"} 1"));
    assert!(prom.contains("dmfc_server_schedule_active{server=\"test-server\"} 1"));
    assert!(prom.contains("dmfc_server_override_active{server=\"test-server\"} 1"));
    assert!(prom
        .contains("dmfc_server_external_temp_celsius{server=\"test-server\",sensor=\"gpu0\"} 68"));
    assert!(prom
        .contains("dmfc_server_external_sensor_stale{server=\"test-server\",sensor=\"nvme\"} 1"));
}

#[test]
fn test_mqtt_discovery_omits_control_entities_for_monitor_only_and_adds_skew_power_profile() {
    let mqtt_cfg = MqttConfig {
        enabled: true,
        host: "192.0.2.50".to_string(),
        port: 1883,
        username: None,
        password: None,
        client_id: "dmfc-test".to_string(),
        topic_prefix: "dmfc".to_string(),
        discovery_prefix: "homeassistant".to_string(),
        publish_individual_fans: true,
        allow_control: true,
    };

    let ro_msgs = build_server_discovery_messages_for_server(
        &mqtt_cfg, "r740-ro",
        true, // monitor_only -> even if allow_control is true, no select control!
        true, // poll_power_watts
    );
    let ro_topics: Vec<&str> = ro_msgs.iter().map(|(t, _)| t.as_str()).collect();
    assert!(!ro_topics.iter().any(|t| t.contains("/fan_pct/")));
    assert!(!ro_topics.iter().any(|t| t.contains("/band/")));
    assert!(!ro_topics.iter().any(|t| t.contains("/hunting/")));
    assert!(!ro_topics.iter().any(|t| t.contains("/select/")));
    assert!(ro_topics.iter().any(|t| t.contains("/cpu_socket_skew/")));
    assert!(ro_topics.iter().any(|t| t.contains("/failed_fans/")));
    assert!(ro_topics.iter().any(|t| t.contains("/power_watts/")));

    let active_msgs =
        build_server_discovery_messages_for_server(&mqtt_cfg, "r730-active", false, false);
    let active_topics: Vec<&str> = active_msgs.iter().map(|(t, _)| t.as_str()).collect();
    assert!(active_topics.iter().any(|t| t.contains("/fan_duty/")));
    assert!(active_topics.iter().any(|t| t.contains("/inlet_boost/")));
    assert!(active_topics
        .iter()
        .any(|t| t.contains("/select/") && t.contains("/profile/")));
    assert!(!active_topics.iter().any(|t| t.contains("/power_watts/")));
}

#[test]
fn test_web_ui_html_avoids_5s_innerhtml_card_wipe_and_uses_incremental_history() {
    let html_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("web")
        .join("index.html");
    let html = fs::read_to_string(&html_path).unwrap();

    // Non-destructive keyed patching (never wiping .grid innerHTML on every poll)
    assert!(html.contains("function patchServerCard("));
    assert!(html.contains("function patchFanTile("));
    assert!(html.contains("function createServerCardSkeleton("));

    // Incremental history polling + new homelab dashboard features
    assert!(html.contains("since_epoch="));
    assert!(html.contains("btn-unit"));
    assert!(html.contains("applyViewMode"));
    assert!(html.contains("canary_remaining_seconds"));
    assert!(html.contains("pid_target_temp_c"));
    assert!(html.contains("openSandboxModal"));
    assert!(html.contains("openOverrideModal"));
    assert!(html.contains("Diagnostics"));
    assert!(html.contains("exhaust_temp_c"));

    // Theme contrast, undistorted responsive SVGs, HTTP clipboard fallback & a11y
    assert!(html.contains("--accent-ink: #ffffff;"));
    assert!(html.contains("--accent-border:"));
    assert!(!html.contains("preserveAspectRatio=\"none\""));
    assert!(html.contains("async function copyToClipboard("));
    assert!(html.contains("prefers-reduced-motion: reduce"));
    assert!(html.contains("e.key !== \"Escape\""));
    assert!(html.contains("sandbox-band-head"));
    assert!(html.contains("data-tbl-override"));
    assert!(html.contains("data-curve-host"));
    assert!(html.contains("chart-crosshair"));
}

#[test]
fn test_failed_fan_zero_rpm_and_degraded_sdr_triggers_boost_and_dell_fallback() {
    let degraded_fan_sdr = "\
Fan1             | 30h | ok  |  7.1 | 3600 RPM
Fan2             | 31h | cr  |  7.1 | 0 RPM
Fan3             | 32h | ok  |  7.1 | 3540 RPM
";
    let parsed = parse_fan_sensors(degraded_fan_sdr);
    assert_eq!(parsed.len(), 3);
    assert!(!parsed[0].degraded);
    assert!(parsed[1].degraded);
    assert_eq!(parsed[1].status, "cr");
    assert_eq!(parsed[1].rpm, 0);

    // Case A: force_static_mode = true -> boosts remaining fans to failed_fan_boost_pct (60%)
    let mut srv_static = make_server();
    srv_static.force_static_mode = true;
    srv_static.detect_failed_fans = true;
    srv_static.failed_fan_boost_pct = 60;
    let mock_a = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, degraded_fan_sdr, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (st_a, snap_a) = control_server_with_snapshot(
        &mock_a,
        &srv_static,
        &initial_state(&srv_static),
        20,
        &mut logger,
        1000.0,
    )
    .unwrap();
    assert_eq!(st_a.mode, ControlMode::Static);
    assert_eq!(st_a.fan_pct, 75); // 15% base + 60% additive failed-fan safety boost
    assert!(snap_a.reason.contains("failed-fan-boost"));
    assert!(snap_a.failed_fans.len() == 1 && snap_a.failed_fans[0].starts_with("Fan2"));

    // Case B: force_static_mode = false -> hands control back to Dell dynamic safety
    let mut srv_dyn = srv_static.clone();
    srv_dyn.force_static_mode = false;
    let mock_b = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, degraded_fan_sdr, ""]);
    let (st_b, snap_b) = control_server_with_snapshot(
        &mock_b,
        &srv_dyn,
        &initial_state(&srv_dyn),
        20,
        &mut logger,
        1000.0,
    )
    .unwrap();
    assert_eq!(st_b.mode, ControlMode::DellDynamic);
    assert_eq!(snap_b.reason, "failed-fan-emergency");

    // Case C: min_fan_rpm_guard flags a slow/stalling fan even when SDR status is "ok"
    let slow_fan_sdr = "Fan1 | 30h | ok | 7.1 | 900 RPM\nFan2 | 31h | ok | 7.1 | 3600 RPM\n";
    let mut srv_min = srv_static;
    srv_min.min_fan_rpm_guard = Some(1200);
    let mock_c = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, slow_fan_sdr, "", ""]);
    let (st_c, snap_c) = control_server_with_snapshot(
        &mock_c,
        &srv_min,
        &initial_state(&srv_min),
        20,
        &mut logger,
        1000.0,
    )
    .unwrap();
    assert_eq!(st_c.fan_pct, 75);
    assert!(snap_c.failed_fans.len() == 1 && snap_c.failed_fans[0].starts_with("Fan1"));
}

#[test]
fn test_exhaust_boost_delta_and_emergency_plus_extra_sdr_and_idrac6_control_sensors() {
    // 1) Custom control_sensors unlocks iDRAC6 ("Ambient Temp", "CPU1 Temp")
    let idrac6_sdr = "\
Ambient Temp     | 04h | ok  |  7.1 | 24 degrees C
CPU1 Temp        | 0Eh | ok  |  3.1 | 63 degrees C
Exhaust Temp     | 01h | ok  |  7.1 | 49 degrees C
PCIe Riser Temp  | 22h | ok  |  7.1 | 66 degrees C
";
    let mut srv = make_server();
    srv.control_sensors = vec!["CPU1 Temp".to_string()];
    srv.exhaust_temp_boost_threshold_c = Some(48);
    srv.exhaust_fan_offset_pct = 10;
    srv.extra_sdr_sensors = vec![ExtraSdrSensorConfig {
        name: "PCIe Riser".to_string(),
        match_pattern: "pcie riser".to_string(),
        fan_curve: vec![
            FanBand {
                temp_gte_c: 0,
                fan_pct: 10,
            },
            FanBand {
                temp_gte_c: 65,
                fan_pct: 40,
            },
        ],
        emergency_threshold_c: Some(80),
    }];

    let mock = MockIpmi::from_outputs(&[idrac6_sdr, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (st, snap) =
        control_server_with_snapshot(&mock, &srv, &initial_state(&srv), 20, &mut logger, 1000.0)
            .unwrap();
    assert_eq!(snap.cpu_temp_c, Some(63));
    assert!(st.exhaust_boost_active);
    // CPU 63C = 15% + exhaust boost 10% = 25%; extra SDR PCIe Riser 66C demands 40% -> max wins (40%)
    assert_eq!(st.fan_pct, 40);
    assert_eq!(snap.extra_sdr_temps_c.get("PCIe Riser"), Some(&66));

    // 2) Exhaust emergency threshold triggers emergency fallback even when CPU is cool
    let hot_exhaust_sdr = "\
Inlet Temp       | 04h | ok  |  7.1 | 24 degrees C
Exhaust Temp     | 01h | ok  |  7.1 | 62 degrees C
CPU1 Temp        | 0Eh | ok  |  3.1 | 50 degrees C
";
    srv.exhaust_emergency_threshold_c = Some(60);
    srv.force_static_mode = false;
    let mock_emerg = MockIpmi::from_outputs(&[hot_exhaust_sdr, SAMPLE_FAN_SDR, ""]);
    let (st_e, snap_e) = control_server_with_snapshot(
        &mock_emerg,
        &srv,
        &initial_state(&srv),
        20,
        &mut logger,
        1030.0,
    )
    .unwrap();
    assert_eq!(st_e.mode, ControlMode::DellDynamic);
    assert_eq!(snap_e.reason, "emergency-enter");
}

#[test]
fn test_linear_curve_interpolation_and_min_delta_throttling() {
    let curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 10,
        },
        FanBand {
            temp_gte_c: 50,
            fan_pct: 10,
        },
        FanBand {
            temp_gte_c: 70,
            fan_pct: 50,
        },
    ];
    // Midpoint between 50C (10%) and 70C (50%) -> 60C should interpolate to 30%
    assert_eq!(interpolate_curve_fan_pct(60, &curve), 30);
    assert_eq!(interpolate_curve_fan_pct(55, &curve), 20);
    assert_eq!(interpolate_curve_fan_pct(75, &curve), 50);

    // min_fan_delta_pct = 3 suppresses a tiny 2% step (e.g., 61C -> 32% when currently 30%)
    let mut srv = make_server();
    srv.fan_curve = curve;
    srv.curve_interpolation = CurveInterpolation::Linear;
    srv.min_fan_delta_pct = 3;

    let sdr_60 = "Temp | 0Eh | ok | 3.1 | 60 degrees C\n";
    let sdr_61 = "Temp | 0Eh | ok | 3.1 | 61 degrees C\n";
    let sdr_62 = "Temp | 0Eh | ok | 3.1 | 62 degrees C\n";
    let mock = MockIpmi::from_outputs(&[
        sdr_60,
        SAMPLE_FAN_SDR,
        "",
        "",
        sdr_61,
        SAMPLE_FAN_SDR,
        sdr_62,
        SAMPLE_FAN_SDR,
        "",
        "",
    ]);
    let mut logger = DebugLogger::new(None);
    let st1 = control_server(&mock, &srv, &initial_state(&srv), 20, &mut logger, 1000.0).unwrap();
    assert_eq!(st1.fan_pct, 30);

    // 61C -> target 32% (delta 2 < min_fan_delta_pct 3) -> holds 30% with zero IPMI writes
    let (st2, snap2) =
        control_server_with_snapshot(&mock, &srv, &st1, 20, &mut logger, 1030.0).unwrap();
    assert_eq!(st2.fan_pct, 30);
    assert_eq!(snap2.reason, "linear-hold");

    // 62C -> target 34% (delta 4 >= 3) -> updates to 34% with linear-up
    let (st3, snap3) =
        control_server_with_snapshot(&mock, &srv, &st2, 20, &mut logger, 1060.0).unwrap();
    assert_eq!(st3.fan_pct, 34);
    assert_eq!(snap3.reason, "linear-up");
}

#[test]
fn test_external_sensors_mqtt_http_prometheus_json_and_stale_failsafe() {
    // 1) Parsers: Plain, JSON dot-path, Prometheus multi-label max
    assert_eq!(
        parse_external_temp(" 67.6 \n", ExternalSensorFormat::Plain, None, None).unwrap(),
        68
    );
    assert_eq!(
        parse_external_temp(
            r#"{"gpu":{"hotspot_c":74.2}}"#,
            ExternalSensorFormat::Json,
            None,
            Some("gpu.hotspot_c"),
        )
        .unwrap(),
        74
    );
    let prom_body = "\
# HELP nvidia_smi_temperature_gpu GPU temp
nvidia_smi_temperature_gpu{gpu=\"0\"} 61
nvidia_smi_temperature_gpu{gpu=\"1\"} 72.4
other_metric 99
";
    assert_eq!(
        parse_external_temp(
            prom_body,
            ExternalSensorFormat::Prometheus,
            Some("nvidia_smi_temperature_gpu"),
            None,
        )
        .unwrap(),
        72
    );

    // 2) Stale-sensor failsafe vs live curve arbitration
    let cfg = ExternalSensorConfig {
        name: "gpu0".to_string(),
        source: ExternalSensorSource::Mqtt {
            topic: "homelab/gpu0/temp".to_string(),
            json_path: None,
        },
        stale_after_seconds: 120,
        stale_fan_pct: 35,
        fan_curve: vec![
            FanBand {
                temp_gte_c: 0,
                fan_pct: 10,
            },
            FanBand {
                temp_gte_c: 70,
                fan_pct: 45,
            },
        ],
        emergency_threshold_c: Some(85),
    };
    let store = ExternalTempStore::new();
    store.record("test-server", "gpu0", 72, 1000.0);

    // Fresh reading (1050s <= 1000 + 120): demands 45%
    let (statuses, req, emerg, any_stale) =
        evaluate_external_sensors("test-server", std::slice::from_ref(&cfg), &store, 1050.0);
    assert_eq!(req, 45);
    assert!(!emerg);
    assert!(!any_stale);
    assert!(!statuses[0].stale);

    // Stale reading (1200s > 1000 + 120): engages stale_fan_pct failsafe (35%)
    let (statuses_stale, req_stale, _, any_stale2) =
        evaluate_external_sensors("test-server", std::slice::from_ref(&cfg), &store, 1200.0);
    assert!(any_stale2);
    assert!(statuses_stale[0].stale);
    assert_eq!(req_stale, 35);

    // End-to-end inside control_server_full: hot GPU raises duty above cool CPU
    let mut srv = make_server();
    srv.external_sensors = vec![cfg];
    let cool_cpu = "Temp | 0Eh | ok | 3.1 | 48 degrees C\n";
    let mock = MockIpmi::from_outputs(&[cool_cpu, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (st, snap) = control_server_full(
        &mock,
        &srv,
        &initial_state(&srv),
        20,
        &mut logger,
        1050.0,
        Some(&store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(st.fan_pct, 45);
    assert!(snap.reason.contains("external-sensor"));
}

#[test]
fn test_quiet_hours_schedule_overnight_wrap_and_emergency_override() {
    let quiet = ScheduleRule {
        name: "quiet-night".to_string(),
        days: vec![0, 1, 2, 3, 4], // Mon..Fri nights
        start_minute: parse_hhmm("22:00").unwrap(),
        end_minute: parse_hhmm("07:00").unwrap(),
        fan_offset_pct: -5,
        min_fan_pct: Some(10),
        max_fan_pct: Some(18),
    };

    // Monday 23:00 -> active
    assert!(active_schedule_at(std::slice::from_ref(&quiet), 0, 23 * 60).is_some());
    // Tuesday 03:00 (overnight wrap from Monday) -> active
    assert!(active_schedule_at(std::slice::from_ref(&quiet), 1, 3 * 60).is_some());
    // Saturday 03:00 (overnight wrap from Friday night!) -> active
    assert!(active_schedule_at(std::slice::from_ref(&quiet), 5, 3 * 60).is_some());
    // Sunday 03:00 (Saturday was not in days) -> inactive
    assert!(active_schedule_at(std::slice::from_ref(&quiet), 6, 3 * 60).is_none());

    // End-to-end: during quiet hours, 67C band (25%) is capped to 18%
    let mut srv = make_server();
    srv.schedules = vec![quiet];
    let warm_sdr = "Temp | 0Eh | ok | 3.1 | 67 degrees C\n";
    let mock_quiet = MockIpmi::from_outputs(&[warm_sdr, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (st_q, snap_q) = control_server_full(
        &mock_quiet,
        &srv,
        &initial_state(&srv),
        20,
        &mut logger,
        1000.0,
        None,
        None,
        Some((0, 23 * 60)),
    )
    .unwrap();
    assert_eq!(st_q.fan_pct, 18);
    assert_eq!(snap_q.active_schedule.as_deref(), Some("quiet-night"));

    // Safety invariant: emergency temp (80C >= 75C) ALWAYS bypasses quiet-hours cap!
    srv.force_static_mode = false;
    let hot_sdr = "Temp | 0Eh | ok | 3.1 | 80 degrees C\n";
    let mock_emerg = MockIpmi::from_outputs(&[hot_sdr, SAMPLE_FAN_SDR, ""]);
    let (st_e, snap_e) = control_server_full(
        &mock_emerg,
        &srv,
        &st_q,
        20,
        &mut logger,
        1030.0,
        None,
        None,
        Some((0, 23 * 60)),
    )
    .unwrap();
    assert_eq!(st_e.mode, ControlMode::DellDynamic);
    assert_eq!(snap_e.reason, "emergency-enter");
}

#[test]
fn test_per_fan_zone_offsets_and_local_open_ipmi_cipher_port_and_batch_mode() {
    // 1) Local -I open IPMI args omit -H/-U/-E; lanplus supports -C cipher and -p port
    let mut local_srv = make_server();
    local_srv.ipmi_interface = IpmiInterface::Open;
    local_srv.idrac_host = "local".to_string();
    let local_args = build_ipmitool_args(&local_srv, &["sdr", "type", "temperature"]);
    assert_eq!(local_args, vec!["-I", "open", "sdr", "type", "temperature"]);

    let mut lan_srv = make_server();
    lan_srv.ipmi_cipher_suite = Some(3);
    lan_srv.ipmi_port = Some(6230);
    let lan_args = build_ipmitool_args(&lan_srv, &["sdr", "type", "temperature"]);
    assert!(lan_args.windows(2).any(|w| w == ["-C", "3"]));
    assert!(lan_args.windows(2).any(|w| w == ["-p", "6230"]));

    // 2) Power parser handles both DCMI power reading and SDR Pwr Consumption
    let dcmi_out = "    Instantaneous power reading:                   196 Watts\n";
    assert_eq!(parse_power_watts(dcmi_out), Some(196));
    let sdr_pwr = "Pwr Consumption  | 77h | ok  |  7.1 | 154 Watts\n";
    assert_eq!(parse_power_watts(sdr_pwr), Some(154));

    // 3) Per-fan zones + batch mode + poll_power_watts inside control_server_full
    let mut zone_srv = make_server();
    zone_srv.ipmi_batch_mode = true;
    zone_srv.poll_power_watts = true;
    zone_srv.fan_zones = vec![
        FanZoneConfig {
            fan_id: 0x04,
            offset_pct: 10,
            min_pct: Some(20),
            max_pct: None,
            ..FanZoneConfig::default()
        },
        FanZoneConfig {
            fan_id: 0x05,
            offset_pct: 10,
            min_pct: Some(20),
            max_pct: None,
            ..FanZoneConfig::default()
        },
    ];
    let mock = MockIpmi::from_outputs(&[
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        dcmi_out,
        "", // manual mode enable
        "", // 0xff base duty
        "", // zone fan 0x04
        "", // zone fan 0x05
    ]);
    let mut logger = DebugLogger::new(None);
    let (st, snap) = control_server_full(
        &mock,
        &zone_srv,
        &initial_state(&zone_srv),
        20,
        &mut logger,
        1000.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st.fan_pct, 15);
    assert_eq!(snap.power_watts, Some(196));
    let calls = mock.recorded_args();
    // Base fan write (0xff -> 15% = 0x0f), then zone writes (0x04 & 0x05 -> 25% = 0x19)
    assert!(calls
        .iter()
        .any(|c| c == &["raw", "0x30", "0x30", "0x02", "0xff", "0x0f"]));
    assert!(calls
        .iter()
        .any(|c| c == &["raw", "0x30", "0x30", "0x02", "0x04", "0x19"]));
    assert!(calls
        .iter()
        .any(|c| c == &["raw", "0x30", "0x30", "0x02", "0x05", "0x19"]));
}

#[test]
fn test_https_webhooks_formats_and_zero_argv_token_hygiene() {
    let event = AlertEvent {
        event_key: "emergency".to_string(),
        level: "crit".to_string(),
        server: "r730-lab".to_string(),
        title: "Thermal Emergency".to_string(),
        message: "CPU reached 79C".to_string(),
        bypass_cooldown: false,
    };

    // Discord, Pushover, Slack, Telegram, Apprise payload formatting
    for (fmt, expected_key) in [
        (WebhookFormat::Discord, "\"embeds\""),
        (WebhookFormat::Pushover, "\"token\""),
        (WebhookFormat::Slack, "\"text\""),
        (WebhookFormat::Telegram, "\"chat_id\""),
        (WebhookFormat::Apprise, "\"body\""),
    ] {
        let cfg = WebhookConfig {
            name: "test-hook".to_string(),
            enabled: true,
            url: "https://hooks.example.test/secret-path".to_string(),
            format: fmt,
            token: Some(SecretString::new("top-secret-token")),
            auth_header: None,
            user_key: Some(SecretString::new("pushover-user-key")),
            chat_id: Some("123456789".to_string()),
            cooldown_seconds: 300,
            timeout_seconds: 5,
            min_level: "info".to_string(),
            events: Vec::new(),
        };
        let (ct, headers, body) = build_webhook_payload(&cfg, &event);
        assert_eq!(ct, "application/json");
        assert!(
            body.contains(expected_key),
            "format {:?} missing {expected_key}: {body}",
            cfg.format
        );

        // curl stdin config carries URL, headers, and body strictly on stdin (never argv)
        let stdin_cfg = build_curl_stdin_config(&cfg, ct, &headers, &body);
        assert!(stdin_cfg.contains("url = \"https://hooks.example.test/secret-path\""));
        assert!(stdin_cfg.contains("data-raw = "));
        assert!(stdin_cfg.contains("write-out"));
    }
}

#[test]
fn test_opt_in_token_gated_web_override_and_mqtt_subscribe_roundtrip() {
    let srv = make_server();
    let ctrl = ControllerConfig::default();
    let telemetry = Arc::new(RwLock::new(TelemetryState::new(
        &ctrl,
        std::slice::from_ref(&srv),
        1000.0,
        false,
    )));
    let mock = MockIpmi::from_outputs(&[]);

    // 1) Default strictly read-only WebContext rejects POST /api/override with 405
    let ro_ctx = WebContext::read_only(
        Arc::clone(&telemetry),
        Arc::new(vec![srv.clone()]),
        20,
        false,
    );
    let r_ro = route_request_with_body(
        "POST",
        "/api/override",
        None,
        Some(r#"{"server":"test-server","profile":"turbo"}"#),
        &ro_ctx,
        &mock,
    );
    assert_eq!(r_ro.status_code, 405);

    // 2) Token-gated WebContext rejects wrong token (401) and accepts Bearer token (200)
    let overrides = OverrideStore::new();
    let mut rw_ctx = WebContext::read_only(
        Arc::clone(&telemetry),
        Arc::new(vec![srv.clone()]),
        20,
        false,
    );
    rw_ctx.control_token = Some(SecretString::new("my-control-token"));
    rw_ctx.override_store = Some(overrides.clone());
    rw_ctx.override_ttl_minutes = 30;

    let r_unauth = route_request_with_body(
        "POST",
        "/api/override",
        Some("Bearer wrong-token"),
        Some(r#"{"server":"test-server","profile":"turbo"}"#),
        &rw_ctx,
        &mock,
    );
    assert_eq!(r_unauth.status_code, 401);

    let r_ok = route_request_with_body(
        "POST",
        "/api/override",
        Some("Bearer my-control-token"),
        Some(r#"{"server":"test-server","profile":"fixed:42","ttl_minutes":15}"#),
        &rw_ctx,
        &mock,
    );
    assert_eq!(r_ok.status_code, 200);
    let active = overrides.get_active("test-server", 1.0).unwrap();
    assert_eq!(active.mode, OverrideMode::FixedPct(42));
    // Expires automatically after TTL
    assert!(overrides
        .get_active("test-server", active.expires_at_epoch + 1.0)
        .is_none());

    // 3) MQTT SUBSCRIBE packet builder + incoming PUBLISH parser round-trip
    let sub_pkt = build_subscribe_packet(42, &["homelab/gpu0/temp"]).unwrap();
    assert_eq!(sub_pkt[0], 0x82); // SUBSCRIBE QoS 1
    let mut pub_pkt = build_publish_packet("homelab/gpu0/temp", b"68.5", false).unwrap();
    let parsed = drain_incoming_mqtt_publishes(&mut pub_pkt);
    assert_eq!(
        parsed,
        vec![("homelab/gpu0/temp".to_string(), "68.5".to_string())]
    );
}

#[test]
fn test_incremental_history_since_epoch_and_probe_serialization() {
    let srv = make_server();
    let ctrl = ControllerConfig::default();
    let telemetry = Arc::new(RwLock::new(TelemetryState::new(
        &ctrl,
        std::slice::from_ref(&srv),
        1000.0,
        false,
    )));

    for epoch in [1000.0, 1030.0, 1060.0] {
        telemetry.write().unwrap().record_tick(
            &srv.name,
            dell_multi_fan_controller::telemetry::HostTickSnapshot {
                mode: "static".to_string(),
                reason: "hold band".to_string(),
                cpu_temp_c: Some(55),
                fan_pct: 15,
                ..Default::default()
            },
            epoch,
        );
    }

    let ctx = WebContext::read_only(
        Arc::clone(&telemetry),
        Arc::new(vec![srv.clone()]),
        20,
        false,
    );
    let mock = MockIpmi::from_outputs(&[]);

    // Full history (minutes=0) has 3 points; ?since_epoch=1030 returns strictly newer 1 point (1060)
    let full_resp = route_request("GET", "/api/history?server=0&minutes=0", &ctx, &mock);
    assert_eq!(full_resp.status_code, 200);
    let full_json: serde_json::Value = serde_json::from_slice(&full_resp.body).unwrap();
    assert_eq!(full_json["points"].as_array().unwrap().len(), 3);

    let delta_resp = route_request(
        "GET",
        "/api/history?server=0&minutes=0&since_epoch=1030",
        &ctx,
        &mock,
    );
    assert_eq!(delta_resp.status_code, 200);
    let delta_json: serde_json::Value = serde_json::from_slice(&delta_resp.body).unwrap();
    let delta_pts = delta_json["points"].as_array().unwrap();
    assert_eq!(delta_pts.len(), 1);
    assert_eq!(delta_pts[0]["epoch"], 1060.0);
    assert_eq!(delta_json["incremental"], true);

    // Concurrent probe lock returns 429 Too Many Requests for duplicate in-flight probe
    ctx.active_probes.lock().unwrap().insert(0, ());
    let dup_probe = route_request("GET", "/api/probe/0", &ctx, &mock);
    assert_eq!(dup_probe.status_code, 429);
    ctx.active_probes.lock().unwrap().remove(&0);
}

#[test]
fn test_advisor_24h_backtest_replaces_ols_and_skips_pid_hosts() {
    // 1) Deterministic 24h backtest counts transitions/reversals and avg duty
    let curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 10,
        },
        FanBand {
            temp_gte_c: 60,
            fan_pct: 20,
        },
    ];
    let mut samples = Vec::new();
    for i in 0..80 {
        let t = if i % 4 < 2 { 61 } else { 57 }; // crosses 60C / 58C boundary repeatedly
        samples.push(ThermalSample {
            cpu_temp_c: t,
            inlet_temp_c: Some(23),
            fan_pct: if t >= 60 { 20 } else { 10 },
        });
    }
    let stats_tight = backtest_curve(&curve, &samples, 2, 60, Some(1), 60);
    let stats_damped = backtest_curve(&curve, &samples, 4, 300, Some(1), 60);
    assert!(stats_tight.transitions > stats_damped.transitions);

    // 2) Curve Advisor must return None for PID and monitor_only servers
    let mut pid_srv = make_server();
    pid_srv.control_strategy = ControlStrategy::Pid;
    assert!(compute_curve_advice(&pid_srv, &samples).is_none());

    let mut ro_srv = make_server();
    ro_srv.monitor_only = true;
    assert!(compute_curve_advice(&ro_srv, &samples).is_none());
}

#[test]
fn test_presets_defaults_inheritance_probe_generate_config_and_full_example_config() {
    // 1) Full example config must parse and validate cleanly
    let full_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("config")
        .join("servers.full.example.json");
    let (_ctrl, full_servers) = load_config_metadata_only(&full_path).unwrap();
    assert_eq!(full_servers.len(), 4);
    assert_eq!(
        full_servers[0].curve_interpolation,
        CurveInterpolation::Linear
    );
    assert!(!full_servers[0].schedules.is_empty());
    assert!(!full_servers[1].fan_zones.is_empty());
    assert!(!full_servers[1].external_sensors.is_empty());
    assert_eq!(full_servers[2].control_strategy, ControlStrategy::Pid);
    assert_eq!(full_servers[2].ipmi_interface, IpmiInterface::Open);
    assert!(full_servers[3].monitor_only);

    // 2) Preset + top-level defaults inheritance (server override wins over defaults, defaults win over preset)
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("presets.json");
    fs::write(
        &cfg_path,
        json!({
            "defaults": {
                "hysteresis_down_c": 3,
                "poll_power_watts": true
            },
            "servers": [{
                "name": "nvme-box",
                "preset": "nvme-storage",
                "idrac_host": "192.0.2.25",
                "idrac_username": "root",
                "idrac_password": "pw"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let (_c, srvs) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert_eq!(srvs[0].hysteresis_down_c, 3);
    assert!(srvs[0].poll_power_watts);
    assert_eq!(srvs[0].fan_curve.first().unwrap().fan_pct, 25); // from nvme-storage preset

    // 3) ProbeReport::to_starter_config_json produces valid server block parseable inside servers.json
    let srv = make_server();
    let mc_out =
        "Device ID : 32\nFirmware Revision : 2.86\nIPMI Version : 2.0\nManufacturer Name : DELL Inc\n";
    let fru_out = " Product Manufacturer : DELL\n Product Name : PowerEdge R730xd\n";
    let mock = MockIpmi::from_results(vec![
        Ok(mc_out),
        Ok(fru_out),
        Ok(SAMPLE_TEMP_SDR),
        Ok(SAMPLE_FAN_SDR),
        Ok(" 16 05 00 00 00 05 00 01 00 00\n"),
    ]);
    let report = run_probe(&mock, &srv, 20);
    let generated_server_block = report.to_starter_config_json("192.0.2.30", "root");
    let wrapped = format!(r#"{{"servers": [{generated_server_block}]}}"#);
    let gen_path = tmp.path().join("generated.json");
    fs::write(&gen_path, &wrapped).unwrap();
    let (_gc, gsrvs) = load_config_metadata_only(&gen_path).unwrap();
    assert_eq!(gsrvs.len(), 1);
    assert_eq!(gsrvs[0].name, "poweredge-r730xd");
    assert_eq!(gsrvs[0].idrac_host, "192.0.2.30");
    assert!(!gsrvs[0].monitor_only);
}

#[test]
fn test_thermal_hints_config_overrides_hot_reload_and_web_ui_acknowledge_flow() {
    // 1) Config parsing: defaults inheritance + per-server override + range validation
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("hints.json");
    fs::write(
        &cfg_path,
        json!({
            "defaults": {
                "thermal_hints_enabled": true,
                "thermal_hint_skew_threshold_c": 14
            },
            "servers": [
                {
                    "name": "node-1u",
                    "idrac_host": "192.0.2.40",
                    "idrac_username": "root",
                    "idrac_password": "pw",
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
                },
                {
                    "name": "node-muted",
                    "idrac_host": "192.0.2.41",
                    "idrac_username": "root",
                    "idrac_password": "pw",
                    "thermal_hints_enabled": false,
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let (ctrl, srvs) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert!(srvs[0].thermal_hints_enabled);
    assert_eq!(srvs[0].thermal_hint_skew_threshold_c, Some(14));
    assert!(!srvs[1].thermal_hints_enabled);

    // Invalid skew threshold fails cleanly
    let bad_path = tmp.path().join("bad_hints.json");
    fs::write(
        &bad_path,
        json!({
            "servers": [{
                "name": "node-bad",
                "idrac_host": "192.0.2.42",
                "idrac_username": "root",
                "idrac_password": "pw",
                "thermal_hint_skew_threshold_c": 2,
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = load_config_with_env(&bad_path, |_| None).unwrap_err();
    assert!(err.contains("thermal_hint_skew_threshold_c"));

    // 2) TelemetryState respects custom threshold (14C suppresses 12C skew) & hot-reload toggling
    let mut tel = TelemetryState::new(&ctrl, &srvs, 1000.0, false);
    for i in 0..12 {
        let mut temps = std::collections::BTreeMap::new();
        temps.insert("CPU1".to_string(), 66);
        temps.insert("CPU2".to_string(), 54); // 12C skew: >= default 10C, but < custom 14C!
        let tick = dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: "hold band".to_string(),
            cpu_temp_c: Some(66),
            cpu_temps_c: temps,
            inlet_temp_c: Some(22),
            fan_pct: 20,
            ..Default::default()
        };
        let ep = 1000.0 + (i as f64) * 200.0; // spans 2200s (> 30m)
        tel.record_tick("node-1u", tick.clone(), ep);
        tel.record_tick("node-muted", tick, ep);
    }
    assert!(tel.servers[0].thermal_health_hints.is_empty());
    assert!(tel.servers[1].thermal_health_hints.is_empty());

    // Lowering node-1u threshold via hot-reload to 10C immediately surfaces the 12C skew hint
    let mut reloaded = srvs.clone();
    reloaded[0].thermal_hint_skew_threshold_c = Some(10);
    tel.apply_hot_reload_configs(&reloaded, 4000.0);
    assert_eq!(tel.servers[0].thermal_health_hints.len(), 1);
    assert_eq!(
        tel.servers[0].thermal_health_hints[0].code,
        "cpu-socket-skew"
    );
    assert_eq!(
        tel.servers[0].thermal_health_hints[0].median_skew_c,
        Some(12)
    );

    // Disabling hints via hot-reload clears them cleanly
    reloaded[0].thermal_hints_enabled = false;
    tel.apply_hot_reload_configs(&reloaded, 4030.0);
    assert!(tel.servers[0].thermal_health_hints.is_empty());

    // 3) Summary report respects thermal_hints_enabled and thermal_hint_skew_threshold_c
    let mut jsonl = String::new();
    for i in 0..12 {
        let mins = i * 4; // 0m..44m (> 30m span)
        jsonl.push_str(&format!(
            "{{\"ts\":\"2026-04-01T12:{:02}:00Z\",\"server\":\"node-1u\",\"mode\":\"static\",\"reason\":\"hold band\",\"temp_c\":66,\"cpu_temps_c\":{{\"CPU1\":66,\"CPU2\":54}},\"inlet_temp_c\":22,\"fan_pct\":20}}\n",
            mins
        ));
    }
    let summary = dell_multi_fan_controller::summary::LogSummary::from_jsonl(&jsonl);
    let md_muted = summary.to_markdown(Some(&reloaded));
    assert!(!md_muted.contains("Thermal health hint"));
    reloaded[0].thermal_hints_enabled = true;
    reloaded[0].thermal_hint_skew_threshold_c = Some(14); // 12C skew < 14C -> suppressed
    let md_high_thresh = summary.to_markdown(Some(&reloaded));
    assert!(!md_high_thresh.contains("Thermal health hint"));
    reloaded[0].thermal_hint_skew_threshold_c = Some(10); // 12C skew >= 10C -> shown
    let md_active = summary.to_markdown(Some(&reloaded));
    assert!(md_active.contains("Thermal health hint"));

    // 4) Embedded Web UI contains 30d Acknowledge, auto-resurface worsening, top banner, & Table View badge
    let html_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("web")
        .join("index.html");
    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("dmfc-acked-hints"));
    assert!(html.contains("HINT_RESURFACE_DELTA_C"));
    assert!(html.contains("function acknowledgeHint("));
    assert!(html.contains("function unacknowledgeHint("));
    assert!(html.contains("Acknowledge (30d)"));
    assert!(html.contains("data-banner-ack-server"));
    assert!(html.contains(">HINT<"));
}

#[test]
fn test_band_up_events_are_info_and_adaptive_damping_transitions_emit_timeline_events() {
    let srv = make_server();
    let ctrl = ControllerConfig::default();
    let mut tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);

    // 1) Routine band up must emit level = "info" (not "warn")
    tel.record_tick(
        &srv.name,
        dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: "band up".to_string(),
            cpu_temp_c: Some(58),
            fan_pct: 15,
            band_index: 1,
            adaptive_damping_level: 0,
            effective_hysteresis_c: 2,
            effective_dwell_seconds: 180,
            ..Default::default()
        },
        1030.0,
    );
    let band_up_ev = tel
        .events
        .iter()
        .find(|e| e.reason == "band up")
        .expect("expected band up event");
    assert_eq!(band_up_ev.level, "info");

    // 2) Adaptive damping escalation (L0 -> L1) emits a "warn" timeline event
    tel.record_tick(
        &srv.name,
        dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: "hold band".to_string(),
            cpu_temp_c: Some(57),
            fan_pct: 15,
            band_index: 1,
            adaptive_damping_level: 1,
            effective_hysteresis_c: 3,
            effective_dwell_seconds: 360,
            reversals_1h: 4,
            ..Default::default()
        },
        1060.0,
    );
    let damp_up = tel
        .events
        .iter()
        .find(|e| e.reason == "adaptive-damping-up")
        .expect("expected adaptive-damping-up event");
    assert_eq!(damp_up.level, "warn");
    assert!(damp_up.detail.contains("L0 -> L1"));
    assert!(damp_up.detail.contains("3C hyst"));
    assert!(damp_up.detail.contains("360s dwell"));

    // 3) Adaptive damping decay (L1 -> L0) emits an "info" timeline event
    tel.record_tick(
        &srv.name,
        dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: "hold band".to_string(),
            cpu_temp_c: Some(54),
            fan_pct: 10,
            band_index: 0,
            adaptive_damping_level: 0,
            effective_hysteresis_c: 2,
            effective_dwell_seconds: 180,
            reversals_1h: 0,
            ..Default::default()
        },
        5000.0,
    );
    let damp_decay = tel
        .events
        .iter()
        .find(|e| e.reason == "adaptive-damping-decay")
        .expect("expected adaptive-damping-decay event");
    assert_eq!(damp_decay.level, "info");
    assert!(damp_decay.detail.contains("L1 -> L0"));

    // 4) RPM-guard reassert still emits "warn"
    tel.record_tick(
        &srv.name,
        dell_multi_fan_controller::telemetry::HostTickSnapshot {
            mode: "static".to_string(),
            reason: "hold band-rpm-guard-reassert".to_string(),
            cpu_temp_c: Some(54),
            fan_pct: 10,
            band_index: 0,
            max_fan_rpm: Some(10200),
            ..Default::default()
        },
        5030.0,
    );
    let rpm_ev = tel
        .events
        .iter()
        .find(|e| e.reason.contains("rpm-guard"))
        .expect("expected rpm-guard event");
    assert_eq!(rpm_ev.level, "warn");
}

#[test]
fn test_awaiting_config_setup_mode_healthz_status_and_metrics() {
    let mut tel = TelemetryState::awaiting_config(Path::new("/app/config/servers.json"), 1000.0);
    // Even after uptime exceeds stale_threshold_seconds, Setup Mode stays healthy (200 OK)
    // so Unraid / TrueNAS SCALE container healthchecks pass while awaiting initial servers.json.
    let (healthy, payload) = tel.liveness_check(5000.0);
    assert!(healthy);
    assert_eq!(payload["status"], "awaiting_config");
    assert_eq!(payload["awaiting_config"], true);

    let status = tel.status_json(5000.0);
    assert_eq!(status["awaiting_config"], true);
    assert_eq!(status["config_path"], "/app/config/servers.json");
    assert!(status["config_error"].is_null());
    assert_eq!(status["fleet"]["total_servers"], 0);

    // Surface sanitized config validation error if the user saves an invalid draft servers.json.
    tel.set_awaiting_config_error(Some(
        "Failed to parse JSON for 192.0.2.10: expected `,` or `}` at line 12".to_string(),
    ));
    let status_err = tel.status_json(5005.0);
    let err_msg = status_err["config_error"]
        .as_str()
        .expect("expected config_error string");
    assert!(err_msg.contains("expected `,` or `}`"));
    assert!(!err_msg.contains("192.0.2.10"));

    // Verify HTTP router responses in Setup Mode.
    let ctx = WebContext::read_only(Arc::new(RwLock::new(tel)), Arc::new(Vec::new()), 20, false);
    let mock = MockIpmi::from_outputs(&[]);

    let health_resp = route_request("GET", "/healthz", &ctx, &mock);
    assert_eq!(health_resp.status_code, 200);
    let health_json: serde_json::Value =
        serde_json::from_slice(&health_resp.body).expect("valid healthz json");
    assert_eq!(health_json["status"], "awaiting_config");

    let status_resp = route_request("GET", "/api/status", &ctx, &mock);
    assert_eq!(status_resp.status_code, 200);
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_resp.body).expect("valid status json");
    assert_eq!(status_json["awaiting_config"], true);

    let metrics_resp = route_request("GET", "/metrics", &ctx, &mock);
    assert_eq!(metrics_resp.status_code, 200);
    let metrics_txt = String::from_utf8(metrics_resp.body).expect("utf8 metrics");
    assert!(metrics_txt.contains("dmfc_up 1"));
}

#[test]
fn test_parse_chassis_power_status_variants() {
    assert_eq!(
        parse_chassis_power_status("Chassis Power is on\n"),
        Some(ChassisPowerState::On)
    );
    assert_eq!(
        parse_chassis_power_status("Chassis Power is off\r\n"),
        Some(ChassisPowerState::Off)
    );
    assert_eq!(
        parse_chassis_power_status("  chassis power is ON  "),
        Some(ChassisPowerState::On)
    );
    assert_eq!(
        parse_chassis_power_status("Chassis Power is off (standby)"),
        Some(ChassisPowerState::Off)
    );
    assert_eq!(parse_chassis_power_status("Chassis Power is offline"), None);
    assert_eq!(parse_chassis_power_status(""), None);
    assert_eq!(parse_chassis_power_status("No reading"), None);
}

#[test]
fn test_idrac_reachability_and_chassis_power_states_end_to_end() {
    let srv = make_server();
    let ctrl = ControllerConfig {
        loop_interval_seconds: 30,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        debug_log_path: None,
        debug_log_max_mb: 10,
        debug_log_max_files: 3,
        debug_log_mode: DebugLogMode::Changes,
        audit_log_path: None,
        audit_log_max_mb: 10,
        ui_profile: dell_multi_fan_controller::config::UiProfile::Standard,
        ui_profile_from_env: false,
        web_ui_enabled: false,
        web_ui_bind: "127.0.0.1:8080".to_string(),
        web_ui_control_token: None,
        web_ui_require_auth: false,
        web_ui_public_metrics_health: true,
        forward_auth: None,
        override_ttl_minutes: 120,
        config_watch_seconds: 0,
        mqtt: None,
        ha: HaConfig::default(),
        syslog: None,
        webhooks: Vec::new(),
        ..ControllerConfig::default()
    };
    let mut tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);
    let mut logger = DebugLogger::new(None);
    let state = initial_state(&srv);

    // 1. Powered-off host with reachable iDRAC -> host-powered-off info pill, 0 warnings, metrics 1/0.
    let mock_off = MockIpmi::from_outputs(&[POWERED_OFF_TEMP_SDR, "", "Chassis Power is off\n"]);
    let (_, snap_off) =
        control_server_with_snapshot(&mock_off, &srv, &state, 20, &mut logger, 1010.0).unwrap();
    assert_eq!(snap_off.mode, "skip");
    assert_eq!(snap_off.reason, "host-powered-off");
    assert_eq!(snap_off.idrac_reachable, Some(true));
    assert_eq!(snap_off.chassis_power.as_deref(), Some("off"));
    tel.record_tick(&srv.name, snap_off, 1010.0);

    let status_off = tel.status_json(1010.0);
    assert_eq!(status_off["fleet"]["idrac_reachable_servers"], 1);
    assert_eq!(status_off["fleet"]["powered_off_servers"], 1);
    assert_eq!(status_off["fleet"]["warning_count"], 0);
    assert_eq!(status_off["servers"][0]["idrac_reachable"], true);
    assert_eq!(status_off["servers"][0]["chassis_power"], "off");
    assert_eq!(status_off["servers"][0]["warnings"][0]["level"], "info");
    assert_eq!(
        status_off["servers"][0]["warnings"][0]["code"],
        "host-powered-off"
    );
    let prom_off = tel.prometheus_metrics(1010.0);
    assert!(prom_off.contains("dmfc_server_idrac_reachable{server=\"test-server\"} 1\n"));
    assert!(prom_off.contains("dmfc_server_chassis_power_on{server=\"test-server\"} 0\n"));

    // 2. Host is powered ON, iDRAC reachable, but no CPU sensors active (booting/POST or sensor filter mismatch).
    let mock_on_no_cpu =
        MockIpmi::from_outputs(&[POWERED_OFF_TEMP_SDR, "", "Chassis Power is on\n"]);
    let (_, snap_on_no_cpu) =
        control_server_with_snapshot(&mock_on_no_cpu, &srv, &state, 20, &mut logger, 1040.0)
            .unwrap();
    assert_eq!(snap_on_no_cpu.mode, "skip");
    assert_eq!(snap_on_no_cpu.reason, "no-cpu-sensors-host-on");
    assert_eq!(snap_on_no_cpu.idrac_reachable, Some(true));
    assert_eq!(snap_on_no_cpu.chassis_power.as_deref(), Some("on"));
    tel.record_tick(&srv.name, snap_on_no_cpu, 1040.0);

    let status_warn = tel.status_json(1040.0);
    assert_eq!(status_warn["fleet"]["warning_count"], 1);
    assert_eq!(status_warn["servers"][0]["warnings"][0]["level"], "warn");
    assert_eq!(
        status_warn["servers"][0]["warnings"][0]["code"],
        "no-cpu-sensors-host-on"
    );
    assert_eq!(tel.events.front().unwrap().level, "warn");
    assert_eq!(tel.events.front().unwrap().reason, "no-cpu-sensors-host-on");
    let prom_on = tel.prometheus_metrics(1040.0);
    assert!(prom_on.contains("dmfc_server_idrac_reachable{server=\"test-server\"} 1\n"));
    assert!(prom_on.contains("dmfc_server_chassis_power_on{server=\"test-server\"} 1\n"));

    // 3. `chassis power status` unsupported/fails -> graceful fallback to unknown power, iDRAC still reachable.
    let mock_unknown = MockIpmi::from_results(vec![
        Ok(POWERED_OFF_TEMP_SDR),
        Ok(""),
        Err("ipmitool failed rc=1 stderr=Command not supported"),
    ]);
    let (_, snap_unknown) =
        control_server_with_snapshot(&mock_unknown, &srv, &state, 20, &mut logger, 1070.0).unwrap();
    assert_eq!(snap_unknown.mode, "skip");
    assert_eq!(snap_unknown.reason, "no-cpu-sensors");
    assert_eq!(snap_unknown.idrac_reachable, Some(true));
    assert_eq!(snap_unknown.chassis_power, None);
    tel.record_tick(&srv.name, snap_unknown, 1070.0);

    let prom_unknown = tel.prometheus_metrics(1070.0);
    assert!(prom_unknown.contains("dmfc_server_idrac_reachable{server=\"test-server\"} 1\n"));
    assert!(!prom_unknown.contains("dmfc_server_chassis_power_on{server=\"test-server\"}"));

    // 4. iDRAC unreachable -> record_error sets idrac_reachable=false and clears chassis_power.
    tel.record_error(&srv.name, "ipmitool timed out after 20s", 1100.0);
    let status_err = tel.status_json(1100.0);
    assert_eq!(status_err["servers"][0]["idrac_reachable"], false);
    assert!(status_err["servers"][0]["chassis_power"].is_null());
    assert_eq!(status_err["fleet"]["idrac_reachable_servers"], 0);
    let prom_err = tel.prometheus_metrics(1100.0);
    assert!(prom_err.contains("dmfc_server_idrac_reachable{server=\"test-server\"} 0\n"));
    assert!(!prom_err.contains("dmfc_server_chassis_power_on{server=\"test-server\"}"));

    // 5. Running host with active CPU temps sets idrac_reachable=true & chassis_power="on" with NO extra chassis query.
    let mock_active = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let (_, snap_active) =
        control_server_with_snapshot(&mock_active, &srv, &state, 20, &mut logger, 1130.0).unwrap();
    assert_eq!(snap_active.idrac_reachable, Some(true));
    assert_eq!(snap_active.chassis_power.as_deref(), Some("on"));
    assert!(
        !mock_active
            .recorded_args()
            .iter()
            .any(|a| a == &vec!["chassis", "power", "status"]),
        "active hosts must not issue an extra chassis power status IPMI call"
    );
}

#[test]
fn test_mqtt_ha_birth_republish_error_payload_and_instant_profile_feedback() {
    use std::net::TcpListener;
    use std::time::Duration;

    fn read_varint(stream: &mut TcpStream) -> Option<usize> {
        let mut mult: usize = 1;
        let mut val: usize = 0;
        for _ in 0..4 {
            let mut b = [0u8; 1];
            stream.read_exact(&mut b).ok()?;
            val += usize::from(b[0] & 0x7f) * mult;
            if b[0] & 0x80 == 0 {
                return Some(val);
            }
            mult *= 128;
        }
        None
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut srv = make_server();
    srv.name = "compute-1u-01".to_string();
    let mqtt_cfg = MqttConfig {
        enabled: true,
        host: "127.0.0.1".to_string(),
        port,
        username: Some("ha".to_string()),
        password: Some(SecretString::new("mqtt_pw")),
        discovery_prefix: "homeassistant".to_string(),
        topic_prefix: "dell_fan_controller".to_string(),
        client_id: "dmfc-ha-birth-test".to_string(),
        publish_individual_fans: true,
        allow_control: true,
    };

    let birth_topic = ha_birth_topic(&mqtt_cfg);
    let profile_cmd_topic = server_profile_command_topic(&mqtt_cfg, &srv.name);
    let state_topic = server_state_topic(&mqtt_cfg, &srv.name);
    let birth_topic_clone = birth_topic.clone();
    let profile_cmd_clone = profile_cmd_topic.clone();
    let state_topic_clone = state_topic.clone();

    let broker_handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        // Expect CONNECT
        let mut hdr = [0u8; 1];
        sock.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 0x10);
        let rem = read_varint(&mut sock).unwrap();
        let mut connect_body = vec![0u8; rem];
        sock.read_exact(&mut connect_body).unwrap();
        sock.write_all(&[0x20, 0x02, 0x00, 0x00]).unwrap();

        let mut subscribed: Vec<String> = Vec::new();
        let mut published: Vec<(String, String, bool)> = Vec::new();
        let mut sent_profile_cmd = false;
        let mut sent_ha_birth = false;

        while sock.read_exact(&mut hdr).is_ok() {
            let ptype = hdr[0] & 0xf0;
            let retain = (hdr[0] & 0x01) != 0;
            let Some(len) = read_varint(&mut sock) else {
                break;
            };
            let mut body = vec![0u8; len];
            if len > 0 && sock.read_exact(&mut body).is_err() {
                break;
            }
            match ptype {
                0x80 => {
                    // SUBSCRIBE: 2-byte pkt_id followed by (utf8 topic + qos byte) pairs
                    let mut idx = 2usize;
                    while idx + 2 <= body.len() {
                        let tlen = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
                        idx += 2;
                        if idx + tlen < body.len() {
                            subscribed
                                .push(String::from_utf8(body[idx..idx + tlen].to_vec()).unwrap());
                            idx += tlen + 1;
                        } else {
                            break;
                        }
                    }
                }
                0x30 => {
                    let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let topic = String::from_utf8(body[2..2 + tlen].to_vec()).unwrap();
                    let payload = String::from_utf8(body[2 + tlen..].to_vec()).unwrap();
                    published.push((topic.clone(), payload.clone(), retain));

                    // Once the first state tick lands, simulate HA sending a Fan Profile command.
                    if !sent_profile_cmd && topic == state_topic_clone {
                        sent_profile_cmd = true;
                        let pkt =
                            build_publish_packet(&profile_cmd_clone, b"Turbo", false).unwrap();
                        sock.write_all(&pkt).unwrap();
                    } else if sent_profile_cmd
                        && !sent_ha_birth
                        && topic == state_topic_clone
                        && payload.contains("\"profile\":\"Turbo\"")
                    {
                        // Once instant profile echo lands, simulate HA restart birth message.
                        sent_ha_birth = true;
                        let pkt =
                            build_publish_packet(&birth_topic_clone, b"online", false).unwrap();
                        sock.write_all(&pkt).unwrap();
                    }
                }
                0xC0 => {
                    let _ = sock.write_all(&[0xD0, 0x00]);
                }
                0xE0 => break,
                _ => {}
            }
        }
        (subscribed, published)
    });

    let stop = Arc::new(AtomicBool::new(false));
    let overrides = OverrideStore::new();
    let (publisher, mqtt_handle) = spawn_mqtt_client_full(
        mqtt_cfg,
        vec![srv.clone()],
        Arc::clone(&stop),
        Arc::new(AtomicBool::new(true)),
        None,
        Some(overrides.clone()),
        60,
    );

    let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, SAMPLE_FAN_SDR, "", ""]);
    let mut logger = DebugLogger::new(None);
    let (_next, snap) =
        control_server_with_snapshot(&mock, &srv, &initial_state(&srv), 20, &mut logger, 1000.0)
            .unwrap();
    publisher.publish_tick(&srv.name, &snap, srv.emergency_threshold_c);

    // Wait for profile echo + HA birth re-publish, then send an IPMI error payload.
    std::thread::sleep(Duration::from_millis(700));
    publisher.publish_error(&srv.name);
    std::thread::sleep(Duration::from_millis(350));

    stop.store(true, Ordering::SeqCst);
    mqtt_handle.join().unwrap();

    let (subscribed, published) = broker_handle.join().unwrap();
    assert!(subscribed.contains(&birth_topic));
    assert!(subscribed.contains(&profile_cmd_topic));

    // Verify immediate Turbo profile echo occurred on state_topic without another IPMI tick.
    assert!(
        published
            .iter()
            .any(|(t, p, r)| t == &state_topic && *r && p.contains("\"profile\":\"Turbo\"")),
        "expected immediate retained state publish reflecting Turbo profile"
    );

    // Verify HA birth triggered a second discovery publish for both base & individual fan sensors.
    let cpu_disc_count = published
        .iter()
        .filter(|(t, _, _)| t == "homeassistant/sensor/dmfc_compute_1u_01/cpu_temp/config")
        .count();
    assert!(
        cpu_disc_count >= 2,
        "expected >=2 cpu_temp discovery publishes (initial + HA birth), got {cpu_disc_count}"
    );
    let fan_disc_count = published
        .iter()
        .filter(|(t, _, _)| t == "homeassistant/sensor/dmfc_compute_1u_01/fan_fan1/config")
        .count();
    assert!(
        fan_disc_count >= 2,
        "expected >=2 individual fan discovery publishes (initial + HA birth), got {fan_disc_count}"
    );

    // Verify error payload contains explicit `fans: {}` and null numeric fields (no Jinja UndefinedError).
    let err_payload = published
        .iter()
        .rev()
        .find(|(t, p, _)| t == &state_topic && p.contains("\"mode\":\"error\""))
        .map(|(_, p, _)| p.clone())
        .expect("expected error state payload");
    let err_json: serde_json::Value = serde_json::from_str(&err_payload).unwrap();
    assert_eq!(err_json["online"], "OFF");
    assert!(err_json["cpu_temp_c"].is_null());
    assert!(err_json["fans"].is_object());
    assert!(err_json["fans"].as_object().unwrap().is_empty());
}

#[test]
fn test_mqtt_config_from_env_and_fallback() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("no_mqtt_block.json");
    fs::write(
        &cfg_path,
        json!({
            "servers": [{
                "name": "s1",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "pw",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();

    // 1. Auto-builds MQTT config from env vars when servers.json omits `"mqtt"`.
    let (ctrl, _) = load_config_with_env(&cfg_path, |k| match k {
        "MQTT_HOST" => Some("core-mosquitto".to_string()),
        "MQTT_PORT" => Some("1884".to_string()),
        "MQTT_USERNAME" => Some("addons".to_string()),
        "MQTT_PASSWORD" => Some("ha-addon-secret".to_string()),
        "MQTT_ALLOW_CONTROL" => Some("true".to_string()),
        "MQTT_TOPIC_PREFIX" => Some("custom_prefix".to_string()),
        _ => None,
    })
    .unwrap();
    let mqtt = ctrl.mqtt.expect("env MQTT fallback should activate");
    assert_eq!(mqtt.host, "core-mosquitto");
    assert_eq!(mqtt.port, 1884);
    assert_eq!(mqtt.username.as_deref(), Some("addons"));
    assert_eq!(
        mqtt.password.as_ref().map(|p| p.expose()),
        Some("ha-addon-secret")
    );
    assert!(mqtt.allow_control);
    assert_eq!(mqtt.topic_prefix, "custom_prefix");
    assert!(!format!("{mqtt:?}").contains("ha-addon-secret"));

    // 2. MQTT_ENABLED=false suppresses env fallback cleanly.
    let disabled = mqtt_config_from_env(&|k| match k {
        "MQTT_HOST" => Some("core-mosquitto".to_string()),
        "MQTT_ENABLED" => Some("false".to_string()),
        _ => None,
    })
    .unwrap();
    assert!(disabled.is_none());

    // 3. Password without username is rejected.
    let err = mqtt_config_from_env(&|k| match k {
        "MQTT_HOST" => Some("core-mosquitto".to_string()),
        "MQTT_PASSWORD" => Some("secret".to_string()),
        _ => None,
    })
    .unwrap_err();
    assert!(err.contains("MQTT_USERNAME"));
}

#[test]
fn test_demo_state_applies_live_override_profiles() {
    let (_ctrl, _servers, mut state) = build_demo_fixture();
    let overrides = OverrideStore::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();

    overrides.set("compute-1u-01", OverrideMode::Turbo, 3600, now, "mqtt-ha");
    let snaps = tick_demo_state_with_overrides(&mut state, 1, Some(&overrides));
    let c1 = snaps
        .iter()
        .find(|(n, _)| n == "compute-1u-01")
        .map(|(_, s)| s)
        .unwrap();
    assert_eq!(c1.active_override.as_deref(), Some("Turbo"));
    assert!(c1.fan_pct >= 38);
    assert_eq!(c1.mode, "static");

    overrides.set(
        "compute-1u-01",
        OverrideMode::DellAuto,
        3600,
        now,
        "mqtt-ha",
    );
    let snaps2 = tick_demo_state_with_overrides(&mut state, 2, Some(&overrides));
    let c1_auto = snaps2
        .iter()
        .find(|(n, _)| n == "compute-1u-01")
        .map(|(_, s)| s)
        .unwrap();
    assert_eq!(c1_auto.active_override.as_deref(), Some("Dell Auto"));
    assert_eq!(c1_auto.mode, "dell-dynamic");
}

#[test]
fn test_crypto_rfc_test_vectors_and_secret_encryption_roundtrip() {
    // FIPS 180-4 SHA-256("abc")
    assert_eq!(
        hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // RFC 4231 Test Case 2 HMAC-SHA256
    assert_eq!(
        hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 6070 / PBKDF2-HMAC-SHA256 c=1 and c=2
    let mut dk1 = [0u8; 32];
    pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk1);
    assert_eq!(
        hex_encode(&dk1),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    let mut dk2 = [0u8; 32];
    pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk2);
    assert_eq!(
        hex_encode(&dk2),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );

    // RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD test vector
    let key: [u8; 32] =
        hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap()
            .try_into()
            .unwrap();
    let nonce: [u8; 12] = hex_decode("070000004041424344454647")
        .unwrap()
        .try_into()
        .unwrap();
    let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let ct_tag = chacha20_poly1305_encrypt(&key, &nonce, &aad, pt);
    let expected_ct = concat!(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
        "3ff4def08e4b7a9de576d26586cec64b6116",
        "1ae10b594f09e26a7e902ecbd0600691"
    );
    assert_eq!(hex_encode(&ct_tag), expected_ct);
    assert_eq!(
        chacha20_poly1305_decrypt(&key, &nonce, &aad, &ct_tag).unwrap(),
        pt
    );

    // High-level secret envelope encryption round-trip + tamper/wrong-key rejection + plaintext passthrough
    let enc = encrypt_secret_value("MyIdracPass!2026", "master-passphrase");
    assert!(enc.starts_with("dmfc-enc-v1:"));
    assert!(!enc.contains("MyIdracPass"));
    assert_eq!(
        decrypt_secret_value(&enc, Some("master-passphrase")).unwrap(),
        "MyIdracPass!2026"
    );
    assert!(decrypt_secret_value(&enc, Some("wrong-key")).is_err());
    assert!(decrypt_secret_value(&enc, None).is_err());
    assert_eq!(
        decrypt_secret_value("plain-docker-secret\n", None).unwrap(),
        "plain-docker-secret"
    );
}

#[test]
fn test_auth_setup_token_rate_limit_sessions_csrf_and_ha_ingress() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("dmfc-setup-testtoken".to_string()),
        true,
        false,
    ));
    let settings = Arc::new(SettingsStore::with_master_key(
        cfg_path.clone(),
        true,
        Some("test-master-key".to_string()),
    ));
    let tel = Arc::new(RwLock::new(TelemetryState::awaiting_config(
        &cfg_path, 1000.0,
    )));
    let mut ctx = WebContext::read_only(tel, Arc::new(Vec::new()), 20, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.settings = Some(Arc::clone(&settings));
    let noop = MockIpmi::from_outputs(&[]);

    // 1. Missing CSRF header -> 403 Forbidden
    let csrf_fail = route_request_full(
        "POST",
        "/api/auth/setup",
        HttpRequestMeta::default(),
        Some(r#"{"setup_token":"dmfc-setup-testtoken","password":"StrongAdminPassword!"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(csrf_fail.status_code, 403);

    // 2. Cross-origin Origin != Host -> 403 Forbidden
    let origin_fail = route_request_full(
        "POST",
        "/api/auth/setup",
        HttpRequestMeta {
            csrf_header: Some("1"),
            origin_header: Some("http://evil.example.com"),
            host_header: Some("192.0.2.50:8080"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"setup_token":"dmfc-setup-testtoken","password":"StrongAdminPassword!"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(origin_fail.status_code, 403);

    // 3. Wrong setup token -> 401
    let bad_tok = route_request_full(
        "POST",
        "/api/auth/setup",
        HttpRequestMeta {
            csrf_header: Some("1"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"setup_token":"wrong","password":"StrongAdminPassword!"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(bad_tok.status_code, 401);

    // 4. Valid setup token -> 200 + HttpOnly SameSite=Strict session cookie
    let setup_ok = route_request_full(
        "POST",
        "/api/auth/setup",
        HttpRequestMeta {
            csrf_header: Some("1"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"setup_token":"dmfc-setup-testtoken","password":"StrongAdminPassword!"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(setup_ok.status_code, 200);
    let cookie_hdr = setup_ok
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone())
        .expect("expected Set-Cookie header");
    assert!(cookie_hdr.contains("HttpOnly"));
    assert!(cookie_hdr.contains("SameSite=Strict"));
    let cookie_kv = cookie_hdr.split(';').next().unwrap().to_string();

    // 5. Second setup attempt -> 409 Conflict
    let dup_setup = route_request_full(
        "POST",
        "/api/auth/setup",
        HttpRequestMeta {
            csrf_header: Some("1"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"setup_token":"dmfc-setup-testtoken","password":"AnotherPassword!"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(dup_setup.status_code, 409);

    // 6. Unauthenticated GET /api/settings -> 401; with valid cookie -> 200
    let unauth = route_request_full(
        "GET",
        "/api/settings",
        HttpRequestMeta::default(),
        None,
        &ctx,
        &noop,
    );
    assert_eq!(unauth.status_code, 401);
    let authed = route_request_full(
        "GET",
        "/api/settings",
        HttpRequestMeta {
            cookie_header: Some(&cookie_kv),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(authed.status_code, 200);

    // 7. Login rate limiting: 5 failures -> 6th returns 429 + Retry-After
    for _ in 0..5 {
        let r = route_request_full(
            "POST",
            "/api/auth/login",
            HttpRequestMeta {
                csrf_header: Some("1"),
                peer_ip: Some("192.0.2.88"),
                ..HttpRequestMeta::default()
            },
            Some(r#"{"password":"wrong-password"}"#),
            &ctx,
            &noop,
        );
        assert_eq!(r.status_code, 401);
    }
    let limited = route_request_full(
        "POST",
        "/api/auth/login",
        HttpRequestMeta {
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.88"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"password":"StrongAdminPassword!"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(limited.status_code, 429);

    // 8. Change password invalidates previous session cookie
    let changed = route_request_full(
        "POST",
        "/api/auth/change-password",
        HttpRequestMeta {
            csrf_header: Some("1"),
            cookie_header: Some(&cookie_kv),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"current_password":"StrongAdminPassword!","new_password":"NewStrongPassword#2"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(changed.status_code, 200);
    let stale = route_request_full(
        "GET",
        "/api/settings",
        HttpRequestMeta {
            cookie_header: Some(&cookie_kv),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(stale.status_code, 401);

    // 9. Verified HA Ingress proxy (172.30.32.2 + X-Ingress-Path) succeeds; spoofed peer IP fails!
    let ha_ok = route_request_full(
        "GET",
        "/api/settings",
        HttpRequestMeta {
            peer_ip: Some("172.30.32.2"),
            ingress_path: Some("/api/hassio_ingress/token123"),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(ha_ok.status_code, 200);
    let ha_spoof = route_request_full(
        "GET",
        "/api/settings",
        HttpRequestMeta {
            peer_ip: Some("192.0.2.55"),
            ingress_path: Some("/api/hassio_ingress/token123"),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(ha_spoof.status_code, 401);
}

#[test]
fn test_settings_write_only_host_swap_guard_encrypted_secrets_and_cleanup() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("tok".to_string()),
        false,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let session = auth
        .setup_admin(Some("tok"), "AdminPass#123", false, now)
        .unwrap();
    let cookie = format!("dmfc_session={session}");
    let settings = Arc::new(SettingsStore::with_master_key(
        cfg_path.clone(),
        true,
        Some("my-master-key-2026".to_string()),
    ));
    let tel = Arc::new(RwLock::new(TelemetryState::awaiting_config(
        &cfg_path, 1000.0,
    )));
    let mut ctx = WebContext::read_only(tel, Arc::new(Vec::new()), 20, false);
    ctx.auth = Some(auth);
    ctx.settings = Some(Arc::clone(&settings));
    let noop = MockIpmi::from_outputs(&[]);

    // Complete wizard with 2 servers (independent passwords)
    let wiz_body = json!({
        "loop_interval_seconds": 25,
        "servers": [
            {
                "name": "r730xd-main",
                "enabled": true,
                "ipmi_interface": "lanplus",
                "idrac_host": "192.0.2.10",
                "idrac_username": "fanctrl",
                "ipmi_privilege_level": "operator",
                "password_mode": "secret_file",
                "password": "UniqueSecretOne!2026",
                "preset": "quiet-2u",
                "force_static_mode": true,
                "disable_pcie_response": true
            },
            {
                "name": "r630-backup",
                "enabled": true,
                "ipmi_interface": "lanplus",
                "idrac_host": "192.0.2.11",
                "idrac_username": "fanctrl2",
                "password_mode": "secret_file",
                "password": "UniqueSecretTwo!2026",
                "preset": "balanced-1u"
            }
        ]
    })
    .to_string();

    let wiz_resp = route_request_full(
        "POST",
        "/api/wizard/complete",
        HttpRequestMeta {
            csrf_header: Some("1"),
            cookie_header: Some(&cookie),
            ..HttpRequestMeta::default()
        },
        Some(&wiz_body),
        &ctx,
        &noop,
    );
    assert_eq!(wiz_resp.status_code, 200);
    let wiz_text = String::from_utf8(wiz_resp.body).unwrap();
    assert!(!wiz_text.contains("UniqueSecretOne"));
    assert!(!wiz_text.contains("UniqueSecretTwo"));

    // Verify servers.json has ZERO passwords, and .secrets/ files are ChaCha20-Poly1305 encrypted!
    let disk_json = fs::read_to_string(&cfg_path).unwrap();
    assert!(!disk_json.contains("UniqueSecretOne"));
    assert!(!disk_json.contains("UniqueSecretTwo"));
    let sec1 = dir.path().join(".secrets").join("r730xd-main");
    let sec2 = dir.path().join(".secrets").join("r630-backup");
    assert!(fs::read_to_string(&sec1)
        .unwrap()
        .starts_with("dmfc-enc-v1:"));
    assert!(fs::read_to_string(&sec2)
        .unwrap()
        .starts_with("dmfc-enc-v1:"));

    // Verify load_config_with_env decrypts encrypted secret files with DMFC_MASTER_KEY
    let (_, loaded) = load_config_with_env(&cfg_path, |k| {
        if k == "DMFC_MASTER_KEY" {
            Some("my-master-key-2026".to_string())
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(loaded[0].idrac_password.expose(), "UniqueSecretOne!2026");
    assert_eq!(
        loaded[0].ipmi_privilege_level,
        Some(IpmiPrivilegeLevel::Operator)
    );
    assert_eq!(loaded[1].idrac_password.expose(), "UniqueSecretTwo!2026");
    assert!(load_config_with_env(&cfg_path, |_| None).is_err());

    // Host-swap guard on Test Connection: changing IP while reusing saved password MUST be blocked!
    let swap_test = route_request_full(
        "POST",
        "/api/settings/test-server",
        HttpRequestMeta {
            csrf_header: Some("1"),
            cookie_header: Some(&cookie),
            ..HttpRequestMeta::default()
        },
        Some(
            &json!({
                "original_name": "r730xd-main",
                "name": "r730xd-main",
                "ipmi_interface": "lanplus",
                "idrac_host": "198.51.100.99",
                "idrac_username": "fanctrl",
                "password_mode": "keep"
            })
            .to_string(),
        ),
        &ctx,
        &noop,
    );
    assert_eq!(swap_test.status_code, 400);
    assert!(String::from_utf8(swap_test.body)
        .unwrap()
        .contains("Target host, port, or username changed"));

    // Host-swap guard on Save Server: changing IP with blank password MUST also be blocked!
    let swap_save = route_request_full(
        "PUT",
        "/api/settings/server",
        HttpRequestMeta {
            csrf_header: Some("1"),
            cookie_header: Some(&cookie),
            ..HttpRequestMeta::default()
        },
        Some(
            &json!({
                "original_name": "r730xd-main",
                "name": "r730xd-main",
                "enabled": true,
                "ipmi_interface": "lanplus",
                "idrac_host": "198.51.100.99",
                "idrac_username": "fanctrl",
                "password_mode": "keep",
                "preset": "quiet-2u"
            })
            .to_string(),
        ),
        &ctx,
        &noop,
    );
    assert_eq!(swap_save.status_code, 400);

    // Deleting r630-backup automatically removes its orphaned .secrets/ file!
    let del_resp = route_request_full(
        "DELETE",
        "/api/settings/server",
        HttpRequestMeta {
            csrf_header: Some("1"),
            cookie_header: Some(&cookie),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"name":"r630-backup"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(del_resp.status_code, 200);
    assert!(
        !sec2.exists(),
        "deleting server must remove orphaned secret file"
    );
}

#[test]
fn test_ipmi_privilege_flag_and_dedicated_user_provisioning_discards_root() {
    // 1. Verify `-L <LEVEL>` flag in build_ipmitool_args
    let mut srv = make_server();
    srv.ipmi_privilege_level = Some(IpmiPrivilegeLevel::Operator);
    let args = build_ipmitool_args(&srv, &["mc", "info"]);
    let pos = args
        .iter()
        .position(|a| a == "-L")
        .expect("expected -L flag");
    assert_eq!(args[pos + 1], "OPERATOR");

    // 2. Verify user list parsing & slot selection (skips slot 1 & root in slot 2, picks slot 3)
    let user_list = "\
ID  Name             Callin  Link Auth  IPMI Msg   Channel Priv Limit
1                    true    false      false      NO ACCESS
2   root             true    true       true       ADMINISTRATOR
3                    true    false      false      NO ACCESS
4   backup           true    true       true       OPERATOR
";
    let slots = parse_ipmi_user_list(user_list);
    assert_eq!(slots.len(), 4);
    assert_eq!(find_available_user_slot(&slots, "dmfc-fanctrl").unwrap(), 3);
    assert!(find_available_user_slot(&slots, "backup").is_err());

    // 3. Generated IPMI password satisfies 20-byte limit + iDRAC9/10 complexity rules
    let pw = generate_ipmi_password();
    assert_eq!(pw.len(), 20);
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
    assert!(!pw.chars().any(char::is_whitespace));

    // 4. End-to-end POST /api/settings/provision-user: creates slot 3, verifies login, discards root!
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("tok".to_string()),
        false,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let session = auth
        .setup_admin(Some("tok"), "AdminPass#123", false, now)
        .unwrap();
    let cookie = format!("dmfc_session={session}");
    let settings = Arc::new(SettingsStore::with_master_key(cfg_path.clone(), true, None));
    let tel = Arc::new(RwLock::new(TelemetryState::awaiting_config(
        &cfg_path, 1000.0,
    )));
    let mut ctx = WebContext::read_only(tel, Arc::new(Vec::new()), 20, false);
    ctx.auth = Some(auth);
    ctx.settings = Some(settings);

    let mock = MockIpmi::from_outputs(&[
        user_list,
        "",
        "",
        "",
        "",
        "Firmware Revision : 2.86\n",
        "Firmware Revision : 2.86\n",
        "Product Name : PowerEdge R730xd\n",
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        " 16 05 00 00 00 05 00 00 00 00\n",
    ]);

    let resp = route_request_full(
        "POST",
        "/api/settings/provision-user",
        HttpRequestMeta {
            csrf_header: Some("1"),
            cookie_header: Some(&cookie),
            ..HttpRequestMeta::default()
        },
        Some(
            &json!({
                "server_name": "r730xd-main",
                "idrac_host": "192.0.2.10",
                "admin_username": "root",
                "admin_password": "SuperSecretRootPassword!",
                "new_username": "dmfc-fanctrl"
            })
            .to_string(),
        ),
        &ctx,
        &mock,
    );
    assert_eq!(resp.status_code, 200);
    let body_text = String::from_utf8(resp.body).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&body_text).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["slot"], 3);
    assert_eq!(parsed["username"], "dmfc-fanctrl");
    // Omitted privilege_level defaults to administrator (required by Dell iDRAC for OEM 0x30).
    assert_eq!(parsed["privilege_level"], "administrator");
    assert_eq!(parsed["root_discarded"], true);
    assert_eq!(parsed["probe"]["model"], "PowerEdge R730xd");
    assert_eq!(parsed["probe"]["pcie_response_enabled"], true);

    // Secret file contains ONLY the newly generated 20-char password — NEVER root password, and NEVER echoed in HTTP!
    let stored_pw = fs::read_to_string(dir.path().join(".secrets").join("r730xd-main")).unwrap();
    assert_eq!(stored_pw.len(), 20);
    assert_ne!(stored_pw, "SuperSecretRootPassword!");
    assert!(!body_text.contains("SuperSecretRootPassword!"));
    assert!(!body_text.contains(&stored_pw));

    // Completing wizard with `password_mode: "staged_secret"` links the provisioned secret cleanly!
    let finish = route_request_full(
        "POST",
        "/api/wizard/complete",
        HttpRequestMeta {
            csrf_header: Some("1"),
            cookie_header: Some(&cookie),
            ..HttpRequestMeta::default()
        },
        Some(
            &json!({
                "servers": [{
                    "name": "r730xd-main",
                    "enabled": true,
                    "ipmi_interface": "lanplus",
                    "idrac_host": "192.0.2.10",
                    "idrac_username": "dmfc-fanctrl",
                    "ipmi_privilege_level": "administrator",
                    "password_mode": "staged_secret",
                    "preset": "quiet-2u"
                }]
            })
            .to_string(),
        ),
        &ctx,
        &mock,
    );
    assert_eq!(finish.status_code, 200);
    let (_, loaded) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert_eq!(loaded[0].idrac_username, "dmfc-fanctrl");
    assert_eq!(loaded[0].idrac_password.expose(), stored_pw);
    assert_eq!(
        loaded[0].ipmi_privilege_level,
        Some(IpmiPrivilegeLevel::Administrator)
    );
}

fn supermicro_test_server() -> ServerConfig {
    ServerConfig {
        name: "sm-node-01".to_string(),
        enabled: true,
        bmc_vendor: BmcVendor::Supermicro,
        supermicro_zones: vec![0, 1],
        supermicro_auto_mode: None,
        idrac_host: "192.0.2.20".to_string(),
        idrac_username: "fanctl".to_string(),
        idrac_password: SecretString::new("test-pass"),
        hysteresis_down_c: 2,
        min_step_hold_seconds: 120,
        emergency_threshold_c: 75,
        emergency_release_delta_c: 4,
        reassert_static_every_loops: 10,
        fan_curve: vec![
            FanBand {
                temp_gte_c: 0,
                fan_pct: 25,
            },
            FanBand {
                temp_gte_c: 55,
                fan_pct: 45,
            },
            FanBand {
                temp_gte_c: 65,
                fan_pct: 70,
            },
        ],
        ..ServerConfig::default()
    }
}

#[test]
fn supermicro_config_parsing_and_validation() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let raw = json!({
        "servers": [
            {
                "name": "dell-default",
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password_env": "TEST_SM_PW",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 20}]
            },
            {
                "name": "sm-x11",
                "bmc_vendor": "supermicro",
                "supermicro_zones": [0, 1, 0],
                "supermicro_auto_mode": 2,
                "idrac_host": "192.0.2.20",
                "idrac_username": "fanctl",
                "idrac_password_env": "TEST_SM_PW",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 30}]
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();
    let mut env = HashMap::new();
    env.insert("TEST_SM_PW".to_string(), "secret".to_string());

    let lookup = |k: &str| env.get(k).cloned();
    let (_ctrl, servers) = load_config_with_env(&cfg_path, lookup).unwrap();
    assert_eq!(servers[0].bmc_vendor, BmcVendor::Dell);
    assert_eq!(servers[1].bmc_vendor, BmcVendor::Supermicro);
    assert_eq!(servers[1].supermicro_zones, vec![0, 1]);
    assert_eq!(servers[1].supermicro_auto_mode, Some(2));

    // Reject Full manual mode (1) as supermicro_auto_mode.
    let bad_mode = json!({
        "servers": [{
            "name": "sm-bad",
            "bmc_vendor": "supermicro",
            "supermicro_auto_mode": 1,
            "idrac_host": "192.0.2.20",
            "idrac_username": "fanctl",
            "idrac_password_env": "TEST_SM_PW",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 30}]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&bad_mode).unwrap()).unwrap();
    assert!(load_config_with_env(&cfg_path, lookup)
        .unwrap_err()
        .contains("supermicro_auto_mode cannot be 1"));

    // Reject empty supermicro_zones.
    let bad_zones = json!({
        "servers": [{
            "name": "sm-bad-zones",
            "bmc_vendor": "supermicro",
            "supermicro_zones": [],
            "idrac_host": "192.0.2.20",
            "idrac_username": "fanctl",
            "idrac_password_env": "TEST_SM_PW",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 30}]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&bad_zones).unwrap()).unwrap();
    assert!(load_config_with_env(&cfg_path, lookup)
        .unwrap_err()
        .contains("supermicro_zones must not be empty"));
}

#[test]
fn supermicro_mode_helpers_never_restore_full_mode() {
    assert_eq!(parse_supermicro_fan_mode(" 02\n"), Some(2));
    assert_eq!(parse_supermicro_fan_mode("0x0a"), Some(10));
    assert_eq!(parse_supermicro_fan_mode("not-hex"), None);
    assert_eq!(supermicro_mode_name(2), "Optimal");
    assert_eq!(supermicro_mode_name(4), "Heavy IO");
    assert_eq!(supermicro_mode_name(10), "Performance");

    let mut srv = supermicro_test_server();
    // Captured Optimal (0x02) is preserved.
    assert_eq!(effective_supermicro_auto_mode(&srv, Some(2)), 2);
    // Captured Full (0x01) falls back safely to Standard (0x00).
    assert_eq!(effective_supermicro_auto_mode(&srv, Some(1)), 0);
    // Missing capture falls back to Standard (0x00).
    assert_eq!(effective_supermicro_auto_mode(&srv, None), 0);
    // Explicit override always wins.
    srv.supermicro_auto_mode = Some(4);
    assert_eq!(effective_supermicro_auto_mode(&srv, Some(2)), 4);
}

#[test]
fn supermicro_captures_auto_mode_sets_zones_and_restores_on_emergency_and_shutdown() {
    let srv = supermicro_test_server();
    let state = initial_state(&srv);
    let mut logger = DebugLogger::new(None);

    let sm_temp_sdr = "\
CPU Temp         | 01h | ok  |  3.1 | 48 degrees C
System Temp      | 02h | ok  |  7.1 | 31 degrees C
";
    let sm_fan_sdr = "\
FAN1             | 41h | ok  | 29.1 | 1800 RPM
FANA             | 42h | ok  | 29.2 | 1200 RPM
";

    // Tick 1: reads temps, fans, captures prior mode 0x02 (Optimal), checks current mode (0x02),
    // enters Full (0x01) + 2500ms settle, writes zone 0, 200ms pause, writes zone 1 to 25% (0x19).
    let mock1 = MockIpmi::from_outputs(&[sm_temp_sdr, sm_fan_sdr, " 02\n", " 02\n", "", "", ""]);
    let st1 = control_server(&mock1, &srv, &state, 20, &mut logger, 1000.0).unwrap();
    assert!(st1.initialized);
    assert_eq!(st1.saved_supermicro_mode, Some(2));
    assert_eq!(st1.fan_pct, 25);
    assert_eq!(
        mock1.recorded_args(),
        vec![
            vec!["sdr", "type", "temperature"],
            vec!["sdr", "type", "fan"],
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x45", "0x01", "0x01"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x19"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x19"],
        ]
    );
    assert_eq!(mock1.recorded_delays_ms(), vec![2500, 200]);

    // Tick 2: emergency temperature restores captured Optimal (0x02), never Dell 0x30 0x30.
    let hot_sdr = "CPU Temp         | 01h | ok  |  3.1 | 78 degrees C\n";
    let mock2 = MockIpmi::from_outputs(&[hot_sdr, sm_fan_sdr, ""]);
    let st2 = control_server(&mock2, &srv, &st1, 20, &mut logger, 1030.0).unwrap();
    assert_eq!(st2.mode, ControlMode::DellDynamic);
    assert_eq!(
        mock2.recorded_args()[2],
        vec!["raw", "0x30", "0x45", "0x01", "0x02"]
    );

    // Shutdown safety also restores captured Optimal (0x02).
    let mock_shutdown = MockIpmi::from_outputs(&[""]);
    let mut states = HashMap::new();
    states.insert(srv.name.clone(), st1);
    apply_shutdown_safety_with_states(&mock_shutdown, &[srv], Some(&states), 20);
    assert_eq!(
        mock_shutdown.recorded_args(),
        vec![vec!["raw", "0x30", "0x45", "0x01", "0x02"]]
    );
}

#[test]
fn supermicro_already_in_full_falls_back_to_standard_on_shutdown() {
    let srv = supermicro_test_server();
    let state = initial_state(&srv);
    let mut logger = DebugLogger::new(None);
    let sm_temp_sdr = "CPU Temp | 01h | ok | 3.1 | 44 degrees C\n";
    let sm_fan_sdr = "FAN1 | 41h | ok | 29.1 | 1900 RPM\n";

    // BMC reports Full (0x01) at startup — do not save 0x01 as auto mode and skip redundant mode write.
    let mock = MockIpmi::from_outputs(&[sm_temp_sdr, sm_fan_sdr, " 01\n", " 01\n", "", ""]);
    let st = control_server(&mock, &srv, &state, 20, &mut logger, 1000.0).unwrap();
    assert_eq!(st.saved_supermicro_mode, None);
    assert_eq!(mock.recorded_delays_ms(), vec![200]);

    let mock_shutdown = MockIpmi::from_outputs(&[""]);
    let mut states = HashMap::new();
    states.insert(srv.name.clone(), st);
    apply_shutdown_safety_with_states(&mock_shutdown, &[srv], Some(&states), 20);
    assert_eq!(
        mock_shutdown.recorded_args(),
        vec![vec!["raw", "0x30", "0x45", "0x01", "0x00"]]
    );
}

#[test]
fn supermicro_monitor_only_issues_zero_raw_writes() {
    let mut srv = supermicro_test_server();
    srv.monitor_only = true;
    let state = initial_state(&srv);
    let mut logger = DebugLogger::new(None);
    let sm_temp_sdr = "CPU Temp | 01h | ok | 3.1 | 46 degrees C\n";
    let sm_fan_sdr = "FAN1 | 41h | ok | 29.1 | 1800 RPM\n";

    let mock = MockIpmi::from_outputs(&[sm_temp_sdr, sm_fan_sdr]);
    let st = control_server(&mock, &srv, &state, 20, &mut logger, 1000.0).unwrap();
    assert_eq!(st.mode, ControlMode::MonitorOnly);
    assert!(mock
        .recorded_args()
        .iter()
        .all(|args| args.first().map(String::as_str) != Some("raw")));
}

#[test]
fn supermicro_probe_and_provisioning_guard() {
    let srv = supermicro_test_server();
    let mock = MockIpmi::from_results(vec![
        Ok("Manufacturer Name : Supermicro\nFirmware Revision : 1.74\n"),
        Ok("Board Mfg : Supermicro\nBoard Product : X11SSL-F\n"),
        Ok("CPU Temp | 01h | ok | 3.1 | 42 degrees C\n"),
        Ok("FAN1 | 41h | ok | 29.1 | 1800 RPM\n"),
        Ok(" 02\n"),
        Ok(" 32\n"),
        Ok(" 1e\n"),
        Err("ipmitool failed rc=1 stderr=Invalid command (rsp=0xc1)"),
    ]);

    let report = run_probe(&mock, &srv, 10);
    assert_eq!(report.bmc_vendor, "supermicro");
    assert_eq!(
        report.pcie_response_status,
        "0x02 (Optimal); zone 0=50%, zone 1=30%"
    );
    let md = report.to_markdown("sm-node-01");
    assert!(md.contains("Supermicro fan mode"));
    assert!(md.contains("zone 0=50%, zone 1=30%"));
    assert!(!md.contains("Dell 3rd-party PCIe"));
    let starter = report.to_starter_config_json("192.0.2.20", "fanctl");
    assert!(starter.contains("\"bmc_vendor\": \"supermicro\""));
    assert!(starter.contains("\"monitor_only\": true"));
    // Verify Dell PCIe query was never sent.
    let calls = mock.recorded_args();
    assert!(calls.iter().all(|c| !c.contains(&"0xce".to_string())));
    assert!(calls.contains(&vec![
        "raw".to_string(),
        "0x30".to_string(),
        "0x70".to_string(),
        "0x66".to_string(),
        "0x00".to_string(),
        "0x00".to_string()
    ]));
    assert!(calls.contains(&vec![
        "raw".to_string(),
        "0x30".to_string(),
        "0x70".to_string(),
        "0x66".to_string(),
        "0x00".to_string(),
        "0x01".to_string()
    ]));

    // Dedicated iDRAC user provisioning must refuse Supermicro targets cleanly.
    let err =
        provision_dedicated_idrac_user(&mock, &srv, "dmfc-user", IpmiPrivilegeLevel::Operator, 10)
            .unwrap_err();
    assert!(err.contains("only supported for Dell iDRAC"));
}

#[test]
fn supermicro_x10_vcpuvrm_not_misclassified_as_cpu_socket() {
    let x10_temp_sdr = "\
CPU Temp         | 01h | ok  |  3.1 | 50 degrees C
PCH Temp         | 0Ah | ok  |  7.3 | 48 degrees C
System Temp      | 0Bh | ok  |  7.1 | 30 degrees C
Peripheral Temp  | 0Ch | ok  |  7.2 | 39 degrees C
VcpuVRM Temp     | 10h | ok  |  8.1 | 41 degrees C
VmemABVRM Temp   | 12h | ok  |  8.2 | 36 degrees C
DIMMA1 Temp      | B0h | ok  | 32.64 | 34 degrees C
DIMMA2 Temp      | B1h | ns  | 32.65 | No Reading
";
    let (cpu_sensors, all_temps) = parse_temperature_sensors(x10_temp_sdr);
    assert_eq!(cpu_sensors, vec![("CPU Temp".to_string(), 50)]);
    assert!(all_temps
        .iter()
        .any(|(name, t)| name == "VcpuVRM Temp" && *t == 41));

    let x10_fan_sdr = "\
FAN1             | 41h | ok  | 29.1 | 1800 RPM
FAN2             | 42h | ok  | 29.2 | 3100 RPM
FAN3             | 43h | ok  | 29.3 | 3200 RPM
FAN4             | 44h | ok  | 29.4 | 3000 RPM
FAN5             | 45h | ns  | 29.5 | No Reading
";
    let fans = parse_fan_sensors(x10_fan_sdr);
    assert_eq!(fans.len(), 4);
    assert!(fans.iter().all(|f| !f.degraded));
}

#[test]
fn supermicro_fan_zones_apply_per_zone_offsets() {
    let mut srv = supermicro_test_server();
    srv.supermicro_zones = vec![0, 1];
    srv.fan_zones = vec![FanZoneConfig {
        fan_id: 1,
        offset_pct: -10,
        min_pct: Some(20),
        max_pct: Some(80),
        ..FanZoneConfig::default()
    }];

    // Already in Full (0x01) -> skips redundant Full mode write and 2500ms settle delay.
    let mock = MockIpmi::from_outputs(&[" 01\n", "", ""]);
    apply_supermicro_static(&mock, &srv, 40, 20).unwrap();
    assert_eq!(
        mock.recorded_args(),
        vec![
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x28"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x1e"],
        ]
    );
    assert_eq!(mock.recorded_delays_ms(), vec![200]);
}

#[test]
fn supermicro_skips_full_mode_rewrite_when_already_full_and_recovers_on_drift() {
    let srv = supermicro_test_server();

    // Case 1: Already in Full (0x01) during step change -> no mode rewrite, no 2500ms settle.
    let mock_full = MockIpmi::from_outputs(&[" 01\n", "", ""]);
    apply_supermicro_static(&mock_full, &srv, 50, 20).unwrap();
    assert!(!mock_full.recorded_args().contains(&vec![
        "raw".into(),
        "0x30".into(),
        "0x45".into(),
        "0x01".into(),
        "0x01".into()
    ]));
    assert_eq!(mock_full.recorded_delays_ms(), vec![200]);

    // Case 2: BMC drifted back to Standard (0x00) -> re-enters Full + 2500ms settle + writes zones.
    let mock_drift = MockIpmi::from_outputs(&[" 00\n", "", "", ""]);
    apply_supermicro_static(&mock_drift, &srv, 50, 20).unwrap();
    assert_eq!(
        mock_drift.recorded_args(),
        vec![
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x45", "0x01", "0x01"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x32"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x32"],
        ]
    );
    assert_eq!(mock_drift.recorded_delays_ms(), vec![2500, 200]);
}

#[test]
fn supermicro_zone_rejection_reports_actionable_zone_hint() {
    let srv = supermicro_test_server();
    let mock = MockIpmi::from_results(vec![
        Ok(" 01\n"),
        Ok(""),
        Err("ipmitool failed rc=1 stderr=Invalid data field in request (rsp=0xcc)"),
    ]);

    let err = apply_supermicro_static(&mock, &srv, 40, 20).unwrap_err();
    assert!(err.contains("zone 0x01"));
    assert!(err.contains("supermicro_zones"));
    let sanitized = sanitize_command_error(&err);
    assert!(sanitized.contains("zone 0x01"));
    assert!(sanitized.contains("supermicro_zones: [0]"));
}

#[test]
fn supermicro_mqtt_discovery_uses_supermicro_device_metadata() {
    let mqtt_cfg = MqttConfig {
        enabled: true,
        host: "192.0.2.50".to_string(),
        port: 1883,
        username: None,
        password: None,
        client_id: "dmfc-test".to_string(),
        topic_prefix: "dmfc".to_string(),
        discovery_prefix: "homeassistant".to_string(),
        publish_individual_fans: true,
        allow_control: true,
    };

    let msgs = build_server_discovery_messages_for_vendor(
        &mqtt_cfg,
        "truenas-x10",
        false,
        false,
        BmcVendor::Supermicro,
    );
    let reachable = msgs
        .iter()
        .find(|(t, _)| t.ends_with("/reachable/config"))
        .expect("reachable discovery payload");
    let parsed: serde_json::Value = serde_json::from_str(&reachable.1).unwrap();
    assert_eq!(parsed["name"], "BMC Reachable");
    assert_eq!(
        parsed["device"]["manufacturer"],
        "Supermicro (dell-multi-fan-controller)"
    );
    assert_eq!(
        parsed["device"]["model"],
        "Supermicro IPMI Fan Controller (Experimental)"
    );

    let (_topic, fan_payload) = build_fan_discovery_message_for_vendor(
        &mqtt_cfg,
        "truenas-x10",
        "FAN1",
        BmcVendor::Supermicro,
    );
    let fan_json: serde_json::Value = serde_json::from_str(&fan_payload).unwrap();
    assert_eq!(
        fan_json["device"]["manufacturer"],
        "Supermicro (dell-multi-fan-controller)"
    );
    assert_eq!(
        OverrideMode::parse_profile("BMC Auto").unwrap(),
        OverrideMode::DellAuto
    );
}

#[test]
fn supermicro_settings_test_preserves_existing_vendor_and_zones() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let raw = json!({
        "servers": [{
            "name": "truenas-x10",
            "enabled": true,
            "bmc_vendor": "supermicro",
            "supermicro_zones": [0],
            "supermicro_auto_mode": 2,
            "idrac_host": "192.0.2.20",
            "idrac_username": "ADMIN",
            "idrac_password": "secret",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 35}]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();

    let store = SettingsStore::new(cfg_path, true);
    let req = TestServerRequest {
        original_name: Some("truenas-x10".to_string()),
        name: Some("truenas-x10".to_string()),
        bmc_vendor: None,
        supermicro_zones: None,
        ipmi_interface: Some("lanplus".to_string()),
        idrac_host: "192.0.2.20".to_string(),
        idrac_username: "ADMIN".to_string(),
        ipmi_port: None,
        ipmi_cipher_suite: None,
        ipmi_privilege_level: None,
        password_mode: Some("keep".to_string()),
        password: None,
        idrac_password_env: None,
        timeout_seconds: Some(10),
    };
    let resolved = store.resolve_test_server_config(&req).unwrap();
    assert_eq!(resolved.bmc_vendor, BmcVendor::Supermicro);
    assert_eq!(resolved.supermicro_zones, vec![0]);

    // Round-trip save_server with Supermicro vendor, zones, and custom ambient sensors.
    let upsert = ServerUpsertRequest {
        original_name: Some("truenas-x10".to_string()),
        name: "truenas-x10".to_string(),
        enabled: true,
        monitor_only: false,
        bmc_vendor: Some("supermicro".to_string()),
        supermicro_zones: Some(vec![0, 1]),
        supermicro_auto_mode: Some(2),
        inlet_sensor: Some("System Temp".to_string()),
        exhaust_sensor: Some("PCH Temp".to_string()),
        preset: Some("quiet-2u".to_string()),
        ipmi_interface: Some("lanplus".to_string()),
        idrac_host: "192.0.2.20".to_string(),
        idrac_username: "ADMIN".to_string(),
        ipmi_port: None,
        ipmi_cipher_suite: None,
        ipmi_privilege_level: None,
        ipmi_batch_mode: None,
        password_mode: Some("keep".to_string()),
        password: None,
        idrac_password_env: None,
        emergency_threshold_c: Some(75),
        hysteresis_down_c: None,
        min_step_hold_seconds: None,
        force_static_mode: Some(false),
        shutdown_fan_pct: None,
        max_fan_rpm_guard: None,
        poll_power_watts: None,
        detect_failed_fans: None,
        auto_damp_hunting: None,
        disable_pcie_response: Some(false),
        fan_curve: None,
        confirm_timeout_seconds: None,
        ..ServerUpsertRequest::default()
    };
    let view = store.save_server(&upsert).unwrap();
    let saved = &view.servers[0];
    assert_eq!(saved.bmc_vendor, "supermicro");
    assert_eq!(saved.supermicro_zones, vec![0, 1]);
    assert_eq!(saved.supermicro_auto_mode, Some(2));
    assert_eq!(saved.inlet_sensor.as_deref(), Some("System Temp"));
    assert_eq!(saved.exhaust_sensor.as_deref(), Some("PCH Temp"));
}

#[test]
fn custom_inlet_and_exhaust_sensor_mapping_populates_snapshot_and_inherits_defaults() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let raw = json!({
        "defaults": {
            "inlet_sensor": "System Temp"
        },
        "servers": [{
            "name": "truenas-x10",
            "enabled": true,
            "bmc_vendor": "supermicro",
            "monitor_only": true,
            "exhaust_sensor": "PCH Temp",
            "idrac_host": "192.0.2.20",
            "idrac_username": "ADMIN",
            "idrac_password_env": "TEST_SM_PW"
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();
    let mut env = HashMap::new();
    env.insert("TEST_SM_PW".to_string(), "secret".to_string());

    let (_ctrl, servers) = load_config_with_env(&cfg_path, |k| env.get(k).cloned()).unwrap();
    let srv = &servers[0];
    assert_eq!(srv.inlet_sensor.as_deref(), Some("System Temp"));
    assert_eq!(srv.exhaust_sensor.as_deref(), Some("PCH Temp"));

    let x10_temp_sdr = "\
CPU Temp         | 01h | ok  |  3.1 | 52 degrees C
PCH Temp         | 0Ah | ok  |  7.3 | 50 degrees C
System Temp      | 0Bh | ok  |  7.1 | 33 degrees C
Peripheral Temp  | 0Ch | ok  |  7.2 | 41 degrees C
VcpuVRM Temp     | 10h | ok  |  8.1 | 43 degrees C
";
    let x10_fan_sdr = "FAN1             | 41h | ok  | 29.1 | 2200 RPM\n";
    let mock = MockIpmi::from_outputs(&[x10_temp_sdr, x10_fan_sdr]);
    let state = initial_state(srv);
    let mut logger = DebugLogger::new(None);
    let (_st, snap) =
        control_server_with_snapshot(&mock, srv, &state, 20, &mut logger, 1000.0).unwrap();
    assert_eq!(snap.cpu_temp_c, Some(52));
    assert_eq!(snap.inlet_temp_c, Some(33));
    assert_eq!(snap.exhaust_temp_c, Some(50));
}

#[test]
fn independent_fan_zones_config_validation_and_top_level_unused_warning() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let mut env = HashMap::new();
    env.insert("TEST_SM_PW".to_string(), "secret".to_string());
    let lookup = |k: &str| env.get(k).cloned();

    // Case 1: Both Supermicro zones independent with NO top-level fan_curve -> valid & unused=false.
    let omit_top = json!({
        "servers": [{
            "name": "sm-all-indep",
            "bmc_vendor": "supermicro",
            "supermicro_zones": [0, 1],
            "idrac_host": "192.0.2.20",
            "idrac_username": "ADMIN",
            "idrac_password_env": "TEST_SM_PW",
            "fan_zones": [
                {
                    "name": "CPU Cooler",
                    "fan_id": 0,
                    "sensors": ["CPU Temp"],
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 30}, {"temp_gte_c": 60, "fan_pct": 65}],
                    "fans": ["FAN1"],
                    "min_fan_rpm_guard": 1200,
                    "max_fan_rpm_guard": 5500
                },
                {
                    "name": "Drive Bays",
                    "fan_id": 1,
                    "sensors": ["System Temp", "PCH Temp"],
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 25}, {"temp_gte_c": 45, "fan_pct": 55}],
                    "stale_fan_pct": 50,
                    "fans": ["FAN2", "FAN3", "FAN4"],
                    "min_fan_rpm_guard": 500,
                    "max_fan_rpm_guard": 3800
                }
            ]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&omit_top).unwrap()).unwrap();
    let (ctrl, servers) = load_config_with_env(&cfg_path, lookup).unwrap();
    assert!(servers[0].all_zones_independent());
    assert!(!servers[0].top_level_curve_unused);
    assert!(!servers[0].fan_curve.is_empty());

    // Case 2: All zones independent AND top-level fan_curve present -> emits info warning in telemetry.
    let with_top = json!({
        "servers": [{
            "name": "sm-unused-top",
            "bmc_vendor": "supermicro",
            "supermicro_zones": [0, 1],
            "idrac_host": "192.0.2.20",
            "idrac_username": "ADMIN",
            "idrac_password_env": "TEST_SM_PW",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 40}],
            "fan_zones": [
                {
                    "fan_id": 0,
                    "sensors": ["CPU Temp"],
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 30}]
                },
                {
                    "fan_id": 1,
                    "sensors": ["System Temp"],
                    "fan_curve": [{"temp_gte_c": 0, "fan_pct": 25}]
                }
            ]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&with_top).unwrap()).unwrap();
    let (_c2, s2) = load_config_with_env(&cfg_path, lookup).unwrap();
    assert!(s2[0].top_level_curve_unused);
    let mut tele = TelemetryState::new(&ctrl, &s2, 1000.0, false);
    tele.servers[0].recompute_warnings();
    assert!(tele.servers[0]
        .warnings
        .iter()
        .any(|w| w.code == "top-level-curve-unused" && w.level == "info"));

    // Case 3: fan_curve without sensors must fail validation.
    let missing_sensors = json!({
        "servers": [{
            "name": "sm-bad-zone",
            "bmc_vendor": "supermicro",
            "idrac_host": "192.0.2.20",
            "idrac_username": "ADMIN",
            "idrac_password_env": "TEST_SM_PW",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 30}],
            "fan_zones": [{"fan_id": 1, "fan_curve": [{"temp_gte_c": 0, "fan_pct": 25}]}]
        }]
    });
    fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&missing_sensors).unwrap(),
    )
    .unwrap();
    assert!(load_config_with_env(&cfg_path, lookup)
        .unwrap_err()
        .contains("requires non-empty 'sensors'"));
}

#[test]
fn independent_zone_strict_isolation_hysteresis_stale_fallback_rpm_guards_and_metrics() {
    let mut srv = supermicro_test_server();
    srv.name = "truenas-2u".to_string();
    srv.supermicro_zones = vec![0, 1];
    // Top-level curve drives Zone 0 (CPU): 0C -> 30%, 60C -> 60%
    srv.fan_curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 30,
        },
        FanBand {
            temp_gte_c: 60,
            fan_pct: 60,
        },
    ];
    // Zone-only external sensor (no top-level fan_curve): stale_fan_pct=65 must ONLY affect Zone 1!
    srv.external_sensors = vec![ExternalSensorConfig {
        name: "hdd-max".to_string(),
        source: ExternalSensorSource::Mqtt {
            topic: "truenas/hdd/max_c".to_string(),
            json_path: None,
        },
        stale_after_seconds: 120,
        stale_fan_pct: 65,
        fan_curve: Vec::new(),
        emergency_threshold_c: Some(60),
    }];
    // Zone 0 offset=0 just labels FAN1 + sets small-CPU-cooler RPM guard (min 1200).
    // Zone 1 runs independently off System Temp + hdd-max with 80mm case fan RPM guard (min 500).
    srv.fan_zones = vec![
        FanZoneConfig {
            fan_id: 0,
            name: Some("CPU".to_string()),
            fans: vec!["FAN1".to_string()],
            min_fan_rpm_guard: Some(1200),
            max_fan_rpm_guard: Some(5500),
            ..FanZoneConfig::default()
        },
        FanZoneConfig {
            fan_id: 1,
            name: Some("Drive Bays".to_string()),
            sensors: vec!["hdd-max".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 25,
                },
                FanBand {
                    temp_gte_c: 38,
                    fan_pct: 45,
                },
                FanBand {
                    temp_gte_c: 44,
                    fan_pct: 70,
                },
            ],
            hysteresis_down_c: Some(2),
            min_step_hold_seconds: Some(120),
            stale_fan_pct: Some(55),
            emergency_threshold_c: Some(58),
            fans: vec!["FAN2".to_string(), "FAN3".to_string(), "FAN4".to_string()],
            min_fan_rpm_guard: Some(500),
            max_fan_rpm_guard: Some(3800),
            ..FanZoneConfig::default()
        },
    ];

    let ext_store = ExternalTempStore::new();
    // Fresh HDD reading at 45C -> Zone 1 demands 70% (0x46), while CPU 48C -> Zone 0 at 30% (0x1e).
    ext_store.record("truenas-2u", "hdd-max", 45, 1000.0);

    let sdr_temp = "\
CPU Temp         | 01h | ok  |  3.1 | 48 degrees C
System Temp      | 0Bh | ok  |  7.1 | 32 degrees C
";
    // FAN2 at 800 RPM is healthy for Zone 1 (min 500), even though below Zone 0's 1200 min guard!
    let sdr_fan = "\
FAN1             | 41h | ok  | 29.1 | 1800 RPM
FAN2             | 42h | ok  | 29.2 | 800 RPM
FAN3             | 43h | ok  | 29.3 | 1200 RPM
FAN4             | 44h | ok  | 29.4 | 1150 RPM
";

    let mut logger = DebugLogger::new(None);
    let st0 = initial_state(&srv);
    let mock1 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan, " 00\n", " 00\n", "", "", ""]);
    let (st1, snap1) = control_server_full(
        &mock1,
        &srv,
        &st0,
        20,
        &mut logger,
        1000.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    assert!(snap1.failed_fans.is_empty());
    assert_eq!(snap1.fans[0].zone.as_deref(), Some("CPU"));
    assert_eq!(snap1.fans[1].zone.as_deref(), Some("Drive Bays"));
    assert_eq!(snap1.fan_pct, 30);
    assert_eq!(
        mock1.recorded_args(),
        vec![
            vec!["sdr", "type", "temperature"],
            vec!["sdr", "type", "fan"],
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x45", "0x01", "0x01"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x1e"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x46"],
        ]
    );

    // Check Prometheus zone gauges!
    let ctrl = ControllerConfig::default();
    let mut tele = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);
    tele.record_tick("truenas-2u", snap1, 1000.0);
    let prom = tele.prometheus_metrics(1000.0);
    assert!(prom.contains("dmfc_server_zone_fan_duty_percent{server=\"truenas-2u\",zone=\"Drive Bays\",fan_id=\"1\"} 70"));
    assert!(prom.contains(
        "dmfc_server_zone_temp_celsius{server=\"truenas-2u\",zone=\"Drive Bays\",fan_id=\"1\"} 45"
    ));

    // Tick 2 (t=1060, dwell 120s not elapsed yet): HDD drops to 40C (below 44-2=42), holds 70% (no write!).
    ext_store.record("truenas-2u", "hdd-max", 40, 1060.0);
    let mock2 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan]);
    let (st2, snap2) = control_server_full(
        &mock2,
        &srv,
        &st1,
        20,
        &mut logger,
        1060.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(mock2.recorded_args().len(), 2); // No IPMI writes during hold!
    assert_eq!(snap2.zones[1].fan_pct, 70);

    // Tick 3 (t=1130, dwell elapsed): Zone 1 steps down to 45% (0x2d) even though Zone 0 stays at 30%!
    ext_store.record("truenas-2u", "hdd-max", 40, 1130.0);
    let mock3 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan, " 01\n", "", ""]);
    let (st3, snap3) = control_server_full(
        &mock3,
        &srv,
        &st2,
        20,
        &mut logger,
        1130.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap3.zones[1].fan_pct, 45);
    assert_eq!(
        mock3.recorded_args(),
        vec![
            vec!["sdr", "type", "temperature"],
            vec!["sdr", "type", "fan"],
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x1e"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x2d"],
        ]
    );

    // Tick 4 (t=1300, hdd-max is now STALE > 120s):
    // Zone 1 MUST fall back to hdd-max's stale_fan_pct (65% = 0x41) and NOT bleed into Zone 0 (stays 30% = 0x1e)!
    let mock4 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan, " 01\n", "", ""]);
    let (st4, snap4) = control_server_full(
        &mock4,
        &srv,
        &st3,
        20,
        &mut logger,
        1300.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap4.fan_pct, 30);
    assert_eq!(snap4.zones[1].fan_pct, 65);
    assert!(snap4.zones[1].stale);
    assert_eq!(
        mock4.recorded_args()[3],
        vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x1e"]
    );
    assert_eq!(
        mock4.recorded_args()[4],
        vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x41"]
    );

    // Tick 5: Zone 1 hits emergency_threshold_c (58C) -> overrides ALL zones back to captured Standard (0x00).
    ext_store.record("truenas-2u", "hdd-max", 58, 1330.0);
    let mock5 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan, ""]);
    let (st5, _snap5) = control_server_full(
        &mock5,
        &srv,
        &st4,
        20,
        &mut logger,
        1330.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(st5.mode, ControlMode::DellDynamic);
    assert_eq!(
        mock5.recorded_args()[2],
        vec!["raw", "0x30", "0x45", "0x01", "0x00"]
    );
}

#[test]
fn dell_independent_zone_and_per_zone_min_rpm_guard_trigger() {
    let mut srv = make_server();
    srv.force_static_mode = true;
    srv.fan_curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 20,
        },
        FanBand {
            temp_gte_c: 65,
            fan_pct: 50,
        },
    ];
    srv.fan_zones = vec![
        FanZoneConfig {
            fan_id: 0x00,
            name: Some("CPU".to_string()),
            fans: vec!["Fan1".to_string()],
            min_fan_rpm_guard: Some(1500),
            ..FanZoneConfig::default()
        },
        FanZoneConfig {
            fan_id: 0x04,
            name: Some("PCIe".to_string()),
            sensors: vec!["Exhaust Temp".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 30,
                },
                FanBand {
                    temp_gte_c: 30,
                    fan_pct: 55,
                },
            ],
            fans: vec!["Fan2".to_string()],
            min_fan_rpm_guard: Some(800),
            ..FanZoneConfig::default()
        },
    ];

    let sdr_fan_ok = "\
Fan1             | 30h | ok  |  7.1 | 1800 RPM
Fan2             | 31h | ok  |  7.1 | 1000 RPM
";
    let mock = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, sdr_fan_ok, "", "", ""]);
    let st0 = initial_state(&srv);
    let mut logger = DebugLogger::new(None);
    let (_st1, snap1) =
        control_server_full(&mock, &srv, &st0, 20, &mut logger, 1000.0, None, None, None).unwrap();
    assert!(snap1.failed_fans.is_empty());
    // Exhaust Temp is 31C -> PCIe fan_id 0x04 gets 55% (0x37) while base 0xff gets 20% (0x14).
    assert_eq!(
        mock.recorded_args()[2..],
        vec![
            vec!["raw", "0x30", "0x30", "0x01", "0x00"],
            vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x14"],
            vec!["raw", "0x30", "0x30", "0x02", "0x04", "0x37"],
        ]
    );

    // Now Fan1 drops to 1100 RPM (< Zone 0 min_fan_rpm_guard 1500) -> flagged as failed,
    // while Fan2 at 1000 RPM (>= Zone 0x04 min 800) stays healthy.
    let sdr_fan_slow = "\
Fan1             | 30h | ok  |  7.1 | 1100 RPM
Fan2             | 31h | ok  |  7.1 | 1000 RPM
";
    let mock2 = MockIpmi::from_outputs(&[SAMPLE_TEMP_SDR, sdr_fan_slow, "", "", ""]);
    let (_st2, snap2) = control_server_full(
        &mock2,
        &srv,
        &st0,
        20,
        &mut logger,
        1030.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap2.failed_fans.len(), 1);
    assert!(snap2.failed_fans[0].contains("Fan1"));
}

#[test]
fn independent_zones_linear_curve_emergency_release_hysteresis_override_and_failed_fan_boost() {
    let mut srv = supermicro_test_server();
    srv.name = "sm-all-indep".to_string();
    srv.supermicro_zones = vec![0, 1];
    srv.emergency_threshold_c = 75;
    srv.emergency_release_delta_c = 4;
    srv.failed_fan_boost_pct = 20;
    srv.fan_zones = vec![
        FanZoneConfig {
            fan_id: 0,
            name: Some("CPU".to_string()),
            sensors: vec!["CPU Temp".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 40,
                    fan_pct: 20,
                },
                FanBand {
                    temp_gte_c: 60,
                    fan_pct: 60,
                },
            ],
            curve_interpolation: Some(CurveInterpolation::Linear),
            fans: vec!["FAN1".to_string()],
            ..FanZoneConfig::default()
        },
        FanZoneConfig {
            fan_id: 1,
            name: Some("Drives".to_string()),
            sensors: vec!["System Temp".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 30,
                },
                FanBand {
                    temp_gte_c: 45,
                    fan_pct: 50,
                },
            ],
            emergency_threshold_c: Some(58),
            fans: vec!["FAN2".to_string()],
            ..FanZoneConfig::default()
        },
    ];
    assert!(srv.all_zones_independent());

    let sdr_fan_ok = "\
FAN1             | 41h | ok  | 29.1 | 1800 RPM
FAN2             | 42h | ok  | 29.2 | 1200 RPM
";
    // Tick 1: CPU 50C -> linear 40% (0x28); System 35C -> step 30% (0x1e).
    let sdr_t1 = "\
CPU Temp         | 01h | ok  |  3.1 | 50 degrees C
System Temp      | 0Bh | ok  |  7.1 | 35 degrees C
";
    let mut logger = DebugLogger::new(None);
    let st0 = initial_state(&srv);
    let mock1 = MockIpmi::from_outputs(&[sdr_t1, sdr_fan_ok, " 00\n", " 00\n", "", "", ""]);
    let (st1, snap1) = control_server_full(
        &mock1,
        &srv,
        &st0,
        20,
        &mut logger,
        1000.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap1.zones[0].fan_pct, 40);
    assert_eq!(snap1.zones[1].fan_pct, 30);

    // Tick 2: Fixed 65% override writes once across both independent zones.
    let overrides = OverrideStore::new();
    overrides.set(
        "sm-all-indep",
        OverrideMode::FixedPct(65),
        300,
        1030.0,
        "test",
    );
    let mock2 = MockIpmi::from_outputs(&[sdr_t1, sdr_fan_ok, " 01\n", "", ""]);
    let (st2, snap2) = control_server_full(
        &mock2,
        &srv,
        &st1,
        20,
        &mut logger,
        1030.0,
        None,
        Some(&overrides),
        None,
    )
    .unwrap();
    assert_eq!(snap2.zones[0].fan_pct, 65);
    assert_eq!(snap2.zones[1].fan_pct, 65);
    assert_eq!(mock2.recorded_args().len(), 5);

    // Tick 3: Same steady override held -> zero redundant IPMI writes!
    let mock3 = MockIpmi::from_outputs(&[sdr_t1, sdr_fan_ok]);
    let (st3, snap3) = control_server_full(
        &mock3,
        &srv,
        &st2,
        20,
        &mut logger,
        1060.0,
        None,
        Some(&overrides),
        None,
    )
    .unwrap();
    assert_eq!(mock3.recorded_args().len(), 2);
    assert_eq!(snap3.zones[0].fan_pct, 65);

    // Tick 4: Zone 1 hits emergency_threshold_c=58C (CPU still cool at 50C) -> enters auto mode.
    overrides.clear("sm-all-indep");
    let sdr_emerg = "\
CPU Temp         | 01h | ok  |  3.1 | 50 degrees C
System Temp      | 0Bh | ok  |  7.1 | 58 degrees C
";
    let mock4 = MockIpmi::from_outputs(&[sdr_emerg, sdr_fan_ok, ""]);
    let (st4, snap4) = control_server_full(
        &mock4,
        &srv,
        &st3,
        20,
        &mut logger,
        1090.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st4.mode, ControlMode::DellDynamic);
    assert_eq!(snap4.reason, "emergency-enter");

    // Tick 5: Zone 1 cools only 2C to 56C (> 58 - 4 = 54C) -> stays in await-recovery!
    let sdr_warm = "\
CPU Temp         | 01h | ok  |  3.1 | 50 degrees C
System Temp      | 0Bh | ok  |  7.1 | 56 degrees C
";
    let mock5 = MockIpmi::from_outputs(&[sdr_warm, sdr_fan_ok]);
    let (st5, snap5) = control_server_full(
        &mock5,
        &srv,
        &st4,
        20,
        &mut logger,
        1120.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st5.mode, ControlMode::DellDynamic);
    assert_eq!(snap5.reason, "await-recovery");

    // Tick 6: Zone 1 cools to 54C (<= 58 - 4) -> exits emergency cleanly back to static!
    let sdr_cool = "\
CPU Temp         | 01h | ok  |  3.1 | 50 degrees C
System Temp      | 0Bh | ok  |  7.1 | 54 degrees C
";
    let mock6 = MockIpmi::from_outputs(&[sdr_cool, sdr_fan_ok, " 00\n", "", "", ""]);
    let (st6, snap6) = control_server_full(
        &mock6,
        &srv,
        &st5,
        20,
        &mut logger,
        1150.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st6.mode, ControlMode::Static);
    assert_eq!(snap6.reason, "emergency-exit");
    assert_eq!(snap6.fan_pct, 50);

    // Tick 7: Under force_static_mode, a failed fan boosts ALL independent zones immediately.
    // Note: Tick 6 exited at 54C (Zone 1 band 1 = 50%), and only 30s elapsed (< 180s dwell),
    // so Zone 1 holds 50% + 20% failed-fan boost = 70%.
    srv.force_static_mode = true;
    let sdr_fan_fail = "\
FAN1             | 41h | ok  | 29.1 | 1800 RPM
FAN2             | 42h | cr  | 29.2 | 0 RPM
";
    let mock7 = MockIpmi::from_outputs(&[sdr_t1, sdr_fan_fail, " 01\n", "", ""]);
    let (_st7, snap7) = control_server_full(
        &mock7,
        &srv,
        &st6,
        20,
        &mut logger,
        1180.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(snap7.reason.contains("failed-fan-boost"));
    // Zone 0: max(40+20, top 60) = 60%; Zone 1: max(50+20, top 50) = 70%.
    assert_eq!(snap7.zones[0].fan_pct, 60);
    assert_eq!(snap7.zones[1].fan_pct, 70);
}

#[test]
fn external_http_chunked_large_netdata_response_and_prometheus_label_selector() {
    // 1. Chunked HTTP response splitting right in the middle of a Prometheus metric line.
    let chunk1 = b"netdata_smartd_log_temperature_celsius{dimension=\"sda\"} 38.0\nnetdata_smartd_log_tempera";
    let chunk2 = b"ture_celsius{dimension=\"sdb\"} 43.4 1703500000000\n";
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk1.len(),
        std::str::from_utf8(chunk1).unwrap(),
        chunk2.len(),
        std::str::from_utf8(chunk2).unwrap()
    );
    let body = decode_http_response(raw.as_bytes()).unwrap();
    let max_disk = parse_external_temp(
        &body,
        ExternalSensorFormat::Prometheus,
        Some("netdata_smartd_log_temperature_celsius"),
        None,
    )
    .unwrap();
    assert_eq!(max_disk, 43);

    // 2. PromQL-style label filtering ignores non-matching label series (e.g. limit_max=70C).
    let smartctl_prom = "\
# TYPE smartctl_device_temperature gauge
smartctl_device_temperature{device=\"sda\",temperature_type=\"current\"} 37
smartctl_device_temperature{device=\"sdb\",temperature_type=\"current\"} 41
smartctl_device_temperature{device=\"sda\",temperature_type=\"limit_max\"} 70
smartctl_device_temperature{device=\"sda1\",temperature_type=\"current\"} 55
";
    let current_only = parse_external_temp(
        smartctl_prom,
        ExternalSensorFormat::Prometheus,
        Some("smartctl_device_temperature{temperature_type=\"current\",device=\"sda\"}"),
        None,
    )
    .unwrap();
    assert_eq!(current_only, 37);
    let all_current = parse_external_temp(
        smartctl_prom,
        ExternalSensorFormat::Prometheus,
        Some("smartctl_device_temperature{temperature_type=\"current\"}"),
        None,
    )
    .unwrap();
    assert_eq!(all_current, 55);
    let unfiltered = parse_external_temp(
        smartctl_prom,
        ExternalSensorFormat::Prometheus,
        Some("smartctl_device_temperature"),
        None,
    )
    .unwrap();
    assert_eq!(unfiltered, 70);

    // 3. Live local TCP server sending >1.5 MB chunked Netdata-like Prometheus response.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = listener.accept().unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = stream.read(&mut req_buf);
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .unwrap();
        let filler = "netdata_system_cpu_percentage{dimension=\"idle\"} 95.0\n".repeat(400);
        let chunk_hdr = format!("{:x}\r\n", filler.len());
        for _ in 0..75 {
            stream.write_all(chunk_hdr.as_bytes()).unwrap();
            stream.write_all(filler.as_bytes()).unwrap();
            stream.write_all(b"\r\n").unwrap();
        }
        let tail = "smartctl_device_temperature{device=\"sda\",temperature_type=\"current\"} 44\n";
        stream
            .write_all(format!("{:x}\r\n{tail}\r\n0\r\n\r\n", tail.len()).as_bytes())
            .unwrap();
    });

    let url = format!("http://127.0.0.1:{port}/api/v1/allmetrics?format=prometheus");
    let fetched = fetch_url_body(&url, 5).unwrap();
    server_thread.join().unwrap();
    assert!(fetched.len() > 1_500_000);
    let parsed = parse_external_temp(
        &fetched,
        ExternalSensorFormat::Prometheus,
        Some("smartctl_device_temperature{temperature_type=\"current\"}"),
        None,
    )
    .unwrap();
    assert_eq!(parsed, 44);
}

#[test]
fn external_http_auth_headers_insecure_tls_json_wildcards_prom_negation_and_dedup() {
    use dell_multi_fan_controller::config::{
        ExternalSensorConfig, ExternalSensorFormat, ExternalSensorSource, SecretString,
    };
    use dell_multi_fan_controller::external::{
        build_curl_sensor_stdin_config, fetch_url_body_with_options, parse_external_temp,
        spawn_http_sensor_poller, ExternalTempStore,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // 1. JSON array wildcard `[*]` max() and numeric index traversal
    let scrutiny_like = r#"{
        "disks": [
            {"name": "sda", "temperature": 36},
            {"name": "sdb", "temperature": 44.6},
            {"name": "sdc", "temperature": null}
        ]
    }"#;
    assert_eq!(
        parse_external_temp(
            scrutiny_like,
            ExternalSensorFormat::Json,
            None,
            Some("disks[*].temperature")
        )
        .unwrap(),
        45
    );
    assert_eq!(
        parse_external_temp(
            scrutiny_like,
            ExternalSensorFormat::Json,
            None,
            Some("disks[0].temperature")
        )
        .unwrap(),
        36
    );
    let top_array = r#"[{"temp": 41}, {"temp": 52}]"#;
    assert_eq!(
        parse_external_temp(
            top_array,
            ExternalSensorFormat::Json,
            None,
            Some("[*].temp")
        )
        .unwrap(),
        52
    );

    // 2. Prometheus quoted commas + negative `!=` matcher
    let prom_body = "\
disk_temp{model=\"WD, Red\",type=\"current\",device=\"sda\"} 39
disk_temp{model=\"WD, Red\",type=\"limit_max\",device=\"sda\"} 70
disk_temp{model=\"Samsung\",type=\"current\",device=\"nvme0\"} 48
";
    assert_eq!(
        parse_external_temp(
            prom_body,
            ExternalSensorFormat::Prometheus,
            Some("disk_temp{type!=\"limit_max\",model=\"WD, Red\"}"),
            None
        )
        .unwrap(),
        39
    );
    assert_eq!(
        parse_external_temp(
            prom_body,
            ExternalSensorFormat::Prometheus,
            Some("disk_temp{type!=\"limit_max\"}"),
            None
        )
        .unwrap(),
        48
    );

    // 3. HTTPS curl stdin config carries auth header & insecure flag strictly over stdin
    let tok = SecretString::new("Bearer super-secret-tok");
    let stdin_cfg = build_curl_sensor_stdin_config(
        "https://192.0.2.50/api/metrics",
        8,
        Some("X-API-Key"),
        Some(&tok),
        true,
    );
    assert!(stdin_cfg.contains("insecure\n"));
    assert!(stdin_cfg.contains("header = \"X-API-Key: Bearer super-secret-tok\""));
    assert!(stdin_cfg.contains("url = \"https://192.0.2.50/api/metrics\""));

    // 4. Config parsing resolves token_env, auth_header, and insecure_tls
    let cfg_json = json!({
        "servers": [{
            "name": "node-auth",
            "idrac_host": "192.0.2.10",
            "idrac_username": "root",
            "idrac_password": "pw",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 20}],
            "external_sensors": [{
                "name": "truenas-hdd",
                "url": "https://192.0.2.50/api/v2.0/reporting/get_data",
                "format": "json",
                "json_path": "disks[*].temp",
                "auth_header": "Authorization",
                "token_env": "EXT_TEST_TOK",
                "insecure_tls": true
            }]
        }]
    })
    .to_string();
    let (_ctrl, servers) = dell_multi_fan_controller::config::parse_config_str_with_env(
        &cfg_json,
        "test.json",
        |k| (k == "EXT_TEST_TOK").then(|| "Bearer my-token".to_string()),
        true,
    )
    .unwrap();
    match &servers[0].external_sensors[0].source {
        ExternalSensorSource::Http {
            auth_header,
            token,
            insecure_tls,
            ..
        } => {
            assert_eq!(auth_header.as_deref(), Some("Authorization"));
            assert_eq!(token.as_ref().unwrap().expose(), "Bearer my-token");
            assert!(insecure_tls);
        }
        other => panic!("expected Http source, got {other:?}"),
    }

    // 5. Live HTTP fetch sends auth header + poller deduplicates 2 sensors on the same URL
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let saw_auth = Arc::new(AtomicBool::new(false));
    let saw_auth_srv = Arc::clone(&saw_auth);
    let srv_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        listener.set_nonblocking(false).unwrap();
        // Serve up to 2 connections (1 direct fetch + 1 deduplicated poller sweep)
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains("X-Sensor-Token: secret-42") {
                saw_auth_srv.store(true, Ordering::SeqCst);
            }
            let body = "{\"hdd\": 39, \"nvme\": 47}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let url = format!("http://127.0.0.1:{port}/temps");
    let direct_tok = SecretString::new("secret-42");
    let direct_body =
        fetch_url_body_with_options(&url, 3, Some("X-Sensor-Token"), Some(&direct_tok), false)
            .unwrap();
    assert!(direct_body.contains("\"nvme\": 47"));
    assert!(saw_auth.load(Ordering::SeqCst));

    let store = ExternalTempStore::new();
    let stop = Arc::new(AtomicBool::new(false));
    let poller = spawn_http_sensor_poller(
        vec![
            (
                "srv-1".to_string(),
                ExternalSensorConfig {
                    name: "hdd".to_string(),
                    source: ExternalSensorSource::Http {
                        url: url.clone(),
                        format: ExternalSensorFormat::Json,
                        metric: None,
                        json_path: Some("hdd".to_string()),
                        timeout_seconds: 3,
                        auth_header: Some("X-Sensor-Token".to_string()),
                        token: Some(SecretString::new("secret-42")),
                        insecure_tls: false,
                    },
                    stale_after_seconds: 120,
                    stale_fan_pct: 40,
                    fan_curve: vec![],
                    emergency_threshold_c: None,
                },
            ),
            (
                "srv-1".to_string(),
                ExternalSensorConfig {
                    name: "nvme".to_string(),
                    source: ExternalSensorSource::Http {
                        url,
                        format: ExternalSensorFormat::Json,
                        metric: None,
                        json_path: Some("nvme".to_string()),
                        timeout_seconds: 3,
                        auth_header: Some("X-Sensor-Token".to_string()),
                        token: Some(SecretString::new("secret-42")),
                        insecure_tls: false,
                    },
                    stale_after_seconds: 120,
                    stale_fan_pct: 40,
                    fan_curve: vec![],
                    emergency_threshold_c: None,
                },
            ),
        ],
        store.clone(),
        30,
        Arc::clone(&stop),
    )
    .unwrap();

    for _ in 0..40 {
        if store.get("srv-1", "hdd").is_some() && store.get("srv-1", "nvme").is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    stop.store(true, Ordering::SeqCst);
    poller.join().unwrap();
    srv_handle.join().unwrap();

    assert_eq!(store.get("srv-1", "hdd").unwrap().temp_c, 39);
    assert_eq!(store.get("srv-1", "nvme").unwrap().temp_c, 47);
    // 1 direct fetch + 1 deduplicated fetch for BOTH sensors = 2 total HTTP requests.
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn mqtt_zone_auto_discovery_and_supermicro_bmc_auto_label() {
    use dell_multi_fan_controller::config::{BmcVendor, MqttConfig};
    use dell_multi_fan_controller::mqtt::{
        build_server_discovery_messages_for_vendor, build_zone_discovery_messages_for_vendor,
    };
    use dell_multi_fan_controller::schedule::OverrideMode;

    let mut mqtt_cfg = MqttConfig {
        enabled: true,
        host: "192.0.2.50".to_string(),
        port: 1883,
        username: None,
        password: None,
        discovery_prefix: "homeassistant".to_string(),
        topic_prefix: "dell_fan_controller".to_string(),
        client_id: "dmfc-test".to_string(),
        publish_individual_fans: true,
        allow_control: true,
    };

    // Supermicro uses "BMC Auto" in select options; Dell preserves "Dell Auto".
    let sm_msgs = build_server_discovery_messages_for_vendor(
        &mqtt_cfg,
        "sm-box",
        false,
        false,
        BmcVendor::Supermicro,
    );
    let sm_profile = sm_msgs
        .iter()
        .find(|(t, _)| t.ends_with("/select/dmfc_sm_box/profile/config"))
        .unwrap();
    assert!(sm_profile.1.contains("\"BMC Auto\""));
    assert!(!sm_profile.1.contains("\"Dell Auto\""));
    assert_eq!(
        OverrideMode::DellAuto.as_label_for_vendor(BmcVendor::Supermicro),
        "BMC Auto"
    );
    assert_eq!(
        OverrideMode::DellAuto.as_label_for_vendor(BmcVendor::Dell),
        "Dell Auto"
    );

    let dell_msgs = build_server_discovery_messages_for_vendor(
        &mqtt_cfg,
        "r630",
        false,
        false,
        BmcVendor::Dell,
    );
    let dell_profile = dell_msgs
        .iter()
        .find(|(t, _)| t.ends_with("/select/dmfc_r630/profile/config"))
        .unwrap();
    assert!(dell_profile.1.contains("\"Dell Auto\""));

    // Independent zone publishes BOTH Fan Duty (%) and Temperature (°C) discovery sensors.
    mqtt_cfg.allow_control = false;
    let indep_msgs = build_zone_discovery_messages_for_vendor(
        &mqtt_cfg,
        "sm-box",
        "Drive Bays",
        true,
        BmcVendor::Supermicro,
    );
    assert_eq!(indep_msgs.len(), 2);
    assert!(indep_msgs[0]
        .0
        .ends_with("/sensor/dmfc_sm_box/zone_drive_bays_duty/config"));
    assert!(indep_msgs[0]
        .1
        .contains("value_json.zones.drive_bays.fan_pct"));
    assert!(indep_msgs[1]
        .0
        .ends_with("/sensor/dmfc_sm_box/zone_drive_bays_temp/config"));
    assert!(indep_msgs[1]
        .1
        .contains("value_json.zones.drive_bays.temp_c"));
    assert!(indep_msgs[1].1.contains("\"device_class\":\"temperature\""));

    // Offset-only zone publishes Fan Duty (%) only.
    let offset_msgs = build_zone_discovery_messages_for_vendor(
        &mqtt_cfg,
        "r630",
        "PCIe Slot",
        false,
        BmcVendor::Dell,
    );
    assert_eq!(offset_msgs.len(), 1);
    assert!(offset_msgs[0]
        .0
        .ends_with("/sensor/dmfc_r630/zone_pcie_slot_duty/config"));
}

#[test]
fn history_point_records_and_seeds_zone_and_external_sensor_series() {
    use dell_multi_fan_controller::external::ExternalSensorStatus;
    use dell_multi_fan_controller::telemetry::{HostTickSnapshot, TelemetryState, ZoneStatusDto};

    let srv = make_server();
    let ctrl = ControllerConfig::default();
    let mut tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1700000000.0, false);

    tel.record_tick(
        &srv.name,
        HostTickSnapshot {
            mode: "static".to_string(),
            reason: "startup-init".to_string(),
            cpu_temp_c: Some(54),
            fan_pct: 30,
            zones: vec![
                ZoneStatusDto {
                    fan_id: 0,
                    name: "CPU".to_string(),
                    independent: true,
                    fan_pct: 30,
                    temp_c: Some(54),
                    stale: false,
                    reason: "startup-init".to_string(),
                    fans: vec!["FAN5".to_string()],
                    ..Default::default()
                },
                ZoneStatusDto {
                    fan_id: 1,
                    name: "Drive Bays".to_string(),
                    independent: true,
                    fan_pct: 45,
                    temp_c: Some(41),
                    stale: false,
                    reason: "startup-init".to_string(),
                    fans: vec!["FAN2".to_string()],
                    ..Default::default()
                },
            ],
            external_sensors: vec![ExternalSensorStatus {
                name: "hdd-max".to_string(),
                temp_c: Some(41),
                stale: false,
                required_fan_pct: 45,
                emergency: false,
            }],
            ..Default::default()
        },
        1700000030.0,
    );

    let hist = tel.history_json(0, 60, 1700000060.0).unwrap();
    assert_eq!(hist["points"][0]["zone_fan_pct"]["Drive Bays"], 45);
    assert_eq!(hist["points"][0]["zone_temp_c"]["Drive Bays"], 41);
    assert_eq!(hist["points"][0]["external_temps_c"]["hdd-max"], 41);

    // Verify JSONL pre-seeding restores zone_fan_pct, zone_temp_c, and external_temps_c.
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("dmfc.jsonl");
    fs::write(
        &log_path,
        format!(
            "{}\n",
            json!({
                "ts": "2026-12-26 12:00:00",
                "server": srv.name,
                "mode": "static",
                "reason": "hold band",
                "temp_c": 52,
                "fan_pct": 25,
                "zone_fan_pct": {"CPU": 25, "Drive Bays": 42},
                "zone_temp_c": {"CPU": 52, "Drive Bays": 40},
                "external_temps_c": {"hdd-max": 40}
            })
        ),
    )
    .unwrap();

    let mut seeded = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1700000000.0, false);
    seeded.seed_from_jsonl_path(&log_path);
    let seeded_pt = &seeded.servers[0].history[0];
    assert_eq!(seeded_pt.zone_fan_pct.get("Drive Bays"), Some(&42));
    assert_eq!(seeded_pt.zone_temp_c.get("Drive Bays"), Some(&40));
    assert_eq!(seeded_pt.external_temps_c.get("hdd-max"), Some(&40));
}

#[test]
fn settings_raw_json_editor_redacts_secrets_enforces_host_swap_and_blocks_untrusted_file_paths() {
    use dell_multi_fan_controller::auth::AuthManager;
    use dell_multi_fan_controller::settings::{SettingsStore, REDACTED_SECRET_SENTINEL};
    use dell_multi_fan_controller::web::{route_request_full, HttpRequestMeta};

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");
    let secrets_dir = tmp.path().join(".secrets");
    fs::create_dir_all(&secrets_dir).unwrap();
    let secret_file = secrets_dir.join("r630");
    fs::write(&secret_file, "file-secret-pw\n").unwrap();

    let initial = json!({
        "loop_interval_seconds": 30,
        "command_timeout_seconds": 20,
        "web_ui_control_token": "ctrl-secret-123",
        "mqtt": {
            "enabled": true,
            "host": "192.0.2.50",
            "port": 1883,
            "username": "ha",
            "password": "mqtt-inline-secret"
        },
        "webhooks": [{
            "name": "ops",
            "enabled": true,
            "url": "http://192.0.2.60:8080/notify",
            "format": "ntfy",
            "token": "Bearer hook-secret"
        }],
        "servers": [
            {
                "name": "r630",
                "enabled": true,
                "idrac_host": "192.0.2.10",
                "idrac_username": "dmfc-fanctrl",
                "idrac_password_file": secret_file.display().to_string(),
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 15}],
                "external_sensors": [{
                    "name": "gpu",
                    "url": "http://192.0.2.70:9100/metrics",
                    "format": "prometheus",
                    "metric": "gpu_temp",
                    "token": "Bearer ext-secret"
                }]
            },
            {
                "name": "r730",
                "enabled": true,
                "idrac_host": "192.0.2.11",
                "idrac_username": "root",
                "idrac_password": "inline-r730-secret",
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 20}]
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

    let store = SettingsStore::new(cfg_path.clone(), true);

    // 1. Read redacted JSON never leaks ANY inline secret.
    let redacted = store.read_redacted_raw_json().unwrap();
    for leaked in [
        "ctrl-secret-123",
        "mqtt-inline-secret",
        "hook-secret",
        "ext-secret",
        "inline-r730-secret",
        "file-secret-pw",
    ] {
        assert!(
            !redacted.contains(leaked),
            "leaked secret '{leaked}' in redacted JSON"
        );
    }
    assert!(redacted.contains(REDACTED_SECRET_SENTINEL));

    // 2. Dry-run validate accepts unchanged redacted JSON + curve edit without modifying disk.
    let mut edited: serde_json::Value = serde_json::from_str(&redacted).unwrap();
    edited["loop_interval_seconds"] = json!(45);
    let val_res = store
        .validate_raw_json(&serde_json::to_string_pretty(&edited).unwrap())
        .unwrap();
    assert!(val_res.valid);
    assert_eq!(val_res.enabled_servers, 2);
    // Disk still has original 30s interval after dry-run validate.
    assert!(fs::read_to_string(&cfg_path).unwrap().contains("30"));

    // 3. Host-Swap Guard rejects changing server host while reusing .secrets/r630.
    let mut swap_file = edited.clone();
    swap_file["servers"][0]["idrac_host"] = json!("198.51.100.99");
    let err = store
        .validate_raw_json(&serde_json::to_string_pretty(&swap_file).unwrap())
        .unwrap_err();
    assert!(
        err.contains("Target host, port, or username changed"),
        "got: {err}"
    );

    // 4. Host-Swap Guard rejects changing webhook URL while keeping __REDACTED__ token.
    let mut swap_hook = edited.clone();
    swap_hook["webhooks"][0]["url"] = json!("http://198.51.100.99/steal");
    let err = store
        .validate_raw_json(&serde_json::to_string_pretty(&swap_hook).unwrap())
        .unwrap_err();
    assert!(err.contains("webhooks[ops].url changed"), "got: {err}");

    // 5. File-path oracle guard blocks introducing an arbitrary new *_file path.
    let mut bad_file = edited.clone();
    bad_file["servers"][1]["idrac_password_file"] = json!("/etc/passwd");
    let err = store
        .validate_raw_json(&serde_json::to_string_pretty(&bad_file).unwrap())
        .unwrap_err();
    assert!(
        err.contains("Cannot introduce new secret file path"),
        "got: {err}"
    );

    // 6. Saving valid edited JSON restores inline secrets cleanly and preserves disk config.
    let (view, saved_redacted) = store
        .save_raw_json(&serde_json::to_string_pretty(&edited).unwrap())
        .unwrap();
    assert_eq!(view.loop_interval_seconds, 45);
    assert!(!saved_redacted.contains("inline-r730-secret"));
    let on_disk = fs::read_to_string(&cfg_path).unwrap();
    assert!(on_disk.contains("inline-r730-secret"));
    assert!(on_disk.contains("mqtt-inline-secret"));
    assert!(on_disk.contains("Bearer hook-secret"));
    assert!(on_disk.contains("Bearer ext-secret"));

    // 7. Removing r630 in raw JSON cleans up orphaned managed .secrets/r630 file.
    let mut remove_r630: serde_json::Value = serde_json::from_str(&saved_redacted).unwrap();
    remove_r630["servers"] = json!([remove_r630["servers"][1]]);
    let (_view2, _) = store
        .save_raw_json(&serde_json::to_string_pretty(&remove_r630).unwrap())
        .unwrap();
    assert!(
        !secret_file.exists(),
        "orphaned managed secret file should be removed"
    );

    // 8. End-to-end HTTP routes require Admin auth + CSRF.
    let auth = Arc::new(AuthManager::with_options(
        tmp.path(),
        true,
        10,
        Some("dmfc-setup-test".to_string()),
        false,
        false,
    ));
    let now_ep = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let session_tok = auth
        .setup_admin(Some("dmfc-setup-test"), "AdminPass#2026", false, now_ep)
        .unwrap();
    let cookie = format!("dmfc_session={session_tok}");
    let ctrl = ControllerConfig::default();
    let srv = make_server();
    let tel = Arc::new(RwLock::new(TelemetryState::new(
        &ctrl,
        std::slice::from_ref(&srv),
        1000.0,
        false,
    )));
    let mut ctx = WebContext::read_only(tel, Arc::new(vec![srv]), 20, false);
    ctx.auth = Some(auth);
    ctx.settings = Some(Arc::new(store));
    let mock = MockIpmi::from_outputs(&[]);

    // Unauthenticated GET /api/settings/raw -> 401
    let unauth = route_request_full(
        "GET",
        "/api/settings/raw",
        HttpRequestMeta::default(),
        None,
        &ctx,
        &mock,
    );
    assert_eq!(unauth.status_code, 401);

    // Authenticated GET /api/settings/raw -> 200 redacted
    let authed = route_request_full(
        "GET",
        "/api/settings/raw",
        HttpRequestMeta {
            cookie_header: Some(&cookie),
            ..Default::default()
        },
        None,
        &ctx,
        &mock,
    );
    assert_eq!(authed.status_code, 200);
    let body_json: serde_json::Value = serde_json::from_slice(&authed.body).unwrap();
    assert_eq!(body_json["redacted"], true);
    assert!(!body_json["raw_json"]
        .as_str()
        .unwrap()
        .contains("inline-r730-secret"));
}

#[test]
fn webhook_live_dispatcher_activates_targets_added_after_startup() {
    use dell_multi_fan_controller::config::{WebhookConfig, WebhookFormat};
    use dell_multi_fan_controller::webhooks::{spawn_webhook_dispatcher_live, AlertEvent};
    use std::sync::atomic::{AtomicBool, Ordering};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(AtomicBool::new(false));
    let received_srv = Arc::clone(&received);
    let srv = std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let txt = String::from_utf8_lossy(&buf[..n]);
            if txt.contains("hot-reloaded-alert") {
                received_srv.store(true, Ordering::SeqCst);
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });

    let stop = Arc::new(AtomicBool::new(false));
    // Start with ZERO webhooks (e.g. fresh Setup Wizard boot)
    let (dispatcher, handle) = spawn_webhook_dispatcher_live(Vec::new(), Arc::clone(&stop));

    // Hot-reload adds a webhook target later
    dispatcher.update_targets(vec![WebhookConfig {
        name: "live-hook".to_string(),
        enabled: true,
        url: format!("http://127.0.0.1:{port}/hook"),
        format: WebhookFormat::Generic,
        cooldown_seconds: 0,
        timeout_seconds: 3,
        auth_header: None,
        token: None,
        user_key: None,
        chat_id: None,
        min_level: "info".to_string(),
        events: Vec::new(),
    }]);

    dispatcher.send(AlertEvent {
        event_key: "hot-reloaded-alert".to_string(),
        level: "warn".to_string(),
        server: "node-01".to_string(),
        title: "Live Webhook Test".to_string(),
        message: "Activated via hot-reload".to_string(),
        bypass_cooldown: true,
    });

    for _ in 0..40 {
        if received.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    srv.join().unwrap();
    assert!(received.load(Ordering::SeqCst));
}

#[test]
fn generic_bmc_vendor_enforces_read_only_telemetry_zero_oem_writes_probe_and_mqtt() {
    use dell_multi_fan_controller::config::{BmcVendor, MqttConfig};
    use dell_multi_fan_controller::controller::{
        apply_shutdown_safety_parallel, control_server_with_snapshot, initial_state, DebugLogger,
    };
    use dell_multi_fan_controller::ipmi::{apply_bmc_dynamic, apply_bmc_static};
    use dell_multi_fan_controller::mqtt::build_server_discovery_messages_for_vendor;
    use dell_multi_fan_controller::probe::run_probe;

    // 1. Config defaults monitor_only=true for bmc_vendor="generic" with no fan_curve required.
    let valid_json = json!({
        "servers": [{
            "name": "hpe-dl380",
            "bmc_vendor": "generic",
            "idrac_host": "192.0.2.25",
            "idrac_username": "monitor",
            "idrac_password": "pw",
            "inlet_sensor": "01-Inlet Ambient",
            "exhaust_sensor": "08-HD Max"
        }]
    })
    .to_string();
    let (_ctrl, servers) = dell_multi_fan_controller::config::parse_config_str_with_env(
        &valid_json,
        "t.json",
        |_| None,
        true,
    )
    .unwrap();
    assert_eq!(servers[0].bmc_vendor, BmcVendor::Generic);
    assert!(servers[0].monitor_only);
    assert!(servers[0].fan_curve.is_empty());

    // 2. Explicitly setting monitor_only: false on generic vendor is rejected.
    let bad_json = json!({
        "servers": [{
            "name": "hpe-dl380",
            "bmc_vendor": "generic",
            "monitor_only": false,
            "idrac_host": "192.0.2.25",
            "idrac_username": "monitor",
            "idrac_password": "pw",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 20}]
        }]
    })
    .to_string();
    let err = dell_multi_fan_controller::config::parse_config_str_with_env(
        &bad_json,
        "t.json",
        |_| None,
        true,
    )
    .unwrap_err();
    assert!(err.contains("strictly read-only"), "got: {err}");

    // 3. Defense-in-depth: apply_bmc_static and apply_bmc_dynamic refuse writes for Generic.
    let empty_mock = MockIpmi::from_outputs(&[]);
    assert!(apply_bmc_static(&empty_mock, &servers[0], 30, 10).is_err());
    assert!(apply_bmc_dynamic(&empty_mock, &servers[0], None, 10).is_err());
    assert!(empty_mock.recorded_args().is_empty());

    // 4. Control loop + shutdown issue ZERO `raw` writes while reporting CPU/inlet/exhaust/fan telemetry.
    let temp_sdr = "\
01-Inlet Ambient | 01h | ok  |  7.1 | 23 degrees C
02-CPU 1         | 02h | ok  |  3.1 | 51 degrees C
03-CPU 2         | 03h | ok  |  3.2 | 49 degrees C
08-HD Max        | 08h | ok  |  7.2 | 35 degrees C
";
    let fan_sdr = "\
Fan 1            | 10h | ok  |  7.1 | 3200 RPM
Fan 2            | 11h | ok  |  7.1 | 3100 RPM
";
    let mock = MockIpmi::from_outputs(&[temp_sdr, fan_sdr]);
    let mut logger = DebugLogger::buffered();
    let st = initial_state(&servers[0]);
    let (next, snap) =
        control_server_with_snapshot(&mock, &servers[0], &st, 10, &mut logger, 1000.0).unwrap();
    assert_eq!(snap.mode, "monitor-only");
    assert_eq!(snap.cpu_temp_c, Some(51));
    assert_eq!(snap.inlet_temp_c, Some(23));
    assert_eq!(snap.exhaust_temp_c, Some(35));
    assert_eq!(snap.max_fan_rpm, Some(3200));

    let mut states = HashMap::new();
    states.insert(servers[0].name.clone(), next);
    apply_shutdown_safety_parallel(&mock, &servers, &states, 10);
    assert!(
        mock.recorded_args()
            .iter()
            .all(|call| call.first().map(String::as_str) != Some("raw")),
        "generic vendor must never execute raw OEM commands: {:?}",
        mock.recorded_args()
    );

    // 5. Read-only --probe skips Dell/Supermicro raw OEM queries and generates valid generic config.
    let probe_mock = MockIpmi::from_outputs(&[
        "Device ID : 32\nFirmware Revision : 2.75\nIPMI Version : 2.0\nManufacturer Name : Hewlett-Packard\n",
        "Product Manufacturer : HPE\nProduct Name : ProLiant DL380 Gen10\n",
        temp_sdr,
        fan_sdr,
    ]);
    let report = run_probe(&probe_mock, &servers[0], 10);
    assert_eq!(report.bmc_vendor, "generic");
    assert!(
        probe_mock
            .recorded_args()
            .iter()
            .all(|call| call.first().map(String::as_str) != Some("raw")),
        "generic probe must not issue raw OEM commands: {:?}",
        probe_mock.recorded_args()
    );
    let md = report.to_markdown("Host #1");
    assert!(md.contains("`generic`"));
    let generated = report.to_starter_config_json("192.0.2.25", "monitor");
    assert!(generated.contains("\"bmc_vendor\": \"generic\""));
    assert!(generated.contains("\"monitor_only\": true"));

    // 6. Home Assistant MQTT Auto-Discovery uses Generic IPMI metadata & skips active-control entities.
    let mqtt_cfg = MqttConfig {
        enabled: true,
        host: "192.0.2.50".to_string(),
        port: 1883,
        username: None,
        password: None,
        discovery_prefix: "homeassistant".to_string(),
        topic_prefix: "dell_fan_controller".to_string(),
        client_id: "dmfc-test".to_string(),
        publish_individual_fans: true,
        allow_control: true,
    };
    let msgs = build_server_discovery_messages_for_vendor(
        &mqtt_cfg,
        "hpe-dl380",
        true,
        false,
        BmcVendor::Generic,
    );
    assert!(msgs.iter().any(|(_, p)| p.contains("Generic IPMI 2.0")));
    assert!(msgs.iter().any(|(_, p)| p.contains("\"BMC Reachable\"")));
    assert!(!msgs.iter().any(|(t, _)| t.contains("/select/")));
}

#[test]
fn webhook_min_level_events_filtering_and_recovery_delivery() {
    use dell_multi_fan_controller::config::{WebhookConfig, WebhookFormat};
    use dell_multi_fan_controller::webhooks::{
        spawn_webhook_dispatcher_live, webhook_matches_event, AlertEvent,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let crit_only = WebhookConfig {
        name: "pager".to_string(),
        enabled: true,
        url: "http://192.0.2.50:8080/hook".to_string(),
        format: WebhookFormat::Generic,
        cooldown_seconds: 0,
        timeout_seconds: 3,
        auth_header: None,
        token: None,
        user_key: None,
        chat_id: None,
        min_level: "crit".to_string(),
        events: vec!["thermal-emergency".to_string(), "failed-fan".to_string()],
    };

    let warn_ev = AlertEvent {
        event_key: "rpm-guard".to_string(),
        level: "warn".to_string(),
        server: "r630".to_string(),
        title: "RPM Guard".to_string(),
        message: "msg".to_string(),
        bypass_cooldown: false,
    };
    assert!(!webhook_matches_event(&crit_only, &warn_ev));

    let crit_other_ev = AlertEvent {
        event_key: "ipmi-outage".to_string(),
        level: "crit".to_string(),
        server: "r630".to_string(),
        title: "Outage".to_string(),
        message: "msg".to_string(),
        bypass_cooldown: false,
    };
    assert!(!webhook_matches_event(&crit_only, &crit_other_ev));

    let crit_match = AlertEvent {
        event_key: "thermal-emergency".to_string(),
        level: "crit".to_string(),
        server: "r630".to_string(),
        title: "Emerg".to_string(),
        message: "hot".to_string(),
        bypass_cooldown: false,
    };
    assert!(webhook_matches_event(&crit_only, &crit_match));

    let test_ev = AlertEvent {
        event_key: "webhook-test".to_string(),
        level: "info".to_string(),
        server: "dmfc".to_string(),
        title: "Test".to_string(),
        message: "test".to_string(),
        bypass_cooldown: true,
    };
    assert!(webhook_matches_event(&crit_only, &test_ev));

    // Verify config parsing of min_level & events and invalid min_level rejection.
    let cfg_json = json!({
        "webhooks": [{
            "name": "pager",
            "url": "http://192.0.2.50:8080/hook",
            "min_level": "crit",
            "events": ["thermal-emergency", "failed-fan"]
        }],
        "servers": [{
            "name": "r630",
            "idrac_host": "192.0.2.10",
            "idrac_username": "root",
            "idrac_password": "pw",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 15}]
        }]
    })
    .to_string();
    let (ctrl, _) = dell_multi_fan_controller::config::parse_config_str_with_env(
        &cfg_json,
        "t.json",
        |_| None,
        true,
    )
    .unwrap();
    assert_eq!(ctrl.webhooks[0].min_level, "crit");
    assert_eq!(
        ctrl.webhooks[0].events,
        vec!["thermal-emergency", "failed-fan"]
    );

    // Live delivery test: crit alert delivered + info recovery delivered even though min_level=="crit"
    // while unrelated warn event is filtered out.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let bodies_srv = Arc::clone(&bodies);
    let srv = std::thread::spawn(move || {
        use std::io::{Read, Write};
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                bodies_srv
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }
    });

    let mut live_hook = crit_only;
    live_hook.url = format!("http://127.0.0.1:{port}/hook");
    let stop = Arc::new(AtomicBool::new(false));
    let (disp, handle) = spawn_webhook_dispatcher_live(vec![live_hook], Arc::clone(&stop));

    disp.send(warn_ev); // filtered out
    disp.send(crit_match); // delivered (#1)
    disp.send(AlertEvent {
        event_key: "thermal-emergency".to_string(),
        level: "info".to_string(),
        server: "r630".to_string(),
        title: "Cleared".to_string(),
        message: "cooled".to_string(),
        bypass_cooldown: true,
    }); // recovery delivered (#2)

    for _ in 0..40 {
        if bodies.lock().unwrap().len() >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    srv.join().unwrap();

    let got = bodies.lock().unwrap();
    assert_eq!(got.len(), 2);
    assert!(got[0].contains("Emerg"));
    assert!(got[1].contains("Cleared"));
}

#[test]
fn fleet_maintenance_override_applies_to_all_active_servers_and_skips_monitor_only() {
    use dell_multi_fan_controller::schedule::{OverrideMode, OverrideStore};
    use dell_multi_fan_controller::web::route_request_with_body;

    let mut s1 = make_server();
    s1.name = "r630-a".to_string();
    let mut s2 = make_server();
    s2.name = "r730-b".to_string();
    let mut s3 = make_server();
    s3.name = "r740-mon".to_string();
    s3.monitor_only = true;

    let ctrl = ControllerConfig::default();
    let servers = vec![s1, s2, s3];
    let tel = Arc::new(RwLock::new(TelemetryState::new(
        &ctrl, &servers, 1000.0, false,
    )));
    let ov_store = OverrideStore::new();
    let mut ctx = WebContext::read_only(tel, Arc::new(servers), 20, false);
    ctx.control_token = Some(SecretString::new("fleet-token-xyz"));
    ctx.override_store = Some(ov_store.clone());
    let mock = MockIpmi::from_outputs(&[]);

    // Fleet pause to BMC Auto
    let resp = route_request_with_body(
        "POST",
        "/api/override",
        Some("Bearer fleet-token-xyz"),
        Some(r#"{"server":"*","profile":"BMC Auto","ttl_minutes":30}"#),
        &ctx,
        &mock,
    );
    assert_eq!(resp.status_code, 200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["fleet"], true);
    assert_eq!(body["count"], 2);
    assert_eq!(body["profile"], "BMC Auto");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    assert_eq!(
        ov_store.get_active("r630-a", now).unwrap().mode,
        OverrideMode::DellAuto
    );
    assert_eq!(
        ov_store.get_active("r730-b", now).unwrap().mode,
        OverrideMode::DellAuto
    );
    assert!(ov_store.get_active("r740-mon", now).is_none());

    // Fleet resume Normal clears both active servers
    let resume = route_request_with_body(
        "POST",
        "/api/override",
        Some("Bearer fleet-token-xyz"),
        Some(r#"{"server":"*","profile":"Normal","ttl_minutes":30}"#),
        &ctx,
        &mock,
    );
    assert_eq!(resume.status_code, 200);
    assert!(ov_store.get_active("r630-a", now).is_none());
    assert!(ov_store.get_active("r730-b", now).is_none());
}

#[test]
fn redfish_read_only_config_validation_curl_stdin_and_multi_vendor_json_parsing() {
    use dell_multi_fan_controller::config::IpmiInterface;
    use dell_multi_fan_controller::ipmi::ChassisPowerState;
    use dell_multi_fan_controller::redfish::{
        build_curl_redfish_stdin_config, extract_first_member_odata_id,
        parse_redfish_power_state_json, parse_redfish_power_watts_json, parse_redfish_thermal_json,
    };

    // 1. Config defaults monitor_only=true for ipmi_interface="redfish" and rejects monitor_only=false.
    let valid_json = json!({
        "servers": [{
            "name": "r750-idrac10",
            "ipmi_interface": "redfish",
            "redfish_insecure_tls": true,
            "redfish_chassis_id": "System.Embedded.1",
            "idrac_host": "192.0.2.30",
            "idrac_username": "readonly",
            "idrac_password": "pw",
            "poll_power_watts": true
        }]
    })
    .to_string();
    let (_ctrl, servers) = dell_multi_fan_controller::config::parse_config_str_with_env(
        &valid_json,
        "t.json",
        |_| None,
        true,
    )
    .unwrap();
    assert_eq!(servers[0].ipmi_interface, IpmiInterface::Redfish);
    assert!(servers[0].monitor_only);
    assert!(servers[0].redfish_insecure_tls);
    assert_eq!(
        servers[0].redfish_chassis_id.as_deref(),
        Some("System.Embedded.1")
    );

    let bad_json = json!({
        "servers": [{
            "name": "r750-idrac10",
            "ipmi_interface": "redfish",
            "monitor_only": false,
            "idrac_host": "192.0.2.30",
            "idrac_username": "readonly",
            "idrac_password": "pw",
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 20}]
        }]
    })
    .to_string();
    let err = dell_multi_fan_controller::config::parse_config_str_with_env(
        &bad_json,
        "t.json",
        |_| None,
        true,
    )
    .unwrap_err();
    assert!(err.contains("strictly read-only"), "got: {err}");

    // 2. Stdin curl config carries credentials and insecure flag strictly via stdin.
    let stdin_cfg = build_curl_redfish_stdin_config(
        "https://192.0.2.30/redfish/v1/Chassis/System.Embedded.1/Thermal",
        "readonly",
        "s3cr\"et",
        10,
        true,
    );
    assert!(stdin_cfg.contains("insecure\n"));
    assert!(stdin_cfg.contains("user = \"readonly:s3cr\\\"et\""));
    assert!(stdin_cfg.contains("header = \"Accept: application/json\""));

    // 3. Chassis collection discovery + Thermal/Power/PowerState parsing.
    let collection = json!({
        "Members": [{"@odata.id": "/redfish/v1/Chassis/System.Embedded.1"}]
    });
    assert_eq!(
        extract_first_member_odata_id(&collection).as_deref(),
        Some("/redfish/v1/Chassis/System.Embedded.1")
    );

    let thermal = json!({
        "Temperatures": [
            {"Name": "System Board Inlet Temp", "ReadingCelsius": 23.4, "PhysicalContext": "Intake", "Status": {"State": "Enabled", "Health": "OK"}},
            {"Name": "System Board Exhaust Temp", "ReadingCelsius": 35.2, "PhysicalContext": "Exhaust", "Status": {"State": "Enabled", "Health": "OK"}},
            {"Name": "CPU1 Temp", "ReadingCelsius": 58.6, "PhysicalContext": "CPU", "Status": {"State": "Enabled", "Health": "OK"}},
            {"Name": "CPU2 Temp", "ReadingCelsius": 54.1, "PhysicalContext": "CPU", "Status": {"State": "Enabled", "Health": "OK"}},
            {"Name": "VRM Temp", "ReadingCelsius": 45, "PhysicalContext": "VoltageRegulator", "Status": {"State": "Enabled", "Health": "OK"}},
            {"Name": "Empty Slot", "ReadingCelsius": null, "Status": {"State": "Absent"}}
        ],
        "Fans": [
            {"Name": "System Board Fan1A", "Reading": 4320, "ReadingUnits": "RPM", "Status": {"State": "Enabled", "Health": "OK"}},
            {"Name": "System Board Fan2A", "Reading": 0, "ReadingUnits": "RPM", "Status": {"State": "Enabled", "Health": "Critical"}},
            {"Name": "Percent Fan", "Reading": 35, "ReadingUnits": "Percent", "Status": {"State": "Enabled", "Health": "OK"}}
        ]
    });
    let (cpus, all_t, fans) = parse_redfish_thermal_json(&thermal, &[]);
    assert_eq!(
        cpus,
        vec![("CPU1 Temp".into(), 59), ("CPU2 Temp".into(), 54)]
    );
    assert_eq!(all_t.len(), 5);
    assert_eq!(fans.len(), 2);
    assert_eq!(fans[0].rpm, 4320);
    assert!(!fans[0].degraded);
    assert_eq!(fans[1].rpm, 0);
    assert!(fans[1].degraded);

    let power = json!({"PowerControl": [{"PowerConsumedWatts": 168.4}]});
    assert_eq!(parse_redfish_power_watts_json(&power), Some(168));
    assert_eq!(
        parse_redfish_power_state_json(&json!({"PowerState": "Off"})),
        Some(ChassisPowerState::Off)
    );
    assert_eq!(
        parse_redfish_power_state_json(&json!({"PowerState": "On"})),
        Some(ChassisPowerState::On)
    );
}

#[test]
fn summary_reports_power_by_fan_duty_correlation() {
    let lines = [
        json!({"ts":"2026-12-26T12:00:00Z","server":"r730","mode":"static","reason":"hold band","temp_c":46,"fan_pct":15,"power_watts":140}).to_string(),
        json!({"ts":"2026-12-26T12:01:00Z","server":"r730","mode":"static","reason":"hold band","temp_c":47,"fan_pct":15,"power_watts":144}).to_string(),
        json!({"ts":"2026-12-26T12:02:00Z","server":"r730","mode":"static","reason":"band up","temp_c":62,"fan_pct":45,"power_watts":190}).to_string(),
        json!({"ts":"2026-12-26T12:03:00Z","server":"r730","mode":"static","reason":"hold band","temp_c":63,"fan_pct":45,"power_watts":194}).to_string(),
    ]
    .join("\n");
    let summary = dell_multi_fan_controller::summary::LogSummary::from_jsonl(&lines);
    let md = summary.to_markdown(None);
    assert!(
        md.contains("| Power by fan duty |"),
        "missing power correlation row:\n{md}"
    );
    assert!(md.contains("15%: 142W (n=2)"), "missing low bucket:\n{md}");
    assert!(md.contains("45%: 192W (n=2)"), "missing high bucket:\n{md}");
    assert!(md.contains("+50W low->high"), "missing delta:\n{md}");
}

// =========================================================================
// Wave A Enterprise Roadmap Tests (ui_profile, History/Diff/Rollback,
// Commit-Confirmed, Audit Log, RFC 5424 Syslog, Auto-Resolving Webhooks)
// =========================================================================

#[test]
fn ui_profile_round_trip_preserves_enterprise_syslog_across_standard_saves() {
    use dell_multi_fan_controller::config::{parse_config_str_with_env, SyslogProtocol, UiProfile};
    use dell_multi_fan_controller::settings::{GlobalSettingsUpdate, SyslogSettingsInput};

    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let initial = json!({
        "loop_interval_seconds": 30,
        "command_timeout_seconds": 20,
        "ui_profile": "enterprise",
        "servers": [{
            "name": "r630-prod",
            "enabled": true,
            "idrac_host": "192.0.2.10",
            "idrac_username": "root",
            "idrac_password": "initial-password",
            "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();
    let store = SettingsStore::new(cfg_path.clone(), true);

    // 1. Configure Syslog while in enterprise mode.
    let view_ent = store
        .save_global_settings(&GlobalSettingsUpdate {
            loop_interval_seconds: None,
            command_timeout_seconds: None,
            max_runtime_minutes: None,
            config_watch_seconds: None,
            ui_profile: Some("enterprise".to_string()),
            audit_log_path: None,
            audit_log_max_mb: None,
            syslog: Some(SyslogSettingsInput {
                enabled: true,
                host: "198.51.100.10".to_string(),
                port: 514,
                protocol: Some("tcp".to_string()),
                facility: Some(16),
                app_name: Some("dmfc-edge".to_string()),
                include_audit: true,
                include_alerts: true,
            }),
            ..GlobalSettingsUpdate::default()
        })
        .unwrap();
    assert_eq!(view_ent.ui_profile, "enterprise");
    assert!(view_ent
        .active_enterprise_features
        .contains(&"Syslog".to_string()));
    assert_eq!(
        view_ent.syslog.as_ref().map(|s| s.host.as_str()),
        Some("198.51.100.10")
    );

    // 2. Switch UI profile back to `standard` (non-destructive).
    let view_std = store.set_ui_profile("standard").unwrap();
    assert_eq!(view_std.ui_profile, "standard");
    assert!(view_std
        .active_enterprise_features
        .contains(&"Syslog".to_string()));
    assert!(view_std.syslog.as_ref().is_some_and(|s| s.enabled));

    // 3. Save global timing AND server settings while in `standard` mode (no syslog field sent).
    let view_after_global = store
        .save_global_settings(&GlobalSettingsUpdate {
            loop_interval_seconds: Some(45),
            command_timeout_seconds: Some(25),
            max_runtime_minutes: None,
            config_watch_seconds: Some(10),
            ui_profile: None,
            audit_log_path: None,
            audit_log_max_mb: None,
            syslog: None,
            ..GlobalSettingsUpdate::default()
        })
        .unwrap();
    assert_eq!(view_after_global.ui_profile, "standard");
    assert_eq!(view_after_global.loop_interval_seconds, 45);
    assert!(view_after_global.syslog.as_ref().is_some_and(|s| {
        s.enabled && s.host == "198.51.100.10" && s.port == 514 && s.protocol == "tcp"
    }));
    assert!(view_after_global
        .active_enterprise_features
        .contains(&"Syslog".to_string()));

    let upsert = ServerUpsertRequest {
        original_name: Some("r630-prod".to_string()),
        name: "r630-prod".to_string(),
        enabled: true,
        monitor_only: false,
        bmc_vendor: Some("dell".to_string()),
        supermicro_zones: None,
        supermicro_auto_mode: None,
        inlet_sensor: None,
        exhaust_sensor: None,
        preset: None,
        ipmi_interface: Some("lanplus".to_string()),
        idrac_host: "192.0.2.10".to_string(),
        idrac_username: "root".to_string(),
        ipmi_port: None,
        ipmi_cipher_suite: None,
        ipmi_privilege_level: None,
        ipmi_batch_mode: None,
        password_mode: Some("keep".to_string()),
        password: None,
        idrac_password_env: None,
        emergency_threshold_c: Some(76),
        hysteresis_down_c: None,
        min_step_hold_seconds: None,
        force_static_mode: Some(true),
        shutdown_fan_pct: None,
        max_fan_rpm_guard: None,
        poll_power_watts: None,
        detect_failed_fans: None,
        auto_damp_hunting: None,
        disable_pcie_response: None,
        fan_curve: None,
        confirm_timeout_seconds: None,
        ..ServerUpsertRequest::default()
    };
    let view_after_srv = store.save_server(&upsert).unwrap();
    assert_eq!(view_after_srv.servers[0].emergency_threshold_c, 76);
    assert!(view_after_srv.syslog.as_ref().is_some_and(|s| s.enabled));

    // 4. Verify parsed config + UI_PROFILE env override + TelemetryState /api/status exposure.
    let disk_raw = fs::read_to_string(&cfg_path).unwrap();
    let (ctrl_file, srvs) =
        parse_config_str_with_env(&disk_raw, "servers.json", |_| None, true).unwrap();
    assert_eq!(ctrl_file.ui_profile, UiProfile::Standard);
    assert!(!ctrl_file.ui_profile_from_env);
    assert_eq!(
        ctrl_file.syslog.as_ref().map(|s| s.protocol),
        Some(SyslogProtocol::Tcp)
    );
    assert_eq!(
        ctrl_file.active_enterprise_features(),
        vec!["Syslog".to_string()]
    );

    let (ctrl_env, _) = parse_config_str_with_env(
        &disk_raw,
        "servers.json",
        |k| (k == "UI_PROFILE").then(|| "enterprise".to_string()),
        true,
    )
    .unwrap();
    assert_eq!(ctrl_env.ui_profile, UiProfile::Enterprise);
    assert!(ctrl_env.ui_profile_from_env);

    let tel = TelemetryState::new(&ctrl_file, &srvs, 1000.0, false);
    let status = tel.status_json(1010.0);
    assert_eq!(status["ui_profile"], "standard");
    assert_eq!(status["ui_profile_from_env"], false);
    assert_eq!(status["active_enterprise_features"], json!(["Syslog"]));
}

#[test]
fn config_history_retention_cap_redacted_diff_and_rollback() {
    use dell_multi_fan_controller::settings::{
        GlobalSettingsUpdate, MAX_HISTORY_SNAPSHOTS, REDACTED_SECRET_SENTINEL,
    };

    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let initial = json!({
        "loop_interval_seconds": 30,
        "servers": [{
            "name": "r730-core",
            "enabled": true,
            "idrac_host": "192.0.2.10",
            "idrac_username": "root",
            "idrac_password": "UltraSecretInlinePassword!",
            "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();
    let store = SettingsStore::new(cfg_path.clone(), true);

    // Perform 30 saves — verify .history/ retains at most 25 snapshots and never copies .secrets/.
    for step in 1..=30u64 {
        store
            .save_global_settings(&GlobalSettingsUpdate {
                loop_interval_seconds: Some(30 + step),
                command_timeout_seconds: None,
                max_runtime_minutes: None,
                config_watch_seconds: None,
                ui_profile: None,
                audit_log_path: None,
                audit_log_max_mb: None,
                syslog: None,
                ..GlobalSettingsUpdate::default()
            })
            .unwrap();
    }

    let history = store.list_history();
    assert_eq!(
        history.len(),
        MAX_HISTORY_SNAPSHOTS,
        "history must be capped at {MAX_HISTORY_SNAPSHOTS}"
    );
    assert!(
        !store.history_dir().join(".secrets").exists(),
        ".history/ must never copy .secrets/"
    );

    // Redacted diff against the most recent snapshot must NEVER leak inline passwords.
    let newest_snap = &history[0];
    let diff = store.diff_snapshot(&newest_snap.id).unwrap();
    assert!(!diff.identical);
    assert!(diff.added_lines >= 1 && diff.removed_lines >= 1);
    let combined: String = diff
        .diff_lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !combined.contains("UltraSecretInlinePassword!"),
        "diff must redact inline password"
    );
    assert!(combined.contains(REDACTED_SECRET_SENTINEL));

    // Roll back to the newest pre-save snapshot (loop_interval_seconds = 59).
    let rolled = store
        .rollback_to_snapshot(&newest_snap.id, "admin")
        .unwrap();
    assert_eq!(rolled.loop_interval_seconds, 59);
}

#[test]
fn commit_confirmed_defers_secret_cleanup_and_auto_reverts_on_crash_or_triggers() {
    use dell_multi_fan_controller::config::load_config_with_env;

    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let store = SettingsStore::with_master_key(cfg_path.clone(), true, None);

    // Seed two servers with managed write-only .secrets/ files.
    let make_upsert = |name: &str, host: &str, pw: &str| ServerUpsertRequest {
        original_name: None,
        name: name.to_string(),
        enabled: true,
        monitor_only: false,
        bmc_vendor: Some("dell".to_string()),
        supermicro_zones: None,
        supermicro_auto_mode: None,
        inlet_sensor: None,
        exhaust_sensor: None,
        preset: Some("balanced-1u".to_string()),
        ipmi_interface: Some("lanplus".to_string()),
        idrac_host: host.to_string(),
        idrac_username: "dmfc-fanctrl".to_string(),
        ipmi_port: None,
        ipmi_cipher_suite: None,
        ipmi_privilege_level: None,
        ipmi_batch_mode: None,
        password_mode: Some("secret_file".to_string()),
        password: Some(pw.to_string()),
        idrac_password_env: None,
        emergency_threshold_c: Some(74),
        hysteresis_down_c: None,
        min_step_hold_seconds: None,
        force_static_mode: Some(true),
        shutdown_fan_pct: None,
        max_fan_rpm_guard: None,
        poll_power_watts: None,
        detect_failed_fans: None,
        auto_damp_hunting: None,
        disable_pcie_response: None,
        fan_curve: None,
        confirm_timeout_seconds: None,
        ..ServerUpsertRequest::default()
    };
    store
        .save_server(&make_upsert("r630-alpha", "192.0.2.10", "AlphaSecret#1"))
        .unwrap();
    store
        .save_server(&make_upsert("r630-beta", "192.0.2.11", "BetaSecret#2"))
        .unwrap();

    let beta_secret_path = dir.path().join(".secrets").join("r630-beta");
    assert!(beta_secret_path.is_file());

    // 1. Delete r630-beta WITH Commit-Confirmed (120s).
    let view_pending = store
        .delete_server_with_options(
            "r630-beta",
            "admin",
            Some(120),
            &["r630-alpha".to_string(), "r630-beta".to_string()],
        )
        .unwrap();
    assert_eq!(view_pending.servers.len(), 1);
    assert!(view_pending.pending_confirm.is_some());
    assert!(
        beta_secret_path.is_file(),
        "managed .secrets/r630-beta MUST be preserved until confirmation succeeds"
    );

    // Overlapping save while pending is rejected.
    let overlap_err = store
        .delete_server_with_options("r630-alpha", "admin", None, &[])
        .unwrap_err();
    assert!(overlap_err.contains("currently pending"));

    // 2. Verify runtime auto-revert triggers (healthy=None, 1 error=None, 2 errors=Some, emergency=Some, expired=Some).
    let pending = store.pending_confirm_state().unwrap();
    let mid_epoch = pending.created_at_epoch + 10.0;
    assert_eq!(
        store.check_pending_confirm_triggers(mid_epoch, &[("r630-alpha".into(), false, 0)]),
        None
    );
    assert_eq!(
        store.check_pending_confirm_triggers(mid_epoch, &[("r630-alpha".into(), false, 1)]),
        None
    );
    assert_eq!(
        store.check_pending_confirm_triggers(mid_epoch, &[("r630-alpha".into(), false, 2)]),
        Some("host-unreachable:r630-alpha".to_string())
    );
    assert_eq!(
        store.check_pending_confirm_triggers(mid_epoch, &[("r630-alpha".into(), true, 0)]),
        Some("host-thermal-emergency:r630-alpha".to_string())
    );
    assert_eq!(
        store.check_pending_confirm_triggers(pending.deadline_epoch + 1.0, &[]),
        Some("confirm-timeout-expired".to_string())
    );

    // 3. Simulate container crash/restart before confirmation: fresh SettingsStore auto-reverts cleanly!
    let restarted_store = SettingsStore::with_master_key(cfg_path.clone(), true, None);
    let recovered = restarted_store
        .check_startup_pending_confirm()
        .unwrap()
        .expect("startup must detect unconfirmed .pending_confirm.json");
    assert!(recovered.summary.contains("r630-beta"));
    assert!(restarted_store.pending_confirm_state().is_none());
    assert!(
        beta_secret_path.is_file(),
        "reverted config must still have its .secrets/r630-beta file intact"
    );
    let (_ctrl, restored_servers) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert_eq!(restored_servers.len(), 2);
    assert_eq!(restored_servers[1].idrac_password.expose(), "BetaSecret#2");

    // 4. Now repeat with explicit Confirm -> deferred secret deletion executes cleanly!
    restarted_store
        .delete_server_with_options("r630-beta", "admin", Some(120), &[])
        .unwrap();
    assert!(beta_secret_path.is_file());
    let (_confirmed, after_confirm) = restarted_store.confirm_pending().unwrap();
    assert!(after_confirm.pending_confirm.is_none());
    assert_eq!(after_confirm.servers.len(), 1);
    assert!(
        !beta_secret_path.exists(),
        "orphaned .secrets/r630-beta must be deleted once Commit-Confirmed is confirmed"
    );
}

#[test]
fn audit_logger_rotates_redacts_secrets_and_degrades_gracefully_when_unwritable() {
    use dell_multi_fan_controller::audit::{AuditLogger, AUDIT_RING_CAPACITY};

    let dir = TempDir::new().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let logger = AuditLogger::with_max_files(Some(audit_path.clone()), 400, 3);

    let entry = logger.record(
        "admin",
        "192.0.2.50",
        "auth.login",
        "session",
        "ok",
        "password=TopSecret123 Bearer my-secret-tok dmfc-setup-abcd1234",
    );
    assert!(!entry.detail.contains("TopSecret123"));
    assert!(!entry.detail.contains("my-secret-tok"));
    assert!(!entry.detail.contains("dmfc-setup-abcd1234"));
    assert!(entry.detail.contains("[REDACTED]"));
    assert!(logger.is_writable());

    // Trigger rotation by writing several entries past 400 bytes.
    for i in 0..10 {
        logger.record(
            "admin",
            "192.0.2.50",
            "settings.global_save",
            "global",
            "ok",
            &format!("Saved iteration {i} with loop interval update"),
        );
    }
    assert!(
        rotated_log_path(&audit_path, 1).is_file(),
        "audit.jsonl.1 backup must exist after rotation"
    );

    // Graceful degradation when target path is unwritable (point path at a directory).
    let bad_path = dir.path().join("unwritable-dir");
    fs::create_dir_all(&bad_path).unwrap();
    let fallback_logger = AuditLogger::new(Some(bad_path), 1024 * 1024);
    for i in 0..(AUDIT_RING_CAPACITY + 25) {
        fallback_logger.record(
            "admin",
            "192.0.2.51",
            "settings.raw_save",
            "servers.json",
            "ok",
            &format!("entry #{i}"),
        );
    }
    assert!(!fallback_logger.is_writable());
    let recent = fallback_logger.recent(500);
    assert_eq!(recent.len(), AUDIT_RING_CAPACITY);
    assert!(recent[0]
        .detail
        .contains(&format!("entry #{}", AUDIT_RING_CAPACITY + 24)));
}

#[test]
fn syslog_rfc5424_framing_udp_tcp_delivery_and_failure_warning() {
    use dell_multi_fan_controller::audit::AuditEntry;
    use dell_multi_fan_controller::config::{SyslogConfig, SyslogProtocol};
    use dell_multi_fan_controller::syslog::{
        format_rfc5424_alert, format_rfc5424_audit, send_syslog_frame, SyslogHealth,
    };
    use std::net::{TcpListener, UdpSocket};

    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_sock
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();

    let udp_cfg = SyslogConfig {
        enabled: true,
        host: "127.0.0.1".to_string(),
        port: udp_port,
        protocol: SyslogProtocol::Udp,
        facility: 16, // local0
        app_name: "dell-multi-fan-controller".to_string(),
        include_audit: true,
        include_alerts: true,
    };

    let audit_entry = AuditEntry {
        ts: "2026-12-26T20:00:00Z".to_string(),
        actor: "admin".to_string(),
        role: None,
        client_ip: "192.0.2.50".to_string(),
        action: "settings.rollback".to_string(),
        target: "snap-01".to_string(),
        result: "ok".to_string(),
        detail: "Rolled back [test] \"quoted\"".to_string(),
    };
    let udp_frame = format_rfc5424_audit(&udp_cfg, &audit_entry, "dmfc-node1");
    // PRI = 16*8 + 6 (Informational) = 134
    assert!(
        udp_frame.starts_with("<134>1 2026-12-26T20:00:00Z dmfc-node1 dell-multi-fan-controller ")
    );
    assert!(udp_frame.contains("[dmfc@32473 kind=\"audit\" actor=\"admin\""));
    send_syslog_frame(&udp_cfg, &udp_frame).unwrap();

    let mut udp_buf = [0u8; 2048];
    let (n, _) = udp_sock.recv_from(&mut udp_buf).unwrap();
    let received_udp = String::from_utf8_lossy(&udp_buf[..n]);
    assert_eq!(received_udp, udp_frame);

    // TCP RFC 5424 delivery.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let tcp_cfg = SyslogConfig {
        protocol: SyslogProtocol::Tcp,
        port: tcp_port,
        ..udp_cfg
    };
    let alert_event = AlertEvent {
        event_key: "thermal-emergency".to_string(),
        level: "crit".to_string(),
        server: "r730-core".to_string(),
        title: "[r730-core] Thermal Emergency".to_string(),
        message: "CPU reached 76C".to_string(),
        bypass_cooldown: false,
    };
    let tcp_frame = format_rfc5424_alert(&tcp_cfg, &alert_event, "dmfc-node1");
    // PRI = 16*8 + 2 (Critical) = 130
    assert!(tcp_frame.starts_with("<130>1 "));
    assert!(tcp_frame.contains("[dmfc@32473 kind=\"alert\" server=\"r730-core\" event=\"thermal-emergency\" level=\"crit\"]"));

    let reader_handle = std::thread::spawn(move || {
        let (mut stream, _) = tcp_listener.accept().unwrap();
        let mut s = String::new();
        stream.read_to_string(&mut s).unwrap();
        s
    });
    send_syslog_frame(&tcp_cfg, &tcp_frame).unwrap();
    let received_tcp = reader_handle.join().unwrap();
    assert_eq!(received_tcp, format!("{tcp_frame}\n"));

    // Sustained delivery failure dashboard warning threshold.
    let mut health = SyslogHealth {
        enabled: true,
        consecutive_failures: 2,
        last_error: Some("connection refused".to_string()),
        ..SyslogHealth::default()
    };
    assert!(health.dashboard_warning().is_none());
    health.consecutive_failures = 3;
    assert!(health
        .dashboard_warning()
        .is_some_and(|w| w.contains("3 consecutive errors")));
}

#[test]
fn auto_resolving_incident_webhooks_pagerduty_opsgenie_and_alertmanager() {
    use dell_multi_fan_controller::webhooks::{
        build_curl_stdin_config_for_url, resolve_webhook_target_url,
    };

    let trigger_ev = AlertEvent {
        event_key: "thermal-emergency".to_string(),
        level: "crit".to_string(),
        server: "r630-prod".to_string(),
        title: "[r630-prod] Thermal Emergency".to_string(),
        message: "CPU reached 76C".to_string(),
        bypass_cooldown: false,
    };
    let resolve_ev = AlertEvent {
        event_key: "thermal-emergency".to_string(),
        level: "info".to_string(),
        server: "r630-prod".to_string(),
        title: "[r630-prod] Thermal Emergency Cleared".to_string(),
        message: "CPU cooled to 58C".to_string(),
        bypass_cooldown: true,
    };

    // 1. PagerDuty Events API v2: trigger + resolve with identical stable dedup_key.
    let pd_cfg = WebhookConfig {
        name: "pd".to_string(),
        enabled: true,
        url: "https://events.pagerduty.com/v2/enqueue".to_string(),
        format: WebhookFormat::PagerDuty,
        cooldown_seconds: 300,
        timeout_seconds: 5,
        auth_header: None,
        token: Some(SecretString::new("pd-routing-secret")),
        user_key: None,
        chat_id: None,
        min_level: "warn".to_string(),
        events: Vec::new(),
    };
    let (pd_ct, _, pd_trig_body) = build_webhook_payload(&pd_cfg, &trigger_ev);
    assert_eq!(pd_ct, "application/json");
    let pd_trig: serde_json::Value = serde_json::from_str(&pd_trig_body).unwrap();
    assert_eq!(pd_trig["event_action"], "trigger");
    assert_eq!(pd_trig["dedup_key"], "dmfc:r630-prod:thermal-emergency");
    assert_eq!(pd_trig["routing_key"], "pd-routing-secret");
    assert_eq!(pd_trig["payload"]["severity"], "critical");

    let (_, _, pd_res_body) = build_webhook_payload(&pd_cfg, &resolve_ev);
    let pd_res: serde_json::Value = serde_json::from_str(&pd_res_body).unwrap();
    assert_eq!(pd_res["event_action"], "resolve");
    assert_eq!(pd_res["dedup_key"], "dmfc:r630-prod:thermal-emergency");

    // HA failback resolves ha-failover via canonical incident key.
    let ha_back = AlertEvent {
        event_key: "ha-failback".to_string(),
        level: "info".to_string(),
        server: "ha-coordinator".to_string(),
        title: "HA Failback".to_string(),
        message: "Primary healthy".to_string(),
        bypass_cooldown: true,
    };
    let (_, _, pd_ha_body) = build_webhook_payload(&pd_cfg, &ha_back);
    let pd_ha: serde_json::Value = serde_json::from_str(&pd_ha_body).unwrap();
    assert_eq!(pd_ha["event_action"], "resolve");
    assert_eq!(pd_ha["dedup_key"], "dmfc:ha-coordinator:ha-failover");

    // 2. Opsgenie Alert API v2: create with alias + close URL with encoded alias + GenieKey via curl stdin.
    let og_cfg = WebhookConfig {
        name: "og".to_string(),
        enabled: true,
        url: "https://api.opsgenie.com/v2/alerts".to_string(),
        format: WebhookFormat::Opsgenie,
        cooldown_seconds: 300,
        timeout_seconds: 5,
        auth_header: None,
        token: Some(SecretString::new("og-api-secret")),
        user_key: None,
        chat_id: None,
        min_level: "warn".to_string(),
        events: Vec::new(),
    };
    assert_eq!(
        resolve_webhook_target_url(&og_cfg, &trigger_ev),
        "https://api.opsgenie.com/v2/alerts"
    );
    let (_, _, og_trig_body) = build_webhook_payload(&og_cfg, &trigger_ev);
    let og_trig: serde_json::Value = serde_json::from_str(&og_trig_body).unwrap();
    assert_eq!(og_trig["alias"], "dmfc:r630-prod:thermal-emergency");
    assert_eq!(og_trig["priority"], "P1");

    let og_close_url = resolve_webhook_target_url(&og_cfg, &resolve_ev);
    assert_eq!(
        og_close_url,
        "https://api.opsgenie.com/v2/alerts/dmfc%3Ar630-prod%3Athermal-emergency/close?identifierType=alias"
    );
    let (_, _, og_res_body) = build_webhook_payload(&og_cfg, &resolve_ev);
    let og_res: serde_json::Value = serde_json::from_str(&og_res_body).unwrap();
    assert_eq!(og_res["note"], "CPU cooled to 58C");
    let curl_stdin = build_curl_stdin_config_for_url(
        &og_cfg,
        &og_close_url,
        "application/json",
        &[],
        &og_res_body,
    );
    assert!(curl_stdin.contains("header = \"Authorization: GenieKey og-api-secret\""));
    assert!(curl_stdin.contains(&og_close_url));

    // 3. Alertmanager v2: array payload without endsAt on trigger, with endsAt on resolve.
    let am_cfg = WebhookConfig {
        name: "am".to_string(),
        enabled: true,
        url: "http://198.51.100.20:9093/api/v2/alerts".to_string(),
        format: WebhookFormat::Alertmanager,
        cooldown_seconds: 300,
        timeout_seconds: 5,
        auth_header: None,
        token: None,
        user_key: None,
        chat_id: None,
        min_level: "warn".to_string(),
        events: Vec::new(),
    };
    let (_, _, am_trig_body) = build_webhook_payload(&am_cfg, &trigger_ev);
    let am_trig: serde_json::Value = serde_json::from_str(&am_trig_body).unwrap();
    assert_eq!(am_trig[0]["labels"]["alertname"], "DmfcThermalEmergency");
    assert_eq!(am_trig[0]["labels"]["severity"], "critical");
    assert!(am_trig[0].get("startsAt").is_some());
    assert!(am_trig[0].get("endsAt").is_none());

    let (_, _, am_res_body) = build_webhook_payload(&am_cfg, &resolve_ev);
    let am_res: serde_json::Value = serde_json::from_str(&am_res_body).unwrap();
    assert_eq!(am_res[0]["labels"]["alertname"], "DmfcThermalEmergency");
    assert!(am_res[0].get("endsAt").is_some());
}

#[test]
fn web_api_history_diff_rollback_confirm_and_audit_endpoints() {
    use dell_multi_fan_controller::audit::AuditLogger;

    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let initial = json!({
        "loop_interval_seconds": 30,
        "servers": [{
            "name": "r630-api",
            "enabled": true,
            "idrac_host": "192.0.2.10",
            "idrac_username": "root",
            "idrac_password": "api-secret-password",
            "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

    let now_ep = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let auth = Arc::new(AuthManager::new(dir.path(), true));
    let session = auth
        .setup_admin(None, "AdminPass#2026!", true, now_ep)
        .unwrap();
    let cookie = format!("dmfc_session={session}");

    let settings = Arc::new(SettingsStore::new(cfg_path.clone(), true));
    let audit = Arc::new(AuditLogger::new(
        Some(dir.path().join("audit.jsonl")),
        1024 * 1024,
    ));
    let (ctrl, srvs) = load_config_with_env(&cfg_path, |_| None).unwrap();
    let telemetry = Arc::new(RwLock::new(TelemetryState::new(
        &ctrl, &srvs, 1000.0, false,
    )));
    let mut ctx = WebContext::read_only(telemetry, Arc::new(srvs), 20, false);
    ctx.auth = Some(auth);
    ctx.settings = Some(settings);
    ctx.audit = Some(audit);
    let runner = MockIpmi::from_outputs(&[]);

    // Unauthenticated /api/audit -> 401.
    let unauth_audit = route_request_full(
        "GET",
        "/api/audit",
        HttpRequestMeta::default(),
        None,
        &ctx,
        &runner,
    );
    assert_eq!(unauth_audit.status_code, 401);

    let authed_meta = HttpRequestMeta {
        cookie_header: Some(&cookie),
        csrf_header: Some("1"),
        host_header: Some("127.0.0.1:8080"),
        origin_header: Some("http://127.0.0.1:8080"),
        peer_ip: Some("192.0.2.50"),
        ..HttpRequestMeta::default()
    };

    // Save global timing with Commit-Confirmed (120s).
    let save_resp = route_request_full(
        "PUT",
        "/api/settings/global",
        authed_meta,
        Some(r#"{"loop_interval_seconds":42,"confirm_timeout_seconds":120}"#),
        &ctx,
        &runner,
    );
    assert_eq!(save_resp.status_code, 200);
    let save_json: serde_json::Value = serde_json::from_slice(&save_resp.body).unwrap();
    assert_eq!(save_json["settings"]["loop_interval_seconds"], 42);
    assert!(save_json["settings"]["pending_confirm"].is_object());

    // History lists snapshot; diff redacts inline password.
    let hist_resp = route_request_full(
        "GET",
        "/api/settings/history",
        authed_meta,
        None,
        &ctx,
        &runner,
    );
    assert_eq!(hist_resp.status_code, 200);
    let hist_json: serde_json::Value = serde_json::from_slice(&hist_resp.body).unwrap();
    let snap_id = hist_json["snapshots"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let diff_resp = route_request_full(
        "GET",
        &format!("/api/settings/history/diff?id={snap_id}"),
        authed_meta,
        None,
        &ctx,
        &runner,
    );
    assert_eq!(diff_resp.status_code, 200);
    let diff_str = String::from_utf8_lossy(&diff_resp.body);
    assert!(!diff_str.contains("api-secret-password"));
    assert!(diff_str.contains("__REDACTED__"));

    // Cancel-confirm reverts loop_interval_seconds back to 30.
    let cancel_resp = route_request_full(
        "POST",
        "/api/settings/cancel-confirm",
        authed_meta,
        Some("{}"),
        &ctx,
        &runner,
    );
    assert_eq!(cancel_resp.status_code, 200);
    let cancel_json: serde_json::Value = serde_json::from_slice(&cancel_resp.body).unwrap();
    assert_eq!(cancel_json["settings"]["loop_interval_seconds"], 30);
    assert!(cancel_json["settings"]["pending_confirm"].is_null());

    // Audit endpoint returns structured entries including global_save & cancel_confirm.
    let audit_resp = route_request_full(
        "GET",
        "/api/audit?limit=50",
        authed_meta,
        None,
        &ctx,
        &runner,
    );
    assert_eq!(audit_resp.status_code, 200);
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_resp.body).unwrap();
    let actions: Vec<&str> = audit_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    assert!(actions.contains(&"settings.global_save"));
    assert!(actions.contains(&"settings.cancel_confirm"));
}

// =========================================================================
// Wave B Enterprise Roadmap Tests: Multi-User RBAC + CIDR Forward-Auth SSO
// =========================================================================

#[test]
fn rbac_auth_json_v1_to_v2_upgrade_and_last_admin_guard() {
    use dell_multi_fan_controller::auth::{hex_encode, pbkdf2_hmac_sha256, Role, AUTH_FILENAME};

    let dir = TempDir::new().unwrap();
    let auth_path = dir.path().join(AUTH_FILENAME);

    // 1. Write a legacy v1 .auth.json file (exact pre-Wave-B format).
    let salt = b"0123456789abcdef";
    let mut derived = [0u8; 32];
    pbkdf2_hmac_sha256(b"LegacyAdminPass!", salt, 1_000, &mut derived);
    let v1_json = json!({
        "version": 1,
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": 1_000,
        "salt_hex": hex_encode(salt),
        "hash_hex": hex_encode(&derived),
    });
    fs::write(&auth_path, serde_json::to_string_pretty(&v1_json).unwrap()).unwrap();

    // Load v1 seamlessly as single 'admin' Admin account.
    let auth = AuthManager::with_options(dir.path(), true, 1_000, None, false, false);
    assert!(auth.is_configured());
    assert!(!auth.needs_setup());
    assert_eq!(auth.user_count(), 1);
    assert!(!auth.multi_user_enabled());
    assert_eq!(auth.rbac_enterprise_feature_label(), None);

    // Legacy single-password login works with no username supplied.
    let (tok, id) = auth
        .login_user("192.0.2.10", None, "LegacyAdminPass!", 1000.0)
        .unwrap();
    assert_eq!(id.username, "admin");
    assert_eq!(id.role, Role::Admin);
    assert!(auth.validate_session(&tok, 1010.0));

    // 2. Last-Admin Guard rejects deleting, demoting, or disabling the only enabled Admin.
    assert!(auth.delete_user("admin").is_err());
    assert!(auth
        .update_user("admin", Some(Role::Operator), None, None)
        .is_err());
    assert!(auth
        .update_user("admin", Some(Role::Viewer), None, None)
        .is_err());
    assert!(auth.update_user("admin", None, Some(false), None).is_err());

    // 3. Adding a second user upgrades .auth.json cleanly to version 2 while keeping admin hash intact.
    let op = auth
        .create_user("ops-jane", Role::Operator, "OperatorPass#1", true)
        .unwrap();
    assert_eq!(op.username, "ops-jane");
    assert_eq!(op.role, Role::Operator);
    assert!(auth.multi_user_enabled());
    assert_eq!(
        auth.rbac_enterprise_feature_label().as_deref(),
        Some("RBAC (2 users)")
    );

    let disk_v2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&auth_path).unwrap()).unwrap();
    assert_eq!(disk_v2["version"], 2);
    assert_eq!(disk_v2["users"].as_array().unwrap().len(), 2);

    // Reload from disk and verify both original v1 admin and new operator log in cleanly.
    let reloaded = AuthManager::with_options(dir.path(), true, 1_000, None, false, false);
    assert_eq!(reloaded.user_count(), 2);
    let (_, admin_id) = reloaded
        .login_user("192.0.2.10", Some("admin"), "LegacyAdminPass!", 2000.0)
        .unwrap();
    assert_eq!(admin_id.role, Role::Admin);
    let (op_tok, op_id) = reloaded
        .login_user("192.0.2.11", Some("ops-jane"), "OperatorPass#1", 2000.0)
        .unwrap();
    assert_eq!(op_id.role, Role::Operator);
    assert!(reloaded
        .validate_session_identity(&op_tok, 2005.0)
        .is_some());

    // Adding a second Admin unlocks demoting/deleting the first Admin.
    reloaded
        .create_user("admin-2", Role::Admin, "SecondAdmin#2", true)
        .unwrap();
    reloaded
        .update_user("admin", Some(Role::Operator), None, None)
        .unwrap();
    // Now admin-2 is the last enabled Admin -> cannot delete or disable admin-2.
    assert!(reloaded.delete_user("admin-2").is_err());
    assert!(reloaded
        .update_user("admin-2", None, Some(false), None)
        .is_err());
}

#[test]
fn rbac_complete_viewer_operator_admin_endpoint_matrix_and_audit_roles() {
    use dell_multi_fan_controller::audit::AuditLogger;
    use dell_multi_fan_controller::auth::Role;
    use dell_multi_fan_controller::config::parse_config_str_with_env;
    use dell_multi_fan_controller::schedule::OverrideStore;

    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let initial = json!({
        "loop_interval_seconds": 30,
        "web_ui_control_token": "legacy-ctrl-secret",
        "servers": [{
            "name": "r630-rbac",
            "enabled": true,
            "idrac_host": "192.0.2.10",
            "idrac_username": "root",
            "idrac_password": "secret-password",
            "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();
    let (ctrl, srvs) = parse_config_str_with_env(
        &fs::read_to_string(&cfg_path).unwrap(),
        "servers.json",
        |_| None,
        true,
    )
    .unwrap();

    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("dmfc-setup-rbac".to_string()),
        true,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let admin_tok = auth
        .setup_admin(Some("dmfc-setup-rbac"), "AdminPass#2026", false, now)
        .unwrap();
    auth.create_user("ops-user", Role::Operator, "OperatorPass#1", true)
        .unwrap();
    auth.create_user("view-user", Role::Viewer, "ViewerPass#1", true)
        .unwrap();
    let (op_tok, _) = auth
        .login_user("192.0.2.21", Some("ops-user"), "OperatorPass#1", now)
        .unwrap();
    let (view_tok, _) = auth
        .login_user("192.0.2.22", Some("view-user"), "ViewerPass#1", now)
        .unwrap();

    let admin_cookie = format!("dmfc_session={admin_tok}");
    let op_cookie = format!("dmfc_session={op_tok}");
    let view_cookie = format!("dmfc_session={view_tok}");

    let settings = Arc::new(SettingsStore::new(cfg_path.clone(), true));
    let audit = Arc::new(AuditLogger::in_memory());
    let tel = Arc::new(RwLock::new(TelemetryState::new(&ctrl, &srvs, now, false)));
    let mut ctx = WebContext::read_only(tel, Arc::new(srvs), 20, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.settings = Some(Arc::clone(&settings));
    ctx.audit = Some(Arc::clone(&audit));
    ctx.control_token = ctrl.web_ui_control_token.clone();
    ctx.override_store = Some(OverrideStore::new());

    let probe_mock = MockIpmi::from_outputs(&[
        "Firmware Revision : 2.86\n",
        "Product Name : PowerEdge R630\n",
        "Temp | 0Eh | ok | 3.1 | 48 degrees C\n",
        "Fan1 | 30h | ok | 7.1 | 3600 RPM\n",
        "16 05 00 00 00 05 00 01 00 00\n",
    ]);

    fn make_meta(cookie: &str) -> HttpRequestMeta<'_> {
        HttpRequestMeta {
            cookie_header: Some(cookie),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        }
    }

    // 1. /api/auth/status exposes role, username, auth_method, multi_user_enabled.
    let st_op = route_request_full(
        "GET",
        "/api/auth/status",
        make_meta(&op_cookie),
        None,
        &ctx,
        &probe_mock,
    );
    assert_eq!(st_op.status_code, 200);
    let st_op_json: serde_json::Value = serde_json::from_slice(&st_op.body).unwrap();
    assert_eq!(st_op_json["authenticated"], true);
    assert_eq!(st_op_json["username"], "ops-user");
    assert_eq!(st_op_json["role"], "operator");
    assert_eq!(st_op_json["auth_method"], "session");
    assert_eq!(st_op_json["multi_user_enabled"], true);

    // 2. Viewer tier: read endpoints succeed (200); Operator & Admin endpoints return 403!
    for read_path in [
        "/api/status",
        "/api/events",
        "/api/history?server=0&minutes=60",
        "/api/summary",
    ] {
        let r = route_request_full(
            "GET",
            read_path,
            make_meta(&view_cookie),
            None,
            &ctx,
            &probe_mock,
        );
        assert_eq!(r.status_code, 200, "Viewer should read {read_path}");
    }
    assert_eq!(
        route_request_full(
            "POST",
            "/api/override",
            make_meta(&view_cookie),
            Some(r#"{"server":"r630-rbac","profile":"Quiet","ttl_minutes":15}"#),
            &ctx,
            &probe_mock
        )
        .status_code,
        403
    );
    assert_eq!(
        route_request_full(
            "POST",
            "/api/hints/ack",
            make_meta(&view_cookie),
            Some(r#"{"server":"r630-rbac","code":"socket-skew"}"#),
            &ctx,
            &probe_mock
        )
        .status_code,
        403
    );
    assert_eq!(
        route_request_full(
            "POST",
            "/api/probe",
            make_meta(&view_cookie),
            Some(r#"{"server":0}"#),
            &ctx,
            &probe_mock
        )
        .status_code,
        403
    );
    assert_eq!(
        route_request_full(
            "GET",
            "/api/probe/0",
            make_meta(&view_cookie),
            None,
            &ctx,
            &probe_mock
        )
        .status_code,
        403
    );

    // 3. Operator tier: Viewer + override + hints/ack + probe succeed (200).
    let op_ov = route_request_full(
        "POST",
        "/api/override",
        make_meta(&op_cookie),
        Some(r#"{"server":"r630-rbac","profile":"Quiet","ttl_minutes":15}"#),
        &ctx,
        &probe_mock,
    );
    assert_eq!(op_ov.status_code, 200);
    let op_ack = route_request_full(
        "POST",
        "/api/hints/ack",
        make_meta(&op_cookie),
        Some(r#"{"server":"r630-rbac","code":"socket-skew"}"#),
        &ctx,
        &probe_mock,
    );
    assert_eq!(op_ack.status_code, 200);
    let op_probe = route_request_full(
        "POST",
        "/api/probe",
        make_meta(&op_cookie),
        Some(r#"{"server_index":0}"#),
        &ctx,
        &probe_mock,
    );
    assert_eq!(op_probe.status_code, 200);

    // 4. Operator AND Viewer MUST strictly receive 403 on ALL Admin & Wave A endpoints!
    let admin_only_routes: &[(&str, &str, Option<&str>)] = &[
        ("GET", "/api/settings", None),
        (
            "PUT",
            "/api/settings/global",
            Some(r#"{"loop_interval_seconds":45}"#),
        ),
        (
            "PUT",
            "/api/settings/server",
            Some(r#"{"name":"r630-rbac"}"#),
        ),
        (
            "DELETE",
            "/api/settings/server",
            Some(r#"{"name":"r630-rbac"}"#),
        ),
        ("GET", "/api/settings/raw", None),
        (
            "POST",
            "/api/settings/raw/validate",
            Some(r#"{"raw_json":"{}"}"#),
        ),
        ("PUT", "/api/settings/raw", Some(r#"{"raw_json":"{}"}"#)),
        ("GET", "/api/audit", None),
        ("GET", "/api/audit?format=jsonl", None),
        ("GET", "/api/settings/history", None),
        ("GET", "/api/settings/history/diff?id=snap-1", None),
        ("POST", "/api/settings/rollback", Some(r#"{"id":"snap-1"}"#)),
        ("POST", "/api/settings/confirm", Some("{}")),
        ("POST", "/api/settings/cancel-confirm", Some("{}")),
        (
            "PUT",
            "/api/settings/ui-profile",
            Some(r#"{"ui_profile":"enterprise"}"#),
        ),
        ("GET", "/api/auth/users", None),
        (
            "POST",
            "/api/auth/users",
            Some(r#"{"username":"x","role":"admin","password":"Password123!"}"#),
        ),
        (
            "PUT",
            "/api/auth/users/ops-user",
            Some(r#"{"role":"admin"}"#),
        ),
        (
            "DELETE",
            "/api/auth/users/ops-user",
            Some(r#"{"username":"ops-user"}"#),
        ),
        (
            "POST",
            "/api/settings/test-server",
            Some(r#"{"idrac_host":"192.0.2.10"}"#),
        ),
        (
            "POST",
            "/api/settings/provision-user",
            Some(r#"{"server_name":"r630-rbac"}"#),
        ),
        ("POST", "/api/wizard/complete", Some(r#"{"servers":[]}"#)),
    ];
    for (role_label, cookie) in [
        ("operator", op_cookie.as_str()),
        ("viewer", view_cookie.as_str()),
    ] {
        for &(m, p, b) in admin_only_routes {
            let resp = route_request_full(m, p, make_meta(cookie), b, &ctx, &probe_mock);
            assert_eq!(
                resp.status_code, 403,
                "Expected 403 Forbidden for {role_label} on {m} {p}, got {}",
                resp.status_code
            );
        }
    }

    // 5. Legacy web_ui_control_token still works for POST /api/override (actor=control-token, role=operator).
    let tok_ov = route_request_full(
        "POST",
        "/api/override",
        HttpRequestMeta {
            auth_header: Some("Bearer legacy-ctrl-secret"),
            peer_ip: Some("192.0.2.77"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"server":"r630-rbac","profile":"Turbo","ttl_minutes":10}"#),
        &ctx,
        &probe_mock,
    );
    assert_eq!(tok_ov.status_code, 200);

    // 6. Admin accesses Users CRUD + Audit log (recording actor + role) + HA Ingress parity.
    let users_get = route_request_full(
        "GET",
        "/api/auth/users",
        make_meta(&admin_cookie),
        None,
        &ctx,
        &probe_mock,
    );
    assert_eq!(users_get.status_code, 200);
    let users_json: serde_json::Value = serde_json::from_slice(&users_get.body).unwrap();
    assert_eq!(users_json["users"].as_array().unwrap().len(), 3);
    let users_body = String::from_utf8_lossy(&users_get.body);
    assert!(!users_body.contains("salt_hex"));
    assert!(!users_body.contains("hash_hex"));

    let audit_get = route_request_full(
        "GET",
        "/api/audit?limit=100",
        make_meta(&admin_cookie),
        None,
        &ctx,
        &probe_mock,
    );
    assert_eq!(audit_get.status_code, 200);
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_get.body).unwrap();
    let entries = audit_json["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| {
        e["actor"] == "ops-user"
            && e["role"] == "operator"
            && e["action"] == "override.set"
            && e["result"] == "ok"
    }));
    assert!(entries.iter().any(|e| {
        e["actor"] == "control-token" && e["role"] == "operator" && e["action"] == "override.set"
    }));
    assert!(entries.iter().any(|e| {
        e["actor"] == "ops-user" && e["role"] == "operator" && e["result"] == "denied"
    }));

    // Verify existing Wave A audit.jsonl line WITHOUT `role` field still deserializes cleanly!
    let wave_a_line = r#"{"ts":"2026-12-26T18:00:00Z","actor":"admin","client_ip":"192.0.2.50","action":"settings.global_save","target":"global","result":"ok","detail":"Saved global settings"}"#;
    let parsed_legacy: dell_multi_fan_controller::audit::AuditEntry =
        serde_json::from_str(wave_a_line).unwrap();
    assert_eq!(parsed_legacy.actor, "admin");
    assert_eq!(parsed_legacy.role, None);

    // 7. HA Ingress parity (172.30.32.2 + X-Ingress-Path + SUPERVISOR_TOKEN -> Admin).
    let ha_status = route_request_full(
        "GET",
        "/api/auth/status",
        HttpRequestMeta {
            peer_ip: Some("172.30.32.2"),
            ingress_path: Some("/api/hassio_ingress/demo"),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &probe_mock,
    );
    let ha_json: serde_json::Value = serde_json::from_slice(&ha_status.body).unwrap();
    assert_eq!(ha_json["authenticated"], true);
    assert_eq!(ha_json["role"], "admin");
    assert_eq!(ha_json["auth_method"], "ha_ingress");
    assert_eq!(ha_json["via_ha_ingress"], true);
    assert_eq!(
        route_request_full(
            "GET",
            "/api/auth/users",
            HttpRequestMeta {
                peer_ip: Some("172.30.32.2"),
                ingress_path: Some("/api/hassio_ingress/demo"),
                ..HttpRequestMeta::default()
            },
            None,
            &ctx,
            &probe_mock,
        )
        .status_code,
        200
    );
}

#[test]
fn forward_auth_cidr_matching_spoof_rejection_require_auth_and_standard_preservation() {
    use dell_multi_fan_controller::audit::AuditLogger;
    use dell_multi_fan_controller::auth::{ip_matches_any_cidr, parse_cidr_list, IpCidr, Role};
    use dell_multi_fan_controller::config::{
        parse_config_str_with_env, ForwardAuthConfig, ForwardAuthDefaultRole,
    };
    use dell_multi_fan_controller::settings::{ForwardAuthSettingsInput, GlobalSettingsUpdate};

    // 1. Pure-stdlib IPv4 & IPv6 CIDR matching (including IPv4-mapped IPv6 for dual-stack sockets).
    let cidrs = parse_cidr_list(&[
        "192.0.2.10/32".to_string(),
        "198.51.100.0/24".to_string(),
        "2001:db8:abcd::/48".to_string(),
        "::1".to_string(),
    ])
    .unwrap();
    assert!(ip_matches_any_cidr("192.0.2.10", &cidrs));
    assert!(ip_matches_any_cidr("::ffff:192.0.2.10", &cidrs));
    assert!(!ip_matches_any_cidr("192.0.2.11", &cidrs));
    assert!(ip_matches_any_cidr("198.51.100.254", &cidrs));
    assert!(!ip_matches_any_cidr("198.51.101.1", &cidrs));
    assert!(ip_matches_any_cidr("2001:db8:abcd:0001::42", &cidrs));
    assert!(!ip_matches_any_cidr("2001:db8:9999::1", &cidrs));
    assert!(ip_matches_any_cidr("::1", &cidrs));
    assert!(IpCidr::parse("192.0.2.1/33").is_err());
    assert!(IpCidr::parse("2001:db8::/129").is_err());
    assert!(IpCidr::parse("not-an-ip/24").is_err());

    // 2. Config validation rejects enabled forward_auth with empty CIDRs or default_role='admin'.
    let bad_empty_cidrs = json!({
        "forward_auth": { "enabled": true, "trusted_proxy_cidrs": [] },
        "servers": [{
            "name": "s1", "idrac_host": "192.0.2.10", "idrac_username": "root",
            "idrac_password": "pw", "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    assert!(parse_config_str_with_env(&bad_empty_cidrs.to_string(), "t", |_| None, true).is_err());

    let bad_default_admin = json!({
        "forward_auth": {
            "enabled": true,
            "trusted_proxy_cidrs": ["192.0.2.10/32"],
            "default_role": "admin"
        },
        "servers": [{
            "name": "s1", "idrac_host": "192.0.2.10", "idrac_username": "root",
            "idrac_password": "pw", "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    assert!(
        parse_config_str_with_env(&bad_default_admin.to_string(), "t", |_| None, true).is_err()
    );

    // 3. Full HTTP routing test: trusted peer, untrusted peer spoof rejection (even with X-Forwarded-For),
    //    CSRF still enforced under Forward-Auth, web_ui_require_auth + /metrics toggle, and standard-mode preservation.
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let cfg_json = json!({
        "loop_interval_seconds": 30,
        "ui_profile": "enterprise",
        "web_ui_require_auth": true,
        "web_ui_public_metrics_health": true,
        "forward_auth": {
            "enabled": true,
            "trusted_proxy_cidrs": ["192.0.2.10/32", "2001:db8:1::/64"],
            "user_header": "Remote-User",
            "groups_header": "Remote-Groups",
            "admin_groups": ["dmfc-admins"],
            "operator_groups": ["dmfc-ops"],
            "viewer_groups": ["dmfc-viewers"],
            "default_role": "none"
        },
        "servers": [{
            "name": "r730-sso",
            "enabled": true,
            "idrac_host": "192.0.2.20",
            "idrac_username": "root",
            "idrac_password": "pw",
            "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();
    let (ctrl, srvs) = parse_config_str_with_env(
        &fs::read_to_string(&cfg_path).unwrap(),
        "servers.json",
        |_| None,
        true,
    )
    .unwrap();
    assert!(ctrl
        .active_enterprise_features()
        .contains(&"Forward-Auth SSO".to_string()));

    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("dmfc-setup-sso".to_string()),
        false,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    auth.setup_admin(Some("dmfc-setup-sso"), "AdminPass#2026", false, now)
        .unwrap();
    auth.create_user("ops-local", Role::Operator, "LocalOps#1", true)
        .unwrap();

    let settings = Arc::new(SettingsStore::new(cfg_path.clone(), true));
    let audit = Arc::new(AuditLogger::in_memory());
    let tel = Arc::new(RwLock::new(TelemetryState::new(&ctrl, &srvs, now, false)));
    let mut ctx = WebContext::read_only(tel, Arc::new(srvs), 20, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.settings = Some(Arc::clone(&settings));
    ctx.audit = Some(Arc::clone(&audit));
    ctx.set_web_auth_config(
        ctrl.web_ui_require_auth,
        ctrl.web_ui_public_metrics_health,
        ctrl.forward_auth.clone(),
    );
    let noop = MockIpmi::from_outputs(&[]);

    // 3a. web_ui_require_auth=true & public_metrics_health=true:
    //     anonymous GET /api/status -> 401, GET /metrics & /healthz -> 200!
    assert_eq!(
        route_request_full(
            "GET",
            "/api/status",
            HttpRequestMeta::default(),
            None,
            &ctx,
            &noop
        )
        .status_code,
        401
    );
    assert_eq!(
        route_request_full(
            "GET",
            "/metrics",
            HttpRequestMeta::default(),
            None,
            &ctx,
            &noop
        )
        .status_code,
        200
    );
    assert_eq!(
        route_request_full(
            "GET",
            "/healthz",
            HttpRequestMeta::default(),
            None,
            &ctx,
            &noop
        )
        .status_code,
        200
    );

    // 3b. Untrusted peer spoofing Remote-User (even with forged X-Forwarded-For matching trusted CIDR!)
    //     MUST be rejected, audit-logged, and surfaced as a dashboard security warning.
    let spoof_headers = vec![
        ("Remote-User".to_string(), "evil-admin".to_string()),
        ("Remote-Groups".to_string(), "dmfc-admins".to_string()),
        ("X-Forwarded-For".to_string(), "192.0.2.10".to_string()),
    ];
    let spoof_resp = route_request_full(
        "GET",
        "/api/settings",
        HttpRequestMeta {
            peer_ip: Some("203.0.113.99"),
            extra_headers: &spoof_headers,
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(spoof_resp.status_code, 401);
    let recent_audit = audit.recent(10);
    assert!(recent_audit.iter().any(|e| {
        e.action == "auth.forward_auth_spoof"
            && e.result == "denied"
            && e.client_ip == "203.0.113.99"
    }));

    // 3c. Trusted proxy IPv4 & IPv6 peers map groups cleanly; unmapped user gets default_role='none' -> 401.
    let unmapped_hdrs = vec![
        ("Remote-User".to_string(), "stranger".to_string()),
        ("Remote-Groups".to_string(), "random-group".to_string()),
    ];
    assert_eq!(
        route_request_full(
            "GET",
            "/api/status",
            HttpRequestMeta {
                peer_ip: Some("192.0.2.10"),
                extra_headers: &unmapped_hdrs,
                ..HttpRequestMeta::default()
            },
            None,
            &ctx,
            &noop,
        )
        .status_code,
        401
    );

    let sso_admin_hdrs = vec![
        ("Remote-User".to_string(), "alice".to_string()),
        ("Remote-Groups".to_string(), "staff|dmfc-admins".to_string()),
    ];
    let sso_status = route_request_full(
        "GET",
        "/api/status",
        HttpRequestMeta {
            peer_ip: Some("2001:db8:1::42"),
            extra_headers: &sso_admin_hdrs,
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(sso_status.status_code, 200);
    let status_json: serde_json::Value = serde_json::from_slice(&sso_status.body).unwrap();
    // Merged active_enterprise_features includes BOTH RBAC (2 users) AND Forward-Auth SSO!
    let feats: Vec<&str> = status_json["active_enterprise_features"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        feats.contains(&"RBAC (2 users)"),
        "expected RBAC feature in {feats:?}"
    );
    assert!(
        feats.contains(&"Forward-Auth SSO"),
        "expected Forward-Auth SSO feature in {feats:?}"
    );
    // Security warning from earlier spoof attempt surfaces in /api/status warnings!
    let warn_codes: Vec<&str> = status_json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["code"].as_str())
        .collect();
    assert!(warn_codes.contains(&"forward-auth-spoof"));

    // 3d. CSRF & Origin validation stays strictly active on mutating routes even under Forward-Auth!
    let csrf_missing = route_request_full(
        "PUT",
        "/api/settings/ui-profile",
        HttpRequestMeta {
            peer_ip: Some("192.0.2.10"),
            extra_headers: &sso_admin_hdrs,
            ..HttpRequestMeta::default()
        },
        Some(r#"{"ui_profile":"standard"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(csrf_missing.status_code, 403);

    // 3e. Switch to `standard` mode & save Global Timing -> preserves forward_auth & .auth.json users untouched!
    let to_std = route_request_full(
        "PUT",
        "/api/settings/ui-profile",
        HttpRequestMeta {
            peer_ip: Some("192.0.2.10"),
            csrf_header: Some("1"),
            extra_headers: &sso_admin_hdrs,
            ..HttpRequestMeta::default()
        },
        Some(r#"{"ui_profile":"standard"}"#),
        &ctx,
        &noop,
    );
    assert_eq!(to_std.status_code, 200);

    let save_in_std = route_request_full(
        "PUT",
        "/api/settings/global",
        HttpRequestMeta {
            peer_ip: Some("192.0.2.10"),
            csrf_header: Some("1"),
            extra_headers: &sso_admin_hdrs,
            ..HttpRequestMeta::default()
        },
        Some(
            r#"{"loop_interval_seconds":45,"command_timeout_seconds":25,"config_watch_seconds":10}"#,
        ),
        &ctx,
        &noop,
    );
    assert_eq!(save_in_std.status_code, 200);
    let save_json: serde_json::Value = serde_json::from_slice(&save_in_std.body).unwrap();
    assert_eq!(save_json["settings"]["ui_profile"], "standard");
    assert_eq!(save_json["settings"]["forward_auth"]["enabled"], true);
    assert_eq!(
        save_json["settings"]["forward_auth"]["trusted_proxy_cidrs"],
        json!(["192.0.2.10/32", "2001:db8:1::/64"])
    );
    let set_feats: Vec<&str> = save_json["settings"]["active_enterprise_features"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(set_feats.contains(&"RBAC (2 users)"));
    assert!(set_feats.contains(&"Forward-Auth SSO"));
    // Local multi-user login & Forward-Auth enforcement still active in standard mode!
    assert_eq!(auth.user_count(), 2);
    assert!(auth
        .login_user("192.0.2.99", Some("ops-local"), "LocalOps#1", 1010.0)
        .is_ok());

    // 3f. Toggle web_ui_public_metrics_health = false -> anonymous /metrics & /healthz now return 401!
    settings
        .save_global_settings(&GlobalSettingsUpdate {
            web_ui_require_auth: Some(true),
            web_ui_public_metrics_health: Some(false),
            forward_auth: Some(ForwardAuthSettingsInput {
                enabled: true,
                trusted_proxy_cidrs: vec!["192.0.2.10/32".to_string()],
                user_header: Some("Remote-User".to_string()),
                groups_header: Some("Remote-Groups".to_string()),
                admin_groups: vec!["dmfc-admins".to_string()],
                operator_groups: vec!["dmfc-ops".to_string()],
                viewer_groups: vec!["dmfc-viewers".to_string()],
                default_role: Some(ForwardAuthDefaultRole::None.as_str().to_string()),
                logout_url: None,
            }),
            ..GlobalSettingsUpdate::default()
        })
        .unwrap();
    ctx.set_web_auth_config(
        true,
        false,
        Some(ForwardAuthConfig {
            enabled: true,
            trusted_proxy_cidrs: vec!["192.0.2.10/32".to_string()],
            user_header: "Remote-User".to_string(),
            groups_header: "Remote-Groups".to_string(),
            admin_groups: vec!["dmfc-admins".to_string()],
            operator_groups: vec!["dmfc-ops".to_string()],
            viewer_groups: vec!["dmfc-viewers".to_string()],
            default_role: ForwardAuthDefaultRole::None,
            logout_url: None,
        }),
    );
    assert_eq!(
        route_request_full(
            "GET",
            "/metrics",
            HttpRequestMeta::default(),
            None,
            &ctx,
            &noop
        )
        .status_code,
        401
    );
    assert_eq!(
        route_request_full(
            "GET",
            "/healthz",
            HttpRequestMeta::default(),
            None,
            &ctx,
            &noop
        )
        .status_code,
        401
    );
    let viewer_hdrs = vec![
        ("Remote-User".to_string(), "bob".to_string()),
        ("Remote-Groups".to_string(), "dmfc-viewers".to_string()),
    ];
    assert_eq!(
        route_request_full(
            "GET",
            "/metrics",
            HttpRequestMeta {
                peer_ip: Some("192.0.2.10"),
                extra_headers: &viewer_hdrs,
                ..HttpRequestMeta::default()
            },
            None,
            &ctx,
            &noop,
        )
        .status_code,
        200
    );
}

#[test]
fn forward_auth_logout_url_validation_privacy_gating_and_settings_round_trip() {
    use dell_multi_fan_controller::config::{
        parse_config_str_with_env, validate_forward_auth_logout_url, ForwardAuthDefaultRole,
    };
    use dell_multi_fan_controller::settings::{ForwardAuthSettingsInput, GlobalSettingsUpdate};

    // 1. Valid root-relative paths and explicit http(s):// URLs pass cleanly.
    for valid in [
        "/outpost.goauthentik.io/sign_out",
        "/oauth2/sign_out?rd=%2F",
        "/cdn-cgi/access/logout",
        "https://auth.example.com/logout",
        "https://auth.example.com/logout?hint=user@example.com",
        "http://192.0.2.10:9091/logout",
        "https://[2001:db8::1]:8443/logout",
    ] {
        assert_eq!(
            validate_forward_auth_logout_url(valid).unwrap(),
            valid,
            "expected valid logout_url: {valid}"
        );
    }

    // 2. Unsafe schemes, protocol-relative URLs, backslashes, userinfo, control chars, and bad hosts are rejected.
    let too_long = format!("https://auth.example.com/{}", "a".repeat(2040));
    for invalid in [
        "",
        "   ",
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "//evil.example.com/logout",
        "/\\evil.example.com/logout",
        "outpost.goauthentik.io/sign_out",
        "https://user:pass@auth.example.com/logout",
        "https://auth.example.com@evil.example.com/logout",
        "https:///logout",
        "https://auth.example.com:0/logout",
        "https://auth.example.com:99999/logout",
        "https://[not-ipv6]/logout",
        "https://auth..example.com/logout",
        "https://auth.example.com/logout\r\nX-Injected: 1",
        "https://auth.example.com/logout\u{00a0}next",
        "https://auth.example.com/logout next",
        too_long.as_str(),
    ] {
        assert!(
            validate_forward_auth_logout_url(invalid).is_err(),
            "expected invalid logout_url to fail: {invalid:?}"
        );
    }

    // 3. /api/auth/status exposes forward_auth_logout_url ONLY to authenticated Forward-Auth callers,
    //    never to anonymous or local-session callers.
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let cfg_json = json!({
        "loop_interval_seconds": 30,
        "ui_profile": "enterprise",
        "forward_auth": {
            "enabled": true,
            "trusted_proxy_cidrs": ["192.0.2.10/32"],
            "user_header": "X-authentik-username",
            "groups_header": "X-authentik-groups",
            "admin_groups": ["authentik Admins"],
            "viewer_groups": ["noc-viewers"],
            "default_role": "none",
            "logout_url": "  /outpost.goauthentik.io/sign_out  "
        },
        "servers": [{
            "name": "r730-ak",
            "enabled": true,
            "idrac_host": "192.0.2.20",
            "idrac_username": "root",
            "idrac_password": "pw",
            "fan_curve": [{ "temp_gte_c": 0, "fan_pct": 15 }]
        }]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();
    let (ctrl, srvs) = parse_config_str_with_env(
        &fs::read_to_string(&cfg_path).unwrap(),
        "servers.json",
        |_| None,
        true,
    )
    .unwrap();
    assert_eq!(
        ctrl.forward_auth
            .as_ref()
            .and_then(|f| f.logout_url.as_deref()),
        Some("/outpost.goauthentik.io/sign_out")
    );

    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("dmfc-ak-setup".to_string()),
        false,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let local_tok = auth
        .setup_admin(Some("dmfc-ak-setup"), "AdminPass#2026", false, now)
        .unwrap();

    let settings = Arc::new(SettingsStore::new(cfg_path.clone(), true));
    let tel = Arc::new(RwLock::new(TelemetryState::new(&ctrl, &srvs, now, false)));
    let mut ctx = WebContext::read_only(tel, Arc::new(srvs), 20, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.settings = Some(Arc::clone(&settings));
    ctx.set_web_auth_config(
        ctrl.web_ui_require_auth,
        ctrl.web_ui_public_metrics_health,
        ctrl.forward_auth.clone(),
    );
    let noop = MockIpmi::from_outputs(&[]);

    // Anonymous caller -> null logout URL
    let anon = route_request_full(
        "GET",
        "/api/auth/status",
        HttpRequestMeta::default(),
        None,
        &ctx,
        &noop,
    );
    let anon_json: serde_json::Value = serde_json::from_slice(&anon.body).unwrap();
    assert_eq!(anon_json["authenticated"], false);
    assert!(anon_json["forward_auth_logout_url"].is_null());

    // Local session caller -> null logout URL
    let cookie = format!("dmfc_session={local_tok}");
    let local_status = route_request_full(
        "GET",
        "/api/auth/status",
        HttpRequestMeta {
            cookie_header: Some(&cookie),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    let local_json: serde_json::Value = serde_json::from_slice(&local_status.body).unwrap();
    assert_eq!(local_json["authenticated"], true);
    assert_eq!(local_json["auth_method"], "session");
    assert!(local_json["forward_auth_logout_url"].is_null());

    // Trusted Authentik Forward-Auth caller -> receives validated logout URL
    let ak_hdrs = vec![
        ("X-authentik-username".to_string(), "alice".to_string()),
        (
            "X-authentik-groups".to_string(),
            "staff|noc-viewers".to_string(),
        ),
    ];
    let sso_status = route_request_full(
        "GET",
        "/api/auth/status",
        HttpRequestMeta {
            peer_ip: Some("192.0.2.10"),
            extra_headers: &ak_hdrs,
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    let sso_json: serde_json::Value = serde_json::from_slice(&sso_status.body).unwrap();
    assert_eq!(sso_json["authenticated"], true);
    assert_eq!(sso_json["auth_method"], "forward_auth");
    assert_eq!(sso_json["role"], "viewer");
    assert_eq!(
        sso_json["forward_auth_logout_url"],
        "/outpost.goauthentik.io/sign_out"
    );

    // 4. Settings save rejects invalid logout_url, persists valid logout_url, and cleanly removes when cleared.
    assert!(settings
        .save_global_settings(&GlobalSettingsUpdate {
            forward_auth: Some(ForwardAuthSettingsInput {
                enabled: true,
                trusted_proxy_cidrs: vec!["192.0.2.10/32".to_string()],
                user_header: Some("X-authentik-username".to_string()),
                groups_header: Some("X-authentik-groups".to_string()),
                admin_groups: vec!["authentik Admins".to_string()],
                operator_groups: vec![],
                viewer_groups: vec!["noc-viewers".to_string()],
                default_role: Some(ForwardAuthDefaultRole::None.as_str().to_string()),
                logout_url: Some("javascript:alert(1)".to_string()),
            }),
            ..GlobalSettingsUpdate::default()
        })
        .is_err());

    let saved = settings
        .save_global_settings(&GlobalSettingsUpdate {
            forward_auth: Some(ForwardAuthSettingsInput {
                enabled: true,
                trusted_proxy_cidrs: vec!["192.0.2.10/32".to_string()],
                user_header: Some("X-authentik-username".to_string()),
                groups_header: Some("X-authentik-groups".to_string()),
                admin_groups: vec!["authentik Admins".to_string()],
                operator_groups: vec![],
                viewer_groups: vec!["noc-viewers".to_string()],
                default_role: Some(ForwardAuthDefaultRole::None.as_str().to_string()),
                logout_url: Some("https://auth.example.com/logout".to_string()),
            }),
            ..GlobalSettingsUpdate::default()
        })
        .unwrap();
    assert_eq!(
        saved
            .forward_auth
            .as_ref()
            .and_then(|f| f.logout_url.as_deref()),
        Some("https://auth.example.com/logout")
    );

    let cleared = settings
        .save_global_settings(&GlobalSettingsUpdate {
            forward_auth: Some(ForwardAuthSettingsInput {
                enabled: true,
                trusted_proxy_cidrs: vec!["192.0.2.10/32".to_string()],
                user_header: Some("X-authentik-username".to_string()),
                groups_header: Some("X-authentik-groups".to_string()),
                admin_groups: vec!["authentik Admins".to_string()],
                operator_groups: vec![],
                viewer_groups: vec!["noc-viewers".to_string()],
                default_role: Some(ForwardAuthDefaultRole::None.as_str().to_string()),
                logout_url: Some("   ".to_string()),
            }),
            ..GlobalSettingsUpdate::default()
        })
        .unwrap();
    assert_eq!(
        cleared
            .forward_auth
            .as_ref()
            .and_then(|f| f.logout_url.as_deref()),
        None
    );
    let raw_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(raw_disk["forward_auth"].get("logout_url").is_none());
}

#[test]
fn test_wave_c_thermal_group_precool_monitor_isolation_and_dwell_recovery() {
    use dell_multi_fan_controller::controller::{
        control_server_coordinated, GroupPrecoolRequest, ThermalGroupCoordinator,
    };

    let coord = ThermalGroupCoordinator::new();

    let mut active_peer = make_server();
    active_peer.name = "rack-a-peer-active".to_string();
    active_peer.rack = Some("Rack-A".to_string());
    active_peer.min_step_hold_seconds = 180;
    active_peer.hysteresis_down_c = 2;
    active_peer.fan_curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 15,
        },
        FanBand {
            temp_gte_c: 55,
            fan_pct: 30,
        },
        FanBand {
            temp_gte_c: 65,
            fan_pct: 45,
        },
    ];

    let mut monitor_peer = active_peer.clone();
    monitor_peer.name = "rack-a-peer-monitor".to_string();
    monitor_peer.monitor_only = true;

    let temp_cool =
        "Temp | 0Eh | ok | 3.1 | 44 degrees C\nInlet Temp | 04h | ok | 7.1 | 22 degrees C\n";
    let fans_ok = "Fan1 | 30h | ok | 7.1 | 3600 RPM\n";

    // Tick 1 (t=1000): normal startup without peer emergency -> 15% static.
    let mock1 = MockIpmi::from_outputs(&[temp_cool, fans_ok, "", ""]);
    let mut dbg = DebugLogger::new(None);
    let (st1, snap1) = control_server_coordinated(
        &mock1,
        &active_peer,
        &initial_state(&active_peer),
        10,
        &mut dbg,
        1000.0,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap1.fan_pct, 15);
    assert!(snap1.group_precool_group.is_none());

    // Another server in Rack-A enters thermal emergency!
    coord.report_emergency("Rack-A", "rack-a-hot-host", true);
    let (grp, peer) = coord
        .peer_in_emergency("Rack-A", &active_peer.name)
        .expect("peer emergency must be visible to other Rack-A hosts");
    assert_eq!(grp, "Rack-A");
    assert_eq!(peer, "rack-a-hot-host");
    // The hot host itself should not self-trigger pre-cool.
    assert!(coord
        .peer_in_emergency("Rack-A", "rack-a-hot-host")
        .is_none());

    let precool = GroupPrecoolRequest {
        group: grp.clone(),
        peer_host: peer.clone(),
        boost_pct: 55,
    };

    // Tick 2 (t=1030): active peer applies max(15, 55) = 55% with reason group-precool:Rack-A.
    let mock2 = MockIpmi::from_outputs(&[temp_cool, fans_ok, "", ""]);
    let (st2, snap2) = control_server_coordinated(
        &mock2,
        &active_peer,
        &st1,
        10,
        &mut dbg,
        1030.0,
        None,
        None,
        None,
        Some(&precool),
    )
    .unwrap();
    assert_eq!(snap2.fan_pct, 55);
    assert!(
        snap2.reason.contains("group-precool:Rack-A"),
        "expected group-precool:Rack-A, got {}",
        snap2.reason
    );
    assert_eq!(snap2.group_precool_group.as_deref(), Some("Rack-A"));
    assert_eq!(snap2.group_precool_peer.as_deref(), Some("rack-a-hot-host"));
    assert!(st2.group_precool_active);

    // Monitor-only peer in the same Rack-A MUST strictly skip fan writes (0 raw commands!).
    let mock_mon = MockIpmi::from_outputs(&[temp_cool, fans_ok]);
    let (_st_mon, snap_mon) = control_server_coordinated(
        &mock_mon,
        &monitor_peer,
        &initial_state(&monitor_peer),
        10,
        &mut dbg,
        1030.0,
        None,
        None,
        None,
        Some(&precool),
    )
    .unwrap();
    assert_eq!(snap_mon.mode, "monitor-only");
    assert_eq!(snap_mon.fan_pct, 0);
    assert!(
        mock_mon
            .recorded_args()
            .iter()
            .all(|cmd| !cmd.iter().any(|arg| arg == "raw")),
        "monitor_only host must execute zero raw IPMI writes during peer emergency"
    );

    // Peer recovers at t=1060 (only 30s elapsed < 180s dwell) -> active peer holds 55% during dwell!
    coord.report_emergency("Rack-A", "rack-a-hot-host", false);
    assert!(coord
        .peer_in_emergency("Rack-A", &active_peer.name)
        .is_none());

    let mock3 = MockIpmi::from_outputs(&[temp_cool, fans_ok]);
    let (st3, snap3) = control_server_coordinated(
        &mock3,
        &active_peer,
        &st2,
        10,
        &mut dbg,
        1060.0,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        snap3.fan_pct, 55,
        "must hold pre-cool duty until normal dwell expires"
    );
    assert!(st3.group_precool_active);

    // At t=1220 (190s >= 180s dwell elapsed) -> cleanly steps back down to normal 15%!
    let mock4 = MockIpmi::from_outputs(&[temp_cool, fans_ok, "", ""]);
    let (st4, snap4) = control_server_coordinated(
        &mock4,
        &active_peer,
        &st3,
        10,
        &mut dbg,
        1220.0,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap4.fan_pct, 15);
    assert!(!st4.group_precool_active);
    assert!(snap4.group_precool_group.is_none());
}

#[test]
fn test_wave_c_standard_mode_preserves_rack_group_tags_cost_and_active_features() {
    use dell_multi_fan_controller::config::load_config;
    use dell_multi_fan_controller::settings::{
        GlobalSettingsUpdate, ServerUpsertRequest, SettingsStore,
    };

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let raw = r#"{
        "ui_profile": "enterprise",
        "loop_interval_seconds": 30,
        "electricity_cost_per_kwh": 0.16,
        "thermal_groups": {
            "neighbor_emergency_boost_pct": 50,
            "groups": {
                "Row-1": { "neighbor_emergency_boost_pct": 65 }
            }
        },
        "servers": [
            {
                "name": "r630-node-1",
                "enabled": true,
                "idrac_host": "192.0.2.10",
                "idrac_username": "root",
                "idrac_password": "DemoPassword#1",
                "rack": "Rack-A",
                "u_position": 10,
                "u_height": 1,
                "thermal_group": "Row-1",
                "tags": ["compute", "prod"],
                "poll_power_watts": true,
                "fan_curve": [{"temp_gte_c": 0, "fan_pct": 15}]
            }
        ]
    }"#;
    std::fs::write(&cfg_path, raw).unwrap();

    let (ctrl, servers) = load_config(&cfg_path).unwrap();
    assert_eq!(ctrl.electricity_cost_per_kwh, Some(0.16));
    assert_eq!(ctrl.thermal_groups.neighbor_emergency_boost_pct, 50);
    assert_eq!(ctrl.thermal_groups.boost_pct_for_group("Row-1"), 65);
    assert_eq!(ctrl.thermal_groups.boost_pct_for_group("Rack-B"), 50);
    assert_eq!(servers[0].rack.as_deref(), Some("Rack-A"));
    assert_eq!(servers[0].u_position, Some(10));
    assert_eq!(servers[0].u_height, Some(1));
    assert_eq!(servers[0].effective_thermal_group(), Some("Row-1"));
    assert_eq!(servers[0].tags, vec!["compute", "prod"]);

    let feats = ctrl.active_enterprise_features();
    assert!(
        feats.iter().any(|f| f.contains("Rack Topology")),
        "expected Rack Topology in {feats:?}"
    );
    assert!(
        feats.contains(&"Thermal Groups".to_string()),
        "expected Thermal Groups in {feats:?}"
    );

    // Switch back to standard mode and save BOTH global timing and server without topology fields.
    let store = SettingsStore::with_master_key(cfg_path.clone(), true, None);
    let view_std = store.set_ui_profile("standard").unwrap();
    assert_eq!(view_std.ui_profile, "standard");
    assert!(view_std
        .active_enterprise_features
        .iter()
        .any(|f| f.contains("Rack Topology")));
    assert!(view_std
        .active_enterprise_features
        .contains(&"Thermal Groups".to_string()));

    store
        .save_global_settings(&GlobalSettingsUpdate {
            loop_interval_seconds: Some(25),
            ..GlobalSettingsUpdate::default()
        })
        .unwrap();

    store
        .save_server(&ServerUpsertRequest {
            original_name: Some("r630-node-1".to_string()),
            name: "r630-node-1".to_string(),
            enabled: true,
            monitor_only: false,
            bmc_vendor: Some("dell".to_string()),
            ipmi_interface: Some("lanplus".to_string()),
            idrac_host: "192.0.2.10".to_string(),
            idrac_username: "root".to_string(),
            password_mode: Some("keep".to_string()),
            emergency_threshold_c: Some(75),
            // rack, u_position, u_height, thermal_group, tags intentionally None (standard mode)
            ..ServerUpsertRequest::default()
        })
        .unwrap();

    // Reload from disk and verify ALL Wave C fields were strictly preserved!
    let (ctrl2, servers2) = load_config(&cfg_path).unwrap();
    assert_eq!(ctrl2.loop_interval_seconds, 25);
    assert_eq!(ctrl2.electricity_cost_per_kwh, Some(0.16));
    assert_eq!(ctrl2.thermal_groups.neighbor_emergency_boost_pct, 50);
    assert_eq!(ctrl2.thermal_groups.boost_pct_for_group("Row-1"), 65);
    assert_eq!(servers2[0].emergency_threshold_c, 75);
    assert_eq!(servers2[0].rack.as_deref(), Some("Rack-A"));
    assert_eq!(servers2[0].u_position, Some(10));
    assert_eq!(servers2[0].u_height, Some(1));
    assert_eq!(servers2[0].thermal_group.as_deref(), Some("Row-1"));
    assert_eq!(servers2[0].tags, vec!["compute", "prod"]);
}

#[test]
fn test_wave_c_scoped_overrides_rack_endpoint_btu_math_and_rbac_audit() {
    use dell_multi_fan_controller::audit::AuditLogger;
    use dell_multi_fan_controller::auth::{AuthManager, Role};
    use dell_multi_fan_controller::schedule::{OverrideMode, OverrideStore};
    use dell_multi_fan_controller::telemetry::HostTickSnapshot;
    use dell_multi_fan_controller::web::{route_request_full, HttpRequestMeta, WebContext};

    let dir = tempfile::tempdir().unwrap();
    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("dmfc-setup-wavec".to_string()),
        true,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let _admin_cookie = auth
        .setup_admin(Some("dmfc-setup-wavec"), "AdminPass#2026", false, now)
        .unwrap();
    auth.create_user("ops-user", Role::Operator, "OpsPass#2026", true)
        .unwrap();
    auth.create_user("view-user", Role::Viewer, "ViewPass#2026", true)
        .unwrap();
    let (ops_tok, _) = auth
        .login_user("192.0.2.50", Some("ops-user"), "OpsPass#2026", now)
        .unwrap();
    let (view_tok, _) = auth
        .login_user("192.0.2.51", Some("view-user"), "ViewPass#2026", now)
        .unwrap();
    let ops_cookie = format!("dmfc_session={ops_tok}");
    let view_cookie = format!("dmfc_session={view_tok}");

    let mut s1 = make_server();
    s1.name = "srv-a1".to_string();
    s1.rack = Some("Rack-A".to_string());
    s1.u_position = Some(10);
    s1.u_height = Some(1);
    s1.tags = vec!["compute".to_string(), "gpu".to_string()];

    let mut s2 = make_server();
    s2.name = "srv-a2-mon".to_string();
    s2.monitor_only = true;
    s2.rack = Some("Rack-A".to_string());
    s2.u_position = Some(6);
    s2.u_height = Some(2);
    s2.tags = vec!["compute".to_string()];

    let mut s3 = make_server();
    s3.name = "srv-b1".to_string();
    s3.rack = Some("Rack-B".to_string());
    s3.u_position = Some(4);
    s3.u_height = Some(2);
    s3.thermal_group = Some("Cooling-Zone-1".to_string());
    s3.tags = vec!["storage".to_string(), "gpu".to_string()];

    let servers = vec![s1, s2, s3];
    let ctrl = ControllerConfig {
        web_ui_require_auth: true,
        electricity_cost_per_kwh: Some(0.15),
        configured_racks: vec!["Rack-A".to_string(), "Rack-B".to_string()],
        ..ControllerConfig::default()
    };

    let mut tel = TelemetryState::new(&ctrl, &servers, 1000.0, false);
    tel.record_tick(
        "srv-a1",
        HostTickSnapshot {
            mode: "static".to_string(),
            reason: "hold band".to_string(),
            cpu_temp_c: Some(55),
            fan_pct: 20,
            power_watts: Some(200),
            ..HostTickSnapshot::default()
        },
        1010.0,
    );
    tel.record_tick(
        "srv-b1",
        HostTickSnapshot {
            mode: "static".to_string(),
            reason: "hold band".to_string(),
            cpu_temp_c: Some(50),
            fan_pct: 25,
            power_watts: Some(300),
            ..HostTickSnapshot::default()
        },
        1010.0,
    );

    let ov_store = OverrideStore::new();
    let audit = Arc::new(AuditLogger::in_memory());
    let mut ctx = WebContext::read_only(Arc::new(RwLock::new(tel)), Arc::new(servers), 20, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.set_web_auth_config(true, true, None);
    ctx.override_store = Some(ov_store.clone());
    ctx.audit = Some(Arc::clone(&audit));

    let noop = MockIpmi::from_outputs(&[]);

    // 1. GET /api/rack respects web_ui_require_auth (401 anonymous, 200 Viewer) and omits IPs/credentials.
    let unauth_rack = route_request_full(
        "GET",
        "/api/rack",
        HttpRequestMeta::default(),
        None,
        &ctx,
        &noop,
    );
    assert_eq!(unauth_rack.status_code, 401);

    let viewer_rack = route_request_full(
        "GET",
        "/api/rack",
        HttpRequestMeta {
            cookie_header: Some(&view_cookie),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(viewer_rack.status_code, 200);
    let rack_text = String::from_utf8(viewer_rack.body).unwrap();
    assert!(!rack_text.contains("192.0.2."));
    assert!(!rack_text.contains("password"));
    let rack_json: serde_json::Value = serde_json::from_str(&rack_text).unwrap();
    assert_eq!(rack_json["racks"].as_array().unwrap().len(), 2);
    assert_eq!(rack_json["racks"][0]["name"], "Rack-A");
    assert_eq!(rack_json["racks"][0]["u_capacity"], 12);

    // 2. BTU/hr (500 W * 3.41214 = 1706.1 BTU/hr) & monthly kWh/cost (500W * 730h / 1000 = 365 kWh * $0.15 = $54.75)
    let status_resp = route_request_full(
        "GET",
        "/api/status",
        HttpRequestMeta {
            cookie_header: Some(&view_cookie),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &noop,
    );
    assert_eq!(status_resp.status_code, 200);
    let status_json: serde_json::Value = serde_json::from_slice(&status_resp.body).unwrap();
    assert_eq!(status_json["fleet"]["total_power_watts"], 500);
    assert_eq!(status_json["fleet"]["total_btu_per_hour"], 1706.1);
    assert_eq!(status_json["fleet"]["estimated_monthly_kwh"], 365.0);
    assert_eq!(status_json["fleet"]["estimated_monthly_cost"], 54.75);

    // Prometheus exposes dmfc_fleet_power_watts, dmfc_fleet_btu_per_hour, dmfc_server_baseline_drift_hints.
    let prom_resp = route_request_full(
        "GET",
        "/metrics",
        HttpRequestMeta::default(),
        None,
        &ctx,
        &noop,
    );
    let prom_text = String::from_utf8(prom_resp.body).unwrap();
    assert!(prom_text.contains("dmfc_fleet_power_watts 500"));
    assert!(prom_text.contains("dmfc_fleet_btu_per_hour 1706.07"));
    assert!(prom_text.contains("dmfc_server_baseline_drift_hints{server=\"srv-a1\"} 0"));

    // 3. Viewer cannot invoke scoped override (403); Operator CAN invoke rack/group/tag overrides.
    let viewer_ov = route_request_full(
        "POST",
        "/api/override",
        HttpRequestMeta {
            cookie_header: Some(&view_cookie),
            csrf_header: Some("1"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"rack":"Rack-A","profile":"Turbo","ttl_minutes":30}"#),
        &ctx,
        &noop,
    );
    assert_eq!(viewer_ov.status_code, 403);

    // Operator rack override skips monitor_only srv-a2-mon!
    let rack_ov = route_request_full(
        "POST",
        "/api/override",
        HttpRequestMeta {
            cookie_header: Some(&ops_cookie),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"rack":"Rack-A","profile":"Turbo","ttl_minutes":45}"#),
        &ctx,
        &noop,
    );
    assert_eq!(rack_ov.status_code, 200);
    let rack_ov_json: serde_json::Value = serde_json::from_slice(&rack_ov.body).unwrap();
    assert_eq!(rack_ov_json["scope"], "rack");
    assert_eq!(rack_ov_json["count"], 1);
    assert_eq!(rack_ov_json["servers"], serde_json::json!(["srv-a1"]));
    assert_eq!(
        ov_store.get_active("srv-a1", now + 10.0).map(|o| o.mode),
        Some(OverrideMode::Turbo)
    );
    assert!(ov_store.get_active("srv-a2-mon", now + 10.0).is_none());

    // Operator tag override hits both srv-a1 and srv-b1 (both tagged "gpu").
    let tag_ov = route_request_full(
        "POST",
        "/api/override",
        HttpRequestMeta {
            cookie_header: Some(&ops_cookie),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"tag":"gpu","profile":"Quiet","ttl_minutes":20}"#),
        &ctx,
        &noop,
    );
    assert_eq!(tag_ov.status_code, 200);
    let tag_ov_json: serde_json::Value = serde_json::from_slice(&tag_ov.body).unwrap();
    assert_eq!(tag_ov_json["scope"], "tag");
    assert_eq!(tag_ov_json["count"], 2);

    // Operator thermal-group override hits srv-b1 ("Cooling-Zone-1").
    let grp_ov = route_request_full(
        "POST",
        "/api/override",
        HttpRequestMeta {
            cookie_header: Some(&ops_cookie),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"group":"Cooling-Zone-1","profile":"Normal","ttl_minutes":10}"#),
        &ctx,
        &noop,
    );
    assert_eq!(grp_ov.status_code, 200);
    assert!(ov_store.get_active("srv-b1", now + 10.0).is_none());

    let entries = audit.recent(20);
    assert!(entries.iter().any(|e| e.actor == "ops-user"
        && e.role.as_deref() == Some("operator")
        && e.target == "rack:Rack-A"));
    assert!(entries
        .iter()
        .any(|e| e.actor == "ops-user" && e.target == "tag:gpu"));
    assert!(entries
        .iter()
        .any(|e| e.actor == "ops-user" && e.target == "group:Cooling-Zone-1"));
}

#[test]
fn test_wave_c_rolling_baseline_compaction_guards_drift_detection_reset_and_unwritable_fallback() {
    use dell_multi_fan_controller::auth::{AuthManager, Role};
    use dell_multi_fan_controller::baseline::{
        BaselineStore, DailyBucketSamples, DailyHostBucket, FAN_BEARING_DRIFT_CODE,
        MAX_BASELINE_DAYS, THERMAL_DRIFT_CODE,
    };
    use dell_multi_fan_controller::telemetry::FanReading;
    use dell_multi_fan_controller::web::{route_request_full, HttpRequestMeta, WebContext};

    let dir = tempfile::tempdir().unwrap();
    let bl_path = dir.path().join("baselines.json");
    let store = BaselineStore::open(Some(bl_path.clone()));

    // 1. 35-day rolling bucket compaction test (seed 42 days -> compacted to 35).
    for d in 1..=42u32 {
        let day_key = if d <= 31 {
            format!("2026-10-{d:02}")
        } else {
            format!("2026-11-{:02}", d - 31)
        };
        store.seed_day_bucket("compact-host", &day_key, DailyHostBucket::default());
    }
    assert_eq!(store.day_count("compact-host"), MAX_BASELINE_DAYS);

    // 2. >= 7 distinct calendar days minimum baseline guard (6 days + 4.5h drift => ZERO hints).
    let base_day_epoch = 1_760_000_000.0_f64; // 2025-10-09 UTC
    for d in 1..=6u32 {
        let mut bucket = DailyHostBucket::default();
        let mut rpm_s = DailyBucketSamples::default();
        rpm_s.push(4000);
        rpm_s.push(4020);
        bucket
            .fan_rpm_by_duty
            .entry("Fan1".to_string())
            .or_default()
            .insert(20, rpm_s);
        let mut rise_s = DailyBucketSamples::default();
        rise_s.push(28);
        rise_s.push(29);
        bucket.thermal_rise_by_watts.insert(150, rise_s);
        store.seed_day_bucket("r630-drift", &format!("2025-10-{d:02}"), bucket);
    }
    let drift_start = base_day_epoch + 10.0 * 86_400.0; // 2025-10-19 UTC
    let degraded_fans = vec![FanReading::ok("Fan1", 3100)]; // -22.5% slower than 4000 RPM
    let mut hints_under_7d = Vec::new();
    for i in 0..16 {
        let ep = drift_start + (i as f64) * 1100.0; // spans 16,500s > 4h
        hints_under_7d = store.record_sample(
            "r630-drift",
            ep,
            Some(20),
            &degraded_fans,
            Some(59), // rise = 59 - 22 = 37C (+8.5C vs 28.5C baseline)
            Some(22),
            Some(155), // 150W bucket
        );
    }
    assert!(
        hints_under_7d.is_empty(),
        "must emit ZERO hints when < 7 baseline days exist, got {hints_under_7d:?}"
    );

    // 3. Add 7th baseline day -> still ZERO hints if trailing span < 4h, BOTH hints once >= 4h!
    let mut day7 = DailyHostBucket::default();
    let mut rpm7 = DailyBucketSamples::default();
    rpm7.push(4000);
    day7.fan_rpm_by_duty
        .entry("Fan1".to_string())
        .or_default()
        .insert(20, rpm7);
    let mut rise7 = DailyBucketSamples::default();
    rise7.push(28);
    day7.thermal_rise_by_watts.insert(150, rise7);
    store.seed_day_bucket("r630-drift", "2025-10-07", day7);

    // Now re-evaluate with the 4.5h trailing window already present -> detects BOTH bearing drag & thermal creep!
    let hints = store.evaluate_host("r630-drift", drift_start + 15.0 * 1100.0);
    assert!(
        hints.iter().any(|h| h.code == FAN_BEARING_DRIFT_CODE),
        "expected fan_bearing_drift hint, got {hints:?}"
    );
    assert!(
        hints.iter().any(|h| h.code == THERMAL_DRIFT_CODE),
        "expected thermal_drift hint, got {hints:?}"
    );

    // Verify < 4h guard on a fresh host with 8 baseline days.
    for d in 1..=8u32 {
        let mut b = DailyHostBucket::default();
        let mut r = DailyBucketSamples::default();
        r.push(5000);
        b.fan_rpm_by_duty
            .entry("Fan1".to_string())
            .or_default()
            .insert(30, r);
        store.seed_day_bucket("r730-short-drift", &format!("2025-10-{d:02}"), b);
    }
    let short_fans = vec![FanReading::ok("Fan1", 3900)]; // -22% slower
    let mut short_hints = Vec::new();
    for i in 0..12 {
        // Only spans 11 * 600s = 6600s (1.8h < 4h)
        short_hints = store.record_sample(
            "r730-short-drift",
            drift_start + (i as f64) * 600.0,
            Some(30),
            &short_fans,
            Some(50),
            Some(22),
            Some(150),
        );
    }
    assert!(
        short_hints.is_empty(),
        "must emit ZERO hints when drift span < 4h, got {short_hints:?}"
    );

    // Flush to disk and verify atomic persistence + --summarize-log drift inclusion & scrubbing.
    assert!(store.flush_now(drift_start + 20_000.0));
    assert!(bl_path.is_file());
    let reopened = BaselineStore::open(Some(bl_path));
    let drift_all = reopened.evaluate_all(drift_start + 20_000.0);
    assert!(drift_all.contains_key("r630-drift"));

    let mut srv = make_server();
    srv.name = "r630-drift".to_string();
    srv.rack = Some("SecretRack-99".to_string());
    srv.thermal_group = Some("SecretGroup-99".to_string());
    srv.tags = vec!["secret-tag-99".to_string()];
    let summary = dell_multi_fan_controller::summary::LogSummary::from_jsonl(
        "{\"ts\":\"2025-10-19T12:00:00Z\",\"server\":\"r630-drift\",\"mode\":\"static\",\"reason\":\"group-precool:SecretGroup-99\",\"temp_c\":59,\"fan_pct\":20}\n",
    );
    let md = summary.to_markdown_with_drift(Some(std::slice::from_ref(&srv)), Some(&drift_all));
    assert!(md.contains("Baseline drift hint:"));
    assert!(!md.contains("r630-drift"));
    assert!(!md.contains("SecretRack-99"));
    assert!(!md.contains("SecretGroup-99"));
    assert!(!md.contains("secret-tag-99"));

    // 4. Baseline reset via POST /api/hints/ack (Operator+ RBAC, audit-logged as baseline.reset).
    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("dmfc-setup-bl".to_string()),
        true,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let _ = auth
        .setup_admin(Some("dmfc-setup-bl"), "AdminPass#2026", false, now)
        .unwrap();
    auth.create_user("ops-tech", Role::Operator, "OpsPass#2026", true)
        .unwrap();
    let (ops_tok, _) = auth
        .login_user("192.0.2.60", Some("ops-tech"), "OpsPass#2026", now)
        .unwrap();
    let ops_cookie = format!("dmfc_session={ops_tok}");

    let ctrl = ControllerConfig::default();
    let mut tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);
    tel.set_baseline_drift_hints("r630-drift", hints.clone());
    assert_eq!(tel.servers[0].thermal_health_hints.len(), 2);
    assert!(tel
        .prometheus_metrics(1010.0)
        .contains("dmfc_server_baseline_drift_hints{server=\"r630-drift\"} 2"));

    let audit = Arc::new(dell_multi_fan_controller::audit::AuditLogger::in_memory());
    let mut ctx = WebContext::read_only(Arc::new(RwLock::new(tel)), Arc::new(vec![srv]), 20, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.audit = Some(Arc::clone(&audit));
    ctx.baseline_store = Some(store.clone());

    let reset_resp = route_request_full(
        "POST",
        "/api/hints/ack",
        HttpRequestMeta {
            cookie_header: Some(&ops_cookie),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.60"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"server":"r630-drift","code":"fan_bearing_drift","reset_baseline":true}"#),
        &ctx,
        &MockIpmi::from_outputs(&[]),
    );
    assert_eq!(reset_resp.status_code, 200);
    assert_eq!(store.day_count("r630-drift"), 0);
    assert!(ctx.telemetry.read().unwrap().servers[0]
        .thermal_health_hints
        .is_empty());
    assert!(audit.recent(10).iter().any(|e| e.action == "baseline.reset"
        && e.actor == "ops-tech"
        && e.target == "r630-drift"));

    // 5. Graceful unwritable-FS fallback: path whose parent is an existing regular file cannot be created.
    let blocker_file = dir.path().join("not-a-directory");
    std::fs::write(&blocker_file, b"x").unwrap();
    let unwritable_path = blocker_file.join("baselines.json");
    let mem_fallback = BaselineStore::open(Some(unwritable_path));
    mem_fallback.record_sample(
        "fallback-srv",
        drift_start,
        Some(20),
        &degraded_fans,
        Some(55),
        Some(22),
        Some(150),
    );
    assert!(!mem_fallback.is_writable());
    assert_eq!(mem_fallback.day_count("fallback-srv"), 1);
}

// =============================================================================
// Wave D Tests: Automated Fan Calibration, IPMI Password Rotation & External
// Secret Hot-Reload, and Dell iDRAC9/10 Redfish Thermal Profile Control
// =============================================================================

#[test]
fn test_wave_d_calibration_dell_progression_efficiency_knee_and_guards() {
    use dell_multi_fan_controller::baseline::BaselineStore;
    use dell_multi_fan_controller::calibrate::{
        run_fan_calibration, CalibrationOptions, CalibrationState,
    };

    let mut srv = make_server();
    srv.name = "r630-cal".to_string();
    srv.emergency_threshold_c = 74;
    srv.force_static_mode = true;

    // Pre-flight (temp + fan), then 5 steps: each step does static-enable, static-pct, temp, fan, watts;
    // then normal curve restore (static-enable, static-pct).
    let fan_sdr = |rpm: u32| -> String {
        format!(
            "Fan1 | 30h | ok | 7.1 | {} RPM\nFan2 | 31h | ok | 7.1 | {} RPM\n",
            rpm.saturating_sub(100),
            rpm + 100
        )
    };
    let watts_out = |w: u32| -> String { format!("Instantaneous power reading: {w} Watts\n") };

    let mut outputs: Vec<String> = vec![SAMPLE_TEMP_SDR.to_string(), fan_sdr(3600)];
    // Realistic cubic fan draw: flat through 40%, surges sharply at 60% & 80% -> knee at 40%!
    let steps_data: &[(u8, u32, u32)] = &[
        (15, 2400, 118),
        (25, 3700, 121),
        (40, 5800, 127),
        (60, 9100, 155),
        (80, 12400, 198),
    ];
    for &(_duty, rpm, watts) in steps_data {
        outputs.push(String::new()); // 0x30 0x30 0x01 0x00
        outputs.push(String::new()); // 0x30 0x30 0x02 0xff 0x..
        outputs.push(SAMPLE_TEMP_SDR.to_string());
        outputs.push(fan_sdr(rpm));
        outputs.push(watts_out(watts));
    }
    // Restore static curve after completion (2 calls)
    outputs.push(String::new());
    outputs.push(String::new());

    let output_refs: Vec<&str> = outputs.iter().map(String::as_str).collect();
    let mock = MockIpmi::from_outputs(&output_refs);

    let baseline = BaselineStore::open(None);
    let cancel = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let opts = CalibrationOptions {
        steps: vec![15, 25, 40, 60, 80],
        settle_seconds: 5,
        min_duty_floor: 10,
    };

    let mut progress_steps = Vec::new();
    let status = run_fan_calibration(&mock, &srv, &opts, 20, &cancel, &stop, |st| {
        progress_steps.push((st.state, st.samples.len()));
    })
    .unwrap();

    assert_eq!(status.state, CalibrationState::Completed);
    assert_eq!(status.samples.len(), 5);
    assert_eq!(status.samples[0].watts_delta_vs_lowest, Some(0));
    assert_eq!(status.samples[2].watts_delta_vs_lowest, Some(9));
    assert_eq!(status.samples[4].watts_delta_vs_lowest, Some(80));
    assert!(status
        .restored_mode
        .as_deref()
        .unwrap_or("")
        .contains("static-curve"));

    let recs = status.recommendations.as_ref().unwrap();
    let knee = recs.efficiency_knee.as_ref().unwrap();
    assert_eq!(
        knee.duty_pct, 40,
        "expected acoustic/power knee at 40% before 60-80% power surge, got {:?}",
        knee
    );
    assert!(recs.min_fan_rpm_guard >= 400 && recs.min_fan_rpm_guard < 2300);
    assert!(recs.max_fan_rpm_guard >= 12500);
    assert_eq!(recs.fan_curve.len(), 5);
    assert!(recs.starter_config_json.contains("min_fan_rpm_guard"));
    assert!(recs.starter_config_json.contains("max_fan_rpm_guard"));
    assert!(recs.starter_config_json.contains("fan_curve"));

    // Calibration never pollutes BaselineStore.
    assert_eq!(baseline.day_count(&srv.name), 0);

    // Verify Dell raw 0x30 0x30 commands were issued for each step.
    let recorded = mock.recorded_args();
    assert!(recorded
        .iter()
        .any(|a| a == &vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x0f"]));
    assert!(recorded
        .iter()
        .any(|a| a == &vec!["raw", "0x30", "0x30", "0x02", "0xff", "0x50"]));
    assert!(!progress_steps.is_empty());
    assert!(status.to_cli_report().contains("Efficiency Knee:"));
}

#[test]
fn test_wave_d_calibration_supermicro_mode_capture_and_stepping() {
    use dell_multi_fan_controller::calibrate::{
        run_fan_calibration, CalibrationOptions, CalibrationState,
    };

    let mut srv = make_server();
    srv.name = "sm-x10-cal".to_string();
    srv.bmc_vendor = BmcVendor::Supermicro;
    srv.supermicro_zones = vec![0, 1];
    srv.force_static_mode = false;
    srv.emergency_threshold_c = 76;

    let sm_temp =
        "CPU Temp | 01h | ok | 3.1 | 48 degrees C\nSystem Temp | 02h | ok | 7.1 | 26 degrees C\n";
    let sm_fan_low = "FAN1 | 30h | ok | 7.1 | 1800 RPM\nFANA | 31h | ok | 7.1 | 1900 RPM\n";
    let sm_fan_hi = "FAN1 | 30h | ok | 7.1 | 4200 RPM\nFANA | 31h | ok | 7.1 | 4400 RPM\n";

    // 1. read_supermicro_fan_mode -> 0x02 (Optimal)
    // 2. pre-flight temp + fan
    // 3. step 20%: read mode (02), set Full (01), zone 0 (0x14), zone 1 (0x14), temp, fan, dcmi (err)
    // 4. step 50%: read mode (01 already Full!), zone 0 (0x32), zone 1 (0x32), temp, fan, dcmi (err)
    // 5. restore static curve: read mode (01), zone 0, zone 1
    let mock = MockIpmi::from_results(vec![
        Ok(" 02\n"),
        Ok(sm_temp),
        Ok(sm_fan_low),
        // Step 20%
        Ok(" 02\n"),
        Ok(""),
        Ok(""),
        Ok(""),
        Ok(sm_temp),
        Ok(sm_fan_low),
        Err("dcmi unsupported"),
        // Step 50%
        Ok(" 01\n"),
        Ok(""),
        Ok(""),
        Ok(sm_temp),
        Ok(sm_fan_hi),
        Err("dcmi unsupported"),
        // Restore
        Ok(" 01\n"),
        Ok(""),
        Ok(""),
    ]);

    let cancel = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let opts = CalibrationOptions {
        steps: vec![20, 50],
        settle_seconds: 1,
        min_duty_floor: 10,
    };

    let status = run_fan_calibration(&mock, &srv, &opts, 20, &cancel, &stop, |_| {}).unwrap();
    assert_eq!(status.state, CalibrationState::Completed);
    assert_eq!(status.bmc_vendor, "supermicro");
    assert_eq!(status.samples.len(), 2);

    let calls = mock.recorded_args();
    assert!(calls
        .iter()
        .any(|a| a == &vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x14"]));
    assert!(calls
        .iter()
        .any(|a| a == &vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x32"]));
}

#[test]
fn test_wave_d_calibration_abort_safety_thermal_stall_cancel_and_single_flight() {
    use dell_multi_fan_controller::calibrate::{
        run_fan_calibration, validate_calibration_target, CalibrationManager, CalibrationOptions,
        CalibrationState,
    };

    // 1. Target & duty floor rejections
    let mut mon_srv = make_server();
    mon_srv.monitor_only = true;
    assert!(validate_calibration_target(&mon_srv).is_err());

    let mut gen_srv = make_server();
    gen_srv.bmc_vendor = BmcVendor::Generic;
    assert!(validate_calibration_target(&gen_srv).is_err());

    let mut rf_srv = make_server();
    rf_srv.ipmi_interface = IpmiInterface::Redfish;
    assert!(validate_calibration_target(&rf_srv).is_err());

    assert!(CalibrationOptions {
        steps: vec![5, 25],
        settle_seconds: 10,
        min_duty_floor: 10,
    }
    .validate()
    .is_err());

    // Powered-off host rejected before any fan write
    let mut srv = make_server();
    srv.force_static_mode = false;
    let off_mock = MockIpmi::from_outputs(&[POWERED_OFF_TEMP_SDR, "Chassis Power is off\n"]);
    let cancel = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let opts = CalibrationOptions {
        steps: vec![15, 30],
        settle_seconds: 1,
        min_duty_floor: 10,
    };
    let err = run_fan_calibration(&off_mock, &srv, &opts, 20, &cancel, &stop, |_| {}).unwrap_err();
    assert!(err.contains("powered off"), "got: {err}");
    assert!(
        !off_mock
            .recorded_args()
            .iter()
            .any(|a| a.first().map(String::as_str) == Some("raw")),
        "powered-off host must receive 0 fan writes"
    );

    // 2. Thermal abort when cpu_temp_c >= emergency_threshold_c - 5 (72 - 5 = 67C)
    let hot_sdr = "Temp | 0Eh | ok | 3.1 | 68 degrees C\n";
    let thermal_mock = MockIpmi::from_outputs(&[
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        "", // static enable
        "", // static 15%
        hot_sdr,
        SAMPLE_FAN_SDR,
        "Instantaneous power reading: 140 Watts\n",
        "", // emergency restore: dell dynamic 0x30 0x30 0x01 0x01
    ]);
    let st = run_fan_calibration(&thermal_mock, &srv, &opts, 20, &cancel, &stop, |_| {}).unwrap();
    assert_eq!(st.state, CalibrationState::Aborted);
    assert!(st
        .abort_reason
        .as_deref()
        .unwrap_or("")
        .contains("Thermal safety abort"));
    assert!(thermal_mock
        .recorded_args()
        .iter()
        .any(|a| a == &vec!["raw", "0x30", "0x30", "0x01", "0x01"]));

    // 3. Fan stall (0 RPM) abort
    let stall_fan_sdr = "Fan1 | 30h | ok | 7.1 | 0 RPM\nFan2 | 31h | ok | 7.1 | 3600 RPM\n";
    let stall_mock = MockIpmi::from_outputs(&[
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        "",
        "",
        SAMPLE_TEMP_SDR,
        stall_fan_sdr,
        "Instantaneous power reading: 120 Watts\n",
        "", // emergency dynamic restore
    ]);
    let st_stall =
        run_fan_calibration(&stall_mock, &srv, &opts, 20, &cancel, &stop, |_| {}).unwrap();
    assert_eq!(st_stall.state, CalibrationState::Aborted);
    assert!(st_stall
        .abort_reason
        .as_deref()
        .unwrap_or("")
        .contains("Fan stall/degraded abort"));
    assert!(stall_mock
        .recorded_args()
        .iter()
        .any(|a| a == &vec!["raw", "0x30", "0x30", "0x01", "0x01"]));

    // 4. User cancel mid-sweep restores control immediately
    let cancel_now = AtomicBool::new(true);
    let cancel_mock = MockIpmi::from_outputs(&[
        SAMPLE_TEMP_SDR,
        SAMPLE_FAN_SDR,
        "", // restore static enable
        "", // restore static pct
    ]);
    let st_cancel =
        run_fan_calibration(&cancel_mock, &srv, &opts, 20, &cancel_now, &stop, |_| {}).unwrap();
    assert_eq!(st_cancel.state, CalibrationState::Cancelled);
    assert_eq!(st_cancel.samples.len(), 0);

    // 5. CalibrationManager single-flight lock pauses ONLY target host while sibling runs normally
    let mgr = Arc::new(CalibrationManager::new());
    let mut host_a = make_server();
    host_a.name = "host-a".to_string();
    let (slot_a, _) = mgr.start_job(&host_a, &opts, false).unwrap();
    assert!(mgr.is_calibrating("host-a"));
    assert!(!mgr.is_calibrating("host-b"));
    assert!(
        mgr.try_begin_normal_tick("host-a").is_none(),
        "target host normal tick must pause during calibration"
    );
    assert!(
        mgr.try_begin_normal_tick("host-b").is_some(),
        "sibling host normal tick must NOT be blocked"
    );
    assert!(
        mgr.start_job(&host_a, &opts, false).is_err(),
        "duplicate calibration on same host must be rejected"
    );
    drop(slot_a);
    assert!(!mgr.is_calibrating("host-a"));
    assert!(mgr.try_begin_normal_tick("host-a").is_some());
}

#[test]
fn test_wave_d_calibration_rbac_csrf_and_audit() {
    use dell_multi_fan_controller::audit::AuditLogger;
    use dell_multi_fan_controller::auth::Role;

    let tmp = TempDir::new().unwrap();
    let auth = Arc::new(AuthManager::with_options(
        tmp.path(),
        true,
        1_000,
        Some("tok".to_string()),
        false,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let admin_sess = auth
        .setup_admin(Some("tok"), "AdminPass#2026", false, now)
        .unwrap();
    auth.create_user("ops-user", Role::Operator, "OpsPass#2026", true)
        .unwrap();
    auth.create_user("view-user", Role::Viewer, "ViewPass#2026", true)
        .unwrap();
    let (ops_sess, _) = auth
        .login_user("192.0.2.50", Some("ops-user"), "OpsPass#2026", now)
        .unwrap();
    let (view_sess, _) = auth
        .login_user("192.0.2.50", Some("view-user"), "ViewPass#2026", now)
        .unwrap();

    let srv = make_server();
    let ctrl = ControllerConfig::default();
    let tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), now, false);
    let audit = Arc::new(AuditLogger::in_memory());
    let mut ctx = WebContext::read_only(Arc::new(RwLock::new(tel)), Arc::new(vec![srv]), 20, true);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.audit = Some(Arc::clone(&audit));

    let admin_cookie = format!("dmfc_session={admin_sess}");
    let ops_cookie = format!("dmfc_session={ops_sess}");
    let view_cookie = format!("dmfc_session={view_sess}");
    let mock = MockIpmi::from_outputs(&[]);

    // Unauthenticated -> 401
    for (m, p, b) in [
        (
            "POST",
            "/api/calibrate/start",
            Some(r#"{"server":"test-server"}"#),
        ),
        ("GET", "/api/calibrate/status", None),
        (
            "POST",
            "/api/calibrate/cancel",
            Some(r#"{"server":"test-server"}"#),
        ),
    ] {
        let resp = route_request_full(
            m,
            p,
            HttpRequestMeta {
                csrf_header: Some("1"),
                peer_ip: Some("192.0.2.50"),
                ..HttpRequestMeta::default()
            },
            b,
            &ctx,
            &mock,
        );
        assert_eq!(resp.status_code, 401, "expected 401 for unauth {m} {p}");
    }

    // Operator & Viewer -> 403 Forbidden on all 3 endpoints
    for cookie in [&ops_cookie, &view_cookie] {
        for (m, p, b) in [
            (
                "POST",
                "/api/calibrate/start",
                Some(r#"{"server":"test-server"}"#),
            ),
            ("GET", "/api/calibrate/status", None),
            (
                "POST",
                "/api/calibrate/cancel",
                Some(r#"{"server":"test-server"}"#),
            ),
        ] {
            let resp = route_request_full(
                m,
                p,
                HttpRequestMeta {
                    cookie_header: Some(cookie),
                    csrf_header: Some("1"),
                    peer_ip: Some("192.0.2.50"),
                    ..HttpRequestMeta::default()
                },
                b,
                &ctx,
                &mock,
            );
            assert_eq!(resp.status_code, 403, "expected 403 for non-admin {m} {p}");
        }
    }

    // Missing CSRF on Admin POST -> 403
    let no_csrf = route_request_full(
        "POST",
        "/api/calibrate/start",
        HttpRequestMeta {
            cookie_header: Some(&admin_cookie),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"server":"test-server"}"#),
        &ctx,
        &mock,
    );
    assert_eq!(no_csrf.status_code, 403);

    // Admin with CSRF starts simulated calibration & records audit with actor + role
    let start_ok = route_request_full(
        "POST",
        "/api/calibrate/start",
        HttpRequestMeta {
            cookie_header: Some(&admin_cookie),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"server":"test-server","steps":[15,40,80],"settle_seconds":10}"#),
        &ctx,
        &mock,
    );
    assert_eq!(start_ok.status_code, 200);

    let status_ok = route_request_full(
        "GET",
        "/api/calibrate/status?server=test-server",
        HttpRequestMeta {
            cookie_header: Some(&admin_cookie),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &mock,
    );
    assert_eq!(status_ok.status_code, 200);

    let entries = audit.recent(20);
    assert!(entries.iter().any(|e| {
        e.action == "calibrate.start"
            && e.actor == "admin"
            && e.role.as_deref() == Some("admin")
            && e.target == "test-server"
    }));
}

#[test]
fn test_wave_d_rotate_password_verify_before_swap_root_refusal_encryption_and_rbac() {
    use dell_multi_fan_controller::audit::AuditLogger;
    use dell_multi_fan_controller::auth::{Role, ENCRYPTED_SECRET_PREFIX};
    use dell_multi_fan_controller::ipmi::rotate_dedicated_idrac_password;

    // 1. Refuses `root` username and refuses slot 1 or slot 2
    let mut root_srv = make_server();
    root_srv.idrac_username = "root".to_string();
    let mock_empty = MockIpmi::from_outputs(&[]);
    let err_root = rotate_dedicated_idrac_password(&mock_empty, &root_srv, None, 20).unwrap_err();
    assert!(err_root.contains("root"), "got: {err_root}");

    let mut slot2_srv = make_server();
    slot2_srv.idrac_username = "dmfc-slot2".to_string();
    let slot2_list = "ID  Name             Callin  Link Auth  IPMI Msg   Channel Priv Limit\n\
                      1                    true    false      false      NO ACCESS\n\
                      2   dmfc-slot2       true    true       true       ADMINISTRATOR\n";
    let mock_slot2 = MockIpmi::from_outputs(&[slot2_list]);
    let err_slot2 = rotate_dedicated_idrac_password(&mock_slot2, &slot2_srv, None, 20).unwrap_err();
    assert!(err_slot2.contains("slot 2"), "got: {err_slot2}");

    // 2. USER-privilege monitor_only account requires one-time root password
    let mut user_srv = make_server();
    user_srv.idrac_username = "dmfc-ro".to_string();
    user_srv.monitor_only = true;
    user_srv.ipmi_privilege_level = Some(IpmiPrivilegeLevel::User);
    let err_no_root =
        rotate_dedicated_idrac_password(&mock_empty, &user_srv, None, 20).unwrap_err();
    assert!(err_no_root.contains("root password"), "got: {err_no_root}");

    let user_list_ro = "ID  Name             Callin  Link Auth  IPMI Msg   Channel Priv Limit\n\
                        2   root             true    true       true       ADMINISTRATOR\n\
                        4   dmfc-ro          true    true       true       USER\n";
    let mock_ro = MockIpmi::from_outputs(&[user_list_ro, "", SAMPLE_TEMP_SDR]);
    let rotated_ro =
        rotate_dedicated_idrac_password(&mock_ro, &user_srv, Some(("root", "OneTimeRoot!99")), 20)
            .unwrap();
    assert_eq!(rotated_ro.slot, 4);
    assert!(rotated_ro.verified);
    assert!(rotated_ro.used_root_credentials);
    assert_eq!(rotated_ro.new_password.expose().len(), 20);

    // 3. SettingsStore verify-before-swap + DMFC_MASTER_KEY encryption + zero .history/ snapshots + RBAC
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");
    let master_key = "wave-d-master-secret-key-2026";
    let store = Arc::new(SettingsStore::with_master_key(
        cfg_path.clone(),
        true,
        Some(master_key.to_string()),
    ));

    // Seed initial server using write-only encrypted .secrets/compute-01
    store
        .save_server(&ServerUpsertRequest {
            name: "compute-01".to_string(),
            enabled: true,
            idrac_host: "192.0.2.10".to_string(),
            idrac_username: "dmfc-fanctrl".to_string(),
            ipmi_privilege_level: Some("administrator".to_string()),
            password_mode: Some("secret_file".to_string()),
            password: Some("InitialSecret#1234".to_string()),
            preset: Some("balanced-1u".to_string()),
            ..ServerUpsertRequest::default()
        })
        .unwrap();

    let secret_file = tmp.path().join(".secrets").join("compute-01");
    let original_ciphertext = fs::read_to_string(&secret_file).unwrap();
    assert!(original_ciphertext.starts_with(ENCRYPTED_SECRET_PREFIX));
    let original_cfg_text = fs::read_to_string(&cfg_path).unwrap();
    let history_before = store.list_history().len();

    let user_list_admin = "ID  Name             Callin  Link Auth  IPMI Msg   Channel Priv Limit\n\
                           2   root             true    true       true       ADMINISTRATOR\n\
                           3   dmfc-fanctrl     true    true       true       ADMINISTRATOR\n";

    // 3a. Verify-before-swap failure MUST NOT overwrite .secrets/compute-01!
    let mock_verify_fail = MockIpmi::from_results(vec![
        Ok(user_list_admin),
        Ok(""),
        Err("Unable to establish IPMI v2 session with new password"),
    ]);
    let fail_res = store.rotate_server_password(&mock_verify_fail, "compute-01", None, Some(15));
    assert!(fail_res.is_err());
    assert_eq!(
        fs::read_to_string(&secret_file).unwrap(),
        original_ciphertext,
        "secret file MUST NOT be overwritten when live verification fails"
    );

    // 3b. Successful Admin HTTP rotation via POST /api/settings/servers/rotate-password
    let auth = Arc::new(AuthManager::with_options(
        tmp.path(),
        true,
        1_000,
        Some("tok".to_string()),
        false,
        false,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let admin_sess = auth
        .setup_admin(Some("tok"), "AdminPass#2026", false, now)
        .unwrap();
    auth.create_user("ops-rot", Role::Operator, "OpsPass#2026", true)
        .unwrap();
    let (ops_sess, _) = auth
        .login_user("192.0.2.50", Some("ops-rot"), "OpsPass#2026", now)
        .unwrap();
    let audit = Arc::new(AuditLogger::in_memory());
    let ctrl = ControllerConfig::default();
    let tel = TelemetryState::new(&ctrl, &[], now, false);
    let mut ctx =
        WebContext::read_only(Arc::new(RwLock::new(tel)), Arc::new(Vec::new()), 20, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.settings = Some(Arc::clone(&store));
    ctx.audit = Some(Arc::clone(&audit));

    // Operator -> 403 Forbidden
    let ops_resp = route_request_full(
        "POST",
        "/api/settings/servers/rotate-password",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={ops_sess}")),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"server":"compute-01"}"#),
        &ctx,
        &mock_empty,
    );
    assert_eq!(ops_resp.status_code, 403);

    // Admin -> 200 OK, atomically swaps encrypted .secrets/compute-01, updates .meta.json, 0 new .history/
    let mock_rot_ok = MockIpmi::from_outputs(&[user_list_admin, "", SAMPLE_TEMP_SDR]);
    let admin_resp = route_request_full(
        "POST",
        "/api/settings/servers/rotate-password",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={admin_sess}")),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.50"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"server":"compute-01"}"#),
        &ctx,
        &mock_rot_ok,
    );
    assert_eq!(admin_resp.status_code, 200);
    let body_str = String::from_utf8_lossy(&admin_resp.body);
    let new_ciphertext = fs::read_to_string(&secret_file).unwrap();
    assert!(new_ciphertext.starts_with(ENCRYPTED_SECRET_PREFIX));
    assert_ne!(new_ciphertext, original_ciphertext);
    let new_plain = decrypt_secret_value(&new_ciphertext, Some(master_key)).unwrap();
    assert_eq!(new_plain.len(), 20);
    assert!(
        !body_str.contains(&new_plain),
        "HTTP response MUST NEVER echo rotated password"
    );
    // servers.json and .history/ must remain completely untouched for managed .secrets/ rotation!
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), original_cfg_text);
    assert_eq!(store.list_history().len(), history_before);

    // .secrets/.meta.json populated and ServerSettingsView exposes password_age_days == Some(0)
    let view = store.read_settings_view().unwrap();
    assert_eq!(view.servers[0].password_age_days, Some(0));
    assert!(view.servers[0].secret_rotated_at.is_some());

    assert!(audit.recent(10).iter().any(|e| {
        e.action == "settings.rotate_password"
            && e.actor == "admin"
            && e.role.as_deref() == Some("admin")
            && e.result == "ok"
    }));
}

#[test]
fn test_wave_d_external_secret_file_hot_reload_without_history_or_commit_confirm() {
    use dell_multi_fan_controller::settings::SecretFileWatchState;

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");
    let vault_dir = tmp.path().join("vault-secrets");
    fs::create_dir_all(&vault_dir).unwrap();
    let idrac_secret = vault_dir.join("idrac_pw");
    let webhook_token = vault_dir.join("wh_token");
    fs::write(&idrac_secret, "VaultPass-v1\n").unwrap();
    fs::write(&webhook_token, "HookToken-v1\n").unwrap();

    let cfg_json = json!({
        "loop_interval_seconds": 30,
        "config_watch_seconds": 15,
        "webhooks": [{
            "name": "ops",
            "enabled": true,
            "url": "https://198.51.100.10/notify",
            "token_file": webhook_token.display().to_string()
        }],
        "servers": [{
            "name": "vault-srv",
            "enabled": true,
            "idrac_host": "192.0.2.20",
            "idrac_username": "dmfc-fanctrl",
            "idrac_password_file": idrac_secret.display().to_string(),
            "preset": "balanced-1u"
        }]
    })
    .to_string();
    fs::write(&cfg_path, &cfg_json).unwrap();

    let store = SettingsStore::new(cfg_path.clone(), true);
    let mut watcher = SecretFileWatchState::capture_from_config_text(&cfg_json);
    assert_eq!(watcher.watched_count(), 2);
    assert!(watcher.detect_changes(&cfg_json).is_empty());

    // Simulate external Vault Agent / K8s secret rotation on disk.
    fs::write(&idrac_secret, "VaultPass-v2-Rotated!\n").unwrap();
    let changed = watcher.detect_changes(&cfg_json);
    assert_eq!(changed, vec![idrac_secret.clone()]);

    // Reloading reads the new password without modifying servers.json, creating .history/, or tripping Commit-Confirmed.
    let (_ctrl, servers) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert_eq!(servers[0].idrac_password.expose(), "VaultPass-v2-Rotated!");
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), cfg_json);
    assert!(store.list_history().is_empty());
    assert!(store.pending_confirm_state().is_none());
}

#[test]
fn test_wave_d_standard_mode_save_preserves_redfish_and_rotation_metadata() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");
    let store = SettingsStore::new(cfg_path.clone(), true);

    // Create a Dell Redfish server with active Dell Thermal Profile + custom 180s dwell + rack metadata.
    store
        .save_server(&ServerUpsertRequest {
            name: "idrac9-rf".to_string(),
            enabled: true,
            bmc_vendor: Some("dell".to_string()),
            ipmi_interface: Some("redfish".to_string()),
            redfish_control_mode: Some("dell_thermal_profile".to_string()),
            redfish_profile_dwell_seconds: Some(180),
            redfish_insecure_tls: Some(true),
            idrac_host: "192.0.2.40".to_string(),
            idrac_username: "dmfc-fanctrl".to_string(),
            password_mode: Some("secret_file".to_string()),
            password: Some("RedfishSecret#2026".to_string()),
            emergency_threshold_c: Some(76),
            rack: Some("Rack-A".to_string()),
            u_position: Some(12),
            ..ServerUpsertRequest::default()
        })
        .unwrap();

    // Stamp a historical rotation timestamp into .secrets/.meta.json (e.g. 30 days ago).
    let meta_path = tmp.path().join(".secrets").join(".meta.json");
    let old_rotated_at = "2026-11-26T12:00:00Z";
    fs::write(
        &meta_path,
        json!({
            "idrac9-rf": {
                "rotated_at": old_rotated_at,
                "rotated_epoch": 1_760_000_000.0
            }
        })
        .to_string(),
    )
    .unwrap();

    // Save in Standard mode: omits redfish_control_mode, redfish_profile_dwell_seconds, rack, tags; keeps password.
    let updated_view = store
        .save_server(&ServerUpsertRequest {
            original_name: Some("idrac9-rf".to_string()),
            name: "idrac9-rf".to_string(),
            enabled: true,
            idrac_host: "192.0.2.40".to_string(),
            idrac_username: "dmfc-fanctrl".to_string(),
            password_mode: Some("keep".to_string()),
            emergency_threshold_c: Some(78),
            ..ServerUpsertRequest::default()
        })
        .unwrap();

    let srv_view = &updated_view.servers[0];
    assert_eq!(srv_view.ipmi_interface, "redfish");
    assert_eq!(srv_view.redfish_control_mode, "dell_thermal_profile");
    assert_eq!(srv_view.redfish_profile_dwell_seconds, 180);
    assert!(!srv_view.monitor_only);
    assert_eq!(srv_view.emergency_threshold_c, 78);
    assert_eq!(srv_view.rack.as_deref(), Some("Rack-A"));
    assert_eq!(srv_view.u_position, Some(12));
    assert_eq!(srv_view.secret_rotated_at.as_deref(), Some(old_rotated_at));
}

#[test]
fn test_wave_d_redfish_config_validation_invariants() {
    use dell_multi_fan_controller::config::RedfishControlMode;

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("servers.json");

    // 1. Unspecified Redfish host defaults to read_only + monitor_only: true
    fs::write(
        &cfg_path,
        json!({
            "servers": [{
                "name": "rf-default",
                "ipmi_interface": "redfish",
                "idrac_host": "192.0.2.30",
                "idrac_username": "root",
                "idrac_password": "pw"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let (_, srvs) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert!(srvs[0].monitor_only);
    assert_eq!(srvs[0].redfish_control_mode, RedfishControlMode::ReadOnly);
    assert_eq!(srvs[0].redfish_profile_dwell_seconds, 120);

    // 2. Reject dell_thermal_profile on non-Dell vendor
    fs::write(
        &cfg_path,
        json!({
            "servers": [{
                "name": "rf-sm",
                "bmc_vendor": "supermicro",
                "ipmi_interface": "redfish",
                "redfish_control_mode": "dell_thermal_profile",
                "idrac_host": "192.0.2.31",
                "idrac_username": "admin",
                "idrac_password": "pw"
            }]
        })
        .to_string(),
    )
    .unwrap();
    assert!(load_config_with_env(&cfg_path, |_| None).is_err());

    // 3. Reject dell_thermal_profile on lanplus interface
    fs::write(
        &cfg_path,
        json!({
            "servers": [{
                "name": "lanplus-bad",
                "bmc_vendor": "dell",
                "ipmi_interface": "lanplus",
                "redfish_control_mode": "dell_thermal_profile",
                "idrac_host": "192.0.2.32",
                "idrac_username": "root",
                "idrac_password": "pw"
            }]
        })
        .to_string(),
    )
    .unwrap();
    assert!(load_config_with_env(&cfg_path, |_| None).is_err());

    // 4. Reject dell_thermal_profile with monitor_only: true
    fs::write(
        &cfg_path,
        json!({
            "servers": [{
                "name": "rf-mon-bad",
                "bmc_vendor": "dell",
                "ipmi_interface": "redfish",
                "monitor_only": true,
                "redfish_control_mode": "dell_thermal_profile",
                "idrac_host": "192.0.2.33",
                "idrac_username": "root",
                "idrac_password": "pw"
            }]
        })
        .to_string(),
    )
    .unwrap();
    assert!(load_config_with_env(&cfg_path, |_| None).is_err());

    // 5. Reject redfish_profile_dwell_seconds < 60
    fs::write(
        &cfg_path,
        json!({
            "servers": [{
                "name": "rf-dwell-bad",
                "bmc_vendor": "dell",
                "ipmi_interface": "redfish",
                "redfish_control_mode": "dell_thermal_profile",
                "redfish_profile_dwell_seconds": 30,
                "idrac_host": "192.0.2.34",
                "idrac_username": "root",
                "idrac_password": "pw"
            }]
        })
        .to_string(),
    )
    .unwrap();
    assert!(load_config_with_env(&cfg_path, |_| None).is_err());

    // 6. Accept valid Dell Redfish dell_thermal_profile
    fs::write(
        &cfg_path,
        json!({
            "servers": [{
                "name": "rf-dell-ok",
                "bmc_vendor": "dell",
                "ipmi_interface": "redfish",
                "redfish_control_mode": "dell_thermal_profile",
                "redfish_profile_dwell_seconds": 90,
                "idrac_host": "192.0.2.35",
                "idrac_username": "dmfc-fanctrl",
                "idrac_password": "pw"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let (_, ok_srvs) = load_config_with_env(&cfg_path, |_| None).unwrap();
    assert!(!ok_srvs[0].monitor_only);
    assert!(ok_srvs[0].is_dell_redfish_profile_control());
    assert_eq!(ok_srvs[0].redfish_profile_dwell_seconds, 90);
}

#[test]
fn test_wave_d_redfish_patch_stdin_config_and_mock_runner_dwell_soundcap_emergency_shutdown() {
    use dell_multi_fan_controller::config::RedfishControlMode;
    use dell_multi_fan_controller::controller::{
        apply_shutdown_safety_parallel_with_redfish, control_server_coordinated_with_redfish,
    };
    use dell_multi_fan_controller::redfish::{
        build_curl_redfish_patch_stdin_config, DellFanSpeedOffset, DellThermalProfile,
        RedfishRunner, DELL_FAN_SPEED_OFFSET_ATTR, DELL_REDFISH_IDRAC_ATTRIBUTES_PATH,
        DELL_THERMAL_PROFILE_ATTR,
    };

    // 1. Verify curl --config - PATCH stdin config keeps URL, creds, and JSON body strictly over stdin.
    let patch_cfg = build_curl_redfish_patch_stdin_config(
        "https://192.0.2.50/redfish/v1/Managers/iDRAC.Embedded.1/Attributes",
        "dmfc-fanctrl",
        "Sec\"ret\\Pw!",
        r#"{"Attributes":{"ThermalSettings.1.ThermalProfile":"MinimumPower"}}"#,
        15,
        true,
    );
    assert!(patch_cfg.contains("request = \"PATCH\"\n"));
    assert!(patch_cfg.contains("header = \"Content-Type: application/json\"\n"));
    assert!(patch_cfg.contains("user = \"dmfc-fanctrl:Sec\\\"ret\\\\Pw!\"\n"));
    assert!(patch_cfg.contains("insecure\n"));
    assert!(patch_cfg.contains("ThermalSettings.1.ThermalProfile"));

    // 2. Mock RedfishRunner verifying startup capture, dwell protection, SoundCap fallback,
    //    immediate emergency MaximumPerformance, and shutdown initial-profile restore.
    struct MockRedfish {
        cpu_temp: Mutex<i32>,
        reject_soundcap: AtomicBool,
        patches: Mutex<Vec<(String, serde_json::Value)>>,
    }

    impl RedfishRunner for MockRedfish {
        fn get_json(
            &self,
            _server: &ServerConfig,
            path: &str,
            _timeout_seconds: u64,
        ) -> Result<serde_json::Value, String> {
            if path == "/redfish/v1/Chassis" {
                return Ok(
                    json!({"Members": [{"@odata.id": "/redfish/v1/Chassis/System.Embedded.1"}]}),
                );
            }
            if path.ends_with("/Thermal") {
                let t = *self.cpu_temp.lock().unwrap();
                return Ok(json!({
                    "Temperatures": [
                        {"Name": "System Board Inlet Temp", "ReadingCelsius": 23, "Status": {"State": "Enabled"}},
                        {"Name": "CPU1 Temp", "ReadingCelsius": t, "PhysicalContext": "CPU", "Status": {"State": "Enabled"}}
                    ],
                    "Fans": [
                        {"Name": "Fan1", "Reading": 4200, "ReadingUnits": "RPM", "Status": {"State": "Enabled", "Health": "OK"}}
                    ]
                }));
            }
            if path == DELL_REDFISH_IDRAC_ATTRIBUTES_PATH {
                return Ok(json!({
                    "Attributes": {
                        "ThermalSettings.1.ThermalProfile": "Default",
                        "ThermalSettings.1.FanSpeedOffset": "Off"
                    }
                }));
            }
            Ok(json!({}))
        }

        fn patch_json(
            &self,
            _server: &ServerConfig,
            path: &str,
            body: &serde_json::Value,
            _timeout_seconds: u64,
        ) -> Result<serde_json::Value, String> {
            self.patches
                .lock()
                .unwrap()
                .push((path.to_string(), body.clone()));
            let prof = body
                .get("Attributes")
                .and_then(|a| a.get(DELL_THERMAL_PROFILE_ATTR))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if prof == "SoundCap" && self.reject_soundcap.load(Ordering::SeqCst) {
                return Err("Redfish PATCH failed: PropertyValueNotInList SoundCap".to_string());
            }
            Ok(json!({}))
        }
    }

    let rf_mock = MockRedfish {
        cpu_temp: Mutex::new(42),
        reject_soundcap: AtomicBool::new(true),
        patches: Mutex::new(Vec::new()),
    };
    let ipmi_mock = MockIpmi::from_outputs(&[]);
    let mut logger = DebugLogger::new(None);
    let ov_store = OverrideStore::new();

    let srv = ServerConfig {
        name: "r740-idrac9-rf".to_string(),
        enabled: true,
        monitor_only: false,
        bmc_vendor: BmcVendor::Dell,
        ipmi_interface: IpmiInterface::Redfish,
        redfish_control_mode: RedfishControlMode::DellThermalProfile,
        redfish_profile_dwell_seconds: 120,
        idrac_host: "192.0.2.50".to_string(),
        idrac_username: "dmfc-fanctrl".to_string(),
        idrac_password: SecretString::new("pw"),
        emergency_threshold_c: 76,
        fan_curve: vec![
            FanBand {
                temp_gte_c: 0,
                fan_pct: 15,
            },
            FanBand {
                temp_gte_c: 55,
                fan_pct: 45,
            },
            FanBand {
                temp_gte_c: 68,
                fan_pct: 70,
            },
        ],
        ..ServerConfig::default()
    };

    // Tick 1 (t=1000, CPU=42C): captures initial Default/Off, switches to MinimumPower/Off.
    let st0 = initial_state(&srv);
    let (st1, snap1) = control_server_coordinated_with_redfish(
        &ipmi_mock,
        &rf_mock,
        &srv,
        &st0,
        20,
        &mut logger,
        1000.0,
        None,
        Some(&ov_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap1.mode, "redfish-profile");
    assert_eq!(
        st1.redfish_initial_profile,
        Some(DellThermalProfile::Default)
    );
    assert_eq!(st1.redfish_initial_offset, Some(DellFanSpeedOffset::Off));
    assert_eq!(
        st1.redfish_current_profile,
        Some(DellThermalProfile::MinimumPower)
    );
    assert_eq!(rf_mock.patches.lock().unwrap().len(), 1);
    assert_eq!(
        ipmi_mock.recorded_args().len(),
        0,
        "Redfish host must make 0 ipmitool calls"
    );

    // Tick 2 (t=1030, CPU=60C): within 120s dwell -> MUST hold MinimumPower with 0 new PATCH calls!
    *rf_mock.cpu_temp.lock().unwrap() = 60;
    let (st2, snap2) = control_server_coordinated_with_redfish(
        &ipmi_mock,
        &rf_mock,
        &srv,
        &st1,
        20,
        &mut logger,
        1030.0,
        None,
        Some(&ov_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap2.reason, "redfish-profile-dwell-hold");
    assert_eq!(
        st2.redfish_current_profile,
        Some(DellThermalProfile::MinimumPower)
    );
    assert_eq!(rf_mock.patches.lock().unwrap().len(), 1);

    // Tick 3 (t=1130, CPU=60C): dwell elapsed -> PATCHes Default + Low offset.
    let (st3, snap3) = control_server_coordinated_with_redfish(
        &ipmi_mock,
        &rf_mock,
        &srv,
        &st2,
        20,
        &mut logger,
        1130.0,
        None,
        Some(&ov_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap3.redfish_profile.as_deref(), Some("Default"));
    assert_eq!(snap3.redfish_fan_speed_offset.as_deref(), Some("Low"));
    assert_eq!(rf_mock.patches.lock().unwrap().len(), 2);

    // Tick 4 (t=1300, Quiet override): requests SoundCap -> rejected -> gracefully falls back to Default!
    ov_store.set(&srv.name, OverrideMode::Quiet, 1800, 1290.0, "test");
    let (st4, snap4) = control_server_coordinated_with_redfish(
        &ipmi_mock,
        &rf_mock,
        &srv,
        &st3,
        20,
        &mut logger,
        1300.0,
        None,
        Some(&ov_store),
        None,
        None,
    )
    .unwrap();
    assert!(st4.redfish_soundcap_unsupported);
    assert_eq!(
        st4.redfish_current_profile,
        Some(DellThermalProfile::Default)
    );
    assert!(snap4.reason.contains("soundcap-fallback"));
    assert_eq!(rf_mock.patches.lock().unwrap().len(), 4); // SoundCap attempt + Default fallback

    // Tick 5 (t=1310, CPU=78C emergency): ONLY 10s after last PATCH, emergency bypasses dwell immediately -> MaximumPerformance!
    *rf_mock.cpu_temp.lock().unwrap() = 78;
    let (st5, snap5) = control_server_coordinated_with_redfish(
        &ipmi_mock,
        &rf_mock,
        &srv,
        &st4,
        20,
        &mut logger,
        1310.0,
        None,
        Some(&ov_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        st5.redfish_current_profile,
        Some(DellThermalProfile::MaximumPerformance)
    );
    assert!(snap5
        .reason
        .contains("redfish-emergency:MaximumPerformance"));
    assert_eq!(rf_mock.patches.lock().unwrap().len(), 5);

    // Tick 6 (Graceful shutdown): restores captured startup profile (Default + Off)!
    let mut live_states = HashMap::new();
    live_states.insert(srv.name.clone(), st5);
    apply_shutdown_safety_parallel_with_redfish(
        &ipmi_mock,
        &rf_mock,
        std::slice::from_ref(&srv),
        &live_states,
        20,
    );
    let patches = rf_mock.patches.lock().unwrap();
    assert_eq!(patches.len(), 6);
    let (last_path, last_body) = patches.last().unwrap();
    assert_eq!(last_path, DELL_REDFISH_IDRAC_ATTRIBUTES_PATH);
    assert_eq!(
        last_body["Attributes"][DELL_THERMAL_PROFILE_ATTR],
        "Default"
    );
    assert_eq!(last_body["Attributes"][DELL_FAN_SPEED_OFFSET_ATTR], "Off");
}

// =========================================================================
// Wave E Tests: Chassis Health / PSU Redundancy / SEL Watcher & Subnet BMC Auto-Discovery
// =========================================================================

#[test]
fn wave_e_chassis_ipmi_parsers_psu_mc_info_and_scrubbed_sel() {
    use dell_multi_fan_controller::chassis::{
        parse_mc_info_firmware, parse_psu_sdr, parse_sel_elist,
    };

    // 1. Healthy dual-PSU SDR
    let healthy_sdr = "\
PS1 Status       | 64h | ok  | 10.1 | Presence detected
PS2 Status       | 65h | ok  | 10.2 | Presence detected
PS Redundancy    | 74h | ok  |  7.1 | Fully Redundant
";
    let (psus, red) = parse_psu_sdr(healthy_sdr);
    assert_eq!(psus.len(), 2);
    assert!(psus.iter().all(|p| p.ok && p.present && p.status == "ok"));
    let red = red.expect("redundancy parsed");
    assert!(red.ok);
    assert_eq!(red.status, "full");
    assert_eq!(red.ok_count, 2);
    assert_eq!(red.total_count, 2);

    // 2. Degraded PSU AC lost + Redundancy Lost
    let fault_sdr = "\
PS1 Status       | 64h | ok  | 10.1 | Presence detected
PS2 Status       | 65h | cr  | 10.2 | Presence detected, Power Supply AC lost
PS Redundancy    | 74h | cr  |  7.1 | Redundancy Lost
";
    let (fault_psus, fault_red) = parse_psu_sdr(fault_sdr);
    assert_eq!(fault_psus.len(), 2);
    assert!(fault_psus[0].ok);
    assert!(!fault_psus[1].ok);
    assert_eq!(fault_psus[1].status, "ac_lost");
    let fault_red = fault_red.expect("redundancy parsed");
    assert!(!fault_red.ok);
    assert_eq!(fault_red.status, "lost");
    assert_eq!(fault_red.ok_count, 1);
    assert_eq!(fault_red.total_count, 2);

    // 3. Single healthy PSU (not_redundant, ok=true so single-PSU hosts don't false-alarm)
    let single_sdr = "PS1 Status | 64h | ok | 10.1 | Presence detected\n";
    let (single_psus, single_red) = parse_psu_sdr(single_sdr);
    assert_eq!(single_psus.len(), 1);
    let single_red = single_red.expect("single PSU redundancy inferred");
    assert!(single_red.ok);
    assert_eq!(single_red.status, "not_redundant");

    // 4. mc info firmware extraction
    let mc_dell = "\
Device ID                 : 32
Firmware Revision         : 2.86
Manufacturer Name         : DELL Inc.
Product Name              : iDRAC8
";
    assert_eq!(
        parse_mc_info_firmware(mc_dell).as_deref(),
        Some("iDRAC 2.86")
    );
    let mc_sm = "\
Firmware Revision         : 1.73
Manufacturer Name         : Super Micro Computer Inc.
";
    assert_eq!(
        parse_mc_info_firmware(mc_sm).as_deref(),
        Some("Supermicro BMC 1.73")
    );

    // 5. SEL elist parsing: critical fault categories, Deasserted/boot filtering, and IP/hostname scrubbing
    let sel_raw = "\
 1a | 04/12/2026 | 14:22:10 | Power Supply PS2 Status | Power Supply AC lost on 192.0.2.10 (node01.internal.example.com) | Asserted
 1b | 04/12/2026 | 14:22:15 | Memory DIMM A1 | Uncorrectable ECC | Asserted
 1c | 04/12/2026 | 14:22:20 | Drive Slot Bay 3 | Drive Fault | Asserted
 1d | 04/12/2026 | 14:22:25 | Physical Security | General Chassis intrusion | Asserted
 1e | 04/12/2026 | 14:22:30 | Voltage CPU1 Vcore | Lower Critical going low | Asserted
 1f | 04/12/2026 | 14:22:35 | System Event | OEM System boot event | Asserted
 20 | 04/12/2026 | 14:22:40 | Power Supply PS2 Status | Power Supply AC lost | Deasserted
";
    let entries = parse_sel_elist(sel_raw, &["192.0.2.10".to_string()]);
    assert_eq!(entries.len(), 7);
    assert_eq!(entries[0].record_id, 0x1a);
    let psu_alert = entries[0].alert.as_ref().expect("PSU SEL alert");
    assert_eq!(psu_alert.category, "psu");
    assert_eq!(psu_alert.severity, "crit");
    assert!(!psu_alert.message.contains("192.0.2.10"));
    assert!(!psu_alert.message.contains("node01.internal.example.com"));

    assert_eq!(entries[1].alert.as_ref().unwrap().category, "ecc_memory");
    assert_eq!(entries[1].alert.as_ref().unwrap().severity, "crit");
    assert_eq!(entries[2].alert.as_ref().unwrap().category, "drive");
    assert_eq!(entries[3].alert.as_ref().unwrap().category, "intrusion");
    assert_eq!(entries[4].alert.as_ref().unwrap().category, "voltage");
    // Benign boot event & Deasserted event must NOT produce alerts
    assert!(entries[5].alert.is_none());
    assert!(entries[6].alert.is_none());
}

#[test]
fn wave_e_chassis_redfish_parsers_psu_firmware_bios_and_sel() {
    use dell_multi_fan_controller::chassis::{
        parse_redfish_manager_firmware_json, parse_redfish_power_supplies_json,
        parse_redfish_sel_entries_json, parse_redfish_system_bios_json,
    };

    let pwr_json = serde_json::json!({
        "PowerSupplies": [
            {
                "Name": "PSU1",
                "Status": { "State": "Enabled", "Health": "OK" },
                "LastPowerOutputWatts": 92
            },
            {
                "Name": "PSU2",
                "Status": { "State": "UnavailableOffline", "Health": "Critical" },
                "LastPowerOutputWatts": 0
            }
        ],
        "Redundancy": [
            {
                "Name": "PSU Redundancy",
                "Mode": "Failover",
                "Status": { "State": "Enabled", "Health": "Critical" }
            }
        ]
    });
    let (psus, red) = parse_redfish_power_supplies_json(&pwr_json);
    assert_eq!(psus.len(), 2);
    assert!(psus[0].ok);
    assert_eq!(psus[0].watts, Some(92));
    assert!(!psus[1].ok);
    let red = red.expect("redfish redundancy");
    assert!(!red.ok);
    assert_eq!(red.ok_count, 1);
    assert_eq!(red.total_count, 2);

    let mgr = serde_json::json!({
        "Id": "iDRAC.Embedded.1",
        "Model": "14G Monolithic",
        "FirmwareVersion": "7.00.00.171"
    });
    assert_eq!(
        parse_redfish_manager_firmware_json(&mgr).as_deref(),
        Some("iDRAC 7.00.00.171")
    );

    let sys = serde_json::json!({ "BiosVersion": "2.21.2" });
    assert_eq!(
        parse_redfish_system_bios_json(&sys).as_deref(),
        Some("2.21.2")
    );

    let sel = serde_json::json!({
        "Members": [
            {
                "Id": "101",
                "Created": "2026-12-26T10:00:00Z",
                "Severity": "Critical",
                "SensorType": "Memory",
                "Message": "Uncorrectable ECC error on host srv01.corp.example.com (198.51.100.12)"
            },
            {
                "Id": "102",
                "Created": "2026-12-26T10:01:00Z",
                "Severity": "OK",
                "SensorType": "System Event",
                "Message": "OEM System boot event"
            }
        ]
    });
    let entries = parse_redfish_sel_entries_json(&sel, &[]);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].record_id, 101);
    let alert = entries[0].alert.as_ref().expect("redfish ECC alert");
    assert_eq!(alert.category, "ecc_memory");
    assert!(!alert.message.contains("srv01.corp.example.com"));
    assert!(!alert.message.contains("198.51.100.12"));
    assert!(entries[1].alert.is_none());
}

#[test]
fn wave_e_sel_startup_baseline_seeding_psu_fault_recovery_and_cadence_throttling() {
    use dell_multi_fan_controller::chassis::{
        poll_chassis_health_if_due, ChassisHealthEvent, ChassisPollState,
    };
    use dell_multi_fan_controller::mqtt::build_server_discovery_messages_full;
    use dell_multi_fan_controller::redfish::RedfishRunner;
    use std::sync::Mutex;

    struct ChassisMockIpmi {
        psu_out: Mutex<String>,
        mc_out: Mutex<String>,
        sel_out: Mutex<String>,
        calls: Mutex<Vec<String>>,
    }
    impl IpmiRunner for ChassisMockIpmi {
        fn run(
            &self,
            _server: &ServerConfig,
            args: &[&str],
            _timeout_seconds: u64,
        ) -> Result<String, String> {
            let joined = args.join(" ");
            self.calls.lock().unwrap().push(joined.clone());
            match args {
                ["sdr", "type", "Power Supply"] => Ok(self.psu_out.lock().unwrap().clone()),
                ["mc", "info"] => Ok(self.mc_out.lock().unwrap().clone()),
                ["sel", "elist"] => Ok(self.sel_out.lock().unwrap().clone()),
                _ => Ok(String::new()),
            }
        }
    }
    struct NoopRedfish;
    impl RedfishRunner for NoopRedfish {
        fn get_json(&self, _: &ServerConfig, _: &str, _: u64) -> Result<serde_json::Value, String> {
            Err("unused".to_string())
        }
        fn patch_json(
            &self,
            _: &ServerConfig,
            _: &str,
            _: &serde_json::Value,
            _: u64,
        ) -> Result<serde_json::Value, String> {
            Err("unused".to_string())
        }
    }

    let mut srv = make_server();
    srv.name = "r730-health".to_string();
    let ipmi = ChassisMockIpmi {
        psu_out: Mutex::new(
            "PS1 Status | 64h | ok | 10.1 | Presence detected\n\
             PS2 Status | 65h | ok | 10.2 | Presence detected\n\
             PS Redundancy | 74h | ok | 7.1 | Fully Redundant\n"
                .to_string(),
        ),
        mc_out: Mutex::new("Firmware Revision : 2.86\nManufacturer Name : DELL Inc.\n".to_string()),
        sel_out: Mutex::new(
            " 10 | 01/01/2026 | 08:00:00 | Memory ECC | Uncorrectable ECC | Asserted\n\
             11 | 01/02/2026 | 09:00:00 | Drive Slot Bay 1 | Drive Fault | Asserted\n"
                .to_string(),
        ),
        calls: Mutex::new(Vec::new()),
    };
    let rf = NoopRedfish;
    let mut poll_state = ChassisPollState::default();

    // 1. Both flags default false -> ZERO IPMI calls!
    assert!(!srv.poll_chassis_health);
    assert!(!srv.poll_sel_events);
    assert!(poll_chassis_health_if_due(&ipmi, &rf, &srv, &mut poll_state, 15, 1000.0).is_none());
    assert!(ipmi.calls.lock().unwrap().is_empty());

    // 2. Enable chassis health + SEL watcher (interval 300s).
    // First poll at t=1000 seeds SEL baseline (0x11) -> ZERO historical SEL alerts fired!
    srv.poll_chassis_health = true;
    srv.poll_sel_events = true;
    srv.chassis_health_interval_seconds = 300;
    let (snap1, events1) =
        poll_chassis_health_if_due(&ipmi, &rf, &srv, &mut poll_state, 15, 1000.0)
            .expect("first poll executes");
    assert_eq!(snap1.psu_healthy, Some(true));
    assert_eq!(snap1.bmc_firmware.as_deref(), Some("iDRAC 2.86"));
    assert!(
        events1.is_empty(),
        "historical SEL entries must NOT fire alerts on startup baseline seed"
    );
    assert!(snap1.recent_sel_alerts.is_empty());
    assert_eq!(snap1.sel_critical_total, 0);
    assert_eq!(poll_state.last_sel_record_id, Some(0x11));
    assert_eq!(ipmi.calls.lock().unwrap().len(), 3);

    // 3. Throttled at t=1200 (< 300s elapsed) -> ZERO extra IPMI calls!
    assert!(poll_chassis_health_if_due(&ipmi, &rf, &srv, &mut poll_state, 15, 1200.0).is_none());
    assert_eq!(ipmi.calls.lock().unwrap().len(), 3);

    // 4. At t=1305 (>= 300s): PSU2 loses AC AND a genuinely NEW SEL critical event (0x12) arrives!
    *ipmi.psu_out.lock().unwrap() = "\
PS1 Status | 64h | ok | 10.1 | Presence detected
PS2 Status | 65h | cr | 10.2 | Presence detected, Power Supply AC lost
PS Redundancy | 74h | cr | 7.1 | Redundancy Lost
"
    .to_string();
    *ipmi.sel_out.lock().unwrap() = "\
 10 | 01/01/2026 | 08:00:00 | Memory ECC | Uncorrectable ECC | Asserted
 11 | 01/02/2026 | 09:00:00 | Drive Slot Bay 1 | Drive Fault | Asserted
 12 | 12/26/2026 | 23:00:00 | Memory DIMM B2 | Uncorrectable ECC | Asserted
"
    .to_string();
    let (snap2, events2) =
        poll_chassis_health_if_due(&ipmi, &rf, &srv, &mut poll_state, 15, 1305.0)
            .expect("second poll executes after interval");
    assert_eq!(snap2.psu_healthy, Some(false));
    assert_eq!(snap2.sel_critical_total, 1);
    assert_eq!(snap2.recent_sel_alerts.len(), 1);
    assert_eq!(snap2.recent_sel_alerts[0].record_id, 0x12);
    assert!(events2
        .iter()
        .any(|e| matches!(e, ChassisHealthEvent::PsuFault { .. })));
    assert!(events2
        .iter()
        .any(|e| matches!(e, ChassisHealthEvent::SelCritical(a) if a.record_id == 0x12)));

    // Verify TelemetryState /api/status, warnings, timeline, and Prometheus metrics
    let ctrl = ControllerConfig::default();
    let mut tel = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 900.0, false);
    tel.record_chassis_health(&srv.name, snap2.clone(), &events2, 1305.0);
    let status_val = tel.status_json(1306.0);
    assert_eq!(
        status_val["servers"][0]["chassis_health"]["psu_healthy"],
        serde_json::json!(false)
    );
    assert_eq!(
        status_val["servers"][0]["chassis_health"]["sel_critical_total"],
        serde_json::json!(1)
    );
    let prom = tel.prometheus_metrics(1306.0);
    assert!(prom.contains("dmfc_server_psu_ok{server=\"r730-health\"} 0"));
    assert!(prom.contains("dmfc_server_sel_critical_total{server=\"r730-health\"} 1"));

    // Verify Home Assistant MQTT PSU health binary sensor discovery
    let mqtt_cfg = MqttConfig {
        enabled: true,
        host: "192.0.2.50".to_string(),
        port: 1883,
        username: None,
        password: None,
        discovery_prefix: "homeassistant".to_string(),
        topic_prefix: "dell_fan_controller".to_string(),
        client_id: "dmfc-test".to_string(),
        publish_individual_fans: false,
        allow_control: false,
    };
    let disc_off = build_server_discovery_messages_full(
        &mqtt_cfg,
        &srv.name,
        false,
        false,
        false,
        BmcVendor::Dell,
    );
    assert!(!disc_off.iter().any(|(t, _)| t.contains("psu_health")));
    let disc_on = build_server_discovery_messages_full(
        &mqtt_cfg,
        &srv.name,
        false,
        false,
        true,
        BmcVendor::Dell,
    );
    let (_, psu_payload) = disc_on
        .iter()
        .find(|(t, _)| t.ends_with("/binary_sensor/dmfc_r730_health/psu_health/config"))
        .expect("HA PSU health binary_sensor discovery emitted");
    assert!(psu_payload.contains("\"device_class\":\"problem\""));
    assert!(psu_payload.contains("value_json.psu_problem"));

    // 5. At t=1610: PSU2 AC restored -> emits PsuRecovered (and zero duplicate SEL alerts)!
    *ipmi.psu_out.lock().unwrap() = "\
PS1 Status | 64h | ok | 10.1 | Presence detected
PS2 Status | 65h | ok | 10.2 | Presence detected
PS Redundancy | 74h | ok | 7.1 | Fully Redundant
"
    .to_string();
    let (snap3, events3) =
        poll_chassis_health_if_due(&ipmi, &rf, &srv, &mut poll_state, 15, 1610.0)
            .expect("third poll executes");
    assert_eq!(snap3.psu_healthy, Some(true));
    assert_eq!(events3.len(), 1);
    assert!(matches!(
        events3[0],
        ChassisHealthEvent::PsuRecovered { .. }
    ));
    tel.record_chassis_health(&srv.name, snap3, &events3, 1610.0);
    let prom_ok = tel.prometheus_metrics(1611.0);
    assert!(prom_ok.contains("dmfc_server_psu_ok{server=\"r730-health\"} 1"));
}

#[test]
fn wave_e_config_validation_and_standard_mode_save_preserves_chassis_health_fields() {
    let bad_cfg = r#"{
        "servers": [{
            "name": "r630-bad",
            "idrac_host": "192.0.2.10",
            "idrac_username": "root",
            "idrac_password": "secret",
            "poll_chassis_health": true,
            "chassis_health_interval_seconds": 30,
            "fan_curve": [{"temp_gte_c": 0, "fan_pct": 20}]
        }]
    }"#;
    let err = dell_multi_fan_controller::config::parse_config_str_with_env(
        bad_cfg,
        "test.json",
        |_| None,
        true,
    )
    .unwrap_err();
    assert!(err.contains("chassis_health_interval_seconds must be >= 60"));

    // Standard-mode save preservation via SettingsStore
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let store = SettingsStore::with_master_key(cfg_path.clone(), true, None);

    // Create server with chassis health & SEL enabled + 180s interval
    let create_req = ServerUpsertRequest {
        name: "r730-ch".to_string(),
        enabled: true,
        idrac_host: "192.0.2.15".to_string(),
        idrac_username: "dmfc-fanctrl".to_string(),
        password_mode: Some("secret_file".to_string()),
        password: Some("InitialPass#2026".to_string()),
        preset: Some("quiet-2u".to_string()),
        poll_chassis_health: Some(true),
        poll_sel_events: Some(true),
        chassis_health_interval_seconds: Some(180),
        ..ServerUpsertRequest::default()
    };
    let view1 = store.save_server(&create_req).unwrap();
    assert!(view1.servers[0].poll_chassis_health);
    assert!(view1.servers[0].poll_sel_events);
    assert_eq!(view1.servers[0].chassis_health_interval_seconds, 180);

    // Edit server in Standard mode (omits poll_chassis_health, poll_sel_events, chassis_health_interval_seconds)
    let std_edit_req = ServerUpsertRequest {
        original_name: Some("r730-ch".to_string()),
        name: "r730-ch".to_string(),
        enabled: true,
        idrac_host: "192.0.2.15".to_string(),
        idrac_username: "dmfc-fanctrl".to_string(),
        password_mode: Some("keep".to_string()),
        emergency_threshold_c: Some(76),
        poll_chassis_health: None,
        poll_sel_events: None,
        chassis_health_interval_seconds: None,
        ..ServerUpsertRequest::default()
    };
    let view2 = store.save_server(&std_edit_req).unwrap();
    assert_eq!(view2.servers[0].emergency_threshold_c, 76);
    assert!(
        view2.servers[0].poll_chassis_health,
        "poll_chassis_health must be preserved untouched in standard mode"
    );
    assert!(
        view2.servers[0].poll_sel_events,
        "poll_sel_events must be preserved untouched in standard mode"
    );
    assert_eq!(
        view2.servers[0].chassis_health_interval_seconds, 180,
        "chassis_health_interval_seconds must be preserved untouched in standard mode"
    );
}

#[test]
fn wave_e_discovery_rmcp_asf_packet_framing_pong_and_redfish_vendor_detection() {
    use dell_multi_fan_controller::discovery::{
        build_asf_presence_ping, build_discovery_redfish_curl_stdin, parse_asf_presence_pong,
        parse_redfish_root_json, vendor_from_iana_enterprise,
    };
    use std::net::Ipv4Addr;

    // 1. 28-byte RMCP+ ASF Presence Ping framing
    let ping = build_asf_presence_ping(0x5A);
    assert_eq!(ping.len(), 28);
    assert_eq!(&ping[0..4], &[0x06, 0x00, 0xFF, 0x06]);
    assert_eq!(&ping[4..8], &[0x00, 0x00, 0x11, 0xBE]);
    assert_eq!(ping[8], 0x80);
    assert_eq!(ping[9], 0x5A);
    assert_eq!(ping[11], 0x00);

    // 2. 28-byte ASF Presence Pong parsing (Dell IANA 674 + IPMI supported bit 0x80)
    let mut pong = [0u8; 28];
    pong[0..4].copy_from_slice(&[0x06, 0x00, 0xFF, 0x06]);
    pong[4..8].copy_from_slice(&[0x00, 0x00, 0x11, 0xBE]);
    pong[8] = 0x40; // Presence Pong
    pong[9] = 0x5A; // Tag echo
    pong[11] = 0x10; // 16-byte payload
    pong[12..16].copy_from_slice(&674u32.to_be_bytes()); // Dell IANA
    pong[20] = 0x81; // IPMI supported bit
    let parsed = parse_asf_presence_pong(&pong, Some(0x5A)).expect("valid Dell pong");
    assert_eq!(parsed.iana_enterprise_id, 674);
    assert!(parsed.ipmi_supported);
    assert_eq!(
        vendor_from_iana_enterprise(parsed.iana_enterprise_id),
        ("dell", "Dell iDRAC")
    );
    assert_eq!(
        vendor_from_iana_enterprise(10876),
        ("supermicro", "Supermicro")
    );
    assert_eq!(vendor_from_iana_enterprise(232), ("generic", "HPE iLO"));

    // Reject wrong tag & truncated packets
    assert!(parse_asf_presence_pong(&pong, Some(0x5B)).is_none());
    assert!(parse_asf_presence_pong(&pong[..20], Some(0x5A)).is_none());

    // 3. Redfish root vendor detection across Dell, Supermicro, HPE, Lenovo, Cisco, OpenBMC
    let dell_root = serde_json::json!({
        "@odata.type": "#ServiceRoot.v1_15_0.ServiceRoot",
        "RedfishVersion": "1.18.0",
        "Name": "Root Service",
        "Product": "Integrated Dell Remote Access Controller",
        "Vendor": "Dell Inc.",
        "Oem": { "Dell": { "ManagerType": "iDRAC9" } }
    });
    let dell_info = parse_redfish_root_json(&dell_root).unwrap();
    assert_eq!(dell_info.bmc_vendor, "dell");
    assert_eq!(dell_info.redfish_version.as_deref(), Some("1.18.0"));

    let sm_root = serde_json::json!({
        "RedfishVersion": "1.11.0",
        "Product": "Supermicro X12DPi-N6",
        "Oem": { "Supermicro": {} }
    });
    assert_eq!(
        parse_redfish_root_json(&sm_root).unwrap().bmc_vendor,
        "supermicro"
    );

    let hpe_root = serde_json::json!({
        "RedfishVersion": "1.6.0",
        "Product": "ProLiant DL380 Gen10",
        "Oem": { "Hpe": { "Manager": [] } }
    });
    let hpe_info = parse_redfish_root_json(&hpe_root).unwrap();
    assert_eq!(hpe_info.bmc_vendor, "generic");
    assert_eq!(hpe_info.vendor_label, "HPE iLO");

    let lenovo_root = serde_json::json!({
        "RedfishVersion": "1.9.0",
        "Product": "ThinkSystem SR650",
        "Oem": { "Lenovo": {} }
    });
    assert_eq!(
        parse_redfish_root_json(&lenovo_root).unwrap().vendor_label,
        "Lenovo XCC"
    );

    let openbmc_root = serde_json::json!({
        "RedfishVersion": "1.15.0",
        "Name": "OpenBMC Root Service"
    });
    assert_eq!(
        parse_redfish_root_json(&openbmc_root).unwrap().vendor_label,
        "OpenBMC"
    );

    // Non-Redfish JSON rejected
    assert!(parse_redfish_root_json(&serde_json::json!({"hello": "world"})).is_none());

    // Curl stdin config enforces no redirects, 2s timeout, max-filesize, and zero credentials
    let curl_cfg = build_discovery_redfish_curl_stdin(Ipv4Addr::new(192, 0, 2, 22), true);
    assert!(curl_cfg.contains("max-time = 2"));
    assert!(curl_cfg.contains("max-filesize = 262144"));
    assert!(curl_cfg.contains("insecure"));
    assert!(!curl_cfg.contains("location"));
    assert!(!curl_cfg.contains("user ="));
}

#[test]
fn wave_e_discovery_cidr_ssrf_guardrails_and_24_cap() {
    use dell_multi_fan_controller::discovery::validate_discovery_cidr;

    // Allowed private & RFC 5737 ranges
    let r24 = validate_discovery_cidr("192.0.2.0/24").unwrap();
    assert_eq!(r24.hosts.len(), 254);
    assert_eq!(r24.cidr, "192.0.2.0/24");
    assert_eq!(
        validate_discovery_cidr("198.51.100.10/32")
            .unwrap()
            .hosts
            .len(),
        1
    );
    assert_eq!(
        validate_discovery_cidr("203.0.113.0/30")
            .unwrap()
            .hosts
            .len(),
        2
    );
    assert_eq!(
        validate_discovery_cidr("10.20.30.0/24")
            .unwrap()
            .hosts
            .len(),
        254
    );
    assert_eq!(
        validate_discovery_cidr("172.16.5.0/24")
            .unwrap()
            .hosts
            .len(),
        254
    );
    assert_eq!(
        validate_discovery_cidr("192.168.50.0/24")
            .unwrap()
            .hosts
            .len(),
        254
    );
    assert_eq!(
        validate_discovery_cidr("100.64.10.0/24")
            .unwrap()
            .hosts
            .len(),
        254
    );

    // Reject oversized (> /24) subnets
    let err_cap = validate_discovery_cidr("10.20.0.0/23").unwrap_err();
    assert!(err_cap.contains("/24"));
    assert!(validate_discovery_cidr("192.168.0.0/16").is_err());

    // Reject public IPs, loopback, link-local / cloud metadata SSRF, and IPv6
    for blocked in [
        "8.8.8.0/24",
        "1.1.1.1/32",
        "127.0.0.0/24",
        "169.254.169.254/32",
        "172.32.0.0/24",
        "224.0.0.0/24",
        "2001:db8::/64",
    ] {
        assert!(
            validate_discovery_cidr(blocked).is_err(),
            "expected SSRF block for {blocked}"
        );
    }
}

#[test]
fn wave_e_discover_api_rbac_csrf_readonly_demo_and_audit_logging() {
    use dell_multi_fan_controller::audit::AuditLogger;
    use dell_multi_fan_controller::auth::{AuthManager, Role};
    use dell_multi_fan_controller::web::{
        build_demo_fixture, route_request_full, HttpRequestMeta, WebContext,
    };
    use std::sync::{Arc, RwLock};

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("servers.json");
    let auth = Arc::new(AuthManager::with_options(
        dir.path(),
        true,
        1_000,
        Some("setup-tok-wave-e".to_string()),
        false,
        false,
    ));
    let now_ep = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let admin_tok = auth
        .setup_admin(Some("setup-tok-wave-e"), "AdminPass#2026!", false, now_ep)
        .unwrap();
    auth.create_user("ops-user", Role::Operator, "OpsPass#2026!", true)
        .unwrap();
    auth.create_user("view-user", Role::Viewer, "ViewPass#2026!", true)
        .unwrap();
    let (ops_tok, _) = auth
        .login_user("192.0.2.5", Some("ops-user"), "OpsPass#2026!", now_ep)
        .unwrap();
    let (view_tok, _) = auth
        .login_user("192.0.2.6", Some("view-user"), "ViewPass#2026!", now_ep)
        .unwrap();

    let audit = Arc::new(AuditLogger::in_memory());
    let (_ctrl, servers, tel_state) = build_demo_fixture();
    let mut ctx = WebContext::read_only(
        Arc::new(RwLock::new(tel_state)),
        Arc::new(servers),
        20,
        true, // demo_mode=true -> zero network I/O, still enforces RBAC because auth is Some!
    );
    ctx.auth = Some(Arc::clone(&auth));
    ctx.settings = Some(Arc::new(SettingsStore::new(cfg_path.clone(), true)));
    ctx.audit = Some(Arc::clone(&audit));

    let runner = MockIpmi::from_outputs(&[]);
    let body = r#"{"cidr":"192.0.2.0/24","insecure_tls":true}"#;

    // 1. Missing CSRF header -> 403
    let r_csrf = route_request_full(
        "POST",
        "/api/discover",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={admin_tok}")),
            peer_ip: Some("192.0.2.5"),
            ..HttpRequestMeta::default()
        },
        Some(body),
        &ctx,
        &runner,
    );
    assert_eq!(r_csrf.status_code, 403);

    // 2. Unauthenticated -> 401
    let r_unauth = route_request_full(
        "POST",
        "/api/discover",
        HttpRequestMeta {
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.5"),
            ..HttpRequestMeta::default()
        },
        Some(body),
        &ctx,
        &runner,
    );
    assert_eq!(r_unauth.status_code, 401);

    // 3. Operator -> 403 Forbidden
    let r_ops = route_request_full(
        "POST",
        "/api/discover",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={ops_tok}")),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.5"),
            ..HttpRequestMeta::default()
        },
        Some(body),
        &ctx,
        &runner,
    );
    assert_eq!(r_ops.status_code, 403);

    // 4. Viewer -> 403 Forbidden
    let r_view = route_request_full(
        "POST",
        "/api/discover",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={view_tok}")),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.6"),
            ..HttpRequestMeta::default()
        },
        Some(body),
        &ctx,
        &runner,
    );
    assert_eq!(r_view.status_code, 403);

    // 5. Admin with public IP CIDR -> 400 SSRF rejected + audit logged
    let r_ssrf = route_request_full(
        "POST",
        "/api/discover",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={admin_tok}")),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.5"),
            ..HttpRequestMeta::default()
        },
        Some(r#"{"cidr":"8.8.8.0/24"}"#),
        &ctx,
        &runner,
    );
    assert_eq!(r_ssrf.status_code, 400);

    // 6. Admin with valid RFC 5737 CIDR -> 200 OK with 3 synthetic hosts & zero network I/O + audit logged!
    let r_ok = route_request_full(
        "POST",
        "/api/discover",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={admin_tok}")),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.5"),
            ..HttpRequestMeta::default()
        },
        Some(body),
        &ctx,
        &runner,
    );
    assert_eq!(r_ok.status_code, 200);
    let parsed: serde_json::Value = serde_json::from_slice(&r_ok.body).unwrap();
    assert_eq!(parsed["ok"], serde_json::json!(true));
    assert_eq!(parsed["report"]["cidr"], serde_json::json!("192.0.2.0/24"));
    assert_eq!(parsed["report"]["demo_mode"], serde_json::json!(true));
    assert_eq!(parsed["report"]["discovered"].as_array().unwrap().len(), 3);

    // Verify audit log recorded discovery.scan with CIDR + discovered count
    let entries = audit.recent(20);
    assert!(
        entries.iter().any(|e| e.action == "discovery.scan"
            && e.result == "ok"
            && e.target == "192.0.2.0/24"
            && e.detail.contains("discovered 3 BMC(s)")),
        "expected discovery.scan audit entry, got: {entries:?}"
    );

    // 7. Read-only mount (non-demo, settings writable=false) -> 405 Method Not Allowed
    ctx.demo_mode = false;
    ctx.settings = Some(Arc::new(SettingsStore::new(cfg_path, false)));
    let r_ro = route_request_full(
        "POST",
        "/api/discover",
        HttpRequestMeta {
            cookie_header: Some(&format!("dmfc_session={admin_tok}")),
            csrf_header: Some("1"),
            peer_ip: Some("192.0.2.5"),
            ..HttpRequestMeta::default()
        },
        Some(body),
        &ctx,
        &runner,
    );
    assert_eq!(r_ro.status_code, 405);
}

#[test]
fn http_responses_send_same_origin_referrer_policy_and_zone_dto_includes_curve() {
    let resp = dell_multi_fan_controller::web::HttpResponse::html("<html>ok</html>");
    let wire = String::from_utf8(resp.to_http_bytes(false)).unwrap();
    assert!(
        wire.contains("Referrer-Policy: same-origin\r\n"),
        "expected same-origin Referrer-Policy header, got:\n{wire}"
    );
    assert!(!wire.contains("Referrer-Policy: no-referrer"));

    // Verify independent ZoneStatusDto exposes per-zone curve metadata for UI zone curve tabs.
    let mut srv = supermicro_test_server();
    srv.name = "sm-zone-curve-ui".to_string();
    srv.supermicro_zones = vec![0, 1];
    srv.fan_zones = vec![
        FanZoneConfig {
            fan_id: 0,
            name: Some("Drive Bays".to_string()),
            sensors: vec!["System Temp".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 25,
                },
                FanBand {
                    temp_gte_c: 40,
                    fan_pct: 55,
                },
            ],
            curve_interpolation: Some(CurveInterpolation::Linear),
            emergency_threshold_c: Some(58),
            fans: vec!["FAN2".to_string()],
            ..FanZoneConfig::default()
        },
        FanZoneConfig {
            fan_id: 1,
            name: Some("CPU".to_string()),
            sensors: vec!["CPU Temp".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 30,
                },
                FanBand {
                    temp_gte_c: 60,
                    fan_pct: 70,
                },
            ],
            fans: vec!["FAN5".to_string()],
            ..FanZoneConfig::default()
        },
    ];
    let sdr_temp = "\
CPU Temp         | 01h | ok  |  3.1 | 48 degrees C
System Temp      | 0Bh | ok  |  7.1 | 32 degrees C
";
    let sdr_fan = "\
FAN2             | 42h | ok  | 29.2 | 1200 RPM
FAN5             | 45h | ok  | 29.5 | 2200 RPM
";
    let mock = MockIpmi::from_outputs(&[sdr_temp, sdr_fan, " 00\n", " 00\n", "", "", ""]);
    let st0 = initial_state(&srv);
    let mut logger = DebugLogger::new(None);
    let (_st1, snap1) =
        control_server_full(&mock, &srv, &st0, 20, &mut logger, 1000.0, None, None, None).unwrap();
    assert_eq!(snap1.zones.len(), 2);
    assert_eq!(snap1.zones[0].fan_curve.len(), 2);
    assert_eq!(
        snap1.zones[0].curve_interpolation.as_deref(),
        Some("linear")
    );
    assert_eq!(snap1.zones[0].emergency_threshold_c, Some(58));
    assert_eq!(snap1.zones[1].fan_curve.len(), 2);
    assert_eq!(snap1.zones[1].curve_interpolation.as_deref(), Some("step"));
    assert_eq!(snap1.zones[1].emergency_threshold_c, None);
}

#[test]
fn supermicro_min_rpm_guard_never_deadlocks_in_bmc_auto_escalates_and_holds_dwell() {
    // Reproduces Issue #21 overnight deadlock config:
    // Supermicro X10SRA-F with force_static_mode=false (default), Zone 0 Drive Bays (min 500),
    // Zone 1 CPU FAN5 (min 2000, 0C->45%).
    let mut srv = supermicro_test_server();
    srv.name = "truenas-x10".to_string();
    srv.force_static_mode = false;
    srv.supermicro_zones = vec![0, 1];
    srv.emergency_threshold_c = 75;
    srv.failed_fan_boost_pct = 20;
    srv.min_step_hold_seconds = 180;
    srv.fan_zones = vec![
        FanZoneConfig {
            fan_id: 0,
            name: Some("Drive Bays".to_string()),
            sensors: vec!["System Temp".to_string()],
            fans: vec!["FAN2".into(), "FAN3".into(), "FAN4".into()],
            min_fan_rpm_guard: Some(500),
            stale_fan_pct: Some(50),
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 25,
                },
                FanBand {
                    temp_gte_c: 38,
                    fan_pct: 45,
                },
                FanBand {
                    temp_gte_c: 44,
                    fan_pct: 70,
                },
            ],
            ..FanZoneConfig::default()
        },
        FanZoneConfig {
            fan_id: 1,
            name: Some("CPU".to_string()),
            sensors: vec!["CPU Temp".to_string()],
            fans: vec!["FAN5".into()],
            min_fan_rpm_guard: Some(2000),
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 45,
                },
                FanBand {
                    temp_gte_c: 55,
                    fan_pct: 60,
                },
                FanBand {
                    temp_gte_c: 68,
                    fan_pct: 90,
                },
            ],
            ..FanZoneConfig::default()
        },
    ];

    let sdr_temp = "\
CPU Temp         | 01h | ok  |  3.1 | 45 degrees C
System Temp      | 0Bh | ok  |  7.1 | 28 degrees C
";
    let sdr_fan_low = "\
FAN2             | 42h | ok  | 29.2 | 3000 RPM
FAN3             | 43h | ok  | 29.3 | 3100 RPM
FAN4             | 44h | ok  | 29.4 | 2800 RPM
FAN5             | 45h | ok  | 29.5 | 1600 RPM
";
    let sdr_fan_ok = "\
FAN2             | 42h | ok  | 29.2 | 3000 RPM
FAN3             | 43h | ok  | 29.3 | 3100 RPM
FAN4             | 44h | ok  | 29.4 | 2800 RPM
FAN5             | 45h | ok  | 29.5 | 2600 RPM
";

    let mut logger = DebugLogger::new(None);
    let st0 = initial_state(&srv);

    // Tick 1 (cold start with BMC in Standard 0x00 mode and FAN5 idling at 1600 RPM, ok):
    // Must NOT deadlock in DellDynamic! Must enter static Full mode and boost ONLY Zone 1 (45+20=65%),
    // keeping Zone 0 isolated at 25% and preserving both zone DTOs.
    let mock1 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan_low, " 00\n", " 00\n", "", "", ""]);
    let (st1, snap1) = control_server_full(
        &mock1,
        &srv,
        &st0,
        20,
        &mut logger,
        1000.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st1.mode, ControlMode::Static);
    assert!(snap1.reason.contains("min-rpm-guard-boost"));
    assert_eq!(snap1.zones.len(), 2);
    assert_eq!(snap1.zones[0].fan_pct, 25); // Zone 0 untouched!
    assert_eq!(snap1.zones[1].fan_pct, 65); // Zone 1 boosted 45% -> 65%!
    assert_eq!(
        mock1.recorded_args(),
        vec![
            vec!["sdr", "type", "temperature"],
            vec!["sdr", "type", "fan"],
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x45", "0x00"],
            vec!["raw", "0x30", "0x45", "0x01", "0x01"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x19"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x41"],
        ]
    );

    // Verify TelemetryState warnings, Prometheus, and /api/status fleet counters emit NO false thermal emergency!
    let ctrl = ControllerConfig::default();
    let mut tele = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);
    tele.record_tick("truenas-x10", snap1, 1000.0);
    assert!(tele.servers[0]
        .warnings
        .iter()
        .any(|w| w.code == "min-rpm-guard" && w.level == "warn"));
    assert!(!tele.servers[0]
        .warnings
        .iter()
        .any(|w| w.code == "emergency-thermal"));
    let prom = tele.prometheus_metrics(1000.0);
    assert!(prom.contains("dmfc_server_emergency_active{server=\"truenas-x10\"} 0"));
    assert_eq!(tele.status_json(1000.0)["fleet"]["emergency_servers"], 0);

    // Tick 2 (t=1030, within 180s dwell, FAN5 recovered to 2600 RPM): holds 65% with ZERO redundant IPMI writes!
    let mock2 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan_ok]);
    let (st2, snap2) = control_server_full(
        &mock2,
        &srv,
        &st1,
        20,
        &mut logger,
        1030.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(mock2.recorded_args().len(), 2);
    assert!(snap2.reason.contains("min-rpm-guard-hold"));
    assert_eq!(snap2.zones[1].fan_pct, 65);

    // Tick 3 (t=1200, dwell elapsed, FAN5 healthy at 2600 RPM): steps cleanly back to 45% (0x2d).
    let mock3 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan_ok, " 01\n", "", ""]);
    let (st3, snap3) = control_server_full(
        &mock3,
        &srv,
        &st2,
        20,
        &mut logger,
        1200.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap3.zones[0].fan_pct, 25);
    assert_eq!(snap3.zones[1].fan_pct, 45);
    assert_eq!(
        mock3.recorded_args()[3..],
        vec![
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x00", "0x19"],
            vec!["raw", "0x30", "0x70", "0x66", "0x01", "0x01", "0x2d"],
        ]
    );

    // Tick 4 (t=1230, FAN5 dips to 1600 RPM again) -> boosts Zone 1 to 65% (0x41).
    let mock4 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan_low, " 01\n", "", ""]);
    let (st4, snap4) = control_server_full(
        &mock4,
        &srv,
        &st3,
        20,
        &mut logger,
        1230.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap4.zones[1].fan_pct, 65);

    // Tick 5 (t=1260, FAN5 STILL stuck at 1600 RPM even at 65% -> failing bearing) -> escalates to 85% (0x55)!
    let mock5 = MockIpmi::from_outputs(&[sdr_temp, sdr_fan_low, " 01\n", "", ""]);
    let (_st5, snap5) = control_server_full(
        &mock5,
        &srv,
        &st4,
        20,
        &mut logger,
        1260.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap5.zones[0].fan_pct, 25);
    assert_eq!(snap5.zones[1].fan_pct, 85);
}

#[test]
fn hardware_failed_fan_and_dell_auto_override_never_emit_false_thermal_emergency_and_preserve_zones(
) {
    let mut srv = supermicro_test_server();
    srv.name = "truenas-x10".to_string();
    srv.force_static_mode = false;
    srv.supermicro_zones = vec![0, 1];
    srv.emergency_threshold_c = 75;
    srv.emergency_release_delta_c = 4;
    srv.fan_zones = vec![
        FanZoneConfig {
            fan_id: 0,
            name: Some("Drive Bays".to_string()),
            sensors: vec!["System Temp".to_string()],
            fans: vec!["FAN2".into()],
            fan_curve: vec![FanBand {
                temp_gte_c: 0,
                fan_pct: 25,
            }],
            ..FanZoneConfig::default()
        },
        FanZoneConfig {
            fan_id: 1,
            name: Some("CPU".to_string()),
            sensors: vec!["CPU Temp".to_string()],
            fans: vec!["FAN5".into()],
            fan_curve: vec![FanBand {
                temp_gte_c: 0,
                fan_pct: 45,
            }],
            ..FanZoneConfig::default()
        },
    ];

    let sdr_cool =
        "CPU Temp | 01h | ok | 3.1 | 45 degrees C\nSystem Temp | 0Bh | ok | 7.1 | 28 degrees C\n";
    let sdr_hot =
        "CPU Temp | 01h | ok | 3.1 | 78 degrees C\nSystem Temp | 0Bh | ok | 7.1 | 28 degrees C\n";
    let sdr_warm =
        "CPU Temp | 01h | ok | 3.1 | 73 degrees C\nSystem Temp | 0Bh | ok | 7.1 | 28 degrees C\n";
    let sdr_fan_dead = "FAN2 | 42h | ok | 29.2 | 3000 RPM\nFAN5 | 45h | cr | 29.5 | 0 RPM\n";
    let sdr_fan_ok = "FAN2 | 42h | ok | 29.2 | 3000 RPM\nFAN5 | 45h | ok | 29.5 | 2400 RPM\n";

    let mut logger = DebugLogger::new(None);
    let ctrl = ControllerConfig::default();
    let mut tele = TelemetryState::new(&ctrl, std::slice::from_ref(&srv), 1000.0, false);
    let st0 = initial_state(&srv);

    // Tick 1: True hardware fan failure (0 RPM, cr) at 45C -> hands off to BMC auto (`failed-fan-emergency`),
    // preserves `snap.zones`, and NEVER emits a false thermal emergency warning!
    let mock1 = MockIpmi::from_outputs(&[sdr_cool, sdr_fan_dead, " 00\n", ""]);
    let (st1, snap1) = control_server_full(
        &mock1,
        &srv,
        &st0,
        20,
        &mut logger,
        1000.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st1.mode, ControlMode::DellDynamic);
    assert_eq!(snap1.reason, "failed-fan-emergency");
    assert_eq!(snap1.zones.len(), 2);
    tele.record_tick("truenas-x10", snap1, 1000.0);
    assert!(tele.servers[0].warnings.iter().any(
        |w| w.code == "failed-fan" && w.message.contains("handed off to BMC automatic control")
    ));
    assert!(!tele.servers[0]
        .warnings
        .iter()
        .any(|w| w.code == "emergency-thermal"));
    assert!(tele
        .prometheus_metrics(1000.0)
        .contains("dmfc_server_emergency_active{server=\"truenas-x10\"} 0"));
    assert_eq!(tele.status_json(1000.0)["fleet"]["emergency_servers"], 0);

    // Tick 2: Hardware fan still dead -> holds in `failed-fan-hold` (NOT `emergency-hold`), preserves zones,
    // still ZERO false thermal emergency!
    let mock2 = MockIpmi::from_outputs(&[sdr_cool, sdr_fan_dead]);
    let (st2, snap2) = control_server_full(
        &mock2,
        &srv,
        &st1,
        20,
        &mut logger,
        1030.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap2.reason, "failed-fan-hold");
    assert_eq!(snap2.zones.len(), 2);
    tele.record_tick("truenas-x10", snap2, 1030.0);
    assert!(!tele.servers[0]
        .warnings
        .iter()
        .any(|w| w.code == "emergency-thermal"));

    // Tick 3: Fan recovered -> exits DellDynamic cleanly back to static.
    let mock3 = MockIpmi::from_outputs(&[sdr_cool, sdr_fan_ok, " 00\n", "", "", ""]);
    let (st3, snap3) = control_server_full(
        &mock3,
        &srv,
        &st2,
        20,
        &mut logger,
        1060.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st3.mode, ControlMode::Static);
    assert_eq!(snap3.reason, "emergency-exit");
    assert_eq!(snap3.zones.len(), 2);

    // Tick 4: Temporary `Dell Auto` override preserves zones and emits ZERO thermal emergency!
    let overrides = OverrideStore::new();
    overrides.set("truenas-x10", OverrideMode::DellAuto, 300, 1090.0, "test");
    let mock4 = MockIpmi::from_outputs(&[sdr_cool, sdr_fan_ok, ""]);
    let (st4, snap4) = control_server_full(
        &mock4,
        &srv,
        &st3,
        20,
        &mut logger,
        1090.0,
        None,
        Some(&overrides),
        None,
    )
    .unwrap();
    assert_eq!(snap4.reason, "override-dell-auto");
    assert_eq!(snap4.zones.len(), 2);
    tele.record_tick("truenas-x10", snap4, 1090.0);
    assert!(!tele.servers[0]
        .warnings
        .iter()
        .any(|w| w.code == "emergency-thermal"));
    assert_eq!(tele.status_json(1090.0)["fleet"]["emergency_servers"], 0);

    // Tick 5-7: Genuine thermal emergency (78C -> 78C hold -> 73C await-recovery) preserves zones
    // on EVERY tick AND fires `emergency-thermal` + `dmfc_server_emergency_active=1`.
    overrides.clear("truenas-x10");
    let mock5 = MockIpmi::from_outputs(&[sdr_hot, sdr_fan_ok]);
    let (st5, snap5) = control_server_full(
        &mock5,
        &srv,
        &st4,
        20,
        &mut logger,
        1120.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap5.reason, "emergency-hold");
    assert_eq!(snap5.zones.len(), 2);
    tele.record_tick("truenas-x10", snap5, 1120.0);
    assert!(tele.servers[0]
        .warnings
        .iter()
        .any(|w| w.code == "emergency-thermal"));
    assert!(tele
        .prometheus_metrics(1120.0)
        .contains("dmfc_server_emergency_active{server=\"truenas-x10\"} 1"));

    let mock6 = MockIpmi::from_outputs(&[sdr_warm, sdr_fan_ok]);
    let (_st6, snap6) = control_server_full(
        &mock6,
        &srv,
        &st5,
        20,
        &mut logger,
        1150.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(snap6.reason, "await-recovery");
    assert_eq!(snap6.zones.len(), 2);
}

#[test]
fn reverse_proxy_csrf_origin_normalization_forwarded_host_and_secure_cookies() {
    use dell_multi_fan_controller::auth::{
        is_local_or_private_proxy_ip, verify_csrf_and_origin, verify_csrf_and_origin_with_proxy,
    };
    use dell_multi_fan_controller::config::ForwardAuthConfig;
    use dell_multi_fan_controller::web::WebAuthRuntimeConfig;

    // 1. Local/proxy peer classifier (loopback, link-local, Tailscale CGNAT, IPv6 ULA vs doc/public)
    assert!(is_local_or_private_proxy_ip("127.0.0.1"));
    assert!(is_local_or_private_proxy_ip("::1"));
    assert!(is_local_or_private_proxy_ip("::ffff:127.0.0.1"));
    assert!(is_local_or_private_proxy_ip("100.64.0.5"));
    assert!(is_local_or_private_proxy_ip("169.254.1.10"));
    assert!(is_local_or_private_proxy_ip("fc00::1"));
    assert!(is_local_or_private_proxy_ip("fe80::1"));
    assert!(!is_local_or_private_proxy_ip("192.0.2.10"));
    assert!(!is_local_or_private_proxy_ip("198.51.100.99"));
    assert!(!is_local_or_private_proxy_ip("not-an-ip"));

    // 2. Default-port normalization (Origin omits :443/:80 while some proxies keep it on Host)
    assert!(verify_csrf_and_origin(
        Some("1"),
        Some("https://fans.example.com"),
        Some("fans.example.com:443"),
    )
    .is_ok());
    assert!(verify_csrf_and_origin(
        Some("1"),
        Some("http://fans.example.com"),
        Some("fans.example.com:80"),
    )
    .is_ok());
    assert!(verify_csrf_and_origin(
        Some("1"),
        Some("https://[2001:db8::1]"),
        Some("[2001:db8::1]:443"),
    )
    .is_ok());
    // Scheme/port mismatch must still be rejected
    assert!(verify_csrf_and_origin(
        Some("1"),
        Some("http://fans.example.com"),
        Some("fans.example.com:443"),
    )
    .is_err());
    // Trusted X-Forwarded-Host fallback when proxy rewrites Host to upstream container name
    assert!(verify_csrf_and_origin_with_proxy(
        Some("1"),
        Some("https://fans.example.com"),
        Some("dmfc:8080"),
        Some("fans.example.com, internal.example.com"),
    )
    .is_ok());
    assert!(verify_csrf_and_origin_with_proxy(
        Some("1"),
        Some("https://evil.example"),
        Some("dmfc:8080"),
        Some("fans.example.com"),
    )
    .is_err());

    // 3. End-to-end router check: login + logout behind trusted HTTPS reverse proxy vs untrusted peer
    let tmp = TempDir::new().unwrap();
    let auth = Arc::new(AuthManager::with_options(
        tmp.path(),
        true,
        1_000,
        Some("setup-tok-proxy".to_string()),
        false,
        false,
    ));
    auth.setup_admin(Some("setup-tok-proxy"), "SuperSecret123!", false, 1000.0)
        .unwrap();

    let (_cfg, servers, tele) = build_demo_fixture();
    let mut ctx = WebContext::read_only(Arc::new(RwLock::new(tele)), Arc::new(servers), 10, false);
    ctx.auth = Some(Arc::clone(&auth));
    let runner = MockIpmi::from_outputs(&[]);
    let login_body = r#"{"username":"admin","password":"SuperSecret123!"}"#;

    // 3a. Trusted local reverse proxy (127.0.0.1) rewriting Host to dmfc:8080 + X-Forwarded-Host + X-Forwarded-Proto: https
    let proxy_headers = vec![
        (
            "X-Forwarded-Host".to_string(),
            "fans.example.com".to_string(),
        ),
        ("X-Forwarded-Proto".to_string(), "https".to_string()),
    ];
    let resp_https = route_request_full(
        "POST",
        "/api/auth/login",
        HttpRequestMeta {
            csrf_header: Some("1"),
            origin_header: Some("https://fans.example.com"),
            host_header: Some("dmfc:8080"),
            peer_ip: Some("127.0.0.1"),
            extra_headers: &proxy_headers,
            ..HttpRequestMeta::default()
        },
        Some(login_body),
        &ctx,
        &runner,
    );
    assert_eq!(resp_https.status_code, 200);
    let set_cookie_https = resp_https
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(
        set_cookie_https.contains("; Secure"),
        "Expected Secure flag behind HTTPS proxy, got: {set_cookie_https}"
    );

    // 3b. Plain HTTP request (no X-Forwarded-Proto) omits `; Secure` so direct LAN HTTP continues to work
    let resp_http = route_request_full(
        "POST",
        "/api/auth/login",
        HttpRequestMeta {
            csrf_header: Some("1"),
            origin_header: Some("http://127.0.0.1:8080"),
            host_header: Some("127.0.0.1:8080"),
            peer_ip: Some("127.0.0.1"),
            ..HttpRequestMeta::default()
        },
        Some(login_body),
        &ctx,
        &runner,
    );
    assert_eq!(resp_http.status_code, 200);
    let set_cookie_http = resp_http
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(
        !set_cookie_http.contains("; Secure"),
        "Plain HTTP login must not set Secure cookie: {set_cookie_http}"
    );

    // 3c. Logout behind RFC 7239 `Forwarded: proto=https;host="fans.example.com"` also sets `; Secure`
    let rfc7239_headers = vec![(
        "Forwarded".to_string(),
        "for=198.51.100.5;proto=https;host=\"fans.example.com\"".to_string(),
    )];
    let resp_logout = route_request_full(
        "POST",
        "/api/auth/logout",
        HttpRequestMeta {
            csrf_header: Some("1"),
            origin_header: Some("https://fans.example.com"),
            host_header: Some("dmfc:8080"),
            peer_ip: Some("::1"),
            extra_headers: &rfc7239_headers,
            ..HttpRequestMeta::default()
        },
        None,
        &ctx,
        &runner,
    );
    assert_eq!(resp_logout.status_code, 200);
    let clear_cookie = resp_logout
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(clear_cookie.contains("Max-Age=0"));
    assert!(clear_cookie.contains("; Secure"));

    // 3d. Untrusted public peer (198.51.100.99) spoofing X-Forwarded-Host must be REJECTED (403)
    let resp_spoof = route_request_full(
        "POST",
        "/api/auth/login",
        HttpRequestMeta {
            csrf_header: Some("1"),
            origin_header: Some("https://fans.example.com"),
            host_header: Some("dmfc:8080"),
            peer_ip: Some("198.51.100.99"),
            extra_headers: &proxy_headers,
            ..HttpRequestMeta::default()
        },
        Some(login_body),
        &ctx,
        &runner,
    );
    assert_eq!(resp_spoof.status_code, 403);

    // 3e. When forward_auth is enabled with explicit trusted_proxy_cidrs, ONLY matching CIDRs are trusted
    *ctx.web_auth_config.write().unwrap() = WebAuthRuntimeConfig::from_parts(
        false,
        true,
        Some(ForwardAuthConfig {
            enabled: true,
            trusted_proxy_cidrs: vec!["192.0.2.10/32".to_string()],
            ..ForwardAuthConfig::default()
        }),
    );
    let resp_cidr_ok = route_request_full(
        "POST",
        "/api/auth/login",
        HttpRequestMeta {
            csrf_header: Some("1"),
            origin_header: Some("https://fans.example.com"),
            host_header: Some("dmfc:8080"),
            peer_ip: Some("192.0.2.10"),
            extra_headers: &proxy_headers,
            ..HttpRequestMeta::default()
        },
        Some(login_body),
        &ctx,
        &runner,
    );
    assert_eq!(resp_cidr_ok.status_code, 200);
    let resp_cidr_denied = route_request_full(
        "POST",
        "/api/auth/login",
        HttpRequestMeta {
            csrf_header: Some("1"),
            origin_header: Some("https://fans.example.com"),
            host_header: Some("dmfc:8080"),
            peer_ip: Some("127.0.0.1"),
            extra_headers: &proxy_headers,
            ..HttpRequestMeta::default()
        },
        Some(login_body),
        &ctx,
        &runner,
    );
    assert_eq!(resp_cidr_denied.status_code, 403);
}

#[test]
fn chunked_http_body_decoder_and_live_tcp_proxy_requests() {
    use dell_multi_fan_controller::web::{decode_chunked_body, ChunkDecodeError};

    // 1. Unit tests for RFC 9112 chunked decoder
    assert_eq!(
        decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 1024),
        Ok(Some(b"hello".to_vec()))
    );
    assert_eq!(
        decode_chunked_body(
            b"4;ext=1\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\nX-Trailer: ok\r\n\r\n",
            1024
        ),
        Ok(Some(b"{\"a\":1}".to_vec()))
    );
    assert_eq!(decode_chunked_body(b"5\r\nhel", 1024), Ok(None));
    assert_eq!(
        decode_chunked_body(b"0\r\n\r\n", 1024),
        Ok(Some(Vec::new()))
    );
    assert_eq!(
        decode_chunked_body(b"6\r\n123456\r\n0\r\n\r\n", 4),
        Err(ChunkDecodeError::TooLarge)
    );
    assert_eq!(
        decode_chunked_body(b"zz\r\nhello\r\n0\r\n\r\n", 1024),
        Err(ChunkDecodeError::Malformed)
    );
    assert_eq!(
        decode_chunked_body(b"5\r\nhelloXX0\r\n\r\n", 1024),
        Err(ChunkDecodeError::Malformed)
    );

    // 2. Live TCP round-trips via spawn_web_server
    let (_cfg, servers, tele) = build_demo_fixture();
    let overrides = OverrideStore::default();
    let mut ctx = WebContext::read_only(Arc::new(RwLock::new(tele)), Arc::new(servers), 10, false);
    ctx.override_store = Some(overrides.clone());
    ctx.control_token = Some(SecretString::new("proxy-test-token"));
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_web_server("127.0.0.1:0", Arc::new(ctx), Arc::clone(&stop)).unwrap();

    // 2a. Chunked POST /api/override with Expect: 100-continue + rewritten Host + X-Forwarded-Host
    let mut s1 = TcpStream::connect(&addr).unwrap();
    s1.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let payload = r#"{"server":"compute-1u-01","profile":"fixed:55","ttl_seconds":120}"#;
    let part1 = &payload[..25];
    let part2 = &payload[25..];
    let req_head = "POST /api/override HTTP/1.1\r\n\
         Host: dmfc:8080\r\n\
         X-Forwarded-Host: fans.example.com\r\n\
         Origin: https://fans.example.com\r\n\
         Authorization: Bearer proxy-test-token\r\n\
         X-DMFC-CSRF: 1\r\n\
         Expect: 100-continue\r\n\
         Transfer-Encoding: chunked\r\n\r\n";
    s1.write_all(req_head.as_bytes()).unwrap();
    s1.flush().unwrap();

    let mut continue_buf = [0u8; 64];
    let n_cont = s1.read(&mut continue_buf).unwrap();
    let cont_str = String::from_utf8_lossy(&continue_buf[..n_cont]);
    assert!(
        cont_str.starts_with("HTTP/1.1 100 Continue"),
        "Expected 100 Continue, got: {cont_str}"
    );

    let chunk1 = format!("{:x}\r\n{}\r\n", part1.len(), part1);
    let chunk2 = format!("{:x}\r\n{}\r\n0\r\n\r\n", part2.len(), part2);
    std::thread::sleep(std::time::Duration::from_millis(15));
    s1.write_all(chunk1.as_bytes()).unwrap();
    s1.flush().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(15));
    s1.write_all(chunk2.as_bytes()).unwrap();
    s1.flush().unwrap();

    let mut resp1 = String::new();
    s1.read_to_string(&mut resp1).unwrap();
    assert!(
        resp1.starts_with("HTTP/1.1 200 OK"),
        "Expected 200 OK for chunked override, got: {resp1}"
    );
    assert!(overrides.get_active("compute-1u-01", 1000.0).is_some());

    // 2b. Large SSO cookie/JWT header (~10 KB, previously truncated at 8 KB) succeeds under 16 KB cap
    let mut s2 = TcpStream::connect(&addr).unwrap();
    let big_cookie = "a".repeat(10_000);
    let req2 = format!(
        "GET /healthz HTTP/1.1\r\nHost: fans.example.com\r\nCookie: sso={big_cookie}\r\n\r\n"
    );
    s2.write_all(req2.as_bytes()).unwrap();
    s2.flush().unwrap();
    let mut resp2 = String::new();
    s2.read_to_string(&mut resp2).unwrap();
    assert!(
        resp2.starts_with("HTTP/1.1 200 OK"),
        "Expected 200 OK for 10 KB header, got: {resp2}"
    );

    // 2c. Oversized header (> 16 KB) cleanly returns 431 Request Header Fields Too Large
    let mut s3 = TcpStream::connect(&addr).unwrap();
    let huge_cookie = "b".repeat(17_000);
    let req3 = format!(
        "GET /healthz HTTP/1.1\r\nHost: fans.example.com\r\nCookie: sso={huge_cookie}\r\n\r\n"
    );
    let _ = s3.write_all(req3.as_bytes());
    let _ = s3.flush();
    let mut resp3 = String::new();
    let _ = s3.read_to_string(&mut resp3);
    assert!(
        resp3.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
        "Expected 431 for >16 KB headers, got: {resp3}"
    );

    // 2d. Malformed chunked body returns 400 Bad Request
    let mut s4 = TcpStream::connect(&addr).unwrap();
    let req4 = "POST /api/override HTTP/1.1\r\n\
        Host: 127.0.0.1:8080\r\n\
        Authorization: Bearer proxy-test-token\r\n\
        X-DMFC-CSRF: 1\r\n\
        Transfer-Encoding: chunked\r\n\r\n\
        NOTHEX\r\nhello\r\n0\r\n\r\n";
    s4.write_all(req4.as_bytes()).unwrap();
    s4.flush().unwrap();
    let mut resp4 = String::new();
    s4.read_to_string(&mut resp4).unwrap();
    assert!(
        resp4.starts_with("HTTP/1.1 400 Bad Request"),
        "Expected 400 Bad Request for malformed chunked body, got: {resp4}"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}
