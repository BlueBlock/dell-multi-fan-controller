use dell_multi_fan_controller::advisor::{
    compute_curve_advice, compute_thermal_health_hints, estimate_cooling_gain_c_per_pct,
    to_fan_bands, ThermalHealthSample, ThermalSample,
};
use dell_multi_fan_controller::config::{
    load_config_metadata_only, load_config_with_env, parse_raw_sequences, ControlStrategy,
    ControllerConfig, DebugLogMode, FanBand, HaConfig, HaRole, MqttConfig, PidConfig, SecretString,
    ServerConfig, WebhookConfig, WebhookFormat,
};
use dell_multi_fan_controller::controller::{
    apply_inlet_boost, apply_shutdown_safety, apply_shutdown_safety_parallel,
    apply_shutdown_safety_with_states, build_hunting_suggestion, compute_pid_fan_pct,
    control_server, control_server_with_snapshot, effective_damping, effective_predictive_temp,
    initial_state, mark_state_for_reinit, maybe_change_band, rotated_log_path, update_temp_slope,
    ControlMode, DebugLogger, ServerState,
};
use dell_multi_fan_controller::ha::{
    parse_http_url, probe_primary_healthz, HaCoordinator, HaTransition,
};
use dell_multi_fan_controller::ipmi::{
    build_ipmitool_args, is_raw_fan_control_rejected, parse_fan_rpms, parse_temperature_sensors,
    parse_temperatures, IpmiRunner,
};
use dell_multi_fan_controller::mqtt::{
    build_connect_packet, build_fan_discovery_message, build_server_discovery_messages,
    encode_remaining_length, parse_connack, server_state_topic, slugify, spawn_mqtt_publisher,
};
use dell_multi_fan_controller::probe::{
    assess_manual_fan_support, parse_pcie_response_status, run_probe, sanitize_command_error,
    scrub_text,
};
use dell_multi_fan_controller::summary::summarize_log_path;
use dell_multi_fan_controller::telemetry::TelemetryState;
use dell_multi_fan_controller::web::{
    build_demo_fixture, route_request, spawn_web_server, WebContext,
};
use dell_multi_fan_controller::webhooks::{post_webhook, spawn_webhook_dispatcher, AlertEvent};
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
}

impl MockIpmi {
    fn from_outputs(outputs: &[&str]) -> Self {
        Self {
            responses: Mutex::new(outputs.iter().map(|s| Ok((*s).to_string())).collect()),
            calls: Mutex::new(Vec::new()),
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
        pre_static_raw_commands: Vec::new(),
        pre_static_raw_required: false,
        force_static_mode: true,
        shutdown_fan_pct: Some(25),
        max_fan_rpm_guard: Some(9000),
        command_timeout_seconds: None,
        max_step_down_bands: None,
        auto_damp_hunting: true,
        predictive_lead_seconds: 0,
        inlet_temp_boost_threshold_c: None,
        inlet_fan_offset_pct: 5,
        control_strategy: ControlStrategy::Curve,
        pid: None,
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
    assert_eq!(servers.len(), 4);
    assert!(servers[0].enabled);
    assert!(!servers[0].monitor_only);
    assert!(!servers[1].enabled);
    assert!(!servers[2].enabled);
    assert!(!servers[3].enabled);
    assert!(servers[3].monitor_only);
    assert!(servers[3].fan_curve.is_empty());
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
    let mock = MockIpmi::from_outputs(&[POWERED_OFF_TEMP_SDR, ""]);
    let mut logger = DebugLogger::new(None);

    let new_state = control_server(&mock, &srv, &state, 20, &mut logger, 1000.0).unwrap();

    assert_eq!(new_state, state);
    assert_eq!(mock.recorded_args().len(), 2);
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
    assert_eq!(servers.len(), 4);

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
        loop_interval_seconds: 30,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        debug_log_path: None,
        debug_log_max_mb: 10,
        debug_log_max_files: 3,
        debug_log_mode: DebugLogMode::All,
        web_ui_enabled: true,
        web_ui_bind: "127.0.0.1:0".to_string(),
        config_watch_seconds: 0,
        mqtt: None,
        ha: HaConfig::default(),
        webhooks: Vec::new(),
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

    let ctx = WebContext {
        telemetry: Arc::new(RwLock::new(telemetry)),
        servers: Arc::new(vec![srv]),
        default_timeout_seconds: 20,
        demo_mode: false,
    };
    let noop_runner = MockIpmi::from_outputs(&[]);

    // Root HTML serves dark-mode-by-default UI with light mode toggle & GitHub modal
    let root = route_request("GET", "/", &ctx, &noop_runner);
    assert_eq!(root.status_code, 200);
    let html = String::from_utf8(root.body).unwrap();
    assert!(html.contains("data-theme=\"dark\""));
    assert!(html.contains("id=\"btn-animations\""));
    assert!(html.contains("dmfc-animations"));
    assert!(html.contains("Light Mode"));
    assert!(html.contains("Contribute Report"));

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

    let ctx = WebContext {
        telemetry: Arc::new(RwLock::new(telemetry)),
        servers: Arc::new(vec![srv]),
        default_timeout_seconds: 20,
        demo_mode: false,
    };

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
    let ctx = Arc::new(WebContext {
        telemetry: Arc::new(RwLock::new(state)),
        servers: Arc::new(servers),
        default_timeout_seconds: 20,
        demo_mode: true,
    });
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_web_server("127.0.0.1:0", ctx, Arc::clone(&stop)).unwrap();

    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();

    assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(raw.contains("X-Frame-Options: DENY"));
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

    let ctx = WebContext {
        telemetry: Arc::new(RwLock::new(state)),
        servers: Arc::new(vec![srv]),
        default_timeout_seconds: 20,
        demo_mode: false,
    };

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
    let ctx = WebContext {
        telemetry: Arc::new(RwLock::new(stale_state)),
        servers: Arc::new(vec![srv]),
        default_timeout_seconds: 20,
        demo_mode: false,
    };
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
    let mock_off = MockIpmi::from_outputs(&[POWERED_OFF_TEMP_SDR, ""]);
    let (after_skip, snap_skip) =
        control_server_with_snapshot(&mock_off, &srv, &active_state, 20, &mut logger, 1030.0)
            .unwrap();
    assert_eq!(snap_skip.mode, "skip");
    assert!(
        !after_skip.initialized,
        "skip must clear initialized so post-reboot return re-asserts static mode immediately"
    );
    assert_eq!(after_skip.fan_pct, 15);
    assert_eq!(mock_off.recorded_args().len(), 2); // No IPMI writes while off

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
    };

    let msgs = build_server_discovery_messages(&mqtt_cfg, "compute-1u-01");
    assert_eq!(msgs.len(), 10);

    for (topic, body) in &msgs {
        assert!(topic.starts_with("homeassistant/"));
        assert!(topic.ends_with("/config"));
        let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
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
    assert_eq!(fan_json["unit_of_measurement"], "RPM");
    assert!(fan_json["value_template"]
        .as_str()
        .unwrap()
        .contains("value_json.fans.fan1a"));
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
    let ctx = WebContext {
        telemetry: Arc::new(RwLock::new(telemetry)),
        servers: Arc::new(vec![srv]),
        default_timeout_seconds: 20,
        demo_mode: false,
    };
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

    let gain = estimate_cooling_gain_c_per_pct(&samples).expect("expected cooling gain estimate");
    assert!(gain > 0.2 && gain < 1.5, "unexpected gain: {gain}");

    let advice = compute_curve_advice(&srv, &samples).expect("expected curve advice");
    assert_eq!(advice.suggested_curve.len(), 5);
    assert_eq!(advice.suggested_curve[0].temp_gte_c, 0);
    // Must never lower the user's configured floor (10%)
    assert_eq!(advice.suggested_curve[0].fan_pct, 10);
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
        loop_interval_seconds: 30,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        debug_log_path: None,
        debug_log_max_mb: 10,
        debug_log_max_files: 3,
        debug_log_mode: DebugLogMode::All,
        web_ui_enabled: true,
        web_ui_bind: "127.0.0.1:8080".to_string(),
        config_watch_seconds: 0,
        mqtt: None,
        ha: HaConfig::default(),
        webhooks: Vec::new(),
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
        loop_interval_seconds: 30,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        debug_log_path: None,
        debug_log_max_mb: 10,
        debug_log_max_files: 3,
        debug_log_mode: DebugLogMode::All,
        web_ui_enabled: true,
        web_ui_bind: "127.0.0.1:8080".to_string(),
        config_watch_seconds: 0,
        mqtt: None,
        ha: HaConfig::default(),
        webhooks: Vec::new(),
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
    assert_eq!(snap3.band_floor_c, 0);

    // Strictly read-only: only sdr reads, zero `raw` commands
    let calls = mock.recorded_args();
    assert_eq!(calls.len(), 6);
    assert!(calls.iter().all(|c| c[0] == "sdr"));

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
        loop_interval_seconds: 30,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        debug_log_path: None,
        debug_log_max_mb: 10,
        debug_log_max_files: 3,
        debug_log_mode: DebugLogMode::All,
        web_ui_enabled: true,
        web_ui_bind: "127.0.0.1:8080".to_string(),
        config_watch_seconds: 0,
        mqtt: None,
        ha: HaConfig::default(),
        webhooks: Vec::new(),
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
