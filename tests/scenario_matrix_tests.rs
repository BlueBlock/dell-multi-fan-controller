//! Multi-tick end-to-end state-machine and universal invariant test matrix.
//!
//! Exercises realistic multi-tick lifecycles (cold start, steady state, hysteresis/dwell,
//! transient low-RPM dips, real 0-RPM hardware failures, IPMI outages, timed overrides,
//! thermal emergencies + recovery, simulated container restarts, and graceful shutdown)
//! across Dell, Supermicro, and Generic IPMI archetypes while asserting universal safety,
//! telemetry, Prometheus, MQTT, and vendor-neutrality invariants on EVERY tick.

use dell_multi_fan_controller::config::{
    BmcVendor, ControlStrategy, ControllerConfig, CurveInterpolation, ExternalSensorConfig,
    ExternalSensorFormat, ExternalSensorSource, FanBand, FanZoneConfig, MqttConfig, PidConfig,
    SecretString, ServerConfig,
};
use dell_multi_fan_controller::controller::{
    apply_shutdown_safety_with_states, control_server_full, initial_state, ControlMode, DebugLogger,
};
use dell_multi_fan_controller::external::ExternalTempStore;
use dell_multi_fan_controller::ipmi::IpmiRunner;
use dell_multi_fan_controller::mqtt::build_server_discovery_messages_for_vendor;
use dell_multi_fan_controller::schedule::{OverrideMode, OverrideStore};
use dell_multi_fan_controller::telemetry::{
    is_thermal_emergency_state, HostTickSnapshot, TelemetryState,
};
use std::collections::HashMap;
use std::sync::Mutex;

/// Stateful Supermicro BMC simulator that mirrors real X10/X11 behavior:
/// tracks current BMC fan mode (`0x00 Standard`, `0x01 Full`, `0x04 Heavy IO`) and per-zone PWM,
/// and intentionally drops `FAN5` below `2000 RPM` whenever the BMC is left in `Standard` mode.
struct StatefulSupermicroBmc {
    mode: Mutex<u8>,
    zone_duty: Mutex<HashMap<u8, u8>>,
    cpu_temp_c: Mutex<i32>,
    sys_temp_c: Mutex<i32>,
    /// Optional forced override for FAN5 `(rpm, status)` to simulate low-RPM dips or 0-RPM faults.
    fan5_override: Mutex<Option<(u32, &'static str)>>,
    ipmi_unreachable: Mutex<bool>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl StatefulSupermicroBmc {
    fn new(initial_mode: u8) -> Self {
        let mut duties = HashMap::new();
        duties.insert(0, 25);
        duties.insert(1, 45);
        Self {
            mode: Mutex::new(initial_mode),
            zone_duty: Mutex::new(duties),
            cpu_temp_c: Mutex::new(45),
            sys_temp_c: Mutex::new(28),
            fan5_override: Mutex::new(None),
            ipmi_unreachable: Mutex::new(false),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn current_mode(&self) -> u8 {
        *self.mode.lock().unwrap()
    }

    fn zone_duty(&self, zone: u8) -> u8 {
        *self.zone_duty.lock().unwrap().get(&zone).unwrap_or(&0)
    }

    fn set_temps(&self, cpu_c: i32, sys_c: i32) {
        *self.cpu_temp_c.lock().unwrap() = cpu_c;
        *self.sys_temp_c.lock().unwrap() = sys_c;
    }

    fn set_fan5_override(&self, ov: Option<(u32, &'static str)>) {
        *self.fan5_override.lock().unwrap() = ov;
    }

    fn set_unreachable(&self, down: bool) {
        *self.ipmi_unreachable.lock().unwrap() = down;
    }
}

impl IpmiRunner for StatefulSupermicroBmc {
    fn run(
        &self,
        _server: &ServerConfig,
        args: &[&str],
        _timeout_seconds: u64,
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .push(args.iter().map(|s| (*s).to_string()).collect());
        if *self.ipmi_unreachable.lock().unwrap() {
            return Err("Error: Unable to establish IPMI v2 / RMCP+ session".to_string());
        }

        // Temperature SDR
        if args == ["sdr", "type", "temperature"] {
            let cpu = *self.cpu_temp_c.lock().unwrap();
            let sys = *self.sys_temp_c.lock().unwrap();
            return Ok(format!(
                "CPU Temp         | 01h | ok  |  3.1 | {cpu} degrees C\n\
                 System Temp      | 11h | ok  |  7.1 | {sys} degrees C\n\
                 PCH Temp         | 0Ah | ok  |  7.1 | 48 degrees C\n"
            ));
        }

        // Fan SDR (mirrors real X10SRA-F where Standard mode slows FAN5 to 1600 RPM!)
        if args == ["sdr", "type", "fan"] {
            let mode = *self.mode.lock().unwrap();
            let z0_pct = self.zone_duty(0);
            let z1_pct = self.zone_duty(1);
            let z0_rpm = if mode == 0x01 {
                700 + u32::from(z0_pct) * 20
            } else if mode == 0x04 {
                1800
            } else {
                1100
            };
            let (fan5_rpm, fan5_st) = if let Some(ov) = *self.fan5_override.lock().unwrap() {
                ov
            } else if mode == 0x00 {
                // Classic X10 Standard auto mode drops FAN5 to 1600 RPM at cool temps!
                (1600, "ok")
            } else if mode == 0x04 {
                (2800, "ok")
            } else {
                (1200 + u32::from(z1_pct) * 25, "ok")
            };
            return Ok(format!(
                "FAN1             | 41h | ns  | 29.1 | No Reading\n\
                 FAN2             | 42h | ok  | 29.2 | {z0_rpm} RPM\n\
                 FAN3             | 43h | ok  | 29.3 | {z0_rpm} RPM\n\
                 FAN4             | 44h | ok  | 29.4 | {z0_rpm} RPM\n\
                 FAN5             | 45h | {fan5_st} | 29.5 | {fan5_rpm} RPM\n"
            ));
        }

        // Supermicro raw fan mode get: raw 0x30 0x45 0x00
        if args == ["raw", "0x30", "0x45", "0x00"] {
            let mode = *self.mode.lock().unwrap();
            return Ok(format!(" {mode:02x}\n"));
        }

        // Supermicro raw fan mode set: raw 0x30 0x45 0x01 <mode>
        if args.len() == 5
            && args[0] == "raw"
            && args[1] == "0x30"
            && args[2] == "0x45"
            && args[3] == "0x01"
        {
            let parsed = u8::from_str_radix(args[4].trim_start_matches("0x"), 16).unwrap_or(0);
            *self.mode.lock().unwrap() = parsed;
            return Ok(String::new());
        }

        // Supermicro raw zone duty set: raw 0x30 0x70 0x66 0x01 <zone> <hex_duty>
        if args.len() == 7
            && args[0] == "raw"
            && args[1] == "0x30"
            && args[2] == "0x70"
            && args[3] == "0x66"
            && args[4] == "0x01"
        {
            let zone = u8::from_str_radix(args[5].trim_start_matches("0x"), 16).unwrap_or(0);
            let duty = u8::from_str_radix(args[6].trim_start_matches("0x"), 16).unwrap_or(0);
            self.zone_duty.lock().unwrap().insert(zone, duty);
            return Ok(String::new());
        }

        Ok(String::new())
    }
}

/// Generic scriptable mock BMC for Dell / Generic / monitor-only scenarios.
struct DynamicMockBmc {
    temp_sdr: Mutex<String>,
    fan_sdr: Mutex<String>,
    unreachable: Mutex<bool>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl DynamicMockBmc {
    fn new(temp_sdr: &str, fan_sdr: &str) -> Self {
        Self {
            temp_sdr: Mutex::new(temp_sdr.to_string()),
            fan_sdr: Mutex::new(fan_sdr.to_string()),
            unreachable: Mutex::new(false),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn set_sdrs(&self, temp_sdr: &str, fan_sdr: &str) {
        *self.temp_sdr.lock().unwrap() = temp_sdr.to_string();
        *self.fan_sdr.lock().unwrap() = fan_sdr.to_string();
    }

    fn set_unreachable(&self, down: bool) {
        *self.unreachable.lock().unwrap() = down;
    }

    fn raw_write_calls(&self) -> Vec<Vec<String>> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|args| args.first().map(String::as_str) == Some("raw"))
            .cloned()
            .collect()
    }
}

impl IpmiRunner for DynamicMockBmc {
    fn run(
        &self,
        _server: &ServerConfig,
        args: &[&str],
        _timeout_seconds: u64,
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .push(args.iter().map(|s| (*s).to_string()).collect());
        if *self.unreachable.lock().unwrap() {
            return Err("Error: Unable to establish IPMI v2 / RMCP+ session".to_string());
        }
        if args == ["sdr", "type", "temperature"] {
            return Ok(self.temp_sdr.lock().unwrap().clone());
        }
        if args == ["sdr", "type", "fan"] {
            return Ok(self.fan_sdr.lock().unwrap().clone());
        }
        if args == ["raw", "0x30", "0x45", "0x00"] {
            return Ok(" 00\n".to_string());
        }
        Ok(String::new())
    }
}

/// Universal per-tick safety, telemetry, Prometheus, and vendor-neutrality invariant checker.
fn assert_tick_invariants(
    label: &str,
    srv: &ServerConfig,
    snap: &HostTickSnapshot,
    tele: &mut TelemetryState,
    now_epoch: f64,
    expected_zone_count: usize,
    expect_thermal_emergency: bool,
) {
    // 1. Multi-zone hosts never drop zone DTOs outside transient IPMI errors / skip states.
    if expected_zone_count > 0 && snap.mode != "error" && snap.mode != "skip" {
        assert_eq!(
            snap.zones.len(),
            expected_zone_count,
            "[{label}] zone DTOs lost in mode={} reason={}",
            snap.mode,
            snap.reason
        );
    }

    // 2. Record tick and cross-check every single telemetry projection (warnings, /api/status, Prometheus, helper).
    tele.record_tick(&srv.name, snap.clone(), now_epoch);
    let host = tele
        .servers
        .iter()
        .find(|s| s.name == srv.name)
        .expect("server present in telemetry");

    let helper_emerg = is_thermal_emergency_state(
        &host.mode,
        &host.reason,
        host.cpu_temp_c,
        host.emergency_threshold_c,
    );
    let has_emerg_warning = host.warnings.iter().any(|w| w.code == "emergency-thermal");
    let prom = tele.prometheus_metrics(now_epoch);
    let prom_emerg_1 = prom.contains(&format!(
        "dmfc_server_emergency_active{{server=\"{}\"}} 1",
        srv.name
    ));
    let status_emerg = tele.status_json(now_epoch)["fleet"]["emergency_servers"]
        .as_u64()
        .unwrap_or(99);

    assert_eq!(
        helper_emerg, expect_thermal_emergency,
        "[{label}] is_thermal_emergency_state mismatch (mode={} reason={} cpu={:?} thresh={})",
        host.mode, host.reason, host.cpu_temp_c, host.emergency_threshold_c
    );
    assert_eq!(
        has_emerg_warning, expect_thermal_emergency,
        "[{label}] emergency-thermal warning mismatch; warnings={:?}",
        host.warnings
    );
    assert_eq!(
        prom_emerg_1, expect_thermal_emergency,
        "[{label}] Prometheus dmfc_server_emergency_active mismatch"
    );
    assert_eq!(
        status_emerg > 0,
        expect_thermal_emergency,
        "[{label}] /api/status fleet.emergency_servers mismatch ({status_emerg})"
    );

    // 3. Failed-fan BMC-auto handoff never falsely claims remaining fans were boosted.
    if host.mode == "dell-dynamic" {
        for w in &host.warnings {
            if w.code == "failed-fan" {
                assert!(
                    !w.message.contains("boosted"),
                    "[{label}] failed-fan warning falsely claimed boost during BMC auto: {}",
                    w.message
                );
            }
        }
    }

    // 4. Non-Dell hosts never leak "iDRAC" or "Dell" wording in warnings.
    if srv.bmc_vendor != BmcVendor::Dell {
        for w in &host.warnings {
            let lower = w.message.to_ascii_lowercase();
            assert!(
                !lower.contains("idrac") && !lower.contains("dell"),
                "[{label}] non-Dell host leaked Dell/iDRAC copy in warning: {}",
                w.message
            );
        }
    }
}

fn supermicro_independent_two_zone_server(auto_mode: Option<u8>) -> ServerConfig {
    ServerConfig {
        name: "x10-storage".to_string(),
        idrac_host: "192.0.2.21".to_string(),
        idrac_username: "ADMIN".to_string(),
        idrac_password: SecretString::new("test-secret"),
        bmc_vendor: BmcVendor::Supermicro,
        supermicro_zones: vec![0, 1],
        supermicro_auto_mode: auto_mode,
        inlet_sensor: Some("System Temp".to_string()),
        exhaust_sensor: Some("PCH Temp".to_string()),
        force_static_mode: false, // Default! (The exact setting that triggered #21)
        detect_failed_fans: true,
        failed_fan_boost_pct: 15,
        hysteresis_down_c: 2,
        min_step_hold_seconds: 120,
        emergency_threshold_c: 75,
        emergency_release_delta_c: 4,
        fan_curve: vec![],
        fan_zones: vec![
            FanZoneConfig {
                fan_id: 0,
                name: Some("Drive Bays".to_string()),
                sensors: vec!["System Temp".to_string()],
                fans: vec!["FAN2".to_string(), "FAN3".to_string(), "FAN4".to_string()],
                fan_curve: vec![
                    FanBand {
                        temp_gte_c: 0,
                        fan_pct: 25,
                    },
                    FanBand {
                        temp_gte_c: 35,
                        fan_pct: 50,
                    },
                ],
                min_fan_rpm_guard: Some(500),
                emergency_threshold_c: Some(50),
                ..FanZoneConfig::default()
            },
            FanZoneConfig {
                fan_id: 1,
                name: Some("CPU".to_string()),
                sensors: vec!["CPU Temp".to_string()],
                fans: vec!["FAN5".to_string()],
                fan_curve: vec![
                    FanBand {
                        temp_gte_c: 0,
                        fan_pct: 45,
                    },
                    FanBand {
                        temp_gte_c: 55,
                        fan_pct: 70,
                    },
                ],
                min_fan_rpm_guard: Some(2000),
                emergency_threshold_c: Some(75),
                ..FanZoneConfig::default()
            },
        ],
        ..ServerConfig::default()
    }
}

#[test]
fn archetype_supermicro_independent_zones_lifecycle_and_restart_safety() {
    for (variant, auto_mode, initial_bmc_mode, expected_restore_mode) in [
        ("auto-capture-standard", None, 0x00u8, 0x00u8),
        ("pinned-heavy-io", Some(4u8), 0x00u8, 0x04u8),
    ] {
        let srv = supermicro_independent_two_zone_server(auto_mode);
        let bmc = StatefulSupermicroBmc::new(initial_bmc_mode);
        let mut tele = TelemetryState::new(
            &ControllerConfig::default(),
            std::slice::from_ref(&srv),
            1000.0,
            false,
        );
        let overrides = OverrideStore::new();
        let mut logger = DebugLogger::new(None);

        // Check MQTT discovery never leaks Dell / iDRAC branding for Supermicro.
        let mqtt_cfg = MqttConfig {
            enabled: true,
            host: "192.0.2.50".to_string(),
            port: 1883,
            username: None,
            password: None,
            discovery_prefix: "homeassistant".to_string(),
            topic_prefix: "dmfc".to_string(),
            client_id: "dmfc-test".to_string(),
            publish_individual_fans: true,
            allow_control: true,
        };
        let disc = build_server_discovery_messages_for_vendor(
            &mqtt_cfg,
            &srv.name,
            srv.monitor_only,
            srv.poll_power_watts,
            srv.bmc_vendor,
        );
        assert!(!disc.is_empty());
        for (_, payload) in &disc {
            assert!(
                !payload.contains("Dell PowerEdge") && !payload.contains("iDRAC"),
                "[{variant}] Supermicro MQTT discovery leaked Dell/iDRAC metadata: {payload}"
            );
        }

        // Tick 1: Cold startup while BMC is still in Standard mode (FAN5 at 1600 RPM < 2000 guard).
        // Must NEVER deadlock in BMC auto — must enter Full (0x01) and boost ONLY Zone 1.
        let mut st = initial_state(&srv);
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1000.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(
            st.mode,
            ControlMode::Static,
            "[{variant}] tick 1 must stay static"
        );
        assert_eq!(
            bmc.current_mode(),
            0x01,
            "[{variant}] BMC must switch to Full manual mode"
        );
        assert_eq!(
            bmc.zone_duty(0),
            25,
            "[{variant}] Zone 0 must stay isolated at 25%"
        );
        assert_eq!(
            bmc.zone_duty(1),
            60,
            "[{variant}] Zone 1 must boost 45+15=60%"
        );
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1000.0, 2, false);

        // Tick 2: Dwell hold after FAN5 spins up above 2000 RPM (60% -> 2700 RPM).
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1030.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(
            bmc.zone_duty(1),
            60,
            "[{variant}] Zone 1 must hold boosted floor during dwell"
        );
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1030.0, 2, false);

        // Tick 3: After dwell expires, Zone 1 settles back to 45% cleanly.
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1200.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(
            bmc.zone_duty(1),
            45,
            "[{variant}] Zone 1 must settle to 45% after dwell"
        );
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1200.0, 2, false);

        // Tick 4: Transient overnight dip (FAN5 healthy ok at 1850 RPM < 2000 guard).
        bmc.set_fan5_override(Some((1850, "ok")));
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1230.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(st.mode, ControlMode::Static);
        assert_eq!(bmc.zone_duty(1), 60);
        assert_eq!(bmc.zone_duty(0), 25);
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1230.0, 2, false);

        // Tick 5: True hardware fan failure (FAN5 = 0 RPM, cr) -> BMC auto handoff, NO false thermal emergency!
        bmc.set_fan5_override(Some((0, "cr")));
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1260.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(st.mode, ControlMode::DellDynamic);
        assert_eq!(snap.reason, "failed-fan-emergency");
        assert_eq!(bmc.current_mode(), expected_restore_mode);
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1260.0, 2, false);

        // Tick 6: Hold in failed-fan-hold while still 0 RPM.
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1290.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(snap.reason, "failed-fan-hold");
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1290.0, 2, false);

        // Tick 7: Fan replaced / recovers -> exits cleanly back to static control.
        bmc.set_fan5_override(None);
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1320.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(st.mode, ControlMode::Static);
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1320.0, 2, false);

        // Tick 8: Timed BMC Auto maintenance override -> NO false thermal emergency, zones preserved.
        overrides.set(&srv.name, OverrideMode::DellAuto, 300, 1350.0, "webui");
        let (next, snap) = control_server_full(
            &bmc,
            &srv,
            &st,
            20,
            &mut logger,
            1350.0,
            None,
            Some(&overrides),
            None,
        )
        .unwrap();
        st = next;
        assert_eq!(snap.reason, "override-dell-auto");
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1350.0, 2, false);
        overrides.clear(&srv.name);

        // Tick 9: Genuine thermal emergency (CPU 79C >= 75C) -> MUST fire emergency across all sinks!
        bmc.set_temps(79, 30);
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1380.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(st.mode, ControlMode::DellDynamic);
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1380.0, 2, true);

        // Tick 10: Cooling (73C > 71C release) -> await-recovery still keeps thermal emergency active until release.
        bmc.set_temps(73, 29);
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1410.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(snap.reason, "await-recovery");
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1410.0, 2, true);

        // Tick 11: Cooled below release (68C <= 71C) -> recovers to static control.
        bmc.set_temps(68, 28);
        let (next, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1440.0, None, None, None)
                .unwrap();
        st = next;
        assert_eq!(st.mode, ControlMode::Static);
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1440.0, 2, false);

        // Tick 12: Transient IPMI outage -> returns Err and records vendor-neutral "BMC unreachable" warning.
        bmc.set_unreachable(true);
        let err = control_server_full(&bmc, &srv, &st, 20, &mut logger, 1470.0, None, None, None)
            .expect_err("unreachable BMC must return Err");
        tele.record_error(&srv.name, &err, 1470.0);
        let err_host = tele.servers.iter().find(|s| s.name == srv.name).unwrap();
        assert!(
            err_host
                .warnings
                .iter()
                .any(|w| w.code == "ipmi-error" && !w.message.to_ascii_lowercase().contains("idrac")),
            "[{variant}] unreachable non-Dell host must emit vendor-neutral ipmi-error warning, got: {:?}",
            err_host.warnings
        );
        bmc.set_unreachable(false);

        // Tick 13: Graceful shutdown restores exact expected BMC auto mode, followed by simulated
        // container restart (brand-new ServerState) which must NOT deadlock on cold start!
        let mut state_map = HashMap::new();
        state_map.insert(srv.name.clone(), st);
        apply_shutdown_safety_with_states(&bmc, std::slice::from_ref(&srv), Some(&state_map), 20);
        assert_eq!(
            bmc.current_mode(),
            expected_restore_mode,
            "[{variant}] shutdown must restore expected Supermicro BMC auto mode"
        );

        bmc.set_temps(45, 28);
        let fresh_state = initial_state(&srv);
        let (restarted, snap) = control_server_full(
            &bmc,
            &srv,
            &fresh_state,
            20,
            &mut logger,
            1600.0,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            restarted.mode,
            ControlMode::Static,
            "[{variant}] fresh container restart must cleanly regain static control without deadlocking"
        );
        assert_tick_invariants(variant, &srv, &snap, &mut tele, 1600.0, 2, false);
    }
}

#[test]
fn archetype_dell_single_curve_linear_hybrid_and_pid_lifecycles() {
    let normal_temp = "Inlet Temp | 04h | ok | 7.1 | 24 degrees C\nExhaust Temp | 01h | ok | 7.1 | 33 degrees C\nTemp | 0Eh | ok | 3.1 | 52 degrees C\n";
    let hot_temp = "Inlet Temp | 04h | ok | 7.1 | 29 degrees C\nExhaust Temp | 01h | ok | 7.1 | 44 degrees C\nTemp | 0Eh | ok | 3.1 | 79 degrees C\n";
    let normal_fans = "Fan1 | 30h | ok | 7.1 | 3600 RPM\nFan2 | 31h | ok | 7.1 | 3700 RPM\n";
    let low_rpm_fans = "Fan1 | 30h | ok | 7.1 | 900 RPM\nFan2 | 31h | ok | 7.1 | 3700 RPM\n";
    let dead_fan = "Fan1 | 30h | cr | 7.1 | 0 RPM\nFan2 | 31h | ok | 7.1 | 3700 RPM\n";

    // 1. Dell single-curve (both force_static_mode = false and true)
    for force_static in [false, true] {
        let srv = ServerConfig {
            name: format!("dell-curve-fs-{}", force_static),
            idrac_host: "192.0.2.30".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("secret"),
            force_static_mode: force_static,
            detect_failed_fans: true,
            min_fan_rpm_guard: Some(1200),
            failed_fan_boost_pct: 20,
            emergency_threshold_c: 75,
            emergency_release_delta_c: 4,
            min_step_hold_seconds: 120,
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 15,
                },
                FanBand {
                    temp_gte_c: 50,
                    fan_pct: 25,
                },
                FanBand {
                    temp_gte_c: 65,
                    fan_pct: 45,
                },
            ],
            ..ServerConfig::default()
        };
        let bmc = DynamicMockBmc::new(normal_temp, normal_fans);
        let mut tele = TelemetryState::new(
            &ControllerConfig::default(),
            std::slice::from_ref(&srv),
            1000.0,
            false,
        );
        let mut logger = DebugLogger::new(None);
        let mut st = initial_state(&srv);

        // Steady startup
        let (n, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1000.0, None, None, None)
                .unwrap();
        st = n;
        assert_eq!(st.mode, ControlMode::Static);
        assert_tick_invariants("dell-start", &srv, &snap, &mut tele, 1000.0, 0, false);

        // Healthy low-RPM fan -> stays static and boosts (never deadlocks in Dell Auto!)
        bmc.set_sdrs(normal_temp, low_rpm_fans);
        let (n, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1030.0, None, None, None)
                .unwrap();
        st = n;
        assert_eq!(st.mode, ControlMode::Static);
        assert!(snap.fan_pct >= 45);
        assert_tick_invariants("dell-low-rpm", &srv, &snap, &mut tele, 1030.0, 0, false);

        // Real 0-RPM dead fan -> DellDynamic if !force_static else Static boost; NEVER thermal emergency!
        bmc.set_sdrs(normal_temp, dead_fan);
        let (n, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1060.0, None, None, None)
                .unwrap();
        st = n;
        assert_eq!(
            st.mode,
            if force_static {
                ControlMode::Static
            } else {
                ControlMode::DellDynamic
            }
        );
        assert_tick_invariants("dell-dead-fan", &srv, &snap, &mut tele, 1060.0, 0, false);

        // Genuine thermal emergency -> fires thermal emergency in BOTH force_static modes!
        bmc.set_sdrs(hot_temp, normal_fans);
        let (n, snap) =
            control_server_full(&bmc, &srv, &st, 20, &mut logger, 1090.0, None, None, None)
                .unwrap();
        st = n;
        assert_tick_invariants("dell-hot-emerg", &srv, &snap, &mut tele, 1090.0, 0, true);
        let _ = st;
    }

    // 2. Dell linear-glide + hybrid PCIe zone + PID mode
    let pid_srv = ServerConfig {
        name: "dell-pid".to_string(),
        idrac_host: "192.0.2.31".to_string(),
        idrac_username: "root".to_string(),
        idrac_password: SecretString::new("secret"),
        control_strategy: ControlStrategy::Pid,
        pid: Some(PidConfig {
            target_temp_c: 55,
            min_fan_pct: 15,
            max_fan_pct: 70,
            deadband_c: 2,
            kp: 1.5,
            ki: 0.05,
            kd: 0.5,
            max_step_up_pct: 15,
            max_step_down_pct: 5,
        }),
        curve_interpolation: CurveInterpolation::Linear,
        emergency_threshold_c: 75,
        ..ServerConfig::default()
    };
    let bmc = DynamicMockBmc::new(normal_temp, normal_fans);
    let mut tele = TelemetryState::new(
        &ControllerConfig::default(),
        std::slice::from_ref(&pid_srv),
        2000.0,
        false,
    );
    let mut logger = DebugLogger::new(None);
    let st = initial_state(&pid_srv);
    let (st, snap) = control_server_full(
        &bmc,
        &pid_srv,
        &st,
        20,
        &mut logger,
        2000.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(st.mode, ControlMode::Static);
    assert_tick_invariants("dell-pid-ok", &pid_srv, &snap, &mut tele, 2000.0, 0, false);

    bmc.set_sdrs(hot_temp, normal_fans);
    let (_st, snap) = control_server_full(
        &bmc,
        &pid_srv,
        &st,
        20,
        &mut logger,
        2030.0,
        None,
        None,
        None,
    )
    .unwrap();
    assert_tick_invariants("dell-pid-hot", &pid_srv, &snap, &mut tele, 2030.0, 0, true);
}

#[test]
fn archetype_generic_ipmi_and_monitor_only_enforce_strict_zero_writes() {
    let normal_temp =
        "CPU1 Temp | 01h | ok | 3.1 | 49 degrees C\nInlet | 02h | ok | 7.1 | 23 degrees C\n";
    let hot_temp =
        "CPU1 Temp | 01h | ok | 3.1 | 84 degrees C\nInlet | 02h | ok | 7.1 | 28 degrees C\n";
    let dead_fan = "Fan1 | 30h | cr | 7.1 | 0 RPM\nFan2 | 31h | ok | 7.1 | 4200 RPM\n";

    let servers = vec![
        ServerConfig {
            name: "hpe-generic".to_string(),
            idrac_host: "192.0.2.40".to_string(),
            idrac_username: "monitor".to_string(),
            idrac_password: SecretString::new("secret"),
            bmc_vendor: BmcVendor::Generic,
            monitor_only: true,
            emergency_threshold_c: 78,
            ..ServerConfig::default()
        },
        ServerConfig {
            name: "dell-14g-ro".to_string(),
            idrac_host: "192.0.2.41".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("secret"),
            bmc_vendor: BmcVendor::Dell,
            monitor_only: true,
            emergency_threshold_c: 78,
            ..ServerConfig::default()
        },
    ];

    for srv in &servers {
        let bmc = DynamicMockBmc::new(normal_temp, dead_fan);
        let mut tele = TelemetryState::new(
            &ControllerConfig::default(),
            std::slice::from_ref(srv),
            3000.0,
            false,
        );
        let mut logger = DebugLogger::new(None);
        let mut st = initial_state(srv);

        // Normal temp with dead fan: 0 writes, no thermal emergency.
        let (n, snap) =
            control_server_full(&bmc, srv, &st, 20, &mut logger, 3000.0, None, None, None).unwrap();
        st = n;
        assert_eq!(snap.mode, "monitor-only");
        assert_tick_invariants("ro-normal", srv, &snap, &mut tele, 3000.0, 0, false);

        // Over-threshold temp: still 0 writes, alerts thermal emergency accurately!
        bmc.set_sdrs(hot_temp, dead_fan);
        let (n, snap) =
            control_server_full(&bmc, srv, &st, 20, &mut logger, 3030.0, None, None, None).unwrap();
        st = n;
        assert_eq!(snap.mode, "monitor-only");
        assert_tick_invariants("ro-hot", srv, &snap, &mut tele, 3030.0, 0, true);

        // Transient IPMI outage on generic/monitor-only host: still 0 raw writes & vendor-neutral warning!
        bmc.set_unreachable(true);
        let err = control_server_full(&bmc, srv, &st, 20, &mut logger, 3060.0, None, None, None)
            .expect_err("unreachable BMC must return Err");
        tele.record_error(&srv.name, &err, 3060.0);
        let err_host = tele.servers.iter().find(|s| s.name == srv.name).unwrap();
        if srv.bmc_vendor != BmcVendor::Dell {
            assert!(
                err_host
                    .warnings
                    .iter()
                    .any(|w| w.code == "ipmi-error"
                        && !w.message.to_ascii_lowercase().contains("idrac")),
                "[{}] generic unreachable warning must be vendor-neutral: {:?}",
                srv.name,
                err_host.warnings
            );
        }
        bmc.set_unreachable(false);

        // Shutdown safety must also issue 0 IPMI raw writes.
        let mut map = HashMap::new();
        map.insert(srv.name.clone(), st);
        apply_shutdown_safety_with_states(&bmc, std::slice::from_ref(srv), Some(&map), 20);

        assert!(
            bmc.raw_write_calls().is_empty(),
            "[{}] monitor-only/generic host issued forbidden IPMI raw commands: {:?}",
            srv.name,
            bmc.raw_write_calls()
        );
    }
}

#[test]
fn archetype_external_sensor_stale_fallback_isolates_independent_zones() {
    let mut srv = supermicro_independent_two_zone_server(Some(4));
    srv.name = "x11-nvme-isolated".to_string();
    srv.external_sensors = vec![ExternalSensorConfig {
        name: "nvme-pool".to_string(),
        source: ExternalSensorSource::Http {
            url: "http://192.0.2.50:9100/metrics".to_string(),
            format: ExternalSensorFormat::Prometheus,
            metric: Some("nvme_temp_c".to_string()),
            json_path: None,
            timeout_seconds: 5,
            auth_header: None,
            token: None,
            insecure_tls: false,
        },
        stale_after_seconds: 60,
        stale_fan_pct: 55,
        fan_curve: vec![],
        emergency_threshold_c: Some(70),
    }];
    // Bind Zone 0 (Drive Bays) exclusively to the external `nvme-pool` sensor, leaving Zone 1 (CPU) isolated.
    srv.fan_zones[0].sensors = vec!["nvme-pool".to_string()];
    srv.fan_zones[0].stale_fan_pct = Some(55);

    let bmc = StatefulSupermicroBmc::new(0x04);
    let ext_store = ExternalTempStore::new();
    ext_store.record(&srv.name, "nvme-pool", 30, 1000.0);

    let mut tele = TelemetryState::new(
        &ControllerConfig::default(),
        std::slice::from_ref(&srv),
        1000.0,
        false,
    );
    let mut logger = DebugLogger::new(None);
    let mut st = initial_state(&srv);

    // Tick 1 (t=1010): Fresh external reading (30C -> Zone 0 = 25%, Zone 1 = 45%).
    let (n, snap) = control_server_full(
        &bmc,
        &srv,
        &st,
        20,
        &mut logger,
        1010.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    st = n;
    assert_eq!(bmc.zone_duty(0), 25);
    assert_eq!(bmc.zone_duty(1), 45);
    assert_tick_invariants("ext-fresh", &srv, &snap, &mut tele, 1010.0, 2, false);

    // Tick 2 (t=1200): External sensor is now stale (> 60s old).
    // Zone 0 MUST fall back to stale_fan_pct (55%), while Zone 1 (CPU) stays strictly isolated at 45%!
    let (n, snap) = control_server_full(
        &bmc,
        &srv,
        &st,
        20,
        &mut logger,
        1200.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    st = n;
    assert_eq!(
        bmc.zone_duty(0),
        55,
        "Stale Zone 0 must apply stale_fan_pct"
    );
    assert_eq!(
        bmc.zone_duty(1),
        45,
        "Unaffected Zone 1 must stay isolated from Zone 0 staleness"
    );
    assert_tick_invariants("ext-stale", &srv, &snap, &mut tele, 1200.0, 2, false);

    // Tick 3 (t=1400): Fresh reading resumes (30C) -> Zone 0 returns cleanly to 25%.
    ext_store.record(&srv.name, "nvme-pool", 30, 1395.0);
    let (_n, snap) = control_server_full(
        &bmc,
        &srv,
        &st,
        20,
        &mut logger,
        1400.0,
        Some(&ext_store),
        None,
        None,
    )
    .unwrap();
    assert_eq!(bmc.zone_duty(0), 25);
    assert_eq!(bmc.zone_duty(1), 45);
    assert_tick_invariants("ext-recovered", &srv, &snap, &mut tele, 1400.0, 2, false);
}

#[test]
fn archetype_hot_reload_shortened_fan_curve_never_panics_across_states() {
    let normal_temp = "Temp | 0Eh | ok | 3.1 | 68 degrees C\n";
    let hot_temp = "Temp | 0Eh | ok | 3.1 | 79 degrees C\n";
    let fans = "Fan1 | 30h | ok | 7.1 | 4000 RPM\n";
    let bmc = DynamicMockBmc::new(normal_temp, fans);

    let mut srv = ServerConfig {
        name: "hot-reload-host".to_string(),
        idrac_host: "192.0.2.60".to_string(),
        idrac_username: "root".to_string(),
        idrac_password: SecretString::new("secret"),
        emergency_threshold_c: 75,
        emergency_release_delta_c: 4,
        fan_curve: vec![
            FanBand {
                temp_gte_c: 0,
                fan_pct: 15,
            },
            FanBand {
                temp_gte_c: 45,
                fan_pct: 25,
            },
            FanBand {
                temp_gte_c: 55,
                fan_pct: 35,
            },
            FanBand {
                temp_gte_c: 65,
                fan_pct: 50,
            },
            FanBand {
                temp_gte_c: 72,
                fan_pct: 70,
            },
        ],
        ..ServerConfig::default()
    };
    let mut logger = DebugLogger::new(None);
    let st = initial_state(&srv);
    // Enter band 3 (68C -> index 3)
    let (st, snap) =
        control_server_full(&bmc, &srv, &st, 20, &mut logger, 1000.0, None, None, None).unwrap();
    assert_eq!(snap.band_index, 3);

    // Hot-reload shortens curve from 5 bands to 2 bands while state still holds band_index = 3!
    srv.fan_curve = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: 20,
        },
        FanBand {
            temp_gte_c: 60,
            fan_pct: 45,
        },
    ];
    // Must not panic in thermal emergency or normal static step!
    bmc.set_sdrs(hot_temp, fans);
    let (st, snap) =
        control_server_full(&bmc, &srv, &st, 20, &mut logger, 1030.0, None, None, None).unwrap();
    assert_eq!(snap.mode, "dell-dynamic");

    bmc.set_sdrs("Temp | 0Eh | ok | 3.1 | 50 degrees C\n", fans);
    let (_st, snap) =
        control_server_full(&bmc, &srv, &st, 20, &mut logger, 1060.0, None, None, None).unwrap();
    assert_eq!(snap.mode, "static");
    assert_eq!(snap.band_index, 0);
}
