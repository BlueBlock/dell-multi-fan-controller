use crate::config::{DebugLogMode, FanBand, ServerConfig};
use crate::ipmi::{
    apply_dell_dynamic, apply_user_static, parse_fan_rpms, parse_temperatures, IpmiRunner,
};
use crate::probe::sanitize_command_error;
use crate::telemetry::{FanReading, HostTickSnapshot};
use jiff::ZonedDateTime;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMode {
    Static,
    DellDynamic,
}

impl ControlMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ControlMode::Static => "static",
            ControlMode::DellDynamic => "dell-dynamic",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServerState {
    pub mode: ControlMode,
    pub band_index: usize,
    pub fan_pct: u8,
    pub last_change_epoch: f64,
    pub loops_since_reassert: u32,
    pub initialized: bool,
}

pub fn timestamp_now() -> String {
    ZonedDateTime::now()
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// Timezone-aware RFC 3339 timestamp for JSONL telemetry (immune to TZ changes and DST shifts).
pub fn timestamp_rfc3339_now() -> String {
    ZonedDateTime::now()
        .strftime("%Y-%m-%dT%H:%M:%S%:z")
        .to_string()
}

pub fn log_line(msg: &str) {
    let ts = timestamp_now();
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{ts} {msg}");
    let _ = out.flush();
}

pub fn rotated_log_path(base: &Path, index: u32) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

#[derive(Debug, Default)]
pub struct DebugLogger {
    path: Option<PathBuf>,
    max_bytes: u64,
    max_files: u32,
    mode: DebugLogMode,
    last_mode_by_server: HashMap<String, String>,
    error_reported: bool,
}

impl DebugLogger {
    pub fn new(path: Option<String>) -> Self {
        Self::with_options(path, 10 * 1024 * 1024, 3, DebugLogMode::All)
    }

    pub fn with_options(
        path: Option<String>,
        max_bytes: u64,
        max_files: u32,
        mode: DebugLogMode,
    ) -> Self {
        Self {
            path: path.map(PathBuf::from),
            max_bytes,
            max_files,
            mode,
            last_mode_by_server: HashMap::new(),
            error_reported: false,
        }
    }

    fn should_record(&mut self, payload: &Map<String, Value>) -> bool {
        if self.mode == DebugLogMode::All {
            return true;
        }

        let server = payload
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mode = payload
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let reason = payload
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let mode_changed = self
            .last_mode_by_server
            .get(server)
            .is_none_or(|prev| prev != mode);
        if !server.is_empty() && !mode.is_empty() {
            self.last_mode_by_server
                .insert(server.to_string(), mode.to_string());
        }

        if mode_changed || mode == "error" {
            return true;
        }

        matches!(
            reason,
            "startup-init"
                | "band up"
                | "band down"
                | "emergency-enter"
                | "emergency-static-hold"
                | "emergency-exit"
                | "ipmi-error"
        ) || reason.contains("reassert")
    }

    fn rotate_if_needed(path: &Path, max_bytes: u64, max_files: u32) -> io::Result<()> {
        if max_bytes == 0 {
            return Ok(());
        }
        let current_len = match fs::metadata(path) {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        if current_len < max_bytes {
            return Ok(());
        }

        if max_files == 0 {
            OpenOptions::new().write(true).truncate(true).open(path)?;
            return Ok(());
        }

        let oldest = rotated_log_path(path, max_files);
        if oldest.exists() {
            fs::remove_file(&oldest)?;
        }

        for idx in (1..max_files).rev() {
            let src = rotated_log_path(path, idx);
            if src.exists() {
                let dst = rotated_log_path(path, idx + 1);
                fs::rename(&src, &dst)?;
            }
        }

        let first_backup = rotated_log_path(path, 1);
        fs::rename(path, &first_backup)?;
        Ok(())
    }

    pub fn write_event(&mut self, mut payload: Map<String, Value>) {
        if self.path.is_none() || !self.should_record(&payload) {
            return;
        }
        let Some(path) = &self.path else {
            return;
        };

        let max_bytes = self.max_bytes;
        let max_files = self.max_files;

        let result: io::Result<()> = (|| {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }

            Self::rotate_if_needed(path, max_bytes, max_files)?;

            payload
                .entry("ts".to_string())
                .or_insert_with(|| Value::String(timestamp_rfc3339_now()));

            let line = serde_json::to_string(&Value::Object(payload))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(file, "{line}")?;
            Ok(())
        })();

        if let Err(err) = result {
            if !self.error_reported {
                log_line(&format!(
                    "Warning: unable to write debug log '{}': {err}",
                    path.display()
                ));
                self.error_reported = true;
            }
        }
    }

    /// Returns `false` if a write error has been encountered on the configured debug log path.
    pub fn is_writable(&self) -> bool {
        !self.error_reported
    }

    /// Record a sanitized IPMI error event without leaking target IPs, hostnames, or raw stderr.
    pub fn write_error_event(&mut self, server_name: &str, raw_err: &str) {
        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server_name));
        payload.insert("mode".into(), Value::from("error"));
        payload.insert("reason".into(), Value::from("ipmi-error"));
        payload.insert("error".into(), Value::from(sanitize_command_error(raw_err)));
        self.write_event(payload);
    }
}

pub fn initial_state(server: &ServerConfig) -> ServerState {
    ServerState {
        mode: ControlMode::Static,
        band_index: 0,
        fan_pct: server.fan_curve[0].fan_pct,
        last_change_epoch: 0.0,
        loops_since_reassert: 0,
        initialized: false,
    }
}

pub fn band_for_temp(temp_c: i32, bands: &[FanBand]) -> usize {
    let mut index = 0;
    for (i, band) in bands.iter().enumerate() {
        if temp_c >= band.temp_gte_c {
            index = i;
        } else {
            break;
        }
    }
    index
}

pub fn maybe_change_band(
    server: &ServerConfig,
    state: &ServerState,
    max_cpu_temp: i32,
    now_epoch: f64,
) -> (usize, &'static str) {
    let desired = band_for_temp(max_cpu_temp, &server.fan_curve);

    if !state.initialized {
        return (desired, "startup-init");
    }

    if desired > state.band_index {
        return (desired, "band up");
    }

    if desired < state.band_index {
        let current_floor = server.fan_curve[state.band_index].temp_gte_c;
        let down_allowed_temp = current_floor - server.hysteresis_down_c;
        let held_long_enough =
            (now_epoch - state.last_change_epoch) >= server.min_step_hold_seconds as f64;
        if max_cpu_temp <= down_allowed_temp && held_long_enough {
            return (desired, "band down");
        }
        return (state.band_index, "hold down");
    }

    (state.band_index, "hold band")
}

fn json_opt_u32(val: Option<u32>) -> Value {
    match val {
        Some(v) => Value::from(v),
        None => Value::Null,
    }
}

fn extract_ambient_temps(all_temps: &[(String, i32)]) -> (Option<i32>, Option<i32>) {
    let mut inlet = None;
    let mut exhaust = None;
    for (name, temp) in all_temps {
        let lower = name.to_ascii_lowercase();
        if inlet.is_none() && (lower.contains("inlet") || lower.contains("ambient")) {
            inlet = Some(*temp);
        }
        if exhaust.is_none() && lower.contains("exhaust") {
            exhaust = Some(*temp);
        }
    }
    (inlet, exhaust)
}

fn insert_ambient_temps(
    payload: &mut Map<String, Value>,
    inlet: Option<i32>,
    exhaust: Option<i32>,
) {
    if let Some(t) = inlet {
        payload.insert("inlet_temp_c".into(), Value::from(t));
    }
    if let Some(t) = exhaust {
        payload.insert("exhaust_temp_c".into(), Value::from(t));
    }
}

pub fn control_server<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    state: &ServerState,
    timeout_seconds: u64,
    debug_logger: &mut DebugLogger,
    now_epoch: f64,
) -> Result<ServerState, String> {
    control_server_with_snapshot(
        runner,
        server,
        state,
        timeout_seconds,
        debug_logger,
        now_epoch,
    )
    .map(|(next, _)| next)
}

pub fn control_server_with_snapshot<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    state: &ServerState,
    timeout_seconds: u64,
    debug_logger: &mut DebugLogger,
    now_epoch: f64,
) -> Result<(ServerState, HostTickSnapshot), String> {
    let sdr = runner.run(server, &["sdr", "type", "temperature"], timeout_seconds)?;
    let (cpu_temps, all_temps) = parse_temperatures(&sdr);
    let (inlet_temp, exhaust_temp) = extract_ambient_temps(&all_temps);

    let fan_sdr = runner.run(server, &["sdr", "type", "fan"], timeout_seconds)?;
    let fan_rpms = parse_fan_rpms(&fan_sdr);
    let max_fan_rpm = fan_rpms.iter().map(|(_name, rpm)| *rpm).max();
    let fan_readings: Vec<FanReading> = fan_rpms
        .into_iter()
        .map(|(name, rpm)| FanReading { name, rpm })
        .collect();

    if cpu_temps.is_empty() {
        // Common when host OS/CPUs are powered off but iDRAC remains reachable.
        // Skip control writes instead of error-spamming every loop.
        let names = if all_temps.is_empty() {
            "none".to_string()
        } else {
            all_temps
                .iter()
                .map(|(n, t)| format!("{n}:{t}C"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        log_line(&format!(
            "[{}] mode=skip reason=no-cpu-sensors sensors={names}",
            server.name
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("skip"));
        payload.insert("reason".into(), Value::from("no-cpu-sensors"));
        payload.insert("sensors".into(), Value::from(names));
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "skip".to_string(),
            reason: "no-cpu-sensors".to_string(),
            cpu_temp_c: None,
            cpu_temps: Vec::new(),
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: state.fan_pct,
            band_index: state.band_index,
            band_floor_c: server.fan_curve[state.band_index].temp_gte_c,
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
        };
        return Ok((state.clone(), snap));
    }

    let max_cpu = *cpu_temps.iter().max().expect("cpu_temps is non-empty");
    let emergency_release_temp = server.emergency_threshold_c - server.emergency_release_delta_c;

    if max_cpu >= server.emergency_threshold_c {
        if server.force_static_mode {
            let emergency_idx = server.fan_curve.len() - 1;
            let emergency_fan = server.fan_curve[emergency_idx].fan_pct;
            apply_user_static(runner, server, emergency_fan, timeout_seconds)?;
            log_line(&format!(
                "[{}] temp={}C mode=static fan={}% reason=emergency-static-hold threshold={}C",
                server.name, max_cpu, emergency_fan, server.emergency_threshold_c
            ));

            let mut payload = Map::new();
            payload.insert("server".into(), Value::from(server.name.clone()));
            payload.insert("mode".into(), Value::from("static"));
            payload.insert("temp_c".into(), Value::from(max_cpu));
            payload.insert("reason".into(), Value::from("emergency-static-hold"));
            payload.insert(
                "threshold_c".into(),
                Value::from(server.emergency_threshold_c),
            );
            payload.insert("fan_pct".into(), Value::from(emergency_fan));
            payload.insert("band_index".into(), Value::from(emergency_idx));
            payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
            insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
            debug_logger.write_event(payload);

            let next = ServerState {
                mode: ControlMode::Static,
                band_index: emergency_idx,
                fan_pct: emergency_fan,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                initialized: true,
            };
            let snap = HostTickSnapshot {
                mode: "static".to_string(),
                reason: "emergency-static-hold".to_string(),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: emergency_fan,
                band_index: emergency_idx,
                band_floor_c: server.fan_curve[emergency_idx].temp_gte_c,
                fans: fan_readings,
                max_fan_rpm,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
            };
            return Ok((next, snap));
        }

        if state.mode != ControlMode::DellDynamic {
            apply_dell_dynamic(runner, server, timeout_seconds)?;
            log_line(&format!(
                "[{}] temp={}C mode=dell-dynamic reason=emergency-enter threshold={}C",
                server.name, max_cpu, server.emergency_threshold_c
            ));

            let mut payload = Map::new();
            payload.insert("server".into(), Value::from(server.name.clone()));
            payload.insert("mode".into(), Value::from("dell-dynamic"));
            payload.insert("temp_c".into(), Value::from(max_cpu));
            payload.insert("reason".into(), Value::from("emergency-enter"));
            payload.insert(
                "threshold_c".into(),
                Value::from(server.emergency_threshold_c),
            );
            payload.insert("fan_pct".into(), Value::from(state.fan_pct));
            payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
            insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
            debug_logger.write_event(payload);

            let next = ServerState {
                mode: ControlMode::DellDynamic,
                band_index: state.band_index,
                fan_pct: state.fan_pct,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                initialized: true,
            };
            let snap = HostTickSnapshot {
                mode: "dell-dynamic".to_string(),
                reason: "emergency-enter".to_string(),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: state.fan_pct,
                band_index: state.band_index,
                band_floor_c: server.fan_curve[state.band_index].temp_gte_c,
                fans: fan_readings,
                max_fan_rpm,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
            };
            return Ok((next, snap));
        }

        log_line(&format!(
            "[{}] temp={}C mode=dell-dynamic reason=emergency-hold threshold={}C",
            server.name, max_cpu, server.emergency_threshold_c
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("dell-dynamic"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from("emergency-hold"));
        payload.insert(
            "threshold_c".into(),
            Value::from(server.emergency_threshold_c),
        );
        payload.insert("fan_pct".into(), Value::from(state.fan_pct));
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "dell-dynamic".to_string(),
            reason: "emergency-hold".to_string(),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: state.fan_pct,
            band_index: state.band_index,
            band_floor_c: server.fan_curve[state.band_index].temp_gte_c,
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
        };
        return Ok((state.clone(), snap));
    }

    if state.mode == ControlMode::DellDynamic {
        if max_cpu <= emergency_release_temp {
            let desired_idx = band_for_temp(max_cpu, &server.fan_curve);
            let desired_fan = server.fan_curve[desired_idx].fan_pct;
            apply_user_static(runner, server, desired_fan, timeout_seconds)?;
            log_line(&format!(
                "[{}] temp={}C mode=static fan={}% reason=emergency-exit release<={}C",
                server.name, max_cpu, desired_fan, emergency_release_temp
            ));

            let mut payload = Map::new();
            payload.insert("server".into(), Value::from(server.name.clone()));
            payload.insert("mode".into(), Value::from("static"));
            payload.insert("temp_c".into(), Value::from(max_cpu));
            payload.insert("reason".into(), Value::from("emergency-exit"));
            payload.insert(
                "threshold_c".into(),
                Value::from(server.emergency_threshold_c),
            );
            payload.insert("release_c".into(), Value::from(emergency_release_temp));
            payload.insert("fan_pct".into(), Value::from(desired_fan));
            payload.insert("band_index".into(), Value::from(desired_idx));
            payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
            insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
            debug_logger.write_event(payload);

            let next = ServerState {
                mode: ControlMode::Static,
                band_index: desired_idx,
                fan_pct: desired_fan,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                initialized: true,
            };
            let snap = HostTickSnapshot {
                mode: "static".to_string(),
                reason: "emergency-exit".to_string(),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: desired_fan,
                band_index: desired_idx,
                band_floor_c: server.fan_curve[desired_idx].temp_gte_c,
                fans: fan_readings,
                max_fan_rpm,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
            };
            return Ok((next, snap));
        }

        log_line(&format!(
            "[{}] temp={}C mode=dell-dynamic reason=await-recovery release<={}C",
            server.name, max_cpu, emergency_release_temp
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("dell-dynamic"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from("await-recovery"));
        payload.insert(
            "threshold_c".into(),
            Value::from(server.emergency_threshold_c),
        );
        payload.insert("release_c".into(), Value::from(emergency_release_temp));
        payload.insert("fan_pct".into(), Value::from(state.fan_pct));
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "dell-dynamic".to_string(),
            reason: "await-recovery".to_string(),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: state.fan_pct,
            band_index: state.band_index,
            band_floor_c: server.fan_curve[state.band_index].temp_gte_c,
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
        };
        return Ok((state.clone(), snap));
    }

    let (desired_idx, base_reason) = maybe_change_band(server, state, max_cpu, now_epoch);
    let desired_fan = server.fan_curve[desired_idx].fan_pct;

    if !state.initialized || desired_fan != state.fan_pct {
        apply_user_static(runner, server, desired_fan, timeout_seconds)?;
        log_line(&format!(
            "[{}] temp={}C mode=static fan={}% reason={} band={}",
            server.name, max_cpu, desired_fan, base_reason, desired_idx
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("static"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from(base_reason));
        payload.insert("fan_pct".into(), Value::from(desired_fan));
        payload.insert("band_index".into(), Value::from(desired_idx));
        payload.insert(
            "band_floor_c".into(),
            Value::from(server.fan_curve[desired_idx].temp_gte_c),
        );
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let next = ServerState {
            mode: ControlMode::Static,
            band_index: desired_idx,
            fan_pct: desired_fan,
            last_change_epoch: now_epoch,
            loops_since_reassert: 0,
            initialized: true,
        };
        let snap = HostTickSnapshot {
            mode: "static".to_string(),
            reason: base_reason.to_string(),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: desired_fan,
            band_index: desired_idx,
            band_floor_c: server.fan_curve[desired_idx].temp_gte_c,
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: now_epoch,
            loops_since_reassert: 0,
        };
        return Ok((next, snap));
    }

    // Re-assert periodically to avoid drift while reducing unnecessary IPMI writes.
    let mut loops_since_reassert = state.loops_since_reassert + 1;
    let mut reason = base_reason.to_string();

    if let (Some(guard), Some(rpm)) = (server.max_fan_rpm_guard, max_fan_rpm) {
        if rpm > guard {
            apply_user_static(runner, server, state.fan_pct, timeout_seconds)?;
            loops_since_reassert = 0;
            reason = format!("{reason}-rpm-guard-reassert");
        }
    }

    if loops_since_reassert >= server.reassert_static_every_loops.max(1) {
        apply_user_static(runner, server, state.fan_pct, timeout_seconds)?;
        loops_since_reassert = 0;
        reason = format!("{reason}-reassert");
    }

    log_line(&format!(
        "[{}] temp={}C mode=static fan={}% reason={}",
        server.name, max_cpu, state.fan_pct, reason
    ));

    let mut payload = Map::new();
    payload.insert("server".into(), Value::from(server.name.clone()));
    payload.insert("mode".into(), Value::from(state.mode.as_str()));
    payload.insert("temp_c".into(), Value::from(max_cpu));
    payload.insert("reason".into(), Value::from(reason.clone()));
    payload.insert("fan_pct".into(), Value::from(state.fan_pct));
    payload.insert("band_index".into(), Value::from(state.band_index));
    payload.insert(
        "band_floor_c".into(),
        Value::from(server.fan_curve[state.band_index].temp_gte_c),
    );
    payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
    insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
    debug_logger.write_event(payload);

    let next = ServerState {
        mode: state.mode,
        band_index: state.band_index,
        fan_pct: state.fan_pct,
        last_change_epoch: state.last_change_epoch,
        loops_since_reassert,
        initialized: true,
    };
    let snap = HostTickSnapshot {
        mode: state.mode.as_str().to_string(),
        reason,
        cpu_temp_c: Some(max_cpu),
        cpu_temps,
        inlet_temp_c: inlet_temp,
        exhaust_temp_c: exhaust_temp,
        fan_pct: state.fan_pct,
        band_index: state.band_index,
        band_floor_c: server.fan_curve[state.band_index].temp_gte_c,
        fans: fan_readings,
        max_fan_rpm,
        last_change_epoch: state.last_change_epoch,
        loops_since_reassert,
    };
    Ok((next, snap))
}

pub fn apply_shutdown_safety<R: IpmiRunner>(
    runner: &R,
    enabled_servers: &[ServerConfig],
    default_timeout_seconds: u64,
) {
    log_line(
        "Stop or time limit reached. Applying shutdown safety profile for all enabled servers.",
    );
    for server in enabled_servers {
        let host_timeout = server.effective_timeout(default_timeout_seconds);
        let result = if server.force_static_mode {
            let safety_fan = server
                .shutdown_fan_pct
                .unwrap_or(server.fan_curve[0].fan_pct);
            apply_user_static(runner, server, safety_fan, host_timeout).map(|()| {
                log_line(&format!(
                    "[{}] mode=static fan={}% reason=shutdown-safety-static",
                    server.name, safety_fan
                ));
            })
        } else {
            apply_dell_dynamic(runner, server, host_timeout).map(|()| {
                log_line(&format!(
                    "[{}] mode=dell-dynamic reason=shutdown-safety",
                    server.name
                ));
            })
        };

        if let Err(err) = result {
            log_line(&format!("[{}] shutdown-error={err}", server.name));
        }
    }
}
