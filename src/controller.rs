use crate::config::{ControlStrategy, DebugLogMode, FanBand, PidConfig, ServerConfig};
use crate::ipmi::{
    apply_dell_dynamic, apply_user_static, parse_fan_rpms, parse_temperature_sensors, IpmiRunner,
};
use crate::probe::sanitize_command_error;
use crate::telemetry::{FanReading, HostTickSnapshot};
use jiff::ZonedDateTime;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;

const REVERSAL_WINDOW_SECONDS: f64 = 3600.0;
const ADAPTIVE_DWELL_CAP_SECONDS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlMode {
    #[default]
    Static,
    DellDynamic,
    MonitorOnly,
}

impl ControlMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ControlMode::Static => "static",
            ControlMode::DellDynamic => "dell-dynamic",
            ControlMode::MonitorOnly => "monitor-only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ServerState {
    pub mode: ControlMode,
    pub band_index: usize,
    pub fan_pct: u8,
    pub last_change_epoch: f64,
    pub loops_since_reassert: u32,
    pub initialized: bool,
    /// Last band movement direction: `1` = up, `-1` = down, `0` = none yet.
    pub last_step_direction: i8,
    /// Sliding 60-minute window of `(epoch, low_band, high_band)` direction reversals.
    pub recent_reversals: VecDeque<(f64, usize, usize)>,
    /// Current runtime adaptive damping level (`0` = off, `1` = +1C / 2x dwell, `2` = +2C / 3x dwell).
    pub adaptive_damping_level: u8,
    /// Previous CPU temperature reading for `dT/dt` thermal velocity calculation.
    pub last_cpu_temp_c: Option<i32>,
    /// Timestamp of previous CPU temperature reading.
    pub last_sample_epoch: f64,
    /// Exponentially smoothed CPU temperature velocity (`°C/min`).
    pub temp_slope_c_per_min: f64,
    /// Anti-windup integral accumulator for `ControlStrategy::Pid`.
    pub pid_integral: f64,
}

/// Update exponentially smoothed CPU temperature velocity (`°C/min`, `alpha = 0.4`).
pub fn update_temp_slope(state: &ServerState, current_cpu_c: i32, now_epoch: f64) -> f64 {
    if let Some(prev_c) = state.last_cpu_temp_c {
        let dt = now_epoch - state.last_sample_epoch;
        if (1.0..=600.0).contains(&dt) {
            let inst_slope = (f64::from(current_cpu_c - prev_c) / dt) * 60.0;
            let ema = 0.4 * inst_slope + 0.6 * state.temp_slope_c_per_min;
            return ema.clamp(-20.0, 30.0);
        }
    }
    0.0
}

/// Project effective temperature ahead by `lead_seconds` when CPU temp is rising (`slope > 0`).
/// Used ONLY for step-up evaluation (capped at `+12C`) so rapid spikes pre-emptively ramp fans.
pub fn effective_predictive_temp(cpu_c: i32, slope_c_per_min: f64, lead_seconds: u64) -> i32 {
    if lead_seconds == 0 || slope_c_per_min <= 0.0 {
        return cpu_c;
    }
    let boost = ((slope_c_per_min / 60.0) * lead_seconds as f64)
        .clamp(0.0, 12.0)
        .round() as i32;
    cpu_c + boost
}

/// Apply optional ambient inlet temperature fan boost (`+inlet_fan_offset_pct`, capped at 100%).
pub fn apply_inlet_boost(
    server: &ServerConfig,
    base_fan_pct: u8,
    inlet_temp_c: Option<i32>,
) -> (u8, bool) {
    if let (Some(thresh), Some(inlet)) = (server.inlet_temp_boost_threshold_c, inlet_temp_c) {
        if inlet >= thresh {
            return (
                base_fan_pct
                    .saturating_add(server.inlet_fan_offset_pct)
                    .min(100),
                true,
            );
        }
    }
    (base_fan_pct, false)
}

/// Bounded smooth PI+D fan controller for `ControlStrategy::Pid`.
pub fn compute_pid_fan_pct(
    pid: &PidConfig,
    state: &ServerState,
    cpu_c: i32,
    slope_c_per_min: f64,
    dt_secs: f64,
) -> (u8, f64, &'static str) {
    let error = f64::from(cpu_c - pid.target_temp_c);
    if !state.initialized {
        let initial = if error > 0.0 {
            let bump = (pid.kp * error).round() as i32;
            (i32::from(pid.min_fan_pct) + bump)
                .clamp(i32::from(pid.min_fan_pct), i32::from(pid.max_fan_pct)) as u8
        } else {
            pid.min_fan_pct
        };
        return (initial, 0.0, "startup-init");
    }

    let current = state.fan_pct.clamp(pid.min_fan_pct, pid.max_fan_pct);
    if error.abs() <= f64::from(pid.deadband_c) && slope_c_per_min <= 3.0 {
        return (current, state.pid_integral * 0.95, "pid-hold");
    }

    let dt_min = (dt_secs / 60.0).clamp(0.05, 5.0);
    let next_integral = (state.pid_integral + error * dt_min).clamp(-50.0, 50.0);
    let p_term = pid.kp * error;
    let i_term = pid.ki * next_integral;
    let d_term = pid.kd * slope_c_per_min.max(0.0);

    let mut delta = (p_term + i_term + d_term).round() as i32;
    if delta == 0 && error > f64::from(pid.deadband_c) {
        delta = 1;
    } else if delta == 0 && error < -f64::from(pid.deadband_c) {
        delta = -1;
    }
    delta = delta.clamp(
        -i32::from(pid.max_step_down_pct),
        i32::from(pid.max_step_up_pct),
    );

    let next_pct = (i32::from(current) + delta)
        .clamp(i32::from(pid.min_fan_pct), i32::from(pid.max_fan_pct)) as u8;
    let reason = if next_pct > current {
        "pid-up"
    } else if next_pct < current {
        "pid-down"
    } else {
        "pid-hold"
    };
    (next_pct, next_integral, reason)
}

pub fn effective_damping(server: &ServerConfig, level: u8) -> (i32, u64) {
    if !server.auto_damp_hunting || level == 0 {
        return (server.hysteresis_down_c, server.min_step_hold_seconds);
    }
    match level {
        1 => (
            server.hysteresis_down_c + 1,
            server
                .min_step_hold_seconds
                .saturating_mul(2)
                .min(ADAPTIVE_DWELL_CAP_SECONDS)
                .max(server.min_step_hold_seconds),
        ),
        _ => (
            server.hysteresis_down_c + 2,
            server
                .min_step_hold_seconds
                .saturating_mul(3)
                .min(ADAPTIVE_DWELL_CAP_SECONDS)
                .max(server.min_step_hold_seconds),
        ),
    }
}

/// Compute a concrete, copy-pasteable curve tuning suggestion for an oscillating band pair.
pub fn build_hunting_suggestion(
    server: &ServerConfig,
    reversals: &VecDeque<(f64, usize, usize)>,
) -> Option<String> {
    if reversals.len() < 3 {
        return None;
    }

    let mut pair_counts: HashMap<(usize, usize), usize> = HashMap::new();
    for &(_, low, high) in reversals {
        *pair_counts.entry((low, high)).or_insert(0) += 1;
    }
    let (&(low_idx, high_idx), _) = pair_counts.iter().max_by_key(|(_, &c)| c)?;
    let low_band = server.fan_curve.get(low_idx)?;
    let high_band = server.fan_curve.get(high_idx)?;

    let suggested_hyst = server.hysteresis_down_c + 1;
    let suggested_dwell = server
        .min_step_hold_seconds
        .saturating_mul(2)
        .min(ADAPTIVE_DWELL_CAP_SECONDS)
        .max(server.min_step_hold_seconds);

    let mut suggestion = format!(
        "Oscillating between Band {low_idx} ({}C->{}%) and Band {high_idx} ({}C->{}%): try \"hysteresis_down_c\": {suggested_hyst}, \"min_step_hold_seconds\": {suggested_dwell}",
        low_band.temp_gte_c, low_band.fan_pct, high_band.temp_gte_c, high_band.fan_pct
    );

    if low_band.temp_gte_c > 0
        && high_band.temp_gte_c - low_band.temp_gte_c >= 4
        && high_band.fan_pct > low_band.fan_pct + 1
    {
        let mid_temp = low_band.temp_gte_c + (high_band.temp_gte_c - low_band.temp_gte_c) / 2;
        let mid_pct = low_band.fan_pct + (high_band.fan_pct - low_band.fan_pct) / 2;
        suggestion.push_str(&format!(
            ", or insert intermediate band {{\"temp_gte_c\": {mid_temp}, \"fan_pct\": {mid_pct}}}"
        ));
    }

    if high_idx.saturating_sub(low_idx) > 1 && server.max_step_down_bands.is_none() {
        suggestion.push_str(", or set \"max_step_down_bands\": 1");
    }

    Some(suggestion)
}

fn prune_and_evaluate_damping(
    server: &ServerConfig,
    reversals: &mut VecDeque<(f64, usize, usize)>,
    current_level: u8,
    now_epoch: f64,
) -> u8 {
    let cutoff = now_epoch - REVERSAL_WINDOW_SECONDS;
    while let Some(&(ts, _, _)) = reversals.front() {
        if ts < cutoff {
            reversals.pop_front();
        } else {
            break;
        }
    }

    if !server.auto_damp_hunting {
        return 0;
    }

    let count = reversals.len();
    if count >= 5 {
        2
    } else if count >= 3 {
        current_level.max(1)
    } else if count <= 1 {
        0
    } else {
        // Hold existing level while 2 reversals remain in the window; decays cleanly once <= 1.
        current_level
    }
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
    buffer_mode: bool,
    buffered: Vec<Map<String, Value>>,
}

impl DebugLogger {
    pub fn new(path: Option<String>) -> Self {
        Self::with_options(path, 10 * 1024 * 1024, 3, DebugLogMode::All)
    }

    /// Create an in-memory buffering logger for worker threads to flush into a shared `DebugLogger`.
    pub fn buffered() -> Self {
        Self {
            buffer_mode: true,
            ..Self::default()
        }
    }

    pub fn take_buffered(&mut self) -> Vec<Map<String, Value>> {
        std::mem::take(&mut self.buffered)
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
            buffer_mode: false,
            buffered: Vec::new(),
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
                | "monitor-emergency"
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
        if self.buffer_mode {
            self.buffered.push(payload);
            return;
        }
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
    let mode = if server.monitor_only {
        ControlMode::MonitorOnly
    } else {
        ControlMode::Static
    };
    let fan_pct = if server.monitor_only {
        0
    } else {
        server.fan_curve.first().map_or(20, |b| b.fan_pct)
    };
    ServerState {
        mode,
        band_index: 0,
        fan_pct,
        last_change_epoch: 0.0,
        loops_since_reassert: 0,
        initialized: false,
        last_step_direction: 0,
        recent_reversals: VecDeque::new(),
        adaptive_damping_level: 0,
        last_cpu_temp_c: None,
        last_sample_epoch: 0.0,
        temp_slope_c_per_min: 0.0,
        pid_integral: 0.0,
    }
}

/// Mark a host state so the very next healthy tick immediately re-applies `pre_static_raw_commands`
/// and manual static fan mode (e.g., after a host reboot, power-off `skip`, or iDRAC IPMI outage
/// where iDRAC may have reverted to Dell automatic fan control).
pub fn mark_state_for_reinit(state: &mut ServerState) {
    state.initialized = false;
    state.loops_since_reassert = 0;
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

    // Step-UP is ALWAYS immediate — never delayed by adaptive damping or step limits.
    if desired > state.band_index {
        return (desired, "band up");
    }

    if desired < state.band_index {
        let (eff_hyst, eff_dwell) = effective_damping(server, state.adaptive_damping_level);
        let current_floor = server.fan_curve[state.band_index].temp_gte_c;
        let down_allowed_temp = current_floor - eff_hyst;
        let held_long_enough = (now_epoch - state.last_change_epoch) >= eff_dwell as f64;
        if max_cpu_temp <= down_allowed_temp && held_long_enough {
            let target = match server.max_step_down_bands {
                Some(max_step) if max_step >= 1 => {
                    desired.max(state.band_index.saturating_sub(max_step))
                }
                _ => desired,
            };
            return (target, "band down");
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

fn insert_cpu_temps(payload: &mut Map<String, Value>, cpu_temps_c: &BTreeMap<String, i32>) {
    if !cpu_temps_c.is_empty() {
        let mut obj = Map::with_capacity(cpu_temps_c.len());
        for (sensor, temp) in cpu_temps_c {
            obj.insert(sensor.clone(), Value::from(*temp));
        }
        payload.insert("cpu_temps_c".into(), Value::Object(obj));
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
    let (cpu_sensors, all_temps) = parse_temperature_sensors(&sdr);
    let cpu_temps: Vec<i32> = cpu_sensors.iter().map(|(_, t)| *t).collect();
    let cpu_temps_c: BTreeMap<String, i32> = cpu_sensors.into_iter().collect();
    let (inlet_temp, exhaust_temp) = extract_ambient_temps(&all_temps);

    let fan_sdr = runner.run(server, &["sdr", "type", "fan"], timeout_seconds)?;
    let fan_rpms = parse_fan_rpms(&fan_sdr);
    let max_fan_rpm = fan_rpms.iter().map(|(_name, rpm)| *rpm).max();
    let fan_readings: Vec<FanReading> = fan_rpms
        .into_iter()
        .map(|(name, rpm)| FanReading { name, rpm })
        .collect();

    let mut reversals = state.recent_reversals.clone();
    let mut damping_level = prune_and_evaluate_damping(
        server,
        &mut reversals,
        state.adaptive_damping_level,
        now_epoch,
    );
    let (eff_hyst, eff_dwell) = effective_damping(server, damping_level);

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
            cpu_temps_c: BTreeMap::new(),
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: state.fan_pct,
            band_index: state.band_index,
            band_floor_c: server
                .fan_curve
                .get(state.band_index)
                .map_or(0, |b| b.temp_gte_c),
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            temp_slope_c_per_min: 0.0,
            inlet_boost_active: false,
        };
        // Reset `initialized` so the very first tick when CPU sensors return (after power-on or
        // reboot) immediately re-applies `pre_static_raw_commands` and manual static fan control,
        // since iDRAC resets fans to Dell automatic mode across power cycles.
        let mut next_state = state.clone();
        mark_state_for_reinit(&mut next_state);
        next_state.last_cpu_temp_c = None;
        next_state.temp_slope_c_per_min = 0.0;
        return Ok((next_state, snap));
    }

    let max_cpu = *cpu_temps.iter().max().expect("cpu_temps is non-empty");
    let slope_c_per_min = update_temp_slope(state, max_cpu, now_epoch);
    let dt_secs = if state.last_sample_epoch > 0.0 && now_epoch > state.last_sample_epoch {
        now_epoch - state.last_sample_epoch
    } else {
        30.0
    };

    if server.monitor_only {
        let is_emergency = max_cpu >= server.emergency_threshold_c;
        let reason = if is_emergency {
            "monitor-emergency"
        } else {
            "monitor-only"
        };
        if is_emergency {
            log_line(&format!(
                "[{}] temp={}C mode=monitor-only reason=monitor-emergency threshold={}C",
                server.name, max_cpu, server.emergency_threshold_c
            ));
        } else {
            let rpm_desc = max_fan_rpm.map_or_else(|| "?".to_string(), |r| r.to_string());
            log_line(&format!(
                "[{}] temp={}C mode=monitor-only rpm={rpm_desc} reason=monitor-only",
                server.name, max_cpu
            ));
        }

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("monitor-only"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from(reason));
        if is_emergency {
            payload.insert(
                "threshold_c".into(),
                Value::from(server.emergency_threshold_c),
            );
        }
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let next = ServerState {
            mode: ControlMode::MonitorOnly,
            band_index: 0,
            fan_pct: 0,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: 0,
            initialized: true,
            last_step_direction: 0,
            recent_reversals: VecDeque::new(),
            adaptive_damping_level: 0,
            last_cpu_temp_c: Some(max_cpu),
            last_sample_epoch: now_epoch,
            temp_slope_c_per_min: slope_c_per_min,
            pid_integral: 0.0,
        };
        let snap = HostTickSnapshot {
            mode: "monitor-only".to_string(),
            reason: reason.to_string(),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            cpu_temps_c,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: 0,
            band_index: 0,
            band_floor_c: 0,
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: 0,
            adaptive_damping_level: 0,
            effective_hysteresis_c: server.hysteresis_down_c,
            effective_dwell_seconds: server.min_step_hold_seconds,
            reversals_1h: 0,
            tuning_suggestion: None,
            temp_slope_c_per_min: slope_c_per_min,
            inlet_boost_active: false,
        };
        return Ok((next, snap));
    }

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
            insert_cpu_temps(&mut payload, &cpu_temps_c);
            insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
            debug_logger.write_event(payload);

            let next = ServerState {
                mode: ControlMode::Static,
                band_index: emergency_idx,
                fan_pct: emergency_fan,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                initialized: true,
                last_step_direction: 1,
                recent_reversals: reversals.clone(),
                adaptive_damping_level: damping_level,
                last_cpu_temp_c: Some(max_cpu),
                last_sample_epoch: now_epoch,
                temp_slope_c_per_min: slope_c_per_min,
                pid_integral: state.pid_integral,
            };
            let snap = HostTickSnapshot {
                mode: "static".to_string(),
                reason: "emergency-static-hold".to_string(),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                cpu_temps_c,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: emergency_fan,
                band_index: emergency_idx,
                band_floor_c: server.fan_curve[emergency_idx].temp_gte_c,
                fans: fan_readings,
                max_fan_rpm,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                adaptive_damping_level: damping_level,
                effective_hysteresis_c: eff_hyst,
                effective_dwell_seconds: eff_dwell,
                reversals_1h: reversals.len(),
                tuning_suggestion: build_hunting_suggestion(server, &reversals),
                temp_slope_c_per_min: slope_c_per_min,
                inlet_boost_active: false,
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
            insert_cpu_temps(&mut payload, &cpu_temps_c);
            insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
            debug_logger.write_event(payload);

            let next = ServerState {
                mode: ControlMode::DellDynamic,
                band_index: state.band_index,
                fan_pct: state.fan_pct,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                initialized: true,
                last_step_direction: state.last_step_direction,
                recent_reversals: reversals.clone(),
                adaptive_damping_level: damping_level,
                last_cpu_temp_c: Some(max_cpu),
                last_sample_epoch: now_epoch,
                temp_slope_c_per_min: slope_c_per_min,
                pid_integral: 0.0,
            };
            let snap = HostTickSnapshot {
                mode: "dell-dynamic".to_string(),
                reason: "emergency-enter".to_string(),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                cpu_temps_c,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: state.fan_pct,
                band_index: state.band_index,
                band_floor_c: server.fan_curve[state.band_index].temp_gte_c,
                fans: fan_readings,
                max_fan_rpm,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                adaptive_damping_level: damping_level,
                effective_hysteresis_c: eff_hyst,
                effective_dwell_seconds: eff_dwell,
                reversals_1h: reversals.len(),
                tuning_suggestion: build_hunting_suggestion(server, &reversals),
                temp_slope_c_per_min: slope_c_per_min,
                inlet_boost_active: false,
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
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "dell-dynamic".to_string(),
            reason: "emergency-hold".to_string(),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            cpu_temps_c,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: state.fan_pct,
            band_index: state.band_index,
            band_floor_c: server
                .fan_curve
                .get(state.band_index)
                .map_or(0, |b| b.temp_gte_c),
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            temp_slope_c_per_min: slope_c_per_min,
            inlet_boost_active: false,
        };
        let mut next_state = state.clone();
        next_state.last_cpu_temp_c = Some(max_cpu);
        next_state.last_sample_epoch = now_epoch;
        next_state.temp_slope_c_per_min = slope_c_per_min;
        return Ok((next_state, snap));
    }

    if state.mode == ControlMode::DellDynamic {
        if max_cpu <= emergency_release_temp {
            let desired_idx = band_for_temp(max_cpu, &server.fan_curve);
            let (desired_fan, inlet_boost_active) =
                apply_inlet_boost(server, server.fan_curve[desired_idx].fan_pct, inlet_temp);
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
            insert_cpu_temps(&mut payload, &cpu_temps_c);
            insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
            debug_logger.write_event(payload);

            let next = ServerState {
                mode: ControlMode::Static,
                band_index: desired_idx,
                fan_pct: desired_fan,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                initialized: true,
                last_step_direction: 0,
                recent_reversals: reversals.clone(),
                adaptive_damping_level: damping_level,
                last_cpu_temp_c: Some(max_cpu),
                last_sample_epoch: now_epoch,
                temp_slope_c_per_min: slope_c_per_min,
                pid_integral: 0.0,
            };
            let snap = HostTickSnapshot {
                mode: "static".to_string(),
                reason: "emergency-exit".to_string(),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                cpu_temps_c,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: desired_fan,
                band_index: desired_idx,
                band_floor_c: server.fan_curve[desired_idx].temp_gte_c,
                fans: fan_readings,
                max_fan_rpm,
                last_change_epoch: now_epoch,
                loops_since_reassert: 0,
                adaptive_damping_level: damping_level,
                effective_hysteresis_c: eff_hyst,
                effective_dwell_seconds: eff_dwell,
                reversals_1h: reversals.len(),
                tuning_suggestion: build_hunting_suggestion(server, &reversals),
                temp_slope_c_per_min: slope_c_per_min,
                inlet_boost_active,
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
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "dell-dynamic".to_string(),
            reason: "await-recovery".to_string(),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            cpu_temps_c,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: state.fan_pct,
            band_index: state.band_index,
            band_floor_c: server
                .fan_curve
                .get(state.band_index)
                .map_or(0, |b| b.temp_gte_c),
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            temp_slope_c_per_min: slope_c_per_min,
            inlet_boost_active: false,
        };
        let mut next_state = state.clone();
        next_state.last_cpu_temp_c = Some(max_cpu);
        next_state.last_sample_epoch = now_epoch;
        next_state.temp_slope_c_per_min = slope_c_per_min;
        return Ok((next_state, snap));
    }

    let mut eval_state = state.clone();
    if eval_state.mode == ControlMode::MonitorOnly {
        eval_state.mode = ControlMode::Static;
        eval_state.initialized = false;
    }
    eval_state.adaptive_damping_level = damping_level;
    // Clamp band_index safely in case a hot-reload shortened `fan_curve`.
    eval_state.band_index = eval_state.band_index.min(server.fan_curve.len() - 1);

    let (desired_idx, raw_fan_pct, base_reason, next_pid_integral) =
        if server.control_strategy == ControlStrategy::Pid {
            if let Some(ref pid) = server.pid {
                let (pid_pct, next_int, pid_reason) =
                    compute_pid_fan_pct(pid, &eval_state, max_cpu, slope_c_per_min, dt_secs);
                let idx = band_for_temp(max_cpu, &server.fan_curve);
                (idx, pid_pct, pid_reason, next_int)
            } else {
                let (idx, r) = maybe_change_band(server, &eval_state, max_cpu, now_epoch);
                (idx, server.fan_curve[idx].fan_pct, r, 0.0)
            }
        } else {
            let pred_temp =
                effective_predictive_temp(max_cpu, slope_c_per_min, server.predictive_lead_seconds);
            let pred_idx = band_for_temp(pred_temp, &server.fan_curve);
            if eval_state.initialized && pred_temp > max_cpu && pred_idx > eval_state.band_index {
                (
                    pred_idx,
                    server.fan_curve[pred_idx].fan_pct,
                    "predictive band up",
                    0.0,
                )
            } else {
                let (idx, r) = maybe_change_band(server, &eval_state, max_cpu, now_epoch);
                (idx, server.fan_curve[idx].fan_pct, r, 0.0)
            }
        };

    let (desired_fan, inlet_boost_active) = apply_inlet_boost(server, raw_fan_pct, inlet_temp);
    let reason_with_inlet = if inlet_boost_active && !base_reason.contains("inlet") {
        format!("{base_reason}+inlet-boost")
    } else {
        base_reason.to_string()
    };

    if !eval_state.initialized || desired_fan != eval_state.fan_pct {
        let mut next_dir = eval_state.last_step_direction;
        if eval_state.initialized
            && server.control_strategy == ControlStrategy::Curve
            && desired_idx != eval_state.band_index
        {
            let new_dir: i8 = if desired_idx > eval_state.band_index {
                1
            } else {
                -1
            };
            if eval_state.last_step_direction != 0 && new_dir != eval_state.last_step_direction {
                let low = eval_state.band_index.min(desired_idx);
                let high = eval_state.band_index.max(desired_idx);
                reversals.push_back((now_epoch, low, high));
                let new_level =
                    prune_and_evaluate_damping(server, &mut reversals, damping_level, now_epoch);
                if new_level > damping_level {
                    let (nh, nd) = effective_damping(server, new_level);
                    log_line(&format!(
                        "[{}] adaptive-anti-hunting=L{new_level} reversals_1h={} eff_hyst={}C eff_dwell={}s",
                        server.name,
                        reversals.len(),
                        nh,
                        nd
                    ));
                }
                damping_level = new_level;
            }
            next_dir = new_dir;
        }
        let (eff_hyst, eff_dwell) = effective_damping(server, damping_level);

        apply_user_static(runner, server, desired_fan, timeout_seconds)?;
        log_line(&format!(
            "[{}] temp={}C mode=static fan={}% reason={} band={}",
            server.name, max_cpu, desired_fan, reason_with_inlet, desired_idx
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("static"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from(reason_with_inlet.clone()));
        payload.insert("fan_pct".into(), Value::from(desired_fan));
        payload.insert("band_index".into(), Value::from(desired_idx));
        payload.insert(
            "band_floor_c".into(),
            Value::from(server.fan_curve[desired_idx].temp_gte_c),
        );
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        if damping_level > 0 {
            payload.insert("adaptive_damping_level".into(), Value::from(damping_level));
        }
        if inlet_boost_active {
            payload.insert("inlet_boost".into(), Value::from(true));
        }
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let next = ServerState {
            mode: ControlMode::Static,
            band_index: desired_idx,
            fan_pct: desired_fan,
            last_change_epoch: now_epoch,
            loops_since_reassert: 0,
            initialized: true,
            last_step_direction: next_dir,
            recent_reversals: reversals.clone(),
            adaptive_damping_level: damping_level,
            last_cpu_temp_c: Some(max_cpu),
            last_sample_epoch: now_epoch,
            temp_slope_c_per_min: slope_c_per_min,
            pid_integral: next_pid_integral,
        };
        let snap = HostTickSnapshot {
            mode: "static".to_string(),
            reason: reason_with_inlet,
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            cpu_temps_c,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: desired_fan,
            band_index: desired_idx,
            band_floor_c: server.fan_curve[desired_idx].temp_gte_c,
            fans: fan_readings,
            max_fan_rpm,
            last_change_epoch: now_epoch,
            loops_since_reassert: 0,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            temp_slope_c_per_min: slope_c_per_min,
            inlet_boost_active,
        };
        return Ok((next, snap));
    }

    // Re-assert periodically to avoid drift while reducing unnecessary IPMI writes.
    let mut loops_since_reassert = state.loops_since_reassert + 1;
    let mut reason = reason_with_inlet;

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
    payload.insert("band_index".into(), Value::from(eval_state.band_index));
    payload.insert(
        "band_floor_c".into(),
        Value::from(server.fan_curve[eval_state.band_index].temp_gte_c),
    );
    payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
    if damping_level > 0 {
        payload.insert("adaptive_damping_level".into(), Value::from(damping_level));
    }
    if inlet_boost_active {
        payload.insert("inlet_boost".into(), Value::from(true));
    }
    insert_cpu_temps(&mut payload, &cpu_temps_c);
    insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
    debug_logger.write_event(payload);

    let next = ServerState {
        mode: state.mode,
        band_index: eval_state.band_index,
        fan_pct: state.fan_pct,
        last_change_epoch: state.last_change_epoch,
        loops_since_reassert,
        initialized: true,
        last_step_direction: state.last_step_direction,
        recent_reversals: reversals.clone(),
        adaptive_damping_level: damping_level,
        last_cpu_temp_c: Some(max_cpu),
        last_sample_epoch: now_epoch,
        temp_slope_c_per_min: slope_c_per_min,
        pid_integral: next_pid_integral,
    };
    let snap = HostTickSnapshot {
        mode: state.mode.as_str().to_string(),
        reason,
        cpu_temp_c: Some(max_cpu),
        cpu_temps,
        cpu_temps_c,
        inlet_temp_c: inlet_temp,
        exhaust_temp_c: exhaust_temp,
        fan_pct: state.fan_pct,
        band_index: eval_state.band_index,
        band_floor_c: server.fan_curve[eval_state.band_index].temp_gte_c,
        fans: fan_readings,
        max_fan_rpm,
        last_change_epoch: state.last_change_epoch,
        loops_since_reassert,
        adaptive_damping_level: damping_level,
        effective_hysteresis_c: eff_hyst,
        effective_dwell_seconds: eff_dwell,
        reversals_1h: reversals.len(),
        tuning_suggestion: build_hunting_suggestion(server, &reversals),
        temp_slope_c_per_min: slope_c_per_min,
        inlet_boost_active,
    };
    Ok((next, snap))
}

fn apply_shutdown_for_one<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    live_state: Option<&ServerState>,
    default_timeout_seconds: u64,
) {
    if server.monitor_only {
        log_line(&format!(
            "[{}] mode=monitor-only reason=shutdown-skip (read-only host)",
            server.name
        ));
        return;
    }
    let host_timeout = server.effective_timeout(default_timeout_seconds);
    let result = if server.force_static_mode {
        let floor = server.fan_curve[0].fan_pct;
        let (safety_fan, reason) = match server.shutdown_fan_pct {
            Some(explicit) => (explicit, "shutdown-safety-static"),
            None => match live_state {
                Some(st) if st.initialized => (st.fan_pct.max(floor), "shutdown-safety-preserve"),
                _ => (floor, "shutdown-safety-static"),
            },
        };
        apply_user_static(runner, server, safety_fan, host_timeout).map(|()| {
            log_line(&format!(
                "[{}] mode=static fan={}% reason={reason}",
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

pub fn apply_shutdown_safety<R: IpmiRunner>(
    runner: &R,
    enabled_servers: &[ServerConfig],
    default_timeout_seconds: u64,
) {
    apply_shutdown_safety_with_states(runner, enabled_servers, None, default_timeout_seconds);
}

pub fn apply_shutdown_safety_with_states<R: IpmiRunner>(
    runner: &R,
    enabled_servers: &[ServerConfig],
    live_states: Option<&HashMap<String, ServerState>>,
    default_timeout_seconds: u64,
) {
    log_line(
        "Stop or time limit reached. Applying shutdown safety profile for all enabled servers.",
    );
    for server in enabled_servers {
        let st = live_states.and_then(|m| m.get(&server.name));
        apply_shutdown_for_one(runner, server, st, default_timeout_seconds);
    }
}

/// Apply shutdown safety profiles concurrently across all enabled hosts so slow WAN iDRACs
/// do not delay safety writes for healthy local hosts inside Docker's stop grace period.
pub fn apply_shutdown_safety_parallel<R: IpmiRunner + Sync>(
    runner: &R,
    enabled_servers: &[ServerConfig],
    live_states: &HashMap<String, ServerState>,
    default_timeout_seconds: u64,
) {
    log_line(
        "Stop or time limit reached. Applying shutdown safety profile for all enabled servers (parallel).",
    );
    thread::scope(|scope| {
        for server in enabled_servers {
            let st = live_states.get(&server.name);
            scope.spawn(move || {
                apply_shutdown_for_one(runner, server, st, default_timeout_seconds);
            });
        }
    });
}
