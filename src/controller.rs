use crate::config::{
    BmcVendor, ControlStrategy, CurveInterpolation, DebugLogMode, FanBand, FanZoneConfig,
    PidConfig, ServerConfig,
};
use crate::external::{
    evaluate_external_sensors_with_zone_isolation, ExternalSensorStatus, ExternalTempStore,
};
use crate::ipmi::{
    apply_bmc_dynamic, apply_bmc_static, apply_bmc_static_with_zones, compute_zone_fan_pct,
    effective_supermicro_auto_mode, parse_chassis_power_status, parse_fan_sensors,
    parse_power_watts, parse_temperature_sensors_with_filter, read_supermicro_fan_mode,
    supermicro_mode_name, ChassisPowerState, IpmiRunner,
};
use crate::probe::sanitize_command_error;
use crate::schedule::{
    active_schedule_at, apply_override_to_fan_pct, current_local_day_minute, OverrideMode,
    OverrideStore,
};
use crate::telemetry::{
    is_step_down_reason, is_step_up_reason, FanReading, HostTickSnapshot, ZoneStatusDto,
};
use jiff::ZonedDateTime;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;

const REVERSAL_WINDOW_SECONDS: f64 = 3600.0;
const ADAPTIVE_DWELL_CAP_SECONDS: u64 = 600;
const EXHAUST_BOOST_RELEASE_DELTA_C: i32 = 2;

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

/// Runtime hysteresis/dwell state for one independent fan zone.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ZoneState {
    pub band_index: usize,
    pub fan_pct: u8,
    pub last_change_epoch: f64,
    pub initialized: bool,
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
    /// Latched ambient inlet boost state (prevents 1°C boundary pulsing via release hysteresis).
    pub inlet_boost_active: bool,
    /// Latched exhaust temp/delta boost state (prevents 1°C boundary pulsing).
    pub exhaust_boost_active: bool,
    /// Pre-override Supermicro fan mode byte captured from `raw 0x30 0x45 0x00` before manual control.
    pub saved_supermicro_mode: Option<u8>,
    /// Per-zone runtime state for independent `fan_zones` curves keyed by `fan_id`.
    pub zone_states: BTreeMap<u8, ZoneState>,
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

/// Apply optional ambient inlet temperature fan boost (`+inlet_fan_offset_pct`, capped at 100%)
/// with release hysteresis so 1°C ambient oscillation never pulses fans every loop tick.
pub fn apply_inlet_boost_with_hysteresis(
    server: &ServerConfig,
    base_fan_pct: u8,
    inlet_temp_c: Option<i32>,
    was_active: bool,
) -> (u8, bool) {
    if let (Some(thresh), Some(inlet)) = (server.inlet_temp_boost_threshold_c, inlet_temp_c) {
        let release_temp = thresh - server.inlet_boost_release_delta_c.max(0);
        let active = if was_active {
            inlet > release_temp
        } else {
            inlet >= thresh
        };
        if active {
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

/// Stateless inlet boost evaluation helper (equivalent to `was_active = false`).
pub fn apply_inlet_boost(
    server: &ServerConfig,
    base_fan_pct: u8,
    inlet_temp_c: Option<i32>,
) -> (u8, bool) {
    apply_inlet_boost_with_hysteresis(server, base_fan_pct, inlet_temp_c, false)
}

/// Apply optional exhaust temperature or `(exhaust - inlet)` chassis delta boost with 2°C release hysteresis.
pub fn apply_exhaust_boost(
    server: &ServerConfig,
    base_fan_pct: u8,
    exhaust_temp_c: Option<i32>,
    inlet_temp_c: Option<i32>,
    was_active: bool,
) -> (u8, bool) {
    let Some(exhaust) = exhaust_temp_c else {
        return (base_fan_pct, false);
    };
    let abs_triggered = server.exhaust_temp_boost_threshold_c.is_some_and(|t| {
        if was_active {
            exhaust > t - EXHAUST_BOOST_RELEASE_DELTA_C
        } else {
            exhaust >= t
        }
    });
    let delta_triggered = match (server.exhaust_delta_boost_c, inlet_temp_c) {
        (Some(dt), Some(inlet)) => {
            let delta = exhaust - inlet;
            if was_active {
                delta > dt - EXHAUST_BOOST_RELEASE_DELTA_C
            } else {
                delta >= dt
            }
        }
        _ => false,
    };
    if abs_triggered || delta_triggered {
        (
            base_fan_pct
                .saturating_add(server.exhaust_fan_offset_pct)
                .min(100),
            true,
        )
    } else {
        (base_fan_pct, false)
    }
}

/// Smoothly linearly interpolate fan duty % between adjacent curve breakpoints.
pub fn interpolate_curve_fan_pct(temp_c: i32, bands: &[FanBand]) -> u8 {
    if bands.is_empty() {
        return 20;
    }
    if bands.len() == 1 || temp_c <= bands[0].temp_gte_c {
        return bands[0].fan_pct;
    }
    let last = bands.last().unwrap();
    if temp_c >= last.temp_gte_c {
        return last.fan_pct;
    }
    for pair in bands.windows(2) {
        let lo = &pair[0];
        let hi = &pair[1];
        if temp_c >= lo.temp_gte_c && temp_c <= hi.temp_gte_c {
            let span_t = (hi.temp_gte_c - lo.temp_gte_c).max(1) as f64;
            let frac = f64::from(temp_c - lo.temp_gte_c) / span_t;
            let pct = f64::from(lo.fan_pct) + frac * f64::from(hi.fan_pct - lo.fan_pct);
            return pct.round().clamp(1.0, 100.0) as u8;
        }
    }
    last.fan_pct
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

        let base_reason = reason.split('+').next().unwrap_or(reason);
        is_step_up_reason(reason)
            || is_step_down_reason(reason)
            || matches!(
                base_reason,
                "startup-init"
                    | "emergency-enter"
                    | "emergency-static-hold"
                    | "emergency-exit"
                    | "monitor-emergency"
                    | "ipmi-error"
                    | "override-dell-auto"
                    | "no-cpu-sensors-host-on"
            )
            || reason.contains("reassert")
            || reason.contains("failed-fan")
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
        inlet_boost_active: false,
        exhaust_boost_active: false,
        saved_supermicro_mode: None,
        zone_states: BTreeMap::new(),
    }
}

/// Mark a host state so the very next healthy tick immediately re-applies `pre_static_raw_commands`
/// and manual static fan mode (e.g., after a host reboot, power-off `skip`, or iDRAC IPMI outage
/// where iDRAC may have reverted to Dell automatic fan control).
pub fn mark_state_for_reinit(state: &mut ServerState) {
    state.initialized = false;
    state.loops_since_reassert = 0;
    for zs in state.zone_states.values_mut() {
        zs.initialized = false;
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

fn match_named_sensor(all_temps: &[(String, i32)], pattern: &str) -> Option<i32> {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return None;
    }
    // Prefer exact case-insensitive sensor name match, falling back to substring match.
    if let Some((_, temp)) = all_temps
        .iter()
        .find(|(name, _)| name.trim().to_ascii_lowercase() == pat)
    {
        return Some(*temp);
    }
    all_temps
        .iter()
        .find(|(name, _)| name.to_ascii_lowercase().contains(&pat))
        .map(|(_, temp)| *temp)
}

fn extract_ambient_temps(
    all_temps: &[(String, i32)],
    inlet_sensor: Option<&str>,
    exhaust_sensor: Option<&str>,
) -> (Option<i32>, Option<i32>) {
    let inlet = match inlet_sensor {
        Some(pat) => match_named_sensor(all_temps, pat),
        None => all_temps
            .iter()
            .find(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                lower.contains("inlet") || lower.contains("ambient")
            })
            .map(|(_, t)| *t),
    };
    let exhaust = match exhaust_sensor {
        Some(pat) => match_named_sensor(all_temps, pat),
        None => all_temps
            .iter()
            .find(|(name, _)| name.to_ascii_lowercase().contains("exhaust"))
            .map(|(_, t)| *t),
    };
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

fn insert_zones_and_external_temps(
    payload: &mut Map<String, Value>,
    zones: &[ZoneStatusDto],
    external_sensors: &[ExternalSensorStatus],
) {
    if !zones.is_empty() {
        let mut fan_map = Map::with_capacity(zones.len());
        let mut temp_map = Map::new();
        for z in zones {
            fan_map.insert(z.name.clone(), Value::from(z.fan_pct));
            if let Some(t) = z.temp_c {
                temp_map.insert(z.name.clone(), Value::from(t));
            }
        }
        payload.insert("zone_fan_pct".into(), Value::Object(fan_map));
        if !temp_map.is_empty() {
            payload.insert("zone_temp_c".into(), Value::Object(temp_map));
        }
    }
    let mut ext_map = Map::new();
    for ext in external_sensors {
        if !ext.stale {
            if let Some(t) = ext.temp_c {
                ext_map.insert(ext.name.clone(), Value::from(t));
            }
        }
    }
    if !ext_map.is_empty() {
        payload.insert("external_temps_c".into(), Value::Object(ext_map));
    }
}

fn evaluate_extra_sdr_sensors(
    server: &ServerConfig,
    all_temps: &[(String, i32)],
) -> (BTreeMap<String, i32>, u8, bool) {
    let mut readings = BTreeMap::new();
    let mut max_fan: u8 = 0;
    let mut any_emerg = false;

    for cfg in &server.extra_sdr_sensors {
        let pat = cfg.match_pattern.to_ascii_lowercase();
        let matched_max = all_temps
            .iter()
            .filter(|(n, _)| n.to_ascii_lowercase().contains(&pat))
            .map(|(_, t)| *t)
            .max();
        if let Some(temp) = matched_max {
            readings.insert(cfg.name.clone(), temp);
            if !cfg.fan_curve.is_empty() {
                let idx = band_for_temp(temp, &cfg.fan_curve);
                max_fan = max_fan.max(cfg.fan_curve[idx].fan_pct);
            }
            if cfg.emergency_threshold_c.is_some_and(|th| temp >= th) {
                any_emerg = true;
            }
        }
    }

    (readings, max_fan, any_emerg)
}

fn find_fan_zone_for_fan<'a>(
    server: &'a ServerConfig,
    fan_name: &str,
) -> Option<&'a FanZoneConfig> {
    server
        .fan_zones
        .iter()
        .find(|z| z.matches_fan_name(fan_name))
}

fn step_zone_band(
    temp_c: i32,
    curve: &[FanBand],
    prev: &ZoneState,
    hyst_c: i32,
    dwell_secs: u64,
    now_epoch: f64,
) -> (usize, &'static str) {
    let target = band_for_temp(temp_c, curve);
    if !prev.initialized {
        return (target, "startup-init");
    }
    let cur = prev.band_index.min(curve.len() - 1);
    if target > cur {
        return (target, "zone-band-up");
    }
    if target == cur {
        return (cur, "zone-hold");
    }
    let current_floor = curve[cur].temp_gte_c;
    if temp_c > current_floor - hyst_c {
        return (cur, "zone-hysteresis-hold");
    }
    if (now_epoch - prev.last_change_epoch) < dwell_secs as f64 {
        return (cur, "zone-dwell-hold");
    }
    (target, "zone-band-down")
}

struct ZoneEvalResult {
    next_states: BTreeMap<u8, ZoneState>,
    overrides: Vec<(u8, u8)>,
    dtos: Vec<ZoneStatusDto>,
    any_changed: bool,
    any_emergency: bool,
    any_above_emergency_release: bool,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_independent_zones(
    server: &ServerConfig,
    prev_states: &BTreeMap<u8, ZoneState>,
    all_temps: &[(String, i32)],
    extra_sdr_temps_c: &BTreeMap<String, i32>,
    ext_statuses: &[ExternalSensorStatus],
    now_epoch: f64,
) -> ZoneEvalResult {
    let mut next_states = BTreeMap::new();
    let mut overrides = Vec::new();
    let mut dtos = Vec::new();
    let mut any_changed = false;
    let mut any_emergency = false;
    let mut any_above_emergency_release = false;

    for zone in &server.fan_zones {
        if !zone.is_independent() {
            continue;
        }
        let prev = prev_states.get(&zone.fan_id).cloned().unwrap_or_default();
        let mut max_temp: Option<i32> = None;
        let mut any_bound_stale = false;
        let mut stale_ext_floor: Option<u8> = None;

        for raw_pat in &zone.sensors {
            let pat = raw_pat.trim().to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            // 1. Check external sensors by exact case-insensitive name.
            if let Some(ext) = ext_statuses
                .iter()
                .find(|s| s.name.trim().to_ascii_lowercase() == pat)
            {
                if ext.stale {
                    any_bound_stale = true;
                    stale_ext_floor = Some(
                        stale_ext_floor
                            .map_or(ext.required_fan_pct, |p| p.max(ext.required_fan_pct)),
                    );
                } else if let Some(t) = ext.temp_c {
                    max_temp = Some(max_temp.map_or(t, |cur| cur.max(t)));
                }
                continue;
            }
            // 2. Check extra_sdr_sensors by exact case-insensitive name.
            if let Some((_, &t)) = extra_sdr_temps_c
                .iter()
                .find(|(k, _)| k.trim().to_ascii_lowercase() == pat)
            {
                max_temp = Some(max_temp.map_or(t, |cur| cur.max(t)));
                continue;
            }
            // 3. Check standard SDR temperature sensors (exact then substring).
            if let Some(t) = match_named_sensor(all_temps, &pat) {
                max_temp = Some(max_temp.map_or(t, |cur| cur.max(t)));
            }
        }

        let interp = zone
            .curve_interpolation
            .unwrap_or(server.curve_interpolation);
        let hyst = zone.hysteresis_down_c.unwrap_or(server.hysteresis_down_c);
        let dwell = zone
            .min_step_hold_seconds
            .unwrap_or(server.min_step_hold_seconds);
        let min_b = zone.min_pct.unwrap_or(1);
        let max_b = zone.max_pct.unwrap_or(100).max(min_b);

        let (band_idx, mut desired_pct, mut reason, stale_flag) = match max_temp {
            Some(temp) => {
                if let Some(th) = zone.emergency_threshold_c {
                    if temp >= th {
                        any_emergency = true;
                    }
                    if temp > th - server.emergency_release_delta_c {
                        any_above_emergency_release = true;
                    }
                }
                match interp {
                    CurveInterpolation::Linear => {
                        let target = interpolate_curve_fan_pct(temp, &zone.fan_curve);
                        let idx = band_for_temp(temp, &zone.fan_curve);
                        if !prev.initialized {
                            (idx, target, "startup-init".to_string(), any_bound_stale)
                        } else if target > prev.fan_pct {
                            (idx, target, "zone-linear-up".to_string(), any_bound_stale)
                        } else if target == prev.fan_pct {
                            (idx, prev.fan_pct, "zone-hold".to_string(), any_bound_stale)
                        } else if (now_epoch - prev.last_change_epoch) < dwell as f64 {
                            (
                                prev.band_index.min(zone.fan_curve.len() - 1),
                                prev.fan_pct,
                                "zone-dwell-hold".to_string(),
                                any_bound_stale,
                            )
                        } else if prev.fan_pct.saturating_sub(target) < server.min_fan_delta_pct
                            && target != zone.fan_curve[0].fan_pct
                        {
                            (
                                prev.band_index.min(zone.fan_curve.len() - 1),
                                prev.fan_pct,
                                "zone-delta-hold".to_string(),
                                any_bound_stale,
                            )
                        } else {
                            (idx, target, "zone-linear-down".to_string(), any_bound_stale)
                        }
                    }
                    CurveInterpolation::Step => {
                        let (idx, r) =
                            step_zone_band(temp, &zone.fan_curve, &prev, hyst, dwell, now_epoch);
                        (
                            idx,
                            zone.fan_curve[idx].fan_pct,
                            r.to_string(),
                            any_bound_stale,
                        )
                    }
                }
            }
            None => {
                // Strictly isolated from top-level CPU curve: use stale_fan_pct fallback or safe hold.
                let fallback = stale_ext_floor
                    .or(zone.stale_fan_pct)
                    .or_else(|| prev.initialized.then_some(prev.fan_pct))
                    .unwrap_or(zone.fan_curve[0].fan_pct);
                (
                    prev.band_index.min(zone.fan_curve.len() - 1),
                    fallback,
                    "zone-stale-fallback".to_string(),
                    true,
                )
            }
        };

        if let Some(ext_floor) = stale_ext_floor {
            if ext_floor > desired_pct {
                desired_pct = ext_floor;
                if reason != "zone-stale-fallback" {
                    reason = format!("{reason}+stale-floor");
                }
            }
        }
        desired_pct = desired_pct.clamp(min_b, max_b);

        let changed = !prev.initialized || desired_pct != prev.fan_pct;
        if changed {
            any_changed = true;
        }
        let next_change_epoch = if changed {
            now_epoch
        } else {
            prev.last_change_epoch
        };

        next_states.insert(
            zone.fan_id,
            ZoneState {
                band_index: band_idx,
                fan_pct: desired_pct,
                last_change_epoch: next_change_epoch,
                initialized: true,
            },
        );
        overrides.push((zone.fan_id, desired_pct));
        dtos.push(ZoneStatusDto {
            fan_id: zone.fan_id,
            name: zone.display_name(),
            independent: true,
            fan_pct: desired_pct,
            temp_c: max_temp,
            stale: stale_flag,
            reason,
            fans: zone.fans.clone(),
        });
    }

    ZoneEvalResult {
        next_states,
        overrides,
        dtos,
        any_changed,
        any_emergency,
        any_above_emergency_release,
    }
}

fn build_all_zone_dtos(
    server: &ServerConfig,
    base_fan_pct: u8,
    indep_dtos: &[ZoneStatusDto],
) -> Vec<ZoneStatusDto> {
    let mut out = Vec::with_capacity(server.fan_zones.len());
    for zone in &server.fan_zones {
        if let Some(existing) = indep_dtos.iter().find(|d| d.fan_id == zone.fan_id) {
            out.push(existing.clone());
        } else {
            out.push(ZoneStatusDto {
                fan_id: zone.fan_id,
                name: zone.display_name(),
                independent: false,
                fan_pct: compute_zone_fan_pct(zone, base_fan_pct),
                temp_c: None,
                stale: false,
                reason: "offset".to_string(),
                fans: zone.fans.clone(),
            });
        }
    }
    out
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
    control_server_full(
        runner,
        server,
        state,
        timeout_seconds,
        debug_logger,
        now_epoch,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn control_server_full<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    state: &ServerState,
    timeout_seconds: u64,
    debug_logger: &mut DebugLogger,
    now_epoch: f64,
    external_store: Option<&ExternalTempStore>,
    override_store: Option<&OverrideStore>,
    local_day_min: Option<(u8, u16)>,
) -> Result<(ServerState, HostTickSnapshot), String> {
    // Poll SDR sensors (batched in one RMCP+ session when `ipmi_batch_mode: true`).
    let (sdr, fan_sdr, power_watts) = if server.ipmi_batch_mode {
        let mut cmds: Vec<&[&str]> = vec![&["sdr", "type", "temperature"], &["sdr", "type", "fan"]];
        if server.poll_power_watts {
            cmds.push(&["dcmi", "power", "reading"]);
        }
        let combined = runner.run_batch(server, &cmds, timeout_seconds)?;
        let watts = if server.poll_power_watts {
            parse_power_watts(&combined)
        } else {
            None
        };
        (combined.clone(), combined, watts)
    } else {
        let temp_out = runner.run(server, &["sdr", "type", "temperature"], timeout_seconds)?;
        let fan_out = runner.run(server, &["sdr", "type", "fan"], timeout_seconds)?;
        let watts = if server.poll_power_watts {
            runner
                .run(server, &["dcmi", "power", "reading"], timeout_seconds)
                .ok()
                .and_then(|o| parse_power_watts(&o))
        } else {
            None
        };
        (temp_out, fan_out, watts)
    };

    let (cpu_sensors, all_temps) =
        parse_temperature_sensors_with_filter(&sdr, &server.control_sensors);
    let cpu_temps: Vec<i32> = cpu_sensors.iter().map(|(_, t)| *t).collect();
    let cpu_temps_c: BTreeMap<String, i32> = cpu_sensors.into_iter().collect();
    let (inlet_temp, exhaust_temp) = extract_ambient_temps(
        &all_temps,
        server.inlet_sensor.as_deref(),
        server.exhaust_sensor.as_deref(),
    );

    let parsed_fans = parse_fan_sensors(&fan_sdr);
    let max_fan_rpm = parsed_fans.iter().map(|f| f.rpm).max();
    let fan_readings: Vec<FanReading> = parsed_fans
        .iter()
        .map(|f| {
            let zone = find_fan_zone_for_fan(server, &f.name);
            let min_guard = zone
                .and_then(|z| z.min_fan_rpm_guard)
                .or(server.min_fan_rpm_guard);
            FanReading {
                name: f.name.clone(),
                rpm: f.rpm,
                status: f.status.clone(),
                degraded: f.degraded || min_guard.is_some_and(|min_g| f.rpm < min_g),
                zone: zone.map(|z| z.display_name()),
            }
        })
        .collect();

    let mut reversals = state.recent_reversals.clone();
    let mut damping_level = prune_and_evaluate_damping(
        server,
        &mut reversals,
        state.adaptive_damping_level,
        now_epoch,
    );
    let (eff_hyst, eff_dwell) = effective_damping(server, damping_level);
    if damping_level != state.adaptive_damping_level {
        log_line(&format!(
            "[{}] adaptive-anti-hunting=L{damping_level} (from L{}) reversals_1h={} eff_hyst={}C eff_dwell={}s",
            server.name,
            state.adaptive_damping_level,
            reversals.len(),
            eff_hyst,
            eff_dwell
        ));
    }

    if cpu_temps.is_empty() {
        let chassis_power = runner
            .run(server, &["chassis", "power", "status"], timeout_seconds)
            .ok()
            .and_then(|out| parse_chassis_power_status(&out));
        let chassis_power_str = chassis_power.map(|p| p.as_str().to_string());
        let skip_reason = match chassis_power {
            Some(ChassisPowerState::Off) => "host-powered-off",
            Some(ChassisPowerState::On) => "no-cpu-sensors-host-on",
            None => "no-cpu-sensors",
        };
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
            "[{}] mode=skip reason={skip_reason} idrac=reachable chassis_power={} sensors={names}",
            server.name,
            chassis_power.map_or("unknown", |p| p.as_str())
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("skip"));
        payload.insert("reason".into(), Value::from(skip_reason));
        payload.insert("idrac_reachable".into(), Value::from(true));
        if let Some(p) = chassis_power {
            payload.insert("chassis_power".into(), Value::from(p.as_str()));
        }
        payload.insert("sensors".into(), Value::from(names));
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        if let Some(w) = power_watts {
            payload.insert("power_watts".into(), Value::from(w));
        }
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "skip".to_string(),
            reason: skip_reason.to_string(),
            idrac_reachable: Some(true),
            chassis_power: chassis_power_str,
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
            power_watts,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            ..HostTickSnapshot::default()
        };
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

    // Detect failed / stalled / below-min-RPM fans only when host is powered on.
    // Respects per-zone `min_fan_rpm_guard` overrides when a fan is assigned to a zone.
    let failed_fans: Vec<String> = parsed_fans
        .iter()
        .filter(|f| {
            let min_guard = find_fan_zone_for_fan(server, &f.name)
                .and_then(|z| z.min_fan_rpm_guard)
                .or(server.min_fan_rpm_guard);
            (server.detect_failed_fans && f.degraded)
                || min_guard.is_some_and(|min_g| f.rpm < min_g)
        })
        .map(|f| format!("{} ({} RPM, {})", f.name, f.rpm, f.status))
        .collect();

    // Check per-zone or server-wide max RPM runaway guard.
    let rpm_guard_exceeded = parsed_fans.iter().any(|f| {
        let max_guard = find_fan_zone_for_fan(server, &f.name)
            .and_then(|z| z.max_fan_rpm_guard)
            .or(server.max_fan_rpm_guard);
        max_guard.is_some_and(|g| f.rpm > g)
    });

    // Collect external sensor names bound to independent zones so zone-only sensors do not bleed
    // `stale_fan_pct` into the top-level CPU curve.
    let zone_bound_names: HashSet<String> = server
        .fan_zones
        .iter()
        .filter(|z| z.is_independent())
        .flat_map(|z| z.sensors.iter().map(|s| s.trim().to_ascii_lowercase()))
        .collect();

    // Evaluate secondary iDRAC SDR sensors and external (GPU/NVMe/HDD) sensors.
    let (extra_sdr_temps_c, extra_sdr_fan_pct, extra_sdr_emergency) =
        evaluate_extra_sdr_sensors(server, &all_temps);
    let (ext_statuses, ext_fan_pct, ext_emergency, _ext_stale): (
        Vec<ExternalSensorStatus>,
        u8,
        bool,
        bool,
    ) = match external_store {
        Some(store) if !server.external_sensors.is_empty() => {
            evaluate_external_sensors_with_zone_isolation(
                &server.name,
                &server.external_sensors,
                &zone_bound_names,
                store,
                now_epoch,
            )
        }
        _ => (Vec::new(), 0, false, false),
    };
    let zone_eval = evaluate_independent_zones(
        server,
        &state.zone_states,
        &all_temps,
        &extra_sdr_temps_c,
        &ext_statuses,
        now_epoch,
    );
    let exhaust_emergency = server
        .exhaust_emergency_threshold_c
        .zip(exhaust_temp)
        .is_some_and(|(th, ex)| ex >= th);

    if server.monitor_only {
        let is_emergency = max_cpu >= server.emergency_threshold_c
            || exhaust_emergency
            || extra_sdr_emergency
            || ext_emergency
            || zone_eval.any_emergency;
        let reason = if is_emergency {
            "monitor-emergency"
        } else if !failed_fans.is_empty() {
            "monitor-failed-fan"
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
                "[{}] temp={}C mode=monitor-only rpm={rpm_desc} reason={reason}",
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
        if let Some(w) = power_watts {
            payload.insert("power_watts".into(), Value::from(w));
        }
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
            inlet_boost_active: false,
            exhaust_boost_active: false,
            saved_supermicro_mode: state.saved_supermicro_mode,
            zone_states: state.zone_states.clone(),
        };
        let snap = HostTickSnapshot {
            mode: "monitor-only".to_string(),
            reason: reason.to_string(),
            idrac_reachable: Some(true),
            chassis_power: Some("on".to_string()),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            cpu_temps_c,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fans: fan_readings,
            failed_fans,
            max_fan_rpm,
            power_watts,
            last_change_epoch: state.last_change_epoch,
            effective_hysteresis_c: server.hysteresis_down_c,
            effective_dwell_seconds: server.min_step_hold_seconds,
            temp_slope_c_per_min: slope_c_per_min,
            extra_sdr_temps_c,
            external_sensors: ext_statuses,
            zones: build_all_zone_dtos(server, 0, &zone_eval.dtos),
            ..HostTickSnapshot::default()
        };
        return Ok((next, snap));
    }

    let mut saved_supermicro_mode = state.saved_supermicro_mode;
    if !server.monitor_only
        && server.bmc_vendor == BmcVendor::Supermicro
        && server.supermicro_auto_mode.is_none()
        && saved_supermicro_mode.is_none()
    {
        match read_supermicro_fan_mode(runner, server, timeout_seconds) {
            Ok(mode) if mode != 0x01 => {
                saved_supermicro_mode = Some(mode);
                log_line(&format!(
                    "[{}] captured supermicro auto fan mode=0x{mode:02x} ({})",
                    server.name,
                    supermicro_mode_name(mode)
                ));
            }
            Ok(mode) => {
                log_line(&format!(
                    "[{}] supermicro BMC already in mode=0x{mode:02x} (Full); emergency/shutdown will fall back to 0x00 (Standard) unless supermicro_auto_mode is configured",
                    server.name
                ));
            }
            Err(err) => {
                log_line(&format!(
                    "[{}] warning: unable to capture supermicro fan mode ({err}); emergency/shutdown will fall back to 0x00 (Standard)",
                    server.name
                ));
            }
        }
    }

    let emergency_release_temp = server.emergency_threshold_c - server.emergency_release_delta_c;
    let any_emergency = max_cpu >= server.emergency_threshold_c
        || exhaust_emergency
        || extra_sdr_emergency
        || ext_emergency
        || zone_eval.any_emergency;

    // Hard safety: thermal emergency OR failed fan when not force_static_mode.
    if any_emergency || (!failed_fans.is_empty() && !server.force_static_mode) {
        if server.force_static_mode {
            let emergency_idx = server.fan_curve.len() - 1;
            let mut emergency_fan = server.fan_curve[emergency_idx].fan_pct;
            if !failed_fans.is_empty() {
                emergency_fan = emergency_fan
                    .saturating_add(server.failed_fan_boost_pct)
                    .min(100);
            }
            apply_bmc_static(runner, server, emergency_fan, timeout_seconds)?;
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
            if let Some(w) = power_watts {
                payload.insert("power_watts".into(), Value::from(w));
            }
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
                inlet_boost_active: state.inlet_boost_active,
                exhaust_boost_active: state.exhaust_boost_active,
                saved_supermicro_mode,
                zone_states: state.zone_states.clone(),
            };
            let snap = HostTickSnapshot {
                mode: "static".to_string(),
                reason: "emergency-static-hold".to_string(),
                idrac_reachable: Some(true),
                chassis_power: Some("on".to_string()),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                cpu_temps_c,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: emergency_fan,
                band_index: emergency_idx,
                band_floor_c: server.fan_curve[emergency_idx].temp_gte_c,
                fans: fan_readings,
                failed_fans,
                max_fan_rpm,
                power_watts,
                last_change_epoch: now_epoch,
                adaptive_damping_level: damping_level,
                effective_hysteresis_c: eff_hyst,
                effective_dwell_seconds: eff_dwell,
                reversals_1h: reversals.len(),
                tuning_suggestion: build_hunting_suggestion(server, &reversals),
                temp_slope_c_per_min: slope_c_per_min,
                extra_sdr_temps_c,
                external_sensors: ext_statuses,
                ..HostTickSnapshot::default()
            };
            return Ok((next, snap));
        }

        let enter_reason = if !failed_fans.is_empty() && !any_emergency {
            "failed-fan-emergency"
        } else {
            "emergency-enter"
        };
        if state.mode != ControlMode::DellDynamic {
            apply_bmc_dynamic(runner, server, saved_supermicro_mode, timeout_seconds)?;
            let auto_desc = if server.bmc_vendor == BmcVendor::Supermicro {
                let m = effective_supermicro_auto_mode(server, saved_supermicro_mode);
                format!("supermicro-auto (0x{m:02x} {})", supermicro_mode_name(m))
            } else {
                "dell-dynamic".to_string()
            };
            log_line(&format!(
                "[{}] temp={}C mode={auto_desc} reason={enter_reason} threshold={}C",
                server.name, max_cpu, server.emergency_threshold_c
            ));

            let mut payload = Map::new();
            payload.insert("server".into(), Value::from(server.name.clone()));
            payload.insert("mode".into(), Value::from("dell-dynamic"));
            payload.insert("temp_c".into(), Value::from(max_cpu));
            payload.insert("reason".into(), Value::from(enter_reason));
            payload.insert(
                "threshold_c".into(),
                Value::from(server.emergency_threshold_c),
            );
            payload.insert("fan_pct".into(), Value::from(state.fan_pct));
            payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
            if let Some(w) = power_watts {
                payload.insert("power_watts".into(), Value::from(w));
            }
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
                inlet_boost_active: false,
                exhaust_boost_active: false,
                saved_supermicro_mode,
                zone_states: state.zone_states.clone(),
            };
            let snap = HostTickSnapshot {
                mode: "dell-dynamic".to_string(),
                reason: enter_reason.to_string(),
                idrac_reachable: Some(true),
                chassis_power: Some("on".to_string()),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                cpu_temps_c,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: state.fan_pct,
                band_index: state.band_index,
                band_floor_c: server.fan_curve[state.band_index].temp_gte_c,
                fans: fan_readings,
                failed_fans,
                max_fan_rpm,
                power_watts,
                last_change_epoch: now_epoch,
                adaptive_damping_level: damping_level,
                effective_hysteresis_c: eff_hyst,
                effective_dwell_seconds: eff_dwell,
                reversals_1h: reversals.len(),
                tuning_suggestion: build_hunting_suggestion(server, &reversals),
                temp_slope_c_per_min: slope_c_per_min,
                extra_sdr_temps_c,
                external_sensors: ext_statuses,
                ..HostTickSnapshot::default()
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
        if let Some(w) = power_watts {
            payload.insert("power_watts".into(), Value::from(w));
        }
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "dell-dynamic".to_string(),
            reason: "emergency-hold".to_string(),
            idrac_reachable: Some(true),
            chassis_power: Some("on".to_string()),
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
            failed_fans,
            max_fan_rpm,
            power_watts,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            temp_slope_c_per_min: slope_c_per_min,
            extra_sdr_temps_c,
            external_sensors: ext_statuses,
            ..HostTickSnapshot::default()
        };
        let mut next_state = state.clone();
        next_state.last_cpu_temp_c = Some(max_cpu);
        next_state.last_sample_epoch = now_epoch;
        next_state.temp_slope_c_per_min = slope_c_per_min;
        next_state.saved_supermicro_mode = saved_supermicro_mode;
        return Ok((next_state, snap));
    }

    // Check optional temporary override (`Dell Auto` mode hands off to iDRAC dynamic until TTL expires).
    let active_override = override_store.and_then(|s| s.get_active(&server.name, now_epoch));
    if let Some(ref ov) = active_override {
        if ov.mode == OverrideMode::DellAuto && failed_fans.is_empty() {
            if state.mode != ControlMode::DellDynamic {
                apply_bmc_dynamic(runner, server, saved_supermicro_mode, timeout_seconds)?;
            }
            log_line(&format!(
                "[{}] temp={}C mode=dell-dynamic reason=override-dell-auto ttl={}s",
                server.name,
                max_cpu,
                ov.remaining_seconds(now_epoch)
            ));
            let mut next_state = state.clone();
            next_state.mode = ControlMode::DellDynamic;
            next_state.initialized = true;
            next_state.last_cpu_temp_c = Some(max_cpu);
            next_state.last_sample_epoch = now_epoch;
            next_state.temp_slope_c_per_min = slope_c_per_min;
            next_state.saved_supermicro_mode = saved_supermicro_mode;
            let snap = HostTickSnapshot {
                mode: "dell-dynamic".to_string(),
                reason: "override-dell-auto".to_string(),
                idrac_reachable: Some(true),
                chassis_power: Some("on".to_string()),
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
                failed_fans,
                max_fan_rpm,
                power_watts,
                last_change_epoch: state.last_change_epoch,
                adaptive_damping_level: damping_level,
                effective_hysteresis_c: eff_hyst,
                effective_dwell_seconds: eff_dwell,
                reversals_1h: reversals.len(),
                tuning_suggestion: build_hunting_suggestion(server, &reversals),
                temp_slope_c_per_min: slope_c_per_min,
                extra_sdr_temps_c,
                external_sensors: ext_statuses,
                active_override: Some(ov.mode.as_label()),
                override_remaining_seconds: Some(ov.remaining_seconds(now_epoch)),
                ..HostTickSnapshot::default()
            };
            return Ok((next_state, snap));
        }
    }

    if state.mode == ControlMode::DellDynamic {
        if max_cpu <= emergency_release_temp && !zone_eval.any_above_emergency_release {
            let desired_idx = band_for_temp(max_cpu, &server.fan_curve);
            let (after_inlet, inlet_boost_active) = apply_inlet_boost_with_hysteresis(
                server,
                server.fan_curve[desired_idx].fan_pct,
                inlet_temp,
                state.inlet_boost_active,
            );
            let (desired_fan, exhaust_boost_active) = apply_exhaust_boost(
                server,
                after_inlet,
                exhaust_temp,
                inlet_temp,
                state.exhaust_boost_active,
            );
            let exit_headline_fan = if server.all_zones_independent() {
                zone_eval
                    .overrides
                    .iter()
                    .map(|(_, pct)| *pct)
                    .max()
                    .unwrap_or(desired_fan)
            } else {
                desired_fan
            };
            apply_bmc_static_with_zones(
                runner,
                server,
                desired_fan,
                &zone_eval.overrides,
                timeout_seconds,
            )?;
            log_line(&format!(
                "[{}] temp={}C mode=static fan={}% reason=emergency-exit release<={}C",
                server.name, max_cpu, exit_headline_fan, emergency_release_temp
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
            payload.insert("fan_pct".into(), Value::from(exit_headline_fan));
            payload.insert("band_index".into(), Value::from(desired_idx));
            payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
            if let Some(w) = power_watts {
                payload.insert("power_watts".into(), Value::from(w));
            }
            insert_cpu_temps(&mut payload, &cpu_temps_c);
            insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
            debug_logger.write_event(payload);

            let next = ServerState {
                mode: ControlMode::Static,
                band_index: desired_idx,
                fan_pct: exit_headline_fan,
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
                inlet_boost_active,
                exhaust_boost_active,
                saved_supermicro_mode,
                zone_states: zone_eval.next_states.clone(),
            };
            let zone_dtos = build_all_zone_dtos(server, desired_fan, &zone_eval.dtos);
            let snap = HostTickSnapshot {
                mode: "static".to_string(),
                reason: "emergency-exit".to_string(),
                idrac_reachable: Some(true),
                chassis_power: Some("on".to_string()),
                cpu_temp_c: Some(max_cpu),
                cpu_temps,
                cpu_temps_c,
                inlet_temp_c: inlet_temp,
                exhaust_temp_c: exhaust_temp,
                fan_pct: exit_headline_fan,
                band_index: desired_idx,
                band_floor_c: server.fan_curve[desired_idx].temp_gte_c,
                fans: fan_readings,
                failed_fans,
                max_fan_rpm,
                power_watts,
                last_change_epoch: now_epoch,
                adaptive_damping_level: damping_level,
                effective_hysteresis_c: eff_hyst,
                effective_dwell_seconds: eff_dwell,
                reversals_1h: reversals.len(),
                tuning_suggestion: build_hunting_suggestion(server, &reversals),
                temp_slope_c_per_min: slope_c_per_min,
                inlet_boost_active,
                exhaust_boost_active,
                extra_sdr_temps_c,
                external_sensors: ext_statuses,
                zones: zone_dtos,
                ..HostTickSnapshot::default()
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
        if let Some(w) = power_watts {
            payload.insert("power_watts".into(), Value::from(w));
        }
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "dell-dynamic".to_string(),
            reason: "await-recovery".to_string(),
            idrac_reachable: Some(true),
            chassis_power: Some("on".to_string()),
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
            failed_fans,
            max_fan_rpm,
            power_watts,
            last_change_epoch: state.last_change_epoch,
            loops_since_reassert: state.loops_since_reassert,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            temp_slope_c_per_min: slope_c_per_min,
            extra_sdr_temps_c,
            external_sensors: ext_statuses,
            ..HostTickSnapshot::default()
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

    let (desired_idx, raw_fan_pct, base_reason, next_pid_integral) = if server.control_strategy
        == ControlStrategy::Pid
    {
        if let Some(ref pid) = server.pid {
            let (pid_pct, next_int, pid_reason) =
                compute_pid_fan_pct(pid, &eval_state, max_cpu, slope_c_per_min, dt_secs);
            let idx = band_for_temp(max_cpu, &server.fan_curve);
            (idx, pid_pct, pid_reason, next_int)
        } else {
            let (idx, r) = maybe_change_band(server, &eval_state, max_cpu, now_epoch);
            (idx, server.fan_curve[idx].fan_pct, r, 0.0)
        }
    } else if server.curve_interpolation == CurveInterpolation::Linear {
        let pred_temp =
            effective_predictive_temp(max_cpu, slope_c_per_min, server.predictive_lead_seconds);
        let eval_temp = pred_temp.max(max_cpu);
        let target_pct = interpolate_curve_fan_pct(eval_temp, &server.fan_curve);
        let idx = band_for_temp(max_cpu, &server.fan_curve);
        if !eval_state.initialized {
            (idx, target_pct, "startup-init", 0.0)
        } else if target_pct > eval_state.fan_pct {
            if target_pct - eval_state.fan_pct >= server.min_fan_delta_pct
                || target_pct == server.fan_curve.last().map_or(100, |b| b.fan_pct)
            {
                (idx, target_pct, "linear-up", 0.0)
            } else {
                (idx, eval_state.fan_pct, "linear-hold", 0.0)
            }
        } else if target_pct < eval_state.fan_pct {
            let held_long_enough = (now_epoch - eval_state.last_change_epoch) >= eff_dwell as f64;
            if held_long_enough
                && (eval_state.fan_pct - target_pct >= server.min_fan_delta_pct
                    || target_pct == server.fan_curve[0].fan_pct)
            {
                (idx, target_pct, "linear-down", 0.0)
            } else {
                (idx, eval_state.fan_pct, "hold down", 0.0)
            }
        } else {
            (idx, eval_state.fan_pct, "linear-hold", 0.0)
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

    let (after_inlet, inlet_boost_active) = apply_inlet_boost_with_hysteresis(
        server,
        raw_fan_pct,
        inlet_temp,
        state.inlet_boost_active,
    );
    let (mut desired_fan, exhaust_boost_active) = apply_exhaust_boost(
        server,
        after_inlet,
        exhaust_temp,
        inlet_temp,
        state.exhaust_boost_active,
    );

    let mut reason_parts: Vec<String> = vec![base_reason.to_string()];
    if inlet_boost_active && !base_reason.contains("inlet") {
        reason_parts.push("inlet-boost".to_string());
    }
    if exhaust_boost_active {
        reason_parts.push("exhaust-boost".to_string());
    }

    // Max-duty arbitration across secondary iDRAC SDR sensors and external GPU/NVMe/HDD sensors.
    if extra_sdr_fan_pct > desired_fan {
        desired_fan = extra_sdr_fan_pct;
        reason_parts.push("extra-sdr".to_string());
    }
    if ext_fan_pct > desired_fan {
        desired_fan = ext_fan_pct;
        reason_parts.push("external-sensor".to_string());
    }

    // Apply time-of-day quiet/boost schedule (unless a failed fan is active).
    let mut active_schedule_name: Option<String> = None;
    if !server.schedules.is_empty() && failed_fans.is_empty() {
        let (day, min) = local_day_min.unwrap_or_else(current_local_day_minute);
        if let Some(rule) = active_schedule_at(&server.schedules, day, min) {
            active_schedule_name = Some(rule.name.clone());
            let floor = server.fan_curve.first().map_or(10, |b| b.fan_pct);
            let scheduled = rule.apply_to_fan_pct(desired_fan, floor);
            if scheduled != desired_fan {
                desired_fan = scheduled;
                reason_parts.push(format!("schedule:{}", rule.name));
            }
        }
    }

    // Apply temporary profile/manual override (unless a failed fan is active).
    let mut zone_eval = zone_eval;
    let mut active_override_label: Option<String> = None;
    let mut override_rem_secs: Option<u64> = None;
    if let Some(ref ov) = active_override {
        active_override_label = Some(ov.mode.as_label());
        override_rem_secs = Some(ov.remaining_seconds(now_epoch));
        if failed_fans.is_empty() {
            let floor = server.fan_curve.first().map_or(10, |b| b.fan_pct);
            let top = server.fan_curve.last().map_or(50, |b| b.fan_pct);
            let (ov_pct, _) = apply_override_to_fan_pct(ov.mode, desired_fan, floor, top);
            if ov_pct != desired_fan {
                desired_fan = ov_pct;
                reason_parts.push(format!("override:{}", ov.mode.as_label()));
            }
            for (fan_id, z_pct) in &mut zone_eval.overrides {
                if let Some(zone_cfg) = server.fan_zones.iter().find(|z| z.fan_id == *fan_id) {
                    let z_floor = zone_cfg.fan_curve.first().map_or(10, |b| b.fan_pct);
                    let z_top = zone_cfg.fan_curve.last().map_or(50, |b| b.fan_pct);
                    let min_b = zone_cfg.min_pct.unwrap_or(1);
                    let max_b = zone_cfg.max_pct.unwrap_or(100).max(min_b);
                    let (mut z_ov, _) = apply_override_to_fan_pct(ov.mode, *z_pct, z_floor, z_top);
                    z_ov = z_ov.clamp(min_b, max_b);
                    if z_ov != *z_pct {
                        *z_pct = z_ov;
                        if let Some(dto) = zone_eval.dtos.iter_mut().find(|d| d.fan_id == *fan_id) {
                            dto.fan_pct = z_ov;
                            dto.reason = format!("{}+override:{}", dto.reason, ov.mode.as_label());
                        }
                    }
                }
            }
        }
    }

    // Hard safety: under force_static_mode, a failed/stalled fan ALWAYS boosts remaining fans.
    if !failed_fans.is_empty() {
        let top = server.fan_curve.last().map_or(50, |b| b.fan_pct);
        desired_fan = desired_fan
            .saturating_add(server.failed_fan_boost_pct)
            .max(top)
            .min(100);
        reason_parts.push("failed-fan-boost".to_string());
        for (fan_id, z_pct) in &mut zone_eval.overrides {
            let z_top = server
                .fan_zones
                .iter()
                .find(|z| z.fan_id == *fan_id)
                .and_then(|z| z.fan_curve.last())
                .map_or(50, |b| b.fan_pct);
            let boosted = z_pct
                .saturating_add(server.failed_fan_boost_pct)
                .max(z_top)
                .min(100);
            if boosted != *z_pct {
                *z_pct = boosted;
                if let Some(dto) = zone_eval.dtos.iter_mut().find(|d| d.fan_id == *fan_id) {
                    dto.fan_pct = boosted;
                    dto.reason = format!("{}+failed-fan-boost", dto.reason);
                }
            }
        }
    }

    // Re-derive zone change detection after overrides / failed-fan boost so steady overrides
    // do not re-write IPMI every tick, while entering or leaving an override writes immediately.
    if !zone_eval.overrides.is_empty() {
        zone_eval.any_changed = false;
        for &(fan_id, z_pct) in &zone_eval.overrides {
            let prev = state.zone_states.get(&fan_id);
            let changed = prev.is_none_or(|p| !p.initialized || p.fan_pct != z_pct);
            if changed {
                zone_eval.any_changed = true;
            }
            if let Some(st) = zone_eval.next_states.get_mut(&fan_id) {
                st.fan_pct = z_pct;
                st.last_change_epoch = if changed {
                    now_epoch
                } else {
                    prev.map_or(now_epoch, |p| p.last_change_epoch)
                };
            }
        }
    }

    let combined_reason = reason_parts.join("+");

    let zone_dtos = build_all_zone_dtos(server, desired_fan, &zone_eval.dtos);
    let headline_fan_pct = if server.all_zones_independent() {
        zone_eval
            .overrides
            .iter()
            .map(|(_, pct)| *pct)
            .max()
            .unwrap_or(desired_fan)
    } else {
        desired_fan
    };
    let primary_changed = !server.all_zones_independent() && desired_fan != eval_state.fan_pct;

    if !eval_state.initialized || primary_changed || zone_eval.any_changed {
        let mut next_dir = eval_state.last_step_direction;
        if eval_state.initialized
            && !server.all_zones_independent()
            && server.control_strategy == ControlStrategy::Curve
            && server.curve_interpolation == CurveInterpolation::Step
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

        apply_bmc_static_with_zones(
            runner,
            server,
            desired_fan,
            &zone_eval.overrides,
            timeout_seconds,
        )?;
        let write_reason = if !primary_changed && eval_state.initialized && zone_eval.any_changed {
            format!("{combined_reason}+zone-step")
        } else {
            combined_reason
        };
        log_line(&format!(
            "[{}] temp={}C mode=static fan={}% reason={} band={}",
            server.name, max_cpu, headline_fan_pct, write_reason, desired_idx
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("static"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from(write_reason.clone()));
        payload.insert("fan_pct".into(), Value::from(headline_fan_pct));
        payload.insert("band_index".into(), Value::from(desired_idx));
        payload.insert(
            "band_floor_c".into(),
            Value::from(server.fan_curve[desired_idx].temp_gte_c),
        );
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        if let Some(w) = power_watts {
            payload.insert("power_watts".into(), Value::from(w));
        }
        if damping_level > 0 {
            payload.insert("adaptive_damping_level".into(), Value::from(damping_level));
        }
        if inlet_boost_active {
            payload.insert("inlet_boost".into(), Value::from(true));
        }
        if exhaust_boost_active {
            payload.insert("exhaust_boost".into(), Value::from(true));
        }
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        insert_zones_and_external_temps(&mut payload, &zone_dtos, &ext_statuses);
        debug_logger.write_event(payload);

        let next = ServerState {
            mode: ControlMode::Static,
            band_index: desired_idx,
            fan_pct: headline_fan_pct,
            last_change_epoch: if primary_changed || !eval_state.initialized {
                now_epoch
            } else {
                state.last_change_epoch
            },
            loops_since_reassert: 0,
            initialized: true,
            last_step_direction: next_dir,
            recent_reversals: reversals.clone(),
            adaptive_damping_level: damping_level,
            last_cpu_temp_c: Some(max_cpu),
            last_sample_epoch: now_epoch,
            temp_slope_c_per_min: slope_c_per_min,
            pid_integral: next_pid_integral,
            inlet_boost_active,
            exhaust_boost_active,
            saved_supermicro_mode,
            zone_states: zone_eval.next_states,
        };
        let snap = HostTickSnapshot {
            mode: "static".to_string(),
            reason: write_reason,
            idrac_reachable: Some(true),
            chassis_power: Some("on".to_string()),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            cpu_temps_c,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: headline_fan_pct,
            band_index: desired_idx,
            band_floor_c: server.fan_curve[desired_idx].temp_gte_c,
            fans: fan_readings,
            failed_fans,
            max_fan_rpm,
            power_watts,
            last_change_epoch: next.last_change_epoch,
            loops_since_reassert: 0,
            adaptive_damping_level: damping_level,
            effective_hysteresis_c: eff_hyst,
            effective_dwell_seconds: eff_dwell,
            reversals_1h: reversals.len(),
            tuning_suggestion: build_hunting_suggestion(server, &reversals),
            temp_slope_c_per_min: slope_c_per_min,
            inlet_boost_active,
            exhaust_boost_active,
            extra_sdr_temps_c,
            external_sensors: ext_statuses,
            zones: zone_dtos,
            active_schedule: active_schedule_name,
            active_override: active_override_label,
            override_remaining_seconds: override_rem_secs,
        };
        return Ok((next, snap));
    }

    // Re-assert periodically to avoid drift while reducing unnecessary IPMI writes.
    let mut loops_since_reassert = state.loops_since_reassert + 1;
    let mut reason = combined_reason;

    if rpm_guard_exceeded {
        apply_bmc_static_with_zones(
            runner,
            server,
            state.fan_pct,
            &zone_eval.overrides,
            timeout_seconds,
        )?;
        loops_since_reassert = 0;
        reason = format!("{reason}-rpm-guard-reassert");
    }

    if loops_since_reassert >= server.reassert_static_every_loops.max(1) {
        apply_bmc_static_with_zones(
            runner,
            server,
            state.fan_pct,
            &zone_eval.overrides,
            timeout_seconds,
        )?;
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
    if let Some(w) = power_watts {
        payload.insert("power_watts".into(), Value::from(w));
    }
    if damping_level > 0 {
        payload.insert("adaptive_damping_level".into(), Value::from(damping_level));
    }
    if inlet_boost_active {
        payload.insert("inlet_boost".into(), Value::from(true));
    }
    if exhaust_boost_active {
        payload.insert("exhaust_boost".into(), Value::from(true));
    }
    let hold_zone_dtos = build_all_zone_dtos(server, state.fan_pct, &zone_eval.dtos);
    insert_cpu_temps(&mut payload, &cpu_temps_c);
    insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
    insert_zones_and_external_temps(&mut payload, &hold_zone_dtos, &ext_statuses);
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
        inlet_boost_active,
        exhaust_boost_active,
        saved_supermicro_mode,
        zone_states: zone_eval.next_states,
    };
    let snap = HostTickSnapshot {
        mode: state.mode.as_str().to_string(),
        reason,
        idrac_reachable: Some(true),
        chassis_power: Some("on".to_string()),
        cpu_temp_c: Some(max_cpu),
        cpu_temps,
        cpu_temps_c,
        inlet_temp_c: inlet_temp,
        exhaust_temp_c: exhaust_temp,
        fan_pct: state.fan_pct,
        band_index: eval_state.band_index,
        band_floor_c: server.fan_curve[eval_state.band_index].temp_gte_c,
        fans: fan_readings,
        failed_fans,
        max_fan_rpm,
        power_watts,
        last_change_epoch: state.last_change_epoch,
        loops_since_reassert,
        adaptive_damping_level: damping_level,
        effective_hysteresis_c: eff_hyst,
        effective_dwell_seconds: eff_dwell,
        reversals_1h: reversals.len(),
        tuning_suggestion: build_hunting_suggestion(server, &reversals),
        temp_slope_c_per_min: slope_c_per_min,
        inlet_boost_active,
        exhaust_boost_active,
        extra_sdr_temps_c,
        external_sensors: ext_statuses,
        zones: zone_dtos,
        active_schedule: active_schedule_name,
        active_override: active_override_label,
        override_remaining_seconds: override_rem_secs,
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
        let preserve_zones: Vec<(u8, u8)> = if server.shutdown_fan_pct.is_none() {
            live_state
                .map(|st| {
                    st.zone_states
                        .iter()
                        .filter(|(_, zs)| zs.initialized)
                        .map(|(&id, zs)| (id, zs.fan_pct))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        apply_bmc_static_with_zones(runner, server, safety_fan, &preserve_zones, host_timeout).map(
            |()| {
                log_line(&format!(
                    "[{}] mode=static fan={}% reason={reason}",
                    server.name, safety_fan
                ));
            },
        )
    } else {
        let saved_mode = live_state.and_then(|st| st.saved_supermicro_mode);
        apply_bmc_dynamic(runner, server, saved_mode, host_timeout).map(|()| {
            let auto_desc = if server.bmc_vendor == BmcVendor::Supermicro {
                let m = effective_supermicro_auto_mode(server, saved_mode);
                format!("supermicro-auto (0x{m:02x} {})", supermicro_mode_name(m))
            } else {
                "dell-dynamic".to_string()
            };
            log_line(&format!(
                "[{}] mode={auto_desc} reason=shutdown-safety",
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
