//! Core thermal control loop orchestration, JSONL debug logging, and shutdown safety.
//!
//! Internal submodules (public items re-exported below):
//! - `math` — Curve stepping, linear interpolation, predictive velocity, PID, and anti-hunting.
//! - `zones` — Sensor matching, extra SDR arbitration, and independent per-zone evaluation.

mod math;
mod zones;

use math::prune_and_evaluate_damping;
pub use math::*;
use zones::{
    build_all_zone_dtos, evaluate_extra_sdr_sensors, evaluate_independent_zones,
    extract_ambient_temps, find_fan_zone_for_fan,
};

use crate::chassis::ChassisPollState;
use crate::config::{
    BmcVendor, ControlStrategy, CurveInterpolation, DebugLogMode, IpmiInterface, ServerConfig,
};
use crate::external::{
    evaluate_external_sensors_with_zone_isolation, ExternalSensorStatus, ExternalTempStore,
};
use crate::ipmi::{
    apply_bmc_dynamic, apply_bmc_static, apply_bmc_static_with_zones,
    effective_supermicro_auto_mode, parse_chassis_power_status, parse_fan_sensors,
    parse_power_watts, parse_temperature_sensors_with_filter, read_supermicro_fan_mode,
    supermicro_mode_name, ChassisPowerState, IpmiRunner,
};
use crate::probe::sanitize_command_error;
use crate::redfish::{
    apply_dell_redfish_thermal_profile_with_fallback, get_dell_redfish_thermal_profile,
    map_desired_dell_redfish_profile, patch_dell_redfish_thermal_profile,
    poll_redfish_telemetry_with_runner, CurlRedfishRunner, DellFanSpeedOffset, DellThermalProfile,
    RedfishRunner,
};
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
use std::sync::{Arc, RwLock};
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlMode {
    #[default]
    Static,
    DellDynamic,
    RedfishProfile,
    MonitorOnly,
}

impl ControlMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ControlMode::Static => "static",
            ControlMode::DellDynamic => "dell-dynamic",
            ControlMode::RedfishProfile => "redfish-profile",
            ControlMode::MonitorOnly => "monitor-only",
        }
    }
}

/// Active peer-emergency pre-cool directive for a host in a shared thermal group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPrecoolRequest {
    pub group: String,
    pub peer_host: String,
    pub boost_pct: u8,
}

type ThermalGroupStateMap = HashMap<String, (String, BTreeMap<String, bool>)>;

/// Thread-safe coordinator tracking thermal-emergency states per thermal group across concurrent
/// per-host worker threads.
#[derive(Debug, Clone, Default)]
pub struct ThermalGroupCoordinator {
    /// `group_lower -> (canonical_group_name, server_name -> in_emergency)`
    inner: Arc<RwLock<ThermalGroupStateMap>>,
}

impl ThermalGroupCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn report_emergency(&self, group: &str, server_name: &str, in_emergency: bool) {
        let clean = group.trim();
        if clean.is_empty() {
            return;
        }
        let key = clean.to_ascii_lowercase();
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry(key)
            .or_insert_with(|| (clean.to_string(), BTreeMap::new()));
        if in_emergency {
            entry.1.insert(server_name.to_string(), true);
        } else {
            entry.1.remove(server_name);
        }
    }

    pub fn clear_server(&self, server_name: &str) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for (_, members) in guard.values_mut() {
            members.remove(server_name);
        }
    }

    /// Return `Some((canonical_group, peer_server_name))` if any other host in `group` is
    /// currently in thermal emergency.
    pub fn peer_in_emergency(
        &self,
        group: &str,
        self_server_name: &str,
    ) -> Option<(String, String)> {
        let clean = group.trim();
        if clean.is_empty() {
            return None;
        }
        let key = clean.to_ascii_lowercase();
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let (canonical, members) = guard.get(&key)?;
        for (peer, &emerg) in members {
            if emerg && peer != self_server_name {
                return Some((canonical.clone(), peer.clone()));
            }
        }
        None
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
    /// True while a thermal-group neighbor emergency pre-cool floor is active or holding dwell.
    pub group_precool_active: bool,
    /// Per-zone runtime state for independent `fan_zones` curves keyed by `fan_id`.
    pub zone_states: BTreeMap<u8, ZoneState>,
    /// Epoch until which a `min_fan_rpm_guard` static boost floor is held to prevent sawtooth cycling.
    pub min_rpm_boost_until_epoch: f64,
    /// Latched primary static duty floor while holding a `min_fan_rpm_guard` boost.
    pub min_rpm_boost_primary_floor: u8,
    /// Per-zone latched duty floors while holding a `min_fan_rpm_guard` boost.
    pub min_rpm_boost_zone_floors: BTreeMap<u8, u8>,
    /// Dell Redfish thermal profile captured on startup so graceful shutdown restores it cleanly.
    pub redfish_initial_profile: Option<DellThermalProfile>,
    /// Dell Redfish fan-speed offset captured on startup.
    pub redfish_initial_offset: Option<DellFanSpeedOffset>,
    /// Currently active Dell Redfish thermal profile.
    pub redfish_current_profile: Option<DellThermalProfile>,
    /// Currently active Dell Redfish fan-speed offset.
    pub redfish_current_offset: Option<DellFanSpeedOffset>,
    /// Epoch timestamp of the last Dell Redfish thermal-profile PATCH write (for dwell gating).
    pub redfish_last_patch_epoch: f64,
    /// Set to true if the iDRAC model rejected `SoundCap` so subsequent ticks map straight to `Default`.
    pub redfish_soundcap_unsupported: bool,
    /// Decoupled slow-cadence chassis health / SEL polling state.
    pub chassis_poll: ChassisPollState,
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
            || reason.contains("group-precool")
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
    } else if server.is_dell_redfish_profile_control() {
        ControlMode::RedfishProfile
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
        group_precool_active: false,
        zone_states: BTreeMap::new(),
        redfish_initial_profile: None,
        redfish_initial_offset: None,
        redfish_current_profile: None,
        redfish_current_offset: None,
        redfish_last_patch_epoch: 0.0,
        redfish_soundcap_unsupported: false,
        chassis_poll: ChassisPollState::default(),
        ..ServerState::default()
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

fn json_opt_u32(val: Option<u32>) -> Value {
    match val {
        Some(v) => Value::from(v),
        None => Value::Null,
    }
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

/// Safe lookup for `server.fan_curve[idx].fan_pct`, falling back cleanly when `fan_curve` is
/// empty (e.g., all-independent-zones or PID-only configs) or shortened by a live hot-reload.
fn band_pct_or(server: &ServerConfig, idx: usize, fallback: u8) -> u8 {
    server
        .fan_curve
        .get(idx)
        .or_else(|| server.fan_curve.last())
        .map_or(fallback, |b| b.fan_pct)
}

/// Safe lookup for `server.fan_curve[idx].temp_gte_c`, returning `0` when `fan_curve` is empty.
fn band_floor_or_zero(server: &ServerConfig, idx: usize) -> i32 {
    server
        .fan_curve
        .get(idx)
        .or_else(|| server.fan_curve.last())
        .map_or(0, |b| b.temp_gte_c)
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
    control_server_coordinated(
        runner,
        server,
        state,
        timeout_seconds,
        debug_logger,
        now_epoch,
        external_store,
        override_store,
        local_day_min,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn control_server_coordinated<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    state: &ServerState,
    timeout_seconds: u64,
    debug_logger: &mut DebugLogger,
    now_epoch: f64,
    external_store: Option<&ExternalTempStore>,
    override_store: Option<&OverrideStore>,
    local_day_min: Option<(u8, u16)>,
    peer_precool: Option<&GroupPrecoolRequest>,
) -> Result<(ServerState, HostTickSnapshot), String> {
    control_server_coordinated_with_redfish(
        runner,
        &CurlRedfishRunner,
        server,
        state,
        timeout_seconds,
        debug_logger,
        now_epoch,
        external_store,
        override_store,
        local_day_min,
        peer_precool,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn control_server_coordinated_with_redfish<R: IpmiRunner, RF: RedfishRunner>(
    runner: &R,
    redfish_runner: &RF,
    server: &ServerConfig,
    state: &ServerState,
    timeout_seconds: u64,
    debug_logger: &mut DebugLogger,
    now_epoch: f64,
    external_store: Option<&ExternalTempStore>,
    override_store: Option<&OverrideStore>,
    local_day_min: Option<(u8, u16)>,
    peer_precool: Option<&GroupPrecoolRequest>,
) -> Result<(ServerState, HostTickSnapshot), String> {
    // Poll thermal & fan telemetry via Redfish REST or IPMI SDR.
    let (cpu_sensors, all_temps, parsed_fans, power_watts, pre_chassis_power) = if server
        .ipmi_interface
        == IpmiInterface::Redfish
    {
        let rf = poll_redfish_telemetry_with_runner(redfish_runner, server, timeout_seconds)?;
        (
            rf.cpu_sensors,
            rf.all_temps,
            rf.fans,
            rf.power_watts,
            rf.chassis_power,
        )
    } else {
        let (sdr, fan_sdr, watts) = if server.ipmi_batch_mode {
            let mut cmds: Vec<&[&str]> =
                vec![&["sdr", "type", "temperature"], &["sdr", "type", "fan"]];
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
        let (cpu_s, all_t) = parse_temperature_sensors_with_filter(&sdr, &server.control_sensors);
        let fans = parse_fan_sensors(&fan_sdr);
        (cpu_s, all_t, fans, watts, None)
    };

    let cpu_temps: Vec<i32> = cpu_sensors.iter().map(|(_, t)| *t).collect();
    let cpu_temps_c: BTreeMap<String, i32> = cpu_sensors.into_iter().collect();
    let (inlet_temp, exhaust_temp) = extract_ambient_temps(
        &all_temps,
        server.inlet_sensor.as_deref(),
        server.exhaust_sensor.as_deref(),
    );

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
        let chassis_power = pre_chassis_power.or_else(|| {
            if server.ipmi_interface == IpmiInterface::Redfish {
                None
            } else {
                runner
                    .run(server, &["chassis", "power", "status"], timeout_seconds)
                    .ok()
                    .and_then(|out| parse_chassis_power_status(&out))
            }
        });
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
    // Separate true hardware faults (0 RPM or SDR degraded status) from healthy (`ok`, >0 RPM)
    // fans dipping below a user-configured `min_fan_rpm_guard` — handing an `ok` fan back to BMC
    // auto mode (e.g. Supermicro Standard/Optimal) can slow that fan further and deadlock forever.
    let mut hardware_failed_fans: Vec<String> = Vec::new();
    let mut min_rpm_guard_fans: Vec<String> = Vec::new();
    let mut min_rpm_affected_zones: HashSet<u8> = HashSet::new();
    let mut min_rpm_unmapped = false;

    for f in &parsed_fans {
        let zone = find_fan_zone_for_fan(server, &f.name);
        let min_guard = zone
            .and_then(|z| z.min_fan_rpm_guard)
            .or(server.min_fan_rpm_guard);
        let desc = format!("{} ({} RPM, {})", f.name, f.rpm, f.status);
        if server.detect_failed_fans && f.degraded {
            hardware_failed_fans.push(desc);
        } else if min_guard.is_some_and(|min_g| f.rpm < min_g) {
            min_rpm_guard_fans.push(desc);
            if let Some(z) = zone {
                min_rpm_affected_zones.insert(z.fan_id);
            } else {
                min_rpm_unmapped = true;
            }
        }
    }
    let mut failed_fans: Vec<String> =
        Vec::with_capacity(hardware_failed_fans.len() + min_rpm_guard_fans.len());
    failed_fans.extend(hardware_failed_fans.iter().cloned());
    failed_fans.extend(min_rpm_guard_fans.iter().cloned());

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
            group_precool_active: false,
            zone_states: state.zone_states.clone(),
            redfish_initial_profile: state.redfish_initial_profile,
            redfish_initial_offset: state.redfish_initial_offset,
            redfish_current_profile: state.redfish_current_profile,
            redfish_current_offset: state.redfish_current_offset,
            redfish_last_patch_epoch: state.redfish_last_patch_epoch,
            redfish_soundcap_unsupported: state.redfish_soundcap_unsupported,
            chassis_poll: state.chassis_poll.clone(),
            ..ServerState::default()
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

    // Dell iDRAC9 (>= 3.34) & iDRAC10 active control via Redfish Thermal Profiles.
    if server.is_dell_redfish_profile_control() {
        let any_emergency = max_cpu >= server.emergency_threshold_c
            || exhaust_emergency
            || extra_sdr_emergency
            || ext_emergency
            || zone_eval.any_emergency;
        let is_emerg = any_emergency || !failed_fans.is_empty();

        let mut rf_initial_profile = state.redfish_initial_profile;
        let mut rf_initial_offset = state.redfish_initial_offset;
        let mut rf_current_profile = state.redfish_current_profile;
        let mut rf_current_offset = state.redfish_current_offset;
        let mut rf_last_patch_epoch = state.redfish_last_patch_epoch;
        let mut rf_soundcap_unsupported = state.redfish_soundcap_unsupported;

        // Capture initial Dell iDRAC profile on startup so graceful shutdown restores it cleanly.
        if rf_initial_profile.is_none() {
            match get_dell_redfish_thermal_profile(redfish_runner, server, timeout_seconds) {
                Ok(initial) => {
                    log_line(&format!(
                        "[{}] captured initial Dell Redfish thermal profile={} offset={}",
                        server.name,
                        initial.profile.as_str(),
                        initial.fan_speed_offset.map_or("unknown", |o| o.as_str())
                    ));
                    rf_initial_profile = Some(initial.profile);
                    rf_initial_offset = initial.fan_speed_offset;
                    if rf_current_profile.is_none() {
                        rf_current_profile = Some(initial.profile);
                        rf_current_offset = initial.fan_speed_offset;
                    }
                }
                Err(err) => {
                    log_line(&format!(
                        "[{}] warning: unable to read initial Dell Redfish thermal profile ({err}); will restore Default on shutdown",
                        server.name
                    ));
                    rf_initial_profile = Some(DellThermalProfile::Default);
                }
            }
        }

        let desired_idx = band_for_temp(max_cpu, &server.fan_curve);
        let raw_fan_pct = server.fan_curve.get(desired_idx).map_or(25, |b| b.fan_pct);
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
        if extra_sdr_fan_pct > desired_fan {
            desired_fan = extra_sdr_fan_pct;
        }
        if ext_fan_pct > desired_fan {
            desired_fan = ext_fan_pct;
        }

        let mut active_schedule_name: Option<String> = None;
        let mut quiet_schedule_active = false;
        if !server.schedules.is_empty() && !is_emerg {
            let (day, min) = local_day_min.unwrap_or_else(current_local_day_minute);
            if let Some(rule) = active_schedule_at(&server.schedules, day, min) {
                active_schedule_name = Some(rule.name.clone());
                let floor = server.fan_curve.first().map_or(10, |b| b.fan_pct);
                desired_fan = rule.apply_to_fan_pct(desired_fan, floor);
                quiet_schedule_active =
                    rule.fan_offset_pct < 0 || rule.max_fan_pct.is_some_and(|m| m <= 25);
            }
        }

        let active_override = override_store.and_then(|s| s.get_active(&server.name, now_epoch));
        let mut active_override_label: Option<String> = None;
        let mut override_rem_secs: Option<u64> = None;
        if let Some(ref ov) = active_override {
            active_override_label = Some(ov.mode.as_label());
            override_rem_secs = Some(ov.remaining_seconds(now_epoch));
            if !is_emerg {
                let floor = server.fan_curve.first().map_or(10, |b| b.fan_pct);
                let top = server.fan_curve.last().map_or(70, |b| b.fan_pct);
                let (ov_pct, _) = apply_override_to_fan_pct(ov.mode, desired_fan, floor, top);
                desired_fan = ov_pct;
            }
        }

        let mut group_precool_active_next = false;
        let mut group_precool_group_snap: Option<String> = None;
        let mut group_precool_peer_snap: Option<String> = None;
        if let Some(pc) = peer_precool.filter(|p| p.boost_pct > 0) {
            if pc.boost_pct > desired_fan {
                desired_fan = pc.boost_pct.min(100);
                group_precool_active_next = true;
                group_precool_group_snap = Some(pc.group.clone());
                group_precool_peer_snap = Some(pc.peer_host.clone());
            }
        }

        let (desired_profile, desired_offset) = map_desired_dell_redfish_profile(
            desired_fan,
            any_emergency,
            !failed_fans.is_empty(),
            active_override.as_ref().map(|o| o.mode),
            quiet_schedule_active,
            rf_soundcap_unsupported,
        );

        let same_profile =
            rf_current_profile == Some(desired_profile) && rf_current_offset == desired_offset;
        let dwell_elapsed = rf_last_patch_epoch <= 0.0
            || (now_epoch - rf_last_patch_epoch) >= server.redfish_profile_dwell_seconds as f64;

        let mut last_change_epoch = state.last_change_epoch;
        let reason = if same_profile {
            if is_emerg {
                "redfish-emergency-hold".to_string()
            } else {
                "redfish-profile-hold".to_string()
            }
        } else if !is_emerg && !dwell_elapsed {
            "redfish-profile-dwell-hold".to_string()
        } else {
            let (applied, soundcap_rejected) = apply_dell_redfish_thermal_profile_with_fallback(
                redfish_runner,
                server,
                desired_profile,
                desired_offset,
                timeout_seconds,
            )?;
            if soundcap_rejected {
                rf_soundcap_unsupported = true;
                log_line(&format!(
                    "[{}] iDRAC rejected SoundCap thermal profile; gracefully fell back to Default",
                    server.name
                ));
            }
            rf_current_profile = Some(applied);
            rf_current_offset = desired_offset;
            rf_last_patch_epoch = now_epoch;
            last_change_epoch = now_epoch;
            if is_emerg {
                format!("redfish-emergency:{}", applied.as_str())
            } else if soundcap_rejected {
                "redfish-profile:Default+soundcap-fallback".to_string()
            } else {
                format!("redfish-profile:{}", applied.as_str())
            }
        };

        let active_prof_str = rf_current_profile
            .unwrap_or(desired_profile)
            .as_str()
            .to_string();
        let active_off_str = rf_current_offset.map(|o| o.as_str().to_string());
        log_line(&format!(
            "[{}] temp={}C mode=redfish-profile profile={} offset={} reason={}",
            server.name,
            max_cpu,
            active_prof_str,
            active_off_str.as_deref().unwrap_or("Off"),
            reason
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("redfish-profile"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from(reason.clone()));
        payload.insert("fan_pct".into(), Value::from(desired_fan));
        payload.insert("band_index".into(), Value::from(desired_idx));
        payload.insert(
            "redfish_profile".into(),
            Value::from(active_prof_str.clone()),
        );
        if let Some(ref off) = active_off_str {
            payload.insert("redfish_fan_speed_offset".into(), Value::from(off.clone()));
        }
        payload.insert("max_fan_rpm".into(), json_opt_u32(max_fan_rpm));
        if let Some(w) = power_watts {
            payload.insert("power_watts".into(), Value::from(w));
        }
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        debug_logger.write_event(payload);

        let next = ServerState {
            mode: ControlMode::RedfishProfile,
            band_index: desired_idx,
            fan_pct: desired_fan,
            last_change_epoch,
            loops_since_reassert: 0,
            initialized: true,
            last_step_direction: 0,
            recent_reversals: reversals,
            adaptive_damping_level: damping_level,
            last_cpu_temp_c: Some(max_cpu),
            last_sample_epoch: now_epoch,
            temp_slope_c_per_min: slope_c_per_min,
            pid_integral: 0.0,
            inlet_boost_active,
            exhaust_boost_active,
            saved_supermicro_mode: state.saved_supermicro_mode,
            group_precool_active: group_precool_active_next,
            zone_states: state.zone_states.clone(),
            redfish_initial_profile: rf_initial_profile,
            redfish_initial_offset: rf_initial_offset,
            redfish_current_profile: rf_current_profile,
            redfish_current_offset: rf_current_offset,
            redfish_last_patch_epoch: rf_last_patch_epoch,
            redfish_soundcap_unsupported: rf_soundcap_unsupported,
            chassis_poll: state.chassis_poll.clone(),
            ..ServerState::default()
        };
        let snap = HostTickSnapshot {
            mode: "redfish-profile".to_string(),
            reason,
            idrac_reachable: Some(true),
            chassis_power: Some("on".to_string()),
            cpu_temp_c: Some(max_cpu),
            cpu_temps,
            cpu_temps_c,
            inlet_temp_c: inlet_temp,
            exhaust_temp_c: exhaust_temp,
            fan_pct: desired_fan,
            band_index: desired_idx,
            band_floor_c: server
                .fan_curve
                .get(desired_idx)
                .map_or(0, |b| b.temp_gte_c),
            fans: fan_readings,
            failed_fans,
            max_fan_rpm,
            power_watts,
            last_change_epoch,
            effective_hysteresis_c: server.hysteresis_down_c,
            effective_dwell_seconds: server.redfish_profile_dwell_seconds,
            temp_slope_c_per_min: slope_c_per_min,
            inlet_boost_active,
            exhaust_boost_active,
            extra_sdr_temps_c,
            external_sensors: ext_statuses,
            active_schedule: active_schedule_name,
            active_override: active_override_label,
            override_remaining_seconds: override_rem_secs,
            group_precool_group: group_precool_group_snap,
            group_precool_peer: group_precool_peer_snap,
            redfish_profile: Some(active_prof_str),
            redfish_fan_speed_offset: active_off_str,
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

    // Hard safety: thermal emergency OR true hardware fan fault when not force_static_mode.
    // Note: `min_rpm_guard_fans` (healthy `ok` fans with RPM > 0 below `min_fan_rpm_guard`) are
    // handled by active static duty boosting below rather than handing off to BMC auto mode.
    if any_emergency || (!hardware_failed_fans.is_empty() && !server.force_static_mode) {
        if server.force_static_mode {
            let emergency_idx = server.fan_curve.len().saturating_sub(1);
            let fallback_emerg_fan = server
                .pid
                .as_ref()
                .map(|p| p.max_fan_pct)
                .or_else(|| {
                    server
                        .fan_zones
                        .iter()
                        .filter_map(|z| z.fan_curve.last().map(|b| b.fan_pct))
                        .max()
                })
                .unwrap_or(100);
            let mut emergency_fan = band_pct_or(server, emergency_idx, fallback_emerg_fan);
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

            let emergency_zone_dtos: Vec<ZoneStatusDto> =
                build_all_zone_dtos(server, emergency_fan, &zone_eval.dtos)
                    .into_iter()
                    .map(|mut dto| {
                        dto.fan_pct = emergency_fan;
                        dto.reason = "emergency-static-hold".to_string();
                        dto
                    })
                    .collect();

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
            insert_zones_and_external_temps(&mut payload, &emergency_zone_dtos, &ext_statuses);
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
                group_precool_active: false,
                zone_states: state.zone_states.clone(),
                ..ServerState::default()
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
                band_floor_c: band_floor_or_zero(server, emergency_idx),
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
                zones: emergency_zone_dtos,
                ..HostTickSnapshot::default()
            };
            return Ok((next, snap));
        }

        let is_failed_fan_only = !hardware_failed_fans.is_empty() && !any_emergency;
        let enter_reason = if is_failed_fan_only {
            "failed-fan-emergency"
        } else {
            "emergency-enter"
        };
        let hold_reason = if is_failed_fan_only {
            "failed-fan-hold"
        } else {
            "emergency-hold"
        };
        let bmc_auto_zone_dtos = build_all_zone_dtos(server, state.fan_pct, &zone_eval.dtos);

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
            insert_zones_and_external_temps(&mut payload, &bmc_auto_zone_dtos, &ext_statuses);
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
                group_precool_active: false,
                zone_states: state.zone_states.clone(),
                ..ServerState::default()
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
                band_floor_c: band_floor_or_zero(server, state.band_index),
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
                zones: bmc_auto_zone_dtos,
                ..HostTickSnapshot::default()
            };
            return Ok((next, snap));
        }

        log_line(&format!(
            "[{}] temp={}C mode=dell-dynamic reason={hold_reason} threshold={}C",
            server.name, max_cpu, server.emergency_threshold_c
        ));

        let mut payload = Map::new();
        payload.insert("server".into(), Value::from(server.name.clone()));
        payload.insert("mode".into(), Value::from("dell-dynamic"));
        payload.insert("temp_c".into(), Value::from(max_cpu));
        payload.insert("reason".into(), Value::from(hold_reason));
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
        insert_zones_and_external_temps(&mut payload, &bmc_auto_zone_dtos, &ext_statuses);
        debug_logger.write_event(payload);

        let snap = HostTickSnapshot {
            mode: "dell-dynamic".to_string(),
            reason: hold_reason.to_string(),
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
            zones: bmc_auto_zone_dtos,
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
                zones: build_all_zone_dtos(server, state.fan_pct, &zone_eval.dtos),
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
                band_pct_or(server, desired_idx, state.fan_pct.max(20)),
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
                group_precool_active: false,
                zone_states: zone_eval.next_states.clone(),
                ..ServerState::default()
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
                band_floor_c: band_floor_or_zero(server, desired_idx),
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
        let await_zone_dtos = build_all_zone_dtos(server, state.fan_pct, &zone_eval.dtos);
        insert_cpu_temps(&mut payload, &cpu_temps_c);
        insert_ambient_temps(&mut payload, inlet_temp, exhaust_temp);
        insert_zones_and_external_temps(&mut payload, &await_zone_dtos, &ext_statuses);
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
            zones: await_zone_dtos,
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
    // Clamp band_index safely in case a hot-reload shortened `fan_curve` (or `fan_curve` is empty
    // for PID-only / all-independent-zones configs).
    eval_state.band_index = eval_state
        .band_index
        .min(server.fan_curve.len().saturating_sub(1));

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
            (
                idx,
                band_pct_or(server, idx, eval_state.fan_pct.max(20)),
                r,
                0.0,
            )
        }
    } else if server.fan_curve.is_empty() {
        let fallback_pct = zone_eval
            .overrides
            .iter()
            .map(|(_, pct)| *pct)
            .max()
            .unwrap_or(eval_state.fan_pct.max(20));
        (
            0,
            fallback_pct,
            if !eval_state.initialized {
                "startup-init"
            } else {
                "hold band"
            },
            0.0,
        )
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
                    || target_pct == server.fan_curve.first().map_or(10, |b| b.fan_pct))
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
                band_pct_or(server, pred_idx, eval_state.fan_pct.max(20)),
                "predictive band up",
                0.0,
            )
        } else {
            let (idx, r) = maybe_change_band(server, &eval_state, max_cpu, now_epoch);
            (
                idx,
                band_pct_or(server, idx, eval_state.fan_pct.max(20)),
                r,
                0.0,
            )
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

    // Thermal-group neighbor emergency pre-cool floor (skipped for monitor_only which returned above).
    // Clears cleanly with normal dwell once the peer recovers.
    let mut group_precool_active_next = false;
    let mut group_precool_group_snap: Option<String> = None;
    let mut group_precool_peer_snap: Option<String> = None;
    if let Some(pc) = peer_precool.filter(|p| p.boost_pct > 0) {
        if pc.boost_pct > desired_fan {
            desired_fan = pc.boost_pct.min(100);
            reason_parts.push(format!("group-precool:{}", pc.group));
            group_precool_active_next = true;
            group_precool_group_snap = Some(pc.group.clone());
            group_precool_peer_snap = Some(pc.peer_host.clone());
        }
        for (fan_id, z_pct) in &mut zone_eval.overrides {
            if pc.boost_pct > *z_pct {
                *z_pct = pc.boost_pct.min(100);
                if let Some(dto) = zone_eval.dtos.iter_mut().find(|d| d.fan_id == *fan_id) {
                    dto.fan_pct = *z_pct;
                    dto.reason = format!("{}+group-precool:{}", dto.reason, pc.group);
                }
            }
        }
    } else if state.group_precool_active && desired_fan < eval_state.fan_pct {
        let held_long_enough = (now_epoch - eval_state.last_change_epoch) >= eff_dwell as f64;
        if !held_long_enough {
            desired_fan = eval_state.fan_pct;
            group_precool_active_next = true;
            reason_parts.push("hold-precool-dwell".to_string());
        }
    }

    // Hard safety:
    // - True hardware-failed fans (under force_static_mode) boost ALL fans to at least curve top + boost.
    // - Healthy (`ok`, >0 RPM) fans dipping below `min_fan_rpm_guard` stay in static mode (never
    //   handing off to BMC auto which can slow the fan further and deadlock) and boost static duty
    //   on the affected zone(s), latching through dwell (`min-rpm-guard-hold`) to avoid sawtooth cycling.
    let mut next_min_rpm_until = 0.0_f64;
    let mut next_min_rpm_primary_floor = 0_u8;
    let mut next_min_rpm_zone_floors: BTreeMap<u8, u8> = BTreeMap::new();

    if !hardware_failed_fans.is_empty() {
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
    } else if !min_rpm_guard_fans.is_empty() {
        let step_pct = server.failed_fan_boost_pct.max(10);
        next_min_rpm_until = now_epoch + eff_dwell.max(60) as f64;
        if !server.all_zones_independent() {
            let top = server.fan_curve.last().map_or(50, |b| b.fan_pct);
            let base = if state.initialized {
                state.min_rpm_boost_primary_floor.max(desired_fan)
            } else {
                desired_fan
            };
            let boosted = base.saturating_add(step_pct).max(top).min(100);
            desired_fan = boosted;
            next_min_rpm_primary_floor = boosted;
        }
        for (fan_id, z_pct) in &mut zone_eval.overrides {
            if min_rpm_unmapped || min_rpm_affected_zones.contains(fan_id) {
                let prev_floor = state
                    .min_rpm_boost_zone_floors
                    .get(fan_id)
                    .copied()
                    .unwrap_or(0);
                let boosted = prev_floor.max(*z_pct).saturating_add(step_pct).min(100);
                *z_pct = boosted;
                next_min_rpm_zone_floors.insert(*fan_id, boosted);
                if let Some(dto) = zone_eval.dtos.iter_mut().find(|d| d.fan_id == *fan_id) {
                    dto.fan_pct = boosted;
                    dto.reason = format!("{}+min-rpm-guard-boost", dto.reason);
                }
            } else if now_epoch < state.min_rpm_boost_until_epoch {
                if let Some(&prev_floor) = state.min_rpm_boost_zone_floors.get(fan_id) {
                    if prev_floor > *z_pct {
                        *z_pct = prev_floor;
                        next_min_rpm_zone_floors.insert(*fan_id, prev_floor);
                        if let Some(dto) = zone_eval.dtos.iter_mut().find(|d| d.fan_id == *fan_id) {
                            dto.fan_pct = prev_floor;
                            dto.reason = format!("{}+min-rpm-guard-hold", dto.reason);
                        }
                    }
                }
            }
        }
        reason_parts.push("min-rpm-guard-boost".to_string());
    } else if now_epoch < state.min_rpm_boost_until_epoch {
        let mut holding_any = false;
        if !server.all_zones_independent() && state.min_rpm_boost_primary_floor > desired_fan {
            desired_fan = state.min_rpm_boost_primary_floor;
            next_min_rpm_primary_floor = state.min_rpm_boost_primary_floor;
            holding_any = true;
        }
        for (fan_id, z_pct) in &mut zone_eval.overrides {
            if let Some(&floor) = state.min_rpm_boost_zone_floors.get(fan_id) {
                if floor > *z_pct {
                    *z_pct = floor;
                    next_min_rpm_zone_floors.insert(*fan_id, floor);
                    holding_any = true;
                    if let Some(dto) = zone_eval.dtos.iter_mut().find(|d| d.fan_id == *fan_id) {
                        dto.fan_pct = floor;
                        dto.reason = format!("{}+min-rpm-guard-hold", dto.reason);
                    }
                }
            }
        }
        if holding_any {
            next_min_rpm_until = state.min_rpm_boost_until_epoch;
            reason_parts.push("min-rpm-guard-hold".to_string());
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
            Value::from(band_floor_or_zero(server, desired_idx)),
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
            group_precool_active: group_precool_active_next,
            zone_states: zone_eval.next_states,
            min_rpm_boost_until_epoch: next_min_rpm_until,
            min_rpm_boost_primary_floor: next_min_rpm_primary_floor,
            min_rpm_boost_zone_floors: next_min_rpm_zone_floors,
            ..ServerState::default()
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
            band_floor_c: band_floor_or_zero(server, desired_idx),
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
            group_precool_group: group_precool_group_snap,
            group_precool_peer: group_precool_peer_snap,
            ..HostTickSnapshot::default()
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
        Value::from(band_floor_or_zero(server, eval_state.band_index)),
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
        group_precool_active: group_precool_active_next,
        zone_states: zone_eval.next_states,
        min_rpm_boost_until_epoch: next_min_rpm_until,
        min_rpm_boost_primary_floor: next_min_rpm_primary_floor,
        min_rpm_boost_zone_floors: next_min_rpm_zone_floors,
        ..ServerState::default()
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
        band_floor_c: band_floor_or_zero(server, eval_state.band_index),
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
        group_precool_group: group_precool_group_snap,
        group_precool_peer: group_precool_peer_snap,
        ..HostTickSnapshot::default()
    };
    Ok((next, snap))
}

fn apply_shutdown_for_one_with_redfish<R: IpmiRunner, RF: RedfishRunner>(
    runner: &R,
    redfish_runner: &RF,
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
    if server.is_dell_redfish_profile_control() {
        let restore_profile = live_state
            .and_then(|st| st.redfish_initial_profile)
            .unwrap_or(DellThermalProfile::Default);
        let restore_offset = live_state
            .and_then(|st| st.redfish_initial_offset)
            .or(Some(DellFanSpeedOffset::Off));
        match patch_dell_redfish_thermal_profile(
            redfish_runner,
            server,
            restore_profile,
            restore_offset,
            host_timeout,
        ) {
            Ok(()) => log_line(&format!(
                "[{}] mode=redfish-profile profile={} offset={} reason=shutdown-restore",
                server.name,
                restore_profile.as_str(),
                restore_offset.map_or("Off", |o| o.as_str())
            )),
            Err(err) => log_line(&format!("[{}] shutdown-error={err}", server.name)),
        }
        return;
    }
    let result = if server.force_static_mode {
        let floor = server
            .fan_curve
            .first()
            .map(|b| b.fan_pct)
            .or_else(|| server.pid.as_ref().map(|p| p.min_fan_pct))
            .unwrap_or(20);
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
    apply_shutdown_safety_with_states_and_redfish(
        runner,
        &CurlRedfishRunner,
        enabled_servers,
        live_states,
        default_timeout_seconds,
    );
}

pub fn apply_shutdown_safety_with_states_and_redfish<R: IpmiRunner, RF: RedfishRunner>(
    runner: &R,
    redfish_runner: &RF,
    enabled_servers: &[ServerConfig],
    live_states: Option<&HashMap<String, ServerState>>,
    default_timeout_seconds: u64,
) {
    log_line(
        "Stop or time limit reached. Applying shutdown safety profile for all enabled servers.",
    );
    for server in enabled_servers {
        let st = live_states.and_then(|m| m.get(&server.name));
        apply_shutdown_for_one_with_redfish(
            runner,
            redfish_runner,
            server,
            st,
            default_timeout_seconds,
        );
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
    apply_shutdown_safety_parallel_with_redfish(
        runner,
        &CurlRedfishRunner,
        enabled_servers,
        live_states,
        default_timeout_seconds,
    );
}

/// Apply shutdown safety profiles concurrently across all enabled hosts with an explicit
/// [`RedfishRunner`] (for mockable Dell Redfish shutdown restore tests).
pub fn apply_shutdown_safety_parallel_with_redfish<
    R: IpmiRunner + Sync,
    RF: RedfishRunner + Sync,
>(
    runner: &R,
    redfish_runner: &RF,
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
                apply_shutdown_for_one_with_redfish(
                    runner,
                    redfish_runner,
                    server,
                    st,
                    default_timeout_seconds,
                );
            });
        }
    });
}
