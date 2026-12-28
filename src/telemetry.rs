use crate::advisor::{
    compute_curve_advice, compute_thermal_health_hints_with_threshold, CurveAdvice,
    ThermalHealthHint, ThermalHealthSample, ThermalSample, SOCKET_SKEW_HINT_THRESHOLD_C,
};
use crate::baseline::is_baseline_drift_hint_code;
use crate::chassis::{ChassisHealthEvent, ChassisHealthSnapshot};
use crate::config::{ControlStrategy, ControllerConfig, HaRole, ServerConfig, UiProfile};
use crate::controller::timestamp_now;
use crate::external::ExternalSensorStatus;
use crate::probe::{sanitize_command_error, scrub_text};
use crate::settings::PendingConfirmView;
use crate::summary::{discover_log_files, LogSummary};
use jiff::{civil::DateTime as CivilDateTime, tz::TimeZone, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::Path;

const MAX_HISTORY_POINTS_PER_HOST: usize = 2_880; // 24h at 30s intervals
const MAX_FLEET_EVENTS: usize = 200;
const LIVE_HEALTH_HINT_WINDOW_SECONDS: f64 = 14_400.0; // trailing 4h window so hints clear after maintenance

/// Returns `true` only when a genuine thermal emergency is active.
/// Explicitly excludes user-requested `override-dell-auto`, hardware `failed-fan-emergency` /
/// `failed-fan-hold` (when temperatures remain below `emergency_threshold_c`), and
/// `min-rpm-guard-boost` / `min-rpm-guard-hold`.
pub fn is_thermal_emergency_state(
    mode: &str,
    reason: &str,
    cpu_temp_c: Option<i32>,
    emergency_threshold_c: i32,
) -> bool {
    if cpu_temp_c.is_some_and(|t| t >= emergency_threshold_c) {
        return true;
    }
    if matches!(
        reason,
        "override-dell-auto" | "failed-fan-emergency" | "failed-fan-hold"
    ) {
        return false;
    }
    matches!(
        reason,
        "emergency-enter"
            | "emergency-hold"
            | "emergency-static-hold"
            | "await-recovery"
            | "monitor-emergency"
    ) || reason.starts_with("redfish-emergency")
        || (mode == "dell-dynamic" && !reason.starts_with("failed-fan"))
}

pub fn compute_socket_skew_c(cpu_temps_c: &BTreeMap<String, i32>) -> Option<i32> {
    if cpu_temps_c.len() < 2 {
        return None;
    }
    let min_t = *cpu_temps_c.values().min()?;
    let max_t = *cpu_temps_c.values().max()?;
    Some(max_t - min_t)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FanReading {
    pub name: String,
    pub rpm: u32,
    pub status: String,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
}

impl FanReading {
    pub fn ok(name: impl Into<String>, rpm: u32) -> Self {
        Self {
            name: name.into(),
            rpm,
            status: "ok".to_string(),
            degraded: rpm == 0,
            zone: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ZoneStatusDto {
    pub fan_id: u8,
    pub name: String,
    pub independent: bool,
    pub fan_pct: u8,
    pub temp_c: Option<i32>,
    pub stale: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fans: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fan_curve: Vec<FanBandDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve_interpolation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_threshold_c: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FanBandDto {
    pub temp_gte_c: i32,
    pub fan_pct: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostWarning {
    pub level: String, // "info" | "warn" | "crit"
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPoint {
    pub ts: String,
    pub epoch: f64,
    pub mode: String,
    pub reason: String,
    pub cpu_temp_c: Option<i32>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub cpu_temps_c: BTreeMap<String, i32>,
    pub inlet_temp_c: Option<i32>,
    pub exhaust_temp_c: Option<i32>,
    pub fan_pct: Option<u8>,
    pub band_index: Option<usize>,
    pub max_fan_rpm: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_watts: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub zone_fan_pct: BTreeMap<String, u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub zone_temp_c: BTreeMap<String, i32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub external_temps_c: BTreeMap<String, i32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimelineEvent {
    pub ts: String,
    pub epoch: f64,
    pub server_index: usize,
    pub server: String,
    pub level: String, // "info" | "warn" | "crit"
    pub mode: String,
    pub reason: String,
    pub detail: String,
}

/// Snapshot produced by a single `control_server` cycle.
#[derive(Debug, Clone, Default)]
pub struct HostTickSnapshot {
    pub mode: String,
    pub reason: String,
    pub idrac_reachable: Option<bool>,
    pub chassis_power: Option<String>,
    pub cpu_temp_c: Option<i32>,
    pub cpu_temps: Vec<i32>,
    pub cpu_temps_c: BTreeMap<String, i32>,
    pub inlet_temp_c: Option<i32>,
    pub exhaust_temp_c: Option<i32>,
    pub fan_pct: u8,
    pub band_index: usize,
    pub band_floor_c: i32,
    pub fans: Vec<FanReading>,
    pub failed_fans: Vec<String>,
    pub max_fan_rpm: Option<u32>,
    pub power_watts: Option<u32>,
    pub last_change_epoch: f64,
    pub loops_since_reassert: u32,
    pub adaptive_damping_level: u8,
    pub effective_hysteresis_c: i32,
    pub effective_dwell_seconds: u64,
    pub reversals_1h: usize,
    pub tuning_suggestion: Option<String>,
    pub temp_slope_c_per_min: f64,
    pub inlet_boost_active: bool,
    pub exhaust_boost_active: bool,
    pub extra_sdr_temps_c: BTreeMap<String, i32>,
    pub external_sensors: Vec<ExternalSensorStatus>,
    pub zones: Vec<ZoneStatusDto>,
    pub active_schedule: Option<String>,
    pub active_override: Option<String>,
    pub override_remaining_seconds: Option<u64>,
    pub group_precool_group: Option<String>,
    pub group_precool_peer: Option<String>,
    pub redfish_profile: Option<String>,
    pub redfish_fan_speed_offset: Option<String>,
    pub chassis_health: Option<ChassisHealthSnapshot>,
}

/// Screenshot-safe live host state (never stores or serializes iDRAC IPs, usernames, or passwords).
#[derive(Debug, Clone, Serialize)]
pub struct LiveHostSnapshot {
    pub index: usize,
    pub name: String,
    pub mode: String,
    pub reason: String,
    pub idrac_reachable: Option<bool>,
    pub chassis_power: Option<String>,
    pub last_updated_ts: Option<String>,
    pub last_updated_epoch: f64,
    pub cpu_temp_c: Option<i32>,
    pub cpu_temps: Vec<i32>,
    pub cpu_temps_c: BTreeMap<String, i32>,
    pub cpu_socket_skew_c: Option<i32>,
    pub inlet_temp_c: Option<i32>,
    pub exhaust_temp_c: Option<i32>,
    pub fan_pct: u8,
    pub band_index: usize,
    pub band_floor_c: i32,
    pub fans: Vec<FanReading>,
    pub failed_fans: Vec<String>,
    pub max_fan_rpm: Option<u32>,
    pub power_watts: Option<u32>,
    pub last_change_epoch: f64,
    pub min_step_hold_seconds: u64,
    pub hysteresis_down_c: i32,
    pub effective_hysteresis_c: i32,
    pub effective_dwell_seconds: u64,
    pub adaptive_damping_level: u8,
    pub auto_damp_hunting: bool,
    pub max_step_down_bands: Option<usize>,
    pub reversals_1h: usize,
    pub tuning_suggestion: Option<String>,
    pub temp_slope_c_per_min: f64,
    pub inlet_boost_active: bool,
    pub exhaust_boost_active: bool,
    pub extra_sdr_temps_c: BTreeMap<String, i32>,
    pub external_sensors: Vec<ExternalSensorStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<ZoneStatusDto>,
    pub top_level_curve_unused: bool,
    pub active_schedule: Option<String>,
    pub active_override: Option<String>,
    pub override_remaining_seconds: Option<u64>,
    pub rack: Option<String>,
    pub u_position: Option<u8>,
    pub u_height: u8,
    pub thermal_group: Option<String>,
    pub tags: Vec<String>,
    pub group_precool_group: Option<String>,
    pub group_precool_peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redfish_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redfish_fan_speed_offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chassis_health: Option<ChassisHealthSnapshot>,
    pub curve_interpolation: String,
    pub control_strategy: String,
    pub pid_target_temp_c: Option<i32>,
    pub pid_deadband_c: Option<i32>,
    pub pid_min_fan_pct: Option<u8>,
    pub pid_max_fan_pct: Option<u8>,
    pub curve_advice: Option<CurveAdvice>,
    pub thermal_health_hints: Vec<ThermalHealthHint>,
    #[serde(skip_serializing)]
    pub baseline_drift_hints: Vec<ThermalHealthHint>,
    #[serde(skip_serializing)]
    pub thermal_hints_enabled: bool,
    #[serde(skip_serializing)]
    pub thermal_hint_skew_threshold_c: Option<i32>,
    pub emergency_threshold_c: i32,
    pub emergency_release_delta_c: i32,
    pub monitor_only: bool,
    pub bmc_vendor: String,
    pub force_static_mode: bool,
    pub shutdown_fan_pct: Option<u8>,
    pub max_fan_rpm_guard: Option<u32>,
    pub min_fan_rpm_guard: Option<u32>,
    pub reassert_static_every_loops: u32,
    pub loops_since_reassert: u32,
    pub pre_static_raw_commands_count: usize,
    pub fan_curve: Vec<FanBandDto>,
    pub last_error: Option<String>,
    pub consecutive_errors: u32,
    pub warnings: Vec<HostWarning>,
    pub ipmi_errors_total: u64,
    pub rpm_guard_reasserts_total: u64,
    pub band_ups_total: u64,
    pub band_downs_total: u64,
    #[serde(skip_serializing)]
    pub history: VecDeque<HistoryPoint>,
}

/// Match step-up transition reasons regardless of predictive prefix or `+inlet-boost` suffixes.
pub fn is_step_up_reason(reason: &str) -> bool {
    let base = reason.split('+').next().unwrap_or(reason);
    matches!(
        base,
        "band up" | "predictive band up" | "pid-up" | "linear-up"
    )
}

/// Match step-down transition reasons regardless of `+inlet-boost` suffixes.
pub fn is_step_down_reason(reason: &str) -> bool {
    let base = reason.split('+').next().unwrap_or(reason);
    matches!(base, "band down" | "pid-down" | "linear-down")
}

impl LiveHostSnapshot {
    pub fn from_config(index: usize, server: &ServerConfig) -> Self {
        let floor = server.fan_curve.first().map_or(0, |b| b.temp_gte_c);
        let fan_pct = if server.monitor_only {
            0
        } else {
            server.fan_curve.first().map_or(20, |b| b.fan_pct)
        };
        let (pid_target, pid_db, pid_min, pid_max) = match &server.pid {
            Some(p) if server.control_strategy == ControlStrategy::Pid => (
                Some(p.target_temp_c),
                Some(p.deadband_c),
                Some(p.min_fan_pct),
                Some(p.max_fan_pct),
            ),
            _ => (None, None, None, None),
        };
        Self {
            index,
            name: server.name.clone(),
            mode: "initializing".to_string(),
            reason: "awaiting-first-sweep".to_string(),
            idrac_reachable: None,
            chassis_power: None,
            last_updated_ts: None,
            last_updated_epoch: 0.0,
            cpu_temp_c: None,
            cpu_temps: Vec::new(),
            cpu_temps_c: BTreeMap::new(),
            cpu_socket_skew_c: None,
            inlet_temp_c: None,
            exhaust_temp_c: None,
            fan_pct,
            band_index: 0,
            band_floor_c: floor,
            fans: Vec::new(),
            failed_fans: Vec::new(),
            max_fan_rpm: None,
            power_watts: None,
            last_change_epoch: 0.0,
            min_step_hold_seconds: server.min_step_hold_seconds,
            hysteresis_down_c: server.hysteresis_down_c,
            effective_hysteresis_c: server.hysteresis_down_c,
            effective_dwell_seconds: server.min_step_hold_seconds,
            adaptive_damping_level: 0,
            auto_damp_hunting: server.auto_damp_hunting,
            max_step_down_bands: server.max_step_down_bands,
            reversals_1h: 0,
            tuning_suggestion: None,
            temp_slope_c_per_min: 0.0,
            inlet_boost_active: false,
            exhaust_boost_active: false,
            extra_sdr_temps_c: BTreeMap::new(),
            external_sensors: Vec::new(),
            zones: Vec::new(),
            top_level_curve_unused: server.top_level_curve_unused,
            active_schedule: None,
            active_override: None,
            override_remaining_seconds: None,
            rack: server.rack.clone(),
            u_position: server.u_position,
            u_height: server.effective_u_height(),
            thermal_group: server.effective_thermal_group().map(str::to_string),
            tags: server.tags.clone(),
            group_precool_group: None,
            group_precool_peer: None,
            redfish_profile: None,
            redfish_fan_speed_offset: None,
            chassis_health: None,
            curve_interpolation: server.curve_interpolation.as_str().to_string(),
            control_strategy: server.control_strategy.as_str().to_string(),
            pid_target_temp_c: pid_target,
            pid_deadband_c: pid_db,
            pid_min_fan_pct: pid_min,
            pid_max_fan_pct: pid_max,
            curve_advice: None,
            thermal_health_hints: Vec::new(),
            baseline_drift_hints: Vec::new(),
            thermal_hints_enabled: server.thermal_hints_enabled,
            thermal_hint_skew_threshold_c: server.thermal_hint_skew_threshold_c,
            emergency_threshold_c: server.emergency_threshold_c,
            emergency_release_delta_c: server.emergency_release_delta_c,
            monitor_only: server.monitor_only,
            bmc_vendor: server.bmc_vendor.as_str().to_string(),
            force_static_mode: server.force_static_mode,
            shutdown_fan_pct: server.shutdown_fan_pct,
            max_fan_rpm_guard: server.max_fan_rpm_guard,
            min_fan_rpm_guard: server.min_fan_rpm_guard,
            reassert_static_every_loops: server.reassert_static_every_loops,
            loops_since_reassert: 0,
            pre_static_raw_commands_count: server.pre_static_raw_commands.len(),
            fan_curve: server
                .fan_curve
                .iter()
                .map(|b| FanBandDto {
                    temp_gte_c: b.temp_gte_c,
                    fan_pct: b.fan_pct,
                })
                .collect(),
            last_error: None,
            consecutive_errors: 0,
            warnings: Vec::new(),
            ipmi_errors_total: 0,
            rpm_guard_reasserts_total: 0,
            band_ups_total: 0,
            band_downs_total: 0,
            history: VecDeque::new(),
        }
    }

    pub fn is_thermal_emergency(&self) -> bool {
        is_thermal_emergency_state(
            &self.mode,
            &self.reason,
            self.cpu_temp_c,
            self.emergency_threshold_c,
        )
    }

    pub fn recompute_warnings(&mut self) {
        let mut warnings = Vec::new();

        if self.mode == "error" {
            let detail = self.last_error.as_deref().unwrap_or("IPMI error");
            let bmc_lbl = if self.bmc_vendor == "dell" {
                "iDRAC"
            } else {
                "BMC"
            };
            warnings.push(HostWarning {
                level: "crit".to_string(),
                code: "ipmi-error".to_string(),
                message: format!("{bmc_lbl} unreachable — IPMI communication failed ({detail})"),
            });
        }

        if !self.failed_fans.is_empty() {
            let (level, code, msg) = if self.reason.contains("min-rpm-guard") {
                (
                    "warn",
                    "min-rpm-guard",
                    format!(
                        "Fan below min_fan_rpm_guard ({}) — static duty boosted for thermal safety",
                        self.failed_fans.join(", ")
                    ),
                )
            } else if self.mode == "dell-dynamic" {
                (
                    "crit",
                    "failed-fan",
                    format!(
                        "Failed or stalled fan detected ({}) — handed off to BMC automatic control",
                        self.failed_fans.join(", ")
                    ),
                )
            } else {
                (
                    "crit",
                    "failed-fan",
                    format!(
                        "Failed or stalled fan detected ({}) — remaining fans boosted for thermal safety",
                        self.failed_fans.join(", ")
                    ),
                )
            };
            warnings.push(HostWarning {
                level: level.to_string(),
                code: code.to_string(),
                message: msg,
            });
        }

        if let Some(ref ch) = self.chassis_health {
            if ch.psu_healthy == Some(false)
                || ch.psu_redundancy.as_ref().is_some_and(|r| !r.ok)
                || ch.psus.iter().any(|p| p.present && !p.ok)
            {
                let detail = ch
                    .psu_redundancy
                    .as_ref()
                    .map(|r| {
                        format!(
                            "PSU redundancy {} ({}/{} OK)",
                            r.status, r.ok_count, r.total_count
                        )
                    })
                    .unwrap_or_else(|| "Chassis power supply fault detected".to_string());
                warnings.push(HostWarning {
                    level: "crit".to_string(),
                    code: "psu-fault".to_string(),
                    message: detail,
                });
            }
            if let Some(latest) = ch.recent_sel_alerts.first() {
                warnings.push(HostWarning {
                    level: latest.severity.clone(),
                    code: "sel-critical".to_string(),
                    message: format!(
                        "New SEL hardware alert ({}): {}",
                        latest.category, latest.message
                    ),
                });
            }
        }

        if self.is_thermal_emergency() {
            let msg = if self.monitor_only {
                format!(
                    "CPU temperature reached alert threshold ({}C) in monitor-only mode",
                    self.emergency_threshold_c
                )
            } else {
                format!(
                    "Thermal emergency active (threshold {}C)",
                    self.emergency_threshold_c
                )
            };
            warnings.push(HostWarning {
                level: "crit".to_string(),
                code: "emergency-thermal".to_string(),
                message: msg,
            });
        }

        if !self.monitor_only && self.group_precool_group.is_some() {
            let grp = self.group_precool_group.as_deref().unwrap_or("group");
            let peer = self.group_precool_peer.as_deref().unwrap_or("peer");
            warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "group-precool".to_string(),
                message: format!(
                    "Peer {peer} in {grp} in emergency — neighbor pre-cool floor active ({}%)",
                    self.fan_pct
                ),
            });
        }

        if !self.monitor_only
            && (self.reason.contains("rpm-guard-reassert")
                || self
                    .max_fan_rpm_guard
                    .zip(self.max_fan_rpm)
                    .is_some_and(|(guard, rpm)| rpm > guard))
        {
            warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "rpm-guard".to_string(),
                message: format!(
                    "Fan RPM exceeded guard ({} > {} RPM); static control reasserted",
                    self.max_fan_rpm.unwrap_or(0),
                    self.max_fan_rpm_guard.unwrap_or(0)
                ),
            });
        }

        let stale_ext: Vec<&str> = self
            .external_sensors
            .iter()
            .filter(|s| s.stale)
            .map(|s| s.name.as_str())
            .collect();
        if !stale_ext.is_empty() {
            warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "external-sensor-stale".to_string(),
                message: format!(
                    "External sensor stale ({}) — applying safe fallback fan floor",
                    stale_ext.join(", ")
                ),
            });
        }

        let stale_zones: Vec<&str> = self
            .zones
            .iter()
            .filter(|z| z.independent && z.stale)
            .map(|z| z.name.as_str())
            .collect();
        if !stale_zones.is_empty() {
            warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "zone-sensor-stale".to_string(),
                message: format!(
                    "Zone sensor stale or missing ({}) — applying zone fallback fan duty",
                    stale_zones.join(", ")
                ),
            });
        }

        if !self.monitor_only && self.top_level_curve_unused {
            warnings.push(HostWarning {
                level: "info".to_string(),
                code: "top-level-curve-unused".to_string(),
                message: "All configured zones use independent fan_zones curves — top-level fan_curve is unused".to_string(),
            });
        }

        // Direction-reversal hunting detection (eliminates false positives on monotonic workload ramps).
        if self.reversals_1h >= 3 {
            if self.adaptive_damping_level > 0 {
                warnings.push(HostWarning {
                    level: "info".to_string(),
                    code: "adaptive-damping".to_string(),
                    message: format!(
                        "Adaptive anti-hunting active (L{}: {}C hyst, {}s dwell) after {} reversals in the last hour",
                        self.adaptive_damping_level,
                        self.effective_hysteresis_c,
                        self.effective_dwell_seconds,
                        self.reversals_1h
                    ),
                });
            } else {
                warnings.push(HostWarning {
                    level: "warn".to_string(),
                    code: "band-hunting".to_string(),
                    message: format!(
                        "{} up/down band reversals in the last hour — consider increasing hysteresis or enabling auto_damp_hunting",
                        self.reversals_1h
                    ),
                });
            }
        }

        if self.mode == "skip" {
            match self.chassis_power.as_deref() {
                Some("off") => warnings.push(HostWarning {
                    level: "info".to_string(),
                    code: "host-powered-off".to_string(),
                    message: "Host is powered off (iDRAC reachable & online; no fan writes while off)"
                        .to_string(),
                }),
                Some("on") => warnings.push(HostWarning {
                    level: "warn".to_string(),
                    code: "no-cpu-sensors-host-on".to_string(),
                    message: "Host is powered ON (iDRAC reachable), but no CPU temperature sensors reported — host may be booting/POSTing or control_sensors filter did not match"
                        .to_string(),
                }),
                _ => warnings.push(HostWarning {
                    level: "info".to_string(),
                    code: "host-standby".to_string(),
                    message: "No CPU temperature sensors active (iDRAC reachable; host likely powered off)"
                        .to_string(),
                }),
            }
        }

        self.warnings = warnings;
    }

    pub fn push_history(&mut self, point: HistoryPoint) {
        if self.history.len() >= MAX_HISTORY_POINTS_PER_HOST {
            self.history.pop_front();
        }
        self.history.push_back(point);
    }

    pub fn recompute_thermal_health_hints(&mut self) {
        if !self.thermal_hints_enabled {
            self.thermal_health_hints.clear();
            return;
        }
        let newest_epoch = self.history.iter().map(|p| p.epoch).fold(0.0_f64, f64::max);
        let cutoff = if newest_epoch > LIVE_HEALTH_HINT_WINDOW_SECONDS {
            newest_epoch - LIVE_HEALTH_HINT_WINDOW_SECONDS
        } else {
            0.0
        };
        let samples: Vec<ThermalHealthSample> = self
            .history
            .iter()
            .filter(|pt| pt.epoch >= cutoff)
            .filter_map(|pt| {
                Some(ThermalHealthSample {
                    epoch: pt.epoch,
                    cpu_temp_c: pt.cpu_temp_c?,
                    cpu_temps_c: pt.cpu_temps_c.clone(),
                    inlet_temp_c: pt.inlet_temp_c,
                    fan_pct: pt.fan_pct,
                })
            })
            .collect();
        let skew_thresh = self
            .thermal_hint_skew_threshold_c
            .unwrap_or(SOCKET_SKEW_HINT_THRESHOLD_C);
        let mut hints = compute_thermal_health_hints_with_threshold(&samples, skew_thresh);
        for bh in &self.baseline_drift_hints {
            if !hints.iter().any(|h| h.code == bh.code) {
                hints.push(bh.clone());
            }
        }
        self.thermal_health_hints = hints;
    }
}

#[derive(Debug)]
pub struct TelemetryState {
    pub version: String,
    pub started_at_epoch: f64,
    pub last_activity_epoch: f64,
    pub loop_interval_seconds: u64,
    pub max_host_timeout_seconds: u64,
    pub max_runtime_minutes: u64,
    pub debug_log_path: Option<String>,
    pub debug_log_writable: bool,
    pub demo_mode: bool,
    pub awaiting_config: bool,
    pub awaiting_config_path: Option<String>,
    pub awaiting_config_error: Option<String>,
    pub web_ui_control_enabled: bool,
    pub settings_writable: bool,
    pub auth_configured: bool,
    pub encryption_at_rest: bool,
    pub ui_profile: String,
    pub ui_profile_from_env: bool,
    pub active_enterprise_features: Vec<String>,
    pub electricity_cost_per_kwh: Option<f64>,
    pub syslog_warning: Option<String>,
    pub forward_auth_spoof_warning: Option<String>,
    pub forward_auth_spoof_count: u64,
    pub pending_confirm: Option<PendingConfirmView>,
    pub override_ttl_minutes: u64,
    pub ha_role: String,
    pub ha_active: bool,
    pub ha_primary_healthy: Option<bool>,
    pub ha_failover_count: u64,
    pub servers: Vec<LiveHostSnapshot>,
    pub events: VecDeque<TimelineEvent>,
    name_to_index: HashMap<String, usize>,
}

impl TelemetryState {
    pub fn new(
        controller_config: &ControllerConfig,
        enabled_servers: &[ServerConfig],
        started_at_epoch: f64,
        demo_mode: bool,
    ) -> Self {
        let mut servers = Vec::with_capacity(enabled_servers.len());
        let mut name_to_index = HashMap::with_capacity(enabled_servers.len());
        let mut max_host_timeout = controller_config.command_timeout_seconds;

        let ha_active = controller_config.ha.role != HaRole::Standby;
        for (idx, srv) in enabled_servers.iter().enumerate() {
            max_host_timeout = max_host_timeout
                .max(srv.effective_timeout(controller_config.command_timeout_seconds));
            let mut host_snap = LiveHostSnapshot::from_config(idx, srv);
            if !ha_active {
                host_snap.mode = "standby".to_string();
                host_snap.reason = "ha-hot-standby".to_string();
            }
            servers.push(host_snap);
            name_to_index.insert(srv.name.clone(), idx);
        }

        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at_epoch,
            last_activity_epoch: 0.0,
            loop_interval_seconds: controller_config.loop_interval_seconds,
            max_host_timeout_seconds: max_host_timeout,
            max_runtime_minutes: controller_config.max_runtime_minutes,
            debug_log_path: controller_config.debug_log_path.clone(),
            debug_log_writable: true,
            demo_mode,
            awaiting_config: false,
            awaiting_config_path: None,
            awaiting_config_error: None,
            web_ui_control_enabled: controller_config.web_ui_control_token.is_some(),
            settings_writable: false,
            auth_configured: false,
            encryption_at_rest: false,
            ui_profile: controller_config.ui_profile.as_str().to_string(),
            ui_profile_from_env: controller_config.ui_profile_from_env,
            active_enterprise_features: controller_config.active_enterprise_features(),
            electricity_cost_per_kwh: controller_config.electricity_cost_per_kwh,
            syslog_warning: None,
            forward_auth_spoof_warning: None,
            forward_auth_spoof_count: 0,
            pending_confirm: None,
            override_ttl_minutes: controller_config.override_ttl_minutes,
            ha_role: controller_config.ha.role.as_str().to_string(),
            ha_active,
            ha_primary_healthy: None,
            ha_failover_count: 0,
            servers,
            events: VecDeque::new(),
            name_to_index,
        }
    }

    /// Build a healthy first-run telemetry state for Setup Mode while awaiting `servers.json`.
    pub fn awaiting_config(config_path: &Path, started_at_epoch: f64) -> Self {
        let env_ui_profile = std::env::var("UI_PROFILE")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .and_then(|v| UiProfile::parse(&v).ok());
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at_epoch,
            last_activity_epoch: 0.0,
            loop_interval_seconds: 5,
            max_host_timeout_seconds: 20,
            max_runtime_minutes: 0,
            debug_log_path: None,
            debug_log_writable: true,
            demo_mode: false,
            awaiting_config: true,
            awaiting_config_path: Some(config_path.display().to_string()),
            awaiting_config_error: None,
            web_ui_control_enabled: false,
            settings_writable: false,
            auth_configured: false,
            encryption_at_rest: false,
            ui_profile: env_ui_profile
                .unwrap_or(UiProfile::Standard)
                .as_str()
                .to_string(),
            ui_profile_from_env: env_ui_profile.is_some(),
            active_enterprise_features: Vec::new(),
            electricity_cost_per_kwh: None,
            syslog_warning: None,
            forward_auth_spoof_warning: None,
            forward_auth_spoof_count: 0,
            pending_confirm: None,
            override_ttl_minutes: 120,
            ha_role: HaRole::Standalone.as_str().to_string(),
            ha_active: false,
            ha_primary_healthy: None,
            ha_failover_count: 0,
            servers: Vec::new(),
            events: VecDeque::new(),
            name_to_index: HashMap::new(),
        }
    }

    /// Update the sanitized validation error surfaced in Setup Mode while awaiting `servers.json`.
    pub fn set_awaiting_config_error(&mut self, error: Option<String>) {
        self.awaiting_config_error = error.map(|e| scrub_text(&e, &[]));
    }

    /// Synchronize controller-level UI profile and active enterprise features after config load/reload.
    pub fn sync_controller_metadata(&mut self, controller_config: &ControllerConfig) {
        self.ui_profile = controller_config.ui_profile.as_str().to_string();
        self.ui_profile_from_env = controller_config.ui_profile_from_env;
        self.active_enterprise_features = controller_config.active_enterprise_features();
        self.electricity_cost_per_kwh = controller_config.electricity_cost_per_kwh;
        self.loop_interval_seconds = controller_config.loop_interval_seconds;
        self.max_runtime_minutes = controller_config.max_runtime_minutes;
    }

    /// Update 30-day rolling baseline drift hints for `server_name` and merge them into live hints.
    pub fn set_baseline_drift_hints(&mut self, server_name: &str, hints: Vec<ThermalHealthHint>) {
        if let Some(&idx) = self.name_to_index.get(server_name) {
            let host = &mut self.servers[idx];
            host.baseline_drift_hints = hints;
            host.recompute_thermal_health_hints();
        }
    }

    /// Clear 30-day rolling baseline drift hints immediately (e.g. after `baseline.reset`).
    pub fn clear_baseline_drift_hints(&mut self, server_name: &str) {
        self.set_baseline_drift_hints(server_name, Vec::new());
    }

    /// Record a rejected spoofed Forward-Auth header from an untrusted TCP peer so the Web UI
    /// surfaces an actionable security warning (with a 1-click View Audit Log link) even in
    /// `standard` mode.
    pub fn record_forward_auth_spoof(&mut self, peer_ip: &str, header_name: &str) {
        self.forward_auth_spoof_count = self.forward_auth_spoof_count.saturating_add(1);
        self.forward_auth_spoof_warning = Some(format!(
            "Security alert: rejected spoofed Forward-Auth header '{header_name}' from untrusted peer {peer_ip} ({} attempt(s)). Verify forward_auth.trusted_proxy_cidrs.",
            self.forward_auth_spoof_count
        ));
    }

    /// Merge active multi-user RBAC (`> 1` user) into an `active_enterprise_features` list.
    pub fn merge_rbac_enterprise_features(features: &mut Vec<String>, user_count: usize) {
        features.retain(|f| !f.starts_with("RBAC ("));
        if user_count > 1 {
            features.insert(0, format!("RBAC ({user_count} users)"));
        }
    }

    /// Collect `(server_name, in_thermal_emergency, consecutive_errors)` health tuples for
    /// Commit-Confirmed auto-revert evaluation.
    pub fn host_confirm_health(&self) -> Vec<(String, bool, u32)> {
        self.servers
            .iter()
            .map(|h| {
                let in_emergency = h.is_thermal_emergency();
                (h.name.clone(), in_emergency, h.consecutive_errors)
            })
            .collect()
    }

    /// Return names of servers currently confirmed reachable (`idrac_reachable == Some(true)`).
    pub fn reachable_server_names(&self) -> Vec<String> {
        self.servers
            .iter()
            .filter(|h| h.idrac_reachable == Some(true))
            .map(|h| h.name.clone())
            .collect()
    }

    /// Replace the active server list in-place during a live Settings reload (server add/edit/remove),
    /// preserving historical chart points and counters for unchanged server names.
    pub fn replace_servers(
        &mut self,
        controller_config: &ControllerConfig,
        enabled_servers: &[ServerConfig],
        now_epoch: f64,
    ) {
        let mut prev_by_name: HashMap<String, LiveHostSnapshot> = self
            .servers
            .drain(..)
            .map(|h| (h.name.clone(), h))
            .collect();
        let mut next_servers = Vec::with_capacity(enabled_servers.len());
        let mut next_index = HashMap::with_capacity(enabled_servers.len());
        let mut max_host_timeout = controller_config.command_timeout_seconds;

        for (idx, srv) in enabled_servers.iter().enumerate() {
            max_host_timeout = max_host_timeout
                .max(srv.effective_timeout(controller_config.command_timeout_seconds));
            let mut snap = if let Some(mut existing) = prev_by_name.remove(&srv.name) {
                existing.index = idx;
                existing
            } else {
                LiveHostSnapshot::from_config(idx, srv)
            };
            if !self.ha_active && self.ha_role == "standby" {
                snap.mode = "standby".to_string();
                snap.reason = "ha-hot-standby".to_string();
            }
            next_servers.push(snap);
            next_index.insert(srv.name.clone(), idx);
        }

        self.loop_interval_seconds = controller_config.loop_interval_seconds;
        self.max_host_timeout_seconds = max_host_timeout;
        self.max_runtime_minutes = controller_config.max_runtime_minutes;
        self.ui_profile = controller_config.ui_profile.as_str().to_string();
        self.ui_profile_from_env = controller_config.ui_profile_from_env;
        self.active_enterprise_features = controller_config.active_enterprise_features();
        self.electricity_cost_per_kwh = controller_config.electricity_cost_per_kwh;
        self.servers = next_servers;
        self.name_to_index = next_index;
        self.apply_hot_reload_configs(enabled_servers, now_epoch);
    }

    /// Pre-seed in-memory history from existing JSONL log files (including rotated backups) on startup.
    pub fn seed_from_jsonl_path(&mut self, log_path: &Path) {
        let files = discover_log_files(log_path);
        for file in files {
            let Ok(content) = fs::read_to_string(&file) else {
                continue;
            };
            for raw_line in content.lines() {
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
                }
                let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                let Some(server_name) = obj.get("server").and_then(Value::as_str) else {
                    continue;
                };
                let Some(&idx) = self.name_to_index.get(server_name) else {
                    continue;
                };

                let ts = obj
                    .get("ts")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let epoch = parse_local_ts_to_epoch(&ts).unwrap_or(0.0);
                let mode = obj
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("static")
                    .to_string();
                let reason = obj
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();

                let mut cpu_temps_c = BTreeMap::new();
                if let Some(Value::Object(map)) = obj.get("cpu_temps_c") {
                    for (k, v) in map {
                        if let Some(t) = v.as_i64() {
                            cpu_temps_c.insert(k.clone(), t as i32);
                        }
                    }
                }
                let mut zone_fan_pct = BTreeMap::new();
                if let Some(Value::Object(map)) = obj.get("zone_fan_pct") {
                    for (k, v) in map {
                        if let Some(pct) = v.as_u64().filter(|&p| p <= 100) {
                            zone_fan_pct.insert(k.clone(), pct as u8);
                        }
                    }
                }
                let mut zone_temp_c = BTreeMap::new();
                if let Some(Value::Object(map)) = obj.get("zone_temp_c") {
                    for (k, v) in map {
                        if let Some(t) = v.as_i64() {
                            zone_temp_c.insert(k.clone(), t as i32);
                        }
                    }
                }
                let mut external_temps_c = BTreeMap::new();
                if let Some(Value::Object(map)) = obj.get("external_temps_c") {
                    for (k, v) in map {
                        if let Some(t) = v.as_i64() {
                            external_temps_c.insert(k.clone(), t as i32);
                        }
                    }
                }

                let pt = HistoryPoint {
                    ts,
                    epoch,
                    mode,
                    reason,
                    cpu_temp_c: obj.get("temp_c").and_then(Value::as_i64).map(|v| v as i32),
                    cpu_temps_c,
                    inlet_temp_c: obj
                        .get("inlet_temp_c")
                        .and_then(Value::as_i64)
                        .map(|v| v as i32),
                    exhaust_temp_c: obj
                        .get("exhaust_temp_c")
                        .and_then(Value::as_i64)
                        .map(|v| v as i32),
                    fan_pct: obj
                        .get("fan_pct")
                        .and_then(Value::as_u64)
                        .filter(|&v| v <= 100)
                        .map(|v| v as u8),
                    band_index: obj
                        .get("band_index")
                        .and_then(Value::as_u64)
                        .map(|v| v as usize),
                    max_fan_rpm: obj
                        .get("max_fan_rpm")
                        .and_then(Value::as_u64)
                        .map(|v| v as u32),
                    power_watts: obj
                        .get("power_watts")
                        .and_then(Value::as_u64)
                        .map(|v| v as u32),
                    zone_fan_pct,
                    zone_temp_c,
                    external_temps_c,
                };

                self.servers[idx].push_history(pt);
            }
        }
        for host in &mut self.servers {
            host.recompute_thermal_health_hints();
        }
    }

    pub fn record_tick(&mut self, server_name: &str, tick: HostTickSnapshot, now_epoch: f64) {
        let Some(&idx) = self.name_to_index.get(server_name) else {
            return;
        };
        let ts = timestamp_now();
        let prev_mode = self.servers[idx].mode.clone();
        let prev_reason = self.servers[idx].reason.clone();
        let prev_damping = self.servers[idx].adaptive_damping_level;
        let has_stale_ext = tick.external_sensors.iter().any(|s| s.stale);
        self.last_activity_epoch = self.last_activity_epoch.max(now_epoch);

        {
            let host = &mut self.servers[idx];
            if is_step_up_reason(&tick.reason) {
                host.band_ups_total += 1;
            } else if is_step_down_reason(&tick.reason) {
                host.band_downs_total += 1;
            }
            if tick.reason.contains("rpm-guard-reassert") {
                host.rpm_guard_reasserts_total += 1;
            }

            host.mode = tick.mode.clone();
            host.reason = tick.reason.clone();
            host.idrac_reachable = tick.idrac_reachable.or(Some(true));
            host.chassis_power = tick.chassis_power.clone().or_else(|| {
                if tick.cpu_temp_c.is_some() {
                    Some("on".to_string())
                } else {
                    None
                }
            });
            host.last_updated_ts = Some(ts.clone());
            host.last_updated_epoch = now_epoch;
            host.cpu_temp_c = tick.cpu_temp_c;
            host.cpu_temps = tick.cpu_temps;
            host.cpu_socket_skew_c = compute_socket_skew_c(&tick.cpu_temps_c);
            host.cpu_temps_c = tick.cpu_temps_c.clone();
            host.inlet_temp_c = tick.inlet_temp_c;
            host.exhaust_temp_c = tick.exhaust_temp_c;
            host.fan_pct = tick.fan_pct;
            host.band_index = tick.band_index;
            host.band_floor_c = tick.band_floor_c;
            host.fans = tick.fans;
            host.failed_fans = tick.failed_fans;
            host.max_fan_rpm = tick.max_fan_rpm;
            host.power_watts = tick.power_watts;
            host.last_change_epoch = tick.last_change_epoch;
            host.loops_since_reassert = tick.loops_since_reassert;
            host.adaptive_damping_level = tick.adaptive_damping_level;
            host.effective_hysteresis_c = tick.effective_hysteresis_c;
            host.effective_dwell_seconds = tick.effective_dwell_seconds;
            host.reversals_1h = tick.reversals_1h;
            host.tuning_suggestion = tick.tuning_suggestion;
            host.temp_slope_c_per_min = (tick.temp_slope_c_per_min * 100.0).round() / 100.0;
            host.inlet_boost_active = tick.inlet_boost_active;
            host.exhaust_boost_active = tick.exhaust_boost_active;
            let mut hist_zone_fan_pct = BTreeMap::new();
            let mut hist_zone_temp_c = BTreeMap::new();
            if tick.mode != "skip" && tick.mode != "monitor-only" {
                for z in &tick.zones {
                    hist_zone_fan_pct.insert(z.name.clone(), z.fan_pct);
                    if let Some(t) = z.temp_c {
                        hist_zone_temp_c.insert(z.name.clone(), t);
                    }
                }
            }
            let mut hist_external_temps_c = BTreeMap::new();
            for ext in &tick.external_sensors {
                if !ext.stale {
                    if let Some(t) = ext.temp_c {
                        hist_external_temps_c.insert(ext.name.clone(), t);
                    }
                }
            }

            host.extra_sdr_temps_c = tick.extra_sdr_temps_c;
            host.external_sensors = tick.external_sensors;
            host.zones = tick.zones;
            host.active_schedule = tick.active_schedule;
            host.active_override = tick.active_override;
            host.override_remaining_seconds = tick.override_remaining_seconds;
            host.group_precool_group = tick.group_precool_group;
            host.group_precool_peer = tick.group_precool_peer;
            host.redfish_profile = tick.redfish_profile;
            host.redfish_fan_speed_offset = tick.redfish_fan_speed_offset;
            if let Some(ch) = tick.chassis_health {
                host.chassis_health = Some(ch);
            }
            host.last_error = None;
            host.consecutive_errors = 0;

            host.push_history(HistoryPoint {
                ts: ts.clone(),
                epoch: now_epoch,
                mode: tick.mode.clone(),
                reason: tick.reason.clone(),
                cpu_temp_c: tick.cpu_temp_c,
                cpu_temps_c: tick.cpu_temps_c,
                inlet_temp_c: tick.inlet_temp_c,
                exhaust_temp_c: tick.exhaust_temp_c,
                fan_pct: if tick.mode == "skip" || tick.mode == "monitor-only" {
                    None
                } else {
                    Some(tick.fan_pct)
                },
                band_index: if tick.mode == "skip" || tick.mode == "monitor-only" {
                    None
                } else {
                    Some(tick.band_index)
                },
                max_fan_rpm: tick.max_fan_rpm,
                power_watts: tick.power_watts,
                zone_fan_pct: hist_zone_fan_pct,
                zone_temp_c: hist_zone_temp_c,
                external_temps_c: hist_external_temps_c,
            });
            host.recompute_warnings();
            host.recompute_thermal_health_hints();
        }

        let new_damping = tick.adaptive_damping_level;
        let damping_reversals = tick.reversals_1h;
        let damping_hyst = tick.effective_hysteresis_c;
        let damping_dwell = tick.effective_dwell_seconds;
        let tick_mode_for_damp = tick.mode.clone();

        let skip_reason_changed =
            prev_mode == "skip" && tick.mode == "skip" && prev_reason != tick.reason;
        if is_notable_event(&prev_mode, &tick.mode, &tick.reason) || skip_reason_changed {
            let level = if tick.reason == "override-dell-auto" {
                "info"
            } else if tick.reason.contains("emergency")
                || tick.reason.contains("failed-fan")
                || tick.mode == "dell-dynamic"
            {
                "crit"
            } else if tick.reason.contains("rpm-guard")
                || tick.reason == "no-cpu-sensors-host-on"
                || has_stale_ext
            {
                "warn"
            } else {
                "info"
            };
            let detail = if tick.mode == "skip" {
                match tick.chassis_power.as_deref() {
                    Some("off") => "Host powered off (iDRAC reachable)".to_string(),
                    Some("on") => {
                        "Host powered ON (iDRAC reachable), but no CPU sensors active".to_string()
                    }
                    _ => "No CPU sensors active (iDRAC reachable; standby)".to_string(),
                }
            } else if tick.mode == "monitor-only" {
                format!(
                    "CPU {}C · monitor-only (max {} RPM, 0 IPMI writes)",
                    tick.cpu_temp_c
                        .map_or_else(|| "?".to_string(), |t| t.to_string()),
                    tick.max_fan_rpm
                        .map_or_else(|| "?".to_string(), |r| r.to_string())
                )
            } else if tick.mode == "redfish-profile" {
                format!(
                    "CPU {}C · Redfish profile={} (max {} RPM)",
                    tick.cpu_temp_c
                        .map_or_else(|| "?".to_string(), |t| t.to_string()),
                    self.servers[idx]
                        .redfish_profile
                        .as_deref()
                        .unwrap_or("Default"),
                    tick.max_fan_rpm
                        .map_or_else(|| "?".to_string(), |r| r.to_string())
                )
            } else {
                format!(
                    "CPU {}C -> {}% (band {}, max {} RPM)",
                    tick.cpu_temp_c
                        .map_or_else(|| "?".to_string(), |t| t.to_string()),
                    tick.fan_pct,
                    tick.band_index,
                    tick.max_fan_rpm
                        .map_or_else(|| "?".to_string(), |r| r.to_string())
                )
            };
            self.push_event(TimelineEvent {
                ts: ts.clone(),
                epoch: now_epoch,
                server_index: idx,
                server: server_name.to_string(),
                level: level.to_string(),
                mode: tick.mode,
                reason: tick.reason,
                detail,
            });
        }

        if new_damping != prev_damping {
            let (level, reason, detail) = if new_damping > prev_damping {
                (
                    "warn",
                    "adaptive-damping-up",
                    format!(
                        "Adaptive anti-hunting L{prev_damping} -> L{new_damping} ({damping_reversals} reversals/1h; eff {damping_hyst}C hyst, {damping_dwell}s dwell)"
                    ),
                )
            } else {
                (
                    "info",
                    "adaptive-damping-decay",
                    format!(
                        "Adaptive anti-hunting decayed L{prev_damping} -> L{new_damping} ({damping_reversals} reversals/1h; eff {damping_hyst}C hyst, {damping_dwell}s dwell)"
                    ),
                )
            };
            self.push_event(TimelineEvent {
                ts,
                epoch: now_epoch,
                server_index: idx,
                server: server_name.to_string(),
                level: level.to_string(),
                mode: tick_mode_for_damp,
                reason: reason.to_string(),
                detail,
            });
        }
    }

    pub fn record_error(&mut self, server_name: &str, raw_err: &str, now_epoch: f64) {
        let Some(&idx) = self.name_to_index.get(server_name) else {
            return;
        };
        let sanitized = sanitize_command_error(raw_err);
        let ts = timestamp_now();
        self.last_activity_epoch = self.last_activity_epoch.max(now_epoch);

        {
            let host = &mut self.servers[idx];
            host.ipmi_errors_total += 1;
            host.consecutive_errors = host.consecutive_errors.saturating_add(1);
            host.mode = "error".to_string();
            host.reason = "ipmi-error".to_string();
            host.idrac_reachable = Some(false);
            host.chassis_power = None;
            host.last_updated_ts = Some(ts.clone());
            host.last_updated_epoch = now_epoch;
            host.last_error = Some(sanitized.clone());

            host.push_history(HistoryPoint {
                ts: ts.clone(),
                epoch: now_epoch,
                mode: "error".to_string(),
                reason: "ipmi-error".to_string(),
                cpu_temp_c: None,
                cpu_temps_c: BTreeMap::new(),
                inlet_temp_c: None,
                exhaust_temp_c: None,
                fan_pct: None,
                band_index: None,
                max_fan_rpm: None,
                power_watts: None,
                zone_fan_pct: BTreeMap::new(),
                zone_temp_c: BTreeMap::new(),
                external_temps_c: BTreeMap::new(),
            });
            host.recompute_warnings();
        }

        self.push_event(TimelineEvent {
            ts,
            epoch: now_epoch,
            server_index: idx,
            server: server_name.to_string(),
            level: "crit".to_string(),
            mode: "error".to_string(),
            reason: "ipmi-error".to_string(),
            detail: format!("IPMI cycle failed ({sanitized})"),
        });
    }

    /// Record a decoupled slow-cadence chassis health / SEL poll snapshot and emit timeline events
    /// for edge-triggered PSU faults, PSU recoveries, and NEW critical SEL alerts.
    pub fn record_chassis_health(
        &mut self,
        server_name: &str,
        snapshot: ChassisHealthSnapshot,
        events: &[ChassisHealthEvent],
        now_epoch: f64,
    ) {
        let Some(&idx) = self.name_to_index.get(server_name) else {
            return;
        };
        let ts = timestamp_now();
        {
            let host = &mut self.servers[idx];
            host.chassis_health = Some(snapshot);
            host.recompute_warnings();
        }
        for ev in events {
            let (level, reason, detail) = match ev {
                ChassisHealthEvent::PsuFault { detail } => ("crit", "psu-fault", detail.clone()),
                ChassisHealthEvent::PsuRecovered { detail } => {
                    ("info", "psu-recovered", detail.clone())
                }
                ChassisHealthEvent::SelCritical(alert) => (
                    alert.severity.as_str(),
                    "sel-critical",
                    format!("SEL [{}] {}", alert.category, alert.message),
                ),
            };
            self.push_event(TimelineEvent {
                ts: ts.clone(),
                epoch: now_epoch,
                server_index: idx,
                server: server_name.to_string(),
                level: level.to_string(),
                mode: self.servers[idx].mode.clone(),
                reason: reason.to_string(),
                detail,
            });
        }
    }

    pub fn push_event(&mut self, event: TimelineEvent) {
        if self.events.len() >= MAX_FLEET_EVENTS {
            self.events.pop_back();
        }
        self.events.push_front(event);
    }

    /// Refresh curve advice for a host from its in-memory history buffer.
    pub fn refresh_curve_advice(&mut self, server: &ServerConfig) {
        let Some(&idx) = self.name_to_index.get(&server.name) else {
            return;
        };
        let host = &mut self.servers[idx];
        if server.monitor_only || server.control_strategy == ControlStrategy::Pid {
            host.curve_advice = None;
            return;
        }
        let samples: Vec<ThermalSample> = host
            .history
            .iter()
            .filter_map(|pt| {
                Some(ThermalSample {
                    cpu_temp_c: pt.cpu_temp_c?,
                    inlet_temp_c: pt.inlet_temp_c,
                    fan_pct: pt.fan_pct?,
                })
            })
            .collect();
        host.curve_advice = compute_curve_advice(server, &samples);
    }

    /// Update per-host UI metadata in-place during a zero-downtime config hot-reload
    /// without clearing historical chart points or counters.
    pub fn apply_hot_reload_configs(&mut self, updated_servers: &[ServerConfig], now_epoch: f64) {
        for srv in updated_servers {
            if let Some(&idx) = self.name_to_index.get(&srv.name) {
                let host = &mut self.servers[idx];
                host.min_step_hold_seconds = srv.min_step_hold_seconds;
                host.hysteresis_down_c = srv.hysteresis_down_c;
                host.auto_damp_hunting = srv.auto_damp_hunting;
                host.max_step_down_bands = srv.max_step_down_bands;
                host.emergency_threshold_c = srv.emergency_threshold_c;
                host.emergency_release_delta_c = srv.emergency_release_delta_c;
                host.monitor_only = srv.monitor_only;
                host.bmc_vendor = srv.bmc_vendor.as_str().to_string();
                host.top_level_curve_unused = srv.top_level_curve_unused;
                host.rack = srv.rack.clone();
                host.u_position = srv.u_position;
                host.u_height = srv.effective_u_height();
                host.thermal_group = srv.effective_thermal_group().map(str::to_string);
                host.tags = srv.tags.clone();
                host.thermal_hints_enabled = srv.thermal_hints_enabled;
                host.thermal_hint_skew_threshold_c = srv.thermal_hint_skew_threshold_c;
                if !srv.poll_chassis_health && !srv.poll_sel_events {
                    host.chassis_health = None;
                }
                host.recompute_thermal_health_hints();
                if srv.monitor_only || srv.control_strategy == ControlStrategy::Pid {
                    host.curve_advice = None;
                }
                host.force_static_mode = srv.force_static_mode;
                host.shutdown_fan_pct = srv.shutdown_fan_pct;
                host.max_fan_rpm_guard = srv.max_fan_rpm_guard;
                host.min_fan_rpm_guard = srv.min_fan_rpm_guard;
                host.reassert_static_every_loops = srv.reassert_static_every_loops;
                host.pre_static_raw_commands_count = srv.pre_static_raw_commands.len();
                host.curve_interpolation = srv.curve_interpolation.as_str().to_string();
                host.control_strategy = srv.control_strategy.as_str().to_string();
                if let Some(ref p) = srv.pid {
                    if srv.control_strategy == ControlStrategy::Pid {
                        host.pid_target_temp_c = Some(p.target_temp_c);
                        host.pid_deadband_c = Some(p.deadband_c);
                        host.pid_min_fan_pct = Some(p.min_fan_pct);
                        host.pid_max_fan_pct = Some(p.max_fan_pct);
                    } else {
                        host.pid_target_temp_c = None;
                        host.pid_deadband_c = None;
                        host.pid_min_fan_pct = None;
                        host.pid_max_fan_pct = None;
                    }
                } else {
                    host.pid_target_temp_c = None;
                    host.pid_deadband_c = None;
                    host.pid_min_fan_pct = None;
                    host.pid_max_fan_pct = None;
                }
                host.fan_curve = srv
                    .fan_curve
                    .iter()
                    .map(|b| FanBandDto {
                        temp_gte_c: b.temp_gte_c,
                        fan_pct: b.fan_pct,
                    })
                    .collect();
                host.recompute_warnings();
            }
        }
        self.push_event(TimelineEvent {
            ts: timestamp_now(),
            epoch: now_epoch,
            server_index: 0,
            server: "config-reloader".to_string(),
            level: "info".to_string(),
            mode: "reload".to_string(),
            reason: "config-hot-reload".to_string(),
            detail: format!(
                "Hot-reloaded curves & tuning for {} server(s) with zero downtime",
                updated_servers.len()
            ),
        });
    }

    /// Update HA hot-standby / failover status for Web UI, `/healthz`, and Prometheus `/metrics`.
    pub fn update_ha_status(
        &mut self,
        active: bool,
        primary_healthy: Option<bool>,
        failover_count: u64,
        now_epoch: f64,
    ) {
        let prev_active = self.ha_active;
        self.ha_active = active;
        self.ha_primary_healthy = primary_healthy;
        self.ha_failover_count = failover_count;

        if !prev_active && active {
            self.last_activity_epoch = now_epoch;
            self.push_event(TimelineEvent {
                ts: timestamp_now(),
                epoch: now_epoch,
                server_index: 0,
                server: "ha-coordinator".to_string(),
                level: "warn".to_string(),
                mode: "failover".to_string(),
                reason: "ha-failover-promote".to_string(),
                detail: "Primary unhealthy — standby promoted to ACTIVE fan control".to_string(),
            });
            for host in &mut self.servers {
                host.mode = "initializing".to_string();
                host.reason = "ha-failover-promote".to_string();
            }
        } else if prev_active && !active {
            self.push_event(TimelineEvent {
                ts: timestamp_now(),
                epoch: now_epoch,
                server_index: 0,
                server: "ha-coordinator".to_string(),
                level: "info".to_string(),
                mode: "standby".to_string(),
                reason: "ha-failback-standby".to_string(),
                detail: "Primary recovered — yielded back to HOT STANDBY".to_string(),
            });
            for host in &mut self.servers {
                host.mode = "standby".to_string();
                host.reason = "ha-hot-standby".to_string();
                host.idrac_reachable = None;
                host.chassis_power = None;
                host.warnings.clear();
            }
        }
    }

    pub fn liveness_check(&self, now_epoch: f64) -> (bool, Value) {
        let stale_after = (self.loop_interval_seconds.saturating_mul(4))
            .max(self.max_host_timeout_seconds.saturating_mul(2))
            .max(120);
        let uptime_seconds = (now_epoch - self.started_at_epoch).max(0.0) as u64;

        if self.demo_mode {
            return (
                true,
                json!({
                    "status": "ok",
                    "version": self.version,
                    "demo_mode": true,
                    "ha_role": self.ha_role,
                    "ha_active": self.ha_active,
                    "uptime_seconds": uptime_seconds,
                    "stale_threshold_seconds": stale_after,
                }),
            );
        }

        if self.awaiting_config {
            return (
                true,
                json!({
                    "status": "awaiting_config",
                    "awaiting_config": true,
                    "version": self.version,
                    "ha_role": self.ha_role,
                    "ha_active": false,
                    "uptime_seconds": uptime_seconds,
                    "stale_threshold_seconds": stale_after,
                }),
            );
        }

        if self.ha_role == "standby" && !self.ha_active {
            return (
                true,
                json!({
                    "status": "standby",
                    "version": self.version,
                    "ha_role": self.ha_role,
                    "ha_active": false,
                    "primary_healthy": self.ha_primary_healthy,
                    "failover_count": self.ha_failover_count,
                    "uptime_seconds": uptime_seconds,
                    "stale_threshold_seconds": stale_after,
                }),
            );
        }

        if self.last_activity_epoch <= 0.0 {
            let healthy = uptime_seconds < stale_after;
            return (
                healthy,
                json!({
                    "status": if healthy { "starting" } else { "stale" },
                    "version": self.version,
                    "ha_role": self.ha_role,
                    "ha_active": self.ha_active,
                    "uptime_seconds": uptime_seconds,
                    "last_activity_age_seconds": null,
                    "stale_threshold_seconds": stale_after,
                }),
            );
        }

        let age_seconds = (now_epoch - self.last_activity_epoch).max(0.0) as u64;
        let healthy = age_seconds <= stale_after;
        (
            healthy,
            json!({
                "status": if healthy { "ok" } else { "stale" },
                "version": self.version,
                "ha_role": self.ha_role,
                "ha_active": self.ha_active,
                "uptime_seconds": uptime_seconds,
                "last_activity_age_seconds": age_seconds,
                "stale_threshold_seconds": stale_after,
            }),
        )
    }

    /// Render read-only, credential-free Prometheus exposition metrics (`GET /metrics`).
    pub fn prometheus_metrics(&self, now_epoch: f64) -> String {
        let mut out = String::new();
        let (healthy, _) = self.liveness_check(now_epoch);
        let uptime = (now_epoch - self.started_at_epoch).max(0.0) as u64;

        out.push_str("# HELP dmfc_up Whether the dell-multi-fan-controller loop is healthy (1=ok, 0=stale).\n");
        out.push_str("# TYPE dmfc_up gauge\n");
        out.push_str(&format!("dmfc_up {}\n", i32::from(healthy)));

        out.push_str("# HELP dmfc_uptime_seconds Controller process uptime in seconds.\n");
        out.push_str("# TYPE dmfc_uptime_seconds gauge\n");
        out.push_str(&format!("dmfc_uptime_seconds {uptime}\n"));

        out.push_str("# HELP dmfc_debug_log_writable Whether the configured JSONL debug log is writable (1=yes, 0=no).\n");
        out.push_str("# TYPE dmfc_debug_log_writable gauge\n");
        out.push_str(&format!(
            "dmfc_debug_log_writable {}\n",
            i32::from(self.debug_log_writable)
        ));

        out.push_str("# HELP dmfc_ha_active Whether this controller instance is actively managing iDRAC fans (1=active, 0=hot-standby).\n");
        out.push_str("# TYPE dmfc_ha_active gauge\n");
        out.push_str(&format!("dmfc_ha_active {}\n", i32::from(self.ha_active)));

        out.push_str(
            "# HELP dmfc_ha_role Configured HA role for this instance (1 for active role).\n",
        );
        out.push_str("# TYPE dmfc_ha_role gauge\n");
        for role in ["standalone", "primary", "standby"] {
            out.push_str(&format!(
                "dmfc_ha_role{{role=\"{role}\"}} {}\n",
                i32::from(self.ha_role == role)
            ));
        }

        if let Some(primary_ok) = self.ha_primary_healthy {
            out.push_str("# HELP dmfc_ha_primary_healthy Whether the primary peer /healthz probe is healthy (1=ok, 0=unhealthy).\n");
            out.push_str("# TYPE dmfc_ha_primary_healthy gauge\n");
            out.push_str(&format!(
                "dmfc_ha_primary_healthy {}\n",
                i32::from(primary_ok)
            ));
        }

        out.push_str("# HELP dmfc_ha_failovers_total Total standby-to-active failover promotions since startup.\n");
        out.push_str("# TYPE dmfc_ha_failovers_total counter\n");
        out.push_str(&format!(
            "dmfc_ha_failovers_total {}\n",
            self.ha_failover_count
        ));

        out.push_str(
            "# HELP dmfc_server_cpu_temp_celsius Max CPU-zone temperature reported by BMC/iDRAC.\n",
        );
        out.push_str("# TYPE dmfc_server_cpu_temp_celsius gauge\n");
        for host in &self.servers {
            if let Some(t) = host.cpu_temp_c {
                out.push_str(&format!(
                    "dmfc_server_cpu_temp_celsius{{server=\"{}\"}} {t}\n",
                    prom_escape(&host.name)
                ));
            }
        }

        out.push_str("# HELP dmfc_server_cpu_sensor_temp_celsius Individual CPU socket/sensor temperature reported by BMC/iDRAC.\n");
        out.push_str("# TYPE dmfc_server_cpu_sensor_temp_celsius gauge\n");
        for host in &self.servers {
            let srv_label = prom_escape(&host.name);
            for (sensor, temp) in &host.cpu_temps_c {
                out.push_str(&format!(
                    "dmfc_server_cpu_sensor_temp_celsius{{server=\"{srv_label}\",sensor=\"{}\"}} {temp}\n",
                    prom_escape(sensor)
                ));
            }
        }

        out.push_str("# HELP dmfc_server_cpu_socket_skew_celsius Temperature spread (max - min) across CPU sockets on multi-socket hosts.\n");
        out.push_str("# TYPE dmfc_server_cpu_socket_skew_celsius gauge\n");
        for host in &self.servers {
            if let Some(skew) = host.cpu_socket_skew_c {
                out.push_str(&format!(
                    "dmfc_server_cpu_socket_skew_celsius{{server=\"{}\"}} {skew}\n",
                    prom_escape(&host.name)
                ));
            }
        }

        out.push_str(
            "# HELP dmfc_server_inlet_temp_celsius Inlet/ambient temperature reported by BMC/iDRAC.\n",
        );
        out.push_str("# TYPE dmfc_server_inlet_temp_celsius gauge\n");
        for host in &self.servers {
            if let Some(t) = host.inlet_temp_c {
                out.push_str(&format!(
                    "dmfc_server_inlet_temp_celsius{{server=\"{}\"}} {t}\n",
                    prom_escape(&host.name)
                ));
            }
        }

        out.push_str(
            "# HELP dmfc_server_exhaust_temp_celsius Exhaust temperature reported by BMC/iDRAC.\n",
        );
        out.push_str("# TYPE dmfc_server_exhaust_temp_celsius gauge\n");
        for host in &self.servers {
            if let Some(t) = host.exhaust_temp_c {
                out.push_str(&format!(
                    "dmfc_server_exhaust_temp_celsius{{server=\"{}\"}} {t}\n",
                    prom_escape(&host.name)
                ));
            }
        }

        out.push_str("# HELP dmfc_server_power_watts Instantaneous system power consumption in Watts (when poll_power_watts is enabled).\n");
        out.push_str("# TYPE dmfc_server_power_watts gauge\n");
        let mut fleet_watts_sum: u32 = 0;
        let mut any_watts = false;
        for host in &self.servers {
            if let Some(w) = host.power_watts {
                fleet_watts_sum = fleet_watts_sum.saturating_add(w);
                any_watts = true;
                out.push_str(&format!(
                    "dmfc_server_power_watts{{server=\"{}\"}} {w}\n",
                    prom_escape(&host.name)
                ));
            }
        }
        if any_watts {
            let btu_hr = f64::from(fleet_watts_sum) * 3.41214;
            out.push_str("# HELP dmfc_fleet_power_watts Total instantaneous fleet power consumption in Watts.\n");
            out.push_str("# TYPE dmfc_fleet_power_watts gauge\n");
            out.push_str(&format!("dmfc_fleet_power_watts {fleet_watts_sum}\n"));
            out.push_str("# HELP dmfc_fleet_btu_per_hour Estimated total fleet heat output in BTU/hr (watts * 3.41214).\n");
            out.push_str("# TYPE dmfc_fleet_btu_per_hour gauge\n");
            out.push_str(&format!("dmfc_fleet_btu_per_hour {btu_hr:.2}\n"));
        }

        out.push_str("# HELP dmfc_server_fan_duty_percent Target static fan duty percentage.\n");
        out.push_str("# TYPE dmfc_server_fan_duty_percent gauge\n");
        for host in &self.servers {
            if host.mode == "static" || host.mode == "dell-dynamic" {
                out.push_str(&format!(
                    "dmfc_server_fan_duty_percent{{server=\"{}\"}} {}\n",
                    prom_escape(&host.name),
                    host.fan_pct
                ));
            }
        }

        out.push_str("# HELP dmfc_server_band_index Active fan curve band index.\n");
        out.push_str("# TYPE dmfc_server_band_index gauge\n");
        for host in &self.servers {
            if host.mode == "static" || host.mode == "dell-dynamic" {
                out.push_str(&format!(
                    "dmfc_server_band_index{{server=\"{}\"}} {}\n",
                    prom_escape(&host.name),
                    host.band_index
                ));
            }
        }

        out.push_str(
            "# HELP dmfc_server_max_fan_rpm Maximum chassis fan RPM reported by BMC/iDRAC.\n",
        );
        out.push_str("# TYPE dmfc_server_max_fan_rpm gauge\n");
        for host in &self.servers {
            if let Some(rpm) = host.max_fan_rpm {
                out.push_str(&format!(
                    "dmfc_server_max_fan_rpm{{server=\"{}\"}} {rpm}\n",
                    prom_escape(&host.name)
                ));
            }
        }

        out.push_str(
            "# HELP dmfc_server_fan_rpm Individual chassis fan RPM reported by BMC/iDRAC.\n",
        );
        out.push_str("# TYPE dmfc_server_fan_rpm gauge\n");
        for host in &self.servers {
            let srv_label = prom_escape(&host.name);
            for fan in &host.fans {
                out.push_str(&format!(
                    "dmfc_server_fan_rpm{{server=\"{srv_label}\",fan=\"{}\"}} {}\n",
                    prom_escape(&fan.name),
                    fan.rpm
                ));
            }
        }

        out.push_str("# HELP dmfc_server_failed_fans Number of failed, stalled (0 RPM), or degraded chassis fans detected.\n");
        out.push_str("# TYPE dmfc_server_failed_fans gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_failed_fans{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                host.failed_fans.len()
            ));
        }

        out.push_str("# HELP dmfc_server_external_temp_celsius External thermal sensor temperature (GPU/NVMe/HDD).\n");
        out.push_str("# TYPE dmfc_server_external_temp_celsius gauge\n");
        for host in &self.servers {
            let srv_label = prom_escape(&host.name);
            for ext in &host.external_sensors {
                if let Some(t) = ext.temp_c {
                    out.push_str(&format!(
                        "dmfc_server_external_temp_celsius{{server=\"{srv_label}\",sensor=\"{}\"}} {t}\n",
                        prom_escape(&ext.name)
                    ));
                }
            }
        }

        out.push_str("# HELP dmfc_server_external_sensor_stale Whether an external thermal sensor is stale (1=stale, 0=fresh).\n");
        out.push_str("# TYPE dmfc_server_external_sensor_stale gauge\n");
        for host in &self.servers {
            let srv_label = prom_escape(&host.name);
            for ext in &host.external_sensors {
                out.push_str(&format!(
                    "dmfc_server_external_sensor_stale{{server=\"{srv_label}\",sensor=\"{}\"}} {}\n",
                    prom_escape(&ext.name),
                    i32::from(ext.stale)
                ));
            }
        }

        out.push_str("# HELP dmfc_server_emergency_active Whether thermal emergency handling is active (1=yes, 0=no).\n");
        out.push_str("# TYPE dmfc_server_emergency_active gauge\n");
        for host in &self.servers {
            let emerg = host.is_thermal_emergency();
            out.push_str(&format!(
                "dmfc_server_emergency_active{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                i32::from(emerg)
            ));
        }

        out.push_str("# HELP dmfc_server_adaptive_damping_level Current adaptive anti-hunting damping level (0=off, 1=L1, 2=L2).\n");
        out.push_str("# TYPE dmfc_server_adaptive_damping_level gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_adaptive_damping_level{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                host.adaptive_damping_level
            ));
        }

        out.push_str("# HELP dmfc_server_reversals_1h Number of up/down band reversals in the last 60 minutes.\n");
        out.push_str("# TYPE dmfc_server_reversals_1h gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_reversals_1h{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                host.reversals_1h
            ));
        }

        out.push_str("# HELP dmfc_server_cpu_temp_slope_c_per_min Smoothed CPU temperature velocity in C per minute.\n");
        out.push_str("# TYPE dmfc_server_cpu_temp_slope_c_per_min gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_cpu_temp_slope_c_per_min{{server=\"{}\"}} {:.2}\n",
                prom_escape(&host.name),
                host.temp_slope_c_per_min
            ));
        }

        out.push_str("# HELP dmfc_server_inlet_boost_active Whether ambient inlet temperature fan boost is active (1=yes, 0=no).\n");
        out.push_str("# TYPE dmfc_server_inlet_boost_active gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_inlet_boost_active{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                i32::from(host.inlet_boost_active)
            ));
        }

        out.push_str("# HELP dmfc_server_exhaust_boost_active Whether exhaust temperature or delta fan boost is active (1=yes, 0=no).\n");
        out.push_str("# TYPE dmfc_server_exhaust_boost_active gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_exhaust_boost_active{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                i32::from(host.exhaust_boost_active)
            ));
        }

        out.push_str("# HELP dmfc_server_schedule_active Whether a time-of-day schedule window is currently active (1=yes, 0=no).\n");
        out.push_str("# TYPE dmfc_server_schedule_active gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_schedule_active{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                i32::from(host.active_schedule.is_some())
            ));
        }

        out.push_str("# HELP dmfc_server_override_active Whether a temporary fan profile override is currently active (1=yes, 0=no).\n");
        out.push_str("# TYPE dmfc_server_override_active gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_override_active{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                i32::from(host.active_override.is_some())
            ));
        }

        let has_any_zones = self.servers.iter().any(|h| !h.zones.is_empty());
        if has_any_zones {
            out.push_str(
                "# HELP dmfc_server_zone_fan_duty_percent Target fan duty percentage per configured fan zone.\n",
            );
            out.push_str("# TYPE dmfc_server_zone_fan_duty_percent gauge\n");
            for host in &self.servers {
                let srv_label = prom_escape(&host.name);
                for z in &host.zones {
                    out.push_str(&format!(
                        "dmfc_server_zone_fan_duty_percent{{server=\"{srv_label}\",zone=\"{}\",fan_id=\"{}\"}} {}\n",
                        prom_escape(&z.name),
                        z.fan_id,
                        z.fan_pct
                    ));
                }
            }

            out.push_str(
                "# HELP dmfc_server_zone_temp_celsius Driving temperature in Celsius for independent fan zones.\n",
            );
            out.push_str("# TYPE dmfc_server_zone_temp_celsius gauge\n");
            for host in &self.servers {
                let srv_label = prom_escape(&host.name);
                for z in &host.zones {
                    if let Some(t) = z.temp_c {
                        out.push_str(&format!(
                            "dmfc_server_zone_temp_celsius{{server=\"{srv_label}\",zone=\"{}\",fan_id=\"{}\"}} {t}\n",
                            prom_escape(&z.name),
                            z.fan_id
                        ));
                    }
                }
            }
        }

        out.push_str(
            "# HELP dmfc_server_monitor_only Whether this server is configured in read-only monitor_only mode (1=yes, 0=no).\n",
        );
        out.push_str("# TYPE dmfc_server_monitor_only gauge\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_monitor_only{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                i32::from(host.monitor_only)
            ));
        }

        out.push_str(
            "# HELP dmfc_server_idrac_reachable Whether the host iDRAC IPMI interface is reachable (1=reachable, 0=unreachable).\n",
        );
        out.push_str("# TYPE dmfc_server_idrac_reachable gauge\n");
        for host in &self.servers {
            if let Some(reachable) = host.idrac_reachable {
                out.push_str(&format!(
                    "dmfc_server_idrac_reachable{{server=\"{}\"}} {}\n",
                    prom_escape(&host.name),
                    i32::from(reachable)
                ));
            }
        }

        out.push_str(
            "# HELP dmfc_server_chassis_power_on Host chassis power state reported by iDRAC (1=on, 0=off; omitted if unknown).\n",
        );
        out.push_str("# TYPE dmfc_server_chassis_power_on gauge\n");
        for host in &self.servers {
            if let Some(power) = host.chassis_power.as_deref() {
                let val = match power {
                    "on" => Some(1),
                    "off" => Some(0),
                    _ => None,
                };
                if let Some(v) = val {
                    out.push_str(&format!(
                        "dmfc_server_chassis_power_on{{server=\"{}\"}} {v}\n",
                        prom_escape(&host.name)
                    ));
                }
            }
        }

        out.push_str(
            "# HELP dmfc_server_mode Active controller mode per host (1 for current mode).\n",
        );
        out.push_str("# TYPE dmfc_server_mode gauge\n");
        for host in &self.servers {
            let srv_label = prom_escape(&host.name);
            for m in [
                "initializing",
                "static",
                "dell-dynamic",
                "redfish-profile",
                "monitor-only",
                "skip",
                "standby",
                "error",
            ] {
                out.push_str(&format!(
                    "dmfc_server_mode{{server=\"{srv_label}\",mode=\"{m}\"}} {}\n",
                    i32::from(host.mode == m)
                ));
            }
        }

        out.push_str(
            "# HELP dmfc_server_ipmi_errors_total Total IPMI cycle errors since startup.\n",
        );
        out.push_str("# TYPE dmfc_server_ipmi_errors_total counter\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_ipmi_errors_total{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                host.ipmi_errors_total
            ));
        }

        out.push_str("# HELP dmfc_server_rpm_guard_reasserts_total Total RPM-guard static reasserts since startup.\n");
        out.push_str("# TYPE dmfc_server_rpm_guard_reasserts_total counter\n");
        for host in &self.servers {
            out.push_str(&format!(
                "dmfc_server_rpm_guard_reasserts_total{{server=\"{}\"}} {}\n",
                prom_escape(&host.name),
                host.rpm_guard_reasserts_total
            ));
        }

        out.push_str(
            "# HELP dmfc_server_baseline_drift_hints Number of active 30-day rolling baseline drift hints per host.\n",
        );
        out.push_str("# TYPE dmfc_server_baseline_drift_hints gauge\n");
        for host in &self.servers {
            let drift_count = host
                .thermal_health_hints
                .iter()
                .filter(|h| is_baseline_drift_hint_code(&h.code))
                .count();
            out.push_str(&format!(
                "dmfc_server_baseline_drift_hints{{server=\"{}\"}} {drift_count}\n",
                prom_escape(&host.name)
            ));
        }

        out.push_str(
            "# HELP dmfc_server_band_transitions_total Total band transitions since startup.\n",
        );
        out.push_str("# TYPE dmfc_server_band_transitions_total counter\n");
        for host in &self.servers {
            let srv_label = prom_escape(&host.name);
            out.push_str(&format!(
                "dmfc_server_band_transitions_total{{server=\"{srv_label}\",direction=\"up\"}} {}\n",
                host.band_ups_total
            ));
            out.push_str(&format!(
                "dmfc_server_band_transitions_total{{server=\"{srv_label}\",direction=\"down\"}} {}\n",
                host.band_downs_total
            ));
        }

        let has_any_psu = self.servers.iter().any(|h| {
            h.chassis_health
                .as_ref()
                .and_then(|c| c.psu_healthy)
                .is_some()
        });
        if has_any_psu {
            out.push_str(
                "# HELP dmfc_server_psu_ok Whether chassis power supplies and redundancy are healthy (1=ok, 0=fault).\n",
            );
            out.push_str("# TYPE dmfc_server_psu_ok gauge\n");
            for host in &self.servers {
                if let Some(ok) = host.chassis_health.as_ref().and_then(|c| c.psu_healthy) {
                    out.push_str(&format!(
                        "dmfc_server_psu_ok{{server=\"{}\"}} {}\n",
                        prom_escape(&host.name),
                        i32::from(ok)
                    ));
                }
            }
        }

        let has_any_chassis = self.servers.iter().any(|h| h.chassis_health.is_some());
        if has_any_chassis {
            out.push_str(
                "# HELP dmfc_server_sel_critical_total Total NEW critical/degraded hardware SEL alerts observed since startup.\n",
            );
            out.push_str("# TYPE dmfc_server_sel_critical_total counter\n");
            for host in &self.servers {
                if let Some(ref ch) = host.chassis_health {
                    out.push_str(&format!(
                        "dmfc_server_sel_critical_total{{server=\"{}\"}} {}\n",
                        prom_escape(&host.name),
                        ch.sel_critical_total
                    ));
                }
            }
        }

        out
    }

    /// Generate a scrubbed Markdown summary directly from in-memory ring-buffer history.
    pub fn build_scrubbed_summary(&self, configs: &[ServerConfig]) -> String {
        let mut jsonl = String::new();
        for host in &self.servers {
            for pt in &host.history {
                let mut rec = serde_json::Map::new();
                rec.insert("ts".into(), json!(pt.ts));
                rec.insert("server".into(), json!(host.name));
                rec.insert("mode".into(), json!(pt.mode));
                rec.insert("reason".into(), json!(pt.reason));
                if let Some(v) = pt.cpu_temp_c {
                    rec.insert("temp_c".into(), json!(v));
                }
                if !pt.cpu_temps_c.is_empty() {
                    rec.insert("cpu_temps_c".into(), json!(pt.cpu_temps_c));
                }
                if let Some(v) = pt.inlet_temp_c {
                    rec.insert("inlet_temp_c".into(), json!(v));
                }
                if let Some(v) = pt.exhaust_temp_c {
                    rec.insert("exhaust_temp_c".into(), json!(v));
                }
                if let Some(v) = pt.fan_pct {
                    rec.insert("fan_pct".into(), json!(v));
                }
                if let Some(v) = pt.band_index {
                    rec.insert("band_index".into(), json!(v));
                }
                if let Some(v) = pt.max_fan_rpm {
                    rec.insert("max_fan_rpm".into(), json!(v));
                }
                if let Some(v) = pt.power_watts {
                    rec.insert("power_watts".into(), json!(v));
                }
                if let Ok(line) = serde_json::to_string(&Value::Object(rec)) {
                    jsonl.push_str(&line);
                    jsonl.push('\n');
                }
            }
        }
        let mut drift_map: HashMap<String, Vec<ThermalHealthHint>> = HashMap::new();
        for host in &self.servers {
            let drift: Vec<ThermalHealthHint> = host
                .thermal_health_hints
                .iter()
                .filter(|h| is_baseline_drift_hint_code(&h.code))
                .cloned()
                .collect();
            if !drift.is_empty() {
                drift_map.insert(host.name.clone(), drift);
            }
        }
        let summary = LogSummary::from_jsonl(&jsonl);
        summary.to_markdown_with_drift(Some(configs), Some(&drift_map))
    }

    /// Build sanitized visual Rack Elevation metadata (`GET /api/rack`) with zero IPs/credentials.
    pub fn rack_json(&self) -> Value {
        let mut by_rack: BTreeMap<String, Vec<&LiveHostSnapshot>> = BTreeMap::new();
        let mut unassigned: Vec<&LiveHostSnapshot> = Vec::new();
        let mut groups_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut tags_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

        for host in &self.servers {
            if let Some(ref g) = host.thermal_group {
                if !g.trim().is_empty() {
                    groups_set.insert(g.clone());
                }
            }
            for t in &host.tags {
                if !t.trim().is_empty() {
                    tags_set.insert(t.clone());
                }
            }
            if let Some(r) = host
                .rack
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                by_rack.entry(r.to_string()).or_default().push(host);
            } else {
                unassigned.push(host);
            }
        }

        let serialize_host = |h: &LiveHostSnapshot| {
            let emerg = h.is_thermal_emergency();
            json!({
                "index": h.index,
                "name": h.name,
                "rack": h.rack,
                "u_position": h.u_position,
                "u_height": h.u_height,
                "thermal_group": h.thermal_group,
                "tags": h.tags,
                "mode": h.mode,
                "reason": h.reason,
                "bmc_vendor": h.bmc_vendor,
                "monitor_only": h.monitor_only,
                "chassis_power": h.chassis_power,
                "cpu_temp_c": h.cpu_temp_c,
                "inlet_temp_c": h.inlet_temp_c,
                "exhaust_temp_c": h.exhaust_temp_c,
                "fan_pct": h.fan_pct,
                "max_fan_rpm": h.max_fan_rpm,
                "power_watts": h.power_watts,
                "emergency_threshold_c": h.emergency_threshold_c,
                "emergency_active": emerg,
                "group_precool_active": h.group_precool_group.is_some(),
                "group_precool_peer": h.group_precool_peer,
            })
        };

        let mut racks_out = Vec::with_capacity(by_rack.len());
        for (rack_name, hosts) in by_rack {
            let max_u: u8 = hosts
                .iter()
                .map(|h| {
                    let pos = h.u_position.unwrap_or(1);
                    pos.saturating_add(h.u_height.saturating_sub(1))
                })
                .max()
                .unwrap_or(12);
            let u_capacity: u8 = if max_u <= 12 {
                12
            } else if max_u <= 24 {
                24
            } else if max_u <= 42 {
                42
            } else {
                max_u.min(60)
            };
            let rack_watts_vec: Vec<u32> = hosts.iter().filter_map(|h| h.power_watts).collect();
            let total_power_watts: Option<u32> = if rack_watts_vec.is_empty() {
                None
            } else {
                Some(rack_watts_vec.into_iter().sum())
            };
            let total_btu_per_hour =
                total_power_watts.map(|w| (f64::from(w) * 3.41214 * 10.0).round() / 10.0);
            let servers_json: Vec<Value> = hosts.into_iter().map(serialize_host).collect();
            racks_out.push(json!({
                "name": rack_name,
                "u_capacity": u_capacity,
                "total_power_watts": total_power_watts,
                "total_btu_per_hour": total_btu_per_hour,
                "servers": servers_json,
            }));
        }

        let unassigned_json: Vec<Value> = unassigned.into_iter().map(serialize_host).collect();
        json!({
            "racks": racks_out,
            "unassigned": unassigned_json,
            "thermal_groups": groups_set.into_iter().collect::<Vec<_>>(),
            "tags": tags_set.into_iter().collect::<Vec<_>>(),
        })
    }

    pub fn status_json(&self, now_epoch: f64) -> Value {
        let active_count = self
            .servers
            .iter()
            .filter(|s| {
                s.mode == "static"
                    || s.mode == "dell-dynamic"
                    || s.mode == "redfish-profile"
                    || s.mode == "monitor-only"
            })
            .count();
        let monitor_only_count = self
            .servers
            .iter()
            .filter(|s| s.mode == "monitor-only")
            .count();
        let standby_count = self.servers.iter().filter(|s| s.mode == "skip").count();
        let error_count = self.servers.iter().filter(|s| s.mode == "error").count();
        let idrac_reachable_count = self
            .servers
            .iter()
            .filter(|s| s.idrac_reachable == Some(true))
            .count();
        let powered_off_count = self
            .servers
            .iter()
            .filter(|s| s.chassis_power.as_deref() == Some("off"))
            .count();
        let emergency_count = self
            .servers
            .iter()
            .filter(|s| s.is_thermal_emergency())
            .count();

        let peak_cpu_temp = self.servers.iter().filter_map(|s| s.cpu_temp_c).max();
        let peak_cpu_host = self
            .servers
            .iter()
            .filter_map(|s| s.cpu_temp_c.map(|t| (t, s.name.as_str())))
            .max_by_key(|(t, _)| *t)
            .map(|(_, n)| n);

        let peak_fan_rpm = self.servers.iter().filter_map(|s| s.max_fan_rpm).max();
        let total_power_watts: Option<u32> = {
            let watts: Vec<u32> = self.servers.iter().filter_map(|s| s.power_watts).collect();
            if watts.is_empty() {
                None
            } else {
                Some(watts.into_iter().sum())
            }
        };
        let total_btu_per_hour: Option<f64> =
            total_power_watts.map(|w| (f64::from(w) * 3.41214 * 10.0).round() / 10.0);
        let estimated_monthly_kwh: Option<f64> =
            total_power_watts.map(|w| ((f64::from(w) * 730.0 / 1000.0) * 10.0).round() / 10.0);
        let estimated_monthly_cost: Option<f64> =
            match (estimated_monthly_kwh, self.electricity_cost_per_kwh) {
                (Some(kwh), Some(rate)) if rate > 0.0 => {
                    Some(((kwh * rate) * 100.0).round() / 100.0)
                }
                _ => None,
            };
        let active_duties: Vec<u64> = self
            .servers
            .iter()
            .filter(|s| s.mode == "static" || s.mode == "dell-dynamic")
            .map(|s| u64::from(s.fan_pct))
            .collect();
        let avg_fan_pct = if active_duties.is_empty() {
            None
        } else {
            Some(
                (active_duties.iter().sum::<u64>() as f64 / active_duties.len() as f64 * 10.0)
                    .round()
                    / 10.0,
            )
        };

        let mut fleet_warnings = Vec::new();
        if self.ha_role == "standby" && self.ha_active {
            fleet_warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "ha-failover-active".to_string(),
                message: "HA FAILOVER ACTIVE: Primary controller is unreachable or stale — this standby instance is actively managing fans.".to_string(),
            });
        } else if self.ha_role == "standby" && !self.ha_active {
            let status_note = match self.ha_primary_healthy {
                Some(true) => "Primary controller is healthy",
                Some(false) => "Primary probe failed (awaiting failover threshold)",
                None => "Checking primary controller",
            };
            fleet_warnings.push(HostWarning {
                level: "info".to_string(),
                code: "ha-hot-standby".to_string(),
                message: format!("HOT STANDBY: {status_note} — 0 IPMI writes while standing by; automatic failover armed."),
            });
        }
        if !self.debug_log_writable {
            fleet_warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "log-unwritable".to_string(),
                message: "Debug JSONL log path is not writable — check container /logs directory permissions for the container UID (default 1000; 568 on TrueNAS SCALE; 99 on Unraid). Control loop continues safely.".to_string(),
            });
        }
        if let Some(ref syslog_msg) = self.syslog_warning {
            fleet_warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "syslog-delivery-error".to_string(),
                message: syslog_msg.clone(),
            });
        }
        if let Some(ref spoof_msg) = self.forward_auth_spoof_warning {
            fleet_warnings.push(HostWarning {
                level: "warn".to_string(),
                code: "forward-auth-spoof".to_string(),
                message: spoof_msg.clone(),
            });
        }
        for host in &self.servers {
            for w in &host.warnings {
                if w.level == "crit" || w.level == "warn" {
                    fleet_warnings.push(HostWarning {
                        level: w.level.clone(),
                        code: w.code.clone(),
                        message: format!("[{}] {}", host.name, w.message),
                    });
                }
            }
        }

        let uptime_seconds = (now_epoch - self.started_at_epoch).max(0.0) as u64;
        let canary_remaining_seconds = if self.max_runtime_minutes > 0 {
            let limit_secs = self.max_runtime_minutes.saturating_mul(60);
            Some(limit_secs.saturating_sub(uptime_seconds))
        } else {
            None
        };

        let pending_confirm_json = self.pending_confirm.as_ref().map(|p| {
            let mut refreshed = p.clone();
            refreshed.remaining_seconds = (p.deadline_epoch - now_epoch).max(0.0).ceil() as u64;
            refreshed
        });

        json!({
            "version": self.version,
            "demo_mode": self.demo_mode,
            "awaiting_config": self.awaiting_config,
            "config_path": self.awaiting_config_path,
            "config_error": self.awaiting_config_error,
            "now_epoch": now_epoch,
            "uptime_seconds": uptime_seconds,
            "loop_interval_seconds": self.loop_interval_seconds,
            "max_runtime_minutes": self.max_runtime_minutes,
            "canary_remaining_seconds": canary_remaining_seconds,
            "debug_log_writable": self.debug_log_writable,
            "web_ui_control_enabled": self.web_ui_control_enabled,
            "settings_writable": self.settings_writable,
            "auth_configured": self.auth_configured,
            "encryption_at_rest": self.encryption_at_rest,
            "ui_profile": self.ui_profile,
            "ui_profile_from_env": self.ui_profile_from_env,
            "active_enterprise_features": self.active_enterprise_features,
            "pending_confirm": pending_confirm_json,
            "override_ttl_minutes": self.override_ttl_minutes,
            "ha": {
                "role": self.ha_role,
                "active": self.ha_active,
                "primary_healthy": self.ha_primary_healthy,
                "failover_active": self.ha_role == "standby" && self.ha_active,
                "failover_count": self.ha_failover_count,
            },
            "fleet": {
                "total_servers": self.servers.len(),
                "active_servers": active_count,
                "monitor_only_servers": monitor_only_count,
                "standby_servers": standby_count,
                "powered_off_servers": powered_off_count,
                "idrac_reachable_servers": idrac_reachable_count,
                "error_servers": error_count,
                "emergency_servers": emergency_count,
                "peak_cpu_temp_c": peak_cpu_temp,
                "peak_cpu_host": peak_cpu_host,
                "peak_fan_rpm": peak_fan_rpm,
                "avg_fan_pct": avg_fan_pct,
                "total_power_watts": total_power_watts,
                "total_btu_per_hour": total_btu_per_hour,
                "estimated_monthly_kwh": estimated_monthly_kwh,
                "estimated_monthly_cost": estimated_monthly_cost,
                "warning_count": fleet_warnings.len(),
            },
            "warnings": fleet_warnings,
            "servers": self.servers,
        })
    }

    pub fn history_json(&self, server_index: usize, minutes: u64, now_epoch: f64) -> Option<Value> {
        self.history_json_since(server_index, minutes, None, now_epoch)
    }

    /// Return history points within `minutes` window, optionally filtered to points strictly newer
    /// than `since_epoch` for lightweight incremental UI updates.
    pub fn history_json_since(
        &self,
        server_index: usize,
        minutes: u64,
        since_epoch: Option<f64>,
        now_epoch: f64,
    ) -> Option<Value> {
        let host = self.servers.get(server_index)?;
        let cutoff = if minutes == 0 {
            0.0
        } else {
            now_epoch - (minutes as f64 * 60.0)
        };
        let points: Vec<&HistoryPoint> = host
            .history
            .iter()
            .filter(|pt| pt.epoch == 0.0 || pt.epoch >= cutoff)
            .filter(|pt| since_epoch.is_none_or(|se| pt.epoch > se))
            .collect();

        Some(json!({
            "server_index": host.index,
            "server": host.name,
            "minutes": minutes,
            "incremental": since_epoch.is_some(),
            "points": points,
        }))
    }
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub fn is_notable_event(prev_mode: &str, mode: &str, reason: &str) -> bool {
    let base = reason.split('+').next().unwrap_or(reason);
    prev_mode != mode
        || is_step_up_reason(reason)
        || is_step_down_reason(reason)
        || matches!(
            base,
            "startup-init"
                | "emergency-enter"
                | "emergency-static-hold"
                | "emergency-exit"
                | "monitor-emergency"
                | "override-dell-auto"
        )
        || reason.contains("rpm-guard-reassert")
        || reason.contains("failed-fan")
        || reason.contains("group-precool")
}

fn parse_local_ts_to_epoch(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if let Ok(ts) = trimmed.parse::<Timestamp>() {
        return Some(ts.as_second() as f64);
    }
    let dt = CivilDateTime::strptime("%Y-%m-%d %H:%M:%S", trimmed).ok()?;
    let ts = TimeZone::system().to_timestamp(dt).ok()?;
    Some(ts.as_second() as f64)
}
