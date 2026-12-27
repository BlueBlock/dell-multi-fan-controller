//! Automated fan calibration & acoustic/power efficiency knee discovery for active Dell
//! (`0x30 0x30`) and Supermicro (`0x30 0x70 0x66`) IPMI hosts.
//!
//! Safety & isolation invariants:
//! - Rejects `monitor_only: true`, `bmc_vendor: "generic"`, `ipmi_interface: "redfish"`, and
//!   powered-off hosts before issuing any fan writes.
//! - Enforces a single-flight lock per host (`CalibrationManager`), pausing normal
//!   `control_server_coordinated` ticks ONLY for the target host while all other hosts continue
//!   normally, and never records calibration sweep points into `BaselineStore`.
//! - Enforces a hard duty floor `>= 10%` (unless explicit CLI `--min-pct`), max `100%`.
//! - Immediately aborts and restores safety/normal control on
//!   `cpu_temp_c >= emergency_threshold_c - 5`, any `0 RPM` or degraded fan reading, user cancel,
//!   or `SIGTERM`/`SIGINT`.

use crate::config::{sort_and_validate_bands, BmcVendor, FanBand, IpmiInterface, ServerConfig};
use crate::controller::{band_for_temp, log_line, timestamp_rfc3339_now};
use crate::ipmi::{
    apply_bmc_dynamic, apply_bmc_static, parse_chassis_power_status, parse_fan_sensors,
    parse_power_watts, parse_temperature_sensors_with_filter, read_supermicro_fan_mode,
    ChassisPowerState, IpmiRunner,
};
use crate::telemetry::{FanBandDto, FanReading};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

pub const DEFAULT_CALIBRATION_STEPS: &[u8] = &[15, 25, 40, 60, 80];
pub const DEFAULT_SETTLE_SECONDS: u64 = 20;
pub const HARD_MIN_DUTY_PCT: u8 = 10;
pub const MAX_DUTY_PCT: u8 = 100;
pub const THERMAL_ABORT_MARGIN_C: i32 = 5;

/// Validated calibration sweep parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrationOptions {
    pub steps: Vec<u8>,
    pub settle_seconds: u64,
    pub min_duty_floor: u8,
}

impl Default for CalibrationOptions {
    fn default() -> Self {
        Self {
            steps: DEFAULT_CALIBRATION_STEPS.to_vec(),
            settle_seconds: DEFAULT_SETTLE_SECONDS,
            min_duty_floor: HARD_MIN_DUTY_PCT,
        }
    }
}

impl CalibrationOptions {
    pub fn validate(&self) -> Result<Self, String> {
        let floor = self.min_duty_floor.clamp(1, MAX_DUTY_PCT);
        if self.steps.is_empty() {
            return Err("Calibration requires at least one duty step".to_string());
        }
        if self.steps.len() > 20 {
            return Err("Calibration supports at most 20 duty steps".to_string());
        }
        let mut clean = Vec::with_capacity(self.steps.len());
        for &s in &self.steps {
            if s < floor || s > MAX_DUTY_PCT {
                return Err(format!(
                    "Calibration duty step {s}% out of safe range ({floor}%..={MAX_DUTY_PCT}%)"
                ));
            }
            clean.push(s);
        }
        clean.sort_unstable();
        clean.dedup();
        if self.settle_seconds > 300 {
            return Err(format!(
                "Calibration settle_seconds must be <= 300, got {}",
                self.settle_seconds
            ));
        }
        Ok(Self {
            steps: clean,
            settle_seconds: self.settle_seconds,
            min_duty_floor: floor,
        })
    }
}

/// Parse a comma-separated list of duty steps (e.g. `"15,25,40,60,80"`) enforcing `min_duty_floor..=100`.
pub fn parse_steps_csv(raw: &str, min_duty_floor: u8) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = trimmed.parse::<u8>().map_err(|_| {
            format!("Invalid duty step '{trimmed}' (expected integer {min_duty_floor}..=100)")
        })?;
        if val < min_duty_floor || val > MAX_DUTY_PCT {
            return Err(format!(
                "Calibration duty step {val}% out of safe range ({min_duty_floor}%..={MAX_DUTY_PCT}%)"
            ));
        }
        out.push(val);
    }
    if out.is_empty() {
        return Err("Calibration steps list cannot be empty".to_string());
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Reject hosts that cannot safely run automated raw-IPMI fan duty calibration.
pub fn validate_calibration_target(server: &ServerConfig) -> Result<(), String> {
    if server.monitor_only {
        return Err(format!(
            "Calibration rejected for '{}': monitor_only hosts never issue fan writes",
            server.name
        ));
    }
    if server.bmc_vendor == BmcVendor::Generic {
        return Err(format!(
            "Calibration rejected for '{}': bmc_vendor 'generic' is strictly read-only",
            server.name
        ));
    }
    if server.ipmi_interface == IpmiInterface::Redfish {
        return Err(format!(
            "Calibration rejected for '{}': ipmi_interface 'redfish' does not support arbitrary PWM duty stepping",
            server.name
        ));
    }
    Ok(())
}

/// Measurements captured after settling at one calibration duty step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CalibrationStepSample {
    pub duty_pct: u8,
    pub cpu_temp_c: i32,
    pub inlet_temp_c: Option<i32>,
    pub exhaust_temp_c: Option<i32>,
    pub fans: Vec<FanReading>,
    pub min_rpm: u32,
    pub avg_rpm: u32,
    pub max_rpm: u32,
    pub power_watts: Option<u32>,
    pub watts_delta_vs_lowest: Option<i32>,
}

/// Identified acoustic/power efficiency knee (`ΔWatts / ΔRPM` inflection point).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EfficiencyKnee {
    pub duty_pct: u8,
    pub avg_rpm: u32,
    pub power_watts: Option<u32>,
    pub watts_delta_vs_lowest: Option<i32>,
    pub marginal_watts_per_1k_rpm: Option<f64>,
    pub summary: String,
}

/// Safe RPM guards and starter fan curve derived from calibration sweep samples.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CalibrationRecommendations {
    pub min_fan_rpm_guard: u32,
    pub max_fan_rpm_guard: u32,
    pub efficiency_knee: Option<EfficiencyKnee>,
    pub fan_curve: Vec<FanBandDto>,
    pub starter_config_json: String,
}

/// Lifecycle state of a calibration sweep job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationState {
    Idle,
    Running,
    Completed,
    Aborted,
    Cancelled,
    Failed,
}

/// Live & final snapshot of one host's calibration run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationStatus {
    pub server: String,
    pub bmc_vendor: String,
    pub state: CalibrationState,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub current_step_index: usize,
    pub total_steps: usize,
    pub current_duty_pct: Option<u8>,
    pub steps_planned: Vec<u8>,
    pub settle_seconds: u64,
    pub thermal_abort_c: i32,
    pub samples: Vec<CalibrationStepSample>,
    pub recommendations: Option<CalibrationRecommendations>,
    pub abort_reason: Option<String>,
    pub restored_mode: Option<String>,
    pub simulated: bool,
}

impl CalibrationStatus {
    /// Render a clean, credential-free CLI summary table + starter JSON snippet.
    pub fn to_cli_report(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Fan Calibration Report — {} (vendor={}, state={:?})\n",
            self.server, self.bmc_vendor, self.state
        ));
        if let Some(ref reason) = self.abort_reason {
            out.push_str(&format!("Abort / Note: {reason}\n"));
        }
        if let Some(ref restored) = self.restored_mode {
            out.push_str(&format!("Restored Control: {restored}\n"));
        }
        out.push_str(
            "\nDuty % | Min RPM | Avg RPM | Max RPM | CPU °C | Inlet °C | Watts | ΔW vs Low\n",
        );
        out.push_str(
            "-------+---------+---------+---------+--------+----------+-------+----------\n",
        );
        for s in &self.samples {
            let inlet = s
                .inlet_temp_c
                .map_or_else(|| "  --".to_string(), |t| format!("{t:>4}"));
            let watts = s
                .power_watts
                .map_or_else(|| "  --".to_string(), |w| format!("{w:>4}W"));
            let dw = s
                .watts_delta_vs_lowest
                .map_or_else(|| "   --".to_string(), |d| format!("{d:>+4}W"));
            out.push_str(&format!(
                "{:>5}% | {:>7} | {:>7} | {:>7} | {:>5}°C | {:>8} | {:>5} | {:>9}\n",
                s.duty_pct, s.min_rpm, s.avg_rpm, s.max_rpm, s.cpu_temp_c, inlet, watts, dw
            ));
        }
        if let Some(ref recs) = self.recommendations {
            if let Some(ref knee) = recs.efficiency_knee {
                out.push_str(&format!("\nEfficiency Knee: {}\n", knee.summary));
            }
            out.push_str(&format!(
                "Recommended Guards: min_fan_rpm_guard={}, max_fan_rpm_guard={}\n",
                recs.min_fan_rpm_guard, recs.max_fan_rpm_guard
            ));
            out.push_str("\nStarter Curve & Guards JSON:\n");
            out.push_str(&recs.starter_config_json);
            out.push('\n');
        }
        out
    }
}

fn round_down_100(rpm: u32) -> u32 {
    (rpm / 100) * 100
}

fn round_up_100(rpm: u32) -> u32 {
    rpm.div_ceil(100) * 100
}

fn extract_inlet_exhaust_simple(
    all_temps: &[(String, i32)],
    inlet_override: Option<&str>,
    exhaust_override: Option<&str>,
) -> (Option<i32>, Option<i32>) {
    let find_sensor = |custom: Option<&str>, keywords: &[&str]| -> Option<i32> {
        if let Some(pat) = custom.map(str::trim).filter(|s| !s.is_empty()) {
            let low = pat.to_ascii_lowercase();
            if let Some((_, t)) = all_temps
                .iter()
                .find(|(n, _)| n.to_ascii_lowercase().contains(&low))
            {
                return Some(*t);
            }
        }
        all_temps
            .iter()
            .find(|(n, _)| {
                let low = n.to_ascii_lowercase();
                keywords.iter().any(|k| low.contains(k))
            })
            .map(|(_, t)| *t)
    };
    (
        find_sensor(inlet_override, &["inlet", "ambient"]),
        find_sensor(exhaust_override, &["exhaust"]),
    )
}

/// Compute the acoustic/power efficiency knee (`ΔWatts / ΔRPM` inflection), safe
/// `min_fan_rpm_guard` / `max_fan_rpm_guard`, and starter 5-band fan curve JSON from sweep data.
pub fn compute_calibration_recommendations(
    server: &ServerConfig,
    samples: &[CalibrationStepSample],
) -> CalibrationRecommendations {
    let mut ordered = samples.to_vec();
    ordered.sort_by_key(|s| s.duty_pct);

    // 1. Identify efficiency knee via ΔWatts / ΔRPM inflection across consecutive steps.
    let efficiency_knee = detect_efficiency_knee(&ordered);

    // 2. Compute safe RPM guards from observed healthy RPM bounds.
    let lowest = ordered.first();
    let highest = ordered.last();
    let min_fan_rpm_guard = lowest
        .map(|s| {
            let scaled = ((f64::from(s.min_rpm)) * 0.70).floor() as u32;
            round_down_100(scaled)
                .max(400)
                .min(s.min_rpm.saturating_sub(100).max(300))
        })
        .unwrap_or(600);

    // Anchor max_fan_rpm_guard ~15% above the top recommended curve step (or highest sampled RPM).
    let low_duty = lowest.map_or(15, |s| s.duty_pct);
    let high_duty = highest.map_or(70, |s| s.duty_pct).min(85).max(low_duty);
    let knee_duty = efficiency_knee
        .as_ref()
        .map_or_else(
            || {
                let mid = ordered.len() / 2;
                ordered.get(mid).map_or(35, |s| s.duty_pct)
            },
            |k| k.duty_pct,
        )
        .clamp(low_duty, high_duty);

    let top_curve_ref_rpm = ordered
        .iter()
        .rev()
        .find(|s| s.duty_pct <= high_duty)
        .or(highest)
        .map_or(9000, |s| s.max_rpm);
    let max_fan_rpm_guard = round_up_100(((f64::from(top_curve_ref_rpm)) * 1.15).ceil() as u32)
        .max(min_fan_rpm_guard.saturating_add(1000));

    // 3. Build a monotonic 5-band starter fan curve anchored on low_duty -> knee_duty -> high_duty.
    let emerg = server.emergency_threshold_c.max(62);
    let d1 = (((u16::from(low_duty) + u16::from(knee_duty)) / 2) as u8).max(low_duty);
    let d3 = (((u16::from(knee_duty) + u16::from(high_duty)) / 2) as u8).max(knee_duty);
    let raw_bands = vec![
        FanBand {
            temp_gte_c: 0,
            fan_pct: low_duty.clamp(1, 100),
        },
        FanBand {
            temp_gte_c: (emerg - 22).max(40),
            fan_pct: d1.clamp(low_duty, 100),
        },
        FanBand {
            temp_gte_c: (emerg - 16).max(46),
            fan_pct: knee_duty.clamp(d1, 100),
        },
        FanBand {
            temp_gte_c: (emerg - 10).max(52),
            fan_pct: d3.clamp(knee_duty, 100),
        },
        FanBand {
            temp_gte_c: (emerg - 4).max(58),
            fan_pct: high_duty.clamp(d3, 100),
        },
    ];
    let validated = sort_and_validate_bands(raw_bands, &server.name).unwrap_or_else(|_| {
        vec![
            FanBand {
                temp_gte_c: 0,
                fan_pct: low_duty.clamp(1, 100),
            },
            FanBand {
                temp_gte_c: (emerg - 12).max(48),
                fan_pct: knee_duty.clamp(low_duty, 100),
            },
            FanBand {
                temp_gte_c: (emerg - 4).max(56),
                fan_pct: high_duty.clamp(knee_duty, 100),
            },
        ]
    });

    let fan_curve: Vec<FanBandDto> = validated
        .iter()
        .map(|b| FanBandDto {
            temp_gte_c: b.temp_gte_c,
            fan_pct: b.fan_pct,
        })
        .collect();

    let snippet = json!({
        "min_fan_rpm_guard": min_fan_rpm_guard,
        "max_fan_rpm_guard": max_fan_rpm_guard,
        "fan_curve": fan_curve,
    });
    let starter_config_json =
        serde_json::to_string_pretty(&snippet).unwrap_or_else(|_| "{}".to_string());

    CalibrationRecommendations {
        min_fan_rpm_guard,
        max_fan_rpm_guard,
        efficiency_knee,
        fan_curve,
        starter_config_json,
    }
}

/// Detect the acoustic/power efficiency knee from consecutive `(duty, RPM, Watts)` intervals.
///
/// Fan power scales roughly with the cube of RPM, so marginal `ΔWatts / ΔRPM` stays low through
/// the quiet/efficient band and jumps sharply past the knee. We locate the largest inflection
/// increase in marginal `ΔWatts / ΔRPM` (Watts per +1,000 RPM) and return the step immediately
/// preceding that steep power ramp.
pub fn detect_efficiency_knee(ordered: &[CalibrationStepSample]) -> Option<EfficiencyKnee> {
    if ordered.is_empty() {
        return None;
    }
    if ordered.len() == 1 {
        let s = &ordered[0];
        return Some(EfficiencyKnee {
            duty_pct: s.duty_pct,
            avg_rpm: s.avg_rpm,
            power_watts: s.power_watts,
            watts_delta_vs_lowest: s.watts_delta_vs_lowest,
            marginal_watts_per_1k_rpm: None,
            summary: format!(
                "{}% duty ({} RPM) — single step captured",
                s.duty_pct, s.avg_rpm
            ),
        });
    }

    // Compute marginal Watts per +1,000 RPM for each interval (i -> i+1).
    let mut intervals: Vec<(usize, f64)> = Vec::new();
    for i in 0..(ordered.len() - 1) {
        let a = &ordered[i];
        let b = &ordered[i + 1];
        if let (Some(wa), Some(wb)) = (a.power_watts, b.power_watts) {
            let drpm = b.avg_rpm.saturating_sub(a.avg_rpm);
            if drpm > 0 {
                let dw = f64::from(wb.saturating_sub(wa));
                let cost = dw / (f64::from(drpm) / 1000.0);
                intervals.push((i, cost));
            }
        }
    }

    if intervals.len() >= 2 {
        // Find the interval j >= 1 with the sharpest jump in marginal Watts / 1k RPM.
        // The step at `intervals[j].0` is the last efficient operating point BEFORE power spikes.
        let mut best_step_idx = intervals[0].0 + 1;
        let mut best_jump = f64::NEG_INFINITY;
        let mut best_next_cost = intervals[0].1;
        for w in intervals.windows(2) {
            let prev_cost = w[0].1;
            let (next_start_idx, next_cost) = w[1];
            let jump = next_cost - prev_cost;
            if jump > best_jump {
                best_jump = jump;
                best_step_idx = next_start_idx;
                best_next_cost = next_cost;
            }
        }
        let knee = &ordered[best_step_idx.min(ordered.len() - 1)];
        let rounded_cost = (best_next_cost * 10.0).round() / 10.0;
        let watts_desc = match (knee.power_watts, knee.watts_delta_vs_lowest) {
            (Some(w), Some(dw)) => format!("{w}W ({dw:+}W vs idle)"),
            (Some(w), None) => format!("{w}W"),
            _ => "n/a".to_string(),
        };
        return Some(EfficiencyKnee {
            duty_pct: knee.duty_pct,
            avg_rpm: knee.avg_rpm,
            power_watts: knee.power_watts,
            watts_delta_vs_lowest: knee.watts_delta_vs_lowest,
            marginal_watts_per_1k_rpm: Some(rounded_cost),
            summary: format!(
                "{}% duty ({} RPM, {}) — optimal efficiency knee before fan power rises to ~{:.1} W / +1k RPM",
                knee.duty_pct, knee.avg_rpm, watts_desc, rounded_cost
            ),
        });
    }

    if intervals.len() == 1 {
        let (idx, cost) = intervals[0];
        let knee = &ordered[idx];
        let rounded = (cost * 10.0).round() / 10.0;
        return Some(EfficiencyKnee {
            duty_pct: knee.duty_pct,
            avg_rpm: knee.avg_rpm,
            power_watts: knee.power_watts,
            watts_delta_vs_lowest: knee.watts_delta_vs_lowest,
            marginal_watts_per_1k_rpm: Some(rounded),
            summary: format!(
                "{}% duty ({} RPM) — marginal fan draw ~{:.1} W / +1k RPM above this step",
                knee.duty_pct, knee.avg_rpm, rounded
            ),
        });
    }

    // Fallback when DCMI wattage is unavailable: pick the step closest to ~55% of max tested RPM.
    let min_rpm = ordered.first().map_or(0, |s| s.avg_rpm);
    let max_rpm = ordered.last().map_or(0, |s| s.avg_rpm);
    let target_rpm = min_rpm + ((max_rpm.saturating_sub(min_rpm)) * 55 / 100);
    let knee = ordered
        .iter()
        .min_by_key(|s| s.avg_rpm.abs_diff(target_rpm))
        .unwrap_or(&ordered[0]);
    Some(EfficiencyKnee {
        duty_pct: knee.duty_pct,
        avg_rpm: knee.avg_rpm,
        power_watts: knee.power_watts,
        watts_delta_vs_lowest: knee.watts_delta_vs_lowest,
        marginal_watts_per_1k_rpm: None,
        summary: format!(
            "{}% duty ({} RPM) — estimated acoustic sweet spot (no DCMI wattage reported)",
            knee.duty_pct, knee.avg_rpm
        ),
    })
}

fn restore_after_calibration<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    saved_supermicro_mode: Option<u8>,
    last_cpu_temp: Option<i32>,
    emergency_abort: bool,
    fan_stall_abort: bool,
    timeout_seconds: u64,
) -> String {
    if emergency_abort || fan_stall_abort {
        if server.force_static_mode {
            let top = server.fan_curve.last().map_or(60, |b| b.fan_pct);
            let target = if fan_stall_abort {
                top.saturating_add(server.failed_fan_boost_pct)
                    .clamp(50, 100)
            } else {
                top.clamp(50, 100)
            };
            match apply_bmc_static(runner, server, target, timeout_seconds) {
                Ok(()) => format!("static-safety ({target}%)"),
                Err(e) => format!("restore-error ({e})"),
            }
        } else {
            match apply_bmc_dynamic(runner, server, saved_supermicro_mode, timeout_seconds) {
                Ok(()) => "bmc-dynamic-emergency".to_string(),
                Err(e) => format!("restore-error ({e})"),
            }
        }
    } else if !server.fan_curve.is_empty() {
        let temp = last_cpu_temp.unwrap_or(50);
        let band_idx = band_for_temp(temp, &server.fan_curve);
        let pct = server.fan_curve[band_idx].fan_pct;
        match apply_bmc_static(runner, server, pct, timeout_seconds) {
            Ok(()) => format!("static-curve ({pct}%)"),
            Err(_) => {
                match apply_bmc_dynamic(runner, server, saved_supermicro_mode, timeout_seconds) {
                    Ok(()) => "bmc-dynamic-fallback".to_string(),
                    Err(e) => format!("restore-error ({e})"),
                }
            }
        }
    } else {
        match apply_bmc_dynamic(runner, server, saved_supermicro_mode, timeout_seconds) {
            Ok(()) => "bmc-dynamic".to_string(),
            Err(e) => format!("restore-error ({e})"),
        }
    }
}

/// Execute an automated multi-step fan calibration sweep against `server` using `runner`.
///
/// Supports both Dell (`0x30 0x30`) and Supermicro (`0x30 0x70 0x66`) via `apply_bmc_static`.
/// Never records points into `BaselineStore`.
#[allow(clippy::too_many_arguments)]
pub fn run_fan_calibration<R: IpmiRunner, F: FnMut(&CalibrationStatus)>(
    runner: &R,
    server: &ServerConfig,
    options: &CalibrationOptions,
    timeout_seconds: u64,
    cancel_flag: &AtomicBool,
    stop_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<CalibrationStatus, String> {
    validate_calibration_target(server)?;
    let opts = options.validate()?;

    let thermal_abort_c = server.emergency_threshold_c - THERMAL_ABORT_MARGIN_C;
    let saved_supermicro_mode = if server.bmc_vendor == BmcVendor::Supermicro {
        read_supermicro_fan_mode(runner, server, timeout_seconds)
            .ok()
            .filter(|&m| m != 0x01)
    } else {
        None
    };

    // Pre-flight check: verify host is powered on, below thermal abort ceiling, and fans healthy.
    let pre_temp_out = runner
        .run(server, &["sdr", "type", "temperature"], timeout_seconds)
        .map_err(|e| format!("Calibration pre-flight temperature poll failed: {e}"))?;
    let (pre_cpu_sensors, _) =
        parse_temperature_sensors_with_filter(&pre_temp_out, &server.control_sensors);
    if pre_cpu_sensors.is_empty() {
        let pwr = runner
            .run(server, &["chassis", "power", "status"], timeout_seconds)
            .ok()
            .and_then(|o| parse_chassis_power_status(&o));
        if pwr == Some(ChassisPowerState::Off) {
            return Err(format!(
                "Calibration rejected for '{}': host is powered off",
                server.name
            ));
        }
        return Err(format!(
            "Calibration rejected for '{}': no CPU temperature sensors detected (host may be powered off or POSTing)",
            server.name
        ));
    }
    let pre_max_cpu = pre_cpu_sensors.iter().map(|(_, t)| *t).max().unwrap_or(0);
    if pre_max_cpu >= thermal_abort_c {
        return Err(format!(
            "Calibration rejected for '{}': current CPU temp {}C is at/above safety abort ceiling {}C (emergency {}C - 5C)",
            server.name, pre_max_cpu, thermal_abort_c, server.emergency_threshold_c
        ));
    }

    let pre_fan_out = runner
        .run(server, &["sdr", "type", "fan"], timeout_seconds)
        .map_err(|e| format!("Calibration pre-flight fan poll failed: {e}"))?;
    let pre_fans = parse_fan_sensors(&pre_fan_out);
    if let Some(bad) = pre_fans.iter().find(|f| f.rpm == 0 || f.degraded) {
        return Err(format!(
            "Calibration rejected for '{}': fan '{}' is already degraded or 0 RPM ({} RPM, {})",
            server.name, bad.name, bad.rpm, bad.status
        ));
    }

    let mut status = CalibrationStatus {
        server: server.name.clone(),
        bmc_vendor: server.bmc_vendor.as_str().to_string(),
        state: CalibrationState::Running,
        started_at: timestamp_rfc3339_now(),
        finished_at: None,
        current_step_index: 0,
        total_steps: opts.steps.len(),
        current_duty_pct: None,
        steps_planned: opts.steps.clone(),
        settle_seconds: opts.settle_seconds,
        thermal_abort_c,
        samples: Vec::with_capacity(opts.steps.len()),
        recommendations: None,
        abort_reason: None,
        restored_mode: None,
        simulated: false,
    };
    on_progress(&status);

    let mut lowest_watts: Option<u32> = None;
    let mut last_cpu_temp: Option<i32> = Some(pre_max_cpu);

    for (idx, &duty_pct) in opts.steps.iter().enumerate() {
        if cancel_flag.load(Ordering::SeqCst) || stop_flag.load(Ordering::SeqCst) {
            let reason = if stop_flag.load(Ordering::SeqCst) {
                "Calibration aborted by shutdown signal (SIGTERM/SIGINT)".to_string()
            } else {
                "Calibration cancelled by administrator".to_string()
            };
            status.state = CalibrationState::Cancelled;
            status.abort_reason = Some(reason);
            status.restored_mode = Some(restore_after_calibration(
                runner,
                server,
                saved_supermicro_mode,
                last_cpu_temp,
                false,
                false,
                timeout_seconds,
            ));
            status.finished_at = Some(timestamp_rfc3339_now());
            on_progress(&status);
            return Ok(status);
        }

        status.current_step_index = idx + 1;
        status.current_duty_pct = Some(duty_pct);
        on_progress(&status);

        if let Err(err) = apply_bmc_static(runner, server, duty_pct, timeout_seconds) {
            status.state = CalibrationState::Failed;
            status.abort_reason = Some(format!("Failed applying {duty_pct}% fan duty: {err}"));
            status.restored_mode = Some(restore_after_calibration(
                runner,
                server,
                saved_supermicro_mode,
                last_cpu_temp,
                true,
                false,
                timeout_seconds,
            ));
            status.finished_at = Some(timestamp_rfc3339_now());
            on_progress(&status);
            return Ok(status);
        }

        // Interruptible settle wait (1-second slices so cancel/SIGTERM aborts immediately).
        for _ in 0..opts.settle_seconds {
            if cancel_flag.load(Ordering::SeqCst) || stop_flag.load(Ordering::SeqCst) {
                break;
            }
            runner.settle_delay(Duration::from_secs(1));
        }

        if cancel_flag.load(Ordering::SeqCst) || stop_flag.load(Ordering::SeqCst) {
            let reason = if stop_flag.load(Ordering::SeqCst) {
                "Calibration aborted by shutdown signal (SIGTERM/SIGINT)".to_string()
            } else {
                "Calibration cancelled by administrator".to_string()
            };
            status.state = CalibrationState::Cancelled;
            status.abort_reason = Some(reason);
            status.restored_mode = Some(restore_after_calibration(
                runner,
                server,
                saved_supermicro_mode,
                last_cpu_temp,
                false,
                false,
                timeout_seconds,
            ));
            status.finished_at = Some(timestamp_rfc3339_now());
            on_progress(&status);
            return Ok(status);
        }

        let temp_out = match runner.run(server, &["sdr", "type", "temperature"], timeout_seconds) {
            Ok(o) => o,
            Err(err) => {
                status.state = CalibrationState::Failed;
                status.abort_reason = Some(format!(
                    "Temperature poll failed at {duty_pct}% step: {err}"
                ));
                status.restored_mode = Some(restore_after_calibration(
                    runner,
                    server,
                    saved_supermicro_mode,
                    last_cpu_temp,
                    true,
                    false,
                    timeout_seconds,
                ));
                status.finished_at = Some(timestamp_rfc3339_now());
                on_progress(&status);
                return Ok(status);
            }
        };
        let fan_out = match runner.run(server, &["sdr", "type", "fan"], timeout_seconds) {
            Ok(o) => o,
            Err(err) => {
                status.state = CalibrationState::Failed;
                status.abort_reason =
                    Some(format!("Fan RPM poll failed at {duty_pct}% step: {err}"));
                status.restored_mode = Some(restore_after_calibration(
                    runner,
                    server,
                    saved_supermicro_mode,
                    last_cpu_temp,
                    true,
                    false,
                    timeout_seconds,
                ));
                status.finished_at = Some(timestamp_rfc3339_now());
                on_progress(&status);
                return Ok(status);
            }
        };
        let power_watts = runner
            .run(server, &["dcmi", "power", "reading"], timeout_seconds)
            .ok()
            .and_then(|o| parse_power_watts(&o));

        let (cpu_sensors, all_temps) =
            parse_temperature_sensors_with_filter(&temp_out, &server.control_sensors);
        if cpu_sensors.is_empty() {
            status.state = CalibrationState::Aborted;
            status.abort_reason = Some(format!(
                "Aborted at {duty_pct}%: CPU temperature sensors disappeared (host may have powered off)"
            ));
            status.restored_mode = Some(restore_after_calibration(
                runner,
                server,
                saved_supermicro_mode,
                last_cpu_temp,
                true,
                false,
                timeout_seconds,
            ));
            status.finished_at = Some(timestamp_rfc3339_now());
            on_progress(&status);
            return Ok(status);
        }

        let max_cpu = cpu_sensors.iter().map(|(_, t)| *t).max().unwrap_or(0);
        last_cpu_temp = Some(max_cpu);
        let (inlet_temp_c, exhaust_temp_c) = extract_inlet_exhaust_simple(
            &all_temps,
            server.inlet_sensor.as_deref(),
            server.exhaust_sensor.as_deref(),
        );

        let parsed_fans = parse_fan_sensors(&fan_out);
        let fan_readings: Vec<FanReading> = parsed_fans
            .iter()
            .map(|f| FanReading {
                name: f.name.clone(),
                rpm: f.rpm,
                status: f.status.clone(),
                degraded: f.degraded || f.rpm == 0,
                zone: None,
            })
            .collect();

        let bad_fan = parsed_fans
            .iter()
            .find(|f| f.rpm == 0 || f.degraded)
            .map(|f| format!("{} ({} RPM, {})", f.name, f.rpm, f.status));

        let min_rpm = parsed_fans.iter().map(|f| f.rpm).min().unwrap_or(0);
        let max_rpm = parsed_fans.iter().map(|f| f.rpm).max().unwrap_or(0);
        let avg_rpm = if parsed_fans.is_empty() {
            0
        } else {
            let sum: u64 = parsed_fans.iter().map(|f| u64::from(f.rpm)).sum();
            (sum / parsed_fans.len() as u64) as u32
        };

        if lowest_watts.is_none() {
            lowest_watts = power_watts;
        }
        let watts_delta_vs_lowest = match (power_watts, lowest_watts) {
            (Some(w), Some(base)) => Some(w as i32 - base as i32),
            _ => None,
        };

        status.samples.push(CalibrationStepSample {
            duty_pct,
            cpu_temp_c: max_cpu,
            inlet_temp_c,
            exhaust_temp_c,
            fans: fan_readings,
            min_rpm,
            avg_rpm,
            max_rpm,
            power_watts,
            watts_delta_vs_lowest,
        });

        // Hard safety check 1: thermal ceiling (`emergency_threshold_c - 5`).
        if max_cpu >= thermal_abort_c {
            status.state = CalibrationState::Aborted;
            status.abort_reason = Some(format!(
                "Thermal safety abort at {duty_pct}%: CPU reached {max_cpu}C (>= safety limit {thermal_abort_c}C)"
            ));
            status.restored_mode = Some(restore_after_calibration(
                runner,
                server,
                saved_supermicro_mode,
                last_cpu_temp,
                true,
                false,
                timeout_seconds,
            ));
            status.finished_at = Some(timestamp_rfc3339_now());
            on_progress(&status);
            return Ok(status);
        }

        // Hard safety check 2: any 0 RPM or degraded fan reading.
        if let Some(fan_desc) = bad_fan {
            status.state = CalibrationState::Aborted;
            status.abort_reason = Some(format!(
                "Fan stall/degraded abort at {duty_pct}%: {fan_desc}"
            ));
            status.restored_mode = Some(restore_after_calibration(
                runner,
                server,
                saved_supermicro_mode,
                last_cpu_temp,
                true,
                true,
                timeout_seconds,
            ));
            status.finished_at = Some(timestamp_rfc3339_now());
            on_progress(&status);
            return Ok(status);
        }

        if status.samples.len() >= 2 {
            status.recommendations =
                Some(compute_calibration_recommendations(server, &status.samples));
        }
        on_progress(&status);
    }

    status.recommendations = Some(compute_calibration_recommendations(server, &status.samples));
    status.restored_mode = Some(restore_after_calibration(
        runner,
        server,
        saved_supermicro_mode,
        last_cpu_temp,
        false,
        false,
        timeout_seconds,
    ));
    status.state = CalibrationState::Completed;
    status.finished_at = Some(timestamp_rfc3339_now());
    on_progress(&status);
    Ok(status)
}

#[derive(Debug, Default)]
struct CalibrationManagerInner {
    active_cancel_flags: HashMap<String, Arc<AtomicBool>>,
    statuses: HashMap<String, CalibrationStatus>,
    last_server: Option<String>,
    in_flight_normal_ticks: HashMap<String, usize>,
}

/// Thread-safe single-flight calibration coordinator shared between per-host control workers
/// and the Web UI HTTP router.
///
/// Ensures:
/// - At most one calibration runs per host at any time (`409 Conflict` on duplicate start).
/// - Normal `control_server_coordinated` ticks pause ONLY for the target host while all other
///   hosts continue controlling fans uninterrupted.
/// - No calibration sample is ever fed to `BaselineStore`.
#[derive(Debug, Default)]
pub struct CalibrationManager {
    inner: Mutex<CalibrationManagerInner>,
    tick_done: Condvar,
}

/// Guard held by a normal control worker during a single host tick so a newly started
/// calibration sweep waits for any in-flight IPMI command on that host to finish cleanly.
pub struct NormalTickGuard {
    manager: Arc<CalibrationManager>,
    server_name: String,
}

impl Drop for NormalTickGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.manager.inner.lock() {
            if let Some(count) = guard.in_flight_normal_ticks.get_mut(&self.server_name) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.in_flight_normal_ticks.remove(&self.server_name);
                }
            }
            self.manager.tick_done.notify_all();
        }
    }
}

/// Guard held for the lifetime of an active calibration job; automatically releases the
/// per-host single-flight lock on drop (even on panic or early error return).
pub struct CalibrationSlotGuard {
    manager: Arc<CalibrationManager>,
    server_name: String,
    cancel_flag: Arc<AtomicBool>,
}

impl CalibrationSlotGuard {
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel_flag)
    }
}

impl Drop for CalibrationSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.manager.inner.lock() {
            guard.active_cancel_flags.remove(&self.server_name);
            self.manager.tick_done.notify_all();
        }
    }
}

impl CalibrationManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` while a calibration sweep owns `server_name`.
    pub fn is_calibrating(&self, server_name: &str) -> bool {
        self.inner
            .lock()
            .map(|g| g.active_cancel_flags.contains_key(server_name))
            .unwrap_or(false)
    }

    /// Called by normal per-host worker threads before running `control_server_coordinated`.
    /// Returns `None` if `server_name` is currently calibrating (so the worker skips this tick
    /// and skips `BaselineStore` cleanly while all other hosts continue normally).
    pub fn try_begin_normal_tick(self: &Arc<Self>, server_name: &str) -> Option<NormalTickGuard> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active_cancel_flags.contains_key(server_name) {
            return None;
        }
        *guard
            .in_flight_normal_ticks
            .entry(server_name.to_string())
            .or_insert(0) += 1;
        Some(NormalTickGuard {
            manager: Arc::clone(self),
            server_name: server_name.to_string(),
        })
    }

    /// Claim the single-flight calibration lock for `server_name`, waiting for any in-flight
    /// normal tick on ONLY `server_name` to finish cleanly.
    pub fn start_job(
        self: &Arc<Self>,
        server: &ServerConfig,
        options: &CalibrationOptions,
        simulated: bool,
    ) -> Result<(CalibrationSlotGuard, CalibrationStatus), String> {
        let opts = options.validate()?;
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let initial_status = CalibrationStatus {
            server: server.name.clone(),
            bmc_vendor: server.bmc_vendor.as_str().to_string(),
            state: CalibrationState::Running,
            started_at: timestamp_rfc3339_now(),
            finished_at: None,
            current_step_index: 0,
            total_steps: opts.steps.len(),
            current_duty_pct: opts.steps.first().copied(),
            steps_planned: opts.steps,
            settle_seconds: opts.settle_seconds,
            thermal_abort_c: server.emergency_threshold_c - THERMAL_ABORT_MARGIN_C,
            samples: Vec::new(),
            recommendations: None,
            abort_reason: None,
            restored_mode: None,
            simulated,
        };

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active_cancel_flags.contains_key(&server.name) {
            return Err(format!(
                "A fan calibration is already running for '{}'",
                server.name
            ));
        }
        guard
            .active_cancel_flags
            .insert(server.name.clone(), Arc::clone(&cancel_flag));
        guard.last_server = Some(server.name.clone());
        guard
            .statuses
            .insert(server.name.clone(), initial_status.clone());

        // Wait cleanly for any in-flight normal tick on ONLY this target host to complete.
        let target_name = server.name.clone();
        let _guard = self
            .tick_done
            .wait_while(guard, |g| {
                g.in_flight_normal_ticks
                    .get(&target_name)
                    .copied()
                    .unwrap_or(0)
                    > 0
            })
            .unwrap_or_else(|e| e.into_inner());

        Ok((
            CalibrationSlotGuard {
                manager: Arc::clone(self),
                server_name: server.name.clone(),
                cancel_flag,
            },
            initial_status,
        ))
    }

    pub fn update_status(&self, status: CalibrationStatus) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_server = Some(status.server.clone());
            guard.statuses.insert(status.server.clone(), status);
        }
    }

    pub fn get_status(&self, server_name: Option<&str>) -> Option<CalibrationStatus> {
        let guard = self.inner.lock().ok()?;
        let key = server_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(guard.last_server.as_deref())?;
        guard.statuses.get(key).cloned()
    }

    pub fn list_active_servers(&self) -> Vec<String> {
        self.inner
            .lock()
            .map(|g| {
                let mut names: Vec<String> = g.active_cancel_flags.keys().cloned().collect();
                names.sort();
                names
            })
            .unwrap_or_default()
    }

    /// Signal an active calibration sweep to abort and restore normal control immediately.
    pub fn request_cancel(&self, server_name: Option<&str>) -> Result<String, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let target = server_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                if guard.active_cancel_flags.len() == 1 {
                    guard.active_cancel_flags.keys().next().cloned()
                } else {
                    guard.last_server.clone()
                }
            });
        let Some(name) = target else {
            return Err("No active calibration to cancel".to_string());
        };
        let Some(flag) = guard.active_cancel_flags.get(&name) else {
            return Err(format!("No active calibration running for '{name}'"));
        };
        flag.store(true, Ordering::SeqCst);
        Ok(name)
    }
}

/// Fast, realistic simulated calibration sweep for `--demo-ui` (models cubic fan power draw
/// with a clear efficiency knee around ~40% duty so the UI chart & recommendations shine).
pub fn run_simulated_demo_calibration(
    manager: Arc<CalibrationManager>,
    slot: CalibrationSlotGuard,
    server: ServerConfig,
    options: CalibrationOptions,
    stop_flag: Arc<AtomicBool>,
    on_finish: Box<dyn FnOnce(&CalibrationStatus) + Send>,
) {
    let cancel_flag = slot.cancel_flag();
    thread::spawn(move || {
        let _slot_guard = slot;
        let opts = options.validate().unwrap_or_default();
        let mut status = CalibrationStatus {
            server: server.name.clone(),
            bmc_vendor: server.bmc_vendor.as_str().to_string(),
            state: CalibrationState::Running,
            started_at: timestamp_rfc3339_now(),
            finished_at: None,
            current_step_index: 0,
            total_steps: opts.steps.len(),
            current_duty_pct: None,
            steps_planned: opts.steps.clone(),
            settle_seconds: opts.settle_seconds,
            thermal_abort_c: server.emergency_threshold_c - THERMAL_ABORT_MARGIN_C,
            samples: Vec::with_capacity(opts.steps.len()),
            recommendations: None,
            abort_reason: None,
            restored_mode: None,
            simulated: true,
        };
        manager.update_status(status.clone());

        let is_2u = server.name.contains("2u");
        let base_watts: f64 = if is_2u { 184.0 } else { 116.0 };
        let rpm_per_pct: f64 = if is_2u { 132.0 } else { 158.0 };
        let mut lowest_watts: Option<u32> = None;

        for (idx, &duty_pct) in opts.steps.iter().enumerate() {
            if cancel_flag.load(Ordering::SeqCst) || stop_flag.load(Ordering::SeqCst) {
                status.state = CalibrationState::Cancelled;
                status.abort_reason = Some("Simulated calibration cancelled".to_string());
                status.restored_mode = Some("static-curve (demo)".to_string());
                status.finished_at = Some(timestamp_rfc3339_now());
                manager.update_status(status.clone());
                on_finish(&status);
                return;
            }
            status.current_step_index = idx + 1;
            status.current_duty_pct = Some(duty_pct);
            manager.update_status(status.clone());

            // Fast realistic step progression (~250ms per step in --demo-ui) while remaining cancelable.
            for _ in 0..5 {
                if cancel_flag.load(Ordering::SeqCst) || stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if cancel_flag.load(Ordering::SeqCst) || stop_flag.load(Ordering::SeqCst) {
                status.state = CalibrationState::Cancelled;
                status.abort_reason = Some("Simulated calibration cancelled".to_string());
                status.restored_mode = Some("static-curve (demo)".to_string());
                status.finished_at = Some(timestamp_rfc3339_now());
                manager.update_status(status.clone());
                on_finish(&status);
                return;
            }

            let d = f64::from(duty_pct);
            let avg_rpm = (360.0 + d * rpm_per_pct).round() as u32;
            let min_rpm = avg_rpm.saturating_sub(120);
            let max_rpm = avg_rpm.saturating_add(120);
            // Cubic fan affinity power curve: very flat <= 40%, accelerating sharply at 60%-80%.
            let fan_power_w = 1.6 + 112.0 * (d / 100.0).powi(3);
            let power_watts = (base_watts + fan_power_w).round() as u32;
            if lowest_watts.is_none() {
                lowest_watts = Some(power_watts);
            }
            let watts_delta = power_watts as i32 - lowest_watts.unwrap_or(power_watts) as i32;
            let cpu_temp_c = (59.0 - (d - 15.0) * 0.14).round().clamp(38.0, 66.0) as i32;
            let fans = (1..=6)
                .map(|n| {
                    let offset: i32 = match n % 3 {
                        0 => 120,
                        1 => -120,
                        _ => 0,
                    };
                    FanReading::ok(format!("Fan{n}"), (avg_rpm as i32 + offset).max(300) as u32)
                })
                .collect();

            status.samples.push(CalibrationStepSample {
                duty_pct,
                cpu_temp_c,
                inlet_temp_c: Some(23),
                exhaust_temp_c: Some(32 - ((duty_pct / 20) as i32)),
                fans,
                min_rpm,
                avg_rpm,
                max_rpm,
                power_watts: Some(power_watts),
                watts_delta_vs_lowest: Some(watts_delta),
            });
            if status.samples.len() >= 2 {
                status.recommendations = Some(compute_calibration_recommendations(
                    &server,
                    &status.samples,
                ));
            }
            manager.update_status(status.clone());
        }

        status.recommendations = Some(compute_calibration_recommendations(
            &server,
            &status.samples,
        ));
        status.restored_mode = Some("static-curve (demo)".to_string());
        status.state = CalibrationState::Completed;
        status.finished_at = Some(timestamp_rfc3339_now());
        log_line(&format!(
            "[{}] simulated fan calibration completed ({} steps)",
            server.name,
            status.samples.len()
        ));
        manager.update_status(status.clone());
        on_finish(&status);
    });
}
