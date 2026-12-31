//! Thermal curve math, predictive velocity, inlet/exhaust boost latching, PID control,
//! band stepping, and adaptive anti-hunting damping.

use super::ServerState;
use crate::config::{FanBand, PidConfig, ServerConfig};
use std::collections::{HashMap, VecDeque};

const REVERSAL_WINDOW_SECONDS: f64 = 3600.0;
const ADAPTIVE_DWELL_CAP_SECONDS: u64 = 600;
const EXHAUST_BOOST_RELEASE_DELTA_C: i32 = 2;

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

pub(crate) fn prune_and_evaluate_damping(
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
        let current_floor = server
            .fan_curve
            .get(state.band_index)
            .map_or(0, |b| b.temp_gte_c);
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
