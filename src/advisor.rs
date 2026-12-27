//! Self-learning Optimal Curve Advisor with deterministic 24h replay backtesting (pure Rust, zero dependencies).
//!
//! Analyzes observed `(cpu_temp_c, inlet_temp_c, fan_pct)` telemetry samples for a server:
//! - Estimates thermal operating envelope (`p10`, `p50`, `p90`, `max`)
//! - Generates a conservative, copy-pasteable 5-band `fan_curve` JSON tailored to the host's
//!   real workload while NEVER suggesting an idle floor lower than the host's current `fan_curve[0]`
//! - Deterministically replays the observed temperature trace through both the active curve and
//!   the suggested curve (with the host's hysteresis & dwell settings) to report verifiable
//!   transition counts, direction reversals, and average fan duty %.

use crate::config::{ControlStrategy, FanBand, ServerConfig};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

pub const MIN_ADVISOR_SAMPLES: usize = 20;
pub const MIN_HEALTH_HINT_SAMPLES: usize = 10;
pub const MIN_HEALTH_HINT_SPAN_SECONDS: f64 = 1_800.0;
pub const SOCKET_SKEW_HINT_THRESHOLD_C: i32 = 10;
pub const THERMAL_DELTA_HINT_THRESHOLD_C: i32 = 48;
pub const THERMAL_DELTA_MIN_FAN_PCT: u8 = 55;

#[derive(Debug, Clone, Copy)]
pub struct ThermalSample {
    pub cpu_temp_c: i32,
    pub inlet_temp_c: Option<i32>,
    pub fan_pct: u8,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub struct CurveBacktestStats {
    pub transitions: usize,
    pub reversals: usize,
    pub avg_fan_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CurveAdvice {
    pub samples: usize,
    pub idle_p10_c: i32,
    pub median_p50_c: i32,
    pub load_p90_c: i32,
    pub peak_max_c: i32,
    pub current_backtest: CurveBacktestStats,
    pub suggested_backtest: CurveBacktestStats,
    pub summary: String,
    pub suggested_curve: Vec<SuggestedBand>,
    pub suggested_json: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SuggestedBand {
    pub temp_gte_c: i32,
    pub fan_pct: u8,
}

fn percentile_sorted(sorted: &[i32], pct: f64) -> i32 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn band_idx_for_temp(temp_c: i32, bands: &[FanBand]) -> usize {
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

/// Deterministically replay a sequence of temperature samples through a fan curve using the
/// controller's exact immediate step-up + hysteresis/dwell step-down rules.
/// Assumes `sample_interval_secs` between adjacent samples (default `30s`).
pub fn backtest_curve(
    bands: &[FanBand],
    samples: &[ThermalSample],
    hysteresis_down_c: i32,
    min_step_hold_seconds: u64,
    max_step_down_bands: Option<usize>,
    sample_interval_secs: u64,
) -> CurveBacktestStats {
    if bands.is_empty() || samples.is_empty() {
        return CurveBacktestStats {
            transitions: 0,
            reversals: 0,
            avg_fan_pct: 0.0,
        };
    }

    let step_secs = sample_interval_secs.max(1);
    let mut cur_band = band_idx_for_temp(samples[0].cpu_temp_c, bands);
    let mut last_change_sec: u64 = 0;
    let mut last_dir: i8 = 0;
    let mut transitions = 0usize;
    let mut reversals = 0usize;
    let mut duty_sum: u64 = u64::from(bands[cur_band].fan_pct);

    for (idx, sample) in samples.iter().enumerate().skip(1) {
        let now_sec = (idx as u64).saturating_mul(step_secs);
        let desired = band_idx_for_temp(sample.cpu_temp_c, bands);
        let mut next_band = cur_band;

        if desired > cur_band {
            next_band = desired;
        } else if desired < cur_band {
            let floor = bands[cur_band].temp_gte_c;
            if sample.cpu_temp_c <= floor - hysteresis_down_c
                && now_sec.saturating_sub(last_change_sec) >= min_step_hold_seconds
            {
                next_band = match max_step_down_bands {
                    Some(max_step) if max_step >= 1 => {
                        desired.max(cur_band.saturating_sub(max_step))
                    }
                    _ => desired,
                };
            }
        }

        if next_band != cur_band {
            let new_dir: i8 = if next_band > cur_band { 1 } else { -1 };
            transitions += 1;
            if last_dir != 0 && new_dir != last_dir {
                reversals += 1;
            }
            last_dir = new_dir;
            cur_band = next_band;
            last_change_sec = now_sec;
        }

        duty_sum += u64::from(bands[cur_band].fan_pct);
    }

    let avg = ((duty_sum as f64 / samples.len() as f64) * 10.0).round() / 10.0;
    CurveBacktestStats {
        transitions,
        reversals,
        avg_fan_pct: avg,
    }
}

/// Compute a concrete, safe 5-band curve recommendation from observed server telemetry,
/// backed by deterministic replay comparison against the host's active curve.
/// Returns `None` for `monitor_only` or `pid` hosts (which do not use stepped fan curves).
pub fn compute_curve_advice(
    server: &ServerConfig,
    samples: &[ThermalSample],
) -> Option<CurveAdvice> {
    if server.monitor_only || server.control_strategy == ControlStrategy::Pid {
        return None;
    }
    if samples.len() < MIN_ADVISOR_SAMPLES || server.fan_curve.is_empty() {
        return None;
    }

    let mut cpu_sorted: Vec<i32> = samples.iter().map(|s| s.cpu_temp_c).collect();
    cpu_sorted.sort_unstable();

    let idle_p10 = percentile_sorted(&cpu_sorted, 0.10);
    let median_p50 = percentile_sorted(&cpu_sorted, 0.50);
    let load_p90 = percentile_sorted(&cpu_sorted, 0.90);
    let peak_max = *cpu_sorted.last()?;

    // Keep the user's configured idle floor intact (protects NVMe/HBA/PCIe thermal floors)
    // and keep top duty >= current top curve band (or sensible ceiling).
    let floor_pct = server.fan_curve.first().map_or(10, |b| b.fan_pct);
    let current_top_pct = server
        .fan_curve
        .last()
        .map_or(35, |b| b.fan_pct)
        .max(floor_pct.saturating_add(16))
        .min(100);

    let emerg = server.emergency_threshold_c;
    // Place Band 1 comfortably above median idle (+3C) so normal idle never hunts across Band 0<->1.
    let t1 = (median_p50 + 3).clamp(idle_p10 + 4, (emerg - 10).max(idle_p10 + 4));
    let t4 = (emerg - 2).max(t1 + 9);
    let span = (t4 - t1).max(6);
    let t2 = (t1 + span / 3).max(t1 + 2);
    let t3 = (t1 + (span * 2) / 3).max(t2 + 2);
    let t4 = t4.max(t3 + 2);

    let duty_span = f64::from(current_top_pct.saturating_sub(floor_pct));
    let pct1 = (f64::from(floor_pct) + duty_span * 0.18).round() as u8;
    let pct2 = (f64::from(floor_pct) + duty_span * 0.42).round() as u8;
    let pct3 = (f64::from(floor_pct) + duty_span * 0.72).round() as u8;

    let bands = vec![
        SuggestedBand {
            temp_gte_c: 0,
            fan_pct: floor_pct,
        },
        SuggestedBand {
            temp_gte_c: t1,
            fan_pct: pct1.max(floor_pct + 1).min(100),
        },
        SuggestedBand {
            temp_gte_c: t2,
            fan_pct: pct2.max(pct1 + 1).min(100),
        },
        SuggestedBand {
            temp_gte_c: t3,
            fan_pct: pct3.max(pct2 + 1).min(100),
        },
        SuggestedBand {
            temp_gte_c: t4,
            fan_pct: current_top_pct.max(pct3 + 1).min(100),
        },
    ];

    let suggested_fan_bands: Vec<FanBand> = bands
        .iter()
        .map(|b| FanBand {
            temp_gte_c: b.temp_gte_c,
            fan_pct: b.fan_pct,
        })
        .collect();

    let current_backtest = backtest_curve(
        &server.fan_curve,
        samples,
        server.hysteresis_down_c,
        server.min_step_hold_seconds,
        server.max_step_down_bands,
        30,
    );
    let suggested_backtest = backtest_curve(
        &suggested_fan_bands,
        samples,
        server.hysteresis_down_c,
        server.min_step_hold_seconds,
        server.max_step_down_bands,
        30,
    );

    let json_items: Vec<String> = bands
        .iter()
        .map(|b| {
            format!(
                "{{\"temp_gte_c\": {}, \"fan_pct\": {}}}",
                b.temp_gte_c, b.fan_pct
            )
        })
        .collect();
    let suggested_json = format!("[{}]", json_items.join(", "));

    let summary = format!(
        "Learned from {} samples (p10={idle_p10}C, p50={median_p50}C, p90={load_p90}C, max={peak_max}C): places Band 1 at {t1}C above median idle while preserving {floor_pct}% floor. Replay: current {} shifts ({} rev, avg {:.1}%) -> suggested {} shifts ({} rev, avg {:.1}%).",
        samples.len(),
        current_backtest.transitions,
        current_backtest.reversals,
        current_backtest.avg_fan_pct,
        suggested_backtest.transitions,
        suggested_backtest.reversals,
        suggested_backtest.avg_fan_pct,
    );

    Some(CurveAdvice {
        samples: samples.len(),
        idle_p10_c: idle_p10,
        median_p50_c: median_p50,
        load_p90_c: load_p90,
        peak_max_c: peak_max,
        current_backtest,
        suggested_backtest,
        summary,
        suggested_curve: bands,
        suggested_json,
    })
}

/// Convert suggested bands back to `FanBand` values (handy for validation/tests).
pub fn to_fan_bands(advice: &CurveAdvice) -> Vec<FanBand> {
    advice
        .suggested_curve
        .iter()
        .map(|b| FanBand {
            temp_gte_c: b.temp_gte_c,
            fan_pct: b.fan_pct,
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct ThermalHealthSample {
    pub epoch: f64,
    pub cpu_temp_c: i32,
    pub cpu_temps_c: BTreeMap<String, i32>,
    pub inlet_temp_c: Option<i32>,
    pub fan_pct: Option<u8>,
}

/// Conservative, informational thermal maintenance hint (never treated as an alarm).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThermalHealthHint {
    pub code: String,
    pub title: String,
    pub message: String,
    pub median_skew_c: Option<i32>,
    pub median_delta_c: Option<i32>,
    pub observation_minutes: u64,
}

fn format_minutes_brief(mins: u64) -> String {
    if mins >= 120 {
        let h = mins / 60;
        let m = mins % 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m}m")
        }
    } else {
        format!("{mins}m")
    }
}

/// Evaluate observed host telemetry for conservative, informational thermal maintenance hints:
/// 1. Sustained multi-socket CPU skew: median (`p50`) skew >= `10C` across >= 30 minutes
///    and >= 10 multi-socket samples.
/// 2. Persistently elevated `CPU - Inlet` rise at high fan duty: median rise >= `48C`
///    while median fan duty >= `55%` across >= 30 minutes and >= 10 samples.
pub fn compute_thermal_health_hints(samples: &[ThermalHealthSample]) -> Vec<ThermalHealthHint> {
    compute_thermal_health_hints_with_threshold(samples, SOCKET_SKEW_HINT_THRESHOLD_C)
}

/// Same as [`compute_thermal_health_hints`], allowing a custom per-server CPU socket skew
/// threshold (in °C) for chassis with expected front-to-back CPU airflow gradients.
pub fn compute_thermal_health_hints_with_threshold(
    samples: &[ThermalHealthSample],
    skew_threshold_c: i32,
) -> Vec<ThermalHealthHint> {
    let skew_threshold_c = skew_threshold_c.max(1);
    let mut hints = Vec::new();

    // 1. Multi-socket CPU skew check
    let multi: Vec<&ThermalHealthSample> = samples
        .iter()
        .filter(|s| s.epoch > 0.0 && s.cpu_temps_c.len() >= 2)
        .collect();
    if multi.len() >= MIN_HEALTH_HINT_SAMPLES {
        let min_ep = multi.iter().map(|s| s.epoch).fold(f64::INFINITY, f64::min);
        let max_ep = multi
            .iter()
            .map(|s| s.epoch)
            .fold(f64::NEG_INFINITY, f64::max);
        let span = max_ep - min_ep;
        if span >= MIN_HEALTH_HINT_SPAN_SECONDS {
            let mut skews = Vec::with_capacity(multi.len());
            let mut pair_counts: HashMap<(&str, &str), usize> = HashMap::new();
            for s in &multi {
                if let (Some((cool_k, cool_v)), Some((hot_k, hot_v))) = (
                    s.cpu_temps_c.iter().min_by_key(|(_, &t)| t),
                    s.cpu_temps_c.iter().max_by_key(|(_, &t)| t),
                ) {
                    skews.push(hot_v - cool_v);
                    if hot_v > cool_v {
                        *pair_counts
                            .entry((hot_k.as_str(), cool_k.as_str()))
                            .or_insert(0) += 1;
                    }
                }
            }
            skews.sort_unstable();
            let median_skew = percentile_sorted(&skews, 0.50);
            if median_skew >= skew_threshold_c {
                let obs_mins = (span / 60.0).round().max(30.0) as u64;
                let dur = format_minutes_brief(obs_mins);
                let pair_note = pair_counts
                    .into_iter()
                    .max_by_key(|(_, c)| *c)
                    .map(|((hot, cool), _)| format!("{hot} hotter than {cool} across {dur}"))
                    .unwrap_or_else(|| format!("across {dur}"));
                hints.push(ThermalHealthHint {
                    code: "cpu-socket-skew".to_string(),
                    title: format!("Sustained +{median_skew}C CPU socket skew"),
                    message: format!(
                        "Sustained +{median_skew}C CPU socket skew detected ({pair_note}) — could reflect uneven workload or 1U airflow, dust-packed heatsink fins, heatsink mounting, or aging thermal paste worth inspecting at your next maintenance window."
                    ),
                    median_skew_c: Some(median_skew),
                    median_delta_c: None,
                    observation_minutes: obs_mins,
                });
            }
        }
    }

    // 2. Persistently elevated CPU - Inlet thermal rise under sustained high fan duty
    let delta_samples: Vec<(&ThermalHealthSample, i32, u8)> = samples
        .iter()
        .filter_map(|s| {
            if s.epoch <= 0.0 {
                return None;
            }
            let inlet = s.inlet_temp_c?;
            let fan = s.fan_pct?;
            Some((s, s.cpu_temp_c - inlet, fan))
        })
        .collect();
    if delta_samples.len() >= MIN_HEALTH_HINT_SAMPLES {
        let min_ep = delta_samples
            .iter()
            .map(|(s, _, _)| s.epoch)
            .fold(f64::INFINITY, f64::min);
        let max_ep = delta_samples
            .iter()
            .map(|(s, _, _)| s.epoch)
            .fold(f64::NEG_INFINITY, f64::max);
        let span = max_ep - min_ep;
        if span >= MIN_HEALTH_HINT_SPAN_SECONDS {
            let mut deltas: Vec<i32> = delta_samples.iter().map(|(_, d, _)| *d).collect();
            let mut fans: Vec<i32> = delta_samples
                .iter()
                .map(|(_, _, f)| i32::from(*f))
                .collect();
            deltas.sort_unstable();
            fans.sort_unstable();
            let p50_delta = percentile_sorted(&deltas, 0.50);
            let p50_fan = percentile_sorted(&fans, 0.50);
            if p50_delta >= THERMAL_DELTA_HINT_THRESHOLD_C
                && p50_fan >= i32::from(THERMAL_DELTA_MIN_FAN_PCT)
            {
                let obs_mins = (span / 60.0).round().max(30.0) as u64;
                let dur = format_minutes_brief(obs_mins);
                hints.push(ThermalHealthHint {
                    code: "high-thermal-delta".to_string(),
                    title: format!("Elevated CPU-to-inlet rise (+{p50_delta}C at {p50_fan}% fan)"),
                    message: format!(
                        "Persistently high CPU-to-inlet temperature rise (median +{p50_delta}C while fans ran at median {p50_fan}% duty over {dur}) — could reflect sustained heavy load, restricted rack airflow, dust-packed heatsink fins, or aging thermal paste worth inspecting at your next maintenance window."
                    ),
                    median_skew_c: None,
                    median_delta_c: Some(p50_delta),
                    observation_minutes: obs_mins,
                });
            }
        }
    }

    hints
}
