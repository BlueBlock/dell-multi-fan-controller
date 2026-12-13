//! Self-learning Optimal Curve Advisor (pure math, zero external dependencies).
//!
//! Analyzes observed `(cpu_temp_c, inlet_temp_c, fan_pct)` telemetry samples for a server:
//! - Estimates thermal operating envelope (`p10`, `p50`, `p90`, `max`)
//! - Estimates cooling efficiency (`cooling_c_per_pct`) via simple OLS on fan-change response pairs
//! - Generates a conservative, copy-pasteable 5-band `fan_curve` JSON tailored to the host's
//!   real workload while NEVER suggesting an idle floor lower than the host's current `fan_curve[0]`.

use crate::config::{FanBand, ServerConfig};
use serde::Serialize;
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

#[derive(Debug, Clone, Serialize)]
pub struct CurveAdvice {
    pub samples: usize,
    pub idle_p10_c: i32,
    pub median_p50_c: i32,
    pub load_p90_c: i32,
    pub peak_max_c: i32,
    pub cooling_c_per_pct: Option<f64>,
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

/// Estimate cooling gain (`°C` reduction per `+1%` fan duty) from consecutive step changes
/// where fan duty moved by at least `2%`. Returns `Some(gain)` when >= 4 informative pairs exist.
pub fn estimate_cooling_gain_c_per_pct(samples: &[ThermalSample]) -> Option<f64> {
    // Compare sample i to sample i+2 (allowing ~60s thermal lag after a fan shift).
    if samples.len() < 6 {
        return None;
    }
    let mut pairs: Vec<(f64, f64)> = Vec::new();
    for i in 0..(samples.len() - 2) {
        let df = f64::from(samples[i + 1].fan_pct) - f64::from(samples[i].fan_pct);
        if df.abs() >= 2.0 {
            let dt = f64::from(samples[i + 2].cpu_temp_c) - f64::from(samples[i].cpu_temp_c);
            // Positive gain means +fan -> -temp, so cooling = -dt / df.
            pairs.push((df, -dt));
        }
    }
    if pairs.len() < 4 {
        return None;
    }
    let sum_x2: f64 = pairs.iter().map(|(x, _)| x * x).sum();
    if sum_x2 < 1e-6 {
        return None;
    }
    let sum_xy: f64 = pairs.iter().map(|(x, y)| x * y).sum();
    let slope = sum_xy / sum_x2;
    if slope.is_finite() && slope > 0.05 && slope < 5.0 {
        Some((slope * 100.0).round() / 100.0)
    } else {
        None
    }
}

/// Compute a concrete, safe 5-band curve recommendation from observed server telemetry.
pub fn compute_curve_advice(
    server: &ServerConfig,
    samples: &[ThermalSample],
) -> Option<CurveAdvice> {
    if samples.len() < MIN_ADVISOR_SAMPLES {
        return None;
    }

    let mut cpu_sorted: Vec<i32> = samples.iter().map(|s| s.cpu_temp_c).collect();
    cpu_sorted.sort_unstable();

    let idle_p10 = percentile_sorted(&cpu_sorted, 0.10);
    let median_p50 = percentile_sorted(&cpu_sorted, 0.50);
    let load_p90 = percentile_sorted(&cpu_sorted, 0.90);
    let peak_max = *cpu_sorted.last()?;

    let cooling_c_per_pct = estimate_cooling_gain_c_per_pct(samples);

    // Keep the user's configured idle floor intact (protects NVMe/HBA/PCIe thermal floors)
    // and keep top duty >= current top curve band (or sensible 45% ceiling).
    let floor_pct = server.fan_curve.first().map_or(10, |b| b.fan_pct);
    let current_top_pct = server
        .fan_curve
        .last()
        .map_or(35, |b| b.fan_pct)
        .max(floor_pct.saturating_add(16))
        .min(100);

    let emerg = server.emergency_threshold_c;
    // Place Band 1 comfortably above median idle (+3C) so normal idle never hunts across Band 0<->1.
    let t1 = (median_p50 + 3).clamp(idle_p10 + 4, emerg - 10);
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

    let gain_note = match cooling_c_per_pct {
        Some(g) => format!(", est. cooling gain ~{g:.2}C per +1% fan"),
        None => String::new(),
    };
    let summary = format!(
        "Learned from {} samples (p10={idle_p10}C, p50={median_p50}C, p90={load_p90}C, max={peak_max}C{gain_note}): places Band 1 at {t1}C above median idle to prevent hunting while preserving {floor_pct}% floor.",
        samples.len()
    );

    Some(CurveAdvice {
        samples: samples.len(),
        idle_p10_c: idle_p10,
        median_p50_c: median_p50,
        load_p90_c: load_p90,
        peak_max_c: peak_max,
        cooling_c_per_pct,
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
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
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
            if median_skew >= SOCKET_SKEW_HINT_THRESHOLD_C {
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
