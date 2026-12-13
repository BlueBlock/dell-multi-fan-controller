//! Self-learning Optimal Curve Advisor (pure math, zero external dependencies).
//!
//! Analyzes observed `(cpu_temp_c, inlet_temp_c, fan_pct)` telemetry samples for a server:
//! - Estimates thermal operating envelope (`p10`, `p50`, `p90`, `max`)
//! - Estimates cooling efficiency (`cooling_c_per_pct`) via simple OLS on fan-change response pairs
//! - Generates a conservative, copy-pasteable 5-band `fan_curve` JSON tailored to the host's
//!   real workload while NEVER suggesting an idle floor lower than the host's current `fan_curve[0]`.

use crate::config::{FanBand, ServerConfig};
use serde::Serialize;

pub const MIN_ADVISOR_SAMPLES: usize = 20;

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
