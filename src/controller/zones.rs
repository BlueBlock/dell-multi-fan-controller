//! Sensor matching, extra SDR arbitration, and independent per-zone fan curve evaluation.

use super::math::{band_for_temp, interpolate_curve_fan_pct};
use super::ZoneState;
use crate::config::{CurveInterpolation, FanBand, FanZoneConfig, ServerConfig};
use crate::external::ExternalSensorStatus;
use crate::ipmi::compute_zone_fan_pct;
use crate::telemetry::{FanBandDto, ZoneStatusDto};
use std::collections::BTreeMap;

pub(crate) fn match_named_sensor(all_temps: &[(String, i32)], pattern: &str) -> Option<i32> {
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

pub(crate) fn extract_ambient_temps(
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

pub(crate) fn evaluate_extra_sdr_sensors(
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

pub(crate) fn find_fan_zone_for_fan<'a>(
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

pub(crate) struct ZoneEvalResult {
    pub next_states: BTreeMap<u8, ZoneState>,
    pub overrides: Vec<(u8, u8)>,
    pub dtos: Vec<ZoneStatusDto>,
    pub any_changed: bool,
    pub any_emergency: bool,
    pub any_above_emergency_release: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_independent_zones(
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
            fan_curve: zone
                .fan_curve
                .iter()
                .map(|b| FanBandDto {
                    temp_gte_c: b.temp_gte_c,
                    fan_pct: b.fan_pct,
                })
                .collect(),
            curve_interpolation: Some(interp.as_str().to_string()),
            emergency_threshold_c: zone.emergency_threshold_c,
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

pub(crate) fn build_all_zone_dtos(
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
                ..ZoneStatusDto::default()
            });
        }
    }
    out
}
