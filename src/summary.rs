use crate::advisor::{
    compute_curve_advice, compute_thermal_health_hints_with_threshold, ThermalHealthHint,
    ThermalHealthSample, ThermalSample, SOCKET_SKEW_HINT_THRESHOLD_C,
};
use crate::config::{ControlStrategy, ServerConfig};
use crate::controller::{build_hunting_suggestion, rotated_log_path};
use crate::probe::sanitize_command_error;
use crate::telemetry::{is_step_down_reason, is_step_up_reason};
use jiff::{civil::DateTime as CivilDateTime, tz::TimeZone, Timestamp};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
struct HostStats {
    first_ts_epoch: Option<i64>,
    last_ts_epoch: Option<i64>,
    total_events: usize,
    active_ticks: usize,
    monitor_ticks: usize,
    skip_ticks: usize,
    error_ticks: usize,
    error_categories: BTreeMap<String, usize>,
    cpu_temps: Vec<i32>,
    per_cpu_temps: BTreeMap<String, Vec<i32>>,
    socket_skews: Vec<i32>,
    inlet_temps: Vec<i32>,
    exhaust_temps: Vec<i32>,
    fan_pcts: Vec<u8>,
    fan_rpms: Vec<u32>,
    power_watts: Vec<u32>,
    power_by_fan_pct: BTreeMap<u8, Vec<u32>>,
    thermal_samples: Vec<ThermalSample>,
    health_samples: Vec<ThermalHealthSample>,
    band_counts: BTreeMap<(usize, u8), usize>,
    band_up_count: usize,
    band_down_count: usize,
    hold_down_count: usize,
    rpm_guard_count: usize,
    emergency_count: usize,
    last_band_idx: Option<usize>,
    last_step_dir: i8,
    reversals: VecDeque<(f64, usize, usize)>,
}

#[derive(Debug)]
pub struct LogSummary {
    pub controller_version: String,
    pub files_read: usize,
    pub parsed_events: usize,
    pub malformed_lines: usize,
    host_order: Vec<String>,
    hosts: HashMap<String, HostStats>,
}

/// Parse RFC 3339 (timezone-aware) or legacy naive `YYYY-MM-DD HH:MM:SS` into Unix epoch seconds.
fn parse_ts_epoch(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(ts) = trimmed.parse::<Timestamp>() {
        return Some(ts.as_second());
    }
    let dt = CivilDateTime::strptime("%Y-%m-%d %H:%M:%S", trimmed).ok()?;
    let ts = TimeZone::system().to_timestamp(dt).ok()?;
    Some(ts.as_second())
}

fn format_duration_secs(secs: i64) -> String {
    if secs <= 0 {
        return "<1m".to_string();
    }
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

fn percentile_i32(sorted: &[i32], pct: f64) -> i32 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn format_temp_range(min: i32, max: i32) -> String {
    if min == max {
        format!("{min}C")
    } else {
        format!("{min}C-{max}C")
    }
}

/// Find the 60-minute (3600s) sliding window containing the maximum number of reversals.
/// If timestamps are unavailable (all `0.0`), treats all reversals as a single window.
fn peak_reversals_window_1h(
    reversals: &VecDeque<(f64, usize, usize)>,
) -> VecDeque<(f64, usize, usize)> {
    if reversals.is_empty() {
        return VecDeque::new();
    }
    let items: Vec<(f64, usize, usize)> = reversals.iter().copied().collect();
    let has_ts = items.iter().any(|(ts, _, _)| *ts > 0.0);
    if !has_ts {
        return reversals.clone();
    }

    let mut best_start = 0usize;
    let mut best_end = 0usize;
    let mut left = 0usize;
    for right in 0..items.len() {
        while left < right && (items[right].0 - items[left].0) > 3600.0 {
            left += 1;
        }
        if (right + 1 - left) > (best_end - best_start) {
            best_start = left;
            best_end = right + 1;
        }
    }

    items[best_start..best_end].iter().copied().collect()
}

/// Discover rotated log files (`<base>.N ... <base>.1`) plus `<base>` in chronological order.
pub fn discover_log_files(base_path: &Path) -> Vec<PathBuf> {
    let mut backups: Vec<(u32, PathBuf)> = Vec::new();
    for idx in 1..=99u32 {
        let candidate = rotated_log_path(base_path, idx);
        if candidate.is_file() {
            backups.push((idx, candidate));
        } else if idx > 10 {
            break;
        }
    }
    // Highest index is oldest, so read descending before current file.
    backups.sort_by_key(|a| std::cmp::Reverse(a.0));

    let mut ordered: Vec<PathBuf> = backups.into_iter().map(|(_, p)| p).collect();
    if base_path.is_file() {
        ordered.push(base_path.to_path_buf());
    }
    ordered
}

pub fn summarize_log_path(base_path: &Path) -> Result<LogSummary, String> {
    let files = discover_log_files(base_path);
    if files.is_empty() {
        return Err(format!("No log file found at '{}'", base_path.display()));
    }

    let mut summary = LogSummary {
        controller_version: env!("CARGO_PKG_VERSION").to_string(),
        files_read: 0,
        parsed_events: 0,
        malformed_lines: 0,
        host_order: Vec::new(),
        hosts: HashMap::new(),
    };

    for file_path in &files {
        let content = fs::read_to_string(file_path)
            .map_err(|e| format!("Failed to read '{}': {e}", file_path.display()))?;
        summary.files_read += 1;
        summary.ingest_jsonl(&content);
    }

    Ok(summary)
}

impl LogSummary {
    pub fn from_jsonl(content: &str) -> Self {
        let mut summary = Self {
            controller_version: env!("CARGO_PKG_VERSION").to_string(),
            files_read: 1,
            parsed_events: 0,
            malformed_lines: 0,
            host_order: Vec::new(),
            hosts: HashMap::new(),
        };
        summary.ingest_jsonl(content);
        summary
    }

    fn ingest_jsonl(&mut self, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
                self.malformed_lines += 1;
                continue;
            };
            let Some(server_name) = obj.get("server").and_then(Value::as_str) else {
                self.malformed_lines += 1;
                continue;
            };

            self.parsed_events += 1;
            if !self.hosts.contains_key(server_name) {
                self.host_order.push(server_name.to_string());
            }
            let stats = self.hosts.entry(server_name.to_string()).or_default();
            stats.total_events += 1;

            let ts_epoch_opt = obj
                .get("ts")
                .and_then(Value::as_str)
                .and_then(parse_ts_epoch);
            if let Some(ts_epoch) = ts_epoch_opt {
                stats.first_ts_epoch = Some(match stats.first_ts_epoch {
                    Some(prev) => prev.min(ts_epoch),
                    None => ts_epoch,
                });
                stats.last_ts_epoch = Some(match stats.last_ts_epoch {
                    Some(prev) => prev.max(ts_epoch),
                    None => ts_epoch,
                });
            }
            let ts_f64 = ts_epoch_opt.unwrap_or(0) as f64;

            let mode = obj.get("mode").and_then(Value::as_str).unwrap_or_default();
            let reason = obj
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or_default();

            match mode {
                "skip" => stats.skip_ticks += 1,
                "error" => {
                    stats.error_ticks += 1;
                    let raw_err = obj
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("command failed");
                    let category = sanitize_command_error(raw_err);
                    *stats.error_categories.entry(category).or_insert(0) += 1;
                }
                "static" | "dell-dynamic" => {
                    stats.active_ticks += 1;
                }
                "monitor-only" => {
                    stats.monitor_ticks += 1;
                }
                _ => {}
            }

            let temp_opt = obj.get("temp_c").and_then(Value::as_i64).map(|t| t as i32);
            let inlet_opt = obj
                .get("inlet_temp_c")
                .and_then(Value::as_i64)
                .map(|t| t as i32);
            if let Some(t) = temp_opt {
                stats.cpu_temps.push(t);
            }
            let mut per_cpu_map = BTreeMap::new();
            if let Some(Value::Object(map)) = obj.get("cpu_temps_c") {
                for (sensor, val) in map {
                    if let Some(t) = val.as_i64() {
                        let temp_c = t as i32;
                        per_cpu_map.insert(sensor.clone(), temp_c);
                        stats
                            .per_cpu_temps
                            .entry(sensor.clone())
                            .or_default()
                            .push(temp_c);
                    }
                }
                if per_cpu_map.len() >= 2 {
                    if let (Some(&min_t), Some(&max_t)) =
                        (per_cpu_map.values().min(), per_cpu_map.values().max())
                    {
                        stats.socket_skews.push(max_t - min_t);
                    }
                }
            }
            if let Some(t) = inlet_opt {
                stats.inlet_temps.push(t);
            }
            if let Some(t) = obj.get("exhaust_temp_c").and_then(Value::as_i64) {
                stats.exhaust_temps.push(t as i32);
            }
            let mut fan_pct_opt = None;
            if let Some(pct) = obj.get("fan_pct").and_then(Value::as_u64) {
                if pct <= 100 {
                    let pct_u8 = pct as u8;
                    fan_pct_opt = Some(pct_u8);
                    stats.fan_pcts.push(pct_u8);
                    if let Some(cpu_c) = temp_opt {
                        stats.thermal_samples.push(ThermalSample {
                            cpu_temp_c: cpu_c,
                            inlet_temp_c: inlet_opt,
                            fan_pct: pct_u8,
                        });
                    }
                    if let Some(band_idx) = obj.get("band_index").and_then(Value::as_u64) {
                        *stats
                            .band_counts
                            .entry((band_idx as usize, pct_u8))
                            .or_insert(0) += 1;
                    }
                }
            }
            if let Some(cpu_c) = temp_opt {
                stats.health_samples.push(ThermalHealthSample {
                    epoch: ts_f64,
                    cpu_temp_c: cpu_c,
                    cpu_temps_c: per_cpu_map,
                    inlet_temp_c: inlet_opt,
                    fan_pct: fan_pct_opt,
                });
            }
            if let Some(rpm) = obj.get("max_fan_rpm").and_then(Value::as_u64) {
                stats.fan_rpms.push(rpm as u32);
            }
            if let Some(watts) = obj.get("power_watts").and_then(Value::as_u64) {
                let w = watts as u32;
                stats.power_watts.push(w);
                if let Some(pct) = fan_pct_opt {
                    stats.power_by_fan_pct.entry(pct).or_default().push(w);
                }
            }

            let band_idx_opt = obj
                .get("band_index")
                .and_then(Value::as_u64)
                .map(|b| b as usize);

            if is_step_up_reason(reason) {
                stats.band_up_count += 1;
                if let Some(cur) = band_idx_opt {
                    if stats.last_step_dir == -1 {
                        let prev = stats.last_band_idx.unwrap_or_else(|| cur.saturating_sub(1));
                        stats
                            .reversals
                            .push_back((ts_f64, prev.min(cur), prev.max(cur)));
                    }
                    stats.last_band_idx = Some(cur);
                }
                stats.last_step_dir = 1;
            } else if is_step_down_reason(reason) {
                stats.band_down_count += 1;
                if let Some(cur) = band_idx_opt {
                    if stats.last_step_dir == 1 {
                        let prev = stats.last_band_idx.unwrap_or(cur + 1);
                        stats
                            .reversals
                            .push_back((ts_f64, prev.min(cur), prev.max(cur)));
                    }
                    stats.last_band_idx = Some(cur);
                }
                stats.last_step_dir = -1;
            } else if reason.starts_with("hold down") {
                stats.hold_down_count += 1;
            } else if reason.starts_with("startup-init") || mode == "skip" {
                // Do not stitch direction reversals across container restarts or power-off gaps.
                stats.last_step_dir = 0;
                if let Some(cur) = band_idx_opt {
                    stats.last_band_idx = Some(cur);
                }
            }

            if reason.contains("rpm-guard-reassert") {
                stats.rpm_guard_count += 1;
            }
            if reason == "emergency-enter"
                || reason == "emergency-static-hold"
                || reason == "monitor-emergency"
            {
                stats.emergency_count += 1;
            }
        }
    }

    pub fn host_count(&self) -> usize {
        self.host_order.len()
    }

    /// Render a compact, scrubbed Markdown summary (real host names are anonymized to `Host #N`).
    pub fn to_markdown(&self, servers: Option<&[ServerConfig]>) -> String {
        self.to_markdown_with_drift(servers, None)
    }

    /// Render a compact, scrubbed Markdown summary including optional 30-day rolling baseline
    /// drift hints (real host names, custom rack/thermal-group names, and tags are scrubbed/omitted).
    pub fn to_markdown_with_drift(
        &self,
        servers: Option<&[ServerConfig]>,
        baseline_drift_hints: Option<&HashMap<String, Vec<ThermalHealthHint>>>,
    ) -> String {
        let server_map: HashMap<&str, &ServerConfig> = servers
            .map(|list| list.iter().map(|s| (s.name.as_str(), s)).collect())
            .unwrap_or_default();

        let mut out = String::new();
        out.push_str("### Fan Telemetry & Tuning Summary\n\n");
        out.push_str(&format!(
            "- **Controller version:** `dell-multi-fan-controller {}`\n",
            self.controller_version
        ));
        out.push_str(&format!(
            "- **Log files analyzed:** {} (`{} events`, `{} malformed lines skipped`)\n",
            self.files_read, self.parsed_events, self.malformed_lines
        ));
        out.push_str(
            "- **Privacy:** Server labels anonymized (`Host #1`, `Host #2`, ...); custom rack/thermal-group names, tags, IPs, hostnames, credentials, and raw error stderr omitted.\n",
        );

        if self.host_order.is_empty() {
            out.push_str("\n_No valid telemetry events found._\n");
            return out;
        }

        for (idx, real_name) in self.host_order.iter().enumerate() {
            let label = format!("Host #{}", idx + 1);
            let stats = &self.hosts[real_name];

            out.push_str(&format!("\n#### {label}\n\n"));

            let duration_secs = match (stats.first_ts_epoch, stats.last_ts_epoch) {
                (Some(first), Some(last)) => (last - first).max(0),
                _ => 0,
            };
            let duration_str = match (stats.first_ts_epoch, stats.last_ts_epoch) {
                (Some(_), Some(_)) => format_duration_secs(duration_secs),
                _ => "unknown".to_string(),
            };

            out.push_str("| Metric | Value |\n| --- | --- |\n");
            if stats.monitor_ticks > 0 {
                out.push_str(&format!(
                    "| Observation span | `{duration_str}` (`{} active`, `{} monitor-only`, `{} skipped`, `{} errors`) |\n",
                    stats.active_ticks, stats.monitor_ticks, stats.skip_ticks, stats.error_ticks
                ));
            } else {
                out.push_str(&format!(
                    "| Observation span | `{duration_str}` (`{} active`, `{} skipped`, `{} errors`) |\n",
                    stats.active_ticks, stats.skip_ticks, stats.error_ticks
                ));
            }

            if !stats.cpu_temps.is_empty() {
                let mut sorted = stats.cpu_temps.clone();
                sorted.sort_unstable();
                let min = sorted[0];
                let p50 = percentile_i32(&sorted, 0.50);
                let p95 = percentile_i32(&sorted, 0.95);
                let max = sorted[sorted.len() - 1];
                out.push_str(&format!(
                    "| CPU temp (min / p50 / p95 / max) | `{min}C / {p50}C / {p95}C / {max}C` |\n"
                ));
            }

            if stats.per_cpu_temps.len() >= 2 {
                let mut socket_parts = Vec::with_capacity(stats.per_cpu_temps.len());
                for (sensor, vals) in &stats.per_cpu_temps {
                    if vals.is_empty() {
                        continue;
                    }
                    let mut sorted = vals.clone();
                    sorted.sort_unstable();
                    let p50 = percentile_i32(&sorted, 0.50);
                    let max = sorted[sorted.len() - 1];
                    socket_parts.push(format!("{sensor}: {p50}C / {max}C"));
                }
                let skew_note = if !stats.socket_skews.is_empty() {
                    let mut sorted_skews = stats.socket_skews.clone();
                    sorted_skews.sort_unstable();
                    let p50_skew = percentile_i32(&sorted_skews, 0.50);
                    let max_skew = sorted_skews[sorted_skews.len() - 1];
                    format!(" (skew p50 {p50_skew}C, max {max_skew}C)")
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "| CPU sockets (p50 / max) | `{}{skew_note}` |\n",
                    socket_parts.join(" · ")
                ));
            }

            if !stats.inlet_temps.is_empty() {
                let min = *stats.inlet_temps.iter().min().unwrap();
                let max = *stats.inlet_temps.iter().max().unwrap();
                out.push_str(&format!(
                    "| Inlet / ambient temp | `{}` |\n",
                    format_temp_range(min, max)
                ));
            }

            if !stats.exhaust_temps.is_empty() {
                let min = *stats.exhaust_temps.iter().min().unwrap();
                let max = *stats.exhaust_temps.iter().max().unwrap();
                out.push_str(&format!(
                    "| Exhaust temp | `{}` |\n",
                    format_temp_range(min, max)
                ));
            }

            if !stats.fan_pcts.is_empty() {
                let min = *stats.fan_pcts.iter().min().unwrap();
                let max = *stats.fan_pcts.iter().max().unwrap();
                let sum: u64 = stats.fan_pcts.iter().map(|&p| u64::from(p)).sum();
                let avg = sum as f64 / stats.fan_pcts.len() as f64;
                out.push_str(&format!(
                    "| Fan duty (min / avg / max) | `{min}% / {avg:.1}% / {max}%` |\n"
                ));
            }

            if !stats.fan_rpms.is_empty() {
                let min = *stats.fan_rpms.iter().min().unwrap();
                let max = *stats.fan_rpms.iter().max().unwrap();
                let sum: u64 = stats.fan_rpms.iter().map(|&r| u64::from(r)).sum();
                let avg = sum as f64 / stats.fan_rpms.len() as f64;
                out.push_str(&format!(
                    "| Max fan RPM (min / avg / max) | `{min} / {avg:.0} / {max} RPM` |\n"
                ));
            }

            if !stats.power_watts.is_empty() {
                let min = *stats.power_watts.iter().min().unwrap();
                let max = *stats.power_watts.iter().max().unwrap();
                let sum: u64 = stats.power_watts.iter().map(|&w| u64::from(w)).sum();
                let avg = sum as f64 / stats.power_watts.len() as f64;
                out.push_str(&format!(
                    "| Power draw (min / avg / max) | `{min} / {avg:.0} / {max} W` |\n"
                ));
                if stats.power_by_fan_pct.len() >= 2 {
                    let mut buckets: Vec<(u8, f64, usize)> = stats
                        .power_by_fan_pct
                        .iter()
                        .filter(|(_, vals)| !vals.is_empty())
                        .map(|(&pct, vals)| {
                            let s: u64 = vals.iter().map(|&w| u64::from(w)).sum();
                            (pct, s as f64 / vals.len() as f64, vals.len())
                        })
                        .collect();
                    // Keep summary compact if linear/PID produced many distinct duty values:
                    // group into 10% buckets when > 6 distinct duties were observed.
                    if buckets.len() > 6 {
                        let mut grouped: BTreeMap<u8, (u64, usize)> = BTreeMap::new();
                        for (&pct, vals) in &stats.power_by_fan_pct {
                            let b = (pct / 10) * 10;
                            let entry = grouped.entry(b).or_insert((0, 0));
                            entry.0 += vals.iter().map(|&w| u64::from(w)).sum::<u64>();
                            entry.1 += vals.len();
                        }
                        buckets = grouped
                            .into_iter()
                            .map(|(b, (s, n))| (b, s as f64 / n as f64, n))
                            .collect();
                    }
                    if buckets.len() >= 2 {
                        let parts: Vec<String> = buckets
                            .iter()
                            .map(|(pct, w_avg, n)| format!("{pct}%: {w_avg:.0}W (n={n})"))
                            .collect();
                        let delta_w =
                            (buckets.last().unwrap().1 - buckets.first().unwrap().1).round() as i64;
                        let delta_str = if delta_w >= 0 {
                            format!("+{delta_w}W low->high")
                        } else {
                            format!("{delta_w}W low->high")
                        };
                        out.push_str(&format!(
                            "| Power by fan duty | `{}` (`{delta_str}`) |\n",
                            parts.join(" · ")
                        ));
                    }
                }
            }

            let transitions = stats.band_up_count + stats.band_down_count;
            let total_rev_count = stats.reversals.len();
            let peak_window = peak_reversals_window_1h(&stats.reversals);
            let peak_rev_1h = peak_window.len();
            let hunting_detected = peak_rev_1h >= 3;

            let rate_note = if duration_secs >= 900 {
                let hours = duration_secs as f64 / 3600.0;
                let per_hour = transitions as f64 / hours;
                if hunting_detected {
                    format!(
                        " (`{per_hour:.1}/hr`, `{total_rev_count}` reversals, peak `{peak_rev_1h}/hr` - possible band hunting)"
                    )
                } else {
                    format!(" (`{per_hour:.1}/hr`, `{total_rev_count}` reversals, peak `{peak_rev_1h}/hr`)")
                }
            } else if hunting_detected {
                format!(" (`{total_rev_count}` reversals - possible band hunting)")
            } else {
                String::new()
            };

            if stats.active_ticks > 0
                || stats.monitor_ticks == 0
                || stats.band_up_count > 0
                || stats.band_down_count > 0
                || stats.hold_down_count > 0
            {
                out.push_str(&format!(
                    "| Band transitions | `{} up`, `{} down`, `{} hold-down saves`{rate_note} |\n",
                    stats.band_up_count, stats.band_down_count, stats.hold_down_count
                ));
            }
            out.push_str(&format!(
                "| Safety events | `{} emergency`, `{} RPM-guard reasserts` |\n",
                stats.emergency_count, stats.rpm_guard_count
            ));

            if !stats.error_categories.is_empty() {
                let summary_str: Vec<String> = stats
                    .error_categories
                    .iter()
                    .map(|(cat, cnt)| format!("{cat}: {cnt}"))
                    .collect();
                out.push_str(&format!(
                    "| IPMI error breakdown | `{}` |\n",
                    summary_str.join(", ")
                ));
            }

            let cfg_opt = server_map.get(real_name.as_str()).copied();
            let hints_enabled = cfg_opt.is_none_or(|c| c.thermal_hints_enabled);
            let skew_threshold = cfg_opt
                .and_then(|c| c.thermal_hint_skew_threshold_c)
                .unwrap_or(SOCKET_SKEW_HINT_THRESHOLD_C);
            let health_hints = if hints_enabled {
                compute_thermal_health_hints_with_threshold(&stats.health_samples, skew_threshold)
            } else {
                Vec::new()
            };
            let drift_hints = baseline_drift_hints
                .and_then(|m| m.get(real_name))
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let has_footer_bullets = !stats.band_counts.is_empty()
                || !health_hints.is_empty()
                || !drift_hints.is_empty()
                || server_map.contains_key(real_name.as_str());
            if has_footer_bullets {
                out.push('\n');
            }

            if !stats.band_counts.is_empty() {
                let total_band_ticks: usize = stats.band_counts.values().sum();
                let parts: Vec<String> = stats
                    .band_counts
                    .iter()
                    .map(|((band, pct), count)| {
                        let share = (*count as f64 / total_band_ticks as f64) * 100.0;
                        format!("Band {band} ({pct}%): {share:.1}%")
                    })
                    .collect();
                out.push_str(&format!("- **Band distribution:** {}\n", parts.join(" · ")));
            }

            for hint in &health_hints {
                out.push_str(&format!("- **Thermal health hint:** {}\n", hint.message));
            }
            for hint in drift_hints {
                out.push_str(&format!("- **Baseline drift hint:** {}\n", hint.message));
            }

            if let Some(cfg) = server_map.get(real_name.as_str()) {
                if cfg.monitor_only {
                    out.push_str(&format!(
                        "- **Sanitized profile:** `monitor-only` (read-only telemetry, 0 IPMI fan writes · `emergency_alert={}C`)\n",
                        cfg.emergency_threshold_c
                    ));
                } else if cfg.control_strategy == ControlStrategy::Pid {
                    if let Some(ref pid) = cfg.pid {
                        out.push_str(&format!(
                            "- **Sanitized PID profile:** `target={}C (+/-{}C)` · `range={}..{}%` · `kp={:.2}` · `ki={:.2}` · `kd={:.2}` · `emergency={}C` · `force_static={}`\n",
                            pid.target_temp_c,
                            pid.deadband_c,
                            pid.min_fan_pct,
                            pid.max_fan_pct,
                            pid.kp,
                            pid.ki,
                            pid.kd,
                            cfg.emergency_threshold_c,
                            cfg.force_static_mode,
                        ));
                    }
                } else {
                    let curve: Vec<String> = cfg
                        .fan_curve
                        .iter()
                        .map(|b| format!("{}C->{}%", b.temp_gte_c, b.fan_pct))
                        .collect();
                    let shutdown_desc = if cfg.force_static_mode {
                        match cfg.shutdown_fan_pct {
                            Some(explicit) => format!("{explicit}% static"),
                            None => "preserve-active static".to_string(),
                        }
                    } else {
                        "dell-dynamic".to_string()
                    };
                    let rpm_guard_desc = cfg
                        .max_fan_rpm_guard
                        .map_or_else(|| "none".to_string(), |rpm| format!("{rpm} RPM"));
                    let step_down_desc = cfg
                        .max_step_down_bands
                        .map_or_else(|| "unlimited".to_string(), |n| format!("{n} band(s)"));
                    out.push_str(&format!(
                        "- **Sanitized curve profile:** `{}` | `interp={}` · `hysteresis={}C` · `dwell={}s` · `max_step_down={}` · `auto_damp={}` · `reassert_every={}` · `emergency={}C (-{}C)` · `force_static={}` · `shutdown={}` · `rpm_guard={}` · `pre_static_cmds={}`\n",
                        curve.join(", "),
                        cfg.curve_interpolation.as_str(),
                        cfg.hysteresis_down_c,
                        cfg.min_step_hold_seconds,
                        step_down_desc,
                        cfg.auto_damp_hunting,
                        cfg.reassert_static_every_loops,
                        cfg.emergency_threshold_c,
                        cfg.emergency_release_delta_c,
                        cfg.force_static_mode,
                        shutdown_desc,
                        rpm_guard_desc,
                        cfg.pre_static_raw_commands.len(),
                    ));
                    if hunting_detected {
                        if let Some(suggestion) = build_hunting_suggestion(cfg, &peak_window) {
                            out.push_str(&format!("- **Tuning suggestion:** {suggestion}\n"));
                        }
                    }
                    if let Some(advice) = compute_curve_advice(cfg, &stats.thermal_samples) {
                        out.push_str(&format!(
                            "- **Learned curve advisor:** {} Suggested `fan_curve`: `{}`\n",
                            advice.summary, advice.suggested_json
                        ));
                    }
                }
            }
        }

        out
    }
}
