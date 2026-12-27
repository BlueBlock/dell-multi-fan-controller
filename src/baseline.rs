//! 30-day rolling hardware baseline & drift detection (pure Rust, zero extra IPMI calls).
//!
//! Tracks two conservative degradation baselines per server using telemetry already collected
//! during normal control loops:
//! 1. **Fan bearing wear / intake drag (`fan_bearing_drift`):** per-fan median RPM per 5% PWM
//!    duty bucket vs. historical baseline; flags when consistently `>= 15%` slower at identical
//!    duty % across a persistent `>= 4h` trailing window.
//! 2. **Dust / thermal paste creep (`thermal_drift`):** inlet-normalized `(cpu_temp_c - inlet_temp_c)`
//!    per `25 W` power bucket (when `poll_power_watts` and inlet temp are available); flags when
//!    consistently `>= 6°C` warmer at identical load across a persistent `>= 4h` trailing window.
//!
//! Safety & persistence invariants:
//! - Strictly invisible until `>= 7` distinct calendar days of baseline data AND `>= 4h` of
//!   persistent trailing drift occur.
//! - Retains at most 35 daily buckets per host (`baselines.json` alongside `debug_log_path` or
//!   `/logs`), flushed atomically at most once every 15 minutes.
//! - Gracefully falls back to in-memory operation if the storage path is read-only or unwritable.

use crate::advisor::ThermalHealthHint;
use crate::auth::atomic_write_file;
use crate::controller::log_line;
use crate::telemetry::FanReading;
use jiff::{civil::Date, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const MAX_BASELINE_DAYS: usize = 35;
pub const MIN_BASELINE_DAYS: usize = 7;
pub const MIN_DRIFT_WINDOW_SECS: f64 = 4.0 * 3600.0;
pub const MIN_DRIFT_SAMPLES: usize = 10;
pub const TRAILING_BUFFER_WINDOW_SECS: f64 = 6.0 * 3600.0;
pub const BASELINE_FLUSH_INTERVAL_SECS: f64 = 15.0 * 60.0;
pub const FAN_BEARING_DRIFT_THRESHOLD_PCT: f64 = 15.0;
pub const THERMAL_DRIFT_THRESHOLD_C: f64 = 6.0;
pub const FAN_BEARING_DRIFT_CODE: &str = "fan_bearing_drift";
pub const THERMAL_DRIFT_CODE: &str = "thermal_drift";

const MAX_SAMPLES_PER_BUCKET_PER_DAY: usize = 48;
const MIN_BASELINE_RPM_FLOOR: f64 = 500.0;
const MIN_CONSISTENCY_RATIO: f64 = 0.75;

pub fn is_baseline_drift_hint_code(code: &str) -> bool {
    matches!(code, FAN_BEARING_DRIFT_CODE | THERMAL_DRIFT_CODE)
}

pub fn duty_bucket_for_pct(fan_pct: u8) -> u8 {
    (fan_pct / 5) * 5
}

pub fn watt_bucket_for_power(watts: u32) -> u32 {
    (watts / 25) * 25
}

fn epoch_to_utc_date(epoch: f64) -> Option<Date> {
    let secs = epoch.floor() as i64;
    let ts = Timestamp::from_second(secs).ok()?;
    Some(jiff::tz::TimeZone::UTC.to_datetime(ts).date())
}

fn date_key(date: Date) -> String {
    format!("{:04}-{:02}-{:02}", date.year(), date.month(), date.day())
}

fn parse_date_key(key: &str) -> Option<Date> {
    key.parse::<Date>().ok()
}

fn median_i32(vals: &mut [i32]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    vals.sort_unstable();
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        Some(f64::from(vals[mid]))
    } else {
        Some((f64::from(vals[mid - 1]) + f64::from(vals[mid])) / 2.0)
    }
}

fn median_f64(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        Some(vals[mid])
    } else {
        Some((vals[mid - 1] + vals[mid]) / 2.0)
    }
}

fn format_hours_brief(secs: f64) -> String {
    let mins = (secs / 60.0).round().max(1.0) as u64;
    let h = mins / 60;
    let m = mins % 60;
    if h > 0 && m > 0 {
        format!("{h}h {m}m")
    } else if h > 0 {
        format!("{h}h")
    } else {
        format!("{m}m")
    }
}

/// Bounded per-day sample container for a single `(duty_bucket)` or `(watt_bucket)`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DailyBucketSamples {
    pub samples: Vec<i32>,
    #[serde(default)]
    pub total_count: u32,
}

impl DailyBucketSamples {
    pub fn push(&mut self, value: i32) {
        self.total_count = self.total_count.saturating_add(1);
        if self.samples.len() < MAX_SAMPLES_PER_BUCKET_PER_DAY {
            self.samples.push(value);
        } else {
            // Deterministic even replacement to keep bounded JSON footprint representative.
            let slot = (self.total_count as usize) % MAX_SAMPLES_PER_BUCKET_PER_DAY;
            self.samples[slot] = value;
        }
    }

    pub fn median(&self) -> Option<f64> {
        let mut copy = self.samples.clone();
        median_i32(&mut copy)
    }
}

/// Compact per-day bucket store for one server.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DailyHostBucket {
    /// `fan_name -> duty_bucket (5% steps) -> RPM samples`
    #[serde(default)]
    pub fan_rpm_by_duty: BTreeMap<String, BTreeMap<u8, DailyBucketSamples>>,
    /// `watt_bucket (25W steps) -> (cpu_temp_c - inlet_temp_c) samples`
    #[serde(default)]
    pub thermal_rise_by_watts: BTreeMap<u32, DailyBucketSamples>,
}

#[derive(Debug, Clone)]
struct TrailingObservation {
    epoch: f64,
    duty_bucket: Option<u8>,
    fans: Vec<(String, u32)>,
    watt_bucket: Option<u32>,
    thermal_rise_c: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct HostBaselineRecord {
    #[serde(default)]
    days: BTreeMap<String, DailyHostBucket>,
    #[serde(default)]
    active_drift_hints: Vec<ThermalHealthHint>,
    #[serde(skip)]
    trailing: VecDeque<TrailingObservation>,
}

impl HostBaselineRecord {
    fn compact_days(&mut self) {
        while self.days.len() > MAX_BASELINE_DAYS {
            if let Some(oldest_key) = self.days.keys().next().cloned() {
                self.days.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    fn prune_trailing(&mut self, now_epoch: f64) {
        let cutoff = now_epoch - TRAILING_BUFFER_WINDOW_SECS;
        while let Some(front) = self.trailing.front() {
            if front.epoch < cutoff {
                self.trailing.pop_front();
            } else {
                break;
            }
        }
    }

    /// Select historical baseline days strictly older than `today`:
    /// - Prefer the 8–30 days-ago window once `>= 7` distinct days exist in that range so slow
    ///   7-day creep does not contaminate its own baseline.
    /// - Otherwise, once `>= 7` distinct calendar days strictly prior to `today` exist, use them.
    /// - Returns `None` if fewer than `MIN_BASELINE_DAYS` (7) distinct calendar days exist.
    fn select_baseline_days(&self, today: Date) -> Option<Vec<&DailyHostBucket>> {
        let mut prior_days: Vec<(i32, &DailyHostBucket)> = Vec::new();
        for (k, bucket) in &self.days {
            let Some(d) = parse_date_key(k) else {
                continue;
            };
            if d >= today {
                continue;
            }
            let days_ago = today.since(d).ok().map(|span| span.get_days()).unwrap_or(0);
            if (1..=35).contains(&days_ago) {
                prior_days.push((days_ago, bucket));
            }
        }

        if prior_days.len() < MIN_BASELINE_DAYS {
            return None;
        }

        let window_8_30: Vec<&DailyHostBucket> = prior_days
            .iter()
            .filter(|(ago, _)| (7..=30).contains(ago))
            .map(|(_, b)| *b)
            .collect();
        if window_8_30.len() >= MIN_BASELINE_DAYS {
            return Some(window_8_30);
        }

        Some(prior_days.into_iter().map(|(_, b)| b).collect())
    }

    fn evaluate_drift_hints(&self, now_epoch: f64) -> Vec<ThermalHealthHint> {
        let Some(today) = epoch_to_utc_date(now_epoch) else {
            return Vec::new();
        };
        let Some(baseline_days) = self.select_baseline_days(today) else {
            return Vec::new();
        };

        let mut hints = Vec::new();

        // 1. Fan bearing wear / intake drag (`fan_bearing_drift`)
        let mut fan_baselines: BTreeMap<(&str, u8), Vec<f64>> = BTreeMap::new();
        for day in &baseline_days {
            for (fan_name, duty_map) in &day.fan_rpm_by_duty {
                for (&duty, samples) in duty_map {
                    if let Some(med) = samples.median() {
                        if med >= MIN_BASELINE_RPM_FLOOR {
                            fan_baselines
                                .entry((fan_name.as_str(), duty))
                                .or_default()
                                .push(med);
                        }
                    }
                }
            }
        }
        let mut fan_baseline_median: HashMap<(String, u8), f64> = HashMap::new();
        for ((fan_name, duty), mut day_meds) in fan_baselines {
            // Require at least 3 baseline days observing this (fan, duty_bucket) pair.
            if day_meds.len() >= 3 {
                if let Some(med) = median_f64(&mut day_meds) {
                    if med >= MIN_BASELINE_RPM_FLOOR {
                        fan_baseline_median.insert((fan_name.to_string(), duty), med);
                    }
                }
            }
        }

        // Group trailing fan comparisons by fan name.
        type FanDriftRow = (f64, u8, f64, f64, f64);
        let mut per_fan_obs: BTreeMap<String, Vec<FanDriftRow>> = BTreeMap::new();
        for obs in &self.trailing {
            let Some(duty) = obs.duty_bucket else {
                continue;
            };
            for (fan_name, rpm) in &obs.fans {
                if *rpm == 0 {
                    continue;
                }
                if let Some(&base_rpm) = fan_baseline_median.get(&(fan_name.clone(), duty)) {
                    let drop_pct = ((base_rpm - f64::from(*rpm)) / base_rpm) * 100.0;
                    per_fan_obs.entry(fan_name.clone()).or_default().push((
                        obs.epoch,
                        duty,
                        base_rpm,
                        f64::from(*rpm),
                        drop_pct,
                    ));
                }
            }
        }

        let mut degraded_fans: Vec<(String, u8, f64, f64, f64, f64)> = Vec::new();
        for (fan_name, rows) in per_fan_obs {
            if rows.len() < MIN_DRIFT_SAMPLES {
                continue;
            }
            let min_ep = rows.iter().map(|r| r.0).fold(f64::INFINITY, f64::min);
            let max_ep = rows.iter().map(|r| r.0).fold(f64::NEG_INFINITY, f64::max);
            let span = max_ep - min_ep;
            if span < MIN_DRIFT_WINDOW_SECS {
                continue;
            }
            let slow_count = rows
                .iter()
                .filter(|r| r.4 >= FAN_BEARING_DRIFT_THRESHOLD_PCT)
                .count();
            let ratio = slow_count as f64 / rows.len() as f64;
            let mut drops: Vec<f64> = rows.iter().map(|r| r.4).collect();
            let med_drop = median_f64(&mut drops).unwrap_or(0.0);
            if med_drop >= FAN_BEARING_DRIFT_THRESHOLD_PCT && ratio >= MIN_CONSISTENCY_RATIO {
                let mut cur_rpms: Vec<f64> = rows.iter().map(|r| r.3).collect();
                let mut base_rpms: Vec<f64> = rows.iter().map(|r| r.2).collect();
                let med_cur = median_f64(&mut cur_rpms).unwrap_or(0.0);
                let med_base = median_f64(&mut base_rpms).unwrap_or(0.0);
                let last_duty = rows.last().map_or(0, |r| r.1);
                degraded_fans.push((fan_name, last_duty, med_base, med_cur, med_drop, span));
            }
        }

        if !degraded_fans.is_empty() {
            degraded_fans
                .sort_by(|a, b| b.4.partial_cmp(&a.4).unwrap_or(std::cmp::Ordering::Equal));
            let worst = &degraded_fans[0];
            let dur = format_hours_brief(worst.5);
            let obs_mins = (worst.5 / 60.0).round().max(240.0) as u64;
            let detail_parts: Vec<String> = degraded_fans
                .iter()
                .take(3)
                .map(|(name, duty, base, cur, drop, _)| {
                    format!(
                        "{name} at {duty}% duty: {:.0} RPM vs. {:.0} RPM baseline (-{:.0}%)",
                        cur, base, drop
                    )
                })
                .collect();
            hints.push(ThermalHealthHint {
                code: FAN_BEARING_DRIFT_CODE.to_string(),
                title: format!(
                    "Fan bearing wear / intake drag (-{:.0}% RPM on {})",
                    worst.4, worst.0
                ),
                message: format!(
                    "30-day rolling baseline drift detected over {dur}: {} — could indicate worn fan bearings, obstructed intake bezel/filter, or failing fan motor. Inspect at your next maintenance window and click Reset Baseline after service.",
                    detail_parts.join("; ")
                ),
                median_skew_c: None,
                median_delta_c: Some(worst.4.round() as i32),
                observation_minutes: obs_mins,
            });
        }

        // 2. Dust / thermal paste creep (`thermal_drift`)
        let mut thermal_baselines: BTreeMap<u32, Vec<f64>> = BTreeMap::new();
        for day in &baseline_days {
            for (&watt_b, samples) in &day.thermal_rise_by_watts {
                if let Some(med) = samples.median() {
                    thermal_baselines.entry(watt_b).or_default().push(med);
                }
            }
        }
        let mut thermal_baseline_median: HashMap<u32, f64> = HashMap::new();
        for (watt_b, mut day_meds) in thermal_baselines {
            if day_meds.len() >= 3 {
                if let Some(med) = median_f64(&mut day_meds) {
                    thermal_baseline_median.insert(watt_b, med);
                }
            }
        }

        let mut thermal_obs: Vec<(f64, u32, f64, f64, f64)> = Vec::new();
        for obs in &self.trailing {
            let (Some(watt_b), Some(rise_c)) = (obs.watt_bucket, obs.thermal_rise_c) else {
                continue;
            };
            if let Some(&base_rise) = thermal_baseline_median.get(&watt_b) {
                let creep = f64::from(rise_c) - base_rise;
                thermal_obs.push((obs.epoch, watt_b, base_rise, f64::from(rise_c), creep));
            }
        }

        if thermal_obs.len() >= MIN_DRIFT_SAMPLES {
            let min_ep = thermal_obs
                .iter()
                .map(|r| r.0)
                .fold(f64::INFINITY, f64::min);
            let max_ep = thermal_obs
                .iter()
                .map(|r| r.0)
                .fold(f64::NEG_INFINITY, f64::max);
            let span = max_ep - min_ep;
            if span >= MIN_DRIFT_WINDOW_SECS {
                let warm_count = thermal_obs
                    .iter()
                    .filter(|r| r.4 >= THERMAL_DRIFT_THRESHOLD_C)
                    .count();
                let ratio = warm_count as f64 / thermal_obs.len() as f64;
                let mut creeps: Vec<f64> = thermal_obs.iter().map(|r| r.4).collect();
                let med_creep = median_f64(&mut creeps).unwrap_or(0.0);
                if med_creep >= THERMAL_DRIFT_THRESHOLD_C && ratio >= MIN_CONSISTENCY_RATIO {
                    let mut bases: Vec<f64> = thermal_obs.iter().map(|r| r.2).collect();
                    let mut curs: Vec<f64> = thermal_obs.iter().map(|r| r.3).collect();
                    let med_base = median_f64(&mut bases).unwrap_or(0.0);
                    let med_cur = median_f64(&mut curs).unwrap_or(0.0);
                    let rep_watts = thermal_obs.last().map_or(0, |r| r.1);
                    let dur = format_hours_brief(span);
                    let obs_mins = (span / 60.0).round().max(240.0) as u64;
                    hints.push(ThermalHealthHint {
                        code: THERMAL_DRIFT_CODE.to_string(),
                        title: format!(
                            "Dust / thermal paste creep (+{:.0}°C at ~{rep_watts}W)",
                            med_creep
                        ),
                        message: format!(
                            "30-day rolling thermal baseline drift detected over {dur}: CPU-to-inlet rise is +{:.0}°C warmer at ~{rep_watts}W load (median +{:.0}°C vs. +{:.0}°C baseline) — could indicate dust-packed heatsinks, clogged air filters, or aging thermal paste. Inspect at your next maintenance window and click Reset Baseline after cleaning.",
                            med_creep, med_cur, med_base
                        ),
                        median_skew_c: None,
                        median_delta_c: Some(med_creep.round() as i32),
                        observation_minutes: obs_mins,
                    });
                }
            }
        }

        hints
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BaselineFilePayload {
    #[serde(default = "default_schema_version")]
    version: u32,
    #[serde(default)]
    hosts: BTreeMap<String, HostBaselineRecord>,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug)]
struct BaselineInner {
    path: Option<PathBuf>,
    hosts: BTreeMap<String, HostBaselineRecord>,
    last_flush_epoch: f64,
    dirty: bool,
    writable: bool,
    write_error_logged: bool,
}

impl BaselineInner {
    fn flush_to_disk(&mut self, now_epoch: f64) -> bool {
        let Some(ref path) = self.path else {
            self.dirty = false;
            return true;
        };
        for rec in self.hosts.values_mut() {
            if !rec.trailing.is_empty() {
                rec.active_drift_hints = rec.evaluate_drift_hints(now_epoch);
            }
        }
        let payload = BaselineFilePayload {
            version: 1,
            hosts: self.hosts.clone(),
        };
        let json_bytes = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(err) => {
                if !self.write_error_logged {
                    log_line(&format!(
                        "Warning: failed serializing baselines.json: {err}"
                    ));
                    self.write_error_logged = true;
                }
                return false;
            }
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(err) = fs::create_dir_all(parent) {
                    self.writable = false;
                    if !self.write_error_logged {
                        log_line(&format!(
                            "Warning: baselines path '{}' is not writable ({err}); continuing in-memory only",
                            path.display()
                        ));
                        self.write_error_logged = true;
                    }
                    return false;
                }
            }
        }
        match atomic_write_file(path, &json_bytes, 0o644) {
            Ok(()) => {
                self.last_flush_epoch = now_epoch;
                self.dirty = false;
                self.writable = true;
                true
            }
            Err(err) => {
                self.writable = false;
                if !self.write_error_logged {
                    log_line(&format!(
                        "Warning: unable to write baselines file '{}' ({err}); falling back to in-memory baseline tracking",
                        path.display()
                    ));
                    self.write_error_logged = true;
                }
                false
            }
        }
    }

    fn maybe_flush(&mut self, now_epoch: f64) {
        if !self.dirty || self.path.is_none() {
            return;
        }
        if self.last_flush_epoch == 0.0
            || (now_epoch - self.last_flush_epoch) >= BASELINE_FLUSH_INTERVAL_SECS
        {
            self.flush_to_disk(now_epoch);
        }
    }
}

/// Thread-safe handle to the 30-day rolling hardware baseline store (`baselines.json`).
#[derive(Debug, Clone)]
pub struct BaselineStore {
    inner: Arc<Mutex<BaselineInner>>,
}

impl Default for BaselineStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl BaselineStore {
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BaselineInner {
                path: None,
                hosts: BTreeMap::new(),
                last_flush_epoch: 0.0,
                dirty: false,
                writable: true,
                write_error_logged: false,
            })),
        }
    }

    pub fn open(path: Option<PathBuf>) -> Self {
        let mut hosts = BTreeMap::new();
        if let Some(ref p) = path {
            if p.is_file() {
                if let Ok(text) = fs::read_to_string(p) {
                    if let Ok(parsed) = serde_json::from_str::<BaselineFilePayload>(&text) {
                        hosts = parsed.hosts;
                        for rec in hosts.values_mut() {
                            rec.compact_days();
                        }
                    }
                }
            }
        }
        Self {
            inner: Arc::new(Mutex::new(BaselineInner {
                path,
                hosts,
                last_flush_epoch: 0.0,
                dirty: false,
                writable: true,
                write_error_logged: false,
            })),
        }
    }

    /// Resolve a sibling `baselines.json` next to a JSONL log file path for offline `--summarize-log`.
    pub fn open_sibling_for_log(log_path: &Path) -> Option<Self> {
        let dir = log_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let candidate = dir.join("baselines.json");
        if candidate.is_file() {
            Some(Self::open(Some(candidate)))
        } else {
            None
        }
    }

    pub fn update_path(&self, new_path: Option<PathBuf>) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.path != new_path {
                guard.path = new_path;
                guard.write_error_logged = false;
                guard.writable = true;
            }
        }
    }

    pub fn is_writable(&self) -> bool {
        self.inner.lock().map(|g| g.writable).unwrap_or(false)
    }

    pub fn day_count(&self, server_name: &str) -> usize {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.hosts.get(server_name).map(|r| r.days.len()))
            .unwrap_or(0)
    }

    /// Record a live host observation (zero extra IPMI calls), compact to 35 daily buckets,
    /// periodically flush atomically (at most once per 15 min), and return active baseline drift hints.
    #[allow(clippy::too_many_arguments)]
    pub fn record_sample(
        &self,
        server_name: &str,
        now_epoch: f64,
        static_fan_pct: Option<u8>,
        fans: &[FanReading],
        cpu_temp_c: Option<i32>,
        inlet_temp_c: Option<i32>,
        power_watts: Option<u32>,
    ) -> Vec<ThermalHealthHint> {
        let Some(today) = epoch_to_utc_date(now_epoch) else {
            return Vec::new();
        };
        let dkey = date_key(today);
        let duty_bucket = static_fan_pct
            .filter(|&p| (1..=100).contains(&p))
            .map(duty_bucket_for_pct);
        let healthy_fans: Vec<(String, u32)> = fans
            .iter()
            .filter(|f| !f.degraded && f.rpm > 0)
            .map(|f| (f.name.clone(), f.rpm))
            .collect();
        let watt_bucket = power_watts.filter(|&w| w > 0).map(watt_bucket_for_power);
        let thermal_rise_c = match (cpu_temp_c, inlet_temp_c) {
            (Some(cpu), Some(inlet)) => Some(cpu - inlet),
            _ => None,
        };

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard.hosts.entry(server_name.to_string()).or_default();

        let mut mutated_days = false;
        let day_entry = rec.days.entry(dkey).or_default();
        if let Some(duty) = duty_bucket {
            for (fname, rpm) in &healthy_fans {
                day_entry
                    .fan_rpm_by_duty
                    .entry(fname.clone())
                    .or_default()
                    .entry(duty)
                    .or_default()
                    .push(*rpm as i32);
                mutated_days = true;
            }
        }
        if let (Some(wb), Some(rise)) = (watt_bucket, thermal_rise_c) {
            day_entry
                .thermal_rise_by_watts
                .entry(wb)
                .or_default()
                .push(rise);
            mutated_days = true;
        }
        rec.compact_days();

        if duty_bucket.is_some() || (watt_bucket.is_some() && thermal_rise_c.is_some()) {
            rec.trailing.push_back(TrailingObservation {
                epoch: now_epoch,
                duty_bucket,
                fans: healthy_fans,
                watt_bucket,
                thermal_rise_c,
            });
            rec.prune_trailing(now_epoch);
        }

        let hints = rec.evaluate_drift_hints(now_epoch);
        if rec.active_drift_hints != hints {
            rec.active_drift_hints = hints.clone();
            mutated_days = true;
        }
        if mutated_days {
            guard.dirty = true;
        }
        guard.maybe_flush(now_epoch);
        hints
    }

    /// Evaluate current baseline drift hints for `server_name` without adding a new sample.
    pub fn evaluate_host(&self, server_name: &str, now_epoch: f64) -> Vec<ThermalHealthHint> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .hosts
            .get(server_name)
            .map(|r| {
                let live = r.evaluate_drift_hints(now_epoch);
                if live.is_empty() && r.trailing.is_empty() {
                    r.active_drift_hints.clone()
                } else {
                    live
                }
            })
            .unwrap_or_default()
    }

    /// Evaluate baseline drift hints for all tracked hosts (used by `--summarize-log`).
    pub fn evaluate_all(&self, now_epoch: f64) -> HashMap<String, Vec<ThermalHealthHint>> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = HashMap::new();
        for (name, rec) in &guard.hosts {
            let live = rec.evaluate_drift_hints(now_epoch);
            let hints = if live.is_empty() && rec.trailing.is_empty() {
                rec.active_drift_hints.clone()
            } else {
                live
            };
            if !hints.is_empty() {
                out.insert(name.clone(), hints);
            }
        }
        out
    }

    /// Clear all stored daily buckets and trailing observations for `server_name` (e.g. after
    /// replacing a fan or cleaning dust filters) and flush atomically to disk.
    pub fn reset_host(&self, server_name: &str, now_epoch: f64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let existed = guard.hosts.remove(server_name).is_some();
        guard.dirty = true;
        guard.flush_to_disk(now_epoch);
        existed
    }

    /// Force an immediate atomic flush to disk (used on graceful shutdown and in tests).
    pub fn flush_now(&self, now_epoch: f64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.dirty && guard.path.as_ref().is_some_and(|p| p.is_file()) {
            return true;
        }
        guard.flush_to_disk(now_epoch)
    }

    /// Seed a historical day bucket directly (useful for deterministic unit tests and offline tools).
    pub fn seed_day_bucket(&self, server_name: &str, date_ymd: &str, bucket: DailyHostBucket) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard.hosts.entry(server_name.to_string()).or_default();
        rec.days.insert(date_ymd.to_string(), bucket);
        rec.compact_days();
        guard.dirty = true;
    }
}
