//! Time-of-day quiet-hours schedules and TTL-bounded temporary fan profile overrides.
//!
//! Safety invariants:
//! - Thermal emergency thresholds and failed-fan guards ALWAYS override quiet schedules and
//!   temporary profile overrides.
//! - Temporary overrides expire automatically after their TTL (`override_ttl_minutes`) so a host
//!   can never be left permanently pinned in a manual or quiet state.

use crate::config::BmcVendor;
use jiff::civil::Weekday;
use jiff::ZonedDateTime;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// One time-of-day schedule window (e.g. `22:00`–`07:00` quiet night mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRule {
    pub name: String,
    /// Allowed days as `0 = Mon .. 6 = Sun`. Empty means every day.
    pub days: Vec<u8>,
    /// Start minute from midnight (`0..1440`).
    pub start_minute: u16,
    /// End minute from midnight (`0..1440`). May be `< start_minute` for overnight windows.
    pub end_minute: u16,
    /// Signed fan percentage offset applied during this schedule (e.g. `-4` or `+10`).
    pub fan_offset_pct: i8,
    /// Optional minimum floor percentage during this schedule (`1..=100`).
    pub min_fan_pct: Option<u8>,
    /// Optional maximum cap percentage during this schedule (`1..=100`; bypassed on emergency).
    pub max_fan_pct: Option<u8>,
}

/// Parse `"HH:MM"` (24-hour) into minutes since midnight (`0..1440`).
pub fn parse_hhmm(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    let Some((h_str, m_str)) = trimmed.split_once(':') else {
        return Err(format!("time must be 'HH:MM', got '{trimmed}'"));
    };
    let h: u16 = h_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid hour in '{trimmed}'"))?;
    let m: u16 = m_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid minute in '{trimmed}'"))?;
    if h >= 24 || m >= 60 {
        return Err(format!("time out of range (00:00..23:59), got '{trimmed}'"));
    }
    Ok(h * 60 + m)
}

/// Parse a weekday token (`mon`..`sun`, `monday`..`sunday`) into `0..=6` (`Mon=0`, `Sun=6`).
pub fn parse_weekday(raw: &str) -> Result<u8, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mon" | "monday" => Ok(0),
        "tue" | "tues" | "tuesday" => Ok(1),
        "wed" | "wednesday" => Ok(2),
        "thu" | "thur" | "thurs" | "thursday" => Ok(3),
        "fri" | "friday" => Ok(4),
        "sat" | "saturday" => Ok(5),
        "sun" | "sunday" => Ok(6),
        other => Err(format!("invalid weekday '{other}' (expected mon..sun)")),
    }
}

/// Current local `(weekday_0_mon, minute_of_day)` using system timezone (`TZ` / `tzdata`).
pub fn current_local_day_minute() -> (u8, u16) {
    let now = ZonedDateTime::now();
    let day = match now.weekday() {
        Weekday::Monday => 0,
        Weekday::Tuesday => 1,
        Weekday::Wednesday => 2,
        Weekday::Thursday => 3,
        Weekday::Friday => 4,
        Weekday::Saturday => 5,
        Weekday::Sunday => 6,
    };
    let minute = u16::from(now.hour() as u8) * 60 + u16::from(now.minute() as u8);
    (day, minute)
}

impl ScheduleRule {
    /// Return `true` if this schedule rule is active at `(day_0_mon, minute_of_day)`.
    pub fn matches_time(&self, day_0_mon: u8, minute_of_day: u16) -> bool {
        let day_allowed = |d: u8| self.days.is_empty() || self.days.contains(&d);
        if self.start_minute == self.end_minute {
            // 24-hour window on matching days.
            return day_allowed(day_0_mon);
        }
        if self.start_minute < self.end_minute {
            day_allowed(day_0_mon)
                && minute_of_day >= self.start_minute
                && minute_of_day < self.end_minute
        } else {
            // Overnight wrap (e.g. 22:00..07:00):
            // - After start on a matching day, OR
            // - Before end when yesterday matched.
            let prev_day = (day_0_mon + 6) % 7;
            (day_allowed(day_0_mon) && minute_of_day >= self.start_minute)
                || (day_allowed(prev_day) && minute_of_day < self.end_minute)
        }
    }

    /// Apply this schedule's offset/min/max bounds to a base duty percentage, respecting `floor_pct`.
    pub fn apply_to_fan_pct(&self, base_pct: u8, floor_pct: u8) -> u8 {
        let shifted = (i32::from(base_pct) + i32::from(self.fan_offset_pct)).clamp(1, 100) as u8;
        let min_bound = self.min_fan_pct.unwrap_or(floor_pct).max(1);
        let max_bound = self.max_fan_pct.unwrap_or(100).max(min_bound);
        shifted.clamp(min_bound, max_bound)
    }
}

/// Find the first matching schedule rule at `(day_0_mon, minute_of_day)`.
pub fn active_schedule_at(
    schedules: &[ScheduleRule],
    day_0_mon: u8,
    minute_of_day: u16,
) -> Option<&ScheduleRule> {
    schedules
        .iter()
        .find(|rule| rule.matches_time(day_0_mon, minute_of_day))
}

/// Supported temporary profile / override modes (from HA MQTT `select` or authenticated Web API).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OverrideMode {
    Normal,
    Quiet,
    Turbo,
    DellAuto,
    FixedPct(u8),
}

impl OverrideMode {
    pub fn as_label(&self) -> String {
        self.as_label_for_vendor(BmcVendor::Dell)
    }

    pub fn as_label_for_vendor(&self, vendor: BmcVendor) -> String {
        match self {
            OverrideMode::Normal => "Normal".to_string(),
            OverrideMode::Quiet => "Quiet".to_string(),
            OverrideMode::Turbo => "Turbo".to_string(),
            OverrideMode::DellAuto => match vendor {
                BmcVendor::Supermicro | BmcVendor::Generic => "BMC Auto".to_string(),
                BmcVendor::Dell => "Dell Auto".to_string(),
            },
            OverrideMode::FixedPct(p) => format!("Fixed {p}%"),
        }
    }

    pub fn parse_profile(raw: &str) -> Result<Self, String> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "normal" | "auto" | "curve" | "default" => Ok(OverrideMode::Normal),
            "quiet" | "silent" => Ok(OverrideMode::Quiet),
            "turbo" | "boost" | "performance" => Ok(OverrideMode::Turbo),
            "dell auto" | "dell-auto" | "dell_auto" | "dell-dynamic" | "bmc auto" | "bmc-auto"
            | "bmc_auto" => Ok(OverrideMode::DellAuto),
            _ => {
                if let Some(pct_str) = norm
                    .strip_prefix("fixed:")
                    .or_else(|| norm.strip_prefix("fixed "))
                {
                    let cleaned = pct_str.trim().trim_end_matches('%');
                    let pct: u8 = cleaned
                        .parse()
                        .map_err(|_| format!("invalid fixed fan % '{raw}'"))?;
                    if !(1..=100).contains(&pct) {
                        return Err(format!("fixed fan % must be 1..100, got {pct}"));
                    }
                    return Ok(OverrideMode::FixedPct(pct));
                }
                Err(format!(
                    "unknown override profile '{raw}' (expected Normal, Quiet, Turbo, Dell Auto, or fixed:<1..100>)"
                ))
            }
        }
    }
}

/// Active temporary override entry for a single server.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostOverride {
    pub mode: OverrideMode,
    pub expires_at_epoch: f64,
    pub source: String,
}

impl HostOverride {
    pub fn is_active(&self, now_epoch: f64) -> bool {
        self.mode != OverrideMode::Normal && now_epoch < self.expires_at_epoch
    }

    pub fn remaining_seconds(&self, now_epoch: f64) -> u64 {
        (self.expires_at_epoch - now_epoch).max(0.0).round() as u64
    }
}

/// Thread-safe shared override map updated by HA MQTT control or authenticated Web API
/// and read by per-host control workers.
#[derive(Debug, Clone, Default)]
pub struct OverrideStore {
    inner: Arc<RwLock<HashMap<String, HostOverride>>>,
}

impl OverrideStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(
        &self,
        server_name: &str,
        mode: OverrideMode,
        ttl_seconds: u64,
        now_epoch: f64,
        source: impl Into<String>,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if mode == OverrideMode::Normal {
            guard.remove(server_name);
        } else {
            guard.insert(
                server_name.to_string(),
                HostOverride {
                    mode,
                    expires_at_epoch: now_epoch + ttl_seconds.max(60) as f64,
                    source: source.into(),
                },
            );
        }
    }

    pub fn clear(&self, server_name: &str) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(server_name);
    }

    /// Return the currently active (non-expired) override for `server_name`, pruning expired entries.
    pub fn get_active(&self, server_name: &str, now_epoch: f64) -> Option<HostOverride> {
        let read_hit = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            guard.get(server_name).cloned()
        };
        match read_hit {
            Some(ov) if ov.is_active(now_epoch) => Some(ov),
            Some(_) => {
                let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
                if guard
                    .get(server_name)
                    .is_some_and(|ov| !ov.is_active(now_epoch))
                {
                    guard.remove(server_name);
                }
                None
            }
            None => None,
        }
    }
}

/// Apply an active non-emergency override mode to a base fan percentage.
/// Returns `(adjusted_fan_pct, use_dell_dynamic)`.
pub fn apply_override_to_fan_pct(
    mode: OverrideMode,
    base_fan_pct: u8,
    floor_pct: u8,
    top_pct: u8,
) -> (u8, bool) {
    match mode {
        OverrideMode::Normal => (base_fan_pct, false),
        OverrideMode::Quiet => (
            base_fan_pct
                .saturating_sub(5)
                .max(floor_pct)
                .min(floor_pct.saturating_add(15).min(45)),
            false,
        ),
        OverrideMode::Turbo => (base_fan_pct.saturating_add(15).max(top_pct).min(100), false),
        OverrideMode::DellAuto => (base_fan_pct, true),
        OverrideMode::FixedPct(p) => (p.clamp(1, 100), false),
    }
}
