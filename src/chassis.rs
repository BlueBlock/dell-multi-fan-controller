//! Optional chassis hardware health, dual-PSU redundancy, BMC/BIOS firmware inventory,
//! and IPMI System Event Log (SEL) critical-fault watcher.
//!
//! Design invariants:
//! - Opt-in per server (`poll_chassis_health` and `poll_sel_events` both default to `false`):
//!   zero extra IPMI/Redfish calls unless explicitly enabled.
//! - Decoupled slow cadence (`chassis_health_interval_seconds`, default `300`, min `60`) so
//!   slow `ipmitool sel elist` or Redfish log queries NEVER stall the 15-30s fan control loop.
//! - Startup SEL baseline seeding: the first SEL poll records the highest existing record ID
//!   without emitting historical alert storms; only genuinely NEW critical faults trigger
//!   alerts and timeline events.
//! - Privacy-safe scrubbing: SEL text is scrubbed of IPs, hostnames/FQDNs, MACs, and
//!   configured credentials before exposure in `/api/status`, timelines, or webhooks.

use crate::config::{IpmiInterface, ServerConfig};
use crate::ipmi::{is_degraded_sdr_status, parse_sdr_columns_with_status, IpmiRunner};
use crate::probe::scrub_text;
use crate::redfish::{extract_first_member_odata_id, RedfishRunner};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_CHASSIS_HEALTH_INTERVAL_SECONDS: u64 = 300;
pub const MIN_CHASSIS_HEALTH_INTERVAL_SECONDS: u64 = 60;
pub const MAX_RECENT_SEL_ALERTS: usize = 20;

/// Single chassis power supply unit reading from IPMI SDR or Redfish `PowerSupplies`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PsuReading {
    pub name: String,
    /// Normalized status: `"ok"`, `"ac_lost"`, `"failed"`, `"degraded"`, `"absent"`, or `"unknown"`.
    pub status: String,
    pub ok: bool,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Dual/multi-PSU redundancy summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PsuRedundancy {
    /// `"full"` | `"degraded"` | `"lost"` | `"not_redundant"` | `"unknown"`
    pub status: String,
    pub ok: bool,
    pub ok_count: usize,
    pub total_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Sanitized critical/degraded hardware fault extracted from IPMI SEL or Redfish SEL log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelAlert {
    pub record_id: u32,
    pub timestamp: String,
    pub sensor: String,
    /// `"ecc_memory"` | `"psu"` | `"drive"` | `"voltage"` | `"intrusion"` | `"thermal"` | `"hardware"`
    pub category: String,
    /// `"crit"` | `"warn"`
    pub severity: String,
    pub message: String,
}

/// Raw parsed SEL line before watermark filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSelEntry {
    pub record_id: u32,
    pub timestamp: String,
    pub sensor: String,
    pub asserted: bool,
    pub alert: Option<SelAlert>,
}

/// Screenshot-safe, sanitized chassis hardware health snapshot exposed in `GET /api/status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ChassisHealthSnapshot {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub psus: Vec<PsuReading>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psu_redundancy: Option<PsuRedundancy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psu_healthy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bmc_firmware: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bios_version: Option<String>,
    #[serde(default)]
    pub recent_sel_alerts: Vec<SelAlert>,
    #[serde(default)]
    pub sel_critical_total: u64,
    #[serde(default)]
    pub last_polled_epoch: f64,
}

impl ChassisHealthSnapshot {
    /// True when PSU health/redundancy is faulted or any new critical SEL alerts are active.
    pub fn has_active_fault(&self) -> bool {
        self.psu_healthy == Some(false)
            || self.psu_redundancy.as_ref().is_some_and(|r| !r.ok)
            || self.psus.iter().any(|p| p.present && !p.ok)
            || !self.recent_sel_alerts.is_empty()
    }

    /// Compact single-line chip summary (e.g. `"PSU 2/2 OK · iDRAC 2.86.86"`).
    pub fn summary_chip(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref red) = self.psu_redundancy {
            if red.ok {
                parts.push(format!("PSU {}/{} OK", red.ok_count, red.total_count));
            } else {
                parts.push(format!(
                    "PSU {}/{} {}",
                    red.ok_count,
                    red.total_count,
                    red.status.to_ascii_uppercase()
                ));
            }
        } else if !self.psus.is_empty() {
            let ok_n = self.psus.iter().filter(|p| p.present && p.ok).count();
            let tot_n = self
                .psus
                .iter()
                .filter(|p| p.present)
                .count()
                .max(self.psus.len());
            if self.psu_healthy == Some(false) {
                parts.push(format!("PSU {ok_n}/{tot_n} FAULT"));
            } else {
                parts.push(format!("PSU {ok_n}/{tot_n} OK"));
            }
        }
        if let Some(ref fw) = self.bmc_firmware {
            if !fw.trim().is_empty() {
                parts.push(fw.clone());
            }
        }
        if !self.recent_sel_alerts.is_empty() {
            parts.push(format!("SEL {} alert(s)", self.recent_sel_alerts.len()));
        }
        if parts.is_empty() {
            "Hardware Health".to_string()
        } else {
            parts.join(" · ")
        }
    }
}

/// Edge-triggered chassis health notifications emitted to webhooks & fleet timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChassisHealthEvent {
    PsuFault { detail: String },
    PsuRecovered { detail: String },
    SelCritical(SelAlert),
}

/// Per-server slow-cadence chassis health & SEL watermark state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ChassisPollState {
    pub last_poll_epoch: f64,
    pub sel_seeded: bool,
    pub last_sel_record_id: Option<u32>,
    pub psu_fault_active: bool,
    pub sel_critical_total: u64,
    pub recent_sel_alerts: Vec<SelAlert>,
    pub last_snapshot: Option<ChassisHealthSnapshot>,
}

/// Scrub sensitive IPs, MACs, FQDNs/hostnames, and configured secrets from SEL text.
pub fn scrub_sel_text(raw: &str, sensitive_literals: &[String]) -> String {
    let base = scrub_text(raw, sensitive_literals);
    let mut out = String::with_capacity(base.len());
    let mut first = true;
    for token in base.split_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        let trimmed = token.trim_matches(|c: char| {
            matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'' | ':')
        });
        if is_fqdn_or_hostname_like(trimmed) {
            let prefix_len = token.find(trimmed).unwrap_or(0);
            let prefix = &token[..prefix_len];
            let suffix = &token[prefix_len + trimmed.len()..];
            out.push_str(prefix);
            out.push_str("[REDACTED-HOST]");
            out.push_str(suffix);
        } else {
            out.push_str(token);
        }
    }
    out
}

fn is_fqdn_or_hostname_like(tok: &str) -> bool {
    if tok.len() < 4 || !tok.contains('.') {
        return false;
    }
    // Preserve numeric version strings (`2.86.86`), voltages (`3.3V`, `12.0V`), and entity IDs (`10.1`).
    let labels: Vec<&str> = tok.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some(&last) = labels.last() else {
        return false;
    };
    if last.len() < 2 || !last.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    // Avoid scrubbing common units or abbreviations like `3.3v` (already rejected above since `3v` has digit)
    // or firmware labels like `v2.86` (last label is numeric).
    let lower_tld = last.to_ascii_lowercase();
    let known_host_tld = matches!(
        lower_tld.as_str(),
        "local"
            | "lan"
            | "home"
            | "internal"
            | "corp"
            | "intra"
            | "priv"
            | "arpa"
            | "localdomain"
            | "com"
            | "net"
            | "org"
            | "io"
            | "dev"
            | "top"
            | "cloud"
            | "tech"
            | "edu"
            | "gov"
            | "mil"
            | "biz"
            | "info"
            | "xyz"
            | "app"
            | "ai"
            | "co"
            | "us"
            | "uk"
            | "de"
            | "ca"
            | "eu"
    );
    if !known_host_tld && labels.len() < 3 {
        return false;
    }
    labels.iter().all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
    }) && labels[0].chars().any(|c| c.is_ascii_alphabetic())
}

/// Parse `ipmitool sdr type "Power Supply"` output into individual PSU readings and redundancy.
pub fn parse_psu_sdr(sdr_output: &str) -> (Vec<PsuReading>, Option<PsuRedundancy>) {
    let mut psus: Vec<PsuReading> = Vec::new();
    let mut explicit_redundancy: Option<PsuRedundancy> = None;

    for line in sdr_output.lines() {
        let Some((name, status, _entity, reading)) = parse_sdr_columns_with_status(line) else {
            continue;
        };
        let lower_name = name.to_ascii_lowercase();
        let lower_reading = reading.to_ascii_lowercase();
        let lower_status = status.to_ascii_lowercase();
        let status_degraded = is_degraded_sdr_status(status);

        if lower_name.contains("redund") {
            let red_lost = lower_reading.contains("redundancy lost")
                || lower_reading.contains("non-redundant")
                || lower_reading.contains("insufficient")
                || status_degraded;
            let red_degraded = lower_reading.contains("degraded") || lower_reading.contains("lost");
            let full = lower_reading.contains("fully redundant") && !red_lost;
            let (r_status, ok) = if red_lost {
                ("lost".to_string(), false)
            } else if red_degraded {
                ("degraded".to_string(), false)
            } else if full {
                ("full".to_string(), true)
            } else if lower_status == "ns" || lower_reading.contains("no reading") {
                ("unknown".to_string(), true)
            } else {
                ("full".to_string(), true)
            };
            explicit_redundancy = Some(PsuRedundancy {
                status: r_status,
                ok,
                ok_count: 0,
                total_count: 0,
                detail: Some(reading.to_string()),
            });
            continue;
        }

        // Skip power/wattage/current rows if a BMC mixes them in, unless they are PSU status rows.
        if (lower_reading.contains("watts") || lower_reading.contains("amps"))
            && !lower_name.contains("ps")
            && !lower_name.contains("psu")
        {
            continue;
        }

        let is_psu_row = lower_name.contains("ps")
            || lower_name.contains("psu")
            || lower_name.contains("power supply")
            || lower_reading.contains("presence detected")
            || lower_reading.contains("power supply");
        if !is_psu_row {
            continue;
        }

        let absent = lower_status == "ns"
            || lower_reading.contains("no reading")
            || lower_reading.contains("absent")
            || lower_reading.contains("not present")
            || lower_reading.contains("disabled");
        let ac_lost = lower_reading.contains("ac lost")
            || lower_reading.contains("input lost")
            || lower_reading.contains("out-of-range")
            || lower_reading.contains("out of range");
        let failed = lower_reading.contains("failure")
            || lower_reading.contains("fail")
            || lower_reading.contains("config error")
            || lower_reading.contains("fault");
        let degraded = status_degraded || lower_reading.contains("predictive");

        let (norm_status, ok, present) = if ac_lost {
            ("ac_lost".to_string(), false, true)
        } else if failed {
            ("failed".to_string(), false, true)
        } else if degraded {
            ("degraded".to_string(), false, true)
        } else if absent {
            ("absent".to_string(), true, false)
        } else {
            ("ok".to_string(), true, true)
        };

        let watts = extract_watts_from_text(reading);

        psus.push(PsuReading {
            name: name.to_string(),
            status: norm_status,
            ok,
            present,
            watts,
            detail: Some(reading.to_string()),
        });
    }

    let redundancy = finalize_psu_redundancy(&psus, explicit_redundancy);
    (psus, redundancy)
}

fn extract_watts_from_text(text: &str) -> Option<u32> {
    let lower = text.to_ascii_lowercase();
    if !lower.contains("watt") {
        return None;
    }
    for tok in text.split_whitespace() {
        let digits: String = tok.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            if let Ok(w) = digits.parse::<u32>() {
                return Some(w);
            }
        }
    }
    None
}

fn finalize_psu_redundancy(
    psus: &[PsuReading],
    explicit: Option<PsuRedundancy>,
) -> Option<PsuRedundancy> {
    let present_psus: Vec<&PsuReading> = psus.iter().filter(|p| p.present).collect();
    let total_count = if !present_psus.is_empty() {
        present_psus.len()
    } else {
        psus.len()
    };
    let ok_count = present_psus.iter().filter(|p| p.ok).count();
    let any_failed = present_psus.iter().any(|p| !p.ok);

    if let Some(mut red) = explicit {
        red.ok_count = ok_count;
        red.total_count = total_count;
        if any_failed {
            red.ok = false;
            if red.status == "full" || red.status == "unknown" {
                red.status = if ok_count == 0 {
                    "lost".to_string()
                } else {
                    "degraded".to_string()
                };
            }
        }
        return Some(red);
    }

    if total_count == 0 {
        return None;
    }

    if any_failed {
        let status = if total_count >= 2 && ok_count >= 1 {
            "lost"
        } else {
            "degraded"
        };
        return Some(PsuRedundancy {
            status: status.to_string(),
            ok: false,
            ok_count,
            total_count,
            detail: Some(format!("{ok_count}/{total_count} PSU(s) healthy")),
        });
    }

    let status = if total_count >= 2 {
        "full"
    } else {
        "not_redundant"
    };
    Some(PsuRedundancy {
        status: status.to_string(),
        ok: true,
        ok_count,
        total_count,
        detail: Some(if total_count >= 2 {
            format!("Fully redundant ({ok_count}/{total_count})")
        } else {
            "Single PSU healthy".to_string()
        }),
    })
}

/// Parse `ipmitool mc info` output into a concise BMC firmware inventory label
/// (e.g. `"iDRAC 2.86"` or `"BMC 1.73"`).
pub fn parse_mc_info_firmware(mc_output: &str) -> Option<String> {
    let mut fw_rev: Option<String> = None;
    let mut mfg_name: Option<String> = None;
    let mut prod_name: Option<String> = None;

    for line in mc_output.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if key == "firmware revision" {
            fw_rev = Some(val.to_string());
        } else if key == "manufacturer name" {
            mfg_name = Some(val.to_string());
        } else if key == "product name" && !val.to_ascii_lowercase().starts_with("unknown") {
            prod_name = Some(val.to_string());
        }
    }

    let rev = fw_rev?;
    let mfg_lower = mfg_name.as_deref().unwrap_or("").to_ascii_lowercase();
    let prod_lower = prod_name.as_deref().unwrap_or("").to_ascii_lowercase();

    if mfg_lower.contains("dell") || prod_lower.contains("idrac") {
        Some(format!("iDRAC {rev}"))
    } else if mfg_lower.contains("supermicro")
        || mfg_lower.contains("super micro")
        || prod_lower.contains("supermicro")
    {
        Some(format!("Supermicro BMC {rev}"))
    } else if mfg_lower.contains("hewlett")
        || mfg_lower.contains("hpe")
        || prod_lower.contains("ilo")
    {
        Some(format!("iLO {rev}"))
    } else {
        Some(format!("BMC {rev}"))
    }
}

/// Classify a SEL sensor + event description into `(category, severity)` if it represents a
/// critical or degraded hardware fault; returns `None` for benign informational SEL entries.
pub fn classify_sel_fault(sensor: &str, description: &str) -> Option<(&'static str, &'static str)> {
    let combined = format!(
        "{} {}",
        sensor.to_ascii_lowercase(),
        description.to_ascii_lowercase()
    );

    // Ignore benign / informational / recovery chatter.
    if combined.contains("log area reset")
        || combined.contains("system boot")
        || combined.contains("oem system boot")
        || combined.contains("acpi power state")
        || combined.contains("fully redundant")
        || combined.contains("configuration error cleared")
        || (combined.contains("presence detected")
            && !combined.contains("lost")
            && !combined.contains("fail")
            && !combined.contains("fault")
            && !combined.contains("error")
            && !combined.contains("critical"))
    {
        return None;
    }

    // 1. ECC / Memory errors
    if (combined.contains("ecc") || combined.contains("memory") || combined.contains("dimm"))
        && (combined.contains("uncorrectable")
            || combined.contains("correctable")
            || combined.contains("limit reached")
            || combined.contains("fault")
            || combined.contains("fail")
            || combined.contains("error")
            || combined.contains("parity")
            || combined.contains("critical"))
    {
        let sev = if combined.contains("uncorrectable")
            || combined.contains("critical")
            || combined.contains("fail")
        {
            "crit"
        } else {
            "warn"
        };
        return Some(("ecc_memory", sev));
    }

    // 2. Power Supply / Redundancy faults
    if (combined.contains("power supply")
        || combined.contains("psu")
        || combined.contains("ps1")
        || combined.contains("ps2")
        || combined.contains("power unit"))
        && (combined.contains("ac lost")
            || combined.contains("input lost")
            || combined.contains("redundancy lost")
            || combined.contains("redundancy degraded")
            || combined.contains("non-redundant")
            || combined.contains("failure")
            || combined.contains("failed")
            || combined.contains("fault")
            || combined.contains("predictive")
            || combined.contains("critical")
            || combined.contains("config error"))
    {
        let sev = if combined.contains("predictive") || combined.contains("degraded") {
            "warn"
        } else {
            "crit"
        };
        return Some(("psu", sev));
    }

    // 3. Drive / Storage faults
    if (combined.contains("drive")
        || combined.contains("hdd")
        || combined.contains("ssd")
        || combined.contains("nvme")
        || combined.contains("bay")
        || combined.contains("storage")
        || combined.contains("disk"))
        && (combined.contains("fault")
            || combined.contains("fail")
            || combined.contains("predictive")
            || combined.contains("critical")
            || combined.contains("error"))
    {
        let sev = if combined.contains("predictive") {
            "warn"
        } else {
            "crit"
        };
        return Some(("drive", sev));
    }

    // 4. Chassis Intrusion
    if combined.contains("intrusion") || combined.contains("chassis open") {
        return Some(("intrusion", "warn"));
    }

    // 5. Voltage critical/fault
    if (combined.contains("voltage")
        || combined.contains("vcore")
        || combined.contains("vdimm")
        || combined.contains("pgood")
        || combined.contains("vbat")
        || combined.contains("3.3v")
        || combined.contains("5v")
        || combined.contains("12v"))
        && (combined.contains("critical")
            || combined.contains("non-recoverable")
            || combined.contains("lower")
            || combined.contains("upper")
            || combined.contains("fault")
            || combined.contains("fail")
            || combined.contains("out of range"))
    {
        return Some(("voltage", "crit"));
    }

    // 6. Generic critical / non-recoverable / PCIe fatal hardware faults
    if combined.contains("non-recoverable")
        || combined.contains("fatal")
        || combined.contains("upper critical")
        || combined.contains("lower critical")
        || combined.contains("predictive failure")
        || combined.contains("bus uncorrectable")
        || combined.contains("pcie") && combined.contains("error")
    {
        let cat = if combined.contains("temp") || combined.contains("thermal") {
            "thermal"
        } else {
            "hardware"
        };
        return Some((cat, "crit"));
    }

    None
}

/// Parse `ipmitool sel elist` output into watermark-ordered SEL entries with scrubbed fault alerts.
pub fn parse_sel_elist(sel_output: &str, sensitive_literals: &[String]) -> Vec<ParsedSelEntry> {
    let mut entries = Vec::new();
    for line in sel_output.lines() {
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() < 5 {
            continue;
        }
        let id_str = cols[0].trim_start_matches("0x").trim_start_matches("0X");
        let Ok(record_id) = u32::from_str_radix(id_str, 16) else {
            continue;
        };
        let timestamp = if cols[1].is_empty() && cols[2].is_empty() {
            String::new()
        } else if cols[2].is_empty() {
            cols[1].to_string()
        } else {
            format!("{} {}", cols[1], cols[2])
        };
        let raw_sensor = cols[3];
        let raw_desc = cols[4];
        let direction = cols.get(5).copied().unwrap_or("Asserted");
        let asserted = !direction.to_ascii_lowercase().contains("deassert");

        let scrubbed_sensor = scrub_sel_text(raw_sensor, sensitive_literals);
        let scrubbed_desc = scrub_sel_text(raw_desc, sensitive_literals);

        let alert = if asserted {
            classify_sel_fault(&scrubbed_sensor, &scrubbed_desc).map(|(cat, sev)| SelAlert {
                record_id,
                timestamp: timestamp.clone(),
                sensor: scrubbed_sensor.clone(),
                category: cat.to_string(),
                severity: sev.to_string(),
                message: if scrubbed_sensor.is_empty() {
                    scrubbed_desc.clone()
                } else {
                    format!("{scrubbed_sensor}: {scrubbed_desc}")
                },
            })
        } else {
            None
        };

        entries.push(ParsedSelEntry {
            record_id,
            timestamp,
            sensor: scrubbed_sensor,
            asserted,
            alert,
        });
    }
    entries
}

/// Parse Redfish `/Power` JSON `PowerSupplies` and `Redundancy` arrays.
pub fn parse_redfish_power_supplies_json(val: &Value) -> (Vec<PsuReading>, Option<PsuRedundancy>) {
    let mut psus = Vec::new();
    if let Some(arr) = val.get("PowerSupplies").and_then(Value::as_array) {
        for (idx, item) in arr.iter().enumerate() {
            let name = item
                .get("Name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("PSU {}", idx + 1));
            let state = item
                .get("Status")
                .and_then(|s| s.get("State"))
                .and_then(Value::as_str)
                .unwrap_or("Enabled");
            let health = item
                .get("Status")
                .and_then(|s| s.get("Health"))
                .and_then(Value::as_str)
                .unwrap_or("OK");

            let state_lower = state.trim().to_ascii_lowercase();
            let health_lower = health.trim().to_ascii_lowercase();
            let present = state_lower != "absent";

            let (norm_status, ok) = if !present {
                ("absent".to_string(), true)
            } else if health_lower == "critical" {
                ("failed".to_string(), false)
            } else if health_lower == "warning" {
                ("degraded".to_string(), false)
            } else if state_lower == "unavailableoffline" || state_lower == "disabled" {
                ("ac_lost".to_string(), false)
            } else {
                ("ok".to_string(), true)
            };

            let watts = item
                .get("LastPowerOutputWatts")
                .or_else(|| item.get("PowerOutputWatts"))
                .or_else(|| item.get("PowerInputWatts"))
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| v.round() as u32);

            let detail = Some(format!("State={state}, Health={health}"));
            psus.push(PsuReading {
                name,
                status: norm_status,
                ok,
                present,
                watts,
                detail,
            });
        }
    }

    let mut explicit_redundancy = None;
    if let Some(item) = val
        .get("Redundancy")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    {
        let health = item
            .get("Status")
            .and_then(|s| s.get("Health"))
            .and_then(Value::as_str)
            .unwrap_or("OK");
        let state = item
            .get("Status")
            .and_then(|s| s.get("State"))
            .and_then(Value::as_str)
            .unwrap_or("Enabled");
        let mode = item
            .get("Mode")
            .and_then(Value::as_str)
            .unwrap_or("Failover");
        let health_lower = health.trim().to_ascii_lowercase();
        let state_lower = state.trim().to_ascii_lowercase();
        let (r_status, ok) = if health_lower == "critical" || state_lower == "disabled" {
            ("lost".to_string(), false)
        } else if health_lower == "warning" {
            ("degraded".to_string(), false)
        } else {
            ("full".to_string(), true)
        };
        explicit_redundancy = Some(PsuRedundancy {
            status: r_status,
            ok,
            ok_count: 0,
            total_count: 0,
            detail: Some(format!("{mode} ({health})")),
        });
    }

    let redundancy = finalize_psu_redundancy(&psus, explicit_redundancy);
    (psus, redundancy)
}

/// Parse Redfish `/Managers/<id>` JSON for BMC firmware revision.
pub fn parse_redfish_manager_firmware_json(val: &Value) -> Option<String> {
    let fw = val
        .get("FirmwareVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let model = val
        .get("Model")
        .or_else(|| val.get("Name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let lower = model.to_ascii_lowercase();
    if lower.contains("idrac")
        || val
            .get("Id")
            .and_then(Value::as_str)
            .is_some_and(|s| s.to_ascii_lowercase().contains("idrac"))
    {
        Some(format!("iDRAC {fw}"))
    } else if lower.contains("ilo") {
        Some(format!("iLO {fw}"))
    } else if lower.contains("supermicro") {
        Some(format!("Supermicro BMC {fw}"))
    } else {
        Some(format!("BMC {fw}"))
    }
}

/// Parse Redfish `/Systems/<id>` JSON for BIOS version.
pub fn parse_redfish_system_bios_json(val: &Value) -> Option<String> {
    val.get("BiosVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parse Redfish `/Managers/<id>/LogServices/Sel/Entries` JSON into watermark-ordered SEL entries.
pub fn parse_redfish_sel_entries_json(
    val: &Value,
    sensitive_literals: &[String],
) -> Vec<ParsedSelEntry> {
    let Some(members) = val.get("Members").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut entries = Vec::with_capacity(members.len());
    for (idx, item) in members.iter().enumerate() {
        let raw_id = item
            .get("Id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let record_id = parse_redfish_entry_id(raw_id).unwrap_or((idx + 1) as u32);
        let timestamp = item
            .get("Created")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let raw_sensor = item
            .get("SensorType")
            .and_then(Value::as_str)
            .or_else(|| item.get("Name").and_then(Value::as_str))
            .unwrap_or("SEL");
        let raw_msg = item
            .get("Message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let rf_sev = item
            .get("Severity")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        let scrubbed_sensor = scrub_sel_text(raw_sensor, sensitive_literals);
        let scrubbed_msg = scrub_sel_text(raw_msg, sensitive_literals);

        let classified = classify_sel_fault(&scrubbed_sensor, &scrubbed_msg).or_else(|| {
            if rf_sev == "critical" {
                Some(("hardware", "crit"))
            } else {
                None
            }
        });

        let alert = classified.map(|(cat, sev)| {
            let eff_sev = if rf_sev == "critical" { "crit" } else { sev };
            SelAlert {
                record_id,
                timestamp: timestamp.clone(),
                sensor: scrubbed_sensor.clone(),
                category: cat.to_string(),
                severity: eff_sev.to_string(),
                message: if scrubbed_msg.is_empty() {
                    scrubbed_sensor.clone()
                } else {
                    scrubbed_msg.clone()
                },
            }
        });

        entries.push(ParsedSelEntry {
            record_id,
            timestamp,
            sensor: scrubbed_sensor,
            asserted: true,
            alert,
        });
    }
    entries
}

fn parse_redfish_entry_id(raw: &str) -> Option<u32> {
    if let Ok(n) = raw.parse::<u32>() {
        return Some(n);
    }
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if !digits.is_empty() {
        if let Ok(n) = digits.parse::<u32>() {
            return Some(n);
        }
    }
    let hex_part = raw.trim_start_matches("0x").trim_start_matches("0X");
    u32::from_str_radix(hex_part, 16).ok()
}

fn sensitive_literals_for_server(server: &ServerConfig) -> Vec<String> {
    let mut lits = Vec::new();
    for cand in [
        server.idrac_host.trim(),
        server.idrac_username.trim(),
        server.idrac_password.expose().trim(),
    ] {
        if cand.len() >= 3
            && !cand.eq_ignore_ascii_case("root")
            && !cand.eq_ignore_ascii_case("local")
        {
            lits.push(cand.to_string());
        }
    }
    lits
}

/// Poll chassis health (PSUs, BMC/BIOS firmware) and/or SEL critical events if enabled and due.
///
/// - Returns `None` without issuing ANY IPMI/Redfish calls when both `poll_chassis_health` and
///   `poll_sel_events` are `false`, or when `chassis_health_interval_seconds` has not elapsed.
/// - Seeds `last_sel_record_id` on the first SEL poll so historical SEL records never cause
///   startup alert storms.
pub fn poll_chassis_health_if_due<R: IpmiRunner, RF: RedfishRunner>(
    ipmi_runner: &R,
    redfish_runner: &RF,
    server: &ServerConfig,
    state: &mut ChassisPollState,
    timeout_seconds: u64,
    now_epoch: f64,
) -> Option<(ChassisHealthSnapshot, Vec<ChassisHealthEvent>)> {
    if !server.poll_chassis_health && !server.poll_sel_events {
        return None;
    }

    let interval = server
        .chassis_health_interval_seconds
        .max(MIN_CHASSIS_HEALTH_INTERVAL_SECONDS) as f64;
    if state.last_poll_epoch > 0.0 && (now_epoch - state.last_poll_epoch) < interval {
        return None;
    }
    state.last_poll_epoch = now_epoch;

    let lits = sensitive_literals_for_server(server);
    let mut psus: Vec<PsuReading> = state
        .last_snapshot
        .as_ref()
        .map(|s| s.psus.clone())
        .unwrap_or_default();
    let mut psu_redundancy: Option<PsuRedundancy> = state
        .last_snapshot
        .as_ref()
        .and_then(|s| s.psu_redundancy.clone());
    let mut bmc_firmware: Option<String> = state
        .last_snapshot
        .as_ref()
        .and_then(|s| s.bmc_firmware.clone());
    let mut bios_version: Option<String> = state
        .last_snapshot
        .as_ref()
        .and_then(|s| s.bios_version.clone());
    let mut sel_entries_opt: Option<Vec<ParsedSelEntry>> = None;
    let mut polled_psu_now = false;

    if server.ipmi_interface == IpmiInterface::Redfish {
        let chassis_path = if let Some(ref custom_id) = server.redfish_chassis_id {
            if custom_id.starts_with('/') {
                custom_id.clone()
            } else {
                format!("/redfish/v1/Chassis/{custom_id}")
            }
        } else {
            redfish_runner
                .get_json(server, "/redfish/v1/Chassis", timeout_seconds)
                .ok()
                .and_then(|v| extract_first_member_odata_id(&v))
                .unwrap_or_else(|| "/redfish/v1/Chassis/System.Embedded.1".to_string())
        };
        let chassis_base = chassis_path.trim_end_matches('/');

        let manager_path = redfish_runner
            .get_json(server, "/redfish/v1/Managers", timeout_seconds)
            .ok()
            .and_then(|v| extract_first_member_odata_id(&v))
            .unwrap_or_else(|| "/redfish/v1/Managers/iDRAC.Embedded.1".to_string());
        let manager_base = manager_path.trim_end_matches('/');

        if server.poll_chassis_health {
            if let Ok(pwr_json) =
                redfish_runner.get_json(server, &format!("{chassis_base}/Power"), timeout_seconds)
            {
                let (p, r) = parse_redfish_power_supplies_json(&pwr_json);
                if !p.is_empty() || r.is_some() {
                    psus = p;
                    psu_redundancy = r;
                    polled_psu_now = true;
                }
            }
            if let Ok(mgr_json) = redfish_runner.get_json(server, manager_base, timeout_seconds) {
                if let Some(fw) = parse_redfish_manager_firmware_json(&mgr_json) {
                    bmc_firmware = Some(fw);
                }
            }
            if let Some(sys_path) = redfish_runner
                .get_json(server, "/redfish/v1/Systems", timeout_seconds)
                .ok()
                .and_then(|v| extract_first_member_odata_id(&v))
            {
                if let Ok(sys_json) = redfish_runner.get_json(server, &sys_path, timeout_seconds) {
                    if let Some(bios) = parse_redfish_system_bios_json(&sys_json) {
                        bios_version = Some(bios);
                    }
                }
            }
        }

        if server.poll_sel_events {
            let sel_path = format!("{manager_base}/LogServices/Sel/Entries");
            if let Ok(sel_json) = redfish_runner.get_json(server, &sel_path, timeout_seconds) {
                sel_entries_opt = Some(parse_redfish_sel_entries_json(&sel_json, &lits));
            }
        }
    } else {
        if server.poll_chassis_health {
            if let Ok(psu_out) =
                ipmi_runner.run(server, &["sdr", "type", "Power Supply"], timeout_seconds)
            {
                let (p, r) = parse_psu_sdr(&psu_out);
                if !p.is_empty() || r.is_some() {
                    psus = p;
                    psu_redundancy = r;
                    polled_psu_now = true;
                }
            }
            if let Ok(mc_out) = ipmi_runner.run(server, &["mc", "info"], timeout_seconds) {
                if let Some(fw) = parse_mc_info_firmware(&mc_out) {
                    bmc_firmware = Some(fw);
                }
            }
        }

        if server.poll_sel_events {
            if let Ok(sel_out) = ipmi_runner.run(server, &["sel", "elist"], timeout_seconds) {
                sel_entries_opt = Some(parse_sel_elist(&sel_out, &lits));
            }
        }
    }

    let mut events = Vec::new();

    // Process SEL baseline seeding & edge-triggered new critical faults.
    if let Some(entries) = sel_entries_opt {
        let max_id = entries.iter().map(|e| e.record_id).max().unwrap_or(0);
        if !state.sel_seeded {
            // Startup baseline seed: record watermark without firing historical alerts.
            state.sel_seeded = true;
            state.last_sel_record_id = Some(max_id);
        } else {
            let prev_id = state.last_sel_record_id.unwrap_or(0);
            // Handle SEL clear/wraparound: if max_id < prev_id, treat newly written IDs > 0 as new.
            let watermark = if max_id < prev_id { 0 } else { prev_id };
            for entry in entries {
                if entry.record_id > watermark {
                    if let Some(alert) = entry.alert {
                        state.sel_critical_total = state.sel_critical_total.saturating_add(1);
                        state.recent_sel_alerts.insert(0, alert.clone());
                        if state.recent_sel_alerts.len() > MAX_RECENT_SEL_ALERTS {
                            state.recent_sel_alerts.truncate(MAX_RECENT_SEL_ALERTS);
                        }
                        events.push(ChassisHealthEvent::SelCritical(alert));
                    }
                }
            }
            state.last_sel_record_id = Some(max_id);
        }
    }

    // Evaluate PSU health & edge-triggered fault / recovery transitions.
    let psu_healthy = if !psus.is_empty() || psu_redundancy.is_some() {
        let any_bad = psus.iter().any(|p| p.present && !p.ok);
        let red_bad = psu_redundancy.as_ref().is_some_and(|r| !r.ok);
        Some(!any_bad && !red_bad)
    } else {
        None
    };

    if polled_psu_now {
        if let Some(healthy) = psu_healthy {
            if !healthy && !state.psu_fault_active {
                state.psu_fault_active = true;
                let bad_names: Vec<String> = psus
                    .iter()
                    .filter(|p| p.present && !p.ok)
                    .map(|p| format!("{} ({})", p.name, p.status))
                    .collect();
                let detail = if !bad_names.is_empty() {
                    format!("PSU fault detected: {}", bad_names.join(", "))
                } else if let Some(ref red) = psu_redundancy {
                    format!(
                        "PSU redundancy {}: {}/{} OK",
                        red.status, red.ok_count, red.total_count
                    )
                } else {
                    "PSU health degraded".to_string()
                };
                events.push(ChassisHealthEvent::PsuFault { detail });
            } else if healthy && state.psu_fault_active {
                state.psu_fault_active = false;
                let detail = match psu_redundancy {
                    Some(ref red) => format!(
                        "PSU redundancy restored ({}/{} OK, {})",
                        red.ok_count, red.total_count, red.status
                    ),
                    None => "All chassis PSUs operating normally".to_string(),
                };
                events.push(ChassisHealthEvent::PsuRecovered { detail });
            }
        }
    }

    let snap = ChassisHealthSnapshot {
        psus,
        psu_redundancy,
        psu_healthy,
        bmc_firmware,
        bios_version,
        recent_sel_alerts: state.recent_sel_alerts.clone(),
        sel_critical_total: state.sel_critical_total,
        last_polled_epoch: now_epoch,
    };
    state.last_snapshot = Some(snap.clone());
    Some((snap, events))
}
