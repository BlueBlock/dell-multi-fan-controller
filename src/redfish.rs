//! Redfish REST telemetry and optional Dell iDRAC9/10 Thermal Profile driver.
//!
//! Security & design invariants:
//! - Strictly read-only (`monitor_only: true`) by default for all non-Dell or unspecified hosts
//!   (`redfish_control_mode: "read_only"`).
//! - Optional opt-in `"redfish_control_mode": "dell_thermal_profile"` (validated ONLY for
//!   `ipmi_interface == Redfish && bmc_vendor == Dell && !monitor_only`) writes discrete
//!   iDRAC thermal profiles (`Default`, `MinimumPower`, `MaximumPerformance`, `SoundCap`, plus
//!   optional `FanSpeedOffset`) with dwell protection to avoid iDRAC flash/audit log wear.
//! - Zero extra Rust crate dependencies: uses `curl --config -` over stdin so credentials,
//!   URLs, and PATCH JSON payloads never appear on process `argv`.
//! - All HTTP execution goes through the mockable [`RedfishRunner`] trait so both GET polling
//!   and Dell Thermal Profile PATCH/fallback/restore flows are unit-testable offline.

use crate::config::ServerConfig;
use crate::ipmi::{ChassisPowerState, ParsedFan, TempSensorList};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

const MAX_REDFISH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Dell iDRAC9 (`>= 3.34`) & iDRAC10 Redfish Manager Attributes endpoint for thermal profiles.
pub const DELL_REDFISH_IDRAC_ATTRIBUTES_PATH: &str =
    "/redfish/v1/Managers/iDRAC.Embedded.1/Attributes";
pub const DELL_THERMAL_PROFILE_ATTR: &str = "ThermalSettings.1.ThermalProfile";
pub const DELL_FAN_SPEED_OFFSET_ATTR: &str = "ThermalSettings.1.FanSpeedOffset";

/// Discrete Dell iDRAC Redfish `ThermalSettings.1.ThermalProfile` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DellThermalProfile {
    Default,
    MinimumPower,
    MaximumPerformance,
    SoundCap,
}

impl DellThermalProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            DellThermalProfile::Default => "Default",
            DellThermalProfile::MinimumPower => "MinimumPower",
            DellThermalProfile::MaximumPerformance => "MaximumPerformance",
            DellThermalProfile::SoundCap => "SoundCap",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "default" | "defaultthermalprofile" | "defaultthermalprofilemaximumperformance" => {
                Some(DellThermalProfile::Default)
            }
            "minimumpower" | "minpower" => Some(DellThermalProfile::MinimumPower),
            "maximumperformance" | "maxperformance" | "maximumperformancepc" => {
                Some(DellThermalProfile::MaximumPerformance)
            }
            "soundcap" => Some(DellThermalProfile::SoundCap),
            _ => None,
        }
    }
}

/// Optional Dell iDRAC Redfish `ThermalSettings.1.FanSpeedOffset` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DellFanSpeedOffset {
    Off,
    Low,
    Medium,
    High,
    Max,
}

impl DellFanSpeedOffset {
    pub fn as_str(&self) -> &'static str {
        match self {
            DellFanSpeedOffset::Off => "Off",
            DellFanSpeedOffset::Low => "Low",
            DellFanSpeedOffset::Medium => "Medium",
            DellFanSpeedOffset::High => "High",
            DellFanSpeedOffset::Max => "Max",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "off" | "disabled" | "none" | "255" => Some(DellFanSpeedOffset::Off),
            "low" | "lowfanspeedoffset" => Some(DellFanSpeedOffset::Low),
            "medium" | "med" | "mediumfanspeedoffset" => Some(DellFanSpeedOffset::Medium),
            "high" | "highfanspeedoffset" => Some(DellFanSpeedOffset::High),
            "max" | "maximum" | "maxfanspeedoffset" => Some(DellFanSpeedOffset::Max),
            _ => None,
        }
    }
}

/// Current Dell iDRAC Redfish thermal profile and fan-speed offset read from Manager Attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DellRedfishThermalState {
    pub profile: DellThermalProfile,
    pub fan_speed_offset: Option<DellFanSpeedOffset>,
}

/// Parsed telemetry snapshot returned by a Redfish poll cycle.
#[derive(Debug, Clone, Default)]
pub struct RedfishPollResult {
    pub cpu_sensors: TempSensorList,
    pub all_temps: TempSensorList,
    pub fans: Vec<ParsedFan>,
    pub power_watts: Option<u32>,
    pub chassis_power: Option<ChassisPowerState>,
}

/// Mockable Redfish HTTPS transport trait (`CurlRedfishRunner` in production).
pub trait RedfishRunner: Send + Sync {
    fn get_json(
        &self,
        server: &ServerConfig,
        path: &str,
        timeout_seconds: u64,
    ) -> Result<Value, String>;

    fn patch_json(
        &self,
        server: &ServerConfig,
        path: &str,
        body: &Value,
        timeout_seconds: u64,
    ) -> Result<Value, String>;
}

/// Production Redfish runner invoking `curl --config -` over stdin (zero credentials on `argv`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CurlRedfishRunner;

fn escape_curl_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Build a `curl --config -` stdin script for read-only Redfish `GET` requests.
/// Credentials (`user = "u:p"`) and URL travel strictly over stdin (never on `argv`).
pub fn build_curl_redfish_stdin_config(
    url: &str,
    username: &str,
    password: &str,
    timeout_seconds: u64,
    insecure_tls: bool,
) -> String {
    let mut script = String::new();
    script.push_str("silent\n");
    script.push_str("show-error\n");
    script.push_str("fail\n");
    script.push_str("location\n");
    script.push_str(&format!("max-time = {}\n", timeout_seconds.max(1)));
    script.push_str(&format!("max-filesize = {MAX_REDFISH_RESPONSE_BYTES}\n"));
    if insecure_tls {
        script.push_str("insecure\n");
    }
    script.push_str(&format!("url = \"{}\"\n", escape_curl_quoted(url)));
    script.push_str(&format!(
        "user = \"{}:{}\"\n",
        escape_curl_quoted(username),
        escape_curl_quoted(password)
    ));
    script.push_str("header = \"Accept: application/json\"\n");
    script.push_str(&format!(
        "header = \"User-Agent: dmfc-redfish/{}\"\n",
        env!("CARGO_PKG_VERSION")
    ));
    script
}

/// Build a `curl --config -` stdin script for Redfish `PATCH` requests.
/// Credentials (`user = "u:p"`), URL, and JSON body travel strictly over stdin (never on `argv`).
pub fn build_curl_redfish_patch_stdin_config(
    url: &str,
    username: &str,
    password: &str,
    json_body: &str,
    timeout_seconds: u64,
    insecure_tls: bool,
) -> String {
    let mut script =
        build_curl_redfish_stdin_config(url, username, password, timeout_seconds, insecure_tls);
    script.push_str("request = \"PATCH\"\n");
    script.push_str("header = \"Content-Type: application/json\"\n");
    script.push_str(&format!("data = \"{}\"\n", escape_curl_quoted(json_body)));
    script
}

fn redfish_base_url(server: &ServerConfig) -> String {
    let host = server.idrac_host.trim();
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match server.ipmi_port {
        Some(port) if port != 443 => format!("https://{host_part}:{port}"),
        _ => format!("https://{host_part}"),
    }
}

fn normalize_redfish_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn run_curl_redfish(method: &str, clean_path: &str, stdin_cfg: &str) -> Result<Value, String> {
    let mut child = Command::new("curl")
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn curl for Redfish: {e}"))?;
    if let Some(mut stdin_pipe) = child.stdin.take() {
        stdin_pipe
            .write_all(stdin_cfg.as_bytes())
            .map_err(|e| format!("failed to write curl Redfish stdin config: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("curl Redfish wait failed: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let err_snippet = stderr.trim();
        let detail = if err_snippet.is_empty() {
            format!("curl rc={}", output.status.code().unwrap_or(-1))
        } else {
            format!(
                "curl rc={} ({})",
                output.status.code().unwrap_or(-1),
                err_snippet.chars().take(160).collect::<String>()
            )
        };
        return Err(format!("Redfish {method} {clean_path} failed ({detail})"));
    }
    let body = String::from_utf8_lossy(&output.stdout);
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&body).map_err(|e| format!("invalid Redfish JSON from {clean_path}: {e}"))
}

impl RedfishRunner for CurlRedfishRunner {
    fn get_json(
        &self,
        server: &ServerConfig,
        path: &str,
        timeout_seconds: u64,
    ) -> Result<Value, String> {
        let clean_path = normalize_redfish_path(path);
        let url = format!("{}{clean_path}", redfish_base_url(server));
        let stdin_cfg = build_curl_redfish_stdin_config(
            &url,
            &server.idrac_username,
            server.idrac_password.expose(),
            timeout_seconds,
            server.redfish_insecure_tls,
        );
        run_curl_redfish("GET", &clean_path, &stdin_cfg)
    }

    fn patch_json(
        &self,
        server: &ServerConfig,
        path: &str,
        body: &Value,
        timeout_seconds: u64,
    ) -> Result<Value, String> {
        let clean_path = normalize_redfish_path(path);
        let url = format!("{}{clean_path}", redfish_base_url(server));
        let json_body = serde_json::to_string(body)
            .map_err(|e| format!("failed serializing Redfish PATCH body: {e}"))?;
        let stdin_cfg = build_curl_redfish_patch_stdin_config(
            &url,
            &server.idrac_username,
            server.idrac_password.expose(),
            &json_body,
            timeout_seconds,
            server.redfish_insecure_tls,
        );
        run_curl_redfish("PATCH", &clean_path, &stdin_cfg)
    }
}

/// Build the Redfish PATCH JSON body for Dell iDRAC Manager Attributes thermal settings.
pub fn build_dell_thermal_profile_patch_body(
    profile: DellThermalProfile,
    fan_speed_offset: Option<DellFanSpeedOffset>,
) -> Value {
    let mut attrs = Map::new();
    attrs.insert(
        DELL_THERMAL_PROFILE_ATTR.to_string(),
        Value::String(profile.as_str().to_string()),
    );
    if let Some(offset) = fan_speed_offset {
        attrs.insert(
            DELL_FAN_SPEED_OFFSET_ATTR.to_string(),
            Value::String(offset.as_str().to_string()),
        );
    }
    json!({ "Attributes": Value::Object(attrs) })
}

/// Parse Dell iDRAC thermal profile & fan speed offset from `/redfish/v1/Managers/iDRAC.Embedded.1/Attributes`.
pub fn parse_dell_redfish_thermal_profile_json(
    val: &Value,
) -> Result<DellRedfishThermalState, String> {
    let attrs = val
        .get("Attributes")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "Redfish iDRAC Attributes response missing 'Attributes' object".to_string()
        })?;
    let raw_profile = attrs
        .get(DELL_THERMAL_PROFILE_ATTR)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Redfish iDRAC Attributes missing '{DELL_THERMAL_PROFILE_ATTR}'"))?;
    let profile = DellThermalProfile::parse(raw_profile)
        .ok_or_else(|| format!("unrecognized Dell Redfish ThermalProfile value '{raw_profile}'"))?;
    let fan_speed_offset = attrs
        .get(DELL_FAN_SPEED_OFFSET_ATTR)
        .and_then(Value::as_str)
        .and_then(DellFanSpeedOffset::parse);
    Ok(DellRedfishThermalState {
        profile,
        fan_speed_offset,
    })
}

/// Read the current Dell iDRAC thermal profile & fan-speed offset via Redfish GET.
pub fn get_dell_redfish_thermal_profile<R: RedfishRunner>(
    runner: &R,
    server: &ServerConfig,
    timeout_seconds: u64,
) -> Result<DellRedfishThermalState, String> {
    let json_val = runner.get_json(server, DELL_REDFISH_IDRAC_ATTRIBUTES_PATH, timeout_seconds)?;
    parse_dell_redfish_thermal_profile_json(&json_val)
}

/// Update Dell iDRAC thermal profile (and optional `FanSpeedOffset`) via Redfish PATCH.
pub fn patch_dell_redfish_thermal_profile<R: RedfishRunner>(
    runner: &R,
    server: &ServerConfig,
    profile: DellThermalProfile,
    fan_speed_offset: Option<DellFanSpeedOffset>,
    timeout_seconds: u64,
) -> Result<(), String> {
    let body = build_dell_thermal_profile_patch_body(profile, fan_speed_offset);
    runner
        .patch_json(
            server,
            DELL_REDFISH_IDRAC_ATTRIBUTES_PATH,
            &body,
            timeout_seconds,
        )
        .map(|_| ())
}

/// Apply a Dell Redfish thermal profile, gracefully falling back to `Default` if the target
/// PowerEdge model / iDRAC firmware rejects `SoundCap`.
///
/// Returns `(applied_profile, soundcap_rejected)`.
pub fn apply_dell_redfish_thermal_profile_with_fallback<R: RedfishRunner>(
    runner: &R,
    server: &ServerConfig,
    desired_profile: DellThermalProfile,
    fan_speed_offset: Option<DellFanSpeedOffset>,
    timeout_seconds: u64,
) -> Result<(DellThermalProfile, bool), String> {
    match patch_dell_redfish_thermal_profile(
        runner,
        server,
        desired_profile,
        fan_speed_offset,
        timeout_seconds,
    ) {
        Ok(()) => Ok((desired_profile, false)),
        Err(_err) if desired_profile == DellThermalProfile::SoundCap => {
            patch_dell_redfish_thermal_profile(
                runner,
                server,
                DellThermalProfile::Default,
                fan_speed_offset,
                timeout_seconds,
            )?;
            Ok((DellThermalProfile::Default, true))
        }
        Err(err) => Err(err),
    }
}

/// Map controller duty/schedule/override/emergency inputs into a discrete Dell Redfish Thermal
/// Profile and optional `FanSpeedOffset`.
pub fn map_desired_dell_redfish_profile(
    desired_fan_pct: u8,
    is_emergency: bool,
    has_failed_fans: bool,
    override_mode: Option<crate::schedule::OverrideMode>,
    quiet_schedule_active: bool,
    soundcap_unsupported: bool,
) -> (DellThermalProfile, Option<DellFanSpeedOffset>) {
    use crate::schedule::OverrideMode;

    if is_emergency || has_failed_fans {
        let offset = if has_failed_fans {
            Some(DellFanSpeedOffset::High)
        } else {
            Some(DellFanSpeedOffset::Off)
        };
        return (DellThermalProfile::MaximumPerformance, offset);
    }

    if let Some(ov) = override_mode {
        match ov {
            OverrideMode::DellAuto => {
                return (DellThermalProfile::Default, Some(DellFanSpeedOffset::Off));
            }
            OverrideMode::Quiet => {
                let prof = if soundcap_unsupported {
                    DellThermalProfile::Default
                } else {
                    DellThermalProfile::SoundCap
                };
                return (prof, Some(DellFanSpeedOffset::Off));
            }
            OverrideMode::Turbo => {
                return (
                    DellThermalProfile::MaximumPerformance,
                    Some(DellFanSpeedOffset::Medium),
                );
            }
            OverrideMode::Normal | OverrideMode::FixedPct(_) => {}
        }
    }

    if quiet_schedule_active && desired_fan_pct <= 25 {
        let prof = if soundcap_unsupported {
            DellThermalProfile::Default
        } else {
            DellThermalProfile::SoundCap
        };
        return (prof, Some(DellFanSpeedOffset::Off));
    }

    match desired_fan_pct {
        0..=20 => (
            DellThermalProfile::MinimumPower,
            Some(DellFanSpeedOffset::Off),
        ),
        21..=35 => (DellThermalProfile::Default, Some(DellFanSpeedOffset::Off)),
        36..=55 => (DellThermalProfile::Default, Some(DellFanSpeedOffset::Low)),
        56..=75 => (
            DellThermalProfile::MaximumPerformance,
            Some(DellFanSpeedOffset::Off),
        ),
        _ => (
            DellThermalProfile::MaximumPerformance,
            Some(DellFanSpeedOffset::Medium),
        ),
    }
}

/// Extract the first member `@odata.id` from a Redfish collection payload
/// (e.g. `/redfish/v1/Chassis` -> `/redfish/v1/Chassis/System.Embedded.1`).
pub fn extract_first_member_odata_id(val: &Value) -> Option<String> {
    val.get("Members")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|m| m.get("@odata.id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.starts_with('/'))
        .map(str::to_string)
}

/// Parse a Redfish `/Thermal` JSON document into `(cpu_sensors, all_temps, fans)`.
pub fn parse_redfish_thermal_json(
    val: &Value,
    control_sensors: &[String],
) -> (TempSensorList, TempSensorList, Vec<ParsedFan>) {
    let mut cpu_zone: Vec<(String, i32)> = Vec::new();
    let mut all_temps: Vec<(String, i32)> = Vec::new();
    let custom_patterns: Vec<String> = control_sensors
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if let Some(temps) = val.get("Temperatures").and_then(Value::as_array) {
        for item in temps {
            let name = item
                .get("Name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Temp");
            let state = item
                .get("Status")
                .and_then(|s| s.get("State"))
                .and_then(Value::as_str)
                .unwrap_or("Enabled");
            if state.eq_ignore_ascii_case("Absent")
                || state.eq_ignore_ascii_case("UnavailableOffline")
            {
                continue;
            }
            let Some(reading_f) = item.get("ReadingCelsius").and_then(Value::as_f64) else {
                continue;
            };
            if !reading_f.is_finite() {
                continue;
            }
            let temp = reading_f.round() as i32;
            let lower_name = name.to_ascii_lowercase();
            let context = item
                .get("PhysicalContext")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();

            all_temps.push((name.to_string(), temp));

            if !custom_patterns.is_empty() {
                if custom_patterns.iter().any(|p| lower_name.contains(p)) {
                    cpu_zone.push((name.to_string(), temp));
                }
            } else {
                let is_cpu_ctx = context.contains("cpu") || context.contains("processor");
                let is_cpu_name = lower_name.contains("cpu") && !lower_name.contains("vrm");
                if is_cpu_ctx || is_cpu_name {
                    cpu_zone.push((name.to_string(), temp));
                }
            }
        }
    }

    if cpu_zone.is_empty() && custom_patterns.is_empty() {
        cpu_zone = all_temps
            .iter()
            .filter(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                !lower.contains("inlet") && !lower.contains("exhaust") && !lower.contains("ambient")
            })
            .cloned()
            .collect();
    }

    // Disambiguate duplicate sensor labels if a BMC reports multiple "CPU Temp" entries.
    let mut totals: HashMap<String, usize> = HashMap::new();
    for (label, _) in &cpu_zone {
        *totals.entry(label.clone()).or_insert(0) += 1;
    }
    if totals.values().any(|&c| c > 1) {
        let mut seen: HashMap<String, usize> = HashMap::new();
        for (label, _) in &mut cpu_zone {
            if totals.get(label).copied().unwrap_or(0) > 1 {
                let n = seen.entry(label.clone()).or_insert(0);
                *n += 1;
                *label = format!("{label} {n}");
            }
        }
    }

    let mut fans = Vec::new();
    if let Some(fan_arr) = val.get("Fans").and_then(Value::as_array) {
        for item in fan_arr {
            let state = item
                .get("Status")
                .and_then(|s| s.get("State"))
                .and_then(Value::as_str)
                .unwrap_or("Enabled");
            if state.eq_ignore_ascii_case("Absent") {
                continue;
            }
            let name = item
                .get("Name")
                .or_else(|| item.get("FanName"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Fan");
            let health = item
                .get("Status")
                .and_then(|s| s.get("Health"))
                .and_then(Value::as_str)
                .unwrap_or("OK");
            let health_degraded = !health.eq_ignore_ascii_case("ok") && !health.is_empty();
            let units = item
                .get("ReadingUnits")
                .and_then(Value::as_str)
                .unwrap_or("RPM");
            let rpm_opt = item
                .get("Reading")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| v.round() as u32);
            if units.eq_ignore_ascii_case("percent") {
                // Skip percent-only fans for RPM readout unless health is degraded.
                if health_degraded {
                    fans.push(ParsedFan {
                        name: name.to_string(),
                        rpm: 0,
                        status: health.to_ascii_lowercase(),
                        degraded: true,
                    });
                }
                continue;
            }
            if let Some(rpm) = rpm_opt {
                fans.push(ParsedFan {
                    name: name.to_string(),
                    rpm,
                    status: health.to_ascii_lowercase(),
                    degraded: health_degraded || rpm == 0,
                });
            } else if health_degraded {
                fans.push(ParsedFan {
                    name: name.to_string(),
                    rpm: 0,
                    status: health.to_ascii_lowercase(),
                    degraded: true,
                });
            }
        }
    }

    (cpu_zone, all_temps, fans)
}

/// Parse instantaneous chassis wattage from a Redfish `/Power` JSON document.
pub fn parse_redfish_power_watts_json(val: &Value) -> Option<u32> {
    let arr = val.get("PowerControl").and_then(Value::as_array)?;
    for item in arr {
        if let Some(w) = item.get("PowerConsumedWatts").and_then(Value::as_f64) {
            if w.is_finite() && w >= 0.0 {
                return Some(w.round() as u32);
            }
        }
    }
    None
}

/// Parse host power state (`On` / `Off`) from a Redfish `/Systems/<id>` or `/Chassis/<id>` JSON document.
pub fn parse_redfish_power_state_json(val: &Value) -> Option<ChassisPowerState> {
    let state = val.get("PowerState").and_then(Value::as_str)?;
    match state.trim().to_ascii_lowercase().as_str() {
        "on" | "poweringon" => Some(ChassisPowerState::On),
        "off" | "poweringoff" => Some(ChassisPowerState::Off),
        _ => None,
    }
}

/// Perform one Redfish telemetry sweep against `server` using the supplied [`RedfishRunner`].
pub fn poll_redfish_telemetry_with_runner<R: RedfishRunner>(
    runner: &R,
    server: &ServerConfig,
    timeout_seconds: u64,
) -> Result<RedfishPollResult, String> {
    let chassis_path = if let Some(ref custom_id) = server.redfish_chassis_id {
        if custom_id.starts_with('/') {
            custom_id.clone()
        } else {
            format!("/redfish/v1/Chassis/{custom_id}")
        }
    } else {
        runner
            .get_json(server, "/redfish/v1/Chassis", timeout_seconds)
            .ok()
            .and_then(|v| extract_first_member_odata_id(&v))
            .unwrap_or_else(|| "/redfish/v1/Chassis/System.Embedded.1".to_string())
    };
    let chassis_base = chassis_path.trim_end_matches('/');

    let thermal_json =
        runner.get_json(server, &format!("{chassis_base}/Thermal"), timeout_seconds)?;
    let (cpu_sensors, all_temps, fans) =
        parse_redfish_thermal_json(&thermal_json, &server.control_sensors);

    let power_watts = if server.poll_power_watts {
        runner
            .get_json(server, &format!("{chassis_base}/Power"), timeout_seconds)
            .ok()
            .and_then(|v| parse_redfish_power_watts_json(&v))
    } else {
        None
    };

    let chassis_power = if cpu_sensors.is_empty() {
        runner
            .get_json(server, chassis_base, timeout_seconds)
            .ok()
            .and_then(|v| parse_redfish_power_state_json(&v))
    } else {
        Some(ChassisPowerState::On)
    };

    Ok(RedfishPollResult {
        cpu_sensors,
        all_temps,
        fans,
        power_watts,
        chassis_power,
    })
}

/// Perform one Redfish telemetry sweep against `server` using [`CurlRedfishRunner`].
pub fn poll_redfish_telemetry(
    server: &ServerConfig,
    timeout_seconds: u64,
) -> Result<RedfishPollResult, String> {
    poll_redfish_telemetry_with_runner(&CurlRedfishRunner, server, timeout_seconds)
}
