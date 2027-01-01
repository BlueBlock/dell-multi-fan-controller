use crate::auth::{decrypt_secret_value, parse_cidr_list, Role};
use crate::schedule::{parse_hhmm, parse_weekday, ScheduleRule};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;

/// Wrapper for sensitive credential strings so passwords are never leaked via `Debug`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanBand {
    pub temp_gte_c: i32,
    pub fan_pct: u8,
}

/// Target BMC vendor protocol for raw fan control.
/// Existing `v1.x` configs omit `bmc_vendor` and default to `Dell`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BmcVendor {
    #[default]
    Dell,
    Supermicro,
    Generic,
}

impl BmcVendor {
    pub fn as_str(&self) -> &'static str {
        match self {
            BmcVendor::Dell => "dell",
            BmcVendor::Supermicro => "supermicro",
            BmcVendor::Generic => "generic",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "dell" | "idrac" => Ok(BmcVendor::Dell),
            "supermicro" | "sm" => Ok(BmcVendor::Supermicro),
            "generic" | "ipmi" | "readonly" | "read-only" => Ok(BmcVendor::Generic),
            other => Err(format!(
                "bmc_vendor must be 'dell', 'supermicro', or 'generic', got '{other}'"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpmiInterface {
    #[default]
    Lanplus,
    Open,
    Redfish,
}

impl IpmiInterface {
    pub fn as_str(&self) -> &'static str {
        match self {
            IpmiInterface::Lanplus => "lanplus",
            IpmiInterface::Open => "open",
            IpmiInterface::Redfish => "redfish",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "lanplus" => Ok(IpmiInterface::Lanplus),
            "open" | "local" => Ok(IpmiInterface::Open),
            "redfish" => Ok(IpmiInterface::Redfish),
            other => Err(format!(
                "ipmi_interface must be 'lanplus', 'open', or 'redfish', got '{other}'"
            )),
        }
    }
}

/// Optional Redfish control policy (`"read_only"` default vs. `"dell_thermal_profile"` for
/// Dell iDRAC9 >= 3.34 / iDRAC10 active thermal-profile control).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedfishControlMode {
    #[default]
    ReadOnly,
    DellThermalProfile,
}

impl RedfishControlMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            RedfishControlMode::ReadOnly => "read_only",
            RedfishControlMode::DellThermalProfile => "dell_thermal_profile",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "read_only" | "read-only" | "readonly" => Ok(RedfishControlMode::ReadOnly),
            "dell_thermal_profile" | "dell-thermal-profile" => {
                Ok(RedfishControlMode::DellThermalProfile)
            }
            other => Err(format!(
                "redfish_control_mode must be 'read_only' or 'dell_thermal_profile', got '{other}'"
            )),
        }
    }
}

/// Optional IPMI LAN privilege level passed to `ipmitool -L <LEVEL>` so least-privilege
/// iDRAC accounts (`USER` for monitor-only, `OPERATOR` for fan control) authenticate cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpmiPrivilegeLevel {
    User,
    Operator,
    Administrator,
}

impl IpmiPrivilegeLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            IpmiPrivilegeLevel::User => "user",
            IpmiPrivilegeLevel::Operator => "operator",
            IpmiPrivilegeLevel::Administrator => "administrator",
        }
    }

    pub fn ipmitool_flag(&self) -> &'static str {
        match self {
            IpmiPrivilegeLevel::User => "USER",
            IpmiPrivilegeLevel::Operator => "OPERATOR",
            IpmiPrivilegeLevel::Administrator => "ADMINISTRATOR",
        }
    }

    pub fn channel_priv_code(&self) -> u8 {
        match self {
            IpmiPrivilegeLevel::User => 2,
            IpmiPrivilegeLevel::Operator => 3,
            IpmiPrivilegeLevel::Administrator => 4,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user" | "readonly" | "read-only" => Ok(IpmiPrivilegeLevel::User),
            "operator" => Ok(IpmiPrivilegeLevel::Operator),
            "admin" | "administrator" => Ok(IpmiPrivilegeLevel::Administrator),
            other => Err(format!(
                "ipmi_privilege_level must be 'user', 'operator', or 'administrator', got '{other}'"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CurveInterpolation {
    #[default]
    Step,
    Linear,
}

impl CurveInterpolation {
    pub fn as_str(&self) -> &'static str {
        match self {
            CurveInterpolation::Step => "step",
            CurveInterpolation::Linear => "linear",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "step" => Ok(CurveInterpolation::Step),
            "linear" => Ok(CurveInterpolation::Linear),
            other => Err(format!(
                "curve_interpolation must be 'step' or 'linear', got '{other}'"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlStrategy {
    #[default]
    Curve,
    Pid,
}

impl ControlStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            ControlStrategy::Curve => "curve",
            ControlStrategy::Pid => "pid",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "curve" => Ok(ControlStrategy::Curve),
            "pid" => Ok(ControlStrategy::Pid),
            other => Err(format!(
                "control_strategy must be 'curve' or 'pid', got '{other}'"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidProfile {
    Gentle,
    Balanced,
    Responsive,
}

impl PidProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            PidProfile::Gentle => "gentle",
            PidProfile::Balanced => "balanced",
            PidProfile::Responsive => "responsive",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gentle" | "quiet" => Ok(PidProfile::Gentle),
            "balanced" | "normal" => Ok(PidProfile::Balanced),
            "responsive" | "aggressive" => Ok(PidProfile::Responsive),
            other => Err(format!(
                "pid_profile must be 'gentle', 'balanced', or 'responsive', got '{other}'"
            )),
        }
    }

    /// Return `(deadband_c, kp, ki, kd, max_step_up_pct, max_step_down_pct)` preset gains.
    pub fn defaults(&self) -> (i32, f64, f64, f64, i64, i64) {
        match self {
            PidProfile::Gentle => (3, 0.8, 0.02, 0.2, 4, 1),
            PidProfile::Balanced => (2, 1.2, 0.04, 0.35, 8, 2),
            PidProfile::Responsive => (1, 1.8, 0.08, 0.55, 12, 3),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PidConfig {
    pub target_temp_c: i32,
    pub min_fan_pct: u8,
    pub max_fan_pct: u8,
    pub deadband_c: i32,
    pub kp: f64,
    pub ki: f64,
    pub kd: f64,
    pub max_step_up_pct: u8,
    pub max_step_down_pct: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WebhookFormat {
    #[default]
    Generic,
    Ntfy,
    Gotify,
    Discord,
    Pushover,
    Slack,
    Telegram,
    Apprise,
    PagerDuty,
    Opsgenie,
    Alertmanager,
}

impl WebhookFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WebhookFormat::Generic => "generic",
            WebhookFormat::Ntfy => "ntfy",
            WebhookFormat::Gotify => "gotify",
            WebhookFormat::Discord => "discord",
            WebhookFormat::Pushover => "pushover",
            WebhookFormat::Slack => "slack",
            WebhookFormat::Telegram => "telegram",
            WebhookFormat::Apprise => "apprise",
            WebhookFormat::PagerDuty => "pagerduty",
            WebhookFormat::Opsgenie => "opsgenie",
            WebhookFormat::Alertmanager => "alertmanager",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "generic" => Ok(WebhookFormat::Generic),
            "ntfy" => Ok(WebhookFormat::Ntfy),
            "gotify" => Ok(WebhookFormat::Gotify),
            "discord" => Ok(WebhookFormat::Discord),
            "pushover" => Ok(WebhookFormat::Pushover),
            "slack" => Ok(WebhookFormat::Slack),
            "telegram" => Ok(WebhookFormat::Telegram),
            "apprise" => Ok(WebhookFormat::Apprise),
            "pagerduty" | "pager-duty" => Ok(WebhookFormat::PagerDuty),
            "opsgenie" | "ops-genie" => Ok(WebhookFormat::Opsgenie),
            "alertmanager" | "alert-manager" => Ok(WebhookFormat::Alertmanager),
            other => Err(format!(
                "webhook.format must be 'generic', 'ntfy', 'gotify', 'discord', 'pushover', 'slack', 'telegram', 'apprise', 'pagerduty', 'opsgenie', or 'alertmanager', got '{other}'"
            )),
        }
    }
}

/// Non-destructive Web UI presentation profile (`standard` default vs. `enterprise`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiProfile {
    #[default]
    Standard,
    Enterprise,
}

impl UiProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            UiProfile::Standard => "standard",
            UiProfile::Enterprise => "enterprise",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(UiProfile::Standard),
            "enterprise" => Ok(UiProfile::Enterprise),
            other => Err(format!(
                "ui_profile must be 'standard' or 'enterprise', got '{other}'"
            )),
        }
    }
}

/// Transport protocol for RFC 5424 Syslog forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyslogProtocol {
    #[default]
    Udp,
    Tcp,
}

impl SyslogProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            SyslogProtocol::Udp => "udp",
            SyslogProtocol::Tcp => "tcp",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "udp" => Ok(SyslogProtocol::Udp),
            "tcp" => Ok(SyslogProtocol::Tcp),
            other => Err(format!(
                "syslog.protocol must be 'udp' or 'tcp', got '{other}'"
            )),
        }
    }
}

/// Optional RFC 5424 Syslog forwarding configuration (pure `std::net` UDP or TCP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub protocol: SyslogProtocol,
    /// RFC 5424 facility code (`0..=23`, default `16` = `local0`).
    pub facility: u8,
    pub app_name: String,
    pub include_audit: bool,
    pub include_alerts: bool,
}

impl Default for SyslogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 514,
            protocol: SyslogProtocol::Udp,
            facility: 16,
            app_name: "dell-multi-fan-controller".to_string(),
            include_audit: true,
            include_alerts: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookConfig {
    pub name: String,
    pub enabled: bool,
    pub url: String,
    pub format: WebhookFormat,
    pub cooldown_seconds: u64,
    pub timeout_seconds: u64,
    pub auth_header: Option<String>,
    pub token: Option<SecretString>,
    pub user_key: Option<SecretString>,
    pub chat_id: Option<String>,
    /// Minimum alert severity to deliver: `"info"` (default), `"warn"`, or `"crit"`.
    pub min_level: String,
    /// Optional event-key allowlist (empty = all events).
    pub events: Vec<String>,
}

/// Secondary iDRAC SDR temperature sensor rule (e.g. PCIe, DIMM, VRM, GPU, Ambient).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraSdrSensorConfig {
    pub name: String,
    pub match_pattern: String,
    pub fan_curve: Vec<FanBand>,
    pub emergency_threshold_c: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExternalSensorFormat {
    #[default]
    Plain,
    Json,
    Prometheus,
}

impl ExternalSensorFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "plain" | "number" => Ok(ExternalSensorFormat::Plain),
            "json" => Ok(ExternalSensorFormat::Json),
            "prometheus" | "prom" => Ok(ExternalSensorFormat::Prometheus),
            other => Err(format!(
                "external_sensor.format must be 'plain', 'json', or 'prometheus', got '{other}'"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalSensorSource {
    Mqtt {
        topic: String,
        json_path: Option<String>,
    },
    Http {
        url: String,
        format: ExternalSensorFormat,
        metric: Option<String>,
        json_path: Option<String>,
        timeout_seconds: u64,
        auth_header: Option<String>,
        token: Option<SecretString>,
        insecure_tls: bool,
    },
}

/// Optional external temperature sensor (GPU, NVMe, HDD, HBA) ingested via MQTT or HTTP pull.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSensorConfig {
    pub name: String,
    pub source: ExternalSensorSource,
    pub stale_after_seconds: u64,
    pub stale_fan_pct: u8,
    pub fan_curve: Vec<FanBand>,
    pub emergency_threshold_c: Option<i32>,
}

/// Optional per-fan-index or per-Supermicro-zone configuration.
///
/// - **Relative offset mode** (`fan_curve` empty): applies `offset_pct` / `min_pct` / `max_pct`
///   relative to the server's primary fan duty.
/// - **Independent curve mode** (`fan_curve` and `sensors` non-empty): evaluates its own
///   temperature sensors, stepped/linear curve, hysteresis/dwell, and stale fallback strictly
///   isolated from the top-level CPU curve.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FanZoneConfig {
    pub fan_id: u8,
    pub name: Option<String>,
    pub offset_pct: i8,
    pub min_pct: Option<u8>,
    pub max_pct: Option<u8>,
    pub sensors: Vec<String>,
    pub fan_curve: Vec<FanBand>,
    pub curve_interpolation: Option<CurveInterpolation>,
    pub hysteresis_down_c: Option<i32>,
    pub min_step_hold_seconds: Option<u64>,
    pub stale_fan_pct: Option<u8>,
    pub emergency_threshold_c: Option<i32>,
    pub fans: Vec<String>,
    pub min_fan_rpm_guard: Option<u32>,
    pub max_fan_rpm_guard: Option<u32>,
}

impl FanZoneConfig {
    pub fn is_independent(&self) -> bool {
        !self.fan_curve.is_empty()
    }

    pub fn display_name(&self) -> String {
        match self
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(n) => n.to_string(),
            None => format!("Zone {}", self.fan_id),
        }
    }

    pub fn matches_fan_name(&self, fan_name: &str) -> bool {
        let target = fan_name.trim().to_ascii_lowercase();
        self.fans.iter().any(|p| {
            let pat = p.trim().to_ascii_lowercase();
            !pat.is_empty() && (target == pat || target.contains(&pat))
        })
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub name: String,
    pub enabled: bool,
    pub monitor_only: bool,
    pub bmc_vendor: BmcVendor,
    pub supermicro_zones: Vec<u8>,
    pub supermicro_auto_mode: Option<u8>,
    pub ipmi_interface: IpmiInterface,
    /// Optional Redfish HTTPS self-signed TLS skip (only applies when `ipmi_interface == Redfish`).
    pub redfish_insecure_tls: bool,
    /// Optional explicit Redfish Chassis ID or `@odata.id` path (auto-discovered when omitted).
    pub redfish_chassis_id: Option<String>,
    /// Optional Redfish control mode (`read_only` default; `dell_thermal_profile` allowed only for
    /// Dell Redfish hosts with `monitor_only: false`).
    pub redfish_control_mode: RedfishControlMode,
    /// Minimum dwell seconds between non-emergency Dell Redfish thermal-profile PATCH writes
    /// (default `120`, minimum `60`) to avoid iDRAC flash/audit log wear.
    pub redfish_profile_dwell_seconds: u64,
    pub idrac_host: String,
    pub idrac_username: String,
    pub idrac_password: SecretString,
    pub ipmi_cipher_suite: Option<u8>,
    pub ipmi_port: Option<u16>,
    pub ipmi_privilege_level: Option<IpmiPrivilegeLevel>,
    pub ipmi_batch_mode: bool,
    pub hysteresis_down_c: i32,
    pub min_step_hold_seconds: u64,
    pub emergency_threshold_c: i32,
    pub emergency_release_delta_c: i32,
    pub reassert_static_every_loops: u32,
    pub pre_static_raw_commands: Vec<Vec<String>>,
    pub pre_static_raw_required: bool,
    pub force_static_mode: bool,
    pub shutdown_fan_pct: Option<u8>,
    pub max_fan_rpm_guard: Option<u32>,
    pub min_fan_rpm_guard: Option<u32>,
    pub detect_failed_fans: bool,
    pub failed_fan_boost_pct: u8,
    pub command_timeout_seconds: Option<u64>,
    pub max_step_down_bands: Option<usize>,
    pub auto_damp_hunting: bool,
    pub predictive_lead_seconds: u64,
    pub inlet_temp_boost_threshold_c: Option<i32>,
    pub inlet_boost_release_delta_c: i32,
    pub inlet_fan_offset_pct: u8,
    pub exhaust_temp_boost_threshold_c: Option<i32>,
    pub exhaust_fan_offset_pct: u8,
    pub exhaust_delta_boost_c: Option<i32>,
    pub exhaust_emergency_threshold_c: Option<i32>,
    pub inlet_sensor: Option<String>,
    pub exhaust_sensor: Option<String>,
    pub control_sensors: Vec<String>,
    pub extra_sdr_sensors: Vec<ExtraSdrSensorConfig>,
    pub external_sensors: Vec<ExternalSensorConfig>,
    pub curve_interpolation: CurveInterpolation,
    pub min_fan_delta_pct: u8,
    pub control_strategy: ControlStrategy,
    pub pid_profile: Option<PidProfile>,
    pub pid: Option<PidConfig>,
    pub schedules: Vec<ScheduleRule>,
    pub fan_zones: Vec<FanZoneConfig>,
    pub top_level_curve_unused: bool,
    pub poll_power_watts: bool,
    pub poll_chassis_health: bool,
    pub poll_sel_events: bool,
    pub chassis_health_interval_seconds: u64,
    pub thermal_hints_enabled: bool,
    pub thermal_hint_skew_threshold_c: Option<i32>,
    pub rack: Option<String>,
    pub u_position: Option<u8>,
    pub u_height: Option<u8>,
    pub thermal_group: Option<String>,
    pub tags: Vec<String>,
    pub fan_curve: Vec<FanBand>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            monitor_only: false,
            bmc_vendor: BmcVendor::Dell,
            supermicro_zones: Vec::new(),
            supermicro_auto_mode: None,
            ipmi_interface: IpmiInterface::Lanplus,
            redfish_insecure_tls: false,
            redfish_chassis_id: None,
            redfish_control_mode: RedfishControlMode::ReadOnly,
            redfish_profile_dwell_seconds: 120,
            idrac_host: String::new(),
            idrac_username: String::new(),
            idrac_password: SecretString::default(),
            ipmi_cipher_suite: None,
            ipmi_port: None,
            ipmi_privilege_level: None,
            ipmi_batch_mode: false,
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            emergency_threshold_c: 72,
            emergency_release_delta_c: 4,
            reassert_static_every_loops: 10,
            pre_static_raw_commands: Vec::new(),
            pre_static_raw_required: false,
            force_static_mode: false,
            shutdown_fan_pct: None,
            max_fan_rpm_guard: None,
            min_fan_rpm_guard: None,
            detect_failed_fans: true,
            failed_fan_boost_pct: 20,
            command_timeout_seconds: None,
            max_step_down_bands: None,
            auto_damp_hunting: true,
            predictive_lead_seconds: 0,
            inlet_temp_boost_threshold_c: None,
            inlet_boost_release_delta_c: 2,
            inlet_fan_offset_pct: 5,
            exhaust_temp_boost_threshold_c: None,
            exhaust_fan_offset_pct: 5,
            exhaust_delta_boost_c: None,
            exhaust_emergency_threshold_c: None,
            inlet_sensor: None,
            exhaust_sensor: None,
            control_sensors: Vec::new(),
            extra_sdr_sensors: Vec::new(),
            external_sensors: Vec::new(),
            curve_interpolation: CurveInterpolation::Step,
            min_fan_delta_pct: 2,
            control_strategy: ControlStrategy::Curve,
            pid_profile: None,
            pid: None,
            schedules: Vec::new(),
            fan_zones: Vec::new(),
            top_level_curve_unused: false,
            poll_power_watts: false,
            poll_chassis_health: false,
            poll_sel_events: false,
            chassis_health_interval_seconds: 300,
            thermal_hints_enabled: true,
            thermal_hint_skew_threshold_c: None,
            rack: None,
            u_position: None,
            u_height: None,
            thermal_group: None,
            tags: Vec::new(),
            fan_curve: Vec::new(),
        }
    }
}

impl ServerConfig {
    /// Effective rack chassis height in rack units (`1..=8`, defaulting to `2`).
    pub fn effective_u_height(&self) -> u8 {
        self.u_height.unwrap_or(2).clamp(1, 8)
    }

    /// Effective thermal coordination group (explicit `thermal_group`, defaulting to `rack`).
    pub fn effective_thermal_group(&self) -> Option<&str> {
        self.thermal_group
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.rack
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }
    /// Supermicro fan zones to write (`[0, 1]` by default when unconfigured).
    pub fn effective_supermicro_zones(&self) -> &[u8] {
        if self.supermicro_zones.is_empty() {
            &[0, 1]
        } else {
            &self.supermicro_zones
        }
    }

    /// True if every configured Supermicro zone has an independent `fan_zones` curve.
    pub fn all_zones_independent(&self) -> bool {
        if self.bmc_vendor != BmcVendor::Supermicro {
            return false;
        }
        let zones = self.effective_supermicro_zones();
        !zones.is_empty()
            && zones.iter().all(|z| {
                self.fan_zones
                    .iter()
                    .any(|fz| fz.fan_id == *z && fz.is_independent())
            })
    }

    pub fn effective_timeout(&self, default_timeout_seconds: u64) -> u64 {
        match self.command_timeout_seconds {
            Some(t) if t > 0 => t,
            _ => default_timeout_seconds,
        }
    }

    /// True when this server actively manages Dell iDRAC9/10 via Redfish Thermal Profiles.
    pub fn is_dell_redfish_profile_control(&self) -> bool {
        !self.monitor_only
            && self.ipmi_interface == IpmiInterface::Redfish
            && self.bmc_vendor == BmcVendor::Dell
            && self.redfish_control_mode == RedfishControlMode::DellThermalProfile
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DebugLogMode {
    #[default]
    All,
    Changes,
}

impl DebugLogMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            DebugLogMode::All => "all",
            DebugLogMode::Changes => "changes",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub discovery_prefix: String,
    pub topic_prefix: String,
    pub client_id: String,
    pub publish_individual_fans: bool,
    pub allow_control: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HaRole {
    #[default]
    Standalone,
    Primary,
    Standby,
}

impl HaRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            HaRole::Standalone => "standalone",
            HaRole::Primary => "primary",
            HaRole::Standby => "standby",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "standalone" => Ok(HaRole::Standalone),
            "primary" => Ok(HaRole::Primary),
            "standby" => Ok(HaRole::Standby),
            other => Err(format!(
                "ha.role must be 'standalone', 'primary', or 'standby', got '{other}'"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaConfig {
    pub role: HaRole,
    pub primary_url: Option<String>,
    pub check_interval_seconds: u64,
    pub failover_after_seconds: u64,
    pub failback_delay_seconds: u64,
    pub primary_timeout_seconds: u64,
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            role: HaRole::Standalone,
            primary_url: None,
            check_interval_seconds: 15,
            failover_after_seconds: 90,
            failback_delay_seconds: 60,
            primary_timeout_seconds: 5,
        }
    }
}

/// Fallback role for reverse-proxy Forward-Auth users whose groups do not match any configured
/// group list (`"none"` by default so unmapped users never receive unintended privileges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForwardAuthDefaultRole {
    #[default]
    None,
    Viewer,
    Operator,
}

impl ForwardAuthDefaultRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            ForwardAuthDefaultRole::None => "none",
            ForwardAuthDefaultRole::Viewer => "viewer",
            ForwardAuthDefaultRole::Operator => "operator",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "deny" => Ok(ForwardAuthDefaultRole::None),
            "viewer" => Ok(ForwardAuthDefaultRole::Viewer),
            "operator" => Ok(ForwardAuthDefaultRole::Operator),
            other => Err(format!(
                "forward_auth.default_role must be 'none', 'viewer', or 'operator', got '{other}'"
            )),
        }
    }

    pub fn to_role(self) -> Option<Role> {
        match self {
            ForwardAuthDefaultRole::None => None,
            ForwardAuthDefaultRole::Viewer => Some(Role::Viewer),
            ForwardAuthDefaultRole::Operator => Some(Role::Operator),
        }
    }
}

/// Optional CIDR-verified Reverse-Proxy Forward-Auth SSO configuration (Authelia, Authentik,
/// Cloudflare Access, Tailscale, nginx/Caddy/Traefik).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardAuthConfig {
    pub enabled: bool,
    pub trusted_proxy_cidrs: Vec<String>,
    pub user_header: String,
    pub groups_header: String,
    pub admin_groups: Vec<String>,
    pub operator_groups: Vec<String>,
    pub viewer_groups: Vec<String>,
    pub default_role: ForwardAuthDefaultRole,
    pub logout_url: Option<String>,
}

impl Default for ForwardAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trusted_proxy_cidrs: Vec::new(),
            user_header: "Remote-User".to_string(),
            groups_header: "Remote-Groups".to_string(),
            admin_groups: Vec::new(),
            operator_groups: Vec::new(),
            viewer_groups: Vec::new(),
            default_role: ForwardAuthDefaultRole::None,
            logout_url: None,
        }
    }
}

impl ForwardAuthConfig {
    /// Resolve the highest matching RBAC [`Role`] from a raw reverse-proxy groups header value
    /// (splitting on `,`, `;`, or `|`). Falls back to `default_role` (`None` by default).
    pub fn resolve_role_for_groups(&self, raw_groups: Option<&str>) -> Option<Role> {
        let groups: Vec<String> = raw_groups
            .unwrap_or_default()
            .split([',', ';', '|'])
            .map(|g| g.trim().to_ascii_lowercase())
            .filter(|g| !g.is_empty())
            .collect();

        if groups
            .iter()
            .any(|g| self.admin_groups.iter().any(|a| a.eq_ignore_ascii_case(g)))
        {
            return Some(Role::Admin);
        }
        if groups.iter().any(|g| {
            self.operator_groups
                .iter()
                .any(|o| o.eq_ignore_ascii_case(g))
        }) {
            return Some(Role::Operator);
        }
        if groups
            .iter()
            .any(|g| self.viewer_groups.iter().any(|v| v.eq_ignore_ascii_case(g)))
        {
            return Some(Role::Viewer);
        }
        self.default_role.to_role()
    }
}

/// Optional fleet thermal-group coordination settings (neighbor emergency pre-cool).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThermalGroupsConfig {
    /// Default pre-cool fan floor (`0..=100`; `0` = disabled) applied to active peers in the same
    /// thermal group whenever any peer enters thermal emergency.
    pub neighbor_emergency_boost_pct: u8,
    /// Optional per-group `neighbor_emergency_boost_pct` overrides keyed by group name.
    pub groups: BTreeMap<String, u8>,
}

impl ThermalGroupsConfig {
    pub fn is_active(&self) -> bool {
        self.neighbor_emergency_boost_pct > 0 || self.groups.values().any(|&v| v > 0)
    }

    pub fn boost_pct_for_group(&self, group: &str) -> u8 {
        let needle = group.trim();
        for (k, &v) in &self.groups {
            if k.eq_ignore_ascii_case(needle) {
                return v;
            }
        }
        self.neighbor_emergency_boost_pct
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ControllerConfig {
    pub loop_interval_seconds: u64,
    pub command_timeout_seconds: u64,
    pub max_runtime_minutes: u64,
    pub debug_log_path: Option<String>,
    pub debug_log_max_mb: u64,
    pub debug_log_max_files: u32,
    pub debug_log_mode: DebugLogMode,
    pub audit_log_path: Option<String>,
    pub audit_log_max_mb: u64,
    pub ui_profile: UiProfile,
    pub ui_profile_from_env: bool,
    pub web_ui_enabled: bool,
    pub web_ui_bind: String,
    pub web_ui_control_token: Option<SecretString>,
    pub web_ui_require_auth: bool,
    pub web_ui_public_metrics_health: bool,
    pub forward_auth: Option<ForwardAuthConfig>,
    pub override_ttl_minutes: u64,
    pub config_watch_seconds: u64,
    pub mqtt: Option<MqttConfig>,
    pub ha: HaConfig,
    pub syslog: Option<SyslogConfig>,
    pub webhooks: Vec<WebhookConfig>,
    pub thermal_groups: ThermalGroupsConfig,
    pub electricity_cost_per_kwh: Option<f64>,
    pub configured_racks: Vec<String>,
    pub configured_thermal_groups: Vec<String>,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            loop_interval_seconds: 30,
            command_timeout_seconds: 20,
            max_runtime_minutes: 0,
            debug_log_path: None,
            debug_log_max_mb: 10,
            debug_log_max_files: 3,
            debug_log_mode: DebugLogMode::All,
            audit_log_path: None,
            audit_log_max_mb: 10,
            ui_profile: UiProfile::Standard,
            ui_profile_from_env: false,
            web_ui_enabled: true,
            web_ui_bind: "0.0.0.0:8080".to_string(),
            web_ui_control_token: None,
            web_ui_require_auth: false,
            web_ui_public_metrics_health: true,
            forward_auth: None,
            override_ttl_minutes: 120,
            config_watch_seconds: 15,
            mqtt: None,
            ha: HaConfig::default(),
            syslog: None,
            webhooks: Vec::new(),
            thermal_groups: ThermalGroupsConfig::default(),
            electricity_cost_per_kwh: None,
            configured_racks: Vec::new(),
            configured_thermal_groups: Vec::new(),
        }
    }
}

impl ControllerConfig {
    pub fn debug_log_max_bytes(&self) -> u64 {
        self.debug_log_max_mb.saturating_mul(1024 * 1024)
    }

    pub fn audit_log_max_bytes(&self) -> u64 {
        self.audit_log_max_mb.saturating_mul(1024 * 1024)
    }

    /// Resolve the effective `audit.jsonl` path: explicit `audit_log_path`, else sibling
    /// `audit.jsonl` alongside `debug_log_path`, else `/logs/audit.jsonl`.
    pub fn effective_audit_log_path(&self) -> std::path::PathBuf {
        if let Some(ref p) = self.audit_log_path {
            return std::path::PathBuf::from(p);
        }
        if let Some(ref dbg) = self.debug_log_path {
            let dbg_path = Path::new(dbg);
            if let Some(parent) = dbg_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                return parent.join("audit.jsonl");
            }
            return std::path::PathBuf::from("audit.jsonl");
        }
        std::path::PathBuf::from("/logs/audit.jsonl")
    }

    /// Resolve the effective `baselines.json` path: sibling alongside `debug_log_path`, else
    /// `/logs/baselines.json`.
    pub fn effective_baselines_path(&self) -> std::path::PathBuf {
        if let Some(ref dbg) = self.debug_log_path {
            let dbg_path = Path::new(dbg);
            if let Some(parent) = dbg_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                return parent.join("baselines.json");
            }
            return std::path::PathBuf::from("baselines.json");
        }
        std::path::PathBuf::from("/logs/baselines.json")
    }

    /// List enterprise backend features that are actively configured and running regardless of
    /// whether the Web UI is currently displayed in `standard` or `enterprise` mode.
    pub fn active_enterprise_features(&self) -> Vec<String> {
        let mut features = Vec::new();
        if self.forward_auth.as_ref().is_some_and(|f| f.enabled) {
            features.push("Forward-Auth SSO".to_string());
        }
        if self.syslog.as_ref().is_some_and(|s| s.enabled) {
            features.push("Syslog".to_string());
        }
        if self.audit_log_path.is_some() {
            features.push("Audit Log".to_string());
        }
        if self.webhooks.iter().any(|w| {
            w.enabled
                && matches!(
                    w.format,
                    WebhookFormat::PagerDuty
                        | WebhookFormat::Opsgenie
                        | WebhookFormat::Alertmanager
                )
        }) {
            features.push("Incident Webhooks".to_string());
        }
        if !self.configured_racks.is_empty() {
            let n = self.configured_racks.len();
            features.push(format!(
                "Rack Topology ({n} rack{})",
                if n == 1 { "" } else { "s" }
            ));
        }
        if self.thermal_groups.is_active() || !self.configured_thermal_groups.is_empty() {
            features.push("Thermal Groups".to_string());
        }
        features
    }
}

#[derive(Debug, Deserialize)]
struct RawMqttConfig {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    host: String,
    #[serde(default = "default_mqtt_port")]
    port: i64,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password_env: Option<String>,
    #[serde(default)]
    password_file: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default = "default_mqtt_discovery_prefix")]
    discovery_prefix: String,
    #[serde(default = "default_mqtt_topic_prefix")]
    topic_prefix: String,
    #[serde(default = "default_mqtt_client_id")]
    client_id: String,
    #[serde(default = "default_true")]
    publish_individual_fans: bool,
    #[serde(default)]
    allow_control: bool,
}

#[derive(Debug, Deserialize)]
struct RawHaConfig {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    primary_url: Option<String>,
    #[serde(default = "default_ha_check_interval")]
    check_interval_seconds: i64,
    #[serde(default = "default_ha_failover_after")]
    failover_after_seconds: i64,
    #[serde(default = "default_ha_failback_delay")]
    failback_delay_seconds: i64,
    #[serde(default = "default_ha_primary_timeout")]
    primary_timeout_seconds: i64,
}

#[derive(Debug, Deserialize)]
struct RawWebhookConfig {
    #[serde(default)]
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    url: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default = "default_webhook_cooldown")]
    cooldown_seconds: i64,
    #[serde(default = "default_ha_primary_timeout")]
    timeout_seconds: i64,
    #[serde(default)]
    auth_header: Option<String>,
    #[serde(default)]
    token_env: Option<String>,
    #[serde(default)]
    token_file: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    user_key_env: Option<String>,
    #[serde(default)]
    user_key_file: Option<String>,
    #[serde(default)]
    user_key: Option<String>,
    #[serde(default)]
    chat_id: Option<String>,
    #[serde(default)]
    min_level: Option<String>,
    #[serde(default)]
    events: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct RawPidConfig {
    target_temp_c: i32,
    min_fan_pct: i64,
    max_fan_pct: i64,
    #[serde(default)]
    deadband_c: Option<i32>,
    #[serde(default)]
    kp: Option<f64>,
    #[serde(default)]
    ki: Option<f64>,
    #[serde(default)]
    kd: Option<f64>,
    #[serde(default)]
    max_step_up_pct: Option<i64>,
    #[serde(default)]
    max_step_down_pct: Option<i64>,
}

#[derive(Debug, Deserialize, Clone)]
struct RawFanBand {
    temp_gte_c: i32,
    fan_pct: i64,
}

#[derive(Debug, Deserialize, Clone)]
struct RawExtraSdrSensor {
    name: String,
    #[serde(rename = "match")]
    match_pattern: String,
    #[serde(default)]
    fan_curve: Vec<RawFanBand>,
    #[serde(default)]
    emergency_threshold_c: Option<i32>,
}

#[derive(Debug, Deserialize, Clone)]
struct RawExternalSensor {
    name: String,
    #[serde(default)]
    mqtt_topic: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    metric: Option<String>,
    #[serde(default)]
    json_path: Option<String>,
    #[serde(default = "default_ha_primary_timeout")]
    timeout_seconds: i64,
    #[serde(default)]
    auth_header: Option<String>,
    #[serde(default)]
    token_env: Option<String>,
    #[serde(default)]
    token_file: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    insecure_tls: bool,
    #[serde(default = "default_stale_after_seconds")]
    stale_after_seconds: i64,
    #[serde(default = "default_stale_fan_pct")]
    stale_fan_pct: i64,
    #[serde(default)]
    fan_curve: Vec<RawFanBand>,
    #[serde(default)]
    emergency_threshold_c: Option<i32>,
}

#[derive(Debug, Deserialize, Clone)]
struct RawScheduleRule {
    #[serde(default)]
    name: String,
    #[serde(default)]
    days: Vec<String>,
    start: String,
    end: String,
    #[serde(default)]
    fan_offset_pct: i64,
    #[serde(default)]
    min_fan_pct: Option<i64>,
    #[serde(default)]
    max_fan_pct: Option<i64>,
}

#[derive(Debug, Deserialize, Clone)]
struct RawFanZone {
    fan_id: serde_json::Value,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    offset_pct: i64,
    #[serde(default)]
    min_pct: Option<i64>,
    #[serde(default)]
    max_pct: Option<i64>,
    #[serde(default)]
    sensors: Vec<String>,
    #[serde(default)]
    fan_curve: Vec<RawFanBand>,
    #[serde(default)]
    curve_interpolation: Option<String>,
    #[serde(default)]
    hysteresis_down_c: Option<i32>,
    #[serde(default)]
    min_step_hold_seconds: Option<i64>,
    #[serde(default)]
    stale_fan_pct: Option<i64>,
    #[serde(default)]
    emergency_threshold_c: Option<i32>,
    #[serde(default)]
    fans: Vec<String>,
    #[serde(default)]
    min_fan_rpm_guard: Option<i64>,
    #[serde(default)]
    max_fan_rpm_guard: Option<i64>,
}

/// Optional shared server defaults inherited by any server entry that omits the corresponding field.
#[derive(Debug, Deserialize, Default, Clone)]
struct RawServerDefaults {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    ipmi_interface: Option<String>,
    #[serde(default)]
    redfish_insecure_tls: Option<bool>,
    #[serde(default)]
    redfish_chassis_id: Option<String>,
    #[serde(default)]
    redfish_control_mode: Option<String>,
    #[serde(default)]
    redfish_profile_dwell_seconds: Option<i64>,
    #[serde(default)]
    bmc_vendor: Option<String>,
    #[serde(default)]
    supermicro_zones: Option<Vec<i64>>,
    #[serde(default)]
    supermicro_auto_mode: Option<i64>,
    #[serde(default)]
    ipmi_cipher_suite: Option<i64>,
    #[serde(default)]
    ipmi_port: Option<i64>,
    #[serde(default)]
    ipmi_privilege_level: Option<String>,
    #[serde(default)]
    ipmi_batch_mode: Option<bool>,
    #[serde(default)]
    hysteresis_down_c: Option<i32>,
    #[serde(default)]
    min_step_hold_seconds: Option<i64>,
    #[serde(default)]
    emergency_threshold_c: Option<i32>,
    #[serde(default)]
    emergency_release_delta_c: Option<i32>,
    #[serde(default)]
    reassert_static_every_loops: Option<i64>,
    #[serde(default)]
    pre_static_raw_commands: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pre_static_raw_required: Option<bool>,
    #[serde(default)]
    force_static_mode: Option<bool>,
    #[serde(default)]
    shutdown_fan_pct: Option<i64>,
    #[serde(default)]
    max_fan_rpm_guard: Option<i64>,
    #[serde(default)]
    min_fan_rpm_guard: Option<i64>,
    #[serde(default)]
    detect_failed_fans: Option<bool>,
    #[serde(default)]
    failed_fan_boost_pct: Option<i64>,
    #[serde(default)]
    command_timeout_seconds: Option<i64>,
    #[serde(default)]
    max_step_down_bands: Option<i64>,
    #[serde(default)]
    auto_damp_hunting: Option<bool>,
    #[serde(default)]
    predictive_lead_seconds: Option<i64>,
    #[serde(default)]
    inlet_temp_boost_threshold_c: Option<i32>,
    #[serde(default)]
    inlet_boost_release_delta_c: Option<i32>,
    #[serde(default)]
    inlet_fan_offset_pct: Option<i64>,
    #[serde(default)]
    exhaust_temp_boost_threshold_c: Option<i32>,
    #[serde(default)]
    exhaust_fan_offset_pct: Option<i64>,
    #[serde(default)]
    exhaust_delta_boost_c: Option<i32>,
    #[serde(default)]
    exhaust_emergency_threshold_c: Option<i32>,
    #[serde(default)]
    inlet_sensor: Option<String>,
    #[serde(default)]
    exhaust_sensor: Option<String>,
    #[serde(default)]
    curve_interpolation: Option<String>,
    #[serde(default)]
    min_fan_delta_pct: Option<i64>,
    #[serde(default)]
    control_strategy: Option<String>,
    #[serde(default)]
    pid_profile: Option<String>,
    #[serde(default)]
    pid: Option<RawPidConfig>,
    #[serde(default)]
    schedules: Option<Vec<RawScheduleRule>>,
    #[serde(default)]
    poll_power_watts: Option<bool>,
    #[serde(default)]
    poll_chassis_health: Option<bool>,
    #[serde(default)]
    poll_sel_events: Option<bool>,
    #[serde(default)]
    chassis_health_interval_seconds: Option<i64>,
    #[serde(default)]
    thermal_hints_enabled: Option<bool>,
    #[serde(default)]
    thermal_hint_skew_threshold_c: Option<i32>,
    #[serde(default)]
    rack: Option<String>,
    #[serde(default)]
    thermal_group: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    fan_curve: Option<Vec<RawFanBand>>,
}

#[derive(Debug, Deserialize)]
struct RawSyslogConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    host: String,
    #[serde(default = "default_syslog_port")]
    port: i64,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    facility: Option<serde_json::Value>,
    #[serde(default = "default_syslog_app_name")]
    app_name: String,
    #[serde(default = "default_true")]
    include_audit: bool,
    #[serde(default = "default_true")]
    include_alerts: bool,
}

#[derive(Debug, Deserialize)]
struct RawForwardAuthConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    user_header: Option<String>,
    #[serde(default)]
    groups_header: Option<String>,
    #[serde(default)]
    admin_groups: Vec<String>,
    #[serde(default)]
    operator_groups: Vec<String>,
    #[serde(default)]
    viewer_groups: Vec<String>,
    #[serde(default)]
    default_role: Option<String>,
    #[serde(default)]
    logout_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawConfig {
    #[serde(default = "default_loop_interval")]
    loop_interval_seconds: i64,
    #[serde(default = "default_command_timeout")]
    command_timeout_seconds: i64,
    #[serde(default)]
    max_runtime_minutes: i64,
    #[serde(default)]
    debug_log_path: Option<String>,
    #[serde(default = "default_debug_log_max_mb")]
    debug_log_max_mb: i64,
    #[serde(default = "default_debug_log_max_files")]
    debug_log_max_files: i64,
    #[serde(default)]
    debug_log_mode: Option<String>,
    #[serde(default)]
    audit_log_path: Option<String>,
    #[serde(default = "default_debug_log_max_mb")]
    audit_log_max_mb: i64,
    #[serde(default)]
    ui_profile: Option<String>,
    #[serde(default = "default_true")]
    web_ui_enabled: bool,
    #[serde(default = "default_web_ui_bind")]
    web_ui_bind: String,
    #[serde(default)]
    web_ui_control_token_env: Option<String>,
    #[serde(default)]
    web_ui_control_token_file: Option<String>,
    #[serde(default)]
    web_ui_control_token: Option<String>,
    #[serde(default)]
    web_ui_require_auth: bool,
    #[serde(default = "default_true")]
    web_ui_public_metrics_health: bool,
    #[serde(default)]
    forward_auth: Option<RawForwardAuthConfig>,
    #[serde(default = "default_override_ttl_minutes")]
    override_ttl_minutes: i64,
    #[serde(default = "default_config_watch_seconds")]
    config_watch_seconds: i64,
    #[serde(default)]
    defaults: Option<RawServerDefaults>,
    #[serde(default)]
    mqtt: Option<RawMqttConfig>,
    #[serde(default)]
    ha: Option<RawHaConfig>,
    #[serde(default)]
    syslog: Option<RawSyslogConfig>,
    #[serde(default)]
    webhooks: Vec<RawWebhookConfig>,
    #[serde(default)]
    thermal_groups: Option<serde_json::Value>,
    #[serde(default)]
    electricity_cost_per_kwh: Option<f64>,
    #[serde(default)]
    servers: Vec<RawServer>,
}

#[derive(Debug, Deserialize)]
struct RawServer {
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    monitor_only: Option<bool>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    ipmi_interface: Option<String>,
    #[serde(default)]
    redfish_insecure_tls: Option<bool>,
    #[serde(default)]
    redfish_chassis_id: Option<String>,
    #[serde(default)]
    redfish_control_mode: Option<String>,
    #[serde(default)]
    redfish_profile_dwell_seconds: Option<i64>,
    #[serde(default)]
    idrac_host: String,
    #[serde(default)]
    idrac_username: String,
    #[serde(default)]
    idrac_password_env: Option<String>,
    #[serde(default)]
    idrac_password_file: Option<String>,
    #[serde(default)]
    idrac_password: Option<String>,
    #[serde(default)]
    bmc_vendor: Option<String>,
    #[serde(default)]
    supermicro_zones: Option<Vec<i64>>,
    #[serde(default)]
    supermicro_auto_mode: Option<i64>,
    #[serde(default)]
    ipmi_cipher_suite: Option<i64>,
    #[serde(default)]
    ipmi_port: Option<i64>,
    #[serde(default)]
    ipmi_privilege_level: Option<String>,
    #[serde(default)]
    ipmi_batch_mode: Option<bool>,
    #[serde(default)]
    hysteresis_down_c: Option<i32>,
    #[serde(default)]
    min_step_hold_seconds: Option<i64>,
    #[serde(default)]
    emergency_threshold_c: Option<i32>,
    #[serde(default)]
    emergency_release_delta_c: Option<i32>,
    #[serde(default)]
    reassert_static_every_loops: Option<i64>,
    #[serde(default)]
    pre_static_raw_commands: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pre_static_raw_required: Option<bool>,
    #[serde(default)]
    force_static_mode: Option<bool>,
    #[serde(default)]
    shutdown_fan_pct: Option<i64>,
    #[serde(default)]
    max_fan_rpm_guard: Option<i64>,
    #[serde(default)]
    min_fan_rpm_guard: Option<i64>,
    #[serde(default)]
    detect_failed_fans: Option<bool>,
    #[serde(default)]
    failed_fan_boost_pct: Option<i64>,
    #[serde(default)]
    command_timeout_seconds: Option<i64>,
    #[serde(default)]
    max_step_down_bands: Option<i64>,
    #[serde(default)]
    auto_damp_hunting: Option<bool>,
    #[serde(default)]
    predictive_lead_seconds: Option<i64>,
    #[serde(default)]
    inlet_temp_boost_threshold_c: Option<i32>,
    #[serde(default)]
    inlet_boost_release_delta_c: Option<i32>,
    #[serde(default)]
    inlet_fan_offset_pct: Option<i64>,
    #[serde(default)]
    exhaust_temp_boost_threshold_c: Option<i32>,
    #[serde(default)]
    exhaust_fan_offset_pct: Option<i64>,
    #[serde(default)]
    exhaust_delta_boost_c: Option<i32>,
    #[serde(default)]
    exhaust_emergency_threshold_c: Option<i32>,
    #[serde(default)]
    inlet_sensor: Option<String>,
    #[serde(default)]
    exhaust_sensor: Option<String>,
    #[serde(default)]
    control_sensors: Vec<String>,
    #[serde(default)]
    extra_sdr_sensors: Vec<RawExtraSdrSensor>,
    #[serde(default)]
    external_sensors: Vec<RawExternalSensor>,
    #[serde(default)]
    curve_interpolation: Option<String>,
    #[serde(default)]
    min_fan_delta_pct: Option<i64>,
    #[serde(default)]
    control_strategy: Option<String>,
    #[serde(default)]
    pid_profile: Option<String>,
    #[serde(default)]
    pid: Option<RawPidConfig>,
    #[serde(default)]
    schedules: Option<Vec<RawScheduleRule>>,
    #[serde(default)]
    fan_zones: Vec<RawFanZone>,
    #[serde(default)]
    poll_power_watts: Option<bool>,
    #[serde(default)]
    poll_chassis_health: Option<bool>,
    #[serde(default)]
    poll_sel_events: Option<bool>,
    #[serde(default)]
    chassis_health_interval_seconds: Option<i64>,
    #[serde(default)]
    thermal_hints_enabled: Option<bool>,
    #[serde(default)]
    thermal_hint_skew_threshold_c: Option<i32>,
    #[serde(default)]
    rack: Option<String>,
    #[serde(default)]
    u_position: Option<i64>,
    #[serde(default)]
    u_height: Option<i64>,
    #[serde(default)]
    thermal_group: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    fan_curve: Option<Vec<RawFanBand>>,
}

fn default_loop_interval() -> i64 {
    30
}

fn default_command_timeout() -> i64 {
    20
}

fn default_debug_log_max_mb() -> i64 {
    10
}

fn default_debug_log_max_files() -> i64 {
    3
}

fn default_web_ui_bind() -> String {
    "0.0.0.0:8080".to_string()
}

fn default_override_ttl_minutes() -> i64 {
    120
}

fn default_mqtt_port() -> i64 {
    1883
}

fn default_mqtt_discovery_prefix() -> String {
    "homeassistant".to_string()
}

fn default_mqtt_topic_prefix() -> String {
    "dell_fan_controller".to_string()
}

fn default_mqtt_client_id() -> String {
    "dell-multi-fan-controller".to_string()
}

fn default_ha_check_interval() -> i64 {
    15
}

fn default_ha_failover_after() -> i64 {
    90
}

fn default_ha_failback_delay() -> i64 {
    60
}

fn default_ha_primary_timeout() -> i64 {
    5
}

fn default_config_watch_seconds() -> i64 {
    15
}

fn default_webhook_cooldown() -> i64 {
    300
}

fn default_stale_after_seconds() -> i64 {
    120
}

fn default_stale_fan_pct() -> i64 {
    35
}

fn default_syslog_port() -> i64 {
    514
}

fn default_syslog_app_name() -> String {
    "dell-multi-fan-controller".to_string()
}

fn default_true() -> bool {
    true
}

/// Built-in starter preset bundle for common Dell PowerEdge homelab chassis classes.
struct BuiltinPreset {
    force_static_mode: bool,
    emergency_threshold_c: i32,
    hysteresis_down_c: i32,
    min_step_hold_seconds: i64,
    max_step_down_bands: Option<i64>,
    predictive_lead_seconds: i64,
    inlet_temp_boost_threshold_c: Option<i32>,
    max_fan_rpm_guard: Option<i64>,
    fan_curve: Vec<FanBand>,
}

fn resolve_preset(raw_name: &str) -> Result<BuiltinPreset, String> {
    match raw_name.trim().to_ascii_lowercase().as_str() {
        "quiet-2u" => Ok(BuiltinPreset {
            force_static_mode: true,
            emergency_threshold_c: 74,
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            max_step_down_bands: Some(1),
            predictive_lead_seconds: 30,
            inlet_temp_boost_threshold_c: Some(30),
            max_fan_rpm_guard: Some(11500),
            fan_curve: vec![
                FanBand { temp_gte_c: 0, fan_pct: 12 },
                FanBand { temp_gte_c: 52, fan_pct: 16 },
                FanBand { temp_gte_c: 58, fan_pct: 22 },
                FanBand { temp_gte_c: 64, fan_pct: 32 },
                FanBand { temp_gte_c: 70, fan_pct: 48 },
            ],
        }),
        "balanced-1u" => Ok(BuiltinPreset {
            force_static_mode: true,
            emergency_threshold_c: 74,
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            max_step_down_bands: Some(1),
            predictive_lead_seconds: 30,
            inlet_temp_boost_threshold_c: Some(30),
            max_fan_rpm_guard: Some(9500),
            fan_curve: vec![
                FanBand { temp_gte_c: 0, fan_pct: 14 },
                FanBand { temp_gte_c: 54, fan_pct: 18 },
                FanBand { temp_gte_c: 60, fan_pct: 26 },
                FanBand { temp_gte_c: 66, fan_pct: 36 },
                FanBand { temp_gte_c: 71, fan_pct: 52 },
            ],
        }),
        "nvme-storage" => Ok(BuiltinPreset {
            force_static_mode: true,
            emergency_threshold_c: 72,
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            max_step_down_bands: Some(1),
            predictive_lead_seconds: 30,
            inlet_temp_boost_threshold_c: Some(29),
            max_fan_rpm_guard: Some(13000),
            fan_curve: vec![
                FanBand { temp_gte_c: 0, fan_pct: 25 },
                FanBand { temp_gte_c: 50, fan_pct: 30 },
                FanBand { temp_gte_c: 56, fan_pct: 38 },
                FanBand { temp_gte_c: 62, fan_pct: 48 },
                FanBand { temp_gte_c: 68, fan_pct: 62 },
            ],
        }),
        "tower-quiet" => Ok(BuiltinPreset {
            force_static_mode: true,
            emergency_threshold_c: 75,
            hysteresis_down_c: 3,
            min_step_hold_seconds: 240,
            max_step_down_bands: Some(1),
            predictive_lead_seconds: 20,
            inlet_temp_boost_threshold_c: Some(30),
            max_fan_rpm_guard: Some(6000),
            fan_curve: vec![
                FanBand { temp_gte_c: 0, fan_pct: 10 },
                FanBand { temp_gte_c: 54, fan_pct: 15 },
                FanBand { temp_gte_c: 60, fan_pct: 22 },
                FanBand { temp_gte_c: 67, fan_pct: 34 },
                FanBand { temp_gte_c: 72, fan_pct: 50 },
            ],
        }),
        other => Err(format!(
            "unknown preset '{other}' (supported: 'quiet-2u', 'balanced-1u', 'nvme-storage', 'tower-quiet')"
        )),
    }
}

pub fn sort_and_validate_bands(
    mut bands: Vec<FanBand>,
    server_name: &str,
) -> Result<Vec<FanBand>, String> {
    if bands.is_empty() {
        return Err(format!("{server_name}: fan_curve is empty"));
    }

    bands.sort_by_key(|b| b.temp_gte_c);
    for band in &bands {
        if band.fan_pct < 1 || band.fan_pct > 100 {
            return Err(format!(
                "{server_name}: fan_pct must be 1..100, got {}",
                band.fan_pct
            ));
        }
    }
    for pair in bands.windows(2) {
        if pair[1].temp_gte_c == pair[0].temp_gte_c {
            return Err(format!(
                "{server_name}: fan_curve contains duplicate temp_gte_c ({}C)",
                pair[1].temp_gte_c
            ));
        }
        if pair[1].fan_pct < pair[0].fan_pct {
            return Err(format!(
                "{server_name}: fan_curve fan_pct must be non-decreasing ({}C->{}% followed by {}C->{}%)",
                pair[0].temp_gte_c, pair[0].fan_pct, pair[1].temp_gte_c, pair[1].fan_pct
            ));
        }
    }
    Ok(bands)
}

pub fn parse_raw_sequences(
    raw_sequences: Option<&[Vec<String>]>,
    server_name: &str,
) -> Result<Vec<Vec<String>>, String> {
    let Some(sequences) = raw_sequences else {
        return Ok(Vec::new());
    };

    let mut parsed = Vec::with_capacity(sequences.len());
    for (idx, seq) in sequences.iter().enumerate() {
        if seq.is_empty() {
            return Err(format!(
                "{server_name}: pre_static_raw_commands[{idx}] must be a non-empty list"
            ));
        }

        let mut normalized = Vec::with_capacity(seq.len());
        for token in seq {
            let trimmed = token.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                return Err(format!(
                    "{server_name}: pre_static_raw_commands[{idx}] contains invalid token"
                ));
            }
            let valid_hex = trimmed.strip_prefix("0x").is_some_and(|hex| {
                (1..=2).contains(&hex.len()) && hex.chars().all(|c| c.is_ascii_hexdigit())
            });
            if !valid_hex {
                return Err(format!(
                    "{server_name}: pre_static_raw_commands[{idx}] token '{trimmed}' must be hex byte like 0x30"
                ));
            }
            normalized.push(trimmed);
        }
        parsed.push(normalized);
    }

    Ok(parsed)
}

fn resolve_optional_secret<F>(
    label: &str,
    env_key: &Option<String>,
    file_key: &Option<String>,
    inline_key: &Option<String>,
    env_lookup: &F,
    require_credentials: bool,
) -> Result<Option<SecretString>, String>
where
    F: Fn(&str) -> Option<String>,
{
    if !require_credentials {
        return Ok(None);
    }
    if let Some(env_var) = env_key {
        let env_name = env_var.trim();
        if env_name.is_empty() {
            return Err(format!("{label}_env cannot be empty"));
        }
        let val = env_lookup(env_name).unwrap_or_default();
        if val.is_empty() {
            return Err(format!(
                "{label}: environment variable '{env_name}' is not set or empty"
            ));
        }
        return Ok(Some(SecretString::new(val)));
    }
    if let Some(pw_file) = file_key {
        let file_path = pw_file.trim();
        if file_path.is_empty() {
            return Err(format!("{label}_file cannot be empty"));
        }
        let content = fs::read_to_string(file_path)
            .map_err(|e| format!("{label}: unable to read file '{file_path}': {e}"))?;
        let val = content.trim().to_string();
        if val.is_empty() {
            return Err(format!("{label}: file '{file_path}' is empty"));
        }
        return Ok(Some(SecretString::new(val)));
    }
    if let Some(direct) = inline_key {
        if direct.is_empty() {
            return Err(format!("{label} cannot be empty"));
        }
        return Ok(Some(SecretString::new(direct.clone())));
    }
    Ok(None)
}

fn resolve_password<F>(
    raw: &RawServer,
    server_name: &str,
    enabled: bool,
    local_open: bool,
    env_lookup: &F,
) -> Result<SecretString, String>
where
    F: Fn(&str) -> Option<String>,
{
    if local_open
        && raw.idrac_password_env.is_none()
        && raw.idrac_password_file.is_none()
        && raw.idrac_password.is_none()
    {
        return Ok(SecretString::new(String::new()));
    }

    if let Some(env_var) = &raw.idrac_password_env {
        let env_name = env_var.trim();
        if env_name.is_empty() {
            return Err(format!("{server_name}: idrac_password_env cannot be empty"));
        }
        let value = env_lookup(env_name).unwrap_or_default();
        if value.is_empty() && enabled && !local_open {
            return Err(format!(
                "{server_name}: environment variable '{env_name}' is not set or empty"
            ));
        }
        return Ok(SecretString::new(value));
    }

    if let Some(pw_file) = &raw.idrac_password_file {
        let file_path = pw_file.trim();
        if file_path.is_empty() {
            return Err(format!(
                "{server_name}: idrac_password_file cannot be empty"
            ));
        }
        if (!enabled || local_open) && !Path::new(file_path).exists() {
            return Ok(SecretString::new(String::new()));
        }
        let content = fs::read_to_string(file_path).map_err(|e| {
            format!("{server_name}: unable to read password file '{file_path}': {e}")
        })?;
        let master_key = env_lookup("DMFC_MASTER_KEY");
        let value = decrypt_secret_value(&content, master_key.as_deref()).map_err(|e| {
            format!("{server_name}: unable to unlock password file '{file_path}': {e}")
        })?;
        if value.is_empty() && enabled && !local_open {
            return Err(format!(
                "{server_name}: password file '{file_path}' is empty"
            ));
        }
        return Ok(SecretString::new(value));
    }

    if let Some(direct) = &raw.idrac_password {
        if direct.is_empty() && enabled && !local_open {
            return Err(format!("{server_name}: idrac_password cannot be empty"));
        }
        return Ok(SecretString::new(direct.clone()));
    }

    if enabled && !local_open {
        return Err(format!(
            "{server_name}: must set idrac_password_env, idrac_password_file, or idrac_password"
        ));
    }

    Ok(SecretString::new(String::new()))
}

fn parse_env_bool_value(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean value '{other}' (expected true/false/1/0)"
        )),
    }
}

/// Build an optional [`MqttConfig`] purely from environment variables (`MQTT_HOST`, `MQTT_PORT`,
/// `MQTT_USERNAME`, `MQTT_PASSWORD`, `MQTT_DISCOVERY_PREFIX`, `MQTT_TOPIC_PREFIX`,
/// `MQTT_CLIENT_ID`, `MQTT_PUBLISH_INDIVIDUAL_FANS`, `MQTT_ALLOW_CONTROL`, `MQTT_ENABLED`).
///
/// Used both as a zero-config fallback when `servers.json` omits `"mqtt"` (e.g., Home Assistant
/// Add-on auto-discovered Mosquitto service) and for optional MQTT publishing in `--demo-ui`.
pub fn mqtt_config_from_env<F>(env_lookup: &F) -> Result<Option<MqttConfig>, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw_enabled) = env_lookup("MQTT_ENABLED") {
        if !raw_enabled.trim().is_empty() && !parse_env_bool_value(&raw_enabled)? {
            return Ok(None);
        }
    }

    let Some(host) = env_lookup("MQTT_HOST")
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
    else {
        return Ok(None);
    };

    let port: u16 = match env_lookup("MQTT_PORT").filter(|v| !v.trim().is_empty()) {
        Some(raw_port) => raw_port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("MQTT_PORT must be 1..65535, got '{raw_port}'"))?,
        None => 1883,
    };

    let discovery_prefix = env_lookup("MQTT_DISCOVERY_PREFIX")
        .map(|v| v.trim().trim_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(default_mqtt_discovery_prefix);
    if discovery_prefix.contains('#') || discovery_prefix.contains('+') {
        return Err(
            "MQTT_DISCOVERY_PREFIX must be non-empty and cannot contain '#' or '+'".to_string(),
        );
    }

    let topic_prefix = env_lookup("MQTT_TOPIC_PREFIX")
        .map(|v| v.trim().trim_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(default_mqtt_topic_prefix);
    if topic_prefix.contains('#') || topic_prefix.contains('+') {
        return Err(
            "MQTT_TOPIC_PREFIX must be non-empty and cannot contain '#' or '+'".to_string(),
        );
    }

    let client_id = env_lookup("MQTT_CLIENT_ID")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(default_mqtt_client_id);

    let publish_individual_fans =
        match env_lookup("MQTT_PUBLISH_INDIVIDUAL_FANS").filter(|v| !v.trim().is_empty()) {
            Some(v) => parse_env_bool_value(&v)
                .map_err(|e| format!("MQTT_PUBLISH_INDIVIDUAL_FANS: {e}"))?,
            None => true,
        };

    let allow_control = match env_lookup("MQTT_ALLOW_CONTROL").filter(|v| !v.trim().is_empty()) {
        Some(v) => parse_env_bool_value(&v).map_err(|e| format!("MQTT_ALLOW_CONTROL: {e}"))?,
        None => false,
    };

    let username = env_lookup("MQTT_USERNAME")
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let password = env_lookup("MQTT_PASSWORD")
        .map(|p| p.trim_end_matches(['\r', '\n']).to_string())
        .filter(|p| !p.is_empty())
        .map(SecretString::new);

    if password.is_some() && username.is_none() {
        return Err("MQTT_USERNAME must be set when MQTT_PASSWORD is configured".to_string());
    }

    Ok(Some(MqttConfig {
        enabled: true,
        host,
        port,
        username,
        password,
        discovery_prefix,
        topic_prefix,
        client_id,
        publish_individual_fans,
        allow_control,
    }))
}

fn resolve_mqtt_config<F>(
    raw: Option<RawMqttConfig>,
    env_lookup: &F,
    require_credentials: bool,
) -> Result<Option<MqttConfig>, String>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = raw else {
        return mqtt_config_from_env(env_lookup);
    };

    if !(1..=65535).contains(&raw.port) {
        return Err(format!("mqtt.port must be 1..65535, got {}", raw.port));
    }

    let host = raw.host.trim().to_string();
    let discovery_prefix = raw.discovery_prefix.trim().trim_matches('/').to_string();
    let topic_prefix = raw.topic_prefix.trim().trim_matches('/').to_string();
    let client_id = raw.client_id.trim().to_string();

    if raw.enabled {
        if host.is_empty() {
            return Err("mqtt.host cannot be empty when mqtt.enabled is true".to_string());
        }
        if discovery_prefix.is_empty()
            || discovery_prefix.contains('#')
            || discovery_prefix.contains('+')
        {
            return Err(
                "mqtt.discovery_prefix must be non-empty and cannot contain '#' or '+'".to_string(),
            );
        }
        if topic_prefix.is_empty() || topic_prefix.contains('#') || topic_prefix.contains('+') {
            return Err(
                "mqtt.topic_prefix must be non-empty and cannot contain '#' or '+'".to_string(),
            );
        }
        if client_id.is_empty() {
            return Err("mqtt.client_id cannot be empty".to_string());
        }
    }

    let username = raw
        .username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let password = resolve_optional_secret(
        "mqtt.password",
        &raw.password_env,
        &raw.password_file,
        &raw.password,
        env_lookup,
        require_credentials && raw.enabled,
    )?;

    if raw.enabled && password.is_some() && username.is_none() {
        return Err("mqtt.username must be set when an MQTT password is configured".to_string());
    }

    Ok(Some(MqttConfig {
        enabled: raw.enabled,
        host,
        port: raw.port as u16,
        username,
        password,
        discovery_prefix,
        topic_prefix,
        client_id,
        publish_individual_fans: raw.publish_individual_fans,
        allow_control: raw.allow_control,
    }))
}

fn resolve_ha_config<F>(raw: Option<RawHaConfig>, env_lookup: &F) -> Result<HaConfig, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut cfg = HaConfig::default();

    if let Some(raw) = raw {
        if let Some(role_str) = raw.role.as_deref() {
            cfg.role = HaRole::parse(role_str)?;
        }
        cfg.primary_url = raw
            .primary_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());

        if raw.check_interval_seconds < 1 {
            return Err("ha.check_interval_seconds must be >= 1".to_string());
        }
        if raw.failover_after_seconds < 5 {
            return Err("ha.failover_after_seconds must be >= 5".to_string());
        }
        if raw.failback_delay_seconds < 5 {
            return Err("ha.failback_delay_seconds must be >= 5".to_string());
        }
        if raw.primary_timeout_seconds < 1 {
            return Err("ha.primary_timeout_seconds must be >= 1".to_string());
        }
        cfg.check_interval_seconds = raw.check_interval_seconds as u64;
        cfg.failover_after_seconds = raw.failover_after_seconds as u64;
        cfg.failback_delay_seconds = raw.failback_delay_seconds as u64;
        cfg.primary_timeout_seconds = raw.primary_timeout_seconds as u64;
    }

    if let Some(env_role) = env_lookup("HA_ROLE").filter(|v| !v.trim().is_empty()) {
        cfg.role = HaRole::parse(&env_role)?;
    }
    if let Some(env_url) = env_lookup("HA_PRIMARY_URL").filter(|v| !v.trim().is_empty()) {
        cfg.primary_url = Some(env_url.trim().to_string());
    }

    if cfg.role == HaRole::Standby {
        let Some(ref url) = cfg.primary_url else {
            return Err(
                "ha.primary_url (or HA_PRIMARY_URL) is required when ha.role is 'standby'"
                    .to_string(),
            );
        };
        crate::ha::parse_http_url(url)?;
    } else if let Some(ref url) = cfg.primary_url {
        crate::ha::parse_http_url(url)?;
    }

    Ok(cfg)
}

fn parse_syslog_facility(val: Option<&serde_json::Value>) -> Result<u8, String> {
    let Some(v) = val else {
        return Ok(16); // local0
    };
    if let Some(n) = v.as_u64() {
        if n <= 23 {
            return Ok(n as u8);
        }
        return Err(format!("syslog.facility must be 0..23, got {n}"));
    }
    if let Some(s) = v.as_str() {
        let lower = s.trim().to_ascii_lowercase();
        let code = match lower.as_str() {
            "" | "local0" => Some(16),
            "kern" => Some(0),
            "user" => Some(1),
            "mail" => Some(2),
            "daemon" => Some(3),
            "auth" => Some(4),
            "syslog" => Some(5),
            "lpr" => Some(6),
            "news" => Some(7),
            "uucp" => Some(8),
            "cron" => Some(9),
            "authpriv" => Some(10),
            "ftp" => Some(11),
            "local1" => Some(17),
            "local2" => Some(18),
            "local3" => Some(19),
            "local4" => Some(20),
            "local5" => Some(21),
            "local6" => Some(22),
            "local7" => Some(23),
            _ => lower.parse::<u8>().ok().filter(|&n| n <= 23),
        };
        if let Some(c) = code {
            return Ok(c);
        }
    }
    Err(format!(
        "syslog.facility must be 0..23 or a standard name like 'local0'..'local7', 'daemon', 'auth', got {v}"
    ))
}

fn validate_http_header_name(name: &str, label: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!("{label} cannot be empty"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!(
            "{label} contains invalid HTTP header characters: '{trimmed}'"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate an optional Forward-Auth SSO logout URL.
///
/// Accepts either:
/// - a same-origin root-relative path starting with `/` (rejecting `//` protocol-relative URLs
///   and `\` backslashes), e.g. `/outpost.goauthentik.io/sign_out`, `/oauth2/sign_out`,
///   `/cdn-cgi/access/logout`; or
/// - an explicit `https://` or `http://` URL with a valid host and no embedded userinfo (`@`),
///   e.g. `https://auth.example.com/logout`.
pub fn validate_forward_auth_logout_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("forward_auth.logout_url cannot be empty".to_string());
    }
    if trimmed.len() > 2048 {
        return Err("forward_auth.logout_url exceeds 2048 characters".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(
            "forward_auth.logout_url contains invalid whitespace, backslash, or control characters"
                .to_string(),
        );
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") {
            return Err(
                "forward_auth.logout_url must not be a protocol-relative URL ('//...')".to_string(),
            );
        }
        return Ok(trimmed.to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &trimmed["https://".len()..]
    } else if lower.starts_with("http://") {
        &trimmed["http://".len()..]
    } else {
        return Err(
            "forward_auth.logout_url must be a root-relative path (e.g. '/outpost.goauthentik.io/sign_out') or an http(s):// URL"
                .to_string(),
        );
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("forward_auth.logout_url is missing a host".to_string());
    }
    if authority.contains('@') {
        return Err("forward_auth.logout_url must not include embedded userinfo ('@')".to_string());
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err("forward_auth.logout_url has an unclosed IPv6 host bracket".to_string());
        };
        if ipv6_host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!(
                "forward_auth.logout_url has an invalid IPv6 host: '[{ipv6_host}]'"
            ));
        }
        if !after_close.is_empty() {
            let Some(port_str) = after_close.strip_prefix(':') else {
                return Err(
                    "forward_auth.logout_url has invalid characters after IPv6 host".to_string(),
                );
            };
            let Ok(port) = port_str.parse::<u16>() else {
                return Err(format!(
                    "forward_auth.logout_url has invalid port '{port_str}'"
                ));
            };
            if port == 0 {
                return Err("forward_auth.logout_url port must be 1..65535".to_string());
            }
        }
    } else {
        let (host, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(format!(
                "forward_auth.logout_url has an invalid host: '{host}'"
            ));
        }
        if let Some(port_str) = port_opt {
            let Ok(port) = port_str.parse::<u16>() else {
                return Err(format!(
                    "forward_auth.logout_url has invalid port '{port_str}'"
                ));
            };
            if port == 0 {
                return Err("forward_auth.logout_url port must be 1..65535".to_string());
            }
        }
    }

    Ok(trimmed.to_string())
}

fn resolve_forward_auth_config(
    raw: Option<RawForwardAuthConfig>,
) -> Result<Option<ForwardAuthConfig>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let cidrs: Vec<String> = raw
        .trusted_proxy_cidrs
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if raw.enabled && cidrs.is_empty() {
        return Err(
            "forward_auth.trusted_proxy_cidrs must contain at least one CIDR when forward_auth.enabled is true"
                .to_string(),
        );
    }
    parse_cidr_list(&cidrs).map_err(|e| format!("forward_auth.trusted_proxy_cidrs: {e}"))?;

    let user_header = match raw
        .user_header
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => validate_http_header_name(h, "forward_auth.user_header")?,
        None => "Remote-User".to_string(),
    };
    let groups_header = match raw
        .groups_header
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => validate_http_header_name(h, "forward_auth.groups_header")?,
        None => "Remote-Groups".to_string(),
    };

    let clean_groups = |list: Vec<String>| -> Vec<String> {
        list.into_iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .collect()
    };

    let default_role = match raw.default_role.as_deref() {
        Some(r) => ForwardAuthDefaultRole::parse(r)?,
        None => ForwardAuthDefaultRole::None,
    };

    let logout_url = match raw
        .logout_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(u) => Some(validate_forward_auth_logout_url(u)?),
        None => None,
    };

    Ok(Some(ForwardAuthConfig {
        enabled: raw.enabled,
        trusted_proxy_cidrs: cidrs,
        user_header,
        groups_header,
        admin_groups: clean_groups(raw.admin_groups),
        operator_groups: clean_groups(raw.operator_groups),
        viewer_groups: clean_groups(raw.viewer_groups),
        default_role,
        logout_url,
    }))
}

fn parse_boost_pct_value(val: &serde_json::Value, label: &str) -> Result<u8, String> {
    let Some(n) = val.as_i64() else {
        return Err(format!("{label} must be an integer 0..100, got {val}"));
    };
    if !(0..=100).contains(&n) {
        return Err(format!("{label} must be 0..100, got {n}"));
    }
    Ok(n as u8)
}

fn resolve_thermal_groups_config(
    raw: Option<serde_json::Value>,
) -> Result<ThermalGroupsConfig, String> {
    let Some(val) = raw else {
        return Ok(ThermalGroupsConfig::default());
    };
    if val.is_null() {
        return Ok(ThermalGroupsConfig::default());
    }
    let Some(obj) = val.as_object() else {
        return Err("thermal_groups must be a JSON object".to_string());
    };
    let mut cfg = ThermalGroupsConfig::default();
    for (k, v) in obj {
        if k == "neighbor_emergency_boost_pct" {
            cfg.neighbor_emergency_boost_pct =
                parse_boost_pct_value(v, "thermal_groups.neighbor_emergency_boost_pct")?;
        } else if k == "groups" {
            if v.is_null() {
                continue;
            }
            let Some(gmap) = v.as_object() else {
                return Err("thermal_groups.groups must be a JSON object".to_string());
            };
            for (gname, gval) in gmap {
                let clean = gname.trim();
                if clean.is_empty() {
                    return Err("thermal_groups.groups contains empty group name".to_string());
                }
                let pct = if let Some(sub) = gval.as_object() {
                    if let Some(bv) = sub.get("neighbor_emergency_boost_pct") {
                        parse_boost_pct_value(
                            bv,
                            &format!("thermal_groups.groups[{clean}].neighbor_emergency_boost_pct"),
                        )?
                    } else {
                        0
                    }
                } else {
                    parse_boost_pct_value(gval, &format!("thermal_groups.groups[{clean}]"))?
                };
                cfg.groups.insert(clean.to_string(), pct);
            }
        } else if let Some(sub) = v.as_object() {
            // Shorthand per-group entry: { "Rack-A": { "neighbor_emergency_boost_pct": 55 } }
            let clean = k.trim();
            if clean.is_empty() {
                continue;
            }
            if let Some(bv) = sub.get("neighbor_emergency_boost_pct") {
                let pct = parse_boost_pct_value(
                    bv,
                    &format!("thermal_groups[{clean}].neighbor_emergency_boost_pct"),
                )?;
                if clean.eq_ignore_ascii_case("default") {
                    cfg.neighbor_emergency_boost_pct = pct;
                } else {
                    cfg.groups.insert(clean.to_string(), pct);
                }
            }
        }
    }
    Ok(cfg)
}

fn resolve_syslog_config(raw: Option<RawSyslogConfig>) -> Result<Option<SyslogConfig>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !(1..=65535).contains(&raw.port) {
        return Err(format!("syslog.port must be 1..65535, got {}", raw.port));
    }
    let protocol = match raw.protocol.as_deref() {
        Some(p) => SyslogProtocol::parse(p)?,
        None => SyslogProtocol::Udp,
    };
    let facility = parse_syslog_facility(raw.facility.as_ref())?;
    let host = raw.host.trim().to_string();
    if raw.enabled && host.is_empty() {
        return Err("syslog.host cannot be empty when syslog.enabled is true".to_string());
    }
    if host.contains('\r') || host.contains('\n') || host.contains(' ') {
        return Err("syslog.host contains invalid whitespace characters".to_string());
    }
    let app_name = {
        let trimmed = raw.app_name.trim();
        if trimmed.is_empty() {
            default_syslog_app_name()
        } else {
            trimmed.to_string()
        }
    };
    if app_name.len() > 48
        || !app_name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(
            "syslog.app_name must be 1..48 printable ASCII characters with no spaces".to_string(),
        );
    }
    Ok(Some(SyslogConfig {
        enabled: raw.enabled,
        host,
        port: raw.port as u16,
        protocol,
        facility,
        app_name,
        include_audit: raw.include_audit,
        include_alerts: raw.include_alerts,
    }))
}

fn resolve_webhooks<F>(
    raw_list: Vec<RawWebhookConfig>,
    env_lookup: &F,
    require_credentials: bool,
) -> Result<Vec<WebhookConfig>, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = Vec::with_capacity(raw_list.len());
    for (idx, raw) in raw_list.into_iter().enumerate() {
        let name = if raw.name.trim().is_empty() {
            format!("webhook-{}", idx + 1)
        } else {
            raw.name.trim().to_string()
        };
        let format = match raw.format.as_deref() {
            Some(f) => WebhookFormat::parse(f)?,
            None => WebhookFormat::Generic,
        };
        if raw.cooldown_seconds < 0 {
            return Err(format!("webhooks[{name}]: cooldown_seconds must be >= 0"));
        }
        if raw.timeout_seconds < 1 {
            return Err(format!("webhooks[{name}]: timeout_seconds must be >= 1"));
        }
        let url = raw.url.trim().to_string();
        if raw.enabled {
            if url.is_empty() {
                return Err(format!(
                    "webhooks[{name}]: url cannot be empty when enabled"
                ));
            }
            crate::ha::parse_url(&url, &format!("webhooks[{name}].url"), true, "/")?;
        }
        let auth_header = raw
            .auth_header
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty());
        if let Some(ref h) = auth_header {
            if h.contains('\r') || h.contains('\n') || h.contains(':') {
                return Err(format!(
                    "webhooks[{name}]: auth_header contains invalid characters"
                ));
            }
        }
        let token = resolve_optional_secret(
            &format!("webhooks[{name}].token"),
            &raw.token_env,
            &raw.token_file,
            &raw.token,
            env_lookup,
            require_credentials && raw.enabled,
        )?;
        let user_key = resolve_optional_secret(
            &format!("webhooks[{name}].user_key"),
            &raw.user_key_env,
            &raw.user_key_file,
            &raw.user_key,
            env_lookup,
            require_credentials && raw.enabled,
        )?;
        let chat_id = raw
            .chat_id
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());

        if raw.enabled && format == WebhookFormat::Telegram && chat_id.is_none() {
            return Err(format!(
                "webhooks[{name}]: chat_id is required when format is 'telegram'"
            ));
        }

        let min_level = match raw
            .min_level
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("info") => "info".to_string(),
            Some("warn") | Some("warning") => "warn".to_string(),
            Some("crit") | Some("critical") => "crit".to_string(),
            Some(other) => {
                return Err(format!(
                    "webhooks[{name}]: min_level must be 'info', 'warn', or 'crit', got '{other}'"
                ));
            }
        };
        let events: Vec<String> = raw
            .events
            .into_iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();

        out.push(WebhookConfig {
            name,
            enabled: raw.enabled,
            url,
            format,
            cooldown_seconds: raw.cooldown_seconds as u64,
            timeout_seconds: raw.timeout_seconds as u64,
            auth_header,
            token,
            user_key,
            chat_id,
            min_level,
            events,
        });
    }
    Ok(out)
}

fn parse_fan_id_value(val: &serde_json::Value, server_name: &str) -> Result<u8, String> {
    if let Some(n) = val.as_u64() {
        if n <= 254 {
            return Ok(n as u8);
        }
        return Err(format!(
            "{server_name}: fan_zones fan_id must be 0..254 (0x00..0xfe), got {n}"
        ));
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim().to_ascii_lowercase();
        let parsed = if let Some(hex) = trimmed.strip_prefix("0x") {
            u8::from_str_radix(hex, 16)
        } else {
            trimmed.parse::<u8>()
        };
        if let Ok(id) = parsed {
            if id <= 254 {
                return Ok(id);
            }
        }
    }
    Err(format!(
        "{server_name}: fan_zones fan_id must be 0..254 or hex '0x00'..'0xfe', got {val}"
    ))
}

fn parse_raw_bands(raw_bands: &[RawFanBand], label: &str) -> Result<Vec<FanBand>, String> {
    let mut out = Vec::with_capacity(raw_bands.len());
    for b in raw_bands {
        if !(1..=100).contains(&b.fan_pct) {
            return Err(format!(
                "{label}: fan_pct must be 1..100, got {}",
                b.fan_pct
            ));
        }
        out.push(FanBand {
            temp_gte_c: b.temp_gte_c,
            fan_pct: b.fan_pct as u8,
        });
    }
    sort_and_validate_bands(out, label)
}

pub fn load_config(config_path: &Path) -> Result<(ControllerConfig, Vec<ServerConfig>), String> {
    load_config_with_env(config_path, |key| std::env::var(key).ok())
}

/// Load config structure (fan curves, hysteresis, safety settings) without requiring live credentials.
/// Used by offline tools like `--summarize-log --config <path>`.
pub fn load_config_metadata_only(
    config_path: &Path,
) -> Result<(ControllerConfig, Vec<ServerConfig>), String> {
    load_config_inner(config_path, |_| None, false)
}

pub fn load_config_with_env<F>(
    config_path: &Path,
    env_lookup: F,
) -> Result<(ControllerConfig, Vec<ServerConfig>), String>
where
    F: Fn(&str) -> Option<String>,
{
    load_config_inner(config_path, env_lookup, true)
}

/// Parse and validate a `servers.json` payload from an in-memory string.
pub fn parse_config_str_with_env<F>(
    raw_text: &str,
    source_label: &str,
    env_lookup: F,
    require_credentials: bool,
) -> Result<(ControllerConfig, Vec<ServerConfig>), String>
where
    F: Fn(&str) -> Option<String>,
{
    let raw: RawConfig = serde_json::from_str(raw_text)
        .map_err(|e| format!("Invalid JSON in '{source_label}': {e}"))?;
    validate_raw_config(raw, env_lookup, require_credentials)
}

fn load_config_inner<F>(
    config_path: &Path,
    env_lookup: F,
    require_credentials: bool,
) -> Result<(ControllerConfig, Vec<ServerConfig>), String>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_text = fs::read_to_string(config_path)
        .map_err(|e| format!("Failed to read config '{}': {e}", config_path.display()))?;
    parse_config_str_with_env(
        &raw_text,
        &config_path.display().to_string(),
        env_lookup,
        require_credentials,
    )
}

fn validate_raw_config<F>(
    raw: RawConfig,
    env_lookup: F,
    require_credentials: bool,
) -> Result<(ControllerConfig, Vec<ServerConfig>), String>
where
    F: Fn(&str) -> Option<String>,
{
    if raw.loop_interval_seconds < 1 {
        return Err("loop_interval_seconds must be >= 1".to_string());
    }
    if raw.command_timeout_seconds < 1 {
        return Err("command_timeout_seconds must be >= 1".to_string());
    }
    if raw.max_runtime_minutes < 0 {
        return Err("max_runtime_minutes must be >= 0".to_string());
    }
    if raw.debug_log_max_mb < 0 {
        return Err("debug_log_max_mb must be >= 0".to_string());
    }
    if raw.debug_log_max_files < 0 {
        return Err("debug_log_max_files must be >= 0".to_string());
    }
    if raw.audit_log_max_mb < 0 {
        return Err("audit_log_max_mb must be >= 0".to_string());
    }
    if !(1..=1440).contains(&raw.override_ttl_minutes) {
        return Err(format!(
            "override_ttl_minutes must be 1..1440, got {}",
            raw.override_ttl_minutes
        ));
    }

    let debug_log_mode = match raw.debug_log_mode.as_deref().map(str::trim) {
        None | Some("") | Some("all") => DebugLogMode::All,
        Some("changes") => DebugLogMode::Changes,
        Some(other) => {
            return Err(format!(
                "debug_log_mode must be 'all' or 'changes', got '{other}'"
            ))
        }
    };

    let debug_log_path = raw
        .debug_log_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let audit_log_path = raw
        .audit_log_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut ui_profile = match raw.ui_profile.as_deref() {
        Some(raw_prof) => UiProfile::parse(raw_prof)?,
        None => UiProfile::Standard,
    };
    let mut ui_profile_from_env = false;
    if let Some(env_prof) = env_lookup("UI_PROFILE").filter(|v| !v.trim().is_empty()) {
        ui_profile = UiProfile::parse(&env_prof)?;
        ui_profile_from_env = true;
    }

    let web_ui_bind = raw.web_ui_bind.trim().to_string();
    if web_ui_bind.is_empty() {
        return Err("web_ui_bind cannot be empty".to_string());
    }

    let web_ui_control_token = resolve_optional_secret(
        "web_ui_control_token",
        &raw.web_ui_control_token_env,
        &raw.web_ui_control_token_file,
        &raw.web_ui_control_token,
        &env_lookup,
        require_credentials,
    )?;

    if raw.config_watch_seconds < 0 {
        return Err("config_watch_seconds must be >= 0".to_string());
    }
    let mqtt = resolve_mqtt_config(raw.mqtt, &env_lookup, require_credentials)?;
    let ha = resolve_ha_config(raw.ha, &env_lookup)?;
    let syslog = resolve_syslog_config(raw.syslog)?;
    let forward_auth = resolve_forward_auth_config(raw.forward_auth)?;
    let webhooks = resolve_webhooks(raw.webhooks, &env_lookup, require_credentials)?;
    let thermal_groups = resolve_thermal_groups_config(raw.thermal_groups)?;
    let electricity_cost_per_kwh = match raw.electricity_cost_per_kwh {
        Some(v) if !v.is_finite() || !(0.0..=100.0).contains(&v) => {
            return Err(format!(
                "electricity_cost_per_kwh must be a finite number between 0 and 100, got {v}"
            ));
        }
        Some(v) if v > 0.0 => Some(v),
        _ => None,
    };

    let mut controller_config = ControllerConfig {
        loop_interval_seconds: raw.loop_interval_seconds as u64,
        command_timeout_seconds: raw.command_timeout_seconds as u64,
        max_runtime_minutes: raw.max_runtime_minutes as u64,
        debug_log_path,
        debug_log_max_mb: raw.debug_log_max_mb as u64,
        debug_log_max_files: raw.debug_log_max_files as u32,
        debug_log_mode,
        audit_log_path,
        audit_log_max_mb: raw.audit_log_max_mb as u64,
        ui_profile,
        ui_profile_from_env,
        web_ui_enabled: raw.web_ui_enabled,
        web_ui_bind,
        web_ui_control_token,
        web_ui_require_auth: raw.web_ui_require_auth,
        web_ui_public_metrics_health: raw.web_ui_public_metrics_health,
        forward_auth,
        override_ttl_minutes: raw.override_ttl_minutes as u64,
        config_watch_seconds: raw.config_watch_seconds as u64,
        mqtt,
        ha,
        syslog,
        webhooks,
        thermal_groups,
        electricity_cost_per_kwh,
        configured_racks: Vec::new(),
        configured_thermal_groups: Vec::new(),
    };

    if raw.servers.is_empty() {
        return Err("No servers found in configuration".to_string());
    }

    let defs = raw.defaults.unwrap_or_default();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut servers = Vec::with_capacity(raw.servers.len());

    for item in raw.servers {
        let name = item.name.trim().to_string();
        if name.is_empty() {
            return Err("Server entry has empty 'name'".to_string());
        }
        if !seen_names.insert(name.clone()) {
            return Err(format!(
                "Duplicate server name '{name}' in configuration (each server must have a unique name)"
            ));
        }

        let preset_name = item.preset.as_deref().or(defs.preset.as_deref());
        let preset = match preset_name {
            Some(p) if !p.trim().is_empty() => {
                Some(resolve_preset(p).map_err(|e| format!("{name}: {e}"))?)
            }
            _ => None,
        };

        let explicit_iface = item
            .ipmi_interface
            .as_deref()
            .or(defs.ipmi_interface.as_deref());
        let mut ipmi_interface = match explicit_iface {
            Some(s) => IpmiInterface::parse(s).map_err(|e| format!("{name}: {e}"))?,
            None => IpmiInterface::Lanplus,
        };
        if item.idrac_host.trim().eq_ignore_ascii_case("local") {
            ipmi_interface = IpmiInterface::Open;
        }
        let local_open = ipmi_interface == IpmiInterface::Open;
        if item.enabled && !local_open && item.idrac_host.trim().is_empty() {
            return Err(format!(
                "{name}: idrac_host is required when ipmi_interface is 'lanplus'"
            ));
        }
        if item.enabled && !local_open && item.idrac_username.trim().is_empty() {
            return Err(format!(
                "{name}: idrac_username is required when ipmi_interface is 'lanplus'"
            ));
        }

        let bmc_vendor = match item
            .bmc_vendor
            .as_deref()
            .or(defs.bmc_vendor.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_vendor) => BmcVendor::parse(raw_vendor).map_err(|e| format!("{name}: {e}"))?,
            None => BmcVendor::Dell,
        };

        let redfish_control_mode = match item
            .redfish_control_mode
            .as_deref()
            .or(defs.redfish_control_mode.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_mode) => {
                RedfishControlMode::parse(raw_mode).map_err(|e| format!("{name}: {e}"))?
            }
            None => RedfishControlMode::ReadOnly,
        };

        let redfish_profile_dwell_raw = item
            .redfish_profile_dwell_seconds
            .or(defs.redfish_profile_dwell_seconds)
            .unwrap_or(120);
        if redfish_profile_dwell_raw < 60 {
            return Err(format!(
                "{name}: redfish_profile_dwell_seconds must be >= 60, got {redfish_profile_dwell_raw}"
            ));
        }
        let redfish_profile_dwell_seconds = redfish_profile_dwell_raw as u64;

        if redfish_control_mode == RedfishControlMode::DellThermalProfile {
            if ipmi_interface != IpmiInterface::Redfish {
                return Err(format!(
                    "{name}: redfish_control_mode 'dell_thermal_profile' requires ipmi_interface 'redfish'"
                ));
            }
            if bmc_vendor != BmcVendor::Dell {
                return Err(format!(
                    "{name}: redfish_control_mode 'dell_thermal_profile' is only supported when bmc_vendor is 'dell'"
                ));
            }
            if item.monitor_only == Some(true) {
                return Err(format!(
                    "{name}: redfish_control_mode 'dell_thermal_profile' requires monitor_only: false"
                ));
            }
        }

        let monitor_only = match (
            bmc_vendor,
            ipmi_interface,
            redfish_control_mode,
            item.monitor_only,
        ) {
            (BmcVendor::Generic, _, _, Some(false)) => {
                return Err(format!(
                    "{name}: bmc_vendor 'generic' is strictly read-only telemetry (omit monitor_only or set \"monitor_only\": true)"
                ));
            }
            (_, IpmiInterface::Redfish, RedfishControlMode::ReadOnly, Some(false)) => {
                return Err(format!(
                    "{name}: ipmi_interface 'redfish' is strictly read-only telemetry by default (omit monitor_only, set \"monitor_only\": true, or opt into \"redfish_control_mode\": \"dell_thermal_profile\" for Dell iDRAC9/10)"
                ));
            }
            (BmcVendor::Generic, _, _, _)
            | (_, IpmiInterface::Redfish, RedfishControlMode::ReadOnly, _) => true,
            (_, IpmiInterface::Redfish, RedfishControlMode::DellThermalProfile, _) => false,
            (_, _, _, explicit) => explicit.unwrap_or(false),
        };
        let redfish_insecure_tls = item
            .redfish_insecure_tls
            .or(defs.redfish_insecure_tls)
            .unwrap_or(false);
        let redfish_chassis_id = item
            .redfish_chassis_id
            .as_deref()
            .or(defs.redfish_chassis_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut supermicro_zones = Vec::new();
        if let Some(raw_zones) = item
            .supermicro_zones
            .as_ref()
            .or(defs.supermicro_zones.as_ref())
        {
            if raw_zones.is_empty() {
                return Err(format!("{name}: supermicro_zones must not be empty"));
            }
            let mut seen = HashSet::new();
            for &z in raw_zones {
                if !(0..=15).contains(&z) {
                    return Err(format!(
                        "{name}: supermicro_zones entries must be 0..15, got {z}"
                    ));
                }
                let zu = z as u8;
                if seen.insert(zu) {
                    supermicro_zones.push(zu);
                }
            }
        }

        let supermicro_auto_mode = match item.supermicro_auto_mode.or(defs.supermicro_auto_mode) {
            Some(1) => {
                return Err(format!(
                    "{name}: supermicro_auto_mode cannot be 1 (Full manual mode); use 0 (Standard), 2 (Optimal), 4 (Heavy IO), etc."
                ));
            }
            Some(m) if (0..=15).contains(&m) => Some(m as u8),
            Some(m) => {
                return Err(format!(
                    "{name}: supermicro_auto_mode must be 0..15 (excluding 1), got {m}"
                ));
            }
            None => None,
        };

        let ipmi_cipher_suite = match item.ipmi_cipher_suite.or(defs.ipmi_cipher_suite) {
            Some(v) if (0..=17).contains(&v) => Some(v as u8),
            Some(v) => return Err(format!("{name}: ipmi_cipher_suite must be 0..17, got {v}")),
            None => None,
        };

        let ipmi_port = match item.ipmi_port.or(defs.ipmi_port) {
            Some(v) if (1..=65535).contains(&v) => Some(v as u16),
            Some(v) => return Err(format!("{name}: ipmi_port must be 1..65535, got {v}")),
            None => None,
        };

        let ipmi_privilege_level = match item
            .ipmi_privilege_level
            .as_deref()
            .or(defs.ipmi_privilege_level.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_priv) => {
                Some(IpmiPrivilegeLevel::parse(raw_priv).map_err(|e| format!("{name}: {e}"))?)
            }
            None => None,
        };

        let ipmi_batch_mode = item
            .ipmi_batch_mode
            .or(defs.ipmi_batch_mode)
            .unwrap_or(false);

        let pre_static_raw_commands = parse_raw_sequences(
            item.pre_static_raw_commands
                .as_deref()
                .or(defs.pre_static_raw_commands.as_deref()),
            &name,
        )?;
        let pre_static_raw_required = item
            .pre_static_raw_required
            .or(defs.pre_static_raw_required)
            .unwrap_or(false);

        let force_static_mode = item
            .force_static_mode
            .or(defs.force_static_mode)
            .or_else(|| preset.as_ref().map(|p| p.force_static_mode))
            .unwrap_or(false);

        let hysteresis_down_c = item
            .hysteresis_down_c
            .or(defs.hysteresis_down_c)
            .or_else(|| preset.as_ref().map(|p| p.hysteresis_down_c))
            .unwrap_or(2);

        let min_step_hold_raw = item
            .min_step_hold_seconds
            .or(defs.min_step_hold_seconds)
            .or_else(|| preset.as_ref().map(|p| p.min_step_hold_seconds))
            .unwrap_or(180);
        if min_step_hold_raw < 0 {
            return Err(format!("{name}: min_step_hold_seconds must be >= 0"));
        }
        let min_step_hold_seconds = min_step_hold_raw as u64;

        let emergency_threshold_c = item
            .emergency_threshold_c
            .or(defs.emergency_threshold_c)
            .or_else(|| preset.as_ref().map(|p| p.emergency_threshold_c))
            .unwrap_or(72);

        let emergency_release_delta_c = item
            .emergency_release_delta_c
            .or(defs.emergency_release_delta_c)
            .unwrap_or(4);

        let reassert_raw = item
            .reassert_static_every_loops
            .or(defs.reassert_static_every_loops)
            .unwrap_or(10);
        let reassert_static_every_loops = if reassert_raw < 1 {
            1
        } else {
            reassert_raw as u32
        };

        let control_strategy = match item
            .control_strategy
            .as_deref()
            .or(defs.control_strategy.as_deref())
        {
            Some(s) => ControlStrategy::parse(s).map_err(|e| format!("{name}: {e}"))?,
            None => ControlStrategy::Curve,
        };

        let pid_profile = match item.pid_profile.as_deref().or(defs.pid_profile.as_deref()) {
            Some(s) if !s.trim().is_empty() => {
                Some(PidProfile::parse(s).map_err(|e| format!("{name}: {e}"))?)
            }
            _ => None,
        };

        let raw_pid = item.pid.as_ref().or(defs.pid.as_ref());
        let pid = match raw_pid {
            Some(p) => {
                if !(1..=100).contains(&p.min_fan_pct) || !(1..=100).contains(&p.max_fan_pct) {
                    return Err(format!("{name}: pid min/max_fan_pct must be 1..100"));
                }
                if p.min_fan_pct > p.max_fan_pct {
                    return Err(format!(
                        "{name}: pid min_fan_pct ({}) must be <= max_fan_pct ({})",
                        p.min_fan_pct, p.max_fan_pct
                    ));
                }
                if !monitor_only && p.target_temp_c >= emergency_threshold_c {
                    return Err(format!(
                        "{name}: pid target_temp_c ({}C) must be strictly lower than emergency_threshold_c ({}C)",
                        p.target_temp_c, emergency_threshold_c
                    ));
                }
                let (def_db, def_kp, def_ki, def_kd, def_up, def_down) =
                    pid_profile.unwrap_or(PidProfile::Balanced).defaults();
                let deadband_c = p.deadband_c.unwrap_or(def_db);
                let kp = p.kp.unwrap_or(def_kp);
                let ki = p.ki.unwrap_or(def_ki);
                let kd = p.kd.unwrap_or(def_kd);
                let max_step_up_pct = p.max_step_up_pct.unwrap_or(def_up);
                let max_step_down_pct = p.max_step_down_pct.unwrap_or(def_down);

                if deadband_c < 0 {
                    return Err(format!("{name}: pid deadband_c must be >= 0"));
                }
                if !(1..=50).contains(&max_step_up_pct) || !(1..=50).contains(&max_step_down_pct) {
                    return Err(format!("{name}: pid max_step_up/down_pct must be 1..50"));
                }
                if kp < 0.0 || ki < 0.0 || kd < 0.0 {
                    return Err(format!("{name}: pid kp/ki/kd must be >= 0"));
                }
                Some(PidConfig {
                    target_temp_c: p.target_temp_c,
                    min_fan_pct: p.min_fan_pct as u8,
                    max_fan_pct: p.max_fan_pct as u8,
                    deadband_c,
                    kp,
                    ki,
                    kd,
                    max_step_up_pct: max_step_up_pct as u8,
                    max_step_down_pct: max_step_down_pct as u8,
                })
            }
            None => None,
        };

        if control_strategy == ControlStrategy::Pid && !monitor_only && pid.is_none() {
            return Err(format!(
                "{name}: 'pid' configuration block is required when control_strategy is 'pid'"
            ));
        }

        let curve_interpolation = match item
            .curve_interpolation
            .as_deref()
            .or(defs.curve_interpolation.as_deref())
        {
            Some(s) => CurveInterpolation::parse(s).map_err(|e| format!("{name}: {e}"))?,
            None => CurveInterpolation::Step,
        };
        let min_fan_delta_raw = item
            .min_fan_delta_pct
            .or(defs.min_fan_delta_pct)
            .unwrap_or(2);
        if !(1..=25).contains(&min_fan_delta_raw) {
            return Err(format!(
                "{name}: min_fan_delta_pct must be 1..25, got {min_fan_delta_raw}"
            ));
        }
        let min_fan_delta_pct = min_fan_delta_raw as u8;

        let raw_curve_source = item.fan_curve.as_deref().or(defs.fan_curve.as_deref());
        let mut raw_bands = Vec::new();
        if let Some(list) = raw_curve_source {
            for b in list {
                if !(1..=100).contains(&b.fan_pct) {
                    return Err(format!("{name}: fan_pct must be 1..100, got {}", b.fan_pct));
                }
                raw_bands.push(FanBand {
                    temp_gte_c: b.temp_gte_c,
                    fan_pct: b.fan_pct as u8,
                });
            }
        } else if let Some(ref p) = preset {
            raw_bands = p.fan_curve.clone();
        }

        let mut fan_zones = Vec::with_capacity(item.fan_zones.len());
        let mut seen_fan_ids = HashSet::new();
        for raw_zone in &item.fan_zones {
            let fan_id = parse_fan_id_value(&raw_zone.fan_id, &name)?;
            if !seen_fan_ids.insert(fan_id) {
                return Err(format!(
                    "{name}: duplicate fan_zones entry for fan_id 0x{fan_id:02x}"
                ));
            }
            if !(-50..=50).contains(&raw_zone.offset_pct) {
                return Err(format!(
                    "{name}: fan_zones[0x{fan_id:02x}] offset_pct must be -50..50"
                ));
            }
            let min_pct = match raw_zone.min_pct {
                Some(v) if (1..=100).contains(&v) => Some(v as u8),
                Some(v) => {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] min_pct must be 1..100, got {v}"
                    ))
                }
                None => None,
            };
            let max_pct = match raw_zone.max_pct {
                Some(v) if (1..=100).contains(&v) => Some(v as u8),
                Some(v) => {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] max_pct must be 1..100, got {v}"
                    ))
                }
                None => None,
            };
            if let (Some(mn), Some(mx)) = (min_pct, max_pct) {
                if mn > mx {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] min_pct ({mn}) must be <= max_pct ({mx})"
                    ));
                }
            }

            let zone_name = raw_zone
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let zone_sensors: Vec<String> = raw_zone
                .sensors
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let zone_curve = if raw_zone.fan_curve.is_empty() {
                Vec::new()
            } else {
                parse_raw_bands(
                    &raw_zone.fan_curve,
                    &format!("{name}.fan_zones[0x{fan_id:02x}]"),
                )?
            };
            if !zone_curve.is_empty() && zone_sensors.is_empty() {
                return Err(format!(
                    "{name}: fan_zones[0x{fan_id:02x}] with fan_curve requires non-empty 'sensors'"
                ));
            }
            if zone_curve.is_empty() && !zone_sensors.is_empty() {
                return Err(format!(
                    "{name}: fan_zones[0x{fan_id:02x}] with 'sensors' requires a non-empty 'fan_curve'"
                ));
            }
            let zone_interp = match raw_zone
                .curve_interpolation
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(s) => Some(
                    CurveInterpolation::parse(s)
                        .map_err(|e| format!("{name}.fan_zones[0x{fan_id:02x}]: {e}"))?,
                ),
                None => None,
            };
            if let Some(h) = raw_zone.hysteresis_down_c {
                if h < 0 {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] hysteresis_down_c must be >= 0"
                    ));
                }
            }
            let zone_dwell = match raw_zone.min_step_hold_seconds {
                Some(v) if v >= 0 => Some(v as u64),
                Some(v) => {
                    let msg = format!(
                        "{name}: fan_zones[0x{fan_id:02x}] min_step_hold_seconds must be >= 0, got {v}"
                    );
                    return Err(msg);
                }
                None => None,
            };
            let zone_stale_fan_pct = match raw_zone.stale_fan_pct {
                Some(v) if (1..=100).contains(&v) => Some(v as u8),
                Some(v) => {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] stale_fan_pct must be 1..100, got {v}"
                    ))
                }
                None => None,
            };
            let zone_fans: Vec<String> = raw_zone
                .fans
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let zone_min_rpm = match raw_zone.min_fan_rpm_guard {
                Some(v) if v >= 0 => Some(v as u32),
                Some(v) => {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] min_fan_rpm_guard must be >= 0, got {v}"
                    ))
                }
                None => None,
            };
            let zone_max_rpm = match raw_zone.max_fan_rpm_guard {
                Some(v) if v >= 0 => Some(v as u32),
                Some(v) => {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] max_fan_rpm_guard must be >= 0, got {v}"
                    ))
                }
                None => None,
            };
            if let (Some(mn), Some(mx)) = (zone_min_rpm, zone_max_rpm) {
                if mn > mx {
                    return Err(format!(
                        "{name}: fan_zones[0x{fan_id:02x}] min_fan_rpm_guard ({mn}) must be <= max_fan_rpm_guard ({mx})"
                    ));
                }
            }

            fan_zones.push(FanZoneConfig {
                fan_id,
                name: zone_name,
                offset_pct: raw_zone.offset_pct as i8,
                min_pct,
                max_pct,
                sensors: zone_sensors,
                fan_curve: zone_curve,
                curve_interpolation: zone_interp,
                hysteresis_down_c: raw_zone.hysteresis_down_c,
                min_step_hold_seconds: zone_dwell,
                stale_fan_pct: zone_stale_fan_pct,
                emergency_threshold_c: raw_zone.emergency_threshold_c,
                fans: zone_fans,
                min_fan_rpm_guard: zone_min_rpm,
                max_fan_rpm_guard: zone_max_rpm,
            });
        }

        let effective_sm_zones: &[u8] = if supermicro_zones.is_empty() {
            &[0, 1]
        } else {
            &supermicro_zones
        };
        let all_sm_zones_independent = bmc_vendor == BmcVendor::Supermicro
            && effective_sm_zones.iter().all(|z| {
                fan_zones
                    .iter()
                    .any(|fz| fz.fan_id == *z && fz.is_independent())
            });
        let explicit_top_level_curve = !raw_bands.is_empty();
        let top_level_curve_unused = all_sm_zones_independent && explicit_top_level_curve;

        // In PID mode, fan_curve is optional — synthesize a safe 2-band fallback for UI/emergency/shutdown floor.
        if raw_bands.is_empty() && control_strategy == ControlStrategy::Pid && !monitor_only {
            if let Some(ref p) = pid {
                raw_bands.push(FanBand {
                    temp_gte_c: 0,
                    fan_pct: p.min_fan_pct,
                });
                raw_bands.push(FanBand {
                    temp_gte_c: emergency_threshold_c,
                    fan_pct: p.max_fan_pct,
                });
            }
        }
        // When all Supermicro zones have independent curves, top-level fan_curve may be omitted.
        if raw_bands.is_empty() && all_sm_zones_independent && !monitor_only {
            if let Some(first_zone) = fan_zones.iter().find(|fz| fz.is_independent()) {
                raw_bands = first_zone.fan_curve.clone();
            }
        }
        // When Dell Redfish thermal-profile control is active and fan_curve is omitted,
        // synthesize a safe 4-band curve for mapping temperatures to discrete Dell Thermal Profiles.
        if raw_bands.is_empty()
            && !monitor_only
            && ipmi_interface == IpmiInterface::Redfish
            && bmc_vendor == BmcVendor::Dell
            && redfish_control_mode == RedfishControlMode::DellThermalProfile
        {
            raw_bands = vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 15,
                },
                FanBand {
                    temp_gte_c: (emergency_threshold_c - 22).max(40),
                    fan_pct: 30,
                },
                FanBand {
                    temp_gte_c: (emergency_threshold_c - 12).max(50),
                    fan_pct: 50,
                },
                FanBand {
                    temp_gte_c: (emergency_threshold_c - 5).max(58),
                    fan_pct: 70,
                },
            ];
        }
        // In monitor_only mode, fan_curve is optional (0 IPMI writes will ever be sent).
        let fan_curve = if monitor_only && raw_bands.is_empty() {
            Vec::new()
        } else {
            sort_and_validate_bands(raw_bands, &name)?
        };

        let predictive_lead_raw = item
            .predictive_lead_seconds
            .or(defs.predictive_lead_seconds)
            .or_else(|| preset.as_ref().map(|p| p.predictive_lead_seconds))
            .unwrap_or(0);
        if !(0..=180).contains(&predictive_lead_raw) {
            return Err(format!(
                "{name}: predictive_lead_seconds must be 0..180, got {predictive_lead_raw}"
            ));
        }

        let inlet_temp_boost_threshold_c = item
            .inlet_temp_boost_threshold_c
            .or(defs.inlet_temp_boost_threshold_c)
            .or_else(|| preset.as_ref().and_then(|p| p.inlet_temp_boost_threshold_c));

        let inlet_boost_release_delta_c = item
            .inlet_boost_release_delta_c
            .or(defs.inlet_boost_release_delta_c)
            .unwrap_or(2);
        if inlet_boost_release_delta_c < 0 {
            return Err(format!(
                "{name}: inlet_boost_release_delta_c must be >= 0, got {inlet_boost_release_delta_c}"
            ));
        }

        let inlet_fan_offset_raw = item
            .inlet_fan_offset_pct
            .or(defs.inlet_fan_offset_pct)
            .unwrap_or(5);
        if !(1..=50).contains(&inlet_fan_offset_raw) {
            return Err(format!(
                "{name}: inlet_fan_offset_pct must be 1..50, got {inlet_fan_offset_raw}"
            ));
        }

        let exhaust_temp_boost_threshold_c = item
            .exhaust_temp_boost_threshold_c
            .or(defs.exhaust_temp_boost_threshold_c);
        let exhaust_fan_offset_raw = item
            .exhaust_fan_offset_pct
            .or(defs.exhaust_fan_offset_pct)
            .unwrap_or(5);
        if !(1..=50).contains(&exhaust_fan_offset_raw) {
            return Err(format!(
                "{name}: exhaust_fan_offset_pct must be 1..50, got {exhaust_fan_offset_raw}"
            ));
        }
        let exhaust_delta_boost_c = item.exhaust_delta_boost_c.or(defs.exhaust_delta_boost_c);
        if let Some(d) = exhaust_delta_boost_c {
            if d < 1 {
                return Err(format!(
                    "{name}: exhaust_delta_boost_c must be >= 1, got {d}"
                ));
            }
        }
        let exhaust_emergency_threshold_c = item
            .exhaust_emergency_threshold_c
            .or(defs.exhaust_emergency_threshold_c);

        let shutdown_fan_pct = match item.shutdown_fan_pct.or(defs.shutdown_fan_pct) {
            Some(val) if (1..=100).contains(&val) => Some(val as u8),
            Some(val) => {
                return Err(format!(
                    "{name}: shutdown_fan_pct must be 1..100, got {val}"
                ))
            }
            None => None,
        };

        let max_fan_rpm_guard = match item
            .max_fan_rpm_guard
            .or(defs.max_fan_rpm_guard)
            .or_else(|| preset.as_ref().and_then(|p| p.max_fan_rpm_guard))
        {
            Some(v) if v >= 0 => Some(v as u32),
            Some(v) => return Err(format!("{name}: max_fan_rpm_guard must be >= 0, got {v}")),
            None => None,
        };

        let min_fan_rpm_guard = match item.min_fan_rpm_guard.or(defs.min_fan_rpm_guard) {
            Some(v) if v >= 0 => Some(v as u32),
            Some(v) => return Err(format!("{name}: min_fan_rpm_guard must be >= 0, got {v}")),
            None => None,
        };
        if let (Some(min_g), Some(max_g)) = (min_fan_rpm_guard, max_fan_rpm_guard) {
            if min_g > max_g {
                return Err(format!(
                    "{name}: min_fan_rpm_guard ({min_g}) must be <= max_fan_rpm_guard ({max_g})"
                ));
            }
        }

        let detect_failed_fans = item
            .detect_failed_fans
            .or(defs.detect_failed_fans)
            .unwrap_or(true);
        let failed_fan_boost_raw = item
            .failed_fan_boost_pct
            .or(defs.failed_fan_boost_pct)
            .unwrap_or(20);
        if !(0..=100).contains(&failed_fan_boost_raw) {
            return Err(format!(
                "{name}: failed_fan_boost_pct must be 0..100, got {failed_fan_boost_raw}"
            ));
        }

        let command_timeout_seconds = match item
            .command_timeout_seconds
            .or(defs.command_timeout_seconds)
        {
            Some(v) if v > 0 => Some(v as u64),
            _ => None,
        };

        let max_step_down_bands = match item
            .max_step_down_bands
            .or(defs.max_step_down_bands)
            .or_else(|| preset.as_ref().and_then(|p| p.max_step_down_bands))
        {
            Some(v) if v >= 1 => Some(v as usize),
            Some(v) => return Err(format!("{name}: max_step_down_bands must be >= 1, got {v}")),
            None => None,
        };

        let auto_damp_hunting = item
            .auto_damp_hunting
            .or(defs.auto_damp_hunting)
            .unwrap_or(true);

        let idrac_password = if require_credentials {
            resolve_password(&item, &name, item.enabled, local_open, &env_lookup)?
        } else {
            SecretString::new(String::new())
        };

        let inlet_sensor = item
            .inlet_sensor
            .as_deref()
            .or(defs.inlet_sensor.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let exhaust_sensor = item
            .exhaust_sensor
            .as_deref()
            .or(defs.exhaust_sensor.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let control_sensors: Vec<String> = item
            .control_sensors
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mut extra_sdr_sensors = Vec::with_capacity(item.extra_sdr_sensors.len());
        for raw_sdr in item.extra_sdr_sensors {
            let sname = raw_sdr.name.trim().to_string();
            let pattern = raw_sdr.match_pattern.trim().to_string();
            if sname.is_empty() || pattern.is_empty() {
                return Err(format!(
                    "{name}: extra_sdr_sensors entries require non-empty 'name' and 'match'"
                ));
            }
            let curve = if raw_sdr.fan_curve.is_empty() {
                Vec::new()
            } else {
                parse_raw_bands(&raw_sdr.fan_curve, &format!("{name}.extra_sdr[{sname}]"))?
            };
            extra_sdr_sensors.push(ExtraSdrSensorConfig {
                name: sname,
                match_pattern: pattern,
                fan_curve: curve,
                emergency_threshold_c: raw_sdr.emergency_threshold_c,
            });
        }

        let mut external_sensors = Vec::with_capacity(item.external_sensors.len());
        for raw_ext in item.external_sensors {
            let sname = raw_ext.name.trim().to_string();
            if sname.is_empty() {
                return Err(format!(
                    "{name}: external_sensors entry requires non-empty 'name'"
                ));
            }
            if raw_ext.stale_after_seconds < 5 {
                return Err(format!(
                    "{name}.external[{sname}]: stale_after_seconds must be >= 5"
                ));
            }
            if !(1..=100).contains(&raw_ext.stale_fan_pct) {
                return Err(format!(
                    "{name}.external[{sname}]: stale_fan_pct must be 1..100"
                ));
            }
            let source = match (
                raw_ext
                    .mqtt_topic
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                raw_ext
                    .url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                (Some(topic), None) => ExternalSensorSource::Mqtt {
                    topic: topic.to_string(),
                    json_path: raw_ext
                        .json_path
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                },
                (None, Some(url)) => {
                    crate::ha::parse_url(url, &format!("{name}.external[{sname}].url"), true, "/")?;
                    let fmt = match raw_ext.format.as_deref() {
                        Some(f) => ExternalSensorFormat::parse(f)
                            .map_err(|e| format!("{name}.external[{sname}]: {e}"))?,
                        None => ExternalSensorFormat::Plain,
                    };
                    if raw_ext.timeout_seconds < 1 {
                        return Err(format!(
                            "{name}.external[{sname}]: timeout_seconds must be >= 1"
                        ));
                    }
                    if fmt == ExternalSensorFormat::Prometheus
                        && raw_ext
                            .metric
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or_default()
                            .is_empty()
                    {
                        return Err(format!(
                            "{name}.external[{sname}]: 'metric' is required when format is 'prometheus'"
                        ));
                    }
                    let auth_header = raw_ext
                        .auth_header
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    if let Some(ref hdr) = auth_header {
                        if hdr.contains(':') || hdr.contains('\r') || hdr.contains('\n') {
                            return Err(format!(
                                "{name}.external[{sname}]: invalid auth_header '{hdr}'"
                            ));
                        }
                    }
                    let token = resolve_optional_secret(
                        &format!("{name}.external[{sname}].token"),
                        &raw_ext.token_env,
                        &raw_ext.token_file,
                        &raw_ext.token,
                        &env_lookup,
                        require_credentials && item.enabled,
                    )?;
                    ExternalSensorSource::Http {
                        url: url.to_string(),
                        format: fmt,
                        metric: raw_ext
                            .metric
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        json_path: raw_ext
                            .json_path
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        timeout_seconds: raw_ext.timeout_seconds as u64,
                        auth_header,
                        token,
                        insecure_tls: raw_ext.insecure_tls,
                    }
                }
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "{name}.external[{sname}]: set either 'mqtt_topic' or 'url', not both"
                    ))
                }
                (None, None) => {
                    return Err(format!(
                        "{name}.external[{sname}]: must set either 'mqtt_topic' or 'url'"
                    ))
                }
            };
            let curve = if raw_ext.fan_curve.is_empty() {
                Vec::new()
            } else {
                parse_raw_bands(&raw_ext.fan_curve, &format!("{name}.external[{sname}]"))?
            };
            external_sensors.push(ExternalSensorConfig {
                name: sname,
                source,
                stale_after_seconds: raw_ext.stale_after_seconds as u64,
                stale_fan_pct: raw_ext.stale_fan_pct as u8,
                fan_curve: curve,
                emergency_threshold_c: raw_ext.emergency_threshold_c,
            });
        }

        let raw_schedules = item
            .schedules
            .as_deref()
            .or(defs.schedules.as_deref())
            .unwrap_or(&[]);
        let mut schedules = Vec::with_capacity(raw_schedules.len());
        for (idx, raw_sched) in raw_schedules.iter().enumerate() {
            let sname = if raw_sched.name.trim().is_empty() {
                format!("schedule-{}", idx + 1)
            } else {
                raw_sched.name.trim().to_string()
            };
            let start_minute = parse_hhmm(&raw_sched.start)
                .map_err(|e| format!("{name}.schedules[{sname}]: {e}"))?;
            let end_minute = parse_hhmm(&raw_sched.end)
                .map_err(|e| format!("{name}.schedules[{sname}]: {e}"))?;
            let mut days = Vec::with_capacity(raw_sched.days.len());
            for d in &raw_sched.days {
                days.push(parse_weekday(d).map_err(|e| format!("{name}.schedules[{sname}]: {e}"))?);
            }
            if !(-50..=50).contains(&raw_sched.fan_offset_pct) {
                return Err(format!(
                    "{name}.schedules[{sname}]: fan_offset_pct must be -50..50"
                ));
            }
            let min_fan_pct = match raw_sched.min_fan_pct {
                Some(v) if (1..=100).contains(&v) => Some(v as u8),
                Some(v) => {
                    return Err(format!(
                        "{name}.schedules[{sname}]: min_fan_pct must be 1..100, got {v}"
                    ))
                }
                None => None,
            };
            let max_fan_pct = match raw_sched.max_fan_pct {
                Some(v) if (1..=100).contains(&v) => Some(v as u8),
                Some(v) => {
                    return Err(format!(
                        "{name}.schedules[{sname}]: max_fan_pct must be 1..100, got {v}"
                    ))
                }
                None => None,
            };
            if let (Some(mn), Some(mx)) = (min_fan_pct, max_fan_pct) {
                if mn > mx {
                    return Err(format!(
                        "{name}.schedules[{sname}]: min_fan_pct ({mn}) must be <= max_fan_pct ({mx})"
                    ));
                }
            }
            schedules.push(ScheduleRule {
                name: sname,
                days,
                start_minute,
                end_minute,
                fan_offset_pct: raw_sched.fan_offset_pct as i8,
                min_fan_pct,
                max_fan_pct,
            });
        }

        let poll_power_watts = item
            .poll_power_watts
            .or(defs.poll_power_watts)
            .unwrap_or(false);
        let poll_chassis_health = item
            .poll_chassis_health
            .or(defs.poll_chassis_health)
            .unwrap_or(false);
        let poll_sel_events = item
            .poll_sel_events
            .or(defs.poll_sel_events)
            .unwrap_or(false);
        let chassis_health_interval_raw = item
            .chassis_health_interval_seconds
            .or(defs.chassis_health_interval_seconds)
            .unwrap_or(300);
        if chassis_health_interval_raw < 60 {
            return Err(format!(
                "{name}: chassis_health_interval_seconds must be >= 60, got {chassis_health_interval_raw}"
            ));
        }
        let chassis_health_interval_seconds = chassis_health_interval_raw as u64;
        let thermal_hints_enabled = item
            .thermal_hints_enabled
            .or(defs.thermal_hints_enabled)
            .unwrap_or(true);
        let thermal_hint_skew_threshold_c = item
            .thermal_hint_skew_threshold_c
            .or(defs.thermal_hint_skew_threshold_c);
        if let Some(th) = thermal_hint_skew_threshold_c {
            if !(4..=40).contains(&th) {
                return Err(format!(
                    "{name}: thermal_hint_skew_threshold_c must be 4..40, got {th}"
                ));
            }
        }

        let rack = item
            .rack
            .as_deref()
            .or(defs.rack.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let u_position = match item.u_position {
            Some(v) if (1..=60).contains(&v) => Some(v as u8),
            Some(v) => return Err(format!("{name}: u_position must be 1..60, got {v}")),
            None => None,
        };
        let u_height = match item.u_height {
            Some(v) if (1..=8).contains(&v) => Some(v as u8),
            Some(v) => return Err(format!("{name}: u_height must be 1..8, got {v}")),
            None => None,
        };
        let thermal_group = item
            .thermal_group
            .as_deref()
            .or(defs.thermal_group.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut tags = Vec::new();
        let mut seen_tags = HashSet::new();
        let raw_tags = item.tags.as_deref().or(defs.tags.as_deref()).unwrap_or(&[]);
        for t in raw_tags {
            let trimmed = t.trim();
            if !trimmed.is_empty() && seen_tags.insert(trimmed.to_ascii_lowercase()) {
                tags.push(trimmed.to_string());
            }
        }

        servers.push(ServerConfig {
            name,
            enabled: item.enabled,
            monitor_only,
            bmc_vendor,
            supermicro_zones,
            supermicro_auto_mode,
            ipmi_interface,
            redfish_insecure_tls,
            redfish_chassis_id,
            redfish_control_mode,
            redfish_profile_dwell_seconds,
            idrac_host: item.idrac_host,
            idrac_username: item.idrac_username,
            idrac_password,
            ipmi_cipher_suite,
            ipmi_port,
            ipmi_privilege_level,
            ipmi_batch_mode,
            hysteresis_down_c,
            min_step_hold_seconds,
            emergency_threshold_c,
            emergency_release_delta_c,
            reassert_static_every_loops,
            pre_static_raw_commands,
            pre_static_raw_required,
            force_static_mode,
            shutdown_fan_pct,
            max_fan_rpm_guard,
            min_fan_rpm_guard,
            detect_failed_fans,
            failed_fan_boost_pct: failed_fan_boost_raw as u8,
            command_timeout_seconds,
            max_step_down_bands,
            auto_damp_hunting,
            predictive_lead_seconds: predictive_lead_raw as u64,
            inlet_temp_boost_threshold_c,
            inlet_boost_release_delta_c,
            inlet_fan_offset_pct: inlet_fan_offset_raw as u8,
            exhaust_temp_boost_threshold_c,
            exhaust_fan_offset_pct: exhaust_fan_offset_raw as u8,
            exhaust_delta_boost_c,
            exhaust_emergency_threshold_c,
            inlet_sensor,
            exhaust_sensor,
            control_sensors,
            extra_sdr_sensors,
            external_sensors,
            curve_interpolation,
            min_fan_delta_pct,
            control_strategy,
            pid_profile,
            pid,
            schedules,
            fan_zones,
            top_level_curve_unused,
            poll_power_watts,
            poll_chassis_health,
            poll_sel_events,
            chassis_health_interval_seconds,
            thermal_hints_enabled,
            thermal_hint_skew_threshold_c,
            rack,
            u_position,
            u_height,
            thermal_group,
            tags,
            fan_curve,
        });
    }

    let mut seen_racks = HashSet::new();
    let mut seen_groups = HashSet::new();
    for srv in &servers {
        if let Some(ref r) = srv.rack {
            if seen_racks.insert(r.to_ascii_lowercase()) {
                controller_config.configured_racks.push(r.clone());
            }
        }
        if let Some(ref g) = srv.thermal_group {
            if seen_groups.insert(g.to_ascii_lowercase()) {
                controller_config.configured_thermal_groups.push(g.clone());
            }
        }
    }

    Ok((controller_config, servers))
}
