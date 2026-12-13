use serde::Deserialize;
use std::fmt;
use std::fs;
use std::path::Path;

/// Wrapper for sensitive credential strings so passwords are never leaked via `Debug`.
#[derive(Clone, PartialEq, Eq)]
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
}

impl WebhookFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WebhookFormat::Generic => "generic",
            WebhookFormat::Ntfy => "ntfy",
            WebhookFormat::Gotify => "gotify",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "generic" => Ok(WebhookFormat::Generic),
            "ntfy" => Ok(WebhookFormat::Ntfy),
            "gotify" => Ok(WebhookFormat::Gotify),
            other => Err(format!(
                "webhook.format must be 'generic', 'ntfy', or 'gotify', got '{other}'"
            )),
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
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub name: String,
    pub enabled: bool,
    pub monitor_only: bool,
    pub idrac_host: String,
    pub idrac_username: String,
    pub idrac_password: SecretString,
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
    pub command_timeout_seconds: Option<u64>,
    pub max_step_down_bands: Option<usize>,
    pub auto_damp_hunting: bool,
    pub predictive_lead_seconds: u64,
    pub inlet_temp_boost_threshold_c: Option<i32>,
    pub inlet_fan_offset_pct: u8,
    pub control_strategy: ControlStrategy,
    pub pid: Option<PidConfig>,
    pub fan_curve: Vec<FanBand>,
}

impl ServerConfig {
    pub fn effective_timeout(&self, default_timeout_seconds: u64) -> u64 {
        match self.command_timeout_seconds {
            Some(t) if t > 0 => t,
            _ => default_timeout_seconds,
        }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerConfig {
    pub loop_interval_seconds: u64,
    pub command_timeout_seconds: u64,
    pub max_runtime_minutes: u64,
    pub debug_log_path: Option<String>,
    pub debug_log_max_mb: u64,
    pub debug_log_max_files: u32,
    pub debug_log_mode: DebugLogMode,
    pub web_ui_enabled: bool,
    pub web_ui_bind: String,
    pub config_watch_seconds: u64,
    pub mqtt: Option<MqttConfig>,
    pub ha: HaConfig,
    pub webhooks: Vec<WebhookConfig>,
}

impl ControllerConfig {
    pub fn debug_log_max_bytes(&self) -> u64 {
        self.debug_log_max_mb.saturating_mul(1024 * 1024)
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
}

#[derive(Debug, Deserialize)]
struct RawPidConfig {
    target_temp_c: i32,
    min_fan_pct: i64,
    max_fan_pct: i64,
    #[serde(default = "default_pid_deadband")]
    deadband_c: i32,
    #[serde(default = "default_pid_kp")]
    kp: f64,
    #[serde(default = "default_pid_ki")]
    ki: f64,
    #[serde(default = "default_pid_kd")]
    kd: f64,
    #[serde(default = "default_pid_max_step_up")]
    max_step_up_pct: i64,
    #[serde(default = "default_pid_max_step_down")]
    max_step_down_pct: i64,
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
    #[serde(default = "default_true")]
    web_ui_enabled: bool,
    #[serde(default = "default_web_ui_bind")]
    web_ui_bind: String,
    #[serde(default = "default_config_watch_seconds")]
    config_watch_seconds: i64,
    #[serde(default)]
    mqtt: Option<RawMqttConfig>,
    #[serde(default)]
    ha: Option<RawHaConfig>,
    #[serde(default)]
    webhooks: Vec<RawWebhookConfig>,
    #[serde(default)]
    servers: Vec<RawServer>,
}

#[derive(Debug, Deserialize)]
struct RawFanBand {
    temp_gte_c: i32,
    fan_pct: i64,
}

#[derive(Debug, Deserialize)]
struct RawServer {
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    monitor_only: bool,
    idrac_host: String,
    idrac_username: String,
    #[serde(default)]
    idrac_password_env: Option<String>,
    #[serde(default)]
    idrac_password_file: Option<String>,
    #[serde(default)]
    idrac_password: Option<String>,
    #[serde(default = "default_hysteresis_down_c")]
    hysteresis_down_c: i32,
    #[serde(default = "default_min_step_hold_seconds")]
    min_step_hold_seconds: i64,
    #[serde(default = "default_emergency_threshold_c")]
    emergency_threshold_c: i32,
    #[serde(default = "default_emergency_release_delta_c")]
    emergency_release_delta_c: i32,
    #[serde(default = "default_reassert_every_loops")]
    reassert_static_every_loops: i64,
    #[serde(default)]
    pre_static_raw_commands: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pre_static_raw_required: bool,
    #[serde(default)]
    force_static_mode: bool,
    #[serde(default)]
    shutdown_fan_pct: Option<i64>,
    #[serde(default)]
    max_fan_rpm_guard: Option<i64>,
    #[serde(default)]
    command_timeout_seconds: Option<i64>,
    #[serde(default)]
    max_step_down_bands: Option<i64>,
    #[serde(default = "default_true")]
    auto_damp_hunting: bool,
    #[serde(default)]
    predictive_lead_seconds: i64,
    #[serde(default)]
    inlet_temp_boost_threshold_c: Option<i32>,
    #[serde(default = "default_inlet_fan_offset")]
    inlet_fan_offset_pct: i64,
    #[serde(default)]
    control_strategy: Option<String>,
    #[serde(default)]
    pid: Option<RawPidConfig>,
    #[serde(default)]
    fan_curve: Vec<RawFanBand>,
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

fn default_inlet_fan_offset() -> i64 {
    5
}

fn default_webhook_cooldown() -> i64 {
    300
}

fn default_pid_deadband() -> i32 {
    2
}

fn default_pid_kp() -> f64 {
    1.2
}

fn default_pid_ki() -> f64 {
    0.04
}

fn default_pid_kd() -> f64 {
    0.35
}

fn default_pid_max_step_up() -> i64 {
    8
}

fn default_pid_max_step_down() -> i64 {
    2
}

fn default_true() -> bool {
    true
}

fn default_hysteresis_down_c() -> i32 {
    2
}

fn default_min_step_hold_seconds() -> i64 {
    180
}

fn default_emergency_threshold_c() -> i32 {
    72
}

fn default_emergency_release_delta_c() -> i32 {
    4
}

fn default_reassert_every_loops() -> i64 {
    10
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

fn resolve_password<F>(
    raw: &RawServer,
    server_name: &str,
    enabled: bool,
    env_lookup: &F,
) -> Result<SecretString, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(env_var) = &raw.idrac_password_env {
        let env_name = env_var.trim();
        if env_name.is_empty() {
            return Err(format!("{server_name}: idrac_password_env cannot be empty"));
        }
        let value = env_lookup(env_name).unwrap_or_default();
        if value.is_empty() && enabled {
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
        if !enabled && !Path::new(file_path).exists() {
            return Ok(SecretString::new(String::new()));
        }
        let content = fs::read_to_string(file_path).map_err(|e| {
            format!("{server_name}: unable to read password file '{file_path}': {e}")
        })?;
        let value = content.trim().to_string();
        if value.is_empty() && enabled {
            return Err(format!(
                "{server_name}: password file '{file_path}' is empty"
            ));
        }
        return Ok(SecretString::new(value));
    }

    if let Some(direct) = &raw.idrac_password {
        if direct.is_empty() && enabled {
            return Err(format!("{server_name}: idrac_password cannot be empty"));
        }
        return Ok(SecretString::new(direct.clone()));
    }

    if enabled {
        return Err(format!(
            "{server_name}: must set idrac_password_env, idrac_password_file, or idrac_password"
        ));
    }

    Ok(SecretString::new(String::new()))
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
        return Ok(None);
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

    let password = if require_credentials && raw.enabled {
        if let Some(env_var) = &raw.password_env {
            let env_name = env_var.trim();
            if env_name.is_empty() {
                return Err("mqtt.password_env cannot be empty".to_string());
            }
            let val = env_lookup(env_name).unwrap_or_default();
            if val.is_empty() {
                return Err(format!(
                    "mqtt: environment variable '{env_name}' is not set or empty"
                ));
            }
            Some(SecretString::new(val))
        } else if let Some(pw_file) = &raw.password_file {
            let file_path = pw_file.trim();
            if file_path.is_empty() {
                return Err("mqtt.password_file cannot be empty".to_string());
            }
            let content = fs::read_to_string(file_path)
                .map_err(|e| format!("mqtt: unable to read password file '{file_path}': {e}"))?;
            let val = content.trim().to_string();
            if val.is_empty() {
                return Err(format!("mqtt: password file '{file_path}' is empty"));
            }
            Some(SecretString::new(val))
        } else if let Some(direct) = &raw.password {
            if direct.is_empty() {
                return Err("mqtt.password cannot be empty".to_string());
            }
            Some(SecretString::new(direct.clone()))
        } else {
            None
        }
    } else {
        None
    };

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
            crate::ha::parse_http_url(&url).map_err(|e| format!("webhooks[{name}]: {e}"))?;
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
        let token = if require_credentials && raw.enabled {
            if let Some(env_var) = &raw.token_env {
                let env_name = env_var.trim();
                if env_name.is_empty() {
                    return Err(format!("webhooks[{name}]: token_env cannot be empty"));
                }
                let val = env_lookup(env_name).unwrap_or_default();
                if val.is_empty() {
                    return Err(format!(
                        "webhooks[{name}]: environment variable '{env_name}' is not set or empty"
                    ));
                }
                Some(SecretString::new(val))
            } else if let Some(tok_file) = &raw.token_file {
                let file_path = tok_file.trim();
                if file_path.is_empty() {
                    return Err(format!("webhooks[{name}]: token_file cannot be empty"));
                }
                let content = fs::read_to_string(file_path).map_err(|e| {
                    format!("webhooks[{name}]: unable to read token file '{file_path}': {e}")
                })?;
                let val = content.trim().to_string();
                if val.is_empty() {
                    return Err(format!(
                        "webhooks[{name}]: token file '{file_path}' is empty"
                    ));
                }
                Some(SecretString::new(val))
            } else if let Some(direct) = &raw.token {
                if direct.is_empty() {
                    return Err(format!("webhooks[{name}]: token cannot be empty"));
                }
                Some(SecretString::new(direct.clone()))
            } else {
                None
            }
        } else {
            None
        };

        out.push(WebhookConfig {
            name,
            enabled: raw.enabled,
            url,
            format,
            cooldown_seconds: raw.cooldown_seconds as u64,
            timeout_seconds: raw.timeout_seconds as u64,
            auth_header,
            token,
        });
    }
    Ok(out)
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
    let raw: RawConfig = serde_json::from_str(&raw_text)
        .map_err(|e| format!("Invalid JSON in '{}': {e}", config_path.display()))?;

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

    let web_ui_bind = raw.web_ui_bind.trim().to_string();
    if web_ui_bind.is_empty() {
        return Err("web_ui_bind cannot be empty".to_string());
    }

    if raw.config_watch_seconds < 0 {
        return Err("config_watch_seconds must be >= 0".to_string());
    }
    let mqtt = resolve_mqtt_config(raw.mqtt, &env_lookup, require_credentials)?;
    let ha = resolve_ha_config(raw.ha, &env_lookup)?;
    let webhooks = resolve_webhooks(raw.webhooks, &env_lookup, require_credentials)?;

    let controller_config = ControllerConfig {
        loop_interval_seconds: raw.loop_interval_seconds as u64,
        command_timeout_seconds: raw.command_timeout_seconds as u64,
        max_runtime_minutes: raw.max_runtime_minutes as u64,
        debug_log_path,
        debug_log_max_mb: raw.debug_log_max_mb as u64,
        debug_log_max_files: raw.debug_log_max_files as u32,
        debug_log_mode,
        web_ui_enabled: raw.web_ui_enabled,
        web_ui_bind,
        config_watch_seconds: raw.config_watch_seconds as u64,
        mqtt,
        ha,
        webhooks,
    };

    if raw.servers.is_empty() {
        return Err("No servers found in configuration".to_string());
    }

    let mut servers = Vec::with_capacity(raw.servers.len());
    for item in raw.servers {
        let name = item.name.clone();
        let pre_static_raw_commands =
            parse_raw_sequences(item.pre_static_raw_commands.as_deref(), &name)?;

        let control_strategy = match item.control_strategy.as_deref() {
            Some(s) => ControlStrategy::parse(s).map_err(|e| format!("{name}: {e}"))?,
            None => ControlStrategy::Curve,
        };

        let pid = match item.pid {
            Some(ref p) => {
                if !(1..=100).contains(&p.min_fan_pct) || !(1..=100).contains(&p.max_fan_pct) {
                    return Err(format!("{name}: pid min/max_fan_pct must be 1..100"));
                }
                if p.min_fan_pct > p.max_fan_pct {
                    return Err(format!(
                        "{name}: pid min_fan_pct ({}) must be <= max_fan_pct ({})",
                        p.min_fan_pct, p.max_fan_pct
                    ));
                }
                if p.deadband_c < 0 {
                    return Err(format!("{name}: pid deadband_c must be >= 0"));
                }
                if !(1..=50).contains(&p.max_step_up_pct)
                    || !(1..=50).contains(&p.max_step_down_pct)
                {
                    return Err(format!("{name}: pid max_step_up/down_pct must be 1..50"));
                }
                if p.kp < 0.0 || p.ki < 0.0 || p.kd < 0.0 {
                    return Err(format!("{name}: pid kp/ki/kd must be >= 0"));
                }
                Some(PidConfig {
                    target_temp_c: p.target_temp_c,
                    min_fan_pct: p.min_fan_pct as u8,
                    max_fan_pct: p.max_fan_pct as u8,
                    deadband_c: p.deadband_c,
                    kp: p.kp,
                    ki: p.ki,
                    kd: p.kd,
                    max_step_up_pct: p.max_step_up_pct as u8,
                    max_step_down_pct: p.max_step_down_pct as u8,
                })
            }
            None => None,
        };

        if control_strategy == ControlStrategy::Pid && !item.monitor_only && pid.is_none() {
            return Err(format!(
                "{name}: 'pid' configuration block is required when control_strategy is 'pid'"
            ));
        }

        let mut raw_bands = Vec::with_capacity(item.fan_curve.len());
        for b in &item.fan_curve {
            if !(1..=100).contains(&b.fan_pct) {
                return Err(format!("{name}: fan_pct must be 1..100, got {}", b.fan_pct));
            }
            raw_bands.push(FanBand {
                temp_gte_c: b.temp_gte_c,
                fan_pct: b.fan_pct as u8,
            });
        }
        // In PID mode, fan_curve is optional — synthesize a safe 2-band fallback for UI/emergency/shutdown floor.
        if raw_bands.is_empty() && control_strategy == ControlStrategy::Pid && !item.monitor_only {
            if let Some(ref p) = pid {
                raw_bands.push(FanBand {
                    temp_gte_c: 0,
                    fan_pct: p.min_fan_pct,
                });
                raw_bands.push(FanBand {
                    temp_gte_c: item.emergency_threshold_c,
                    fan_pct: p.max_fan_pct,
                });
            }
        }
        // In monitor_only mode, fan_curve is optional (0 IPMI writes will ever be sent).
        let fan_curve = if item.monitor_only && raw_bands.is_empty() {
            Vec::new()
        } else {
            sort_and_validate_bands(raw_bands, &name)?
        };

        if item.predictive_lead_seconds < 0 || item.predictive_lead_seconds > 180 {
            return Err(format!(
                "{name}: predictive_lead_seconds must be 0..180, got {}",
                item.predictive_lead_seconds
            ));
        }
        if !(1..=50).contains(&item.inlet_fan_offset_pct) {
            return Err(format!(
                "{name}: inlet_fan_offset_pct must be 1..50, got {}",
                item.inlet_fan_offset_pct
            ));
        }

        let shutdown_fan_pct = match item.shutdown_fan_pct {
            Some(val) if (1..=100).contains(&val) => Some(val as u8),
            Some(val) => {
                return Err(format!(
                    "{name}: shutdown_fan_pct must be 1..100, got {val}"
                ))
            }
            None => None,
        };

        let min_step_hold_seconds = if item.min_step_hold_seconds < 0 {
            return Err(format!("{name}: min_step_hold_seconds must be >= 0"));
        } else {
            item.min_step_hold_seconds as u64
        };

        let reassert_static_every_loops = if item.reassert_static_every_loops < 1 {
            1
        } else {
            item.reassert_static_every_loops as u32
        };

        let max_fan_rpm_guard = match item.max_fan_rpm_guard {
            Some(v) if v >= 0 => Some(v as u32),
            Some(v) => return Err(format!("{name}: max_fan_rpm_guard must be >= 0, got {v}")),
            None => None,
        };

        let command_timeout_seconds = match item.command_timeout_seconds {
            Some(v) if v > 0 => Some(v as u64),
            _ => None,
        };

        let max_step_down_bands = match item.max_step_down_bands {
            Some(v) if v >= 1 => Some(v as usize),
            Some(v) => return Err(format!("{name}: max_step_down_bands must be >= 1, got {v}")),
            None => None,
        };

        let idrac_password = if require_credentials {
            resolve_password(&item, &name, item.enabled, &env_lookup)?
        } else {
            SecretString::new(String::new())
        };

        servers.push(ServerConfig {
            name,
            enabled: item.enabled,
            monitor_only: item.monitor_only,
            idrac_host: item.idrac_host,
            idrac_username: item.idrac_username,
            idrac_password,
            hysteresis_down_c: item.hysteresis_down_c,
            min_step_hold_seconds,
            emergency_threshold_c: item.emergency_threshold_c,
            emergency_release_delta_c: item.emergency_release_delta_c,
            reassert_static_every_loops,
            pre_static_raw_commands,
            pre_static_raw_required: item.pre_static_raw_required,
            force_static_mode: item.force_static_mode,
            shutdown_fan_pct,
            max_fan_rpm_guard,
            command_timeout_seconds,
            max_step_down_bands,
            auto_damp_hunting: item.auto_damp_hunting,
            predictive_lead_seconds: item.predictive_lead_seconds as u64,
            inlet_temp_boost_threshold_c: item.inlet_temp_boost_threshold_c,
            inlet_fan_offset_pct: item.inlet_fan_offset_pct as u8,
            control_strategy,
            pid,
            fan_curve,
        });
    }

    Ok((controller_config, servers))
}
