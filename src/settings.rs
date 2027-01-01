//! Writable configuration & write-only secret store for the embedded Web UI Setup Wizard
//! and Settings panel.
//!
//! Security invariants:
//! - Passwords are strictly write-only: `SettingsView` never includes any iDRAC password value.
//! - Secret file paths are always server-generated under `<config_dir>/.secrets/<safe-slug>`;
//!   arbitrary filesystem paths are never accepted from HTTP clients.
//! - Host-swap guard: updating or testing a server with a modified `idrac_host`, `ipmi_port`,
//!   or `idrac_username` while leaving the password blank is rejected so stored credentials can
//!   never be redirected to an attacker-controlled target.
//! - Secret files use best-effort `0700`/`0600` permissions (ACL-safe for TrueNAS SCALE ZFS)
//!   and optional ChaCha20-Poly1305 encryption at rest when `DMFC_MASTER_KEY` is set.

use crate::auth::{
    atomic_write_file, decrypt_secret_value, encrypt_secret_value, hex_encode, master_key_from_env,
    random_bytes, set_mode_best_effort, sha256,
};
use crate::config::{
    parse_config_str_with_env, BmcVendor, FanBand, ForwardAuthConfig, ForwardAuthDefaultRole,
    IpmiInterface, IpmiPrivilegeLevel, RedfishControlMode, SecretString, ServerConfig,
    SyslogConfig, SyslogProtocol, ThermalGroupsConfig, UiProfile,
};
use crate::controller::timestamp_rfc3339_now;
use crate::ipmi::{rotate_dedicated_idrac_password, IpmiRunner};
use crate::telemetry::FanBandDto;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SECRETS_DIR_NAME: &str = ".secrets";
pub const SECRETS_META_FILENAME: &str = ".meta.json";
pub const HISTORY_DIR_NAME: &str = ".history";
pub const PENDING_CONFIRM_FILENAME: &str = ".pending_confirm.json";
pub const MAX_HISTORY_SNAPSHOTS: usize = 25;
pub const MIN_CONFIRM_TIMEOUT_SECS: u64 = 60;
pub const MAX_CONFIRM_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_CONFIRM_TIMEOUT_SECS: u64 = 120;
pub const REDACTED_SECRET_SENTINEL: &str = "__REDACTED__";
pub const DELL_DISABLE_PCIE_RESPONSE_HEX: &[&str] = &[
    "0x30", "0xce", "0x00", "0x16", "0x05", "0x00", "0x00", "0x00",
];

fn now_epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigSnapshotMeta {
    pub id: String,
    pub ts: String,
    pub epoch: f64,
    #[serde(default)]
    pub seq: u64,
    pub actor: String,
    pub summary: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiffLine {
    /// `"same"` | `"add"` | `"del"`
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ConfigDiffResult {
    pub id: String,
    pub ts: String,
    pub actor: String,
    pub summary: String,
    pub identical: bool,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub diff_lines: Vec<DiffLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PendingConfirmState {
    pub rollback_snapshot_id: String,
    pub created_at_epoch: f64,
    pub deadline_epoch: f64,
    pub timeout_seconds: u64,
    pub actor: String,
    pub summary: String,
    #[serde(default)]
    pub deferred_delete_secrets: Vec<String>,
    #[serde(default)]
    pub created_secrets: Vec<String>,
    #[serde(default)]
    pub baseline_reachable_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PendingConfirmView {
    pub rollback_snapshot_id: String,
    pub created_at_epoch: f64,
    pub deadline_epoch: f64,
    pub remaining_seconds: u64,
    pub timeout_seconds: u64,
    pub actor: String,
    pub summary: String,
}

impl PendingConfirmState {
    pub fn to_view(&self, now_epoch: f64) -> PendingConfirmView {
        let remaining = (self.deadline_epoch - now_epoch).max(0.0).ceil() as u64;
        PendingConfirmView {
            rollback_snapshot_id: self.rollback_snapshot_id.clone(),
            created_at_epoch: self.created_at_epoch,
            deadline_epoch: self.deadline_epoch,
            remaining_seconds: remaining,
            timeout_seconds: self.timeout_seconds,
            actor: self.actor.clone(),
            summary: self.summary.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyslogSettingsDto {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub facility: u8,
    pub app_name: String,
    pub include_audit: bool,
    pub include_alerts: bool,
}

impl From<&SyslogConfig> for SyslogSettingsDto {
    fn from(c: &SyslogConfig) -> Self {
        Self {
            enabled: c.enabled,
            host: c.host.clone(),
            port: c.port,
            protocol: c.protocol.as_str().to_string(),
            facility: c.facility,
            app_name: c.app_name.clone(),
            include_audit: c.include_audit,
            include_alerts: c.include_alerts,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SyslogSettingsInput {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_syslog_port_u16")]
    pub port: u16,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub facility: Option<u8>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default = "default_true")]
    pub include_audit: bool,
    #[serde(default = "default_true")]
    pub include_alerts: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardAuthSettingsDto {
    pub enabled: bool,
    pub trusted_proxy_cidrs: Vec<String>,
    pub user_header: String,
    pub groups_header: String,
    pub admin_groups: Vec<String>,
    pub operator_groups: Vec<String>,
    pub viewer_groups: Vec<String>,
    pub default_role: String,
    pub logout_url: Option<String>,
}

impl From<&ForwardAuthConfig> for ForwardAuthSettingsDto {
    fn from(c: &ForwardAuthConfig) -> Self {
        Self {
            enabled: c.enabled,
            trusted_proxy_cidrs: c.trusted_proxy_cidrs.clone(),
            user_header: c.user_header.clone(),
            groups_header: c.groups_header.clone(),
            admin_groups: c.admin_groups.clone(),
            operator_groups: c.operator_groups.clone(),
            viewer_groups: c.viewer_groups.clone(),
            default_role: c.default_role.as_str().to_string(),
            logout_url: c.logout_url.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ForwardAuthSettingsInput {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub user_header: Option<String>,
    #[serde(default)]
    pub groups_header: Option<String>,
    #[serde(default)]
    pub admin_groups: Vec<String>,
    #[serde(default)]
    pub operator_groups: Vec<String>,
    #[serde(default)]
    pub viewer_groups: Vec<String>,
    #[serde(default)]
    pub default_role: Option<String>,
    #[serde(default)]
    pub logout_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThermalGroupsSettingsDto {
    pub neighbor_emergency_boost_pct: u8,
    pub groups: std::collections::BTreeMap<String, u8>,
}

impl From<&ThermalGroupsConfig> for ThermalGroupsSettingsDto {
    fn from(c: &ThermalGroupsConfig) -> Self {
        Self {
            neighbor_emergency_boost_pct: c.neighbor_emergency_boost_pct,
            groups: c.groups.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ThermalGroupsSettingsInput {
    #[serde(default)]
    pub neighbor_emergency_boost_pct: u8,
    #[serde(default)]
    pub groups: std::collections::BTreeMap<String, u8>,
}

fn default_syslog_port_u16() -> u16 {
    514
}

#[derive(Debug, Clone, Serialize)]
pub struct RawConfigValidationResult {
    pub valid: bool,
    pub total_servers: usize,
    pub enabled_servers: usize,
    pub message: String,
}

/// Probe whether the parent directory of `config_path` is writable (false on `:ro` mounts).
pub fn is_config_dir_writable(config_path: &Path) -> bool {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(
        ".dmfc-rw-probe-{}-{}",
        std::process::id(),
        hex_encode(&random_bytes(4))
    ));
    match fs::File::create(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Convert a server name into a strict safe filename slug (`[a-z0-9_-]`, max 64 chars).
pub fn secret_slug(server_name: &str) -> Result<String, String> {
    let mut slug = String::with_capacity(server_name.len().min(64));
    let mut prev_sep = false;
    for ch in server_name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '.')
            && !prev_sep
            && !slug.is_empty()
        {
            slug.push('-');
            prev_sep = true;
        }
        if slug.len() >= 64 {
            break;
        }
    }
    while slug.ends_with('-') || slug.ends_with('_') {
        slug.pop();
    }
    if slug.is_empty() || slug == "." || slug == ".." {
        return Err(format!(
            "Server name '{server_name}' must contain at least one ASCII letter or digit"
        ));
    }
    Ok(slug)
}

fn validate_env_var_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Environment variable name cannot be empty".to_string());
    }
    let mut chars = trimmed.chars();
    let first = chars.next().unwrap_or_default();
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!(
            "Invalid environment variable name '{trimmed}' (use A-Z, 0-9, _)"
        ));
    }
    Ok(trimmed.to_string())
}

/// Non-secret credential rotation timestamp stored in `<config_dir>/.secrets/.meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretMetaEntry {
    pub rotated_at: String,
    pub rotated_epoch: f64,
}

/// Sanitized outcome returned after rotating a server's dedicated iDRAC IPMI password.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RotatePasswordOutcome {
    pub server: String,
    pub username: String,
    pub slot: u8,
    pub verified: bool,
    pub used_root_credentials: bool,
    pub secret_rotated_at: String,
    pub password_age_days: u64,
}

/// Fingerprint of a watched `*_file` secret file (mtime + size + SHA-256 content digest) so
/// external secret managers (Vault Agent, K8s External Secrets) trigger live hot-reload even
/// on same-second writes or atomic symlink swaps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFileFingerprint {
    pub mtime_ns: Option<u128>,
    pub len: u64,
    pub sha256: [u8; 32],
}

/// Collect all non-empty `*_file` paths referenced anywhere in `servers.json`
/// (`idrac_password_file`, `password_file`, `token_file`, `user_key_file`,
/// `web_ui_control_token_file`, etc.).
pub fn collect_secret_file_paths_from_json(raw_text: &str) -> Vec<PathBuf> {
    let Ok(val) = serde_json::from_str::<Value>(raw_text) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = collect_all_file_field_values(&val)
        .into_iter()
        .map(PathBuf::from)
        .collect();
    paths.sort();
    paths
}

fn fingerprint_secret_file(path: &Path) -> Option<SecretFileFingerprint> {
    let meta = fs::metadata(path).ok()?;
    let bytes = fs::read(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    Some(SecretFileFingerprint {
        mtime_ns,
        len: meta.len(),
        sha256: sha256(&bytes),
    })
}

/// Tracks mtime + SHA-256 hashes for all `*_file` secret files referenced in `servers.json`
/// during `config_watch_seconds` ticks.
#[derive(Debug, Clone, Default)]
pub struct SecretFileWatchState {
    fingerprints: BTreeMap<PathBuf, Option<SecretFileFingerprint>>,
}

impl SecretFileWatchState {
    pub fn capture_from_config_text(raw_text: &str) -> Self {
        let mut fingerprints = BTreeMap::new();
        for path in collect_secret_file_paths_from_json(raw_text) {
            let fp = fingerprint_secret_file(&path);
            fingerprints.insert(path, fp);
        }
        Self { fingerprints }
    }

    /// Compare current `*_file` fingerprints against the last snapshot, update internal state,
    /// and return any paths whose contents or mtime changed.
    pub fn detect_changes(&mut self, raw_text: &str) -> Vec<PathBuf> {
        let paths = collect_secret_file_paths_from_json(raw_text);
        let mut next = BTreeMap::new();
        let mut changed = Vec::new();
        for path in paths {
            let fp = fingerprint_secret_file(&path);
            if self.fingerprints.get(&path) != Some(&fp) {
                changed.push(path.clone());
            }
            next.insert(path, fp);
        }
        self.fingerprints = next;
        changed
    }

    pub fn watched_count(&self) -> usize {
        self.fingerprints.len()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerSettingsView {
    pub name: String,
    pub enabled: bool,
    pub monitor_only: bool,
    pub bmc_vendor: String,
    pub supermicro_zones: Vec<u8>,
    pub supermicro_auto_mode: Option<u8>,
    pub inlet_sensor: Option<String>,
    pub exhaust_sensor: Option<String>,
    pub preset: Option<String>,
    pub ipmi_interface: String,
    pub redfish_insecure_tls: bool,
    pub redfish_chassis_id: Option<String>,
    pub redfish_control_mode: String,
    pub redfish_profile_dwell_seconds: u64,
    pub idrac_host: String,
    pub idrac_username: String,
    pub ipmi_port: Option<u16>,
    pub ipmi_cipher_suite: Option<u8>,
    pub ipmi_privilege_level: Option<String>,
    pub ipmi_batch_mode: bool,
    pub password_configured: bool,
    /// `"secret_file" | "env" | "inline" | "none"`
    pub password_source: String,
    /// Only the environment variable *name* (never its value).
    pub idrac_password_env: Option<String>,
    /// Non-secret RFC 3339 timestamp of the last secret rotation (or secret file mtime).
    pub secret_rotated_at: Option<String>,
    /// Whole days elapsed since the secret was last rotated / written.
    pub password_age_days: Option<u64>,
    pub emergency_threshold_c: i32,
    pub hysteresis_down_c: i32,
    pub min_step_hold_seconds: u64,
    pub force_static_mode: bool,
    pub shutdown_fan_pct: Option<u8>,
    pub min_fan_rpm_guard: Option<u32>,
    pub max_fan_rpm_guard: Option<u32>,
    pub poll_power_watts: bool,
    pub poll_chassis_health: bool,
    pub poll_sel_events: bool,
    pub chassis_health_interval_seconds: u64,
    pub detect_failed_fans: bool,
    pub auto_damp_hunting: bool,
    pub disable_pcie_response: bool,
    pub rack: Option<String>,
    pub u_position: Option<u8>,
    pub u_height: Option<u8>,
    pub thermal_group: Option<String>,
    pub tags: Vec<String>,
    pub fan_curve: Vec<FanBandDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SettingsView {
    pub config_path: String,
    pub config_exists: bool,
    pub config_writable: bool,
    pub encryption_at_rest: bool,
    pub ui_profile: String,
    pub ui_profile_from_env: bool,
    pub active_enterprise_features: Vec<String>,
    pub loop_interval_seconds: u64,
    pub command_timeout_seconds: u64,
    pub max_runtime_minutes: u64,
    pub config_watch_seconds: u64,
    pub debug_log_path: Option<String>,
    pub audit_log_path: Option<String>,
    pub audit_log_max_mb: u64,
    pub syslog: Option<SyslogSettingsDto>,
    pub web_ui_require_auth: bool,
    pub web_ui_public_metrics_health: bool,
    pub forward_auth: Option<ForwardAuthSettingsDto>,
    pub thermal_groups: ThermalGroupsSettingsDto,
    pub electricity_cost_per_kwh: Option<f64>,
    pub pending_confirm: Option<PendingConfirmView>,
    pub servers: Vec<ServerSettingsView>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FanBandInput {
    pub temp_gte_c: i32,
    pub fan_pct: u8,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServerUpsertRequest {
    /// Original server name when editing an existing server (omit when creating a new server).
    #[serde(default)]
    pub original_name: Option<String>,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub monitor_only: bool,
    #[serde(default)]
    pub bmc_vendor: Option<String>,
    #[serde(default)]
    pub supermicro_zones: Option<Vec<u8>>,
    #[serde(default)]
    pub supermicro_auto_mode: Option<u8>,
    #[serde(default)]
    pub inlet_sensor: Option<String>,
    #[serde(default)]
    pub exhaust_sensor: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub ipmi_interface: Option<String>,
    #[serde(default)]
    pub redfish_insecure_tls: Option<bool>,
    #[serde(default)]
    pub redfish_chassis_id: Option<String>,
    #[serde(default)]
    pub redfish_control_mode: Option<String>,
    #[serde(default)]
    pub redfish_profile_dwell_seconds: Option<u64>,
    #[serde(default)]
    pub idrac_host: String,
    #[serde(default)]
    pub idrac_username: String,
    #[serde(default)]
    pub ipmi_port: Option<u16>,
    #[serde(default)]
    pub ipmi_cipher_suite: Option<u8>,
    #[serde(default)]
    pub ipmi_privilege_level: Option<String>,
    #[serde(default)]
    pub ipmi_batch_mode: Option<bool>,
    /// `"keep" | "secret_file" | "staged_secret" | "env" | "none"`
    #[serde(default)]
    pub password_mode: Option<String>,
    /// Write-only password input (only supplied when setting or rotating password).
    #[serde(default)]
    pub password: Option<String>,
    /// Env var name when `password_mode == "env"`.
    #[serde(default)]
    pub idrac_password_env: Option<String>,
    #[serde(default)]
    pub emergency_threshold_c: Option<i32>,
    #[serde(default)]
    pub hysteresis_down_c: Option<i32>,
    #[serde(default)]
    pub min_step_hold_seconds: Option<u64>,
    #[serde(default)]
    pub force_static_mode: Option<bool>,
    #[serde(default)]
    pub shutdown_fan_pct: Option<u8>,
    #[serde(default)]
    pub min_fan_rpm_guard: Option<u32>,
    #[serde(default)]
    pub max_fan_rpm_guard: Option<u32>,
    #[serde(default)]
    pub poll_power_watts: Option<bool>,
    #[serde(default)]
    pub poll_chassis_health: Option<bool>,
    #[serde(default)]
    pub poll_sel_events: Option<bool>,
    #[serde(default)]
    pub chassis_health_interval_seconds: Option<u64>,
    #[serde(default)]
    pub detect_failed_fans: Option<bool>,
    #[serde(default)]
    pub auto_damp_hunting: Option<bool>,
    #[serde(default)]
    pub disable_pcie_response: Option<bool>,
    #[serde(default)]
    pub rack: Option<String>,
    /// `None` preserves existing value; `Some(0)` clears; `Some(1..=60)` sets U-slot.
    #[serde(default)]
    pub u_position: Option<i64>,
    /// `None` preserves existing value; `Some(0)` resets to default; `Some(1..=8)` sets height.
    #[serde(default)]
    pub u_height: Option<i64>,
    #[serde(default)]
    pub thermal_group: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub fan_curve: Option<Vec<FanBandInput>>,
    /// Opt-in Commit-Confirmed auto-revert timeout (`60..=600` seconds).
    #[serde(default)]
    pub confirm_timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GlobalSettingsUpdate {
    #[serde(default)]
    pub loop_interval_seconds: Option<u64>,
    #[serde(default)]
    pub command_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub max_runtime_minutes: Option<u64>,
    #[serde(default)]
    pub config_watch_seconds: Option<u64>,
    #[serde(default)]
    pub ui_profile: Option<String>,
    #[serde(default)]
    pub audit_log_path: Option<String>,
    #[serde(default)]
    pub audit_log_max_mb: Option<u64>,
    #[serde(default)]
    pub syslog: Option<SyslogSettingsInput>,
    #[serde(default)]
    pub web_ui_require_auth: Option<bool>,
    #[serde(default)]
    pub web_ui_public_metrics_health: Option<bool>,
    #[serde(default)]
    pub forward_auth: Option<ForwardAuthSettingsInput>,
    #[serde(default)]
    pub thermal_groups: Option<ThermalGroupsSettingsInput>,
    /// `None` preserves existing value; `Some(0.0)` clears; `Some(v > 0.0)` sets cost per kWh.
    #[serde(default)]
    pub electricity_cost_per_kwh: Option<f64>,
    /// Opt-in Commit-Confirmed auto-revert timeout (`60..=600` seconds).
    #[serde(default)]
    pub confirm_timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WizardCompleteRequest {
    #[serde(default)]
    pub loop_interval_seconds: Option<u64>,
    #[serde(default)]
    pub command_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub max_runtime_minutes: Option<u64>,
    pub servers: Vec<ServerUpsertRequest>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TestServerRequest {
    #[serde(default)]
    pub original_name: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub bmc_vendor: Option<String>,
    #[serde(default)]
    pub supermicro_zones: Option<Vec<u8>>,
    #[serde(default)]
    pub ipmi_interface: Option<String>,
    #[serde(default)]
    pub idrac_host: String,
    #[serde(default)]
    pub idrac_username: String,
    #[serde(default)]
    pub ipmi_port: Option<u16>,
    #[serde(default)]
    pub ipmi_cipher_suite: Option<u8>,
    #[serde(default)]
    pub ipmi_privilege_level: Option<String>,
    /// `"keep" | "secret_file" | "staged_secret" | "env" | "none"`
    #[serde(default)]
    pub password_mode: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub idrac_password_env: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProvisionUserRequest {
    pub server_name: String,
    pub idrac_host: String,
    #[serde(default)]
    pub ipmi_port: Option<u16>,
    #[serde(default)]
    pub ipmi_cipher_suite: Option<u8>,
    pub admin_username: String,
    pub admin_password: String,
    #[serde(default)]
    pub new_username: Option<String>,
    #[serde(default)]
    pub privilege_level: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug)]
pub struct SettingsStore {
    config_path: PathBuf,
    writable: bool,
    master_key_override: Option<Option<String>>,
    write_lock: Mutex<()>,
    snapshot_seq: AtomicU64,
}

impl SettingsStore {
    pub fn new(config_path: PathBuf, writable: bool) -> Self {
        Self {
            config_path,
            writable,
            master_key_override: None,
            write_lock: Mutex::new(()),
            snapshot_seq: AtomicU64::new(1),
        }
    }

    /// Test constructor allowing deterministic `DMFC_MASTER_KEY` injection without mutating process env.
    pub fn with_master_key(
        config_path: PathBuf,
        writable: bool,
        master_key: Option<String>,
    ) -> Self {
        Self {
            config_path,
            writable,
            master_key_override: Some(master_key),
            write_lock: Mutex::new(()),
            snapshot_seq: AtomicU64::new(1),
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    pub fn encryption_at_rest(&self) -> bool {
        self.effective_master_key().is_some()
    }

    fn effective_master_key(&self) -> Option<String> {
        match &self.master_key_override {
            Some(over) => over.clone().filter(|s| !s.trim().is_empty()),
            None => master_key_from_env(),
        }
    }

    fn config_dir(&self) -> &Path {
        self.config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    fn secrets_dir(&self) -> PathBuf {
        self.config_dir().join(SECRETS_DIR_NAME)
    }

    pub fn history_dir(&self) -> PathBuf {
        self.config_dir().join(HISTORY_DIR_NAME)
    }

    fn pending_confirm_path(&self) -> PathBuf {
        self.history_dir().join(PENDING_CONFIRM_FILENAME)
    }

    fn secret_file_for_slug(&self, slug: &str) -> PathBuf {
        self.secrets_dir().join(slug)
    }

    fn secrets_meta_path(&self) -> PathBuf {
        self.secrets_dir().join(SECRETS_META_FILENAME)
    }

    fn load_secrets_meta(&self) -> BTreeMap<String, SecretMetaEntry> {
        let Ok(text) = fs::read_to_string(self.secrets_meta_path()) else {
            return BTreeMap::new();
        };
        serde_json::from_str::<BTreeMap<String, SecretMetaEntry>>(&text).unwrap_or_default()
    }

    fn save_secrets_meta(&self, meta: &BTreeMap<String, SecretMetaEntry>) -> Result<(), String> {
        let dir = self.secrets_dir();
        fs::create_dir_all(&dir).map_err(|e| {
            format!(
                "Failed to create secrets directory '{}': {e}",
                dir.display()
            )
        })?;
        set_mode_best_effort(&dir, 0o700);
        let serialized = serde_json::to_string_pretty(meta)
            .map_err(|e| format!("Failed serializing secret rotation metadata: {e}"))?;
        atomic_write_file(
            &self.secrets_meta_path(),
            format!("{serialized}\n").as_bytes(),
            0o600,
        )
    }

    fn record_secret_rotation(&self, slug: &str, entry: SecretMetaEntry) {
        let mut meta = self.load_secrets_meta();
        meta.insert(slug.to_string(), entry);
        let _ = self.save_secrets_meta(&meta);
    }

    fn remove_secret_meta_entry(&self, slug: &str) {
        let mut meta = self.load_secrets_meta();
        if meta.remove(slug).is_some() {
            let _ = self.save_secrets_meta(&meta);
        }
    }

    fn inspect_secret_rotation(
        &self,
        raw_srv: Option<&Map<String, Value>>,
        now_epoch: f64,
        meta_map: &BTreeMap<String, SecretMetaEntry>,
    ) -> (Option<String>, Option<u64>) {
        let Some(file_path) = raw_srv
            .and_then(|o| o.get("idrac_password_file"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return (None, None);
        };

        let p = Path::new(file_path);
        if p.parent() == Some(self.secrets_dir().as_path()) {
            if let Some(slug) = p.file_name().and_then(|s| s.to_str()) {
                if let Some(entry) = meta_map.get(slug) {
                    let age_days =
                        ((now_epoch - entry.rotated_epoch).max(0.0) / 86_400.0).floor() as u64;
                    return (Some(entry.rotated_at.clone()), Some(age_days));
                }
            }
        }

        // Fallback to file mtime (works for pre-Wave-D managed secrets and external Vault/K8s files).
        let Ok(file_meta) = fs::metadata(p) else {
            return (None, None);
        };
        let Ok(modified) = file_meta.modified() else {
            return (None, None);
        };
        let Ok(dur) = modified.duration_since(UNIX_EPOCH) else {
            return (None, None);
        };
        let mod_epoch = dur.as_secs_f64();
        let age_days = ((now_epoch - mod_epoch).max(0.0) / 86_400.0).floor() as u64;
        let rotated_at = jiff::Timestamp::from_second(dur.as_secs() as i64)
            .ok()
            .map(|t| t.to_string());
        (rotated_at, Some(age_days))
    }

    fn validate_snapshot_id(id: &str) -> Result<String, String> {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || trimmed.starts_with('.')
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Invalid config snapshot ID".to_string());
        }
        Ok(trimmed.to_string())
    }

    fn validate_confirm_timeout(timeout_opt: Option<u64>) -> Result<Option<u64>, String> {
        match timeout_opt {
            None => Ok(None),
            Some(secs) if (MIN_CONFIRM_TIMEOUT_SECS..=MAX_CONFIRM_TIMEOUT_SECS).contains(&secs) => {
                Ok(Some(secs))
            }
            Some(secs) => Err(format!(
                "confirm_timeout_seconds must be between {MIN_CONFIRM_TIMEOUT_SECS} and {MAX_CONFIRM_TIMEOUT_SECS}, got {secs}"
            )),
        }
    }

    /// Read the active Commit-Confirmed state from `.history/.pending_confirm.json`, if present.
    pub fn pending_confirm_state(&self) -> Option<PendingConfirmState> {
        let path = self.pending_confirm_path();
        let text = fs::read_to_string(&path).ok()?;
        serde_json::from_str::<PendingConfirmState>(&text).ok()
    }

    /// Read the UI-friendly pending Commit-Confirmed countdown view.
    pub fn pending_confirm_view(&self, now_epoch: f64) -> Option<PendingConfirmView> {
        self.pending_confirm_state().map(|s| s.to_view(now_epoch))
    }

    fn snapshot_current_config_locked(
        &self,
        actor: &str,
        summary: &str,
    ) -> Result<Option<ConfigSnapshotMeta>, String> {
        if !self.config_path.is_file() {
            return Ok(None);
        }
        let raw_bytes = fs::read(&self.config_path)
            .map_err(|e| format!("Failed reading current config for snapshot: {e}"))?;
        let dir = self.history_dir();
        fs::create_dir_all(&dir).map_err(|e| {
            format!(
                "Failed creating config history directory '{}': {e}",
                dir.display()
            )
        })?;
        set_mode_best_effort(&dir, 0o700);

        let now_ep = now_epoch_seconds();
        let ts = timestamp_rfc3339_now();
        let seq = self.snapshot_seq.fetch_add(1, Ordering::SeqCst);
        let stamp = jiff::ZonedDateTime::now()
            .strftime("%Y%m%d-%H%M%S")
            .to_string();
        let id = format!(
            "{stamp}-{seq:04}-{suffix}",
            suffix = hex_encode(&random_bytes(2))
        );

        let snap_path = dir.join(format!("{id}.json"));
        let meta_path = dir.join(format!("{id}.meta.json"));
        atomic_write_file(&snap_path, &raw_bytes, 0o600)?;

        let meta = ConfigSnapshotMeta {
            id: id.clone(),
            ts,
            epoch: now_ep,
            seq,
            actor: actor.trim().to_string(),
            summary: summary.trim().to_string(),
            size_bytes: raw_bytes.len() as u64,
        };
        let meta_json = serde_json::to_string_pretty(&meta)
            .map_err(|e| format!("Failed serializing snapshot metadata: {e}"))?;
        atomic_write_file(&meta_path, format!("{meta_json}\n").as_bytes(), 0o600)?;

        self.prune_history_locked(None);
        Ok(Some(meta))
    }

    fn prune_history_locked(&self, extra_pinned_id: Option<&str>) {
        let mut snaps = self.list_history_unlocked();
        if snaps.len() <= MAX_HISTORY_SNAPSHOTS {
            return;
        }
        let pending_pin = self.pending_confirm_state().map(|p| p.rollback_snapshot_id);
        let dir = self.history_dir();
        // `snaps` is newest-first; drop oldest beyond retention cap unless pinned by pending confirm.
        while snaps.len() > MAX_HISTORY_SNAPSHOTS {
            let Some(victim) = snaps.pop() else {
                break;
            };
            if pending_pin.as_deref() == Some(victim.id.as_str())
                || extra_pinned_id == Some(victim.id.as_str())
            {
                continue;
            }
            let _ = fs::remove_file(dir.join(format!("{}.json", victim.id)));
            let _ = fs::remove_file(dir.join(format!("{}.meta.json", victim.id)));
        }
    }

    fn list_history_unlocked(&self) -> Vec<ConfigSnapshotMeta> {
        let dir = self.history_dir();
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut snaps = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            let Some(id) = name_str.strip_suffix(".meta.json") else {
                continue;
            };
            if Self::validate_snapshot_id(id).is_err() {
                continue;
            }
            if !dir.join(format!("{id}.json")).is_file() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(entry.path()) {
                if let Ok(meta) = serde_json::from_str::<ConfigSnapshotMeta>(&text) {
                    snaps.push(meta);
                }
            }
        }
        // Newest first (highest epoch, then highest seq, then lexicographical ID).
        snaps.sort_by(|a, b| {
            b.epoch
                .partial_cmp(&a.epoch)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.seq.cmp(&a.seq))
                .then_with(|| b.id.cmp(&a.id))
        });
        snaps
    }

    /// List retained config snapshots (newest first, up to 25).
    pub fn list_history(&self) -> Vec<ConfigSnapshotMeta> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.list_history_unlocked()
    }

    /// Produce a redacted line-by-line diff comparing snapshot `id` against current `servers.json`.
    pub fn diff_snapshot(&self, id: &str) -> Result<ConfigDiffResult, String> {
        let valid_id = Self::validate_snapshot_id(id)?;
        let dir = self.history_dir();
        let snap_path = dir.join(format!("{valid_id}.json"));
        let meta_path = dir.join(format!("{valid_id}.meta.json"));
        if !snap_path.is_file() {
            return Err(format!("Config snapshot '{valid_id}' not found"));
        }
        let snap_raw = fs::read_to_string(&snap_path)
            .map_err(|e| format!("Failed reading snapshot '{valid_id}': {e}"))?;
        let snap_val: Value = serde_json::from_str(&snap_raw)
            .map_err(|e| format!("Snapshot '{valid_id}' contains invalid JSON: {e}"))?;
        let snap_redacted = serde_json::to_string_pretty(&redact_raw_config_value(&snap_val))
            .map_err(|e| format!("Failed formatting redacted snapshot: {e}"))?;

        let cur_redacted = self.read_redacted_raw_json()?;
        let meta = fs::read_to_string(&meta_path)
            .ok()
            .and_then(|t| serde_json::from_str::<ConfigSnapshotMeta>(&t).ok())
            .unwrap_or(ConfigSnapshotMeta {
                id: valid_id.clone(),
                ts: String::new(),
                epoch: 0.0,
                seq: 0,
                actor: "admin".to_string(),
                summary: String::new(),
                size_bytes: snap_raw.len() as u64,
            });

        let diff_lines = compute_line_diff(&snap_redacted, &cur_redacted);
        let added_lines = diff_lines.iter().filter(|l| l.kind == "add").count();
        let removed_lines = diff_lines.iter().filter(|l| l.kind == "del").count();
        Ok(ConfigDiffResult {
            id: valid_id,
            ts: meta.ts,
            actor: meta.actor,
            summary: meta.summary,
            identical: added_lines == 0 && removed_lines == 0,
            added_lines,
            removed_lines,
            diff_lines,
        })
    }

    /// Restore `servers.json` from snapshot `id` (validating first and snapshotting current config).
    pub fn rollback_to_snapshot(&self, id: &str, actor: &str) -> Result<SettingsView, String> {
        if !self.writable {
            return Err("Config directory is mounted read-only; rollback disabled".to_string());
        }
        let valid_id = Self::validate_snapshot_id(id)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let snap_path = self.history_dir().join(format!("{valid_id}.json"));
        if !snap_path.is_file() {
            return Err(format!("Config snapshot '{valid_id}' not found"));
        }
        let snap_text = fs::read_to_string(&snap_path)
            .map_err(|e| format!("Failed reading snapshot '{valid_id}': {e}"))?;

        let mk_opt = self.effective_master_key();
        let (_ctrl, servers) = parse_config_str_with_env(
            &snap_text,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            true,
        )?;
        if !servers.iter().any(|s| s.enabled) {
            return Err("Cannot roll back to a snapshot with zero enabled servers".to_string());
        }

        // Snapshot current config before overwriting so rollback itself is undoable.
        let _ = self.snapshot_current_config_locked(actor, &format!("Pre-rollback to {valid_id}"));

        let write_bytes = if snap_text.ends_with('\n') {
            snap_text.into_bytes()
        } else {
            format!("{snap_text}\n").into_bytes()
        };
        atomic_write_file(&self.config_path, &write_bytes, 0o644)?;

        // Clear any pending Commit-Confirmed state cleanly.
        let pending_path = self.pending_confirm_path();
        if pending_path.exists() {
            let _ = fs::remove_file(&pending_path);
        }

        self.read_settings_view()
    }

    /// Confirm an active Commit-Confirmed change and flush deferred `.secrets/` deletions.
    pub fn confirm_pending(&self) -> Result<(PendingConfirmState, SettingsView), String> {
        if !self.writable {
            return Err("Config directory is mounted read-only".to_string());
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let pending_path = self.pending_confirm_path();
        let text = fs::read_to_string(&pending_path)
            .map_err(|_| "No pending Commit-Confirmed change to confirm".to_string())?;
        let pending: PendingConfirmState = serde_json::from_str(&text)
            .map_err(|e| format!("Corrupt pending confirmation state: {e}"))?;

        let _ = fs::remove_file(&pending_path);

        // Now safely delete deferred orphaned managed secrets that are still unreferenced.
        let current_referenced = self
            .load_raw_json()
            .map(|r| collect_managed_secret_paths(&r, &self.secrets_dir()))
            .unwrap_or_default();
        for old_path in &pending.deferred_delete_secrets {
            if !current_referenced.contains(old_path) {
                self.remove_managed_secret_if_present(old_path);
            }
        }
        self.prune_history_locked(None);

        let view = self.read_settings_view()?;
        Ok((pending, view))
    }

    /// Revert an active Commit-Confirmed change back to its pre-change snapshot, keeping
    /// all pre-existing deferred `.secrets/` files intact.
    pub fn revert_pending(&self) -> Result<(PendingConfirmState, SettingsView), String> {
        if !self.writable {
            return Err("Config directory is mounted read-only".to_string());
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let pending = self.revert_pending_locked()?;
        let view = self.read_settings_view()?;
        Ok((pending, view))
    }

    fn revert_pending_locked(&self) -> Result<PendingConfirmState, String> {
        let pending_path = self.pending_confirm_path();
        let text = fs::read_to_string(&pending_path)
            .map_err(|_| "No pending Commit-Confirmed change to revert".to_string())?;
        let pending: PendingConfirmState = serde_json::from_str(&text)
            .map_err(|e| format!("Corrupt pending confirmation state: {e}"))?;

        let snap_id = Self::validate_snapshot_id(&pending.rollback_snapshot_id)?;
        let snap_path = self.history_dir().join(format!("{snap_id}.json"));
        let snap_bytes = fs::read(&snap_path).map_err(|e| {
            format!("Failed reading rollback snapshot '{snap_id}' for auto-revert: {e}")
        })?;

        atomic_write_file(&self.config_path, &snap_bytes, 0o644)?;
        let _ = fs::remove_file(&pending_path);

        // Remove any brand-new secret files created ONLY by the reverted change (never touch deferred_delete_secrets!).
        let restored_referenced = self
            .load_raw_json()
            .map(|r| collect_managed_secret_paths(&r, &self.secrets_dir()))
            .unwrap_or_default();
        for created_path in &pending.created_secrets {
            if !restored_referenced.contains(created_path) {
                self.remove_managed_secret_if_present(created_path);
            }
        }
        self.prune_history_locked(None);
        Ok(pending)
    }

    /// Startup crash/restart safeguard: if `.history/.pending_confirm.json` exists on startup,
    /// the process restarted before the operator confirmed — immediately auto-revert to the
    /// pre-change snapshot so the controller boots with a known-good config.
    pub fn check_startup_pending_confirm(&self) -> Result<Option<PendingConfirmState>, String> {
        if !self.writable {
            return Ok(None);
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !self.pending_confirm_path().is_file() {
            return Ok(None);
        }
        let reverted = self.revert_pending_locked()?;
        Ok(Some(reverted))
    }

    /// Evaluate live Commit-Confirmed auto-revert triggers:
    /// 1. Timer expired (`now_epoch >= deadline_epoch`)
    /// 2. Any enabled host entered thermal emergency
    /// 3. Any previously reachable host failed `>= 2` consecutive polls
    pub fn check_pending_confirm_triggers(
        &self,
        now_epoch: f64,
        host_health: &[(String, bool, u32)],
    ) -> Option<String> {
        let pending = self.pending_confirm_state()?;
        if now_epoch >= pending.deadline_epoch {
            return Some("confirm-timeout-expired".to_string());
        }
        for (name, in_emergency, consecutive_errors) in host_health {
            if *in_emergency {
                return Some(format!("host-thermal-emergency:{name}"));
            }
            if *consecutive_errors >= 2
                && pending.baseline_reachable_servers.iter().any(|b| b == name)
            {
                return Some(format!("host-unreachable:{name}"));
            }
        }
        None
    }

    fn write_pending_confirm_locked(&self, state: &PendingConfirmState) -> Result<(), String> {
        let dir = self.history_dir();
        fs::create_dir_all(&dir).map_err(|e| {
            format!(
                "Failed creating config history directory '{}': {e}",
                dir.display()
            )
        })?;
        set_mode_best_effort(&dir, 0o700);
        let json_text = serde_json::to_string_pretty(state)
            .map_err(|e| format!("Failed serializing pending confirm state: {e}"))?;
        atomic_write_file(
            &self.pending_confirm_path(),
            format!("{json_text}\n").as_bytes(),
            0o600,
        )
    }

    fn ensure_no_pending_confirm_locked(&self) -> Result<(), String> {
        if self.pending_confirm_path().is_file() {
            return Err(
                "A Commit-Confirmed change is currently pending — confirm or revert it before saving new changes"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Store a newly provisioned dedicated iDRAC account's generated password directly in
    /// `.secrets/<slug>` (write-only, never returned to the browser).
    pub fn store_provisioned_secret(
        &self,
        server_name: &str,
        password: &SecretString,
    ) -> Result<PathBuf, String> {
        if !self.writable {
            return Err("Config directory is mounted read-only".to_string());
        }
        let slug = secret_slug(server_name)?;
        self.write_secret_file(&slug, password.expose())
    }

    fn write_secret_file(&self, slug: &str, plaintext: &str) -> Result<PathBuf, String> {
        let path = self.write_secret_file_raw(slug, plaintext)?;
        self.record_secret_rotation(
            slug,
            SecretMetaEntry {
                rotated_at: timestamp_rfc3339_now(),
                rotated_epoch: now_epoch_seconds(),
            },
        );
        Ok(path)
    }

    fn write_secret_file_preserving_meta(
        &self,
        slug: &str,
        plaintext: &str,
        preserved_meta: Option<SecretMetaEntry>,
    ) -> Result<PathBuf, String> {
        let path = self.write_secret_file_raw(slug, plaintext)?;
        if let Some(entry) = preserved_meta {
            self.record_secret_rotation(slug, entry);
        }
        Ok(path)
    }

    fn write_secret_file_raw(&self, slug: &str, plaintext: &str) -> Result<PathBuf, String> {
        let dir = self.secrets_dir();
        fs::create_dir_all(&dir).map_err(|e| {
            format!(
                "Failed to create secrets directory '{}': {e}",
                dir.display()
            )
        })?;
        set_mode_best_effort(&dir, 0o700);

        let payload = match self.effective_master_key() {
            Some(ref mk) => encrypt_secret_value(plaintext, mk),
            None => plaintext.to_string(),
        };
        let path = self.secret_file_for_slug(slug);
        atomic_write_file(&path, payload.as_bytes(), 0o600)?;
        Ok(path)
    }

    fn remove_managed_secret_if_present(&self, path_str: &str) {
        let candidate = Path::new(path_str);
        let dir = self.secrets_dir();
        if candidate.parent() == Some(dir.as_path()) && candidate.is_file() {
            let _ = fs::remove_file(candidate);
            if let Some(slug) = candidate.file_name().and_then(|s| s.to_str()) {
                self.remove_secret_meta_entry(slug);
            }
        }
    }

    /// Rotate a server's dedicated Dell iDRAC IPMI password with live verify-before-swap,
    /// atomically updating `<config_dir>/.secrets/<slug>` (preserving `DMFC_MASTER_KEY`
    /// encryption when enabled) and `.secrets/.meta.json` WITHOUT rewriting `servers.json`,
    /// creating `.history/` snapshots, or tripping Commit-Confirmed for managed `.secrets/` hosts.
    pub fn rotate_server_password<R: IpmiRunner>(
        &self,
        runner: &R,
        server_name: &str,
        root_credentials: Option<(&str, &str)>,
        timeout_seconds: Option<u64>,
    ) -> Result<(RotatePasswordOutcome, SettingsView), String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; password rotation disabled".to_string(),
            );
        }
        let target_name = server_name.trim();
        if target_name.is_empty() {
            return Err("Server name is required for password rotation".to_string());
        }

        let raw_text = fs::read_to_string(&self.config_path)
            .map_err(|e| format!("Failed reading '{}': {e}", self.config_path.display()))?;
        let mk_opt = self.effective_master_key();
        let (ctrl, parsed_servers) = parse_config_str_with_env(
            &raw_text,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            true,
        )?;
        let Some(srv) = parsed_servers.iter().find(|s| s.name == target_name) else {
            return Err(format!("Server '{target_name}' not found"));
        };

        let raw_srv = self.find_raw_server_by_name(target_name)?;
        if raw_srv
            .get("idrac_password_env")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(format!(
                "Server '{target_name}' uses idrac_password_env; rotate the credential in your orchestrator or switch it to write-only .secrets/ storage first"
            ));
        }

        let managed_slug = if let Some(pw_file) = raw_srv
            .get("idrac_password_file")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let p = Path::new(pw_file);
            if p.parent() != Some(self.secrets_dir().as_path()) {
                return Err(format!(
                    "Server '{target_name}' uses an external idrac_password_file outside .secrets/; external secret files hot-reload automatically when rotated by your secret manager"
                ));
            }
            p.file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string)
                .ok_or_else(|| "Invalid managed secret file path".to_string())?
        } else {
            secret_slug(target_name)?
        };
        let was_inline_password = raw_srv
            .get("idrac_password_file")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(|s| s.is_empty());

        let eff_timeout = timeout_seconds
            .unwrap_or_else(|| srv.effective_timeout(ctrl.command_timeout_seconds))
            .clamp(5, 60);

        // Execute live rotation + verify-before-swap BEFORE touching any local secret file.
        let rotated = rotate_dedicated_idrac_password(runner, srv, root_credentials, eff_timeout)?;

        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let secret_path =
            self.write_secret_file_raw(&managed_slug, rotated.new_password.expose())?;
        let rotated_at = timestamp_rfc3339_now();
        let rotated_epoch = now_epoch_seconds();
        self.record_secret_rotation(
            &managed_slug,
            SecretMetaEntry {
                rotated_at: rotated_at.clone(),
                rotated_epoch,
            },
        );

        // Only update servers.json if migrating a legacy inline password into `.secrets/<slug>`.
        if was_inline_password {
            let mut root = self.load_raw_json()?;
            if let Some(arr) = root.get_mut("servers").and_then(Value::as_array_mut) {
                if let Some(obj) = arr.iter_mut().find_map(|v| {
                    let o = v.as_object_mut()?;
                    (o.get("name").and_then(Value::as_str) == Some(target_name)).then_some(o)
                }) {
                    obj.remove("idrac_password");
                    obj.insert(
                        "idrac_password_file".into(),
                        json!(secret_path.display().to_string()),
                    );
                }
            }
            let candidate = serde_json::to_string_pretty(&Value::Object(root))
                .map_err(|e| format!("Failed serializing servers.json: {e}"))?;
            atomic_write_file(
                &self.config_path,
                format!("{candidate}\n").as_bytes(),
                0o644,
            )?;
        }

        let view = self.read_settings_view()?;
        let outcome = RotatePasswordOutcome {
            server: target_name.to_string(),
            username: rotated.username,
            slot: rotated.slot,
            verified: rotated.verified,
            used_root_credentials: rotated.used_root_credentials,
            secret_rotated_at: rotated_at,
            password_age_days: 0,
        };
        Ok((outcome, view))
    }

    fn load_raw_json(&self) -> Result<Map<String, Value>, String> {
        if !self.config_path.exists() {
            return Ok(default_root_json());
        }
        let text = fs::read_to_string(&self.config_path)
            .map_err(|e| format!("Failed reading '{}': {e}", self.config_path.display()))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("Invalid JSON in '{}': {e}", self.config_path.display()))?;
        val.as_object()
            .cloned()
            .ok_or_else(|| "servers.json root must be a JSON object".to_string())
    }

    /// Return a strictly write-only view of current settings (NEVER exposes any password value).
    pub fn read_settings_view(&self) -> Result<SettingsView, String> {
        let exists = self.config_path.exists();
        let now_ep = now_epoch_seconds();
        let env_ui_profile = std::env::var("UI_PROFILE")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .and_then(|v| UiProfile::parse(&v).ok());
        if !exists {
            return Ok(SettingsView {
                config_path: self.config_path.display().to_string(),
                config_exists: false,
                config_writable: self.writable,
                encryption_at_rest: self.encryption_at_rest(),
                ui_profile: env_ui_profile
                    .unwrap_or(UiProfile::Standard)
                    .as_str()
                    .to_string(),
                ui_profile_from_env: env_ui_profile.is_some(),
                active_enterprise_features: Vec::new(),
                loop_interval_seconds: 30,
                command_timeout_seconds: 20,
                max_runtime_minutes: 0,
                config_watch_seconds: 15,
                debug_log_path: Some("/logs/dell-multi-fan-controller.jsonl".to_string()),
                audit_log_path: None,
                audit_log_max_mb: 10,
                syslog: None,
                web_ui_require_auth: false,
                web_ui_public_metrics_health: true,
                forward_auth: None,
                thermal_groups: ThermalGroupsSettingsDto {
                    neighbor_emergency_boost_pct: 0,
                    groups: std::collections::BTreeMap::new(),
                },
                electricity_cost_per_kwh: None,
                pending_confirm: self.pending_confirm_view(now_ep),
                servers: Vec::new(),
            });
        }

        let raw_text = fs::read_to_string(&self.config_path)
            .map_err(|e| format!("Failed reading '{}': {e}", self.config_path.display()))?;
        let raw_val: Value = serde_json::from_str(&raw_text)
            .map_err(|e| format!("Invalid JSON in '{}': {e}", self.config_path.display()))?;
        let (ctrl, parsed_servers) = parse_config_str_with_env(
            &raw_text,
            "servers.json",
            |k| {
                if k == "UI_PROFILE" {
                    std::env::var(k).ok()
                } else {
                    None
                }
            },
            false,
        )?;

        let raw_servers = raw_val
            .get("servers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let secrets_meta_map = self.load_secrets_meta();
        let mut views = Vec::with_capacity(parsed_servers.len());
        for (idx, srv) in parsed_servers.iter().enumerate() {
            let raw_srv = raw_servers.get(idx).and_then(Value::as_object);
            let (pw_source, pw_configured, pw_env) = inspect_raw_password_meta(raw_srv, srv);
            let (secret_rotated_at, password_age_days) =
                self.inspect_secret_rotation(raw_srv, now_ep, &secrets_meta_map);
            let preset = raw_srv
                .and_then(|o| o.get("preset"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let disable_pcie = srv.pre_static_raw_commands.iter().any(|seq| {
                seq.len() == DELL_DISABLE_PCIE_RESPONSE_HEX.len()
                    && seq
                        .iter()
                        .zip(DELL_DISABLE_PCIE_RESPONSE_HEX.iter())
                        .all(|(a, b)| a.eq_ignore_ascii_case(b))
            });

            views.push(ServerSettingsView {
                name: srv.name.clone(),
                enabled: srv.enabled,
                monitor_only: srv.monitor_only,
                bmc_vendor: srv.bmc_vendor.as_str().to_string(),
                supermicro_zones: srv.supermicro_zones.clone(),
                supermicro_auto_mode: srv.supermicro_auto_mode,
                inlet_sensor: srv.inlet_sensor.clone(),
                exhaust_sensor: srv.exhaust_sensor.clone(),
                preset,
                ipmi_interface: srv.ipmi_interface.as_str().to_string(),
                redfish_insecure_tls: srv.redfish_insecure_tls,
                redfish_chassis_id: srv.redfish_chassis_id.clone(),
                redfish_control_mode: srv.redfish_control_mode.as_str().to_string(),
                redfish_profile_dwell_seconds: srv.redfish_profile_dwell_seconds,
                idrac_host: srv.idrac_host.clone(),
                idrac_username: srv.idrac_username.clone(),
                ipmi_port: srv.ipmi_port,
                ipmi_cipher_suite: srv.ipmi_cipher_suite,
                ipmi_privilege_level: srv.ipmi_privilege_level.map(|p| p.as_str().to_string()),
                ipmi_batch_mode: srv.ipmi_batch_mode,
                password_configured: pw_configured,
                password_source: pw_source.to_string(),
                idrac_password_env: pw_env,
                secret_rotated_at,
                password_age_days,
                emergency_threshold_c: srv.emergency_threshold_c,
                hysteresis_down_c: srv.hysteresis_down_c,
                min_step_hold_seconds: srv.min_step_hold_seconds,
                force_static_mode: srv.force_static_mode,
                shutdown_fan_pct: srv.shutdown_fan_pct,
                min_fan_rpm_guard: srv.min_fan_rpm_guard,
                max_fan_rpm_guard: srv.max_fan_rpm_guard,
                poll_power_watts: srv.poll_power_watts,
                poll_chassis_health: srv.poll_chassis_health,
                poll_sel_events: srv.poll_sel_events,
                chassis_health_interval_seconds: srv.chassis_health_interval_seconds,
                detect_failed_fans: srv.detect_failed_fans,
                auto_damp_hunting: srv.auto_damp_hunting,
                disable_pcie_response: disable_pcie,
                rack: srv.rack.clone(),
                u_position: srv.u_position,
                u_height: srv.u_height,
                thermal_group: srv.thermal_group.clone(),
                tags: srv.tags.clone(),
                fan_curve: srv
                    .fan_curve
                    .iter()
                    .map(|b| FanBandDto {
                        temp_gte_c: b.temp_gte_c,
                        fan_pct: b.fan_pct,
                    })
                    .collect(),
            });
        }

        let active_enterprise_features = ctrl.active_enterprise_features();
        Ok(SettingsView {
            config_path: self.config_path.display().to_string(),
            config_exists: true,
            config_writable: self.writable,
            encryption_at_rest: self.encryption_at_rest(),
            ui_profile: ctrl.ui_profile.as_str().to_string(),
            ui_profile_from_env: ctrl.ui_profile_from_env,
            active_enterprise_features,
            loop_interval_seconds: ctrl.loop_interval_seconds,
            command_timeout_seconds: ctrl.command_timeout_seconds,
            max_runtime_minutes: ctrl.max_runtime_minutes,
            config_watch_seconds: ctrl.config_watch_seconds,
            debug_log_path: ctrl.debug_log_path,
            audit_log_path: ctrl.audit_log_path,
            audit_log_max_mb: ctrl.audit_log_max_mb,
            syslog: ctrl.syslog.as_ref().map(SyslogSettingsDto::from),
            web_ui_require_auth: ctrl.web_ui_require_auth,
            web_ui_public_metrics_health: ctrl.web_ui_public_metrics_health,
            forward_auth: ctrl.forward_auth.as_ref().map(ForwardAuthSettingsDto::from),
            thermal_groups: ThermalGroupsSettingsDto::from(&ctrl.thermal_groups),
            electricity_cost_per_kwh: ctrl.electricity_cost_per_kwh,
            pending_confirm: self.pending_confirm_view(now_ep),
            servers: views,
        })
    }

    /// Read the current web authentication runtime configuration (`web_ui_require_auth`,
    /// `web_ui_public_metrics_health`, `forward_auth`) from disk for live WebContext sync.
    pub fn load_web_auth_config(&self) -> (bool, bool, Option<ForwardAuthConfig>) {
        let Ok(raw_text) = fs::read_to_string(&self.config_path) else {
            return (false, true, None);
        };
        match parse_config_str_with_env(&raw_text, "servers.json", |_| None, false) {
            Ok((ctrl, _)) => (
                ctrl.web_ui_require_auth,
                ctrl.web_ui_public_metrics_health,
                ctrl.forward_auth,
            ),
            Err(_) => (false, true, None),
        }
    }

    /// Non-destructively update ONLY top-level `ui_profile` in `servers.json`.
    /// Never disables, drops, or modifies any other field.
    pub fn set_ui_profile(&self, raw_profile: &str) -> Result<SettingsView, String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; switch Interface Mode locally in the browser"
                    .to_string(),
            );
        }
        let parsed = UiProfile::parse(raw_profile)?;
        if std::env::var("UI_PROFILE")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return Err(
                "ui_profile is overridden by the UI_PROFILE environment variable".to_string(),
            );
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut root = self.load_raw_json()?;
        root.insert("ui_profile".into(), json!(parsed.as_str()));
        let candidate = serde_json::to_string_pretty(&Value::Object(root))
            .map_err(|e| format!("Failed serializing servers.json: {e}"))?;
        let mk_opt = self.effective_master_key();
        parse_config_str_with_env(
            &candidate,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            self.config_path.exists(),
        )?;
        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;
        self.read_settings_view()
    }

    /// Add or update a server atomically, enforcing the host-swap credential protection guard.
    pub fn save_server(&self, req: &ServerUpsertRequest) -> Result<SettingsView, String> {
        self.save_server_with_options(req, "admin", &[])
    }

    /// Add or update a server with explicit audit actor and baseline reachable hosts for
    /// optional Commit-Confirmed auto-revert (`req.confirm_timeout_seconds`).
    pub fn save_server_with_options(
        &self,
        req: &ServerUpsertRequest,
        actor: &str,
        baseline_reachable_servers: &[String],
    ) -> Result<SettingsView, String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let confirm_timeout = Self::validate_confirm_timeout(req.confirm_timeout_seconds)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_no_pending_confirm_locked()?;

        let mut root = self.load_raw_json()?;
        let pre_existing_secrets = collect_managed_secret_paths(&root, &self.secrets_dir());
        let servers_arr = root
            .entry("servers".to_string())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| "servers.json 'servers' field must be an array".to_string())?;

        let (updated_obj, secret_write, old_secret_to_delete, existing_idx) =
            self.prepare_server_object(servers_arr, req)?;

        let mut created_secrets: Vec<String> = Vec::new();
        if let Some((ref slug, ref pw, ref preserve_from_old)) = secret_write {
            let path = if let Some(ref old_slug) = preserve_from_old {
                let prev_meta = self.load_secrets_meta().remove(old_slug);
                self.write_secret_file_preserving_meta(slug, pw, prev_meta)?
            } else {
                self.write_secret_file(slug, pw)?
            };
            let path_str = path.display().to_string();
            if !pre_existing_secrets.contains(&path_str) {
                created_secrets.push(path_str);
            }
        }

        if let Some(idx) = existing_idx {
            servers_arr[idx] = Value::Object(updated_obj);
        } else {
            servers_arr.push(Value::Object(updated_obj));
        }

        let candidate = serde_json::to_string_pretty(&Value::Object(root))
            .map_err(|e| format!("Failed serializing servers.json: {e}"))?;
        let mk_opt = self.effective_master_key();
        if let Err(err) = parse_config_str_with_env(
            &candidate,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            true,
        ) {
            if let Some((ref slug, _, _)) = secret_write {
                if existing_idx.is_none() {
                    let p = self.secret_file_for_slug(slug);
                    let _ = fs::remove_file(p);
                }
            }
            return Err(err);
        }

        let action_verb = if existing_idx.is_some() {
            "Updated"
        } else {
            "Added"
        };
        let summary = format!("{action_verb} server '{}'", req.name.trim());
        let snap_opt = self.snapshot_current_config_locked(actor, &summary)?;

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;

        if let (Some(timeout_secs), Some(snap)) = (confirm_timeout, snap_opt) {
            let now_ep = now_epoch_seconds();
            let pending = PendingConfirmState {
                rollback_snapshot_id: snap.id,
                created_at_epoch: now_ep,
                deadline_epoch: now_ep + timeout_secs as f64,
                timeout_seconds: timeout_secs,
                actor: actor.to_string(),
                summary,
                deferred_delete_secrets: old_secret_to_delete.into_iter().collect(),
                created_secrets,
                baseline_reachable_servers: baseline_reachable_servers.to_vec(),
            };
            self.write_pending_confirm_locked(&pending)?;
        } else if let Some(old_path) = old_secret_to_delete {
            self.remove_managed_secret_if_present(&old_path);
        }

        self.read_settings_view()
    }

    /// Complete the First-Run Setup Wizard with one or more servers.
    pub fn save_wizard_config(&self, req: &WizardCompleteRequest) -> Result<SettingsView, String> {
        if !self.writable {
            return Err("Config directory is mounted read-only; wizard cannot save".to_string());
        }
        if req.servers.is_empty() {
            return Err("Add at least one server before saving".to_string());
        }
        if !req.servers.iter().any(|s| s.enabled) {
            return Err("At least one server must be enabled".to_string());
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let mut root = self.load_raw_json()?;
        if let Some(v) = req.loop_interval_seconds {
            root.insert("loop_interval_seconds".into(), json!(v));
        }
        if let Some(v) = req.command_timeout_seconds {
            root.insert("command_timeout_seconds".into(), json!(v));
        }
        if let Some(v) = req.max_runtime_minutes {
            root.insert("max_runtime_minutes".into(), json!(v));
        }
        root.entry("config_watch_seconds".to_string())
            .or_insert_with(|| json!(15));

        let mut servers_arr: Vec<Value> = Vec::with_capacity(req.servers.len());
        let mut written_secrets: Vec<PathBuf> = Vec::new();
        for srv_req in &req.servers {
            let (obj, secret_write, _, _) = self.prepare_server_object(&servers_arr, srv_req)?;
            if let Some((ref slug, ref pw, _)) = secret_write {
                let p = self.write_secret_file(slug, pw)?;
                written_secrets.push(p);
            }
            servers_arr.push(Value::Object(obj));
        }
        root.insert("servers".into(), Value::Array(servers_arr));

        let candidate = serde_json::to_string_pretty(&Value::Object(root))
            .map_err(|e| format!("Failed serializing servers.json: {e}"))?;
        let mk_opt = self.effective_master_key();
        if let Err(err) = parse_config_str_with_env(
            &candidate,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            true,
        ) {
            for p in written_secrets {
                let _ = fs::remove_file(p);
            }
            return Err(err);
        }

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;
        self.read_settings_view()
    }

    /// Delete a server and clean up any managed `.secrets/<slug>` file.
    pub fn delete_server(&self, server_name: &str) -> Result<SettingsView, String> {
        self.delete_server_with_options(server_name, "admin", None, &[])
    }

    pub fn delete_server_with_options(
        &self,
        server_name: &str,
        actor: &str,
        confirm_timeout_seconds: Option<u64>,
        baseline_reachable_servers: &[String],
    ) -> Result<SettingsView, String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let confirm_timeout = Self::validate_confirm_timeout(confirm_timeout_seconds)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_no_pending_confirm_locked()?;

        let mut root = self.load_raw_json()?;
        let servers_arr = root
            .get_mut("servers")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| "servers.json has no 'servers' array".to_string())?;

        let Some(idx) = servers_arr
            .iter()
            .position(|v| v.get("name").and_then(Value::as_str) == Some(server_name))
        else {
            return Err(format!("Server '{server_name}' not found"));
        };

        let enabled_after = servers_arr
            .iter()
            .enumerate()
            .filter(|&(i, v)| i != idx && v.get("enabled").and_then(Value::as_bool).unwrap_or(true))
            .count();
        if enabled_after == 0 {
            return Err(
                "Cannot delete the last enabled server (add or enable another server first)"
                    .to_string(),
            );
        }

        let removed = servers_arr.remove(idx);
        let old_secret = removed
            .get("idrac_password_file")
            .and_then(Value::as_str)
            .map(str::to_string);

        let candidate = serde_json::to_string_pretty(&Value::Object(root))
            .map_err(|e| format!("Failed serializing servers.json: {e}"))?;
        let mk_opt = self.effective_master_key();
        parse_config_str_with_env(
            &candidate,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            true,
        )?;

        let summary = format!("Deleted server '{server_name}'");
        let snap_opt = self.snapshot_current_config_locked(actor, &summary)?;

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;
        if let (Some(timeout_secs), Some(snap)) = (confirm_timeout, snap_opt) {
            let now_ep = now_epoch_seconds();
            let pending = PendingConfirmState {
                rollback_snapshot_id: snap.id,
                created_at_epoch: now_ep,
                deadline_epoch: now_ep + timeout_secs as f64,
                timeout_seconds: timeout_secs,
                actor: actor.to_string(),
                summary,
                deferred_delete_secrets: old_secret.into_iter().collect(),
                created_secrets: Vec::new(),
                baseline_reachable_servers: baseline_reachable_servers.to_vec(),
            };
            self.write_pending_confirm_locked(&pending)?;
        } else if let Some(old_path) = old_secret {
            self.remove_managed_secret_if_present(&old_path);
        }
        self.read_settings_view()
    }

    /// Update top-level controller settings (`loop_interval_seconds`, timeouts, watch interval,
    /// optional `ui_profile`, `audit_log_*`, `syslog`). Strictly non-destructive: omitted
    /// optional fields never touch existing keys in `servers.json`.
    pub fn save_global_settings(&self, req: &GlobalSettingsUpdate) -> Result<SettingsView, String> {
        self.save_global_settings_with_options(req, "admin", &[])
    }

    pub fn save_global_settings_with_options(
        &self,
        req: &GlobalSettingsUpdate,
        actor: &str,
        baseline_reachable_servers: &[String],
    ) -> Result<SettingsView, String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let confirm_timeout = Self::validate_confirm_timeout(req.confirm_timeout_seconds)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_no_pending_confirm_locked()?;

        let mut root = self.load_raw_json()?;
        let mut changed_parts: Vec<&str> = Vec::new();
        if let Some(v) = req.loop_interval_seconds {
            if v < 1 {
                return Err("loop_interval_seconds must be >= 1".to_string());
            }
            root.insert("loop_interval_seconds".into(), json!(v));
            changed_parts.push("timing");
        }
        if let Some(v) = req.command_timeout_seconds {
            if v < 1 {
                return Err("command_timeout_seconds must be >= 1".to_string());
            }
            root.insert("command_timeout_seconds".into(), json!(v));
            if !changed_parts.contains(&"timing") {
                changed_parts.push("timing");
            }
        }
        if let Some(v) = req.max_runtime_minutes {
            root.insert("max_runtime_minutes".into(), json!(v));
            if !changed_parts.contains(&"timing") {
                changed_parts.push("timing");
            }
        }
        if let Some(v) = req.config_watch_seconds {
            root.insert("config_watch_seconds".into(), json!(v));
            if !changed_parts.contains(&"timing") {
                changed_parts.push("timing");
            }
        }
        if let Some(ref raw_prof) = req.ui_profile {
            let parsed = UiProfile::parse(raw_prof)?;
            root.insert("ui_profile".into(), json!(parsed.as_str()));
            changed_parts.push("ui_profile");
        }
        if let Some(ref raw_audit) = req.audit_log_path {
            let trimmed = raw_audit.trim();
            if trimmed.is_empty() {
                root.remove("audit_log_path");
            } else {
                root.insert("audit_log_path".into(), json!(trimmed));
            }
            changed_parts.push("audit_log");
        }
        if let Some(max_mb) = req.audit_log_max_mb {
            root.insert("audit_log_max_mb".into(), json!(max_mb));
            if !changed_parts.contains(&"audit_log") {
                changed_parts.push("audit_log");
            }
        }
        if let Some(ref sl) = req.syslog {
            let proto = match sl.protocol.as_deref() {
                Some(p) => SyslogProtocol::parse(p)?,
                None => SyslogProtocol::Udp,
            };
            let facility = sl.facility.unwrap_or(16);
            if facility > 23 {
                return Err(format!("syslog.facility must be 0..23, got {facility}"));
            }
            let app_name = sl
                .app_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("dell-multi-fan-controller");
            root.insert(
                "syslog".into(),
                json!({
                    "enabled": sl.enabled,
                    "host": sl.host.trim(),
                    "port": sl.port,
                    "protocol": proto.as_str(),
                    "facility": facility,
                    "app_name": app_name,
                    "include_audit": sl.include_audit,
                    "include_alerts": sl.include_alerts,
                }),
            );
            changed_parts.push("syslog");
        }
        if let Some(req_auth) = req.web_ui_require_auth {
            root.insert("web_ui_require_auth".into(), json!(req_auth));
            changed_parts.push("web_auth");
        }
        if let Some(pub_mh) = req.web_ui_public_metrics_health {
            root.insert("web_ui_public_metrics_health".into(), json!(pub_mh));
            if !changed_parts.contains(&"web_auth") {
                changed_parts.push("web_auth");
            }
        }
        if let Some(ref fa) = req.forward_auth {
            let def_role = match fa.default_role.as_deref() {
                Some(r) => ForwardAuthDefaultRole::parse(r)?,
                None => ForwardAuthDefaultRole::None,
            };
            let cidrs: Vec<String> = fa
                .trusted_proxy_cidrs
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let clean_vec = |v: &[String]| -> Vec<String> {
                v.iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            };
            let user_hdr = fa
                .user_header
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Remote-User");
            let groups_hdr = fa
                .groups_header
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Remote-Groups");
            let mut fa_obj = Map::new();
            fa_obj.insert("enabled".into(), json!(fa.enabled));
            fa_obj.insert("trusted_proxy_cidrs".into(), json!(cidrs));
            fa_obj.insert("user_header".into(), json!(user_hdr));
            fa_obj.insert("groups_header".into(), json!(groups_hdr));
            fa_obj.insert("admin_groups".into(), json!(clean_vec(&fa.admin_groups)));
            fa_obj.insert(
                "operator_groups".into(),
                json!(clean_vec(&fa.operator_groups)),
            );
            fa_obj.insert("viewer_groups".into(), json!(clean_vec(&fa.viewer_groups)));
            fa_obj.insert("default_role".into(), json!(def_role.as_str()));
            if let Some(logout_url) = fa
                .logout_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                fa_obj.insert("logout_url".into(), json!(logout_url));
            }
            root.insert("forward_auth".into(), Value::Object(fa_obj));
            changed_parts.push("forward_auth");
        }
        if let Some(ref tg) = req.thermal_groups {
            if tg.neighbor_emergency_boost_pct > 100 {
                return Err(format!(
                    "thermal_groups.neighbor_emergency_boost_pct must be 0..100, got {}",
                    tg.neighbor_emergency_boost_pct
                ));
            }
            let mut groups_obj = Map::new();
            for (gname, &pct) in &tg.groups {
                let clean = gname.trim();
                if clean.is_empty() {
                    continue;
                }
                if pct > 100 {
                    return Err(format!(
                        "thermal_groups.groups[{clean}] must be 0..100, got {pct}"
                    ));
                }
                groups_obj.insert(
                    clean.to_string(),
                    json!({ "neighbor_emergency_boost_pct": pct }),
                );
            }
            if tg.neighbor_emergency_boost_pct == 0 && groups_obj.is_empty() {
                root.remove("thermal_groups");
            } else {
                let mut tg_obj = Map::new();
                tg_obj.insert(
                    "neighbor_emergency_boost_pct".into(),
                    json!(tg.neighbor_emergency_boost_pct),
                );
                if !groups_obj.is_empty() {
                    tg_obj.insert("groups".into(), Value::Object(groups_obj));
                }
                root.insert("thermal_groups".into(), Value::Object(tg_obj));
            }
            changed_parts.push("thermal_groups");
        }
        if let Some(cost) = req.electricity_cost_per_kwh {
            if !cost.is_finite() || !(0.0..=100.0).contains(&cost) {
                return Err(format!(
                    "electricity_cost_per_kwh must be 0..100, got {cost}"
                ));
            }
            if cost > 0.0 {
                root.insert("electricity_cost_per_kwh".into(), json!(cost));
            } else {
                root.remove("electricity_cost_per_kwh");
            }
            changed_parts.push("power_cost");
        }

        let candidate = serde_json::to_string_pretty(&Value::Object(root))
            .map_err(|e| format!("Failed serializing servers.json: {e}"))?;
        let mk_opt = self.effective_master_key();
        parse_config_str_with_env(
            &candidate,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            self.config_path.exists(),
        )?;

        let summary = if changed_parts.is_empty() {
            "Updated global settings".to_string()
        } else {
            format!("Updated global settings ({})", changed_parts.join(", "))
        };
        let snap_opt = self.snapshot_current_config_locked(actor, &summary)?;

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;
        if let (Some(timeout_secs), Some(snap)) = (confirm_timeout, snap_opt) {
            let now_ep = now_epoch_seconds();
            let pending = PendingConfirmState {
                rollback_snapshot_id: snap.id,
                created_at_epoch: now_ep,
                deadline_epoch: now_ep + timeout_secs as f64,
                timeout_seconds: timeout_secs,
                actor: actor.to_string(),
                summary,
                deferred_delete_secrets: Vec::new(),
                created_secrets: Vec::new(),
                baseline_reachable_servers: baseline_reachable_servers.to_vec(),
            };
            self.write_pending_confirm_locked(&pending)?;
        }
        self.read_settings_view()
    }

    /// Return the current `servers.json` pretty-printed with all inline secret fields replaced by
    /// `REDACTED_SECRET_SENTINEL` so passwords/tokens are never sent back to the browser.
    pub fn read_redacted_raw_json(&self) -> Result<String, String> {
        let root = self.load_raw_json()?;
        let redacted = redact_raw_config_value(&Value::Object(root));
        serde_json::to_string_pretty(&redacted)
            .map_err(|e| format!("Failed serializing redacted servers.json: {e}"))
    }

    /// Dry-run validate a candidate raw `servers.json` payload from the Advanced JSON Editor
    /// (enforcing secret redaction restore, Host-Swap guards, and safe `*_file` path checks)
    /// without writing anything to disk.
    pub fn validate_raw_json(&self, raw_json: &str) -> Result<RawConfigValidationResult, String> {
        let (_candidate, total_servers, enabled_servers, _referenced_secrets) =
            self.prepare_and_validate_raw_json(raw_json)?;
        Ok(RawConfigValidationResult {
            valid: true,
            total_servers,
            enabled_servers,
            message: format!(
                "Configuration valid ({enabled_servers} enabled of {total_servers} server(s))."
            ),
        })
    }

    /// Validate and atomically save an edited raw `servers.json` from the Advanced JSON Editor,
    /// preserving write-only secrets, enforcing Host-Swap protection, and cleaning up orphaned
    /// managed `.secrets/` files for removed servers.
    pub fn save_raw_json(&self, raw_json: &str) -> Result<(SettingsView, String), String> {
        self.save_raw_json_with_options(raw_json, "admin", None, &[])
    }

    pub fn save_raw_json_with_options(
        &self,
        raw_json: &str,
        actor: &str,
        confirm_timeout_seconds: Option<u64>,
        baseline_reachable_servers: &[String],
    ) -> Result<(SettingsView, String), String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let confirm_timeout = Self::validate_confirm_timeout(confirm_timeout_seconds)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_no_pending_confirm_locked()?;

        let existing_root = self.load_raw_json()?;
        let old_managed_secrets = collect_managed_secret_paths(&existing_root, &self.secrets_dir());

        let (candidate, _total_servers, _enabled_servers, new_managed_secrets) =
            self.prepare_and_validate_raw_json(raw_json)?;

        let orphaned: Vec<String> = old_managed_secrets
            .into_iter()
            .filter(|old_path| !new_managed_secrets.contains(old_path))
            .collect();

        let summary = "Saved raw servers.json".to_string();
        let snap_opt = self.snapshot_current_config_locked(actor, &summary)?;

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;

        if let (Some(timeout_secs), Some(snap)) = (confirm_timeout, snap_opt) {
            let now_ep = now_epoch_seconds();
            let pending = PendingConfirmState {
                rollback_snapshot_id: snap.id,
                created_at_epoch: now_ep,
                deadline_epoch: now_ep + timeout_secs as f64,
                timeout_seconds: timeout_secs,
                actor: actor.to_string(),
                summary,
                deferred_delete_secrets: orphaned,
                created_secrets: Vec::new(),
                baseline_reachable_servers: baseline_reachable_servers.to_vec(),
            };
            self.write_pending_confirm_locked(&pending)?;
        } else {
            for old_path in orphaned {
                self.remove_managed_secret_if_present(&old_path);
            }
        }

        let view = self.read_settings_view()?;
        let redacted = self.read_redacted_raw_json()?;
        Ok((view, redacted))
    }

    fn prepare_and_validate_raw_json(
        &self,
        raw_json: &str,
    ) -> Result<(String, usize, usize, std::collections::HashSet<String>), String> {
        let parsed: Value =
            serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON syntax: {e}"))?;
        let mut incoming = parsed
            .as_object()
            .cloned()
            .ok_or_else(|| "Top-level servers.json value must be a JSON object".to_string())?;

        let existing_root = self.load_raw_json()?;
        let existing_file_paths =
            collect_all_file_field_values(&Value::Object(existing_root.clone()));
        let secrets_dir = self.secrets_dir();

        // Guard 1: Prevent introducing arbitrary new `*_file` paths via the Web UI (local file read oracle).
        verify_no_untrusted_file_paths(
            &Value::Object(incoming.clone()),
            &existing_file_paths,
            &secrets_dir,
        )?;

        // Guard 2: Restore unchanged `__REDACTED__` inline secrets & enforce Host-Swap protection.
        restore_and_guard_raw_secrets(&mut incoming, &existing_root)?;

        let candidate = serde_json::to_string_pretty(&Value::Object(incoming.clone()))
            .map_err(|e| format!("Failed serializing servers.json: {e}"))?;

        let mk_opt = self.effective_master_key();
        let (_ctrl, servers) = parse_config_str_with_env(
            &candidate,
            "servers.json",
            |k| {
                if k == "DMFC_MASTER_KEY" {
                    mk_opt.clone()
                } else {
                    std::env::var(k).ok()
                }
            },
            true,
        )?;

        let total_servers = servers.len();
        let enabled_servers = servers.iter().filter(|s| s.enabled).count();
        if enabled_servers == 0 {
            return Err("At least one server must be enabled".to_string());
        }

        let referenced_secrets = collect_managed_secret_paths(&incoming, &secrets_dir);
        Ok((
            candidate,
            total_servers,
            enabled_servers,
            referenced_secrets,
        ))
    }

    /// Build a temporary `ServerConfig` for read-only "Test & Auto-Detect" probing.
    ///
    /// **Host-Swap Guard:** If `password` is blank and referencing a saved server (`original_name`),
    /// the target `idrac_host`, `ipmi_port`, and `idrac_username` MUST match the saved server
    /// identically; otherwise the request is rejected so stored credentials cannot be sent to a
    /// modified host.
    pub fn resolve_test_server_config(
        &self,
        req: &TestServerRequest,
    ) -> Result<ServerConfig, String> {
        let iface = resolve_interface(req.ipmi_interface.as_deref(), &req.idrac_host)?;
        let local_open = iface == IpmiInterface::Open;
        let host = if local_open {
            "local".to_string()
        } else {
            let h = req.idrac_host.trim().to_string();
            if h.is_empty() {
                return Err("idrac_host is required for remote lanplus connection".to_string());
            }
            h
        };
        let username = if local_open {
            String::new()
        } else {
            let u = req.idrac_username.trim().to_string();
            if u.is_empty() {
                return Err("idrac_username is required for remote lanplus connection".to_string());
            }
            u
        };

        let mode = req
            .password_mode
            .as_deref()
            .unwrap_or(if local_open { "none" } else { "secret_file" })
            .trim()
            .to_ascii_lowercase();

        let ipmi_privilege_level = match req
            .ipmi_privilege_level
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(IpmiPrivilegeLevel::parse(raw)?),
            None => None,
        };

        let password = if local_open || mode == "none" {
            SecretString::default()
        } else if mode == "env" {
            let env_name = validate_env_var_name(req.idrac_password_env.as_deref().unwrap_or(""))?;
            let val = std::env::var(&env_name).unwrap_or_default();
            if val.is_empty() {
                return Err(format!(
                    "Environment variable '{env_name}' is not set or empty in this container"
                ));
            }
            SecretString::new(val)
        } else if mode == "staged_secret" {
            let slug = secret_slug(req.name.as_deref().unwrap_or(""))?;
            let path = self.secret_file_for_slug(&slug);
            let content = fs::read_to_string(&path).map_err(|_| {
                "No provisioned secret found for this server — run Auto-Create Account or enter a password"
                    .to_string()
            })?;
            let mk = self.effective_master_key();
            SecretString::new(decrypt_secret_value(&content, mk.as_deref())?)
        } else if let Some(pw) = req.password.as_deref().filter(|s| !s.is_empty()) {
            SecretString::new(pw.to_string())
        } else if let Some(ref orig_name) = req.original_name {
            // Host-swap guard: only reuse stored password if target host/port/user are unchanged!
            let existing = self.find_raw_server_by_name(orig_name)?;
            verify_target_unchanged(&existing, &host, &username, req.ipmi_port)?;
            self.load_stored_password_for_raw(&existing)?
        } else {
            return Err("iDRAC password is required to test a new remote server".to_string());
        };

        let existing_raw = req
            .original_name
            .as_deref()
            .and_then(|orig| self.find_raw_server_by_name(orig).ok());

        let bmc_vendor = match req
            .bmc_vendor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => BmcVendor::parse(v)?,
            None => match existing_raw
                .as_ref()
                .and_then(|raw| raw.get("bmc_vendor"))
                .and_then(|v| v.as_str())
            {
                Some(v) => BmcVendor::parse(v)?,
                None => BmcVendor::Dell,
            },
        };

        let supermicro_zones: Vec<u8> = match req.supermicro_zones.as_ref() {
            Some(zones) if !zones.is_empty() => {
                zones.iter().copied().filter(|&z| z <= 15).collect()
            }
            _ => existing_raw
                .as_ref()
                .and_then(|raw| raw.get("supermicro_zones"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_u64())
                        .filter(|&z| z <= 15)
                        .map(|z| z as u8)
                        .collect()
                })
                .unwrap_or_default(),
        };

        Ok(ServerConfig {
            name: req
                .name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "probe".to_string()),
            bmc_vendor,
            supermicro_zones,
            ipmi_interface: iface,
            idrac_host: host,
            idrac_username: username,
            idrac_password: password,
            ipmi_port: req.ipmi_port,
            ipmi_cipher_suite: req.ipmi_cipher_suite,
            ipmi_privilege_level,
            command_timeout_seconds: Some(req.timeout_seconds.unwrap_or(15).clamp(3, 60)),
            fan_curve: vec![FanBand {
                temp_gte_c: 0,
                fan_pct: 20,
            }],
            ..ServerConfig::default()
        })
    }

    fn find_raw_server_by_name(&self, name: &str) -> Result<Map<String, Value>, String> {
        let root = self.load_raw_json()?;
        let arr = root
            .get("servers")
            .and_then(Value::as_array)
            .ok_or_else(|| "No saved servers found".to_string())?;
        arr.iter()
            .find_map(|v| {
                let obj = v.as_object()?;
                (obj.get("name").and_then(Value::as_str) == Some(name)).then(|| obj.clone())
            })
            .ok_or_else(|| format!("Saved server '{name}' not found"))
    }

    fn load_stored_password_for_raw(
        &self,
        raw: &Map<String, Value>,
    ) -> Result<SecretString, String> {
        if let Some(env_var) = raw.get("idrac_password_env").and_then(Value::as_str) {
            let val = std::env::var(env_var.trim()).unwrap_or_default();
            if val.is_empty() {
                return Err(format!(
                    "Environment variable '{}' is not set or empty",
                    env_var.trim()
                ));
            }
            return Ok(SecretString::new(val));
        }
        if let Some(file_path) = raw.get("idrac_password_file").and_then(Value::as_str) {
            let content = fs::read_to_string(file_path.trim())
                .map_err(|e| format!("Unable to read stored secret file: {e}"))?;
            let mk = self.effective_master_key();
            let plain = decrypt_secret_value(&content, mk.as_deref())?;
            return Ok(SecretString::new(plain));
        }
        if let Some(inline) = raw.get("idrac_password").and_then(Value::as_str) {
            return Ok(SecretString::new(inline.to_string()));
        }
        Err("No stored password found for this server — please enter a password".to_string())
    }

    #[allow(clippy::type_complexity)]
    fn prepare_server_object(
        &self,
        existing_servers: &[Value],
        req: &ServerUpsertRequest,
    ) -> Result<
        (
            Map<String, Value>,
            Option<(String, String, Option<String>)>,
            Option<String>,
            Option<usize>,
        ),
        String,
    > {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err("Server name cannot be empty".to_string());
        }
        let slug = secret_slug(&name)?;

        let existing_idx = match req.original_name.as_deref() {
            Some(orig) => {
                let idx = existing_servers
                    .iter()
                    .position(|v| v.get("name").and_then(Value::as_str) == Some(orig))
                    .ok_or_else(|| format!("Original server '{orig}' not found"))?;
                Some(idx)
            }
            None => None,
        };

        // Check duplicate name collision.
        for (i, v) in existing_servers.iter().enumerate() {
            if Some(i) == existing_idx {
                continue;
            }
            if v.get("name").and_then(Value::as_str) == Some(name.as_str()) {
                return Err(format!("A server named '{name}' already exists"));
            }
        }

        // Start from existing JSON object if updating, preserving advanced fields (schedules, PID, etc.).
        let existing_obj = existing_idx
            .and_then(|i| existing_servers.get(i))
            .and_then(Value::as_object);
        let effective_raw_iface = req.ipmi_interface.as_deref().or_else(|| {
            existing_obj
                .and_then(|o| o.get("ipmi_interface"))
                .and_then(Value::as_str)
        });
        let iface = resolve_interface(effective_raw_iface, &req.idrac_host)?;
        let local_open = iface == IpmiInterface::Open;
        let host = if local_open {
            "local".to_string()
        } else {
            let h = req.idrac_host.trim().to_string();
            if h.is_empty() {
                return Err(format!(
                    "{name}: idrac_host is required for remote {} connection",
                    iface.as_str()
                ));
            }
            h
        };
        let username = if local_open {
            String::new()
        } else {
            let u = req.idrac_username.trim().to_string();
            if u.is_empty() {
                return Err(format!(
                    "{name}: idrac_username is required for remote {} connection",
                    iface.as_str()
                ));
            }
            u
        };

        let mut obj = existing_obj.cloned().unwrap_or_default();

        let prev_secret_file = obj
            .get("idrac_password_file")
            .and_then(Value::as_str)
            .map(str::to_string);

        // Enforce host-swap credential protection BEFORE modifying obj fields.
        let pw_mode = req
            .password_mode
            .as_deref()
            .unwrap_or(if local_open {
                "none"
            } else if existing_idx.is_some() && req.password.as_deref().unwrap_or("").is_empty() {
                "keep"
            } else {
                "secret_file"
            })
            .trim()
            .to_ascii_lowercase();

        let mut secret_to_write: Option<(String, String, Option<String>)> = None;
        let mut old_secret_to_delete: Option<String> = None;

        if local_open || pw_mode == "none" {
            obj.remove("idrac_password");
            obj.remove("idrac_password_env");
            obj.remove("idrac_password_file");
            if let Some(old) = prev_secret_file {
                old_secret_to_delete = Some(old);
            }
        } else if pw_mode == "env" {
            let env_name = validate_env_var_name(req.idrac_password_env.as_deref().unwrap_or(""))?;
            obj.remove("idrac_password");
            obj.remove("idrac_password_file");
            obj.insert("idrac_password_env".into(), json!(env_name));
            if let Some(old) = prev_secret_file {
                old_secret_to_delete = Some(old);
            }
        } else if pw_mode == "staged_secret" {
            let target_path = self.secret_file_for_slug(&slug);
            if !target_path.is_file() {
                return Err(format!(
                    "{name}: no provisioned secret file found — run Auto-Create Account or enter a password"
                ));
            }
            obj.remove("idrac_password");
            obj.remove("idrac_password_env");
            obj.insert(
                "idrac_password_file".into(),
                json!(target_path.display().to_string()),
            );
            if let Some(old) = prev_secret_file {
                if Path::new(&old) != target_path.as_path() {
                    old_secret_to_delete = Some(old);
                }
            }
        } else if pw_mode == "keep" {
            if existing_idx.is_none() {
                return Err(format!(
                    "{name}: password is required when adding a new remote server"
                ));
            }
            verify_target_unchanged(&obj, &host, &username, req.ipmi_port)?;
            // If server was renamed and has a managed secret file, move it to the new slug.
            if let Some(ref old_path) = prev_secret_file {
                let target_path = self.secret_file_for_slug(&slug);
                if Path::new(old_path) != target_path.as_path()
                    && Path::new(old_path).parent() == Some(self.secrets_dir().as_path())
                {
                    let existing_plain = self.load_stored_password_for_raw(&obj)?;
                    let old_slug = Path::new(old_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(str::to_string);
                    secret_to_write =
                        Some((slug.clone(), existing_plain.expose().to_string(), old_slug));
                    obj.insert(
                        "idrac_password_file".into(),
                        json!(target_path.display().to_string()),
                    );
                    old_secret_to_delete = Some(old_path.clone());
                }
            }
        } else {
            // "secret_file" (new or rotated password)
            let pw = req.password.as_deref().unwrap_or("");
            if pw.is_empty() {
                if existing_idx.is_some() {
                    verify_target_unchanged(&obj, &host, &username, req.ipmi_port)?;
                } else {
                    return Err(format!(
                        "{name}: iDRAC password is required when using write-only secret storage"
                    ));
                }
            } else {
                let target_path = self.secret_file_for_slug(&slug);
                secret_to_write = Some((slug.clone(), pw.to_string(), None));
                obj.remove("idrac_password");
                obj.remove("idrac_password_env");
                obj.insert(
                    "idrac_password_file".into(),
                    json!(target_path.display().to_string()),
                );
                if let Some(old) = prev_secret_file {
                    if Path::new(&old) != target_path.as_path() {
                        old_secret_to_delete = Some(old);
                    }
                }
            }
        }

        let mut effective_monitor_only = req.monitor_only;
        let effective_vendor = if let Some(ref raw_vendor) = req.bmc_vendor {
            let vendor = BmcVendor::parse(raw_vendor)?;
            match vendor {
                BmcVendor::Supermicro => {
                    obj.insert("bmc_vendor".into(), json!("supermicro"));
                }
                BmcVendor::Generic => {
                    obj.insert("bmc_vendor".into(), json!("generic"));
                    effective_monitor_only = true;
                    obj.remove("supermicro_zones");
                    obj.remove("supermicro_auto_mode");
                    obj.remove("pre_static_raw_commands");
                }
                BmcVendor::Dell => {
                    obj.remove("bmc_vendor");
                }
            }
            vendor
        } else {
            obj.get("bmc_vendor")
                .and_then(Value::as_str)
                .and_then(|v| BmcVendor::parse(v).ok())
                .unwrap_or(BmcVendor::Dell)
        };
        if effective_vendor == BmcVendor::Generic {
            effective_monitor_only = true;
        }

        // Preserve existing Redfish thermal-profile fields when omitted (e.g. saving in standard mode).
        if iface == IpmiInterface::Redfish {
            if let Some(ref raw_mode) = req.redfish_control_mode {
                let parsed = RedfishControlMode::parse(raw_mode)?;
                if parsed == RedfishControlMode::DellThermalProfile {
                    obj.insert("redfish_control_mode".into(), json!(parsed.as_str()));
                } else {
                    obj.remove("redfish_control_mode");
                }
            }
            if let Some(dwell) = req.redfish_profile_dwell_seconds {
                if dwell < 60 {
                    return Err(format!(
                        "{name}: redfish_profile_dwell_seconds must be >= 60, got {dwell}"
                    ));
                }
                obj.insert("redfish_profile_dwell_seconds".into(), json!(dwell));
            }
            if let Some(insecure) = req.redfish_insecure_tls {
                if insecure {
                    obj.insert("redfish_insecure_tls".into(), json!(true));
                } else {
                    obj.remove("redfish_insecure_tls");
                }
            }
            if let Some(ref cid) = req.redfish_chassis_id {
                let trimmed = cid.trim();
                if trimmed.is_empty() {
                    obj.remove("redfish_chassis_id");
                } else {
                    obj.insert("redfish_chassis_id".into(), json!(trimmed));
                }
            }
            let effective_rf_mode = obj
                .get("redfish_control_mode")
                .and_then(Value::as_str)
                .and_then(|v| RedfishControlMode::parse(v).ok())
                .unwrap_or(RedfishControlMode::ReadOnly);
            if effective_vendor == BmcVendor::Dell
                && effective_rf_mode == RedfishControlMode::DellThermalProfile
            {
                effective_monitor_only = false;
            } else {
                effective_monitor_only = true;
                obj.remove("redfish_control_mode");
            }
        } else if req.ipmi_interface.is_some() {
            // Only clear Redfish-only active mode if explicitly switching away from Redfish.
            if obj.get("redfish_control_mode").and_then(Value::as_str)
                == Some("dell_thermal_profile")
            {
                obj.remove("redfish_control_mode");
            }
        }

        obj.insert("name".into(), json!(name));
        obj.insert("enabled".into(), json!(req.enabled));
        obj.insert("monitor_only".into(), json!(effective_monitor_only));
        if let Some(ref zones) = req.supermicro_zones {
            if zones.is_empty() {
                obj.remove("supermicro_zones");
            } else {
                obj.insert("supermicro_zones".into(), json!(zones));
            }
        }
        if let Some(mode) = req.supermicro_auto_mode {
            obj.insert("supermicro_auto_mode".into(), json!(mode));
        }
        if let Some(ref sensor) = req.inlet_sensor {
            let trimmed = sensor.trim();
            if trimmed.is_empty() {
                obj.remove("inlet_sensor");
            } else {
                obj.insert("inlet_sensor".into(), json!(trimmed));
            }
        }
        if let Some(ref sensor) = req.exhaust_sensor {
            let trimmed = sensor.trim();
            if trimmed.is_empty() {
                obj.remove("exhaust_sensor");
            } else {
                obj.insert("exhaust_sensor".into(), json!(trimmed));
            }
        }
        if local_open {
            obj.insert("ipmi_interface".into(), json!("open"));
            obj.insert("idrac_host".into(), json!("local"));
            obj.remove("idrac_username");
        } else {
            obj.insert("ipmi_interface".into(), json!(iface.as_str()));
            obj.insert("idrac_host".into(), json!(host));
            obj.insert("idrac_username".into(), json!(username));
        }

        match req.ipmi_port {
            Some(p) => {
                obj.insert("ipmi_port".into(), json!(p));
            }
            None => {
                obj.remove("ipmi_port");
            }
        }
        match req.ipmi_cipher_suite {
            Some(c) => {
                obj.insert("ipmi_cipher_suite".into(), json!(c));
            }
            None => {
                obj.remove("ipmi_cipher_suite");
            }
        }
        match req
            .ipmi_privilege_level
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_priv) => {
                let parsed = IpmiPrivilegeLevel::parse(raw_priv)?;
                obj.insert("ipmi_privilege_level".into(), json!(parsed.as_str()));
            }
            None => {
                obj.remove("ipmi_privilege_level");
            }
        }
        if let Some(b) = req.ipmi_batch_mode {
            obj.insert("ipmi_batch_mode".into(), json!(b));
        }
        if let Some(ref preset) = req.preset {
            let trimmed = preset.trim();
            if trimmed.is_empty() {
                obj.remove("preset");
            } else {
                obj.insert("preset".into(), json!(trimmed));
            }
        }
        if let Some(th) = req.emergency_threshold_c {
            obj.insert("emergency_threshold_c".into(), json!(th));
        }
        if let Some(h) = req.hysteresis_down_c {
            obj.insert("hysteresis_down_c".into(), json!(h));
        }
        if let Some(d) = req.min_step_hold_seconds {
            obj.insert("min_step_hold_seconds".into(), json!(d));
        }
        if let Some(fs_mode) = req.force_static_mode {
            obj.insert("force_static_mode".into(), json!(fs_mode));
        }
        if let Some(sfp) = req.shutdown_fan_pct {
            obj.insert("shutdown_fan_pct".into(), json!(sfp));
        }
        if let Some(guard) = req.min_fan_rpm_guard {
            if guard == 0 {
                obj.remove("min_fan_rpm_guard");
            } else {
                obj.insert("min_fan_rpm_guard".into(), json!(guard));
            }
        }
        if let Some(guard) = req.max_fan_rpm_guard {
            obj.insert("max_fan_rpm_guard".into(), json!(guard));
        }
        if let Some(pw_poll) = req.poll_power_watts {
            obj.insert("poll_power_watts".into(), json!(pw_poll));
        }
        // Preserve existing chassis health / SEL fields untouched when omitted (e.g. saving in standard mode).
        if let Some(ch_poll) = req.poll_chassis_health {
            if ch_poll {
                obj.insert("poll_chassis_health".into(), json!(true));
            } else {
                obj.remove("poll_chassis_health");
            }
        }
        if let Some(sel_poll) = req.poll_sel_events {
            if sel_poll {
                obj.insert("poll_sel_events".into(), json!(true));
            } else {
                obj.remove("poll_sel_events");
            }
        }
        if let Some(ch_interval) = req.chassis_health_interval_seconds {
            if ch_interval < 60 {
                return Err(format!(
                    "{name}: chassis_health_interval_seconds must be >= 60, got {ch_interval}"
                ));
            }
            obj.insert("chassis_health_interval_seconds".into(), json!(ch_interval));
        }
        if let Some(df) = req.detect_failed_fans {
            obj.insert("detect_failed_fans".into(), json!(df));
        }
        if let Some(ad) = req.auto_damp_hunting {
            obj.insert("auto_damp_hunting".into(), json!(ad));
        }
        if let Some(disable_pcie) = req.disable_pcie_response {
            if disable_pcie {
                obj.insert(
                    "pre_static_raw_commands".into(),
                    json!([DELL_DISABLE_PCIE_RESPONSE_HEX]),
                );
            } else {
                // Only clear if the current list is exclusively our well-known Dell PCIe command.
                obj.remove("pre_static_raw_commands");
            }
        }
        if let Some(ref rack_raw) = req.rack {
            let trimmed = rack_raw.trim();
            if trimmed.is_empty() {
                obj.remove("rack");
            } else {
                obj.insert("rack".into(), json!(trimmed));
            }
        }
        if let Some(u_pos) = req.u_position {
            if u_pos <= 0 {
                obj.remove("u_position");
            } else {
                obj.insert("u_position".into(), json!(u_pos));
            }
        }
        if let Some(u_h) = req.u_height {
            if u_h <= 0 {
                obj.remove("u_height");
            } else {
                obj.insert("u_height".into(), json!(u_h));
            }
        }
        if let Some(ref tg_raw) = req.thermal_group {
            let trimmed = tg_raw.trim();
            if trimmed.is_empty() {
                obj.remove("thermal_group");
            } else {
                obj.insert("thermal_group".into(), json!(trimmed));
            }
        }
        if let Some(ref tags) = req.tags {
            let clean: Vec<String> = tags
                .iter()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect();
            if clean.is_empty() {
                obj.remove("tags");
            } else {
                obj.insert("tags".into(), json!(clean));
            }
        }
        if let Some(ref bands) = req.fan_curve {
            if !bands.is_empty() {
                let arr: Vec<Value> = bands
                    .iter()
                    .map(|b| json!({"temp_gte_c": b.temp_gte_c, "fan_pct": b.fan_pct}))
                    .collect();
                obj.insert("fan_curve".into(), Value::Array(arr));
            }
        } else if !req.monitor_only && obj.get("preset").is_none() && obj.get("fan_curve").is_none()
        {
            obj.insert("preset".into(), json!("balanced-1u"));
        }

        Ok((obj, secret_to_write, old_secret_to_delete, existing_idx))
    }
}

fn redact_raw_config_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let is_secret_key = matches!(
                    k.as_str(),
                    "idrac_password" | "password" | "token" | "user_key" | "web_ui_control_token"
                );
                if is_secret_key && v.as_str().is_some_and(|s| !s.is_empty()) {
                    out.insert(
                        k.clone(),
                        Value::String(REDACTED_SECRET_SENTINEL.to_string()),
                    );
                } else {
                    out.insert(k.clone(), redact_raw_config_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_raw_config_value).collect()),
        other => other.clone(),
    }
}

fn collect_all_file_field_values(val: &Value) -> std::collections::HashSet<String> {
    fn walk(v: &Value, out: &mut std::collections::HashSet<String>) {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    if k.ends_with("_file") {
                        if let Some(s) = child.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            out.insert(s.to_string());
                        }
                    }
                    walk(child, out);
                }
            }
            Value::Array(arr) => {
                for child in arr {
                    walk(child, out);
                }
            }
            _ => {}
        }
    }
    let mut set = std::collections::HashSet::new();
    walk(val, &mut set);
    set
}

fn verify_no_untrusted_file_paths(
    val: &Value,
    existing_paths: &std::collections::HashSet<String>,
    secrets_dir: &Path,
) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (k, child) in map {
                if k.ends_with("_file") {
                    if let Some(raw_p) = child.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        if !existing_paths.contains(raw_p) {
                            let p = Path::new(raw_p);
                            let in_managed_dir = p.parent() == Some(secrets_dir)
                                && p.file_name().is_some()
                                && !raw_p.contains("..")
                                && p.is_file();
                            if !in_managed_dir {
                                return Err(format!(
                                    "Cannot introduce new secret file path '{raw_p}' in '{k}' via the Web UI — use *_env variables or the Managed Servers tab instead"
                                ));
                            }
                        }
                    }
                }
                verify_no_untrusted_file_paths(child, existing_paths, secrets_dir)?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            for child in arr {
                verify_no_untrusted_file_paths(child, existing_paths, secrets_dir)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn collect_managed_secret_paths(
    root: &Map<String, Value>,
    secrets_dir: &Path,
) -> std::collections::HashSet<String> {
    let mut paths = std::collections::HashSet::new();
    if let Some(servers) = root.get("servers").and_then(Value::as_array) {
        for srv in servers {
            if let Some(p) = srv
                .get("idrac_password_file")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if Path::new(p).parent() == Some(secrets_dir) {
                    paths.insert(p.to_string());
                }
            }
        }
    }
    paths
}

fn restore_and_guard_raw_secrets(
    incoming: &mut Map<String, Value>,
    existing_root: &Map<String, Value>,
) -> Result<(), String> {
    // 1. Top-level web_ui_control_token
    if incoming.get("web_ui_control_token").and_then(Value::as_str)
        == Some(REDACTED_SECRET_SENTINEL)
    {
        match existing_root
            .get("web_ui_control_token")
            .and_then(Value::as_str)
        {
            Some(orig) => {
                incoming.insert(
                    "web_ui_control_token".into(),
                    Value::String(orig.to_string()),
                );
            }
            None => {
                return Err(
                    "web_ui_control_token is set to '__REDACTED__' but no saved inline token exists"
                        .to_string(),
                );
            }
        }
    }

    // 2. MQTT password (with Host-Swap guard on host/port/username)
    if let Some(inc_mqtt) = incoming.get_mut("mqtt").and_then(Value::as_object_mut) {
        if inc_mqtt.get("password").and_then(Value::as_str) == Some(REDACTED_SECRET_SENTINEL) {
            let Some(ex_mqtt) = existing_root.get("mqtt").and_then(Value::as_object) else {
                return Err(
                    "mqtt.password is '__REDACTED__' but no saved MQTT password exists".to_string(),
                );
            };
            let same_host = ex_mqtt
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(
                    inc_mqtt
                        .get("host")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim(),
                );
            let same_port = ex_mqtt.get("port") == inc_mqtt.get("port");
            let same_user = ex_mqtt.get("username") == inc_mqtt.get("username");
            if !same_host || !same_port || !same_user {
                return Err(
                    "MQTT host, port, or username changed — please enter the new MQTT password instead of '__REDACTED__'"
                        .to_string(),
                );
            }
            match ex_mqtt.get("password").and_then(Value::as_str) {
                Some(orig) => {
                    inc_mqtt.insert("password".into(), Value::String(orig.to_string()));
                }
                None => {
                    return Err(
                        "mqtt.password is '__REDACTED__' but no saved inline MQTT password exists"
                            .to_string(),
                    );
                }
            }
        }
    }

    // 3. Webhooks token & user_key (with Host-Swap guard on URL)
    let existing_hooks: Vec<&Map<String, Value>> = existing_root
        .get("webhooks")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    if let Some(inc_hooks) = incoming.get_mut("webhooks").and_then(Value::as_array_mut) {
        for hook_val in inc_hooks {
            let Some(hook) = hook_val.as_object_mut() else {
                continue;
            };
            let hook_name = hook
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let hook_url = hook
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            for field in ["token", "user_key"] {
                if hook.get(field).and_then(Value::as_str) == Some(REDACTED_SECRET_SENTINEL) {
                    let matched = existing_hooks.iter().find(|eh| {
                        eh.get("name").and_then(Value::as_str).unwrap_or("").trim() == hook_name
                    });
                    let Some(orig_hook) = matched else {
                        return Err(format!(
                            "webhooks[{hook_name}].{field} is '__REDACTED__' but no matching saved webhook exists"
                        ));
                    };
                    let orig_url = orig_hook
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if orig_url != hook_url {
                        return Err(format!(
                            "webhooks[{hook_name}].url changed — please enter the new '{field}' instead of '__REDACTED__'"
                        ));
                    }
                    match orig_hook.get(field).and_then(Value::as_str) {
                        Some(orig_val) => {
                            hook.insert(field.into(), Value::String(orig_val.to_string()));
                        }
                        None => {
                            return Err(format!(
                                "webhooks[{hook_name}].{field} is '__REDACTED__' but no saved inline value exists"
                            ));
                        }
                    }
                }
            }
        }
    }

    // 4. Servers: Host-Swap guard on `idrac_password_file` & inline `idrac_password`, plus external_sensors tokens.
    let existing_servers: Vec<&Map<String, Value>> = existing_root
        .get("servers")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();

    if let Some(inc_servers) = incoming.get_mut("servers").and_then(Value::as_array_mut) {
        for srv_val in inc_servers {
            let Some(srv) = srv_val.as_object_mut() else {
                continue;
            };
            let srv_name = srv
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let new_host = srv
                .get("idrac_host")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let new_user = srv
                .get("idrac_username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let new_port = srv
                .get("ipmi_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok());

            // Check Host-Swap if referencing an existing server's `idrac_password_file`.
            if let Some(pw_file) = srv
                .get("idrac_password_file")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(orig) = existing_servers.iter().find(|es| {
                    es.get("idrac_password_file")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        == Some(pw_file)
                }) {
                    verify_target_unchanged(orig, &new_host, &new_user, new_port)?;
                }
            }

            // Restore redacted inline `idrac_password` only when target host/user/port unchanged.
            if srv.get("idrac_password").and_then(Value::as_str) == Some(REDACTED_SECRET_SENTINEL) {
                let Some(orig) = existing_servers.iter().find(|es| {
                    es.get("name").and_then(Value::as_str).unwrap_or("").trim() == srv_name
                }) else {
                    return Err(format!(
                        "{srv_name}: idrac_password is '__REDACTED__' but no saved server with that name exists"
                    ));
                };
                verify_target_unchanged(orig, &new_host, &new_user, new_port)?;
                match orig.get("idrac_password").and_then(Value::as_str) {
                    Some(orig_pw) => {
                        srv.insert("idrac_password".into(), Value::String(orig_pw.to_string()));
                    }
                    None => {
                        return Err(format!(
                            "{srv_name}: idrac_password is '__REDACTED__' but no saved inline password exists"
                        ));
                    }
                }
            }

            // Restore redacted inline external_sensors[].token only when URL is unchanged.
            let orig_srv = existing_servers
                .iter()
                .find(|es| es.get("name").and_then(Value::as_str).unwrap_or("").trim() == srv_name);
            let orig_exts: Vec<&Map<String, Value>> = orig_srv
                .and_then(|s| s.get("external_sensors"))
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_object).collect())
                .unwrap_or_default();

            if let Some(inc_exts) = srv
                .get_mut("external_sensors")
                .and_then(Value::as_array_mut)
            {
                for ext_val in inc_exts {
                    let Some(ext) = ext_val.as_object_mut() else {
                        continue;
                    };
                    if ext.get("token").and_then(Value::as_str) == Some(REDACTED_SECRET_SENTINEL) {
                        let ext_name = ext
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        let ext_url = ext
                            .get("url")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        let Some(orig_ext) = orig_exts.iter().find(|oe| {
                            oe.get("name").and_then(Value::as_str).unwrap_or("").trim() == ext_name
                        }) else {
                            return Err(format!(
                                "{srv_name}.external[{ext_name}].token is '__REDACTED__' but no saved sensor matches"
                            ));
                        };
                        let orig_url = orig_ext
                            .get("url")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        if orig_url != ext_url {
                            return Err(format!(
                                "{srv_name}.external[{ext_name}].url changed — please enter the new token instead of '__REDACTED__'"
                            ));
                        }
                        match orig_ext.get("token").and_then(Value::as_str) {
                            Some(orig_tok) => {
                                ext.insert("token".into(), Value::String(orig_tok.to_string()));
                            }
                            None => {
                                return Err(format!(
                                    "{srv_name}.external[{ext_name}].token is '__REDACTED__' but no saved inline token exists"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn default_root_json() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("loop_interval_seconds".into(), json!(30));
    map.insert("command_timeout_seconds".into(), json!(20));
    map.insert("max_runtime_minutes".into(), json!(0));
    map.insert(
        "debug_log_path".into(),
        json!("/logs/dell-multi-fan-controller.jsonl"),
    );
    map.insert("web_ui_enabled".into(), json!(true));
    map.insert("web_ui_bind".into(), json!("0.0.0.0:8080"));
    map.insert("config_watch_seconds".into(), json!(15));
    map.insert("servers".into(), json!([]));
    map
}

fn resolve_interface(raw_iface: Option<&str>, host: &str) -> Result<IpmiInterface, String> {
    if host.trim().eq_ignore_ascii_case("local") {
        return Ok(IpmiInterface::Open);
    }
    match raw_iface {
        Some(s) if !s.trim().is_empty() => IpmiInterface::parse(s),
        _ => Ok(IpmiInterface::Lanplus),
    }
}

/// Host-swap credential exfiltration guard: ensure target host, username, and port have not
/// changed before reusing a previously stored credential.
fn verify_target_unchanged(
    existing: &Map<String, Value>,
    new_host: &str,
    new_username: &str,
    new_port: Option<u16>,
) -> Result<(), String> {
    let old_host = existing
        .get("idrac_host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let old_user = existing
        .get("idrac_username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let old_port = existing
        .get("ipmi_port")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok());

    if !old_host.eq_ignore_ascii_case(new_host.trim())
        || old_user != new_username.trim()
        || old_port != new_port
    {
        return Err(
            "Target host, port, or username changed — please re-enter the iDRAC password to verify credentials for the new target"
                .to_string(),
        );
    }
    Ok(())
}

fn compute_line_diff(before: &str, after: &str) -> Vec<DiffLine> {
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    let n = a.len();
    let m = b.len();

    // Guard against huge quadratic DP tables on abnormally large configs.
    if n.saturating_mul(m) > 2_000_000 {
        let mut out = Vec::with_capacity(n + m);
        let b_set: HashSet<&str> = b.iter().copied().collect();
        let a_set: HashSet<&str> = a.iter().copied().collect();
        for line in &a {
            let kind = if b_set.contains(line) { "same" } else { "del" };
            out.push(DiffLine {
                kind: kind.to_string(),
                text: (*line).to_string(),
            });
        }
        for line in &b {
            if !a_set.contains(line) {
                out.push(DiffLine {
                    kind: "add".to_string(),
                    text: (*line).to_string(),
                });
            }
        }
        return out;
    }

    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if a[i] == b[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut out = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(DiffLine {
                kind: "same".to_string(),
                text: a[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DiffLine {
                kind: "del".to_string(),
                text: a[i].to_string(),
            });
            i += 1;
        } else {
            out.push(DiffLine {
                kind: "add".to_string(),
                text: b[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        out.push(DiffLine {
            kind: "del".to_string(),
            text: a[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        out.push(DiffLine {
            kind: "add".to_string(),
            text: b[j].to_string(),
        });
        j += 1;
    }
    out
}

fn inspect_raw_password_meta(
    raw_srv: Option<&Map<String, Value>>,
    srv: &ServerConfig,
) -> (&'static str, bool, Option<String>) {
    if srv.ipmi_interface == IpmiInterface::Open {
        return ("none", false, None);
    }
    let Some(obj) = raw_srv else {
        return ("none", false, None);
    };
    if let Some(env_name) = obj
        .get("idrac_password_env")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let present = std::env::var(env_name).ok().is_some_and(|v| !v.is_empty());
        return ("env", present, Some(env_name.to_string()));
    }
    if let Some(file_path) = obj
        .get("idrac_password_file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ("secret_file", Path::new(file_path).is_file(), None);
    }
    if let Some(inline) = obj
        .get("idrac_password")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = inline;
        return ("inline", true, None);
    }
    ("none", false, None)
}
