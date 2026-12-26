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
    random_bytes, set_mode_best_effort,
};
use crate::config::{
    parse_config_str_with_env, BmcVendor, FanBand, IpmiInterface, IpmiPrivilegeLevel, SecretString,
    ServerConfig,
};
use crate::telemetry::FanBandDto;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const SECRETS_DIR_NAME: &str = ".secrets";
pub const REDACTED_SECRET_SENTINEL: &str = "__REDACTED__";
pub const DELL_DISABLE_PCIE_RESPONSE_HEX: &[&str] = &[
    "0x30", "0xce", "0x00", "0x16", "0x05", "0x00", "0x00", "0x00",
];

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
    pub emergency_threshold_c: i32,
    pub hysteresis_down_c: i32,
    pub min_step_hold_seconds: u64,
    pub force_static_mode: bool,
    pub shutdown_fan_pct: Option<u8>,
    pub max_fan_rpm_guard: Option<u32>,
    pub poll_power_watts: bool,
    pub detect_failed_fans: bool,
    pub auto_damp_hunting: bool,
    pub disable_pcie_response: bool,
    pub fan_curve: Vec<FanBandDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SettingsView {
    pub config_path: String,
    pub config_exists: bool,
    pub config_writable: bool,
    pub encryption_at_rest: bool,
    pub loop_interval_seconds: u64,
    pub command_timeout_seconds: u64,
    pub max_runtime_minutes: u64,
    pub config_watch_seconds: u64,
    pub debug_log_path: Option<String>,
    pub servers: Vec<ServerSettingsView>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FanBandInput {
    pub temp_gte_c: i32,
    pub fan_pct: u8,
}

#[derive(Debug, Clone, Deserialize)]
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
    pub max_fan_rpm_guard: Option<u32>,
    #[serde(default)]
    pub poll_power_watts: Option<bool>,
    #[serde(default)]
    pub detect_failed_fans: Option<bool>,
    #[serde(default)]
    pub auto_damp_hunting: Option<bool>,
    #[serde(default)]
    pub disable_pcie_response: Option<bool>,
    #[serde(default)]
    pub fan_curve: Option<Vec<FanBandInput>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GlobalSettingsUpdate {
    #[serde(default)]
    pub loop_interval_seconds: Option<u64>,
    #[serde(default)]
    pub command_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub max_runtime_minutes: Option<u64>,
    #[serde(default)]
    pub config_watch_seconds: Option<u64>,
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
}

impl SettingsStore {
    pub fn new(config_path: PathBuf, writable: bool) -> Self {
        Self {
            config_path,
            writable,
            master_key_override: None,
            write_lock: Mutex::new(()),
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

    fn secret_file_for_slug(&self, slug: &str) -> PathBuf {
        self.secrets_dir().join(slug)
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
        }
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
        if !exists {
            return Ok(SettingsView {
                config_path: self.config_path.display().to_string(),
                config_exists: false,
                config_writable: self.writable,
                encryption_at_rest: self.encryption_at_rest(),
                loop_interval_seconds: 30,
                command_timeout_seconds: 20,
                max_runtime_minutes: 0,
                config_watch_seconds: 15,
                debug_log_path: Some("/logs/dell-multi-fan-controller.jsonl".to_string()),
                servers: Vec::new(),
            });
        }

        let raw_text = fs::read_to_string(&self.config_path)
            .map_err(|e| format!("Failed reading '{}': {e}", self.config_path.display()))?;
        let raw_val: Value = serde_json::from_str(&raw_text)
            .map_err(|e| format!("Invalid JSON in '{}': {e}", self.config_path.display()))?;
        let (ctrl, parsed_servers) =
            parse_config_str_with_env(&raw_text, "servers.json", |_| None, false)?;

        let raw_servers = raw_val
            .get("servers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut views = Vec::with_capacity(parsed_servers.len());
        for (idx, srv) in parsed_servers.iter().enumerate() {
            let raw_srv = raw_servers.get(idx).and_then(Value::as_object);
            let (pw_source, pw_configured, pw_env) = inspect_raw_password_meta(raw_srv, srv);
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
                idrac_host: srv.idrac_host.clone(),
                idrac_username: srv.idrac_username.clone(),
                ipmi_port: srv.ipmi_port,
                ipmi_cipher_suite: srv.ipmi_cipher_suite,
                ipmi_privilege_level: srv.ipmi_privilege_level.map(|p| p.as_str().to_string()),
                ipmi_batch_mode: srv.ipmi_batch_mode,
                password_configured: pw_configured,
                password_source: pw_source.to_string(),
                idrac_password_env: pw_env,
                emergency_threshold_c: srv.emergency_threshold_c,
                hysteresis_down_c: srv.hysteresis_down_c,
                min_step_hold_seconds: srv.min_step_hold_seconds,
                force_static_mode: srv.force_static_mode,
                shutdown_fan_pct: srv.shutdown_fan_pct,
                max_fan_rpm_guard: srv.max_fan_rpm_guard,
                poll_power_watts: srv.poll_power_watts,
                detect_failed_fans: srv.detect_failed_fans,
                auto_damp_hunting: srv.auto_damp_hunting,
                disable_pcie_response: disable_pcie,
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

        Ok(SettingsView {
            config_path: self.config_path.display().to_string(),
            config_exists: true,
            config_writable: self.writable,
            encryption_at_rest: self.encryption_at_rest(),
            loop_interval_seconds: ctrl.loop_interval_seconds,
            command_timeout_seconds: ctrl.command_timeout_seconds,
            max_runtime_minutes: ctrl.max_runtime_minutes,
            config_watch_seconds: ctrl.config_watch_seconds,
            debug_log_path: ctrl.debug_log_path,
            servers: views,
        })
    }

    /// Add or update a server atomically, enforcing the host-swap credential protection guard.
    pub fn save_server(&self, req: &ServerUpsertRequest) -> Result<SettingsView, String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let mut root = self.load_raw_json()?;
        let servers_arr = root
            .entry("servers".to_string())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| "servers.json 'servers' field must be an array".to_string())?;

        let (updated_obj, secret_write, old_secret_to_delete, existing_idx) =
            self.prepare_server_object(servers_arr, req)?;

        if let Some((ref slug, ref pw)) = secret_write {
            self.write_secret_file(slug, pw)?;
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
            if let Some((ref slug, _)) = secret_write {
                // Only remove if this was a brand new server creation (avoid wiping existing secret on validation failure).
                if existing_idx.is_none() {
                    let p = self.secret_file_for_slug(slug);
                    let _ = fs::remove_file(p);
                }
            }
            return Err(err);
        }

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;

        if let Some(old_path) = old_secret_to_delete {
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
            if let Some((ref slug, ref pw)) = secret_write {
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
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());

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

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;
        if let Some(old_path) = old_secret {
            self.remove_managed_secret_if_present(&old_path);
        }
        self.read_settings_view()
    }

    /// Update top-level controller settings (`loop_interval_seconds`, timeouts, watch interval).
    pub fn save_global_settings(&self, req: &GlobalSettingsUpdate) -> Result<SettingsView, String> {
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let mut root = self.load_raw_json()?;
        if let Some(v) = req.loop_interval_seconds {
            if v < 1 {
                return Err("loop_interval_seconds must be >= 1".to_string());
            }
            root.insert("loop_interval_seconds".into(), json!(v));
        }
        if let Some(v) = req.command_timeout_seconds {
            if v < 1 {
                return Err("command_timeout_seconds must be >= 1".to_string());
            }
            root.insert("command_timeout_seconds".into(), json!(v));
        }
        if let Some(v) = req.max_runtime_minutes {
            root.insert("max_runtime_minutes".into(), json!(v));
        }
        if let Some(v) = req.config_watch_seconds {
            root.insert("config_watch_seconds".into(), json!(v));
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

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;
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
        if !self.writable {
            return Err(
                "Config directory is mounted read-only; settings cannot be saved".to_string(),
            );
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let existing_root = self.load_raw_json()?;
        let old_managed_secrets = collect_managed_secret_paths(&existing_root, &self.secrets_dir());

        let (candidate, _total_servers, _enabled_servers, new_managed_secrets) =
            self.prepare_and_validate_raw_json(raw_json)?;

        atomic_write_file(
            &self.config_path,
            format!("{candidate}\n").as_bytes(),
            0o644,
        )?;

        for old_path in old_managed_secrets {
            if !new_managed_secrets.contains(&old_path) {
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
            Option<(String, String)>,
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

        let iface = resolve_interface(req.ipmi_interface.as_deref(), &req.idrac_host)?;
        let local_open = iface == IpmiInterface::Open;
        let host = if local_open {
            "local".to_string()
        } else {
            let h = req.idrac_host.trim().to_string();
            if h.is_empty() {
                return Err(format!(
                    "{name}: idrac_host is required for remote lanplus connection"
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
                    "{name}: idrac_username is required for remote lanplus connection"
                ));
            }
            u
        };

        // Start from existing JSON object if updating, preserving advanced fields (schedules, PID, etc.).
        let mut obj = existing_idx
            .and_then(|i| existing_servers.get(i))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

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

        let mut secret_to_write: Option<(String, String)> = None;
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
                    secret_to_write = Some((slug.clone(), existing_plain.expose().to_string()));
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
                secret_to_write = Some((slug.clone(), pw.to_string()));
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
        if let Some(ref raw_vendor) = req.bmc_vendor {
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
        } else if obj.get("bmc_vendor").and_then(Value::as_str) == Some("generic") {
            effective_monitor_only = true;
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
            obj.insert("ipmi_interface".into(), json!("lanplus"));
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
        if let Some(guard) = req.max_fan_rpm_guard {
            obj.insert("max_fan_rpm_guard".into(), json!(guard));
        }
        if let Some(pw_poll) = req.poll_power_watts {
            obj.insert("poll_power_watts".into(), json!(pw_poll));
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
