use crate::audit::{AuditEntry, AuditLogger};
use crate::auth::{
    build_clear_session_cookie_with_secure, build_session_cookie_with_secure, constant_time_eq,
    extract_cookie, ip_matches_any_cidr, is_local_or_private_proxy_ip, parse_cidr_list,
    verify_csrf_and_origin_with_proxy, AuthManager, IpCidr, ResolvedIdentity, Role,
    CSRF_HEADER_NAME, SESSION_COOKIE_NAME, SESSION_MAX_AGE_SECS,
};
use crate::baseline::{BaselineStore, FAN_BEARING_DRIFT_CODE, THERMAL_DRIFT_CODE};
use crate::calibrate::{
    parse_steps_csv, run_fan_calibration, run_simulated_demo_calibration,
    validate_calibration_target, CalibrationManager, CalibrationOptions, CalibrationState,
    CalibrationStatus, DEFAULT_CALIBRATION_STEPS, DEFAULT_SETTLE_SECONDS, HARD_MIN_DUTY_PCT,
};
use crate::chassis::{ChassisHealthSnapshot, PsuReading, PsuRedundancy};
use crate::config::{
    ControlStrategy, ControllerConfig, DebugLogMode, FanBand, ForwardAuthConfig, HaConfig,
    IpmiInterface, IpmiPrivilegeLevel, SecretString, ServerConfig, ThermalGroupsConfig, UiProfile,
};
use crate::controller::{log_line, timestamp_rfc3339_now};
use crate::discovery::{demo_discovery_report, scan_subnet, DiscoveryManager};
use crate::external::ExternalSensorStatus;
use crate::ipmi::{provision_dedicated_idrac_user, IpmiRunner, IpmitoolRunner};
use crate::probe::{run_probe, ProbeReport};
use crate::schedule::{apply_override_to_fan_pct, OverrideMode, OverrideStore};
use crate::settings::{
    GlobalSettingsUpdate, ProvisionUserRequest, ServerSettingsView, ServerUpsertRequest,
    SettingsStore, SettingsView, TestServerRequest, ThermalGroupsSettingsDto,
    WizardCompleteRequest,
};
use crate::telemetry::{
    FanBandDto, FanReading, HistoryPoint, HostTickSnapshot, TelemetryState, ZoneStatusDto,
};
use jiff::{SignedDuration, ZonedDateTime};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const EMBEDDED_INDEX_HTML: &str = include_str!("../web/index.html");
const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_BODY_BYTES: usize = 262_144;
const MAX_CONCURRENT_HTTP_WORKERS: usize = 16;

/// Error returned while decoding an HTTP/1.1 `Transfer-Encoding: chunked` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkDecodeError {
    Malformed,
    TooLarge,
}

/// Incrementally decode an HTTP/1.1 `Transfer-Encoding: chunked` request body (RFC 9112 §7.1).
///
/// - Returns `Ok(None)` when more bytes are still needed from the TCP stream.
/// - Returns `Ok(Some(body))` once the terminating `0\r\n...\r\n` chunk and trailers complete.
/// - Returns `Err(ChunkDecodeError::TooLarge)` if the decoded body exceeds `max_bytes`.
/// - Returns `Err(ChunkDecodeError::Malformed)` if chunk framing or hex sizes are invalid.
pub fn decode_chunked_body(
    raw: &[u8],
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ChunkDecodeError> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            if raw.len().saturating_sub(pos) > 128 {
                return Err(ChunkDecodeError::Malformed);
            }
            return Ok(None);
        };
        let line_end = pos + rel_crlf;
        let line =
            std::str::from_utf8(&raw[pos..line_end]).map_err(|_| ChunkDecodeError::Malformed)?;
        let size_hex = line.split(';').next().unwrap_or_default().trim();
        if size_hex.is_empty() {
            return Err(ChunkDecodeError::Malformed);
        }
        let chunk_size =
            usize::from_str_radix(size_hex, 16).map_err(|_| ChunkDecodeError::Malformed)?;
        pos = line_end + 2;

        if chunk_size == 0 {
            // Consume optional trailer header lines until the terminating blank line `\r\n`.
            loop {
                if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
                    return Ok(Some(out));
                }
                let Some(trailer_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                    if raw.len().saturating_sub(pos) > 4096 {
                        return Err(ChunkDecodeError::Malformed);
                    }
                    return Ok(None);
                };
                if trailer_rel == 0 {
                    return Ok(Some(out));
                }
                pos += trailer_rel + 2;
            }
        }

        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(ChunkDecodeError::TooLarge);
        }
        let needed = pos.checked_add(chunk_size).and_then(|v| v.checked_add(2));
        let Some(next_pos) = needed else {
            return Err(ChunkDecodeError::TooLarge);
        };
        if raw.len() < next_pos {
            return Ok(None);
        }
        if &raw[pos + chunk_size..next_pos] != b"\r\n" {
            return Err(ChunkDecodeError::Malformed);
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos = next_pos;
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub cache_control: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn html(body: &str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            cache_control: "no-cache",
            extra_headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    pub fn text(
        status_code: u16,
        status_text: &'static str,
        content_type: &'static str,
        body: String,
    ) -> Self {
        Self {
            status_code,
            status_text,
            content_type,
            cache_control: "no-store",
            extra_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    pub fn json(status_code: u16, status_text: &'static str, payload: &Value) -> Self {
        Self {
            status_code,
            status_text,
            content_type: "application/json; charset=utf-8",
            cache_control: "no-store",
            extra_headers: Vec::new(),
            body: serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    pub fn to_http_bytes(&self, head_only: bool) -> Vec<u8> {
        let mut header = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Cache-Control: {}\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: SAMEORIGIN\r\n\
             Referrer-Policy: same-origin\r\n",
            self.status_code,
            self.status_text,
            self.content_type,
            self.body.len(),
            self.cache_control
        );
        for (k, v) in &self.extra_headers {
            header.push_str(&format!("{k}: {v}\r\n"));
        }
        header.push_str("Connection: close\r\n\r\n");
        let mut out = header.into_bytes();
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

/// Live runtime Web UI authentication & Forward-Auth SSO configuration (hot-reloadable).
#[derive(Debug, Clone)]
pub struct WebAuthRuntimeConfig {
    pub require_auth: bool,
    pub public_metrics_health: bool,
    pub forward_auth: Option<ForwardAuthConfig>,
    pub parsed_proxy_cidrs: Vec<IpCidr>,
}

impl Default for WebAuthRuntimeConfig {
    fn default() -> Self {
        Self {
            require_auth: false,
            public_metrics_health: true,
            forward_auth: None,
            parsed_proxy_cidrs: Vec::new(),
        }
    }
}

impl WebAuthRuntimeConfig {
    pub fn from_parts(
        require_auth: bool,
        public_metrics_health: bool,
        forward_auth: Option<ForwardAuthConfig>,
    ) -> Self {
        let parsed_proxy_cidrs = forward_auth
            .as_ref()
            .and_then(|fa| parse_cidr_list(&fa.trusted_proxy_cidrs).ok())
            .unwrap_or_default();
        Self {
            require_auth,
            public_metrics_health,
            forward_auth,
            parsed_proxy_cidrs,
        }
    }
}

pub struct WebContext {
    pub telemetry: Arc<RwLock<TelemetryState>>,
    pub servers: Arc<Vec<ServerConfig>>,
    pub live_server_list: Option<Arc<RwLock<Vec<ServerConfig>>>>,
    pub live_configs: Option<Arc<RwLock<HashMap<String, ServerConfig>>>>,
    pub default_timeout_seconds: u64,
    pub demo_mode: bool,
    pub control_token: Option<SecretString>,
    pub live_control_token: Option<Arc<RwLock<Option<SecretString>>>>,
    pub override_store: Option<OverrideStore>,
    pub override_ttl_minutes: u64,
    pub baseline_store: Option<BaselineStore>,
    pub calibration: Arc<CalibrationManager>,
    pub discovery: Arc<DiscoveryManager>,
    pub stop_flag: Option<Arc<AtomicBool>>,
    pub active_probes: Arc<Mutex<HashMap<usize, ()>>>,
    pub acked_hints: Arc<Mutex<HashMap<String, f64>>>,
    pub auth: Option<Arc<AuthManager>>,
    pub web_auth_config: Arc<RwLock<WebAuthRuntimeConfig>>,
    pub settings: Option<Arc<SettingsStore>>,
    pub audit: Option<Arc<AuditLogger>>,
    pub reload_requested: Option<Arc<AtomicBool>>,
    pub reload_wake: Option<Arc<(Mutex<bool>, Condvar)>>,
}

impl WebContext {
    pub fn read_only(
        telemetry: Arc<RwLock<TelemetryState>>,
        servers: Arc<Vec<ServerConfig>>,
        default_timeout_seconds: u64,
        demo_mode: bool,
    ) -> Self {
        Self {
            telemetry,
            servers,
            live_server_list: None,
            live_configs: None,
            default_timeout_seconds,
            demo_mode,
            control_token: None,
            live_control_token: None,
            override_store: None,
            override_ttl_minutes: 120,
            baseline_store: None,
            calibration: Arc::new(CalibrationManager::new()),
            discovery: Arc::new(DiscoveryManager::new()),
            stop_flag: None,
            active_probes: Arc::new(Mutex::new(HashMap::new())),
            acked_hints: Arc::new(Mutex::new(HashMap::new())),
            auth: None,
            web_auth_config: Arc::new(RwLock::new(WebAuthRuntimeConfig::default())),
            settings: None,
            audit: None,
            reload_requested: None,
            reload_wake: None,
        }
    }

    pub fn set_web_auth_config(
        &self,
        require_auth: bool,
        public_metrics_health: bool,
        forward_auth: Option<ForwardAuthConfig>,
    ) {
        if let Ok(mut guard) = self.web_auth_config.write() {
            *guard =
                WebAuthRuntimeConfig::from_parts(require_auth, public_metrics_health, forward_auth);
        }
    }

    fn sync_web_auth_from_settings(&self) {
        if let Some(ref settings) = self.settings {
            let (req_auth, pub_mh, fa) = settings.load_web_auth_config();
            self.set_web_auth_config(req_auth, pub_mh, fa);
        }
    }

    pub fn record_audit(
        &self,
        actor: &str,
        client_ip: Option<&str>,
        action: &str,
        target: &str,
        result: &str,
        detail: &str,
    ) {
        self.record_audit_with_role(actor, None, client_ip, action, target, result, detail);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit_with_role(
        &self,
        actor: &str,
        role: Option<&str>,
        client_ip: Option<&str>,
        action: &str,
        target: &str,
        result: &str,
        detail: &str,
    ) {
        if let Some(ref audit) = self.audit {
            audit.record_with_role(
                actor,
                role,
                client_ip.unwrap_or("local"),
                action,
                target,
                result,
                detail,
            );
        }
    }

    fn enrich_settings_view(&self, view: &mut crate::settings::SettingsView) {
        let user_count = self.auth.as_ref().map_or(0, |a| a.user_count());
        TelemetryState::merge_rbac_enterprise_features(
            &mut view.active_enterprise_features,
            user_count,
        );
    }

    fn sync_telemetry_from_settings_view(&self, view: &crate::settings::SettingsView) {
        let user_count = self.auth.as_ref().map_or(0, |a| a.user_count());
        if let Ok(mut guard) = self.telemetry.write() {
            guard.ui_profile = view.ui_profile.clone();
            guard.ui_profile_from_env = view.ui_profile_from_env;
            guard.active_enterprise_features = view.active_enterprise_features.clone();
            guard.electricity_cost_per_kwh = view.electricity_cost_per_kwh;
            TelemetryState::merge_rbac_enterprise_features(
                &mut guard.active_enterprise_features,
                user_count,
            );
            guard.pending_confirm = view.pending_confirm.clone();
        }
    }

    fn sync_rbac_enterprise_feature_in_telemetry(&self) {
        let user_count = self.auth.as_ref().map_or(0, |a| a.user_count());
        if let Ok(mut guard) = self.telemetry.write() {
            TelemetryState::merge_rbac_enterprise_features(
                &mut guard.active_enterprise_features,
                user_count,
            );
        }
    }

    /// Return the current effective server configs (reflecting hot-reloaded curves & added/removed servers).
    pub fn current_servers(&self) -> Vec<ServerConfig> {
        let base: Vec<ServerConfig> = if let Some(ref list) = self.live_server_list {
            list.read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| (*self.servers).clone())
        } else {
            (*self.servers).clone()
        };
        if let Some(ref live) = self.live_configs {
            if let Ok(map) = live.read() {
                return base
                    .iter()
                    .map(|s| map.get(&s.name).cloned().unwrap_or_else(|| s.clone()))
                    .collect();
            }
        }
        base
    }

    pub fn notify_reload(&self) {
        if let Some(ref flag) = self.reload_requested {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(ref wake) = self.reload_wake {
            let (lock, cvar) = &**wake;
            if let Ok(mut guard) = lock.lock() {
                *guard = true;
                cvar.notify_all();
            }
        }
    }

    fn effective_control_token(&self) -> Option<SecretString> {
        if let Some(ref live) = self.live_control_token {
            if let Ok(guard) = live.read() {
                return guard.clone();
            }
        }
        self.control_token.clone()
    }
}

fn build_demo_settings_view(ctx: &WebContext) -> SettingsView {
    let tel = ctx.telemetry.read().ok();
    let ui_profile = tel
        .as_ref()
        .map(|g| g.ui_profile.clone())
        .unwrap_or_else(|| "standard".to_string());
    let ui_profile_from_env = tel.as_ref().is_some_and(|g| g.ui_profile_from_env);
    let active_enterprise_features = tel
        .as_ref()
        .map(|g| g.active_enterprise_features.clone())
        .unwrap_or_default();
    let servers = ctx.current_servers();
    let views: Vec<ServerSettingsView> = servers
        .iter()
        .enumerate()
        .map(|(idx, srv)| {
            let demo_age = match idx {
                0 => Some(42),
                1 => Some(110),
                2 => Some(18),
                _ => Some(65),
            };
            ServerSettingsView {
                name: srv.name.clone(),
                enabled: srv.enabled,
                monitor_only: srv.monitor_only,
                bmc_vendor: srv.bmc_vendor.as_str().to_string(),
                supermicro_zones: srv.supermicro_zones.clone(),
                supermicro_auto_mode: srv.supermicro_auto_mode,
                inlet_sensor: srv.inlet_sensor.clone(),
                exhaust_sensor: srv.exhaust_sensor.clone(),
                preset: None,
                ipmi_interface: srv.ipmi_interface.as_str().to_string(),
                redfish_insecure_tls: srv.redfish_insecure_tls,
                redfish_chassis_id: srv.redfish_chassis_id.clone(),
                redfish_control_mode: srv.redfish_control_mode.as_str().to_string(),
                redfish_profile_dwell_seconds: srv.redfish_profile_dwell_seconds,
                idrac_host: srv.idrac_host.clone(),
                idrac_username: if idx < 2 {
                    "dmfc-fanctrl".to_string()
                } else {
                    srv.idrac_username.clone()
                },
                ipmi_port: srv.ipmi_port,
                ipmi_cipher_suite: srv.ipmi_cipher_suite,
                ipmi_privilege_level: srv.ipmi_privilege_level.map(|p| p.as_str().to_string()),
                ipmi_batch_mode: srv.ipmi_batch_mode,
                password_configured: true,
                password_source: "secret_file".to_string(),
                idrac_password_env: None,
                secret_rotated_at: Some("2026-11-14T12:00:00Z".to_string()),
                password_age_days: demo_age,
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
                disable_pcie_response: !srv.pre_static_raw_commands.is_empty(),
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
            }
        })
        .collect();

    SettingsView {
        config_path: "demo-mode (in-memory)".to_string(),
        config_exists: true,
        config_writable: false,
        encryption_at_rest: true,
        ui_profile,
        ui_profile_from_env,
        active_enterprise_features,
        loop_interval_seconds: 5,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        config_watch_seconds: 0,
        debug_log_path: None,
        audit_log_path: None,
        audit_log_max_mb: 10,
        syslog: None,
        web_ui_require_auth: false,
        web_ui_public_metrics_health: true,
        forward_auth: None,
        thermal_groups: ThermalGroupsSettingsDto {
            neighbor_emergency_boost_pct: 50,
            groups: BTreeMap::new(),
        },
        electricity_cost_per_kwh: None,
        pending_confirm: None,
        servers: views,
    }
}

/// Request headers & peer metadata passed into `route_request_full`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HttpRequestMeta<'a> {
    pub auth_header: Option<&'a str>,
    pub cookie_header: Option<&'a str>,
    pub csrf_header: Option<&'a str>,
    pub origin_header: Option<&'a str>,
    pub host_header: Option<&'a str>,
    pub ingress_path: Option<&'a str>,
    pub peer_ip: Option<&'a str>,
    /// All parsed request headers (`(name, value)`) for configurable Forward-Auth SSO headers.
    pub extra_headers: &'a [(String, String)],
}

impl<'a> HttpRequestMeta<'a> {
    /// Case-insensitive lookup of an HTTP header in `extra_headers`.
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn now_epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn status_text_for(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

/// Resolve caller identity using strict trust precedence:
/// 1. Verified Home Assistant Ingress (`172.30.32.2` + `X-Ingress-Path` + `SUPERVISOR_TOKEN`) -> `Admin`
/// 2. CIDR-verified Reverse-Proxy Forward-Auth SSO (checks TCP socket `peer_ip`, NEVER `X-Forwarded-For`)
/// 3. Local PBKDF2 session cookie (`dmfc_session`) -> user's current `Role`
fn resolve_identity(
    ctx: &WebContext,
    meta: &HttpRequestMeta<'_>,
    now: f64,
) -> Option<ResolvedIdentity> {
    // 1. Verified HA Ingress proxy
    if let Some(ref auth) = ctx.auth {
        if auth.is_verified_ha_ingress(meta.peer_ip, meta.ingress_path) {
            return Some(ResolvedIdentity {
                username: "ha-ingress".to_string(),
                role: Role::Admin,
                auth_method: "ha_ingress".to_string(),
                via_ha_ingress: true,
            });
        }
    }

    // 2. CIDR-verified Reverse-Proxy Forward-Auth SSO
    let web_auth = ctx
        .web_auth_config
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    if let Some(ref fa) = web_auth.forward_auth {
        if fa.enabled {
            let raw_user = meta
                .header(&fa.user_header)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let raw_groups = meta
                .header(&fa.groups_header)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            // Security invariant: validate ONLY the actual TCP socket peer IP, NEVER X-Forwarded-For.
            let peer_trusted = meta
                .peer_ip
                .is_some_and(|ip| ip_matches_any_cidr(ip, &web_auth.parsed_proxy_cidrs));

            if !peer_trusted {
                if raw_user.is_some() || raw_groups.is_some() {
                    let peer = meta.peer_ip.unwrap_or("unknown");
                    let spoof_hdr = if raw_user.is_some() {
                        fa.user_header.as_str()
                    } else {
                        fa.groups_header.as_str()
                    };
                    ctx.record_audit_with_role(
                        "anonymous",
                        None,
                        meta.peer_ip,
                        "auth.forward_auth_spoof",
                        spoof_hdr,
                        "denied",
                        &format!(
                            "Ignored spoofed Forward-Auth header '{}' from untrusted peer IP {}",
                            spoof_hdr, peer
                        ),
                    );
                    if let Ok(mut tel) = ctx.telemetry.write() {
                        tel.record_forward_auth_spoof(peer, spoof_hdr);
                    }
                }
            } else if let Some(user) = raw_user {
                if let Some(role) = fa.resolve_role_for_groups(raw_groups) {
                    return Some(ResolvedIdentity {
                        username: user.to_string(),
                        role,
                        auth_method: "forward_auth".to_string(),
                        via_ha_ingress: false,
                    });
                }
            }
        }
    }

    // 3. Local session cookie
    if let Some(ref auth) = ctx.auth {
        if let Some(tok) = extract_cookie(meta.cookie_header, SESSION_COOKIE_NAME) {
            if let Some(id) = auth.validate_session_identity(&tok, now) {
                return Some(id);
            }
        }
    }

    None
}

fn require_role<'a>(
    identity: Option<&'a ResolvedIdentity>,
    required: Role,
    ctx: &WebContext,
    meta: &HttpRequestMeta<'_>,
    action: &str,
    target: &str,
) -> Result<&'a ResolvedIdentity, HttpResponse> {
    let Some(id) = identity else {
        let label = match required {
            Role::Admin => "Admin",
            Role::Operator => "Operator or Admin",
            Role::Viewer => "Viewer, Operator, or Admin",
        };
        return Err(HttpResponse::json(
            401,
            "Unauthorized",
            &json!({"error": format!("{label} authentication required")}),
        ));
    };
    if !id.role.satisfies(required) {
        ctx.record_audit_with_role(
            &id.username,
            Some(id.role.as_str()),
            meta.peer_ip,
            action,
            target,
            "denied",
            &format!(
                "Role '{}' lacks required '{}' privilege",
                id.role.as_str(),
                required.as_str()
            ),
        );
        return Err(HttpResponse::json(
            403,
            "Forbidden",
            &json!({"error": format!("Forbidden: '{}' role required", required.as_str())}),
        ));
    }
    Ok(id)
}

fn execute_probe_for_index<R: IpmiRunner>(
    idx: usize,
    ctx: &WebContext,
    runner: &R,
) -> HttpResponse {
    let current = ctx.current_servers();
    let Some(server) = current.get(idx) else {
        return HttpResponse::json(404, "Not Found", &json!({"error": "unknown server index"}));
    };

    // Prevent concurrent duplicate probes against the same iDRAC session pool.
    {
        let mut probes = ctx.active_probes.lock().unwrap_or_else(|e| e.into_inner());
        if probes.contains_key(&idx) {
            return HttpResponse::json(
                429,
                "Too Many Requests",
                &json!({"error": "A hardware probe is already running for this host"}),
            );
        }
        probes.insert(idx, ());
    }

    let report = if ctx.demo_mode {
        demo_probe_report(idx)
    } else {
        let timeout = server.effective_timeout(ctx.default_timeout_seconds);
        run_probe(runner, server, timeout)
    };

    if let Ok(mut probes) = ctx.active_probes.lock() {
        probes.remove(&idx);
    }

    if !report.has_any_data() {
        return HttpResponse::json(
            502,
            "Bad Gateway",
            &json!({"error": "All read-only IPMI probe commands failed. Check iDRAC reachability and credentials."}),
        );
    }

    let label = format!("Host #{}", idx + 1);
    let (model, idrac) = extract_probe_hints(&report);
    HttpResponse::json(
        200,
        "OK",
        &json!({
            "markdown": report.to_markdown(&label),
            "model": model,
            "idrac": idrac,
        }),
    )
}

fn recommend_preset_for_model(model: Option<&str>) -> &'static str {
    let lower = model.unwrap_or("").to_ascii_lowercase();
    if lower.contains("t3") || lower.contains("t4") || lower.contains("t6") {
        "tower-quiet"
    } else if lower.contains("r7") || lower.contains("r5") {
        "quiet-2u"
    } else {
        "balanced-1u"
    }
}

fn extract_probe_hints(report: &ProbeReport) -> (Option<String>, Option<String>) {
    let model = report
        .fru_info
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("product name"))
        .or_else(|| {
            report
                .fru_info
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("board product"))
        })
        .map(|(_, v)| v.clone());

    let idrac = report
        .mc_info
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("firmware revision"))
        .map(|(_, v)| format!("iDRAC firmware {v}"));

    (model, idrac)
}

fn demo_probe_report(server_index: usize) -> ProbeReport {
    let (model, fw, temp_sdr, fan_sdr, pcie): (&str, &str, &str, &str, Result<&str, &str>) =
        match server_index {
            0 => (
                "PowerEdge R630",
                "2.86",
                "Inlet Temp       | 04h | ok  |  7.1 | 23 degrees C\nExhaust Temp     | 01h | ok  |  7.1 | 32 degrees C\nTemp             | 0Eh | ok  |  3.1 | 55 degrees C\nTemp             | 0Fh | ok  |  3.2 | 58 degrees C\n",
                "Fan1A            | 30h | ok  |  7.1 | 3960 RPM\nFan1B            | 31h | ok  |  7.1 | 4080 RPM\nFan2A            | 32h | ok  |  7.1 | 3840 RPM\nFan2B            | 33h | ok  |  7.1 | 3960 RPM\nFan3A            | 34h | ok  |  7.1 | 4080 RPM\nFan3B            | 35h | ok  |  7.1 | 3960 RPM\n",
                Ok(" 16 05 00 00 00 05 00 01 00 00\n"),
            ),
            1 => (
                "PowerEdge R730xd",
                "2.86",
                "Inlet Temp       | 04h | ok  |  7.1 | 24 degrees C\nExhaust Temp     | 01h | ok  |  7.1 | 36 degrees C\nTemp             | 0Eh | ok  |  3.1 | 62 degrees C\nTemp             | 0Fh | ok  |  3.2 | 64 degrees C\n",
                "Fan1             | 30h | ok  |  7.1 | 5520 RPM\nFan2             | 31h | ok  |  7.1 | 5640 RPM\nFan3             | 32h | ok  |  7.1 | 5400 RPM\nFan4             | 33h | ok  |  7.1 | 5520 RPM\nFan5             | 34h | ok  |  7.1 | 5640 RPM\nFan6             | 35h | ok  |  7.1 | 5400 RPM\n",
                Ok(" 16 05 00 00 00 05 00 00 00 00\n"),
            ),
            2 => (
                "PowerEdge R740",
                "7.00",
                "Inlet Temp       | 04h | ok  |  7.1 | 22 degrees C\nExhaust Temp     | 01h | ok  |  7.1 | 34 degrees C\nTemp             | 0Eh | ok  |  3.1 | 51 degrees C\nTemp             | 0Fh | ok  |  3.2 | 49 degrees C\n",
                "Fan1             | 30h | ok  |  7.1 | 6240 RPM\nFan2             | 31h | ok  |  7.1 | 6360 RPM\nFan3             | 32h | ok  |  7.1 | 6120 RPM\nFan4             | 33h | ok  |  7.1 | 6240 RPM\nFan5             | 34h | ok  |  7.1 | 6360 RPM\nFan6             | 35h | ok  |  7.1 | 6120 RPM\n",
                Err("ipmitool failed rc=1 stderr=Unable to send RAW command (rsp=0xc1)"),
            ),
            _ => (
                "PowerEdge R720",
                "2.65",
                "Inlet Temp       | 04h | ok  |  7.1 | 21 degrees C\nExhaust Temp     | 01h | ok  |  7.1 | 23 degrees C\nTemp             | 0Eh | ns  |  3.1 | No Reading\nTemp             | 0Fh | ns  |  3.2 | No Reading\n",
                "Fan1             | 30h | ok  |  7.1 | 1920 RPM\nFan2             | 31h | ok  |  7.1 | 1920 RPM\n",
                Ok(" 16 05 00 00 00 05 00 01 00 00\n"),
            ),
        };

    struct DemoRunner {
        mc: String,
        fru: String,
        temp: String,
        fan: String,
        pcie: Result<String, String>,
    }
    impl IpmiRunner for DemoRunner {
        fn run(
            &self,
            _server: &ServerConfig,
            args: &[&str],
            _timeout: u64,
        ) -> Result<String, String> {
            match args {
                ["mc", "info"] => Ok(self.mc.clone()),
                ["fru", "print", "0"] => Ok(self.fru.clone()),
                ["sdr", "type", "temperature"] => Ok(self.temp.clone()),
                ["sdr", "type", "fan"] => Ok(self.fan.clone()),
                ["raw", ..] => self.pcie.clone(),
                _ => Ok(String::new()),
            }
        }
    }

    let runner = DemoRunner {
        mc: format!(
            "Device ID : 32\nFirmware Revision : {fw}\nIPMI Version : 2.0\nManufacturer Name : DELL Inc\nAux Firmware Rev Info :\n    0x00\n    0x00\n    0x00\n    0x00\n"
        ),
        fru: format!(
            " Chassis Type : Rack Mount Chassis\n Board Mfg : DELL\n Board Product : {model}\n Product Manufacturer : DELL\n Product Name : {model}\n Product Version : 01\n"
        ),
        temp: temp_sdr.to_string(),
        fan: fan_sdr.to_string(),
        pcie: pcie.map(str::to_string).map_err(str::to_string),
    };

    let dummy = ServerConfig {
        name: "demo".to_string(),
        monitor_only: server_index == 2,
        idrac_host: "192.0.2.10".to_string(),
        idrac_username: "root".to_string(),
        idrac_password: SecretString::new("demo"),
        force_static_mode: true,
        shutdown_fan_pct: Some(25),
        max_fan_rpm_guard: Some(9000),
        fan_curve: vec![FanBand {
            temp_gte_c: 0,
            fan_pct: 10,
        }],
        ..ServerConfig::default()
    };
    run_probe(&runner, &dummy, 5)
}

/// Pure request router (testable without sockets).
pub fn route_request<R: IpmiRunner>(
    method: &str,
    target: &str,
    ctx: &WebContext,
    runner: &R,
) -> HttpResponse {
    route_request_with_body(method, target, None, None, ctx, runner)
}

/// Full HTTP request router supporting optional token-gated `POST /api/override` when
/// `web_ui_control_token` is configured (defaults to strictly read-only `405` on mutations).
pub fn route_request_with_body<R: IpmiRunner>(
    method: &str,
    target: &str,
    auth_header: Option<&str>,
    body: Option<&str>,
    ctx: &WebContext,
    runner: &R,
) -> HttpResponse {
    route_request_full(
        method,
        target,
        HttpRequestMeta {
            auth_header,
            ..HttpRequestMeta::default()
        },
        body,
        ctx,
        runner,
    )
}

/// Complete HTTP request router supporting read-only telemetry, token-gated fan overrides,
/// and authenticated Setup Wizard & Settings management when `/app/config` is writable.
pub fn route_request_full<R: IpmiRunner>(
    method: &str,
    target: &str,
    meta: HttpRequestMeta<'_>,
    body: Option<&str>,
    ctx: &WebContext,
    runner: &R,
) -> HttpResponse {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let now = now_epoch_seconds();
    let auth_header = meta.auth_header;
    let identity = resolve_identity(ctx, &meta, now);
    let web_auth = ctx
        .web_auth_config
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    fn is_trusted_forwarding_peer(peer_ip: Option<&str>, web_auth: &WebAuthRuntimeConfig) -> bool {
        let Some(ip) = peer_ip else {
            return false;
        };
        if web_auth.forward_auth.as_ref().is_some_and(|fa| fa.enabled) {
            ip_matches_any_cidr(ip, &web_auth.parsed_proxy_cidrs)
        } else {
            is_local_or_private_proxy_ip(ip)
        }
    }

    fn extract_forwarded_param<'a>(forwarded: &'a str, key: &str) -> Option<&'a str> {
        let first_hop = forwarded.split(',').next()?.trim();
        for part in first_hop.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    let val = v.trim().trim_matches('"');
                    if !val.is_empty() {
                        return Some(val);
                    }
                }
            }
        }
        None
    }

    fn trusted_forwarded_host(
        meta: &HttpRequestMeta<'_>,
        web_auth: &WebAuthRuntimeConfig,
    ) -> Option<String> {
        if !is_trusted_forwarding_peer(meta.peer_ip, web_auth) {
            return None;
        }
        if let Some(xfh) = meta.header("x-forwarded-host") {
            let first = xfh
                .split(',')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('"');
            if !first.is_empty() {
                return Some(first.to_string());
            }
        }
        meta.header("forwarded")
            .and_then(|f| extract_forwarded_param(f, "host"))
            .map(ToString::to_string)
    }

    fn request_is_https_via_proxy(
        meta: &HttpRequestMeta<'_>,
        web_auth: &WebAuthRuntimeConfig,
    ) -> bool {
        if !is_trusted_forwarding_peer(meta.peer_ip, web_auth) {
            return false;
        }
        if let Some(xfp) = meta.header("x-forwarded-proto") {
            if xfp
                .split(',')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
            {
                return true;
            }
        }
        if meta
            .header("x-forwarded-ssl")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("on"))
        {
            return true;
        }
        meta.header("forwarded")
            .and_then(|f| extract_forwarded_param(f, "proto"))
            .is_some_and(|v| v.eq_ignore_ascii_case("https"))
    }

    fn verify_request_csrf_and_origin(
        meta: &HttpRequestMeta<'_>,
        web_auth: &WebAuthRuntimeConfig,
    ) -> Result<(), String> {
        let fwd_host = trusted_forwarded_host(meta, web_auth);
        verify_csrf_and_origin_with_proxy(
            meta.csrf_header,
            meta.origin_header,
            meta.host_header,
            fwd_host.as_deref(),
        )
    }

    let cookie_secure = request_is_https_via_proxy(&meta, &web_auth);

    // --- Auth & Setup Status (GET) ---
    if (method == "GET" || method == "HEAD") && path == "/api/auth/status" {
        let config_writable = ctx.settings.as_ref().is_some_and(|s| s.is_writable())
            && ctx.auth.as_ref().is_some_and(|a| a.is_writable());
        let auth_configured = ctx.auth.as_ref().is_some_and(|a| a.is_configured());
        let needs_setup = ctx.auth.as_ref().is_some_and(|a| a.needs_setup());
        let encryption_at_rest = ctx
            .settings
            .as_ref()
            .is_some_and(|s| s.encryption_at_rest());
        let multi_user_enabled = ctx.auth.as_ref().is_some_and(|a| a.multi_user_enabled());
        let user_count = ctx.auth.as_ref().map_or(0, |a| a.user_count());
        let forward_auth_enabled = web_auth.forward_auth.as_ref().is_some_and(|f| f.enabled);
        let forward_auth_logout_url = if identity
            .as_ref()
            .is_some_and(|i| i.auth_method == "forward_auth")
        {
            web_auth
                .forward_auth
                .as_ref()
                .filter(|f| f.enabled)
                .and_then(|f| f.logout_url.as_deref())
        } else {
            None
        };
        let authenticated = identity.is_some();
        let via_ha_ingress = identity.as_ref().is_some_and(|i| i.via_ha_ingress);
        let username = identity.as_ref().map(|i| i.username.as_str());
        let role = identity.as_ref().map(|i| i.role.as_str());
        let auth_method = identity.as_ref().map(|i| i.auth_method.as_str());
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "config_writable": config_writable,
                "auth_configured": auth_configured,
                "needs_setup": needs_setup,
                "authenticated": authenticated,
                "via_ha_ingress": via_ha_ingress,
                "encryption_at_rest": encryption_at_rest,
                "username": username,
                "role": role,
                "auth_method": auth_method,
                "multi_user_enabled": multi_user_enabled,
                "user_count": user_count,
                "require_auth": web_auth.require_auth,
                "forward_auth_enabled": forward_auth_enabled,
                "forward_auth_logout_url": forward_auth_logout_url,
            }),
        );
    }

    // --- Admin-Only RBAC User Management (/api/auth/users[/:username]) ---
    if path == "/api/auth/users" || path.starts_with("/api/auth/users/") {
        let Some(ref auth) = ctx.auth else {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "User management is disabled in read-only mode"}),
            );
        };
        if method != "GET" && method != "HEAD" {
            if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
                return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
            }
        }
        let admin_id = match require_role(
            identity.as_ref(),
            Role::Admin,
            ctx,
            &meta,
            "auth.users",
            path,
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let actor = admin_id.username.as_str();
        let actor_role = Some(admin_id.role.as_str());

        if (method == "GET" || method == "HEAD") && path == "/api/auth/users" {
            let users = auth.list_users();
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "users": users,
                    "multi_user_enabled": auth.multi_user_enabled(),
                }),
            );
        }

        if !auth.is_writable() {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Config directory is mounted read-only; user management is disabled"}),
            );
        }

        let path_username = path
            .strip_prefix("/api/auth/users/")
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if method == "POST" && path == "/api/auth/users" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let username = parsed
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let role_raw = parsed
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("viewer");
            let role = match Role::parse(role_raw) {
                Ok(r) => r,
                Err(e) => return HttpResponse::json(400, "Bad Request", &json!({"error": e})),
            };
            let password = parsed
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let enabled = parsed
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            return match auth.create_user(username, role, password, enabled) {
                Ok(user) => {
                    ctx.sync_rbac_enterprise_feature_in_telemetry();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.user_create",
                        &user.username,
                        "ok",
                        &format!(
                            "Created user '{}' (role={}, enabled={})",
                            user.username,
                            user.role.as_str(),
                            user.enabled
                        ),
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({
                            "ok": true,
                            "user": user,
                            "users": auth.list_users(),
                            "multi_user_enabled": auth.multi_user_enabled(),
                        }),
                    )
                }
                Err((code, msg)) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.user_create",
                        username,
                        "error",
                        &msg,
                    );
                    HttpResponse::json(code, status_text_for(code), &json!({"error": msg}))
                }
            };
        }

        if method == "PUT" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let username = path_username
                .or_else(|| parsed.get("username").and_then(Value::as_str))
                .map(str::trim)
                .unwrap_or_default();
            if username.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Username is required"}),
                );
            }
            let new_role = match parsed.get("role").and_then(Value::as_str) {
                Some(r) if !r.trim().is_empty() => match Role::parse(r) {
                    Ok(role) => Some(role),
                    Err(e) => return HttpResponse::json(400, "Bad Request", &json!({"error": e})),
                },
                _ => None,
            };
            let new_enabled = parsed.get("enabled").and_then(Value::as_bool);
            let new_password = parsed
                .get("password")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());

            return match auth.update_user(username, new_role, new_enabled, new_password) {
                Ok(user) => {
                    ctx.sync_rbac_enterprise_feature_in_telemetry();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.user_update",
                        &user.username,
                        "ok",
                        &format!(
                            "Updated user '{}' (role={}, enabled={}, password_reset={})",
                            user.username,
                            user.role.as_str(),
                            user.enabled,
                            new_password.is_some()
                        ),
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({
                            "ok": true,
                            "user": user,
                            "users": auth.list_users(),
                            "multi_user_enabled": auth.multi_user_enabled(),
                        }),
                    )
                }
                Err((code, msg)) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.user_update",
                        username,
                        "error",
                        &msg,
                    );
                    HttpResponse::json(code, status_text_for(code), &json!({"error": msg}))
                }
            };
        }

        if method == "DELETE" {
            let parsed_body: Option<Value> = body
                .filter(|b| !b.trim().is_empty())
                .and_then(|b| serde_json::from_str(b).ok());
            let username = path_username
                .or_else(|| {
                    parsed_body
                        .as_ref()
                        .and_then(|v| v.get("username").and_then(Value::as_str))
                })
                .map(str::trim)
                .unwrap_or_default();
            if username.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Username is required"}),
                );
            }
            return match auth.delete_user(username) {
                Ok(()) => {
                    ctx.sync_rbac_enterprise_feature_in_telemetry();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.user_delete",
                        username,
                        "ok",
                        &format!("Deleted user '{username}'"),
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({
                            "ok": true,
                            "users": auth.list_users(),
                            "multi_user_enabled": auth.multi_user_enabled(),
                        }),
                    )
                }
                Err((code, msg)) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.user_delete",
                        username,
                        "error",
                        &msg,
                    );
                    HttpResponse::json(code, status_text_for(code), &json!({"error": msg}))
                }
            };
        }

        return HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": "Method not allowed"}),
        );
    }

    // --- Auth Mutations (CSRF + Origin verified) ---
    if method == "POST"
        && matches!(
            path,
            "/api/auth/setup"
                | "/api/auth/login"
                | "/api/auth/logout"
                | "/api/auth/change-password"
        )
    {
        if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
            return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
        }
        let Some(ref auth) = ctx.auth else {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Settings & admin authentication are disabled in read-only mode"}),
            );
        };

        if path == "/api/auth/logout" {
            if let Some(tok) = extract_cookie(meta.cookie_header, SESSION_COOKIE_NAME) {
                auth.logout(&tok);
            }
            let actor = identity
                .as_ref()
                .map(|i| i.username.as_str())
                .unwrap_or("admin");
            let role = identity.as_ref().map(|i| i.role.as_str());
            ctx.record_audit_with_role(
                actor,
                role,
                meta.peer_ip,
                "auth.logout",
                "session",
                "ok",
                "User signed out",
            );
            return HttpResponse::json(200, "OK", &json!({"ok": true, "authenticated": false}))
                .with_header(
                    "Set-Cookie",
                    build_clear_session_cookie_with_secure(cookie_secure),
                );
        }

        let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
            Ok(v) => v,
            Err(e) => {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": format!("Invalid JSON body: {e}")}),
                );
            }
        };

        if path == "/api/auth/setup" {
            let setup_token = parsed.get("setup_token").and_then(Value::as_str);
            let password = parsed
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let via_ha = auth.is_verified_ha_ingress(meta.peer_ip, meta.ingress_path);
            let actor = if via_ha { "ha-ingress" } else { "admin" };
            return match auth.setup_admin(setup_token, password, via_ha, now) {
                Ok(session_tok) => {
                    if let Ok(mut guard) = ctx.telemetry.write() {
                        guard.auth_configured = true;
                    }
                    ctx.record_audit_with_role(
                        actor,
                        Some("admin"),
                        meta.peer_ip,
                        "auth.setup",
                        "admin",
                        "ok",
                        "Initial admin password claimed",
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({"ok": true, "authenticated": true, "username": "admin", "role": "admin"}),
                    )
                    .with_header(
                        "Set-Cookie",
                        build_session_cookie_with_secure(&session_tok, SESSION_MAX_AGE_SECS as u64, cookie_secure),
                    )
                }
                Err((code, msg)) => {
                    let res_kind = if code == 401 || code == 403 {
                        "denied"
                    } else {
                        "error"
                    };
                    ctx.record_audit_with_role(
                        actor,
                        None,
                        meta.peer_ip,
                        "auth.setup",
                        "admin",
                        res_kind,
                        &msg,
                    );
                    HttpResponse::json(code, status_text_for(code), &json!({"error": msg}))
                }
            };
        }

        if path == "/api/auth/login" {
            let username = parsed.get("username").and_then(Value::as_str);
            let password = parsed
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let client_ip = meta.peer_ip.unwrap_or("unknown");
            return match auth.login_user(client_ip, username, password, now) {
                Ok((session_tok, logged_in)) => {
                    ctx.record_audit_with_role(
                        &logged_in.username,
                        Some(logged_in.role.as_str()),
                        meta.peer_ip,
                        "auth.login",
                        "session",
                        "ok",
                        &format!("Sign-in succeeded (role={})", logged_in.role.as_str()),
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({
                            "ok": true,
                            "authenticated": true,
                            "username": logged_in.username,
                            "role": logged_in.role.as_str(),
                        }),
                    )
                    .with_header(
                        "Set-Cookie",
                        build_session_cookie_with_secure(
                            &session_tok,
                            SESSION_MAX_AGE_SECS as u64,
                            cookie_secure,
                        ),
                    )
                }
                Err((code, msg)) => {
                    let action = if code == 429 {
                        "auth.rate_limited"
                    } else {
                        "auth.login_failed"
                    };
                    let attempted = username
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("anonymous");
                    ctx.record_audit_with_role(
                        attempted,
                        None,
                        meta.peer_ip,
                        action,
                        "session",
                        "denied",
                        &msg,
                    );
                    let mut resp =
                        HttpResponse::json(code, status_text_for(code), &json!({"error": msg}));
                    if code == 429 {
                        resp = resp.with_header("Retry-After", "60");
                    }
                    resp
                }
            };
        }

        if path == "/api/auth/change-password" {
            let Some(ref id) = identity else {
                ctx.record_audit_with_role(
                    "anonymous",
                    None,
                    meta.peer_ip,
                    "auth.change_password",
                    "account",
                    "denied",
                    "Unauthorized password change attempt",
                );
                return HttpResponse::json(
                    401,
                    "Unauthorized",
                    &json!({"error": "Authentication required"}),
                );
            };
            if id.auth_method == "forward_auth" {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Password changes are managed by your external SSO identity provider"}),
                );
            }
            let target_user = if id.via_ha_ingress {
                "admin"
            } else {
                id.username.as_str()
            };
            let actor = id.username.as_str();
            let actor_role = Some(id.role.as_str());
            let current_pw = parsed
                .get("current_password")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let new_pw = parsed
                .get("new_password")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return match auth.change_password_for_user(target_user, current_pw, new_pw, now) {
                Ok(session_tok) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.change_password",
                        target_user,
                        "ok",
                        "Password rotated (prior sessions invalidated)",
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "authenticated": true}))
                        .with_header(
                            "Set-Cookie",
                            build_session_cookie_with_secure(
                                &session_tok,
                                SESSION_MAX_AGE_SECS as u64,
                                cookie_secure,
                            ),
                        )
                }
                Err((code, msg)) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "auth.change_password",
                        target_user,
                        if code == 401 { "denied" } else { "error" },
                        &msg,
                    );
                    HttpResponse::json(code, status_text_for(code), &json!({"error": msg}))
                }
            };
        }
    }

    // --- Admin-Only Audit Log Endpoint ---
    if (method == "GET" || method == "HEAD") && path == "/api/audit" {
        if let Err(resp) = require_role(
            identity.as_ref(),
            Role::Admin,
            ctx,
            &meta,
            "audit.read",
            "/api/audit",
        ) {
            return resp;
        }
        let limit = parse_query_param(query, "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(100)
            .clamp(1, 500);
        let format = parse_query_param(query, "format").unwrap_or_default();
        if format.eq_ignore_ascii_case("jsonl") {
            let body_text = ctx
                .audit
                .as_ref()
                .map(|a| a.export_jsonl(limit))
                .unwrap_or_default();
            return HttpResponse::text(200, "OK", "application/x-ndjson; charset=utf-8", body_text)
                .with_header(
                    "Content-Disposition",
                    "attachment; filename=\"audit.jsonl\"",
                );
        }
        let (writable, log_path, entries) = match ctx.audit {
            Some(ref a) => (a.is_writable(), a.path_display(), a.recent(limit)),
            None => (false, None, Vec::new()),
        };
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "ok": true,
                "writable": writable,
                "path": log_path,
                "entries": entries,
            }),
        );
    }

    // --- Admin-Only Automated Fan Calibration Endpoints (/api/calibrate/*) ---
    if path == "/api/calibrate/start"
        || path == "/api/calibrate/status"
        || path == "/api/calibrate/cancel"
    {
        if method != "GET" && method != "HEAD" {
            if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
                return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
            }
        }
        let forward_auth_enabled = web_auth.forward_auth.as_ref().is_some_and(|f| f.enabled);
        let demo_open = ctx.demo_mode && ctx.auth.is_none() && !forward_auth_enabled;
        if !demo_open && ctx.auth.is_none() && !forward_auth_enabled {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Fan calibration requires Admin authentication (disabled in read-only mode)"}),
            );
        }
        let (actor, actor_role): (String, Option<&'static str>) = if demo_open {
            ("demo-admin".to_string(), Some("admin"))
        } else {
            let admin_id = match require_role(
                identity.as_ref(),
                Role::Admin,
                ctx,
                &meta,
                "calibrate.access",
                path,
            ) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            (admin_id.username.clone(), Some(admin_id.role.as_str()))
        };

        if (method == "GET" || method == "HEAD") && path == "/api/calibrate/status" {
            let srv_param = parse_query_param(query, "server");
            let status = ctx.calibration.get_status(srv_param.as_deref());
            let active_servers = ctx.calibration.list_active_servers();
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "status": status,
                    "active_servers": active_servers,
                }),
            );
        }

        if method == "POST" && path == "/api/calibrate/cancel" {
            let parsed: Value = body
                .filter(|b| !b.trim().is_empty())
                .and_then(|b| serde_json::from_str(b).ok())
                .unwrap_or_else(|| json!({}));
            let srv_name = parsed
                .get("server")
                .or_else(|| parsed.get("server_name"))
                .and_then(Value::as_str);
            return match ctx.calibration.request_cancel(srv_name) {
                Ok(cancelled_srv) => {
                    ctx.record_audit_with_role(
                        &actor,
                        actor_role,
                        meta.peer_ip,
                        "calibrate.cancel",
                        &cancelled_srv,
                        "ok",
                        "Requested abort of active fan calibration sweep",
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({"ok": true, "server": cancelled_srv, "cancelling": true}),
                    )
                }
                Err(err) => HttpResponse::json(400, "Bad Request", &json!({"error": err})),
            };
        }

        if method == "POST" && path == "/api/calibrate/start" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let server_name = parsed
                .get("server")
                .or_else(|| parsed.get("server_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if server_name.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Server 'server' name is required"}),
                );
            }
            let current = ctx.current_servers();
            let Some(target_srv) = current.into_iter().find(|s| s.name == server_name) else {
                return HttpResponse::json(
                    404,
                    "Not Found",
                    &json!({"error": format!("Unknown server '{server_name}'")}),
                );
            };
            if let Err(err) = validate_calibration_target(&target_srv) {
                ctx.record_audit_with_role(
                    &actor,
                    actor_role,
                    meta.peer_ip,
                    "calibrate.start",
                    server_name,
                    "error",
                    &err,
                );
                return HttpResponse::json(400, "Bad Request", &json!({"error": err}));
            }

            let steps: Vec<u8> = match parsed.get("steps") {
                None | Some(Value::Null) => DEFAULT_CALIBRATION_STEPS.to_vec(),
                Some(Value::String(csv)) => match parse_steps_csv(csv, HARD_MIN_DUTY_PCT) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::json(400, "Bad Request", &json!({"error": e})),
                },
                Some(Value::Array(arr)) => {
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(n) = item.as_u64().and_then(|v| u8::try_from(v).ok()) else {
                            return HttpResponse::json(
                                400,
                                "Bad Request",
                                &json!({"error": "steps array must contain integers 10..=100"}),
                            );
                        };
                        out.push(n);
                    }
                    out
                }
                Some(_) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": "steps must be an array of integers or comma-separated string"}),
                    );
                }
            };
            let settle_seconds = parsed
                .get("settle_seconds")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_SETTLE_SECONDS)
                .clamp(5, 120);
            let opts = match (CalibrationOptions {
                steps,
                settle_seconds,
                min_duty_floor: HARD_MIN_DUTY_PCT,
            })
            .validate()
            {
                Ok(o) => o,
                Err(e) => return HttpResponse::json(400, "Bad Request", &json!({"error": e})),
            };

            let (slot, initial_status) =
                match ctx.calibration.start_job(&target_srv, &opts, ctx.demo_mode) {
                    Ok(pair) => pair,
                    Err(err) => {
                        return HttpResponse::json(409, "Conflict", &json!({"error": err}));
                    }
                };

            ctx.record_audit_with_role(
                &actor,
                actor_role,
                meta.peer_ip,
                "calibrate.start",
                &target_srv.name,
                "ok",
                &format!(
                    "Started fan calibration sweep (steps={:?}, settle={}s, simulated={})",
                    opts.steps, opts.settle_seconds, ctx.demo_mode
                ),
            );

            let mgr = Arc::clone(&ctx.calibration);
            let audit_opt = ctx.audit.clone();
            let stop_flag = ctx
                .stop_flag
                .clone()
                .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
            let peer_ip_owned = meta.peer_ip.unwrap_or("local").to_string();
            let actor_owned = actor.clone();
            let role_owned = actor_role;

            if ctx.demo_mode {
                run_simulated_demo_calibration(
                    mgr,
                    slot,
                    target_srv,
                    opts,
                    stop_flag,
                    Box::new(move |final_st| {
                        if let Some(ref audit) = audit_opt {
                            let (act, res_str, det) = match final_st.state {
                                CalibrationState::Completed => (
                                    "calibrate.finish",
                                    "ok",
                                    format!(
                                        "Completed simulated calibration ({} steps)",
                                        final_st.samples.len()
                                    ),
                                ),
                                CalibrationState::Cancelled => (
                                    "calibrate.abort",
                                    "ok",
                                    final_st
                                        .abort_reason
                                        .clone()
                                        .unwrap_or_else(|| "Cancelled".to_string()),
                                ),
                                _ => (
                                    "calibrate.abort",
                                    "error",
                                    final_st
                                        .abort_reason
                                        .clone()
                                        .unwrap_or_else(|| "Aborted".to_string()),
                                ),
                            };
                            audit.record_with_role(
                                &actor_owned,
                                role_owned,
                                &peer_ip_owned,
                                act,
                                &final_st.server,
                                res_str,
                                &det,
                            );
                        }
                    }),
                );
            } else {
                let timeout = target_srv.effective_timeout(ctx.default_timeout_seconds);
                let live_runner = IpmitoolRunner::with_stop_flag(Arc::clone(&stop_flag));
                let cancel_flag = slot.cancel_flag();
                let started_at_owned = initial_status.started_at.clone();
                thread::spawn(move || {
                    let _slot_guard = slot;
                    let mgr_progress = Arc::clone(&mgr);
                    match run_fan_calibration(
                        &live_runner,
                        &target_srv,
                        &opts,
                        timeout,
                        &cancel_flag,
                        &stop_flag,
                        |st| mgr_progress.update_status(st.clone()),
                    ) {
                        Ok(final_st) => {
                            if let Some(ref audit) = audit_opt {
                                let (act, res_str, det) = match final_st.state {
                                    CalibrationState::Completed => (
                                        "calibrate.finish",
                                        "ok",
                                        format!(
                                            "Completed fan calibration ({} steps, restored={})",
                                            final_st.samples.len(),
                                            final_st.restored_mode.as_deref().unwrap_or("normal")
                                        ),
                                    ),
                                    CalibrationState::Cancelled => (
                                        "calibrate.abort",
                                        "ok",
                                        final_st
                                            .abort_reason
                                            .clone()
                                            .unwrap_or_else(|| "Cancelled".to_string()),
                                    ),
                                    _ => (
                                        "calibrate.abort",
                                        "error",
                                        final_st
                                            .abort_reason
                                            .clone()
                                            .unwrap_or_else(|| "Aborted".to_string()),
                                    ),
                                };
                                audit.record_with_role(
                                    &actor_owned,
                                    role_owned,
                                    &peer_ip_owned,
                                    act,
                                    &final_st.server,
                                    res_str,
                                    &det,
                                );
                            }
                        }
                        Err(err) => {
                            let failed = CalibrationStatus {
                                server: target_srv.name.clone(),
                                bmc_vendor: target_srv.bmc_vendor.as_str().to_string(),
                                state: CalibrationState::Failed,
                                started_at: started_at_owned,
                                finished_at: Some(timestamp_rfc3339_now()),
                                current_step_index: 0,
                                total_steps: opts.steps.len(),
                                current_duty_pct: None,
                                steps_planned: opts.steps.clone(),
                                settle_seconds: opts.settle_seconds,
                                thermal_abort_c: target_srv.emergency_threshold_c - 5,
                                samples: Vec::new(),
                                recommendations: None,
                                abort_reason: Some(err.clone()),
                                restored_mode: Some("unchanged (pre-flight rejected)".to_string()),
                                simulated: false,
                            };
                            mgr.update_status(failed);
                            if let Some(ref audit) = audit_opt {
                                audit.record_with_role(
                                    &actor_owned,
                                    role_owned,
                                    &peer_ip_owned,
                                    "calibrate.abort",
                                    &target_srv.name,
                                    "error",
                                    &err,
                                );
                            }
                        }
                    }
                });
            }

            return HttpResponse::json(200, "OK", &json!({"ok": true, "status": initial_status}));
        }

        return HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": "Method not allowed"}),
        );
    }

    // --- Admin-Only Subnet / VLAN BMC Auto-Discovery Endpoint (POST /api/discover) ---
    if path == "/api/discover" {
        if method != "POST" {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "POST method required"}),
            );
        }
        if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
            return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
        }
        let forward_auth_enabled = web_auth.forward_auth.as_ref().is_some_and(|f| f.enabled);
        let demo_open = ctx.demo_mode && ctx.auth.is_none() && !forward_auth_enabled;
        let settings_writable = ctx.settings.as_ref().is_some_and(|s| s.is_writable());

        if !ctx.demo_mode && !settings_writable {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Subnet discovery is disabled on read-only (:ro) config mounts"}),
            );
        }

        let (actor, actor_role): (String, Option<&'static str>) = if demo_open {
            ("demo-admin".to_string(), Some("admin"))
        } else {
            let admin_id = match require_role(
                identity.as_ref(),
                Role::Admin,
                ctx,
                &meta,
                "discovery.scan",
                "/api/discover",
            ) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            (admin_id.username.clone(), Some(admin_id.role.as_str()))
        };

        let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
            Ok(v) => v,
            Err(e) => {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": format!("Invalid JSON body: {e}")}),
                );
            }
        };
        let cidr = parsed
            .get("cidr")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let insecure_tls = parsed
            .get("insecure_tls")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let _scan_guard = match ctx.discovery.try_begin_scan() {
            Ok(g) => g,
            Err(err) => {
                return HttpResponse::json(409, "Conflict", &json!({"error": err}));
            }
        };

        let scan_res = if ctx.demo_mode {
            demo_discovery_report(cidr)
        } else {
            scan_subnet(cidr, insecure_tls, ctx.stop_flag.as_ref())
        };

        return match scan_res {
            Ok(report) => {
                ctx.record_audit_with_role(
                    &actor,
                    actor_role,
                    meta.peer_ip,
                    "discovery.scan",
                    &report.cidr,
                    "ok",
                    &format!(
                        "Scanned {} ({} host(s), demo={}): discovered {} BMC(s)",
                        report.cidr,
                        report.scanned_hosts,
                        report.demo_mode,
                        report.discovered.len()
                    ),
                );
                HttpResponse::json(200, "OK", &json!({"ok": true, "report": report}))
            }
            Err(err) => {
                ctx.record_audit_with_role(
                    &actor,
                    actor_role,
                    meta.peer_ip,
                    "discovery.scan",
                    if cidr.is_empty() { "empty" } else { cidr },
                    "denied",
                    &err,
                );
                HttpResponse::json(400, "Bad Request", &json!({"error": err}))
            }
        };
    }

    // --- Authenticated Settings & Setup Wizard Endpoints (Admin-Only) ---
    if path == "/api/settings"
        || path.starts_with("/api/settings/")
        || path == "/api/wizard/complete"
    {
        if ctx.demo_mode && ctx.settings.is_none() && ctx.auth.is_none() {
            if (method == "GET" || method == "HEAD") && path == "/api/settings" {
                return HttpResponse::json(200, "OK", &json!(build_demo_settings_view(ctx)));
            }
            if method == "PUT" && path == "/api/settings/ui-profile" {
                if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
                    return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
                }
                let parsed: Value =
                    serde_json::from_str(body.unwrap_or_default()).unwrap_or_else(|_| json!({}));
                let raw_prof = parsed
                    .get("ui_profile")
                    .and_then(Value::as_str)
                    .unwrap_or("standard");
                if let Ok(prof) = UiProfile::parse(raw_prof) {
                    if let Ok(mut tel) = ctx.telemetry.write() {
                        tel.ui_profile = prof.as_str().to_string();
                    }
                }
                return HttpResponse::json(
                    200,
                    "OK",
                    &json!({"ok": true, "settings": build_demo_settings_view(ctx)}),
                );
            }
        }
        let Some(ref settings) = ctx.settings else {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Settings management is disabled in read-only mode"}),
            );
        };

        if method != "GET" && method != "HEAD" {
            if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
                return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
            }
        }

        let admin_id = match require_role(
            identity.as_ref(),
            Role::Admin,
            ctx,
            &meta,
            "settings.access",
            path,
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let actor = admin_id.username.as_str();
        let actor_role = Some(admin_id.role.as_str());

        if (method == "GET" || method == "HEAD") && path == "/api/settings" {
            return match settings.read_settings_view() {
                Ok(mut view) => {
                    ctx.enrich_settings_view(&mut view);
                    HttpResponse::json(200, "OK", &json!(view))
                }
                Err(err) => {
                    HttpResponse::json(500, "Internal Server Error", &json!({"error": err}))
                }
            };
        }

        if (method == "GET" || method == "HEAD") && path == "/api/settings/history" {
            let snapshots = settings.list_history();
            let pending = settings.pending_confirm_view(now);
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "snapshots": snapshots,
                    "pending_confirm": pending,
                }),
            );
        }

        if (method == "GET" || method == "HEAD") && path == "/api/settings/history/diff" {
            let Some(id) = parse_query_param(query, "id").filter(|s| !s.trim().is_empty()) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Query parameter 'id' is required"}),
                );
            };
            return match settings.diff_snapshot(&id) {
                Ok(diff) => HttpResponse::json(200, "OK", &json!({"ok": true, "diff": diff})),
                Err(err) => HttpResponse::json(404, "Not Found", &json!({"error": err})),
            };
        }

        if method == "POST" && path == "/api/settings/test-server" {
            let req: TestServerRequest = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let test_srv = match settings.resolve_test_server_config(&req) {
                Ok(s) => s,
                Err(err) => {
                    return HttpResponse::json(400, "Bad Request", &json!({"error": err}));
                }
            };
            let timeout = test_srv.effective_timeout(ctx.default_timeout_seconds);
            let report = run_probe(runner, &test_srv, timeout);
            let (model, idrac) = extract_probe_hints(&report);
            let recommended_monitor_only = report.manual_fan_support.starts_with("likely blocked");
            let recommended_preset = recommend_preset_for_model(model.as_deref());
            let pcie_response_enabled = report.pcie_response_status.starts_with("enabled");
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "reachable": report.has_any_data(),
                    "model": model,
                    "idrac_firmware": idrac,
                    "manual_fan_support": report.manual_fan_support,
                    "pcie_response_status": report.pcie_response_status,
                    "pcie_response_enabled": pcie_response_enabled,
                    "recommended_monitor_only": recommended_monitor_only,
                    "recommended_preset": recommended_preset,
                    "detected_cpu_temps": report.detected_cpu_temps,
                    "all_temp_sensor_count": report.all_temp_sensor_count,
                    "fan_count": report.fan_rpm_count,
                    "fan_rpm_max": report.fan_rpm_max,
                    "markdown": report.to_markdown("Test Probe"),
                }),
            );
        }

        if !settings.is_writable() {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Config directory is mounted read-only; mount /app/config as :rw to save settings from the Web UI"}),
            );
        }

        if method == "POST" && path == "/api/settings/servers/rotate-password" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let server_name = parsed
                .get("server")
                .or_else(|| parsed.get("server_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if server_name.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Server 'server' name is required"}),
                );
            }
            let root_user = parsed
                .get("root_username")
                .or_else(|| parsed.get("admin_username"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("root");
            let root_pw = parsed
                .get("root_password")
                .or_else(|| parsed.get("admin_password"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let timeout_override = parsed.get("timeout_seconds").and_then(Value::as_u64);
            let root_creds = root_pw.map(|pw| (root_user, pw));

            return match settings.rotate_server_password(
                runner,
                server_name,
                root_creds,
                timeout_override,
            ) {
                Ok((outcome, mut view)) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.notify_reload();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.rotate_password",
                        server_name,
                        "ok",
                        &format!(
                            "Rotated dedicated IPMI password for '{}' (slot {}, verified={}, root_assisted={})",
                            outcome.username,
                            outcome.slot,
                            outcome.verified,
                            outcome.used_root_credentials
                        ),
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({
                            "ok": true,
                            "rotation": outcome,
                            "settings": view,
                        }),
                    )
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.rotate_password",
                        server_name,
                        "error",
                        &err,
                    );
                    HttpResponse::json(400, "Bad Request", &json!({"error": err}))
                }
            };
        }

        if method == "POST" && path == "/api/settings/provision-user" {
            let req: ProvisionUserRequest = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let server_name = req.server_name.trim();
            let host = req.idrac_host.trim();
            let admin_user = req.admin_username.trim();
            if server_name.is_empty()
                || host.is_empty()
                || admin_user.is_empty()
                || req.admin_password.is_empty()
            {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "server_name, idrac_host, admin_username, and admin_password are required"}),
                );
            }
            let priv_level = match req
                .privilege_level
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => match IpmiPrivilegeLevel::parse(raw) {
                    Ok(p) => p,
                    Err(err) => {
                        return HttpResponse::json(400, "Bad Request", &json!({"error": err}));
                    }
                },
                // Default to ADMINISTRATOR because Dell iDRAC requires ADMINISTRATOR privilege
                // for OEM NetFn 0x30 raw fan commands (0x30 0x30 / 0x30 0xce). Callers creating
                // monitor_only accounts pass "user" for read-only least privilege.
                None => IpmiPrivilegeLevel::Administrator,
            };
            let new_username = req
                .new_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("dmfc-fanctrl");
            let timeout = req
                .timeout_seconds
                .unwrap_or(ctx.default_timeout_seconds)
                .clamp(5, 60);

            // Transient admin credentials live strictly in memory for this request and are
            // discarded immediately — never logged, never saved to disk, never returned.
            let admin_srv = ServerConfig {
                name: server_name.to_string(),
                ipmi_interface: IpmiInterface::Lanplus,
                idrac_host: host.to_string(),
                idrac_username: admin_user.to_string(),
                idrac_password: SecretString::new(req.admin_password),
                ipmi_port: req.ipmi_port,
                ipmi_cipher_suite: req.ipmi_cipher_suite,
                command_timeout_seconds: Some(timeout),
                fan_curve: vec![FanBand {
                    temp_gte_c: 0,
                    fan_pct: 20,
                }],
                ..ServerConfig::default()
            };

            let provisioned = match provision_dedicated_idrac_user(
                runner,
                &admin_srv,
                new_username,
                priv_level,
                timeout,
            ) {
                Ok(acct) => acct,
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.provision_user",
                        server_name,
                        "error",
                        &err,
                    );
                    return HttpResponse::json(400, "Bad Request", &json!({"error": err}));
                }
            };
            // Drop transient root credentials immediately before writing secrets or probing.
            drop(admin_srv);

            if let Err(err) = settings.store_provisioned_secret(server_name, &provisioned.password)
            {
                ctx.record_audit_with_role(
                    actor,
                    actor_role,
                    meta.peer_ip,
                    "settings.provision_user",
                    server_name,
                    "error",
                    &err,
                );
                return HttpResponse::json(500, "Internal Server Error", &json!({"error": err}));
            }
            ctx.record_audit_with_role(
                actor,
                actor_role,
                meta.peer_ip,
                "settings.provision_user",
                server_name,
                "ok",
                &format!(
                    "Provisioned dedicated user '{}' (slot {}, priv={})",
                    provisioned.username,
                    provisioned.slot,
                    provisioned.privilege_level.as_str()
                ),
            );

            // Run a read-only hardware probe using the NEW dedicated least-privilege account.
            let dedicated_srv = ServerConfig {
                name: server_name.to_string(),
                ipmi_interface: IpmiInterface::Lanplus,
                idrac_host: host.to_string(),
                idrac_username: provisioned.username.clone(),
                idrac_password: provisioned.password,
                ipmi_port: req.ipmi_port,
                ipmi_cipher_suite: req.ipmi_cipher_suite,
                ipmi_privilege_level: Some(provisioned.privilege_level),
                command_timeout_seconds: Some(timeout),
                fan_curve: vec![FanBand {
                    temp_gte_c: 0,
                    fan_pct: 20,
                }],
                ..ServerConfig::default()
            };
            let report = run_probe(runner, &dedicated_srv, timeout);
            let (model, idrac) = extract_probe_hints(&report);
            let recommended_monitor_only = report.manual_fan_support.starts_with("likely blocked");
            let recommended_preset = recommend_preset_for_model(model.as_deref());
            let pcie_response_enabled = report.pcie_response_status.starts_with("enabled");

            // Never return either the temporary admin password or the newly generated password!
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "slot": provisioned.slot,
                    "username": provisioned.username,
                    "privilege_level": provisioned.privilege_level.as_str(),
                    "verified": provisioned.verified,
                    "password_configured": true,
                    "staged_secret": true,
                    "root_discarded": true,
                    "probe": {
                        "reachable": report.has_any_data(),
                        "model": model,
                        "idrac_firmware": idrac,
                        "manual_fan_support": report.manual_fan_support,
                        "pcie_response_enabled": pcie_response_enabled,
                        "recommended_monitor_only": recommended_monitor_only,
                        "recommended_preset": recommended_preset,
                        "fan_count": report.fan_rpm_count,
                        "fan_rpm_max": report.fan_rpm_max,
                    }
                }),
            );
        }

        if method == "PUT" && path == "/api/settings/ui-profile" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let raw_prof = parsed
                .get("ui_profile")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return match settings.set_ui_profile(raw_prof) {
                Ok(mut view) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.notify_reload();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.ui_profile",
                        "ui_profile",
                        "ok",
                        &format!("Switched UI profile to '{}'", view.ui_profile),
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.ui_profile",
                        "ui_profile",
                        "error",
                        &err,
                    );
                    HttpResponse::json(400, "Bad Request", &json!({"error": err}))
                }
            };
        }

        if method == "POST" && path == "/api/settings/rollback" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let id = parsed
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if id.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Snapshot 'id' is required"}),
                );
            }
            return match settings.rollback_to_snapshot(id, actor) {
                Ok(mut view) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.sync_web_auth_from_settings();
                    ctx.notify_reload();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.rollback",
                        id,
                        "ok",
                        &format!("Rolled back servers.json to snapshot '{id}'"),
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.rollback",
                        id,
                        "error",
                        &err,
                    );
                    HttpResponse::json(400, "Bad Request", &json!({"error": err}))
                }
            };
        }

        if method == "POST" && path == "/api/settings/confirm" {
            return match settings.confirm_pending() {
                Ok((pending, mut view)) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.confirm",
                        &pending.rollback_snapshot_id,
                        "ok",
                        &format!("Confirmed pending config change: {}", pending.summary),
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.confirm",
                        "pending_confirm",
                        "error",
                        &err,
                    );
                    HttpResponse::json(400, "Bad Request", &json!({"error": err}))
                }
            };
        }

        if method == "POST" && path == "/api/settings/cancel-confirm" {
            return match settings.revert_pending() {
                Ok((pending, mut view)) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.sync_web_auth_from_settings();
                    ctx.notify_reload();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.cancel_confirm",
                        &pending.rollback_snapshot_id,
                        "ok",
                        &format!(
                            "Operator reverted pending config change: {}",
                            pending.summary
                        ),
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.cancel_confirm",
                        "pending_confirm",
                        "error",
                        &err,
                    );
                    HttpResponse::json(400, "Bad Request", &json!({"error": err}))
                }
            };
        }

        if method == "PUT" && path == "/api/settings/server" {
            let req: ServerUpsertRequest = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let baseline_reachable = ctx
                .telemetry
                .read()
                .map(|g| g.reachable_server_names())
                .unwrap_or_default();
            return match settings.save_server_with_options(&req, actor, &baseline_reachable) {
                Ok(mut view) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.notify_reload();
                    let detail = match req.confirm_timeout_seconds {
                        Some(secs) => format!(
                            "Saved server '{}' (commit-confirmed {}s)",
                            req.name.trim(),
                            secs
                        ),
                        None => format!("Saved server '{}'", req.name.trim()),
                    };
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.server_save",
                        req.name.trim(),
                        "ok",
                        &detail,
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.server_save",
                        req.name.trim(),
                        "error",
                        &err,
                    );
                    let code = if err.contains("currently pending") {
                        409
                    } else {
                        400
                    };
                    HttpResponse::json(code, status_text_for(code), &json!({"error": err}))
                }
            };
        }

        if method == "DELETE" && path == "/api/settings/server" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let name = parsed
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            let confirm_timeout = parsed
                .get("confirm_timeout_seconds")
                .and_then(Value::as_u64);
            if name.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "Server 'name' is required"}),
                );
            }
            let baseline_reachable = ctx
                .telemetry
                .read()
                .map(|g| g.reachable_server_names())
                .unwrap_or_default();
            return match settings.delete_server_with_options(
                name,
                actor,
                confirm_timeout,
                &baseline_reachable,
            ) {
                Ok(mut view) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.notify_reload();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.server_delete",
                        name,
                        "ok",
                        &format!("Deleted server '{name}'"),
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.server_delete",
                        name,
                        "error",
                        &err,
                    );
                    let code = if err.contains("currently pending") {
                        409
                    } else {
                        400
                    };
                    HttpResponse::json(code, status_text_for(code), &json!({"error": err}))
                }
            };
        }

        if (method == "GET" || method == "HEAD") && path == "/api/settings/raw" {
            return match settings.read_redacted_raw_json() {
                Ok(raw_json) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "raw_json": raw_json,
                        "redacted": true,
                    }),
                ),
                Err(err) => {
                    HttpResponse::json(500, "Internal Server Error", &json!({"error": err}))
                }
            };
        }

        if method == "POST" && path == "/api/settings/raw/validate" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid request JSON: {e}")}),
                    );
                }
            };
            let raw_json = parsed
                .get("raw_json")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return match settings.validate_raw_json(raw_json) {
                Ok(res) => HttpResponse::json(200, "OK", &json!(res)),
                Err(err) => HttpResponse::json(400, "Bad Request", &json!({"error": err})),
            };
        }

        if method == "PUT" && path == "/api/settings/raw" {
            let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid request JSON: {e}")}),
                    );
                }
            };
            let raw_json = parsed
                .get("raw_json")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let confirm_timeout = parsed
                .get("confirm_timeout_seconds")
                .and_then(Value::as_u64);
            let baseline_reachable = ctx
                .telemetry
                .read()
                .map(|g| g.reachable_server_names())
                .unwrap_or_default();
            return match settings.save_raw_json_with_options(
                raw_json,
                actor,
                confirm_timeout,
                &baseline_reachable,
            ) {
                Ok((mut view, redacted)) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.sync_web_auth_from_settings();
                    ctx.notify_reload();
                    let detail = match confirm_timeout {
                        Some(secs) => format!("Saved raw servers.json (commit-confirmed {secs}s)"),
                        None => "Saved raw servers.json".to_string(),
                    };
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.raw_save",
                        "servers.json",
                        "ok",
                        &detail,
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &json!({"ok": true, "settings": view, "raw_json": redacted}),
                    )
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.raw_save",
                        "servers.json",
                        "error",
                        &err,
                    );
                    let code = if err.contains("currently pending") {
                        409
                    } else {
                        400
                    };
                    HttpResponse::json(code, status_text_for(code), &json!({"error": err}))
                }
            };
        }

        if method == "PUT" && path == "/api/settings/global" {
            let req: GlobalSettingsUpdate = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            let baseline_reachable = ctx
                .telemetry
                .read()
                .map(|g| g.reachable_server_names())
                .unwrap_or_default();
            return match settings.save_global_settings_with_options(
                &req,
                actor,
                &baseline_reachable,
            ) {
                Ok(mut view) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.sync_web_auth_from_settings();
                    ctx.notify_reload();
                    let action = if req.ui_profile.is_some()
                        && req.loop_interval_seconds.is_none()
                        && req.syslog.is_none()
                        && req.forward_auth.is_none()
                        && req.web_ui_require_auth.is_none()
                        && req.web_ui_public_metrics_health.is_none()
                        && req.thermal_groups.is_none()
                        && req.electricity_cost_per_kwh.is_none()
                    {
                        "settings.ui_profile"
                    } else {
                        "settings.global_save"
                    };
                    let detail = match req.confirm_timeout_seconds {
                        Some(secs) => format!("Saved global settings (commit-confirmed {secs}s)"),
                        None => "Saved global settings".to_string(),
                    };
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        action,
                        "global",
                        "ok",
                        &detail,
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.global_save",
                        "global",
                        "error",
                        &err,
                    );
                    let code = if err.contains("currently pending") {
                        409
                    } else {
                        400
                    };
                    HttpResponse::json(code, status_text_for(code), &json!({"error": err}))
                }
            };
        }

        if method == "POST" && path == "/api/wizard/complete" {
            let req: WizardCompleteRequest = match serde_json::from_str(body.unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            return match settings.save_wizard_config(&req) {
                Ok(mut view) => {
                    ctx.enrich_settings_view(&mut view);
                    ctx.sync_telemetry_from_settings_view(&view);
                    ctx.sync_web_auth_from_settings();
                    ctx.notify_reload();
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.wizard_complete",
                        "servers.json",
                        "ok",
                        &format!(
                            "Completed First-Run Setup Wizard ({} server(s))",
                            view.servers.len()
                        ),
                    );
                    HttpResponse::json(200, "OK", &json!({"ok": true, "settings": view}))
                }
                Err(err) => {
                    ctx.record_audit_with_role(
                        actor,
                        actor_role,
                        meta.peer_ip,
                        "settings.wizard_complete",
                        "servers.json",
                        "error",
                        &err,
                    );
                    HttpResponse::json(400, "Bad Request", &json!({"error": err}))
                }
            };
        }

        return HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": "Method not allowed"}),
        );
    }

    // --- Operator+ Route: POST /api/hints/ack ---
    if method == "POST" && path == "/api/hints/ack" {
        if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
            return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
        }
        let forward_auth_enabled = web_auth.forward_auth.as_ref().is_some_and(|f| f.enabled);
        if ctx.auth.is_none() && !forward_auth_enabled {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Web UI is strictly read-only"}),
            );
        }
        let op_id = match require_role(
            identity.as_ref(),
            Role::Operator,
            ctx,
            &meta,
            "hints.ack",
            "/api/hints/ack",
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
            Ok(v) => v,
            Err(e) => {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": format!("Invalid JSON body: {e}")}),
                );
            }
        };
        let server_name = parsed
            .get("server")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let code = parsed
            .get("code")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let reset_baseline = parsed
            .get("reset_baseline")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if server_name.is_empty() || (!reset_baseline && code.is_empty()) {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "'server' and 'code' are required (or 'server' with 'reset_baseline': true)"}),
            );
        }
        if reset_baseline {
            if let Some(ref bs) = ctx.baseline_store {
                bs.reset_host(server_name, now);
            }
            if let Ok(mut tel) = ctx.telemetry.write() {
                tel.clear_baseline_drift_hints(server_name);
            }
            if let Ok(mut map) = ctx.acked_hints.lock() {
                map.remove(&format!("{server_name}::{FAN_BEARING_DRIFT_CODE}"));
                map.remove(&format!("{server_name}::{THERMAL_DRIFT_CODE}"));
                if !code.is_empty() {
                    map.remove(&format!("{server_name}::{code}"));
                }
            }
            ctx.record_audit_with_role(
                &op_id.username,
                Some(op_id.role.as_str()),
                meta.peer_ip,
                "baseline.reset",
                server_name,
                "ok",
                "Reset 30-day rolling hardware baseline and cleared drift hints",
            );
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "server": server_name,
                    "code": if code.is_empty() { "baseline" } else { code },
                    "baseline_reset": true,
                    "acked": false,
                }),
            );
        }
        let unack = parsed
            .get("action")
            .and_then(Value::as_str)
            .is_some_and(|a| a.eq_ignore_ascii_case("unack"));
        let key = format!("{server_name}::{code}");
        if let Ok(mut map) = ctx.acked_hints.lock() {
            if unack {
                map.remove(&key);
            } else {
                map.insert(key.clone(), now);
            }
        }
        ctx.record_audit_with_role(
            &op_id.username,
            Some(op_id.role.as_str()),
            meta.peer_ip,
            if unack { "hints.unack" } else { "hints.ack" },
            &key,
            "ok",
            if unack {
                "Cleared thermal hint acknowledgement"
            } else {
                "Acknowledged thermal health hint"
            },
        );
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "ok": true,
                "server": server_name,
                "code": code,
                "acked": !unack,
            }),
        );
    }

    // --- Operator+ Route: POST /api/probe (or POST /api/probe/<idx>) ---
    if method == "POST" && (path == "/api/probe" || path.starts_with("/api/probe/")) {
        if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
            return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
        }
        let forward_auth_enabled = web_auth.forward_auth.as_ref().is_some_and(|f| f.enabled);
        if ctx.auth.is_none() && !forward_auth_enabled && !ctx.demo_mode {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Web UI is strictly read-only"}),
            );
        }
        let op_id = match require_role(
            identity.as_ref(),
            Role::Operator,
            ctx,
            &meta,
            "probe.run",
            path,
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let idx = if let Some(idx_str) = path.strip_prefix("/api/probe/") {
            match idx_str.parse::<usize>() {
                Ok(n) => n,
                Err(_) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": "invalid server index"}),
                    );
                }
            }
        } else {
            let parsed: Value = match serde_json::from_str(body.unwrap_or("{}")) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("Invalid JSON body: {e}")}),
                    );
                }
            };
            parsed
                .get("server_index")
                .or_else(|| parsed.get("server"))
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize
        };
        ctx.record_audit_with_role(
            &op_id.username,
            Some(op_id.role.as_str()),
            meta.peer_ip,
            "probe.run",
            &format!("server:{idx}"),
            "ok",
            "Executed read-only hardware probe",
        );
        return execute_probe_for_index(idx, ctx, runner);
    }

    // --- Operator+ Route: POST /api/override (supports RBAC Operator/Admin OR legacy Bearer control token) ---
    if method == "POST" && path == "/api/override" {
        let forward_auth_enabled = web_auth.forward_auth.as_ref().is_some_and(|f| f.enabled);
        let (ov_actor, ov_role): (String, Option<&'static str>) = if let Some(ref id) = identity {
            if !id.role.satisfies(Role::Operator) {
                ctx.record_audit_with_role(
                    &id.username,
                    Some(id.role.as_str()),
                    meta.peer_ip,
                    "override.set",
                    "override",
                    "denied",
                    &format!(
                        "Role '{}' lacks required 'operator' privilege",
                        id.role.as_str()
                    ),
                );
                return HttpResponse::json(
                    403,
                    "Forbidden",
                    &json!({"error": "Forbidden: 'operator' role required"}),
                );
            }
            if let Err(err) = verify_request_csrf_and_origin(&meta, &web_auth) {
                return HttpResponse::json(403, "Forbidden", &json!({"error": err}));
            }
            (id.username.clone(), Some(id.role.as_str()))
        } else if let Some(ref expected_token) = ctx.effective_control_token() {
            let provided = auth_header
                .and_then(|h| h.trim().strip_prefix("Bearer "))
                .map(str::trim)
                .unwrap_or_default();
            if provided.is_empty()
                || !constant_time_eq(provided.as_bytes(), expected_token.expose().as_bytes())
            {
                ctx.record_audit_with_role(
                    "anonymous",
                    None,
                    meta.peer_ip,
                    "override.set",
                    "override",
                    "denied",
                    "Invalid or missing Bearer token",
                );
                return HttpResponse::json(
                    401,
                    "Unauthorized",
                    &json!({"error": "Invalid or missing Bearer token"}),
                );
            }
            ("control-token".to_string(), Some("operator"))
        } else if ctx.override_store.is_some() && (ctx.auth.is_some() || forward_auth_enabled) {
            return HttpResponse::json(
                401,
                "Unauthorized",
                &json!({"error": "Operator or Admin authentication required"}),
            );
        } else {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": "Web UI is strictly read-only (configure web_ui_control_token_env to enable timed overrides)"}),
            );
        };
        let Some(ref ov_store) = ctx.override_store else {
            return HttpResponse::json(
                503,
                "Service Unavailable",
                &json!({"error": "Override store unavailable"}),
            );
        };
        let parsed: Value = match serde_json::from_str(body.unwrap_or_default()) {
            Ok(v) => v,
            Err(e) => {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": format!("Invalid JSON body: {e}")}),
                )
            }
        };
        let server_name = parsed
            .get("server")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let scope_group = parsed
            .get("group")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let scope_rack = parsed
            .get("rack")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let scope_tag = parsed
            .get("tag")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let profile_raw = parsed
            .get("profile")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let reason_note = parsed
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ttl_minutes = parsed
            .get("ttl_minutes")
            .and_then(Value::as_u64)
            .unwrap_or(ctx.override_ttl_minutes)
            .clamp(1, 1440);

        let fleet_mode = parsed
            .get("fleet")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || server_name == "*"
            || server_name.eq_ignore_ascii_case("all");
        let scope_count = usize::from(fleet_mode)
            + usize::from(scope_group.is_some())
            + usize::from(scope_rack.is_some())
            + usize::from(scope_tag.is_some());
        if scope_count > 1 {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "Specify at most one scope selector among 'fleet', 'group', 'rack', or 'tag'"}),
            );
        }
        let mode = match OverrideMode::parse_profile(profile_raw) {
            Ok(m) => m,
            Err(err) => {
                return HttpResponse::json(400, "Bad Request", &json!({"error": err}));
            }
        };

        let servers = ctx.current_servers();
        if let Some((scope_kind, scope_val)) = scope_group
            .map(|v| ("group", v))
            .or_else(|| scope_rack.map(|v| ("rack", v)))
            .or_else(|| scope_tag.map(|v| ("tag", v)))
        {
            let matched_all: Vec<&ServerConfig> = servers
                .iter()
                .filter(|s| s.enabled)
                .filter(|s| match scope_kind {
                    "group" => s
                        .effective_thermal_group()
                        .is_some_and(|g| g.eq_ignore_ascii_case(scope_val)),
                    "rack" => s
                        .rack
                        .as_deref()
                        .is_some_and(|r| r.eq_ignore_ascii_case(scope_val)),
                    "tag" => s.tags.iter().any(|t| t.eq_ignore_ascii_case(scope_val)),
                    _ => false,
                })
                .collect();
            if matched_all.is_empty() {
                return HttpResponse::json(
                    404,
                    "Not Found",
                    &json!({"error": format!("No enabled servers matched {scope_kind} '{scope_val}'")}),
                );
            }
            let controllable: Vec<&ServerConfig> = matched_all
                .into_iter()
                .filter(|s| !s.monitor_only)
                .collect();
            if controllable.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": format!("All servers matching {scope_kind} '{scope_val}' are monitor_only")}),
                );
            }
            let mut applied_names = Vec::with_capacity(controllable.len());
            for srv in controllable {
                ov_store.set(
                    &srv.name,
                    mode,
                    ttl_minutes.saturating_mul(60),
                    now,
                    format!("web-ui-{scope_kind}"),
                );
                applied_names.push(srv.name.clone());
            }
            let scoped_label = if mode == OverrideMode::DellAuto {
                "BMC Auto".to_string()
            } else {
                mode.as_label()
            };
            let ov_action = if mode == OverrideMode::Normal {
                "override.clear"
            } else {
                "override.set"
            };
            let target_str = format!("{scope_kind}:{scope_val}");
            let eff_ttl = if mode == OverrideMode::Normal {
                0
            } else {
                ttl_minutes
            };
            let ov_detail = match reason_note {
                Some(r) => format!(
                    "Scoped override ({target_str}) '{}' ({} server(s): {}, ttl={}m, reason={r})",
                    scoped_label,
                    applied_names.len(),
                    applied_names.join(", "),
                    eff_ttl
                ),
                None => format!(
                    "Scoped override ({target_str}) '{}' ({} server(s): {}, ttl={}m)",
                    scoped_label,
                    applied_names.len(),
                    applied_names.join(", "),
                    eff_ttl
                ),
            };
            ctx.record_audit_with_role(
                &ov_actor,
                ov_role,
                meta.peer_ip,
                ov_action,
                &target_str,
                "ok",
                &ov_detail,
            );
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "scope": scope_kind,
                    "selector": scope_val,
                    "server": target_str,
                    "count": applied_names.len(),
                    "servers": applied_names,
                    "profile": scoped_label,
                    "ttl_minutes": eff_ttl,
                }),
            );
        }
        if fleet_mode {
            let active_targets: Vec<&ServerConfig> = servers
                .iter()
                .filter(|s| s.enabled && !s.monitor_only)
                .collect();
            if active_targets.is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "No active controllable servers available for fleet override"}),
                );
            }
            let mut applied_names = Vec::with_capacity(active_targets.len());
            for srv in active_targets {
                ov_store.set(
                    &srv.name,
                    mode,
                    ttl_minutes.saturating_mul(60),
                    now,
                    "web-ui-fleet",
                );
                applied_names.push(srv.name.clone());
            }
            let fleet_label = if mode == OverrideMode::DellAuto {
                "BMC Auto".to_string()
            } else {
                mode.as_label()
            };
            let ov_action = if mode == OverrideMode::Normal {
                "override.clear"
            } else {
                "override.set"
            };
            let ov_detail = match reason_note {
                Some(r) => format!(
                    "Fleet override '{}' ({} server(s), ttl={}m, reason={r})",
                    fleet_label,
                    applied_names.len(),
                    if mode == OverrideMode::Normal {
                        0
                    } else {
                        ttl_minutes
                    }
                ),
                None => format!(
                    "Fleet override '{}' ({} server(s), ttl={}m)",
                    fleet_label,
                    applied_names.len(),
                    if mode == OverrideMode::Normal {
                        0
                    } else {
                        ttl_minutes
                    }
                ),
            };
            ctx.record_audit_with_role(
                &ov_actor,
                ov_role,
                meta.peer_ip,
                ov_action,
                "*",
                "ok",
                &ov_detail,
            );
            return HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "server": "*",
                    "fleet": true,
                    "count": applied_names.len(),
                    "servers": applied_names,
                    "profile": fleet_label,
                    "ttl_minutes": if mode == OverrideMode::Normal { 0 } else { ttl_minutes },
                }),
            );
        }

        let Some(target_srv) = servers.iter().find(|s| s.name == server_name) else {
            return HttpResponse::json(
                404,
                "Not Found",
                &json!({"error": format!("Unknown server '{server_name}'")}),
            );
        };
        if target_srv.monitor_only {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "Cannot apply fan override to a monitor_only server"}),
            );
        }

        ov_store.set(
            &target_srv.name,
            mode,
            ttl_minutes.saturating_mul(60),
            now,
            "web-ui",
        );
        let label = mode.as_label_for_vendor(target_srv.bmc_vendor);
        let ov_action = if mode == OverrideMode::Normal {
            "override.clear"
        } else {
            "override.set"
        };
        let ov_detail = match reason_note {
            Some(r) => format!(
                "Override '{}' (ttl={}m, reason={r})",
                label,
                if mode == OverrideMode::Normal {
                    0
                } else {
                    ttl_minutes
                }
            ),
            None => format!(
                "Override '{}' (ttl={}m)",
                label,
                if mode == OverrideMode::Normal {
                    0
                } else {
                    ttl_minutes
                }
            ),
        };
        ctx.record_audit_with_role(
            &ov_actor,
            ov_role,
            meta.peer_ip,
            ov_action,
            &target_srv.name,
            "ok",
            &ov_detail,
        );
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "ok": true,
                "server": target_srv.name,
                "profile": label,
                "ttl_minutes": if mode == OverrideMode::Normal { 0 } else { ttl_minutes },
            }),
        );
    }

    if method != "GET" && method != "HEAD" {
        return HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": "Web UI is strictly read-only (GET/HEAD only)"}),
        );
    }

    // Always serve the SPA shell so browsers can render the login gate cleanly when require_auth is enabled.
    if path == "/" || path == "/index.html" {
        return HttpResponse::html(EMBEDDED_INDEX_HTML);
    }

    // /healthz and /metrics remain scrapeable by default unless web_ui_public_metrics_health is explicitly false.
    if path == "/healthz" || path == "/metrics" {
        if web_auth.require_auth && !web_auth.public_metrics_health && identity.is_none() {
            return HttpResponse::json(
                401,
                "Unauthorized",
                &json!({"error": "Authentication required"}),
            );
        }
        return if path == "/healthz" {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            let (healthy, payload) = guard.liveness_check(now);
            if healthy {
                HttpResponse::json(200, "OK", &payload)
            } else {
                HttpResponse::json(503, "Service Unavailable", &payload)
            }
        } else {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            HttpResponse::text(
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                guard.prometheus_metrics(now),
            )
        };
    }

    // Viewer-tier authentication gate when web_ui_require_auth is enabled.
    if web_auth.require_auth && path.starts_with("/api/") && identity.is_none() {
        return HttpResponse::json(
            401,
            "Unauthorized",
            &json!({"error": "Authentication required"}),
        );
    }

    match path {
        "/api/status" => {
            if let Some(ref settings) = ctx.settings {
                let pending = settings.pending_confirm_view(now);
                if let Ok(mut guard) = ctx.telemetry.write() {
                    guard.pending_confirm = pending;
                }
            }
            ctx.sync_rbac_enterprise_feature_in_telemetry();
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            HttpResponse::json(200, "OK", &guard.status_json(now))
        }
        "/api/events" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            HttpResponse::json(200, "OK", &json!({"events": guard.events}))
        }
        "/api/rack" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            HttpResponse::json(200, "OK", &guard.rack_json())
        }
        "/api/history" => {
            let server_idx = parse_query_param(query, "server")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let minutes = parse_query_param(query, "minutes")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(60)
                .min(1440);
            let since_epoch = parse_query_param(query, "since_epoch")
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0);
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            match guard.history_json_since(server_idx, minutes, since_epoch, now) {
                Some(payload) => HttpResponse::json(200, "OK", &payload),
                None => {
                    HttpResponse::json(404, "Not Found", &json!({"error": "unknown server index"}))
                }
            }
        }
        "/api/summary" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            let current = ctx.current_servers();
            let md = guard.build_scrubbed_summary(&current);
            HttpResponse::json(200, "OK", &json!({"markdown": md}))
        }
        _ if path.starts_with("/api/probe/") => {
            // If authenticated as a Viewer, enforce Operator+ RBAC on hardware probes.
            if let Some(ref id) = identity {
                if !id.role.satisfies(Role::Operator) {
                    ctx.record_audit_with_role(
                        &id.username,
                        Some(id.role.as_str()),
                        meta.peer_ip,
                        "probe.run",
                        path,
                        "denied",
                        "Role 'viewer' lacks required 'operator' privilege",
                    );
                    return HttpResponse::json(
                        403,
                        "Forbidden",
                        &json!({"error": "Forbidden: 'operator' role required"}),
                    );
                }
            }
            let idx_str = path.trim_start_matches("/api/probe/");
            let Ok(idx) = idx_str.parse::<usize>() else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "invalid server index"}),
                );
            };
            execute_probe_for_index(idx, ctx, runner)
        }
        _ => HttpResponse::json(404, "Not Found", &json!({"error": "not found"})),
    }
}

fn handle_client(mut stream: TcpStream, peer_ip: String, ctx: Arc<WebContext>) {
    // Accepted sockets inherit non-blocking mode from the listener on Windows/macOS;
    // switch back to blocking I/O so read/write timeouts apply cleanly across multi-packet bodies.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut buf = vec![0u8; MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES + 4096];
    let mut total = 0usize;
    let mut header_end: Option<usize> = None;
    let mut expected_body_len: usize = 0;
    let mut is_chunked = false;
    let mut sent_continue = false;
    let mut chunked_decoded: Option<Vec<u8>> = None;
    let mut framing_error: Option<HttpResponse> = None;

    loop {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if header_end.is_none() {
                    if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hend = pos + 4;
                        if hend > MAX_HTTP_HEADER_BYTES {
                            framing_error = Some(HttpResponse::json(
                                431,
                                "Request Header Fields Too Large",
                                &json!({"error": "HTTP request headers exceed maximum size"}),
                            ));
                            break;
                        }
                        header_end = Some(hend);
                        let head_str = String::from_utf8_lossy(&buf[..pos]);
                        let mut expects_continue = false;
                        for line in head_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                let key = k.trim();
                                let val = v.trim();
                                if key.eq_ignore_ascii_case("transfer-encoding") {
                                    if val
                                        .split(',')
                                        .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
                                    {
                                        is_chunked = true;
                                    }
                                } else if key.eq_ignore_ascii_case("content-length") {
                                    if let Ok(len) = val.parse::<usize>() {
                                        if len > MAX_HTTP_BODY_BYTES {
                                            framing_error = Some(HttpResponse::json(
                                                413,
                                                "Payload Too Large",
                                                &json!({"error": "HTTP request body exceeds maximum size"}),
                                            ));
                                            break;
                                        }
                                        expected_body_len = len;
                                    }
                                } else if key.eq_ignore_ascii_case("expect")
                                    && val.eq_ignore_ascii_case("100-continue")
                                {
                                    expects_continue = true;
                                }
                            }
                        }
                        if framing_error.is_some() {
                            break;
                        }
                        if is_chunked {
                            // Per RFC 9112 §6.3, Transfer-Encoding overrides Content-Length.
                            expected_body_len = 0;
                        }
                        if expects_continue
                            && !sent_continue
                            && (is_chunked
                                || (expected_body_len > 0 && total < hend + expected_body_len))
                        {
                            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                            let _ = stream.flush();
                            sent_continue = true;
                        }
                    } else if total >= MAX_HTTP_HEADER_BYTES {
                        framing_error = Some(HttpResponse::json(
                            431,
                            "Request Header Fields Too Large",
                            &json!({"error": "HTTP request headers exceed maximum size"}),
                        ));
                        break;
                    }
                }
                if let Some(hend) = header_end {
                    if is_chunked {
                        match decode_chunked_body(&buf[hend..total], MAX_HTTP_BODY_BYTES) {
                            Ok(Some(decoded)) => {
                                chunked_decoded = Some(decoded);
                                break;
                            }
                            Ok(None) => {
                                if total >= buf.len() {
                                    framing_error = Some(HttpResponse::json(
                                        413,
                                        "Payload Too Large",
                                        &json!({"error": "Chunked HTTP request body exceeds maximum size"}),
                                    ));
                                    break;
                                }
                            }
                            Err(ChunkDecodeError::TooLarge) => {
                                framing_error = Some(HttpResponse::json(
                                    413,
                                    "Payload Too Large",
                                    &json!({"error": "Chunked HTTP request body exceeds maximum size"}),
                                ));
                                break;
                            }
                            Err(ChunkDecodeError::Malformed) => {
                                framing_error = Some(HttpResponse::json(
                                    400,
                                    "Bad Request",
                                    &json!({"error": "Malformed chunked HTTP request body"}),
                                ));
                                break;
                            }
                        }
                    } else if total >= hend + expected_body_len || total >= buf.len() {
                        break;
                    }
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    if total == 0 {
        return;
    }

    if let Some(err_resp) = framing_error {
        let bytes = err_resp.to_http_bytes(false);
        let _ = stream.write_all(&bytes);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        return;
    }

    let hend = header_end.unwrap_or(total);
    let head_text = String::from_utf8_lossy(&buf[..hend]);
    let first_line = head_text.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    if is_chunked && chunked_decoded.is_none() {
        let err_resp = HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": "Incomplete chunked HTTP request body"}),
        );
        let bytes = err_resp.to_http_bytes(method == "HEAD");
        let _ = stream.write_all(&bytes);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        return;
    }

    let mut auth_header: Option<String> = None;
    let mut cookie_header: Option<String> = None;
    let mut csrf_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut ingress_path: Option<String> = None;
    let mut all_headers: Vec<(String, String)> = Vec::new();
    for line in head_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            all_headers.push((key.to_string(), val.to_string()));
            if key.eq_ignore_ascii_case("authorization") {
                auth_header = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("cookie") {
                cookie_header = Some(val.to_string());
            } else if key.eq_ignore_ascii_case(CSRF_HEADER_NAME) {
                csrf_header = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("origin") {
                origin_header = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("host") {
                host_header = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("x-ingress-path") {
                ingress_path = Some(val.to_string());
            }
        }
    }

    let body_slice = if let Some(decoded) = chunked_decoded {
        Some(String::from_utf8_lossy(&decoded).into_owned())
    } else if hend < total {
        Some(String::from_utf8_lossy(&buf[hend..total.min(hend + expected_body_len)]).into_owned())
    } else {
        None
    };

    let runner = match &ctx.stop_flag {
        Some(flag) => IpmitoolRunner::with_stop_flag(Arc::clone(flag)),
        None => IpmitoolRunner::default(),
    };
    let resp = route_request_full(
        method,
        target,
        HttpRequestMeta {
            auth_header: auth_header.as_deref(),
            cookie_header: cookie_header.as_deref(),
            csrf_header: csrf_header.as_deref(),
            origin_header: origin_header.as_deref(),
            host_header: host_header.as_deref(),
            ingress_path: ingress_path.as_deref(),
            peer_ip: Some(peer_ip.as_str()),
            extra_headers: &all_headers,
        },
        body_slice.as_deref(),
        &ctx,
        &runner,
    );
    let bytes = resp.to_http_bytes(method == "HEAD");
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

struct WorkerGuard(Arc<AtomicUsize>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Spawn the background Web UI HTTP server thread with bounded concurrency.
pub fn spawn_web_server(
    bind_addr: &str,
    ctx: Arc<WebContext>,
    stop_flag: Arc<AtomicBool>,
) -> Result<(String, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("Failed to bind Web UI on '{bind_addr}': {e}"))?;
    let actual_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind_addr.to_string());
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set Web UI listener non-blocking: {e}"))?;

    let active_workers = Arc::new(AtomicUsize::new(0));
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    let prev = active_workers.fetch_add(1, Ordering::SeqCst);
                    if prev >= MAX_CONCURRENT_HTTP_WORKERS {
                        active_workers.fetch_sub(1, Ordering::SeqCst);
                        let busy = HttpResponse::json(
                            503,
                            "Service Unavailable",
                            &json!({"error": "Web UI worker pool saturated; retry shortly"}),
                        );
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.write_all(&busy.to_http_bytes(false));
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        continue;
                    }
                    let c = Arc::clone(&ctx);
                    let counter = Arc::clone(&active_workers);
                    let peer_ip = peer.ip().to_string();
                    thread::spawn(move || {
                        let _guard = WorkerGuard(counter);
                        handle_client(stream, peer_ip, c);
                    });
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(err) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        log_line(&format!("Web UI accept error: {err}"));
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
        // Gracefully drain any in-flight HTTP worker (e.g. POST /api/wizard/complete flushing
        // its 200 OK JSON response) before shutting down and releasing the bound port.
        let drain_deadline = Instant::now() + Duration::from_secs(1);
        while active_workers.load(Ordering::SeqCst) > 0 && Instant::now() < drain_deadline {
            thread::sleep(Duration::from_millis(10));
        }
    });

    Ok((actual_addr, handle))
}

/// Build realistic RFC 5737 simulated servers + 6h history for `--demo-ui` preview/development mode.
pub fn build_demo_fixture() -> (ControllerConfig, Vec<ServerConfig>, TelemetryState) {
    let env_ui_profile = std::env::var("UI_PROFILE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .and_then(|v| UiProfile::parse(&v).ok());
    let ctrl = ControllerConfig {
        loop_interval_seconds: 5,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        debug_log_path: None,
        debug_log_max_mb: 10,
        debug_log_max_files: 3,
        debug_log_mode: DebugLogMode::All,
        audit_log_path: None,
        audit_log_max_mb: 10,
        ui_profile: env_ui_profile.unwrap_or(UiProfile::Standard),
        ui_profile_from_env: env_ui_profile.is_some(),
        web_ui_enabled: true,
        web_ui_bind: "127.0.0.1:8080".to_string(),
        web_ui_control_token: None,
        web_ui_require_auth: false,
        web_ui_public_metrics_health: true,
        forward_auth: None,
        override_ttl_minutes: 120,
        config_watch_seconds: 0,
        mqtt: None,
        ha: HaConfig::default(),
        syslog: None,
        webhooks: Vec::new(),
        thermal_groups: ThermalGroupsConfig {
            neighbor_emergency_boost_pct: 50,
            groups: BTreeMap::new(),
        },
        electricity_cost_per_kwh: None,
        configured_racks: vec!["Rack-A".to_string(), "Rack-B".to_string()],
        configured_thermal_groups: Vec::new(),
    };

    let servers = vec![
        ServerConfig {
            name: "compute-1u-01".to_string(),
            idrac_host: "192.0.2.10".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            emergency_threshold_c: 74,
            force_static_mode: true,
            shutdown_fan_pct: Some(25),
            max_fan_rpm_guard: Some(9000),
            max_step_down_bands: Some(1),
            predictive_lead_seconds: 30,
            inlet_temp_boost_threshold_c: Some(30),
            poll_power_watts: true,
            poll_chassis_health: true,
            poll_sel_events: true,
            rack: Some("Rack-A".to_string()),
            u_position: Some(10),
            u_height: Some(1),
            tags: vec!["compute".to_string(), "prod".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 10,
                },
                FanBand {
                    temp_gte_c: 54,
                    fan_pct: 14,
                },
                FanBand {
                    temp_gte_c: 60,
                    fan_pct: 20,
                },
                FanBand {
                    temp_gte_c: 66,
                    fan_pct: 28,
                },
                FanBand {
                    temp_gte_c: 72,
                    fan_pct: 40,
                },
            ],
            ..ServerConfig::default()
        },
        ServerConfig {
            name: "storage-2u-nvme".to_string(),
            idrac_host: "192.0.2.11".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            reassert_static_every_loops: 1,
            pre_static_raw_commands: vec![vec![
                "0x30".into(),
                "0xce".into(),
                "0x00".into(),
                "0x16".into(),
                "0x05".into(),
                "0x00".into(),
                "0x00".into(),
                "0x00".into(),
            ]],
            force_static_mode: true,
            shutdown_fan_pct: Some(30),
            max_fan_rpm_guard: Some(11500),
            max_step_down_bands: Some(1),
            predictive_lead_seconds: 30,
            inlet_temp_boost_threshold_c: Some(30),
            poll_power_watts: true,
            poll_chassis_health: true,
            poll_sel_events: true,
            rack: Some("Rack-A".to_string()),
            u_position: Some(6),
            u_height: Some(2),
            tags: vec!["storage".to_string(), "nvme".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 25,
                },
                FanBand {
                    temp_gte_c: 52,
                    fan_pct: 32,
                },
                FanBand {
                    temp_gte_c: 58,
                    fan_pct: 42,
                },
                FanBand {
                    temp_gte_c: 64,
                    fan_pct: 55,
                },
                FanBand {
                    temp_gte_c: 69,
                    fan_pct: 70,
                },
            ],
            ..ServerConfig::default()
        },
        ServerConfig {
            name: "compute-14g-idrac9".to_string(),
            monitor_only: true,
            idrac_host: "192.0.2.12".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            emergency_threshold_c: 76,
            poll_power_watts: true,
            poll_chassis_health: true,
            poll_sel_events: true,
            rack: Some("Rack-A".to_string()),
            u_position: Some(3),
            u_height: Some(2),
            tags: vec!["compute".to_string(), "idrac9".to_string()],
            ..ServerConfig::default()
        },
        ServerConfig {
            name: "remote-standby-01".to_string(),
            idrac_host: "198.51.100.20".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            max_fan_rpm_guard: Some(9000),
            command_timeout_seconds: Some(45),
            control_strategy: ControlStrategy::Curve,
            rack: Some("Rack-B".to_string()),
            u_position: Some(4),
            u_height: Some(2),
            tags: vec!["standby".to_string(), "dr".to_string()],
            fan_curve: vec![
                FanBand {
                    temp_gte_c: 0,
                    fan_pct: 10,
                },
                FanBand {
                    temp_gte_c: 52,
                    fan_pct: 15,
                },
                FanBand {
                    temp_gte_c: 60,
                    fan_pct: 24,
                },
            ],
            ..ServerConfig::default()
        },
    ];

    let now = now_epoch_seconds();
    let mut state = TelemetryState::new(&ctrl, &servers, now - 7_420.0, true);

    // Seed 6 hours of realistic history (every 3 minutes = 120 points)
    for step in (1..=120).rev() {
        let ep = now - (step as f64) * 180.0;
        let phase = (120 - step) as f64 * 0.14;
        let ts = ZonedDateTime::now()
            .checked_sub(SignedDuration::from_secs(step * 180))
            .map(|dt| dt.strftime("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();

        // compute-1u-01
        let c1_temp = (54.0 + phase.sin() * 6.5).round() as i32;
        let (c1_band, c1_pct) = if c1_temp >= 60 {
            (2, 20)
        } else if c1_temp >= 54 {
            (1, 14)
        } else {
            (0, 10)
        };
        state.servers[0].push_history(HistoryPoint {
            ts: ts.clone(),
            epoch: ep,
            mode: "static".into(),
            reason: "hold band".into(),
            cpu_temp_c: Some(c1_temp),
            cpu_temps_c: BTreeMap::from([
                ("CPU1".to_string(), c1_temp),
                ("CPU2".to_string(), c1_temp - 3),
            ]),
            inlet_temp_c: Some(22 + (phase.cos() > 0.3) as i32),
            exhaust_temp_c: Some(31 + (c1_temp - 50).max(0) / 3),
            fan_pct: Some(c1_pct),
            band_index: Some(c1_band),
            max_fan_rpm: Some(2600 + u32::from(c1_pct) * 110),
            power_watts: Some(118 + u32::from(c1_pct) * 2),
            zone_fan_pct: BTreeMap::new(),
            zone_temp_c: BTreeMap::new(),
            external_temps_c: BTreeMap::new(),
        });

        // storage-2u-nvme
        let c2_temp = (60.0 + (phase * 0.8 + 1.0).sin() * 5.0).round() as i32;
        let (c2_band, c2_pct) = if c2_temp >= 64 {
            (3, 55)
        } else if c2_temp >= 58 {
            (2, 42)
        } else {
            (1, 32)
        };
        let c2_nvme_temp = (41.0 + (phase * 0.6 + 0.5).cos() * 4.0).round() as i32;
        let c2_drive_zone_pct = if c2_nvme_temp >= 44 { 50 } else { 36 };
        state.servers[1].push_history(HistoryPoint {
            ts: ts.clone(),
            epoch: ep,
            mode: "static".into(),
            reason: "hold band".into(),
            cpu_temp_c: Some(c2_temp),
            cpu_temps_c: BTreeMap::from([
                ("CPU1".to_string(), c2_temp),
                ("CPU2".to_string(), c2_temp - 5),
            ]),
            inlet_temp_c: Some(24),
            exhaust_temp_c: Some(36 + (c2_temp - 56).max(0) / 2),
            fan_pct: Some(c2_pct),
            band_index: Some(c2_band),
            max_fan_rpm: Some(3200 + u32::from(c2_pct) * 95),
            power_watts: Some(176 + u32::from(c2_pct)),
            zone_fan_pct: BTreeMap::from([
                ("CPU".to_string(), c2_pct),
                ("Drive Bays".to_string(), c2_drive_zone_pct),
            ]),
            zone_temp_c: BTreeMap::from([
                ("CPU".to_string(), c2_temp),
                ("Drive Bays".to_string(), c2_nvme_temp),
            ]),
            external_temps_c: BTreeMap::from([("nvme-max".to_string(), c2_nvme_temp)]),
        });

        // compute-14g-idrac9 (iDRAC9 >= 3.34 read-only monitor mode)
        let c4_temp = (50.0 + (phase * 0.65 + 2.1).sin() * 4.0).round() as i32;
        state.servers[2].push_history(HistoryPoint {
            ts: ts.clone(),
            epoch: ep,
            mode: "monitor-only".into(),
            reason: "monitor-only".into(),
            cpu_temp_c: Some(c4_temp),
            cpu_temps_c: BTreeMap::from([
                ("CPU1".to_string(), c4_temp),
                ("CPU2".to_string(), c4_temp - 2),
            ]),
            inlet_temp_c: Some(22),
            exhaust_temp_c: Some(33 + (c4_temp - 46).max(0) / 3),
            fan_pct: None,
            band_index: None,
            max_fan_rpm: Some(5800 + ((c4_temp - 45).max(0) as u32) * 140),
            power_watts: Some(154),
            zone_fan_pct: BTreeMap::new(),
            zone_temp_c: BTreeMap::new(),
            external_temps_c: BTreeMap::new(),
        });

        // remote-standby-01
        state.servers[3].push_history(HistoryPoint {
            ts,
            epoch: ep,
            mode: "skip".into(),
            reason: "host-powered-off".into(),
            cpu_temp_c: None,
            cpu_temps_c: BTreeMap::new(),
            inlet_temp_c: Some(21),
            exhaust_temp_c: Some(23),
            fan_pct: None,
            band_index: None,
            max_fan_rpm: Some(1920),
            power_watts: None,
            zone_fan_pct: BTreeMap::new(),
            zone_temp_c: BTreeMap::new(),
            external_temps_c: BTreeMap::new(),
        });
    }

    tick_demo_state(&mut state, 0);
    for srv in &servers {
        state.refresh_curve_advice(srv);
    }
    (ctrl, servers, state)
}

/// Build a pre-seeded in-memory audit logger with sanitized RFC 5737 demo entries for `--demo-ui`.
pub fn build_demo_audit_logger() -> Arc<AuditLogger> {
    let logger = Arc::new(AuditLogger::in_memory());
    let samples = [
        (
            "admin",
            "192.0.2.50",
            "auth.login",
            "session",
            "ok",
            "Admin sign-in succeeded (demo fixture)",
        ),
        (
            "admin",
            "192.0.2.50",
            "settings.server_save",
            "compute-1u-01",
            "ok",
            "Saved server 'compute-1u-01' (commit-confirmed 120s)",
        ),
        (
            "admin",
            "192.0.2.50",
            "settings.confirm",
            "20261226-190000-0001-a1b2",
            "ok",
            "Confirmed pending config change: Updated server 'compute-1u-01'",
        ),
    ];
    for (actor, ip, action, target, result, detail) in samples {
        logger.record_entry(AuditEntry {
            ts: crate::controller::timestamp_rfc3339_now(),
            actor: actor.to_string(),
            role: Some("admin".to_string()),
            client_ip: ip.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            result: result.to_string(),
            detail: detail.to_string(),
        });
    }
    logger
}

pub fn tick_demo_state(state: &mut TelemetryState, tick: u64) {
    let _ = tick_demo_state_with_overrides(state, tick, None);
}

/// Advance the simulated demo fleet by one tick, optionally applying live [`OverrideStore`]
/// profiles (from HA MQTT `select` or Web UI) and returning each server's snapshot for MQTT.
pub fn tick_demo_state_with_overrides(
    state: &mut TelemetryState,
    tick: u64,
    overrides: Option<&OverrideStore>,
) -> Vec<(String, HostTickSnapshot)> {
    let now = now_epoch_seconds();
    let phase = (tick as f64) * 0.35;
    let mut snapshots = Vec::with_capacity(4);

    // Server 0: compute-1u-01 (6 dual-rotor 1U fans)
    let c1_temp = (56.0 + phase.sin() * 5.0).round() as i32;
    let (c1_band, mut c1_pct, c1_floor) = if c1_temp >= 60 {
        (2, 20, 60)
    } else if c1_temp >= 54 {
        (1, 14, 54)
    } else {
        (0, 10, 0)
    };
    let mut c1_mode = "static".to_string();
    let mut c1_reason = if tick == 0 {
        "startup-init".to_string()
    } else if tick % 6 == 3 {
        "band up".to_string()
    } else {
        "hold band".to_string()
    };
    let mut c1_active_override = None;
    let mut c1_override_rem = None;
    if let Some(ov) = overrides.and_then(|s| s.get_active("compute-1u-01", now)) {
        let (adj_pct, use_dyn) = apply_override_to_fan_pct(ov.mode, c1_pct, 10, 38);
        c1_pct = adj_pct;
        if use_dyn {
            c1_mode = "dell-dynamic".to_string();
            c1_reason = "override:Dell Auto".to_string();
        } else {
            c1_reason = format!("override:{}", ov.mode.as_label());
        }
        c1_active_override = Some(ov.mode.as_label());
        c1_override_rem = Some(ov.remaining_seconds(now));
    }
    let c1_base_rpm = if c1_mode == "dell-dynamic" {
        7680
    } else {
        2600 + u32::from(c1_pct) * 108
    };
    let c1_fans = vec![
        FanReading::ok("Fan1A", c1_base_rpm),
        FanReading::ok("Fan1B", c1_base_rpm + 120),
        FanReading::ok("Fan2A", c1_base_rpm - 60),
        FanReading::ok("Fan2B", c1_base_rpm + 60),
        FanReading::ok("Fan3A", c1_base_rpm + 120),
        FanReading::ok("Fan3B", c1_base_rpm),
    ];
    let c1_snap = HostTickSnapshot {
        mode: c1_mode,
        reason: c1_reason,
        cpu_temp_c: Some(c1_temp),
        cpu_temps: vec![c1_temp, c1_temp - 3],
        cpu_temps_c: BTreeMap::from([
            ("CPU1".to_string(), c1_temp),
            ("CPU2".to_string(), c1_temp - 3),
        ]),
        inlet_temp_c: Some(23),
        exhaust_temp_c: Some(32),
        fan_pct: c1_pct,
        band_index: c1_band,
        band_floor_c: c1_floor,
        max_fan_rpm: c1_fans.iter().map(|f| f.rpm).max(),
        power_watts: Some(122 + u32::from(c1_pct) * 2),
        fans: c1_fans,
        last_change_epoch: now - 75.0,
        loops_since_reassert: (tick % 10) as u32,
        effective_hysteresis_c: 2,
        effective_dwell_seconds: 180,
        temp_slope_c_per_min: 0.4,
        active_override: c1_active_override,
        override_remaining_seconds: c1_override_rem,
        chassis_health: Some(ChassisHealthSnapshot {
            psus: vec![
                PsuReading {
                    name: "PS1 Status".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    present: true,
                    watts: Some(64),
                    detail: Some("Presence detected".to_string()),
                },
                PsuReading {
                    name: "PS2 Status".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    present: true,
                    watts: Some(58),
                    detail: Some("Presence detected".to_string()),
                },
            ],
            psu_redundancy: Some(PsuRedundancy {
                status: "full".to_string(),
                ok: true,
                ok_count: 2,
                total_count: 2,
                detail: Some("Fully Redundant".to_string()),
            }),
            psu_healthy: Some(true),
            bmc_firmware: Some("iDRAC 2.86.86".to_string()),
            bios_version: Some("2.19.0".to_string()),
            recent_sel_alerts: Vec::new(),
            sel_critical_total: 0,
            last_polled_epoch: now,
        }),
        ..HostTickSnapshot::default()
    };
    state.record_tick("compute-1u-01", c1_snap.clone(), now);
    snapshots.push(("compute-1u-01".to_string(), c1_snap));

    // Server 1: storage-2u-nvme (6 2U fans, occasional RPM-guard demonstration)
    let c2_temp = (62.0 + (phase + 0.8).cos() * 3.5).round() as i32;
    let (c2_band, mut c2_pct, c2_floor) = if c2_temp >= 64 {
        (3, 55, 64)
    } else {
        (2, 42, 58)
    };
    let guard_spike = tick == 0 || tick % 12 == 5;
    let mut c2_mode = "static".to_string();
    let mut c2_reason = if guard_spike {
        "hold band-rpm-guard-reassert".to_string()
    } else {
        "hold band-reassert".to_string()
    };
    let mut c2_active_override = None;
    let mut c2_override_rem = None;
    if let Some(ov) = overrides.and_then(|s| s.get_active("storage-2u-nvme", now)) {
        let (adj_pct, use_dyn) = apply_override_to_fan_pct(ov.mode, c2_pct, 25, 70);
        c2_pct = adj_pct;
        if use_dyn {
            c2_mode = "dell-dynamic".to_string();
            c2_reason = "override:Dell Auto".to_string();
        } else {
            c2_reason = format!("override:{}", ov.mode.as_label());
        }
        c2_active_override = Some(ov.mode.as_label());
        c2_override_rem = Some(ov.remaining_seconds(now));
    }
    let c2_base_rpm = if c2_mode == "dell-dynamic" {
        11280
    } else if guard_spike && c2_active_override.is_none() {
        11880
    } else {
        3200 + u32::from(c2_pct) * 105
    };
    let c2_fans = vec![
        FanReading::ok("Fan1", c2_base_rpm),
        FanReading::ok("Fan2", c2_base_rpm + 120),
        FanReading::ok("Fan3", c2_base_rpm - 120),
        FanReading::ok("Fan4", c2_base_rpm),
        FanReading::ok("Fan5", c2_base_rpm + 60),
        FanReading::ok("Fan6", c2_base_rpm - 60),
    ];
    let c2_nvme_temp = (42.0 + (phase * 0.6 + 0.5).cos() * 3.0).round() as i32;
    let c2_drive_zone_pct = if c2_nvme_temp >= 44 { 50 } else { 36 };
    let c2_snap = HostTickSnapshot {
        mode: c2_mode,
        reason: c2_reason,
        cpu_temp_c: Some(c2_temp),
        cpu_temps: vec![c2_temp, c2_temp - 5],
        cpu_temps_c: BTreeMap::from([
            ("CPU1".to_string(), c2_temp),
            ("CPU2".to_string(), c2_temp - 5),
        ]),
        inlet_temp_c: Some(24),
        exhaust_temp_c: Some(37),
        fan_pct: c2_pct,
        band_index: c2_band,
        band_floor_c: c2_floor,
        max_fan_rpm: c2_fans.iter().map(|f| f.rpm).max(),
        power_watts: Some(184 + u32::from(c2_pct)),
        fans: c2_fans,
        last_change_epoch: now - 240.0,
        adaptive_damping_level: 1,
        effective_hysteresis_c: 3,
        effective_dwell_seconds: 360,
        reversals_1h: 3,
        tuning_suggestion: Some(
            "Oscillating between Band 1 (52C->32%) and Band 2 (58C->42%): try \"hysteresis_down_c\": 3, \"min_step_hold_seconds\": 360, or insert intermediate band {\"temp_gte_c\": 55, \"fan_pct\": 37}".into(),
        ),
        temp_slope_c_per_min: 1.2,
        external_sensors: vec![ExternalSensorStatus {
            name: "nvme-max".to_string(),
            temp_c: Some(c2_nvme_temp),
            stale: false,
            required_fan_pct: c2_drive_zone_pct,
            emergency: false,
        }],
        zones: vec![
            ZoneStatusDto {
                fan_id: 0,
                name: "CPU".to_string(),
                independent: true,
                fan_pct: c2_pct,
                temp_c: Some(c2_temp),
                stale: false,
                reason: "zone-hold".to_string(),
                fans: vec!["Fan1".into(), "Fan2".into(), "Fan3".into()],
                fan_curve: vec![
                    FanBandDto { temp_gte_c: 0, fan_pct: 25 },
                    FanBandDto { temp_gte_c: 52, fan_pct: 32 },
                    FanBandDto { temp_gte_c: 58, fan_pct: 42 },
                    FanBandDto { temp_gte_c: 64, fan_pct: 55 },
                    FanBandDto { temp_gte_c: 70, fan_pct: 70 },
                ],
                curve_interpolation: Some("step".to_string()),
                emergency_threshold_c: Some(72),
            },
            ZoneStatusDto {
                fan_id: 1,
                name: "Drive Bays".to_string(),
                independent: true,
                fan_pct: c2_drive_zone_pct,
                temp_c: Some(c2_nvme_temp),
                stale: false,
                reason: "zone-hold".to_string(),
                fans: vec!["Fan4".into(), "Fan5".into(), "Fan6".into()],
                fan_curve: vec![
                    FanBandDto { temp_gte_c: 0, fan_pct: 36 },
                    FanBandDto { temp_gte_c: 44, fan_pct: 50 },
                    FanBandDto { temp_gte_c: 52, fan_pct: 75 },
                ],
                curve_interpolation: Some("step".to_string()),
                emergency_threshold_c: Some(60),
            },
        ],
        active_override: c2_active_override,
        override_remaining_seconds: c2_override_rem,
        chassis_health: Some(ChassisHealthSnapshot {
            psus: vec![
                PsuReading {
                    name: "PS1 Status".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    present: true,
                    watts: Some(112),
                    detail: Some("Presence detected".to_string()),
                },
                PsuReading {
                    name: "PS2 Status".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    present: true,
                    watts: Some(114),
                    detail: Some("Presence detected".to_string()),
                },
            ],
            psu_redundancy: Some(PsuRedundancy {
                status: "full".to_string(),
                ok: true,
                ok_count: 2,
                total_count: 2,
                detail: Some("Fully Redundant".to_string()),
            }),
            psu_healthy: Some(true),
            bmc_firmware: Some("iDRAC 2.86.86".to_string()),
            bios_version: Some("2.19.0".to_string()),
            recent_sel_alerts: Vec::new(),
            sel_critical_total: 0,
            last_polled_epoch: now,
        }),
        ..HostTickSnapshot::default()
    };
    state.record_tick("storage-2u-nvme", c2_snap.clone(), now);
    snapshots.push(("storage-2u-nvme".to_string(), c2_snap));

    // Server 2: compute-14g-idrac9 (14G PowerEdge R740 on iDRAC9 7.00 in monitor-only mode)
    let c4_temp = (51.0 + (phase * 0.7 + 1.5).sin() * 3.0).round() as i32;
    let c4_base_rpm = 5900 + ((c4_temp - 46).max(0) as u32) * 120;
    let c4_fans = vec![
        FanReading::ok("Fan1", c4_base_rpm),
        FanReading::ok("Fan2", c4_base_rpm + 120),
        FanReading::ok("Fan3", c4_base_rpm - 60),
        FanReading::ok("Fan4", c4_base_rpm),
        FanReading::ok("Fan5", c4_base_rpm + 60),
        FanReading::ok("Fan6", c4_base_rpm - 60),
    ];
    let c4_snap = HostTickSnapshot {
        mode: "monitor-only".into(),
        reason: "monitor-only".into(),
        cpu_temp_c: Some(c4_temp),
        cpu_temps: vec![c4_temp, c4_temp - 2],
        cpu_temps_c: BTreeMap::from([
            ("CPU1".to_string(), c4_temp),
            ("CPU2".to_string(), c4_temp - 2),
        ]),
        inlet_temp_c: Some(22),
        exhaust_temp_c: Some(34),
        max_fan_rpm: c4_fans.iter().map(|f| f.rpm).max(),
        power_watts: Some(156),
        fans: c4_fans,
        effective_hysteresis_c: 2,
        effective_dwell_seconds: 180,
        temp_slope_c_per_min: 0.2,
        chassis_health: Some(ChassisHealthSnapshot {
            psus: vec![
                PsuReading {
                    name: "PSU1".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    present: true,
                    watts: Some(78),
                    detail: Some("State=Enabled, Health=OK".to_string()),
                },
                PsuReading {
                    name: "PSU2".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    present: true,
                    watts: Some(78),
                    detail: Some("State=Enabled, Health=OK".to_string()),
                },
            ],
            psu_redundancy: Some(PsuRedundancy {
                status: "full".to_string(),
                ok: true,
                ok_count: 2,
                total_count: 2,
                detail: Some("Failover (OK)".to_string()),
            }),
            psu_healthy: Some(true),
            bmc_firmware: Some("iDRAC 7.00.00.171".to_string()),
            bios_version: Some("2.21.2".to_string()),
            recent_sel_alerts: Vec::new(),
            sel_critical_total: 0,
            last_polled_epoch: now,
        }),
        ..HostTickSnapshot::default()
    };
    state.record_tick("compute-14g-idrac9", c4_snap.clone(), now);
    snapshots.push(("compute-14g-idrac9".to_string(), c4_snap));

    // Server 3: remote-standby-01 (host powered off, iDRAC reachable)
    let c3_fans = vec![FanReading::ok("Fan1", 1920), FanReading::ok("Fan2", 1920)];
    let c3_snap = HostTickSnapshot {
        mode: "skip".into(),
        reason: "host-powered-off".into(),
        idrac_reachable: Some(true),
        chassis_power: Some("off".into()),
        inlet_temp_c: Some(21),
        exhaust_temp_c: Some(23),
        fan_pct: 10,
        max_fan_rpm: Some(1920),
        fans: c3_fans,
        effective_hysteresis_c: 2,
        effective_dwell_seconds: 180,
        ..HostTickSnapshot::default()
    };
    state.record_tick("remote-standby-01", c3_snap.clone(), now);
    snapshots.push(("remote-standby-01".to_string(), c3_snap));

    snapshots
}
