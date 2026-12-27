//! Alert webhook dispatcher supporting LAN HTTP (`std::net::TcpStream`) and HTTPS (`curl --config -`
//! with secrets passed strictly via stdin, never argv).
//!
//! Supported formats: `generic`, `ntfy`, `gotify`, `discord`, `pushover`, `slack`, `telegram`,
//! `apprise`, `pagerduty` (Events API v2 trigger+resolve), `opsgenie` (Alert API v2 create+close),
//! and `alertmanager` (Alertmanager v2 trigger+resolve).
//!
//! Design invariants:
//! - 100% safe Rust (no extra crate bloat).
//! - Non-blocking `try_send` from IPMI / HA threads so webhook latency never delays fan control.
//! - Per-`(webhook, server, event_key)` cooldown deduplication to prevent notification storms.
//! - Strictly credential-free payloads: never includes iDRAC IPs, usernames, or passwords.

use crate::config::{WebhookConfig, WebhookFormat};
use crate::controller::{log_line, timestamp_rfc3339_now};
use crate::ha::parse_url;
use crate::syslog::SyslogSender;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const WEBHOOK_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Clone)]
pub struct AlertEvent {
    pub event_key: String,
    pub level: String, // "info" | "warn" | "crit"
    pub server: String,
    pub title: String,
    pub message: String,
    /// When `true`, bypasses cooldown (used for recovery notices so resolved alerts always deliver).
    pub bypass_cooldown: bool,
}

#[derive(Clone)]
pub struct WebhookDispatcher {
    tx: SyncSender<AlertEvent>,
    targets: Arc<RwLock<Vec<WebhookConfig>>>,
    syslog: Arc<RwLock<Option<SyslogSender>>>,
}

impl WebhookDispatcher {
    pub fn send(&self, event: AlertEvent) {
        if let Ok(guard) = self.syslog.read() {
            if let Some(ref sl) = *guard {
                sl.send_alert(&event);
            }
        }
        let _ = self.tx.try_send(event);
    }

    /// Attach or replace the optional RFC 5424 Syslog forwarder so alerts also stream to Syslog
    /// even when zero HTTP webhooks are enabled.
    pub fn set_syslog(&self, syslog: Option<SyslogSender>) {
        if let Ok(mut guard) = self.syslog.write() {
            *guard = syslog;
        }
    }

    /// Atomically replace active webhook targets during a zero-downtime config hot-reload.
    pub fn update_targets(&self, webhooks: Vec<WebhookConfig>) {
        let active: Vec<WebhookConfig> = webhooks.into_iter().filter(|w| w.enabled).collect();
        if let Ok(mut guard) = self.targets.write() {
            *guard = active;
        }
    }
}

/// Normalize recovery event keys so paired trigger/resolve events share a stable incident key
/// (e.g. `ha-failback` resolves `ha-failover`).
pub fn canonical_incident_key(event_key: &str) -> &str {
    match event_key.trim() {
        "ha-failback" => "ha-failover",
        other => other,
    }
}

/// Stable incident deduplication key / alias used by PagerDuty (`dedup_key`) and Opsgenie (`alias`).
pub fn incident_dedup_key(event: &AlertEvent) -> String {
    format!(
        "dmfc:{}:{}",
        event.server.trim(),
        canonical_incident_key(&event.event_key)
    )
}

/// True when `event` represents a recovery that should resolve/close an open incident.
pub fn is_resolve_event(event: &AlertEvent) -> bool {
    event.event_key != "webhook-test" && alert_level_rank(&event.level) == 0
}

fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pascal_case_alertname(event_key: &str) -> String {
    let mut out = String::from("Dmfc");
    for part in event_key.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for rest in chars {
                out.push(rest.to_ascii_lowercase());
            }
        }
    }
    if out == "Dmfc" {
        out.push_str("Alert");
    }
    out
}

/// Resolve the effective HTTP POST target URL for a webhook event.
/// For Opsgenie recovery events, appends `/<encoded-alias>/close?identifierType=alias`.
pub fn resolve_webhook_target_url(cfg: &WebhookConfig, event: &AlertEvent) -> String {
    if cfg.format == WebhookFormat::Opsgenie && is_resolve_event(event) {
        let base = cfg.url.trim().trim_end_matches('/');
        let encoded_alias = percent_encode_path_segment(&incident_dedup_key(event));
        return format!("{base}/{encoded_alias}/close?identifierType=alias");
    }
    cfg.url.clone()
}

/// Format the HTTP POST `(content_type, extra_headers, body)` for a configured webhook format.
pub fn build_webhook_payload(
    cfg: &WebhookConfig,
    event: &AlertEvent,
) -> (&'static str, Vec<(String, String)>, String) {
    match cfg.format {
        WebhookFormat::Generic => {
            let body = json!({
                "source": "dell-multi-fan-controller",
                "version": env!("CARGO_PKG_VERSION"),
                "event": event.event_key,
                "level": event.level,
                "server": event.server,
                "title": event.title,
                "message": event.message,
            })
            .to_string();
            ("application/json", Vec::new(), body)
        }
        WebhookFormat::Ntfy => {
            let priority = match event.level.as_str() {
                "crit" => "5",
                "warn" => "4",
                _ => "3",
            };
            let tags = match event.level.as_str() {
                "crit" => "rotating_light,thermometer",
                "warn" => "warning,fan",
                _ => "white_check_mark",
            };
            let headers = vec![
                ("Title".to_string(), sanitize_header_val(&event.title)),
                ("Priority".to_string(), priority.to_string()),
                ("Tags".to_string(), tags.to_string()),
            ];
            ("text/plain; charset=utf-8", headers, event.message.clone())
        }
        WebhookFormat::Gotify => {
            let priority = match event.level.as_str() {
                "crit" => 8,
                "warn" => 5,
                _ => 2,
            };
            let body = json!({
                "title": event.title,
                "message": event.message,
                "priority": priority,
            })
            .to_string();
            ("application/json", Vec::new(), body)
        }
        WebhookFormat::Discord => {
            let color: u32 = match event.level.as_str() {
                "crit" => 0xE11D48,
                "warn" => 0xF59E0B,
                _ => 0x10B981,
            };
            let body = json!({
                "username": "dell-multi-fan-controller",
                "embeds": [{
                    "title": event.title,
                    "description": event.message,
                    "color": color,
                    "fields": [
                        {"name": "Server", "value": event.server, "inline": true},
                        {"name": "Event", "value": event.event_key, "inline": true},
                        {"name": "Level", "value": event.level.to_ascii_uppercase(), "inline": true},
                    ],
                    "footer": {"text": format!("dell-multi-fan-controller v{}", env!("CARGO_PKG_VERSION"))}
                }]
            })
            .to_string();
            ("application/json", Vec::new(), body)
        }
        WebhookFormat::Slack => {
            let icon = match event.level.as_str() {
                "crit" => ":rotating_light:",
                "warn" => ":warning:",
                _ => ":white_check_mark:",
            };
            let body = json!({
                "text": format!("{icon} *{}* (`{}`)\n{}", event.title, event.server, event.message),
            })
            .to_string();
            ("application/json", Vec::new(), body)
        }
        WebhookFormat::Pushover => {
            let priority = match event.level.as_str() {
                "crit" => 1,
                "warn" => 0,
                _ => -1,
            };
            let mut obj = serde_json::Map::new();
            if let Some(ref tok) = cfg.token {
                obj.insert("token".into(), json!(tok.expose()));
            }
            if let Some(ref user) = cfg.user_key {
                obj.insert("user".into(), json!(user.expose()));
            }
            obj.insert("title".into(), json!(event.title));
            obj.insert("message".into(), json!(event.message));
            obj.insert("priority".into(), json!(priority));
            (
                "application/json",
                Vec::new(),
                serde_json::Value::Object(obj).to_string(),
            )
        }
        WebhookFormat::Telegram => {
            let icon = match event.level.as_str() {
                "crit" => "[CRIT]",
                "warn" => "[WARN]",
                _ => "[INFO]",
            };
            let body = json!({
                "chat_id": cfg.chat_id.as_deref().unwrap_or_default(),
                "text": format!("{icon} {}\n{}\nServer: {}", event.title, event.message, event.server),
            })
            .to_string();
            ("application/json", Vec::new(), body)
        }
        WebhookFormat::Apprise => {
            let msg_type = match event.level.as_str() {
                "crit" => "failure",
                "warn" => "warning",
                _ => "success",
            };
            let body = json!({
                "title": event.title,
                "body": format!("[{}] {}", event.server, event.message),
                "type": msg_type,
            })
            .to_string();
            ("application/json", Vec::new(), body)
        }
        WebhookFormat::PagerDuty => {
            let resolve = is_resolve_event(event);
            let dedup_key = incident_dedup_key(event);
            let severity = match event.level.trim().to_ascii_lowercase().as_str() {
                "crit" | "critical" => "critical",
                "warn" | "warning" => "warning",
                _ => "info",
            };
            let mut root = serde_json::Map::new();
            if let Some(ref tok) = cfg.token {
                root.insert("routing_key".into(), json!(tok.expose()));
            }
            root.insert("dedup_key".into(), json!(dedup_key));
            root.insert(
                "event_action".into(),
                json!(if resolve { "resolve" } else { "trigger" }),
            );
            root.insert(
                "payload".into(),
                json!({
                    "summary": event.title,
                    "source": event.server,
                    "severity": severity,
                    "component": "dell-multi-fan-controller",
                    "custom_details": {
                        "event": event.event_key,
                        "message": event.message,
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            );
            (
                "application/json",
                Vec::new(),
                serde_json::Value::Object(root).to_string(),
            )
        }
        WebhookFormat::Opsgenie => {
            let resolve = is_resolve_event(event);
            let alias = incident_dedup_key(event);
            let body = if resolve {
                json!({
                    "source": "dell-multi-fan-controller",
                    "note": event.message,
                })
                .to_string()
            } else {
                let priority = match event.level.trim().to_ascii_lowercase().as_str() {
                    "crit" | "critical" => "P1",
                    "warn" | "warning" => "P3",
                    _ => "P5",
                };
                json!({
                    "message": event.title,
                    "alias": alias,
                    "description": event.message,
                    "source": "dell-multi-fan-controller",
                    "entity": event.server,
                    "priority": priority,
                    "tags": ["dell-multi-fan-controller", canonical_incident_key(&event.event_key)],
                })
                .to_string()
            };
            ("application/json", Vec::new(), body)
        }
        WebhookFormat::Alertmanager => {
            let resolve = is_resolve_event(event);
            let canonical_key = canonical_incident_key(&event.event_key);
            let severity = match event.level.trim().to_ascii_lowercase().as_str() {
                "crit" | "critical" => "critical",
                "warn" | "warning" => "warning",
                _ => "info",
            };
            let ts = timestamp_rfc3339_now();
            let mut alert = serde_json::Map::new();
            alert.insert(
                "labels".into(),
                json!({
                    "alertname": pascal_case_alertname(canonical_key),
                    "severity": severity,
                    "instance": event.server,
                    "server": event.server,
                    "event": canonical_key,
                    "service": "dell-multi-fan-controller",
                }),
            );
            alert.insert(
                "annotations".into(),
                json!({
                    "summary": event.title,
                    "description": event.message,
                }),
            );
            alert.insert("startsAt".into(), json!(ts));
            if resolve {
                alert.insert("endsAt".into(), json!(ts));
            }
            (
                "application/json",
                Vec::new(),
                serde_json::Value::Array(vec![serde_json::Value::Object(alert)]).to_string(),
            )
        }
    }
}

fn sanitize_header_val(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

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

fn webhook_auth_header(cfg: &WebhookConfig) -> Option<(String, String)> {
    // Pushover and PagerDuty embed their token/routing_key inside the JSON body unless an explicit
    // custom `auth_header` override was configured.
    if matches!(
        cfg.format,
        WebhookFormat::Pushover | WebhookFormat::PagerDuty
    ) && cfg.auth_header.is_none()
    {
        return None;
    }
    let token = cfg.token.as_ref()?;
    let header_name = cfg.auth_header.as_deref().unwrap_or(match cfg.format {
        WebhookFormat::Gotify => "X-Gotify-Key",
        _ => "Authorization",
    });
    let raw_val = sanitize_header_val(token.expose());
    let header_val = if cfg.format == WebhookFormat::Opsgenie
        && cfg.auth_header.is_none()
        && !raw_val.starts_with("GenieKey ")
        && !raw_val.starts_with("Bearer ")
    {
        format!("GenieKey {raw_val}")
    } else {
        raw_val
    };
    Some((header_name.to_string(), header_val))
}

/// Build a `curl --config -` stdin script for HTTPS webhook delivery.
/// All URLs, auth headers, and payload bytes travel strictly via stdin (never on `argv`).
pub fn build_curl_stdin_config(
    cfg: &WebhookConfig,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: &str,
) -> String {
    build_curl_stdin_config_for_url(cfg, &cfg.url, content_type, extra_headers, body)
}

/// Build a `curl --config -` stdin script targeting an explicit resolved URL (used e.g. for
/// Opsgenie `/close?identifierType=alias` resolve requests).
pub fn build_curl_stdin_config_for_url(
    cfg: &WebhookConfig,
    target_url: &str,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: &str,
) -> String {
    let mut script = String::new();
    let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    script.push_str("silent\n");
    script.push_str("show-error\n");
    script.push_str("request = \"POST\"\n");
    script.push_str(&format!("max-time = {}\n", cfg.timeout_seconds.max(1)));
    script.push_str(&format!("output = \"{null_sink}\"\n"));
    script.push_str("write-out = \"%{http_code}\"\n");
    script.push_str(&format!("url = \"{}\"\n", escape_curl_quoted(target_url)));
    script.push_str(&format!(
        "header = \"User-Agent: dmfc-webhook/{}\"\n",
        env!("CARGO_PKG_VERSION")
    ));
    script.push_str(&format!(
        "header = \"Content-Type: {}\"\n",
        escape_curl_quoted(content_type)
    ));
    for (k, v) in extra_headers {
        script.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_quoted(k),
            escape_curl_quoted(&sanitize_header_val(v))
        ));
    }
    if let Some((header_name, header_val)) = webhook_auth_header(cfg) {
        script.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_quoted(&header_name),
            escape_curl_quoted(&header_val)
        ));
    }
    script.push_str(&format!("data-raw = \"{}\"\n", escape_curl_quoted(body)));
    script
}

fn post_https_webhook_via_curl(
    cfg: &WebhookConfig,
    target_url: &str,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: &str,
) -> Result<u16, String> {
    let stdin_cfg =
        build_curl_stdin_config_for_url(cfg, target_url, content_type, extra_headers, body);
    let mut child = Command::new("curl")
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn curl for HTTPS webhook: {e}"))?;

    if let Some(mut stdin_pipe) = child.stdin.take() {
        stdin_pipe
            .write_all(stdin_cfg.as_bytes())
            .map_err(|e| format!("failed to write curl stdin config: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("curl wait failed: {e}"))?;

    let status_text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let status = status_text.parse::<u16>().unwrap_or(0);
    if output.status.success() && (200..300).contains(&status) {
        Ok(status)
    } else if status > 0 {
        Err(format!("HTTPS webhook receiver returned HTTP {status}"))
    } else {
        Err(format!(
            "HTTPS webhook delivery failed (curl rc={})",
            output.status.code().unwrap_or(-1)
        ))
    }
}

/// Perform a single synchronous HTTP/HTTPS `POST` to a configured webhook endpoint.
pub fn post_webhook(cfg: &WebhookConfig, event: &AlertEvent) -> Result<u16, String> {
    let target_url = resolve_webhook_target_url(cfg, event);
    let (scheme, host, port, path) = parse_url(
        &target_url,
        &format!("webhooks[{}].url", cfg.name),
        true,
        "/",
    )?;
    let (content_type, extra_headers, body) = build_webhook_payload(cfg, event);

    if scheme == "https" {
        return post_https_webhook_via_curl(cfg, &target_url, content_type, &extra_headers, &body);
    }

    let timeout = Duration::from_secs(cfg.timeout_seconds.max(1));
    let socket_target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs: Vec<_> = socket_target
        .to_socket_addrs()
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("webhook host resolved to no addresses".to_string());
    }

    let mut last_err = String::new();
    let mut stream_opt = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let mut stream = stream_opt.ok_or_else(|| format!("connect failed: {last_err}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: dmfc-webhook/{}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some((header_name, header_val)) = webhook_auth_header(cfg) {
        req.push_str(&format!("{header_name}: {header_val}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP POST write failed: {e}"))?;

    let mut resp = [0u8; 512];
    let n = stream
        .read(&mut resp)
        .map_err(|e| format!("HTTP response read failed: {e}"))?;
    let head = String::from_utf8_lossy(&resp[..n]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP response from webhook receiver".to_string())?;

    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("webhook receiver returned HTTP {status}"))
    }
}

/// Send a one-shot test notification to every enabled webhook (used by `--test-webhooks`).
pub fn send_test_webhooks(webhooks: &[WebhookConfig]) -> Vec<(String, Result<u16, String>)> {
    let event = AlertEvent {
        event_key: "webhook-test".to_string(),
        level: "info".to_string(),
        server: "dell-multi-fan-controller".to_string(),
        title: "Dell Fan Controller: Test Alert".to_string(),
        message: format!(
            "Test notification from dell-multi-fan-controller v{} — webhook delivery is working.",
            env!("CARGO_PKG_VERSION")
        ),
        bypass_cooldown: true,
    };
    webhooks
        .iter()
        .filter(|w| w.enabled)
        .map(|hook| (hook.name.clone(), post_webhook(hook, &event)))
        .collect()
}

/// Spawn a dedicated non-blocking webhook worker thread for all configured webhooks.
/// Returns `None` when no enabled webhooks are configured at startup.
pub fn spawn_webhook_dispatcher(
    webhooks: Vec<WebhookConfig>,
    stop_flag: Arc<AtomicBool>,
) -> Option<(WebhookDispatcher, JoinHandle<()>)> {
    let active: Vec<WebhookConfig> = webhooks.into_iter().filter(|w| w.enabled).collect();
    if active.is_empty() {
        return None;
    }
    Some(spawn_webhook_dispatcher_live(active, stop_flag))
}

fn alert_level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "crit" | "critical" => 2,
        "warn" | "warning" => 1,
        _ => 0,
    }
}

/// Evaluate whether `hook`'s `min_level` and `events` allowlist match `event`.
/// Test notifications (`webhook-test`) always pass.
pub fn webhook_matches_event(hook: &WebhookConfig, event: &AlertEvent) -> bool {
    if event.event_key == "webhook-test" {
        return true;
    }
    if !hook.events.is_empty() {
        let key_lower = event.event_key.trim().to_ascii_lowercase();
        if !hook.events.iter().any(|allowed| allowed == &key_lower) {
            return false;
        }
    }
    alert_level_rank(&event.level) >= alert_level_rank(&hook.min_level)
}

/// Always spawn the lightweight non-blocking webhook dispatcher so webhooks added later via
/// hot-reload or the Settings UI activate immediately without a container restart.
pub fn spawn_webhook_dispatcher_live(
    webhooks: Vec<WebhookConfig>,
    stop_flag: Arc<AtomicBool>,
) -> (WebhookDispatcher, JoinHandle<()>) {
    let active: Vec<WebhookConfig> = webhooks.into_iter().filter(|w| w.enabled).collect();
    let targets = Arc::new(RwLock::new(active));
    let syslog = Arc::new(RwLock::new(None));
    let worker_targets = Arc::clone(&targets);
    let (tx, rx) = mpsc::sync_channel::<AlertEvent>(WEBHOOK_CHANNEL_CAPACITY);
    let handle = thread::spawn(move || {
        let mut last_sent: HashMap<(String, String, String), Instant> = HashMap::new();
        let mut active_alert_keys: HashSet<(String, String, String)> = HashSet::new();

        while !stop_flag.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(event) => {
                    let snapshot = worker_targets.read().map(|g| g.clone()).unwrap_or_default();
                    for hook in &snapshot {
                        let key = (
                            hook.name.clone(),
                            event.server.clone(),
                            canonical_incident_key(&event.event_key).to_string(),
                        );
                        let is_recovery_for_sent_alert = event.bypass_cooldown
                            && alert_level_rank(&event.level) == 0
                            && active_alert_keys.remove(&key);
                        if !is_recovery_for_sent_alert && !webhook_matches_event(hook, &event) {
                            continue;
                        }
                        if !event.bypass_cooldown && hook.cooldown_seconds > 0 {
                            if let Some(prev) = last_sent.get(&key) {
                                if prev.elapsed() < Duration::from_secs(hook.cooldown_seconds) {
                                    continue;
                                }
                            }
                        }
                        match post_webhook(hook, &event) {
                            Ok(_) => {
                                last_sent.insert(key.clone(), Instant::now());
                                if alert_level_rank(&event.level) >= 1 {
                                    active_alert_keys.insert(key);
                                }
                            }
                            Err(err) => {
                                log_line(&format!(
                                    "Warning: webhook '{}' delivery failed ({err})",
                                    hook.name
                                ));
                            }
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    (
        WebhookDispatcher {
            tx,
            targets,
            syslog,
        },
        handle,
    )
}
