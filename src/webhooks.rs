//! Zero-dependency pure-Rust HTTP POST alert webhooks (Gotify, Ntfy, Apprise, generic JSON).
//!
//! Design invariants:
//! - 100% safe Rust using `std::net::TcpStream` (no extra crate bloat).
//! - Non-blocking `try_send` from IPMI / HA threads so webhook latency never delays fan control.
//! - Per-`(webhook, server, event_key)` cooldown deduplication to prevent notification storms.
//! - Strictly credential-free payloads: never includes iDRAC IPs, usernames, or passwords.

use crate::config::{WebhookConfig, WebhookFormat};
use crate::controller::log_line;
use crate::ha::parse_http_url;
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::Arc;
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
}

impl WebhookDispatcher {
    pub fn send(&self, event: AlertEvent) {
        let _ = self.tx.try_send(event);
    }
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
    }
}

fn sanitize_header_val(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

/// Perform a single synchronous HTTP/1.1 `POST` to a configured webhook endpoint.
pub fn post_webhook(cfg: &WebhookConfig, event: &AlertEvent) -> Result<u16, String> {
    let (host, port, path) = parse_http_url(&cfg.url)?;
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

    let (content_type, extra_headers, body) = build_webhook_payload(cfg, event);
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
    if let Some(ref token) = cfg.token {
        let header_name = cfg.auth_header.as_deref().unwrap_or(match cfg.format {
            WebhookFormat::Gotify => "X-Gotify-Key",
            _ => "Authorization",
        });
        req.push_str(&format!(
            "{header_name}: {}\r\n",
            sanitize_header_val(token.expose())
        ));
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

/// Spawn a dedicated non-blocking webhook worker thread for all enabled webhooks.
pub fn spawn_webhook_dispatcher(
    webhooks: Vec<WebhookConfig>,
    stop_flag: Arc<AtomicBool>,
) -> Option<(WebhookDispatcher, JoinHandle<()>)> {
    let active: Vec<WebhookConfig> = webhooks.into_iter().filter(|w| w.enabled).collect();
    if active.is_empty() {
        return None;
    }

    let (tx, rx) = mpsc::sync_channel::<AlertEvent>(WEBHOOK_CHANNEL_CAPACITY);
    let handle = thread::spawn(move || {
        let mut last_sent: HashMap<(String, String, String), Instant> = HashMap::new();

        while !stop_flag.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(event) => {
                    for hook in &active {
                        let key = (
                            hook.name.clone(),
                            event.server.clone(),
                            event.event_key.clone(),
                        );
                        if !event.bypass_cooldown && hook.cooldown_seconds > 0 {
                            if let Some(prev) = last_sent.get(&key) {
                                if prev.elapsed() < Duration::from_secs(hook.cooldown_seconds) {
                                    continue;
                                }
                            }
                        }
                        match post_webhook(hook, &event) {
                            Ok(_) => {
                                last_sent.insert(key, Instant::now());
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

    Some((WebhookDispatcher { tx }, handle))
}
