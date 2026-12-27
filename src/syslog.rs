//! Non-blocking RFC 5424 Syslog forwarder over UDP or TCP using pure `std::net`.
//!
//! Design invariants:
//! - 100% safe Rust, zero external crates.
//! - Bounded `mpsc::sync_channel` with `try_send` so network stalls never block fan control or HTTP handlers.
//! - Tracks sustained delivery failures (`consecutive_failures >= 3`) so the Web UI can surface
//!   an actionable warning in both `standard` and `enterprise` profiles.

use crate::audit::AuditEntry;
use crate::config::{SyslogConfig, SyslogProtocol};
use crate::controller::{log_line, timestamp_rfc3339_now};
use crate::webhooks::AlertEvent;
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SYSLOG_CHANNEL_CAPACITY: usize = 128;
const SYSLOG_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const SYSLOG_IO_TIMEOUT: Duration = Duration::from_secs(3);
pub const SYSLOG_SUSTAINED_FAILURE_THRESHOLD: u32 = 3;

#[derive(Debug, Clone, Default)]
pub struct SyslogHealth {
    pub enabled: bool,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub last_success_epoch: Option<f64>,
    pub total_sent: u64,
    pub total_failed: u64,
}

impl SyslogHealth {
    /// Returns a human-readable dashboard warning when Syslog delivery has sustained failures.
    pub fn dashboard_warning(&self) -> Option<String> {
        if !self.enabled || self.consecutive_failures < SYSLOG_SUSTAINED_FAILURE_THRESHOLD {
            return None;
        }
        let detail = self
            .last_error
            .as_deref()
            .unwrap_or("unable to reach syslog collector");
        Some(format!(
            "Syslog forwarding failing ({} consecutive errors: {detail}). Check collector host/port or protocol in Enterprise Settings.",
            self.consecutive_failures
        ))
    }
}

#[derive(Debug, Clone)]
enum SyslogEvent {
    Audit(AuditEntry),
    Alert(AlertEvent),
}

#[derive(Debug, Clone)]
pub struct SyslogSender {
    tx: SyncSender<SyslogEvent>,
    config: Arc<RwLock<Option<SyslogConfig>>>,
    health: Arc<RwLock<SyslogHealth>>,
}

impl SyslogSender {
    pub fn send_audit(&self, entry: &AuditEntry) {
        let should_send = self
            .config
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.enabled && c.include_audit))
            .unwrap_or(false);
        if should_send {
            let _ = self.tx.try_send(SyslogEvent::Audit(entry.clone()));
        }
    }

    pub fn send_alert(&self, event: &AlertEvent) {
        let should_send = self
            .config
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.enabled && c.include_alerts))
            .unwrap_or(false);
        if should_send {
            let _ = self.tx.try_send(SyslogEvent::Alert(event.clone()));
        }
    }

    /// Atomically replace active Syslog config during live config hot-reload.
    pub fn update_config(&self, cfg: Option<SyslogConfig>) {
        let enabled = cfg.as_ref().is_some_and(|c| c.enabled);
        if let Ok(mut guard) = self.config.write() {
            *guard = cfg;
        }
        if let Ok(mut h) = self.health.write() {
            h.enabled = enabled;
            if !enabled {
                h.consecutive_failures = 0;
                h.last_error = None;
            }
        }
    }

    pub fn health(&self) -> SyslogHealth {
        self.health.read().map(|g| g.clone()).unwrap_or_default()
    }
}

fn now_epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn sanitize_header_token(raw: &str, max_len: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() && !c.is_ascii_whitespace())
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn escape_sd_param_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ']' => out.push_str("\\]"),
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_msg_text(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|h| sanitize_header_token(&h, 64, "dmfc"))
        .unwrap_or_else(|| "dmfc".to_string())
}

/// Format an RFC 5424 Syslog frame for an [`AuditEntry`].
pub fn format_rfc5424_audit(cfg: &SyslogConfig, entry: &AuditEntry, hostname: &str) -> String {
    let severity: u8 = match entry.result.as_str() {
        "ok" => 6,     // Informational
        "denied" => 4, // Warning
        _ => 3,        // Error
    };
    let pri = cfg
        .facility
        .min(23)
        .saturating_mul(8)
        .saturating_add(severity);
    let ts = if entry.ts.trim().is_empty() {
        timestamp_rfc3339_now()
    } else {
        entry.ts.trim().to_string()
    };
    let host = sanitize_header_token(hostname, 64, "dmfc");
    let app = sanitize_header_token(&cfg.app_name, 48, "dell-multi-fan-controller");
    let procid = std::process::id();
    let msgid = sanitize_header_token(&entry.action, 32, "audit");

    let role_sd = match entry.role.as_deref() {
        Some(r) if !r.trim().is_empty() => format!(" role=\"{}\"", escape_sd_param_value(r)),
        _ => String::new(),
    };
    let sd = format!(
        "[dmfc@32473 kind=\"audit\" actor=\"{}\"{role_sd} client_ip=\"{}\" action=\"{}\" target=\"{}\" result=\"{}\"]",
        escape_sd_param_value(&entry.actor),
        escape_sd_param_value(&entry.client_ip),
        escape_sd_param_value(&entry.action),
        escape_sd_param_value(&entry.target),
        escape_sd_param_value(&entry.result),
    );
    let msg = sanitize_msg_text(&entry.detail);
    format!("<{pri}>1 {ts} {host} {app} {procid} {msgid} {sd} {msg}")
}

/// Format an RFC 5424 Syslog frame for an [`AlertEvent`].
pub fn format_rfc5424_alert(cfg: &SyslogConfig, event: &AlertEvent, hostname: &str) -> String {
    let severity: u8 = match event.level.trim().to_ascii_lowercase().as_str() {
        "crit" | "critical" => 2, // Critical
        "warn" | "warning" => 4,  // Warning
        _ => 6,                   // Informational
    };
    let pri = cfg
        .facility
        .min(23)
        .saturating_mul(8)
        .saturating_add(severity);
    let ts = timestamp_rfc3339_now();
    let host = sanitize_header_token(hostname, 64, "dmfc");
    let app = sanitize_header_token(&cfg.app_name, 48, "dell-multi-fan-controller");
    let procid = std::process::id();
    let msgid = sanitize_header_token(&event.event_key, 32, "alert");

    let sd = format!(
        "[dmfc@32473 kind=\"alert\" server=\"{}\" event=\"{}\" level=\"{}\"]",
        escape_sd_param_value(&event.server),
        escape_sd_param_value(&event.event_key),
        escape_sd_param_value(&event.level),
    );
    let msg = sanitize_msg_text(&format!("{} — {}", event.title, event.message));
    format!("<{pri}>1 {ts} {host} {app} {procid} {msgid} {sd} {msg}")
}

/// Synchronously deliver one RFC 5424 Syslog frame over UDP or TCP (pure `std::net`).
pub fn send_syslog_frame(cfg: &SyslogConfig, frame: &str) -> Result<(), String> {
    let target = if cfg.host.contains(':') {
        format!("[{}]:{}", cfg.host, cfg.port)
    } else {
        format!("{}:{}", cfg.host, cfg.port)
    };
    let addrs: Vec<_> = target
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{target}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "syslog host '{}' resolved to no addresses",
            cfg.host
        ));
    }

    match cfg.protocol {
        SyslogProtocol::Udp => {
            let mut last_err = String::new();
            for addr in addrs {
                let bind_addr = if addr.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                match UdpSocket::bind(bind_addr) {
                    Ok(sock) => {
                        let _ = sock.set_write_timeout(Some(SYSLOG_IO_TIMEOUT));
                        match sock.send_to(frame.as_bytes(), addr) {
                            Ok(_) => return Ok(()),
                            Err(e) => last_err = e.to_string(),
                        }
                    }
                    Err(e) => last_err = e.to_string(),
                }
            }
            Err(format!("UDP send failed: {last_err}"))
        }
        SyslogProtocol::Tcp => {
            let mut last_err = String::new();
            let mut stream_opt = None;
            for addr in addrs {
                match TcpStream::connect_timeout(&addr, SYSLOG_CONNECT_TIMEOUT) {
                    Ok(s) => {
                        stream_opt = Some(s);
                        break;
                    }
                    Err(e) => last_err = e.to_string(),
                }
            }
            let mut stream = stream_opt.ok_or_else(|| format!("TCP connect failed: {last_err}"))?;
            let _ = stream.set_write_timeout(Some(SYSLOG_IO_TIMEOUT));
            let line = format!("{frame}\n");
            stream
                .write_all(line.as_bytes())
                .map_err(|e| format!("TCP write failed: {e}"))?;
            let _ = stream.flush();
            Ok(())
        }
    }
}

/// Spawn the background non-blocking RFC 5424 Syslog worker thread.
/// Always spawns lightweight idle worker so Syslog configured later via hot-reload activates live.
pub fn spawn_syslog_forwarder(
    initial_config: Option<SyslogConfig>,
    stop_flag: Arc<AtomicBool>,
) -> (SyslogSender, JoinHandle<()>) {
    let enabled = initial_config.as_ref().is_some_and(|c| c.enabled);
    let config = Arc::new(RwLock::new(initial_config));
    let health = Arc::new(RwLock::new(SyslogHealth {
        enabled,
        ..SyslogHealth::default()
    }));
    let (tx, rx) = mpsc::sync_channel::<SyslogEvent>(SYSLOG_CHANNEL_CAPACITY);

    let worker_cfg = Arc::clone(&config);
    let worker_health = Arc::clone(&health);
    let hostname = local_hostname();

    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(ev) => {
                    let cfg_opt = worker_cfg.read().ok().and_then(|g| g.clone());
                    let Some(cfg) = cfg_opt.filter(|c| c.enabled) else {
                        continue;
                    };
                    let frame = match &ev {
                        SyslogEvent::Audit(entry) if cfg.include_audit => {
                            format_rfc5424_audit(&cfg, entry, &hostname)
                        }
                        SyslogEvent::Alert(alert) if cfg.include_alerts => {
                            format_rfc5424_alert(&cfg, alert, &hostname)
                        }
                        _ => continue,
                    };
                    match send_syslog_frame(&cfg, &frame) {
                        Ok(()) => {
                            if let Ok(mut h) = worker_health.write() {
                                h.enabled = true;
                                h.consecutive_failures = 0;
                                h.last_error = None;
                                h.last_success_epoch = Some(now_epoch_seconds());
                                h.total_sent = h.total_sent.saturating_add(1);
                            }
                        }
                        Err(err) => {
                            let prev_fails = if let Ok(mut h) = worker_health.write() {
                                h.enabled = true;
                                h.consecutive_failures = h.consecutive_failures.saturating_add(1);
                                h.last_error = Some(err.clone());
                                h.total_failed = h.total_failed.saturating_add(1);
                                h.consecutive_failures
                            } else {
                                1
                            };
                            if prev_fails <= 3 || prev_fails % 25 == 0 {
                                log_line(&format!(
                                    "Warning: syslog delivery failed (consecutive={prev_fails}): {err}"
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

    (SyslogSender { tx, config, health }, handle)
}
