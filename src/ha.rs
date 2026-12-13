//! Zero-dependency Hot-Standby High-Availability (active-standby) peer monitor.
//!
//! Design invariants:
//! - 100% safe Rust using `std::net::TcpStream` (no extra crate dependencies).
//! - Standby polls the primary's `GET /healthz` endpoint and makes ZERO IPMI calls while primary is healthy.
//! - Promotes cleanly after `failover_after_seconds` of continuous primary failure, and yields back
//!   to hot standby after `failback_delay_seconds` of continuous primary recovery.
//! - Never exposes `primary_url` in `/api/*`, `/metrics`, or MQTT payloads.

use crate::config::{HaConfig, HaRole};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Parse an `http://` (or optionally `https://`) URL into `(scheme, host, port, path)`.
/// Uses `field_name` in error messages so callers (HA, webhooks, external sensors) never leak unrelated field names.
pub fn parse_url(
    raw: &str,
    field_name: &str,
    allow_https: bool,
    default_path: &str,
) -> Result<(String, String, u16, String), String> {
    let trimmed = raw.trim();
    let (scheme, default_port, rest) = if let Some(stripped) = trimmed.strip_prefix("http://") {
        ("http", 80u16, stripped)
    } else if let Some(stripped) = trimmed.strip_prefix("https://") {
        if !allow_https {
            return Err(format!(
                "{field_name} must use plain 'http://' (LAN /healthz peer probe); 'https://' is not supported here"
            ));
        }
        ("https", 443u16, stripped)
    } else if allow_https {
        return Err(format!(
            "{field_name} must start with 'http://' or 'https://', got '{trimmed}'"
        ));
    } else {
        return Err(format!(
            "{field_name} must start with 'http://', got '{trimmed}'"
        ));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, default_path),
    };

    if authority.is_empty() {
        return Err(format!("{field_name} is missing a host"));
    }
    if authority.contains('@') {
        return Err(format!(
            "{field_name} must not contain embedded credentials"
        ));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:8080
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("{field_name} has unclosed IPv6 host: '{trimmed}'"));
        };
        let ipv6_host = &after_open[..close_idx];
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("{field_name} has invalid port: '{port_str}'"))?
        } else {
            return Err(format!("{field_name} has invalid authority: '{authority}'"));
        };
        (ipv6_host.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("{field_name} has invalid port: '{p_str}'"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(format!("{field_name} has invalid host: '{host}'"));
    }

    let clean_path = if path.is_empty() { default_path } else { path };
    if clean_path.contains('\r') || clean_path.contains('\n') || clean_path.contains(' ') {
        return Err(format!("{field_name} path contains invalid characters"));
    }

    Ok((scheme.to_string(), host, port, clean_path.to_string()))
}

/// Parse an `http://host[:port][/path]` URL into `(host, port, path)` for HA primary `/healthz` probes.
pub fn parse_http_url(raw: &str) -> Result<(String, u16, String), String> {
    let (_scheme, host, port, path) = parse_url(raw, "ha.primary_url", false, "/healthz")?;
    Ok((host, port, path))
}

/// Perform a lightweight HTTP/1.1 `GET` probe against the primary controller's `/healthz` endpoint.
/// Returns `Ok(())` only on HTTP `200`.
pub fn probe_primary_healthz(url: &str, timeout: Duration) -> Result<(), String> {
    let (host, port, path) = parse_http_url(url)?;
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
        return Err("primary host resolved to no addresses".to_string());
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
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: dmfc-ha/{}\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP request write failed: {e}"))?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while buf.len() < 4096 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => {
                if !buf.is_empty() {
                    break;
                }
                return Err(format!("HTTP response read failed: {e}"));
            }
        }
    }

    let text = String::from_utf8_lossy(&buf);
    let status_line = text.lines().next().unwrap_or_default();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());

    match code {
        Some(200) => Ok(()),
        Some(other) => Err(format!("primary /healthz returned HTTP {other}")),
        None => Err("invalid HTTP response from primary".to_string()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaTransition {
    None,
    PromoteToActive,
    DemoteToStandby,
}

/// Deterministic failover / failback state machine for `HaRole::Standby`.
#[derive(Debug, Clone)]
pub struct HaCoordinator {
    role: HaRole,
    active: bool,
    primary_healthy: Option<bool>,
    unhealthy_since: Option<f64>,
    healthy_since: Option<f64>,
    failover_after_seconds: u64,
    failback_delay_seconds: u64,
    failover_count: u64,
}

impl HaCoordinator {
    pub fn new(cfg: &HaConfig) -> Self {
        let active = cfg.role != HaRole::Standby;
        Self {
            role: cfg.role,
            active,
            primary_healthy: None,
            unhealthy_since: None,
            healthy_since: None,
            failover_after_seconds: cfg.failover_after_seconds,
            failback_delay_seconds: cfg.failback_delay_seconds,
            failover_count: 0,
        }
    }

    pub fn role(&self) -> HaRole {
        self.role
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn primary_healthy(&self) -> Option<bool> {
        self.primary_healthy
    }

    pub fn failover_count(&self) -> u64 {
        self.failover_count
    }

    /// Feed a primary `/healthz` observation at `now_epoch` and return any role transition.
    pub fn observe(&mut self, now_epoch: f64, probe_ok: bool) -> HaTransition {
        if self.role != HaRole::Standby {
            return HaTransition::None;
        }

        self.primary_healthy = Some(probe_ok);

        if probe_ok {
            self.unhealthy_since = None;
            if !self.active {
                self.healthy_since = None;
                return HaTransition::None;
            }
            let since = *self.healthy_since.get_or_insert(now_epoch);
            if (now_epoch - since) >= self.failback_delay_seconds as f64 {
                self.active = false;
                self.healthy_since = None;
                return HaTransition::DemoteToStandby;
            }
            HaTransition::None
        } else {
            self.healthy_since = None;
            if self.active {
                self.unhealthy_since = None;
                return HaTransition::None;
            }
            let since = *self.unhealthy_since.get_or_insert(now_epoch);
            if (now_epoch - since) >= self.failover_after_seconds as f64 {
                self.active = true;
                self.unhealthy_since = None;
                self.failover_count = self.failover_count.saturating_add(1);
                return HaTransition::PromoteToActive;
            }
            HaTransition::None
        }
    }
}
