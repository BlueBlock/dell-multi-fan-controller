//! External thermal sensor ingestion (GPU / NVMe / HDD / HBA) with stale-sensor failsafe.
//!
//! Supports two zero-bloat homelab patterns:
//! 1. **MQTT Subscribe** (reusing the built-in pure-Rust MQTT client) for temps published by
//!    Home Assistant, Scrutiny, Unraid, TrueNAS, or ESPHome.
//! 2. **Lightweight HTTP Pull** (`Prometheus` text format, `JSON` dot-path, or plain number)
//!    for `node_exporter`, `nvidia_gpu_exporter`/`dcgm_exporter`, `smartctl_exporter`, or Glances.
//!
//! Safety invariant:
//! - Every external sensor evaluates its own fan curve; the controller always takes
//!   `max(cpu_duty, exhaust_duty, extra_sdr_duty, external_sensor_duties...)`.
//! - If an external sensor goes stale past `stale_after_seconds`, its configured `stale_fan_pct`
//!   floor is applied so a crashed GPU/HDD exporter can never starve hot hardware of airflow.

use crate::config::{
    ExternalSensorConfig, ExternalSensorFormat, ExternalSensorSource, FanBand, SecretString,
};
use crate::controller::log_line;
use crate::ha::parse_url;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExternalSensorReading {
    pub temp_c: i32,
    pub updated_epoch: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExternalSensorStatus {
    pub name: String,
    pub temp_c: Option<i32>,
    pub stale: bool,
    pub required_fan_pct: u8,
    pub emergency: bool,
}

/// Shared store holding the latest reading for every `(server_name, sensor_name)` pair.
#[derive(Debug, Clone, Default)]
pub struct ExternalTempStore {
    inner: Arc<RwLock<HashMap<(String, String), ExternalSensorReading>>>,
}

impl ExternalTempStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, server_name: &str, sensor_name: &str, temp_c: i32, now_epoch: f64) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            (server_name.to_string(), sensor_name.to_string()),
            ExternalSensorReading {
                temp_c,
                updated_epoch: now_epoch,
            },
        );
    }

    pub fn get(&self, server_name: &str, sensor_name: &str) -> Option<ExternalSensorReading> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&(server_name.to_string(), sensor_name.to_string()))
            .copied()
    }
}

fn collect_json_path_values<'a>(cur: &'a Value, segments: &[&str], out: &mut Vec<&'a Value>) {
    let Some((&seg, rest)) = segments.split_first() else {
        out.push(cur);
        return;
    };

    if seg == "*" || seg == "[*]" {
        match cur {
            Value::Array(arr) => {
                for item in arr {
                    collect_json_path_values(item, rest, out);
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    collect_json_path_values(item, rest, out);
                }
            }
            _ => {}
        }
        return;
    }

    if let Some(prefix) = seg.strip_suffix("[*]") {
        let next = if prefix.is_empty() {
            Some(cur)
        } else {
            cur.get(prefix)
        };
        if let Some(Value::Array(arr)) = next {
            for item in arr {
                collect_json_path_values(item, rest, out);
            }
        }
        return;
    }

    if let Some(open) = seg.find('[') {
        if let Some(idx_str) = seg[open + 1..].strip_suffix(']') {
            if let Ok(idx) = idx_str.parse::<usize>() {
                let prefix = &seg[..open];
                let container = if prefix.is_empty() {
                    Some(cur)
                } else {
                    cur.get(prefix)
                };
                if let Some(item) = container.and_then(|v| v.get(idx)) {
                    collect_json_path_values(item, rest, out);
                }
                return;
            }
        }
    }

    match cur {
        Value::Object(map) => {
            if let Some(next) = map.get(seg) {
                collect_json_path_values(next, rest, out);
            }
        }
        Value::Array(arr) => {
            if let Ok(idx) = seg.parse::<usize>() {
                if let Some(next) = arr.get(idx) {
                    collect_json_path_values(next, rest, out);
                }
            }
        }
        _ => {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PromLabelMatcher {
    key: String,
    value: String,
    negated: bool,
}

fn unescape_prom_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Split comma-separated Prometheus label assignments while respecting quoted strings & escapes.
fn parse_prom_label_pairs(raw: &str) -> Vec<(String, String, bool)> {
    let mut pairs = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b'!' && bytes[i] != b',' {
            i += 1;
        }
        let key = raw[key_start..i].trim().to_string();
        if key.is_empty() || i >= bytes.len() || bytes[i] == b',' {
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            continue;
        }
        let negated = if bytes[i] == b'!' && bytes.get(i + 1) == Some(&b'=') {
            i += 2;
            true
        } else if bytes[i] == b'=' {
            i += 1;
            false
        } else {
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            continue;
        };
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let val_start = i;
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    break;
                }
                i += 1;
            }
            let inner = &raw[val_start..i];
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            unescape_prom_quoted(inner)
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            raw[val_start..i].trim().to_string()
        };
        pairs.push((key, val, negated));
    }

    pairs
}

fn parse_prom_matchers(inner: &str) -> Vec<PromLabelMatcher> {
    parse_prom_label_pairs(inner)
        .into_iter()
        .map(|(key, value, negated)| PromLabelMatcher {
            key,
            value,
            negated,
        })
        .collect()
}

/// Extract a numeric temperature from plain text, JSON (optional dot/wildcard path), or Prometheus text exposition.
pub fn parse_external_temp(
    body: &str,
    format: ExternalSensorFormat,
    metric: Option<&str>,
    json_path: Option<&str>,
) -> Result<i32, String> {
    match format {
        ExternalSensorFormat::Plain => {
            let trimmed = body.trim();
            let val: f64 = trimmed
                .parse()
                .map_err(|_| format!("invalid plain numeric temp '{trimmed}'"))?;
            if !val.is_finite() {
                return Err("non-finite external temperature".to_string());
            }
            Ok(val.round() as i32)
        }
        ExternalSensorFormat::Json => {
            let parsed: Value =
                serde_json::from_str(body.trim()).map_err(|e| format!("invalid JSON: {e}"))?;
            let matches: Vec<&Value> =
                if let Some(path) = json_path.filter(|p| !p.trim().is_empty()) {
                    let segments: Vec<&str> = path
                        .split('.')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let mut found = Vec::new();
                    collect_json_path_values(&parsed, &segments, &mut found);
                    if found.is_empty() {
                        return Err(format!("JSON path '{path}' matched no values"));
                    }
                    found
                } else {
                    vec![&parsed]
                };
            let mut max_val: Option<f64> = None;
            for target in matches {
                let maybe_num = target
                    .as_f64()
                    .or_else(|| target.as_str().and_then(|s| s.trim().parse::<f64>().ok()));
                if let Some(val) = maybe_num {
                    if val.is_finite() {
                        max_val = Some(match max_val {
                            Some(prev) => prev.max(val),
                            None => val,
                        });
                    }
                }
            }
            let best = max_val.ok_or_else(|| "JSON value is not numeric".to_string())?;
            Ok(best.round() as i32)
        }
        ExternalSensorFormat::Prometheus => {
            let want = metric
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .ok_or_else(|| "prometheus format requires metric name".to_string())?;
            let (want_name, label_filters): (&str, Vec<PromLabelMatcher>) =
                if let Some((name_part, rest)) = want.split_once('{') {
                    let inner = rest.strip_suffix('}').unwrap_or(rest);
                    (name_part.trim(), parse_prom_matchers(inner))
                } else {
                    (want, Vec::new())
                };
            if want_name.is_empty() {
                return Err("prometheus format requires metric name".to_string());
            }
            let mut max_val: Option<f64> = None;
            for raw_line in body.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let matched = if let Some(after) = line.strip_prefix(want_name) {
                    after.is_empty()
                        || after.starts_with('{')
                        || after.starts_with(' ')
                        || after.starts_with('\t')
                } else {
                    false
                };
                if !matched {
                    continue;
                }
                // Locate closing `}` respecting quoted label values.
                let after_name = &line[want_name.len()..];
                let (line_labels, value_part) =
                    if let Some(rest_after_open) = after_name.strip_prefix('{') {
                        let mut in_quotes = false;
                        let mut escaped = false;
                        let mut close_idx = None;
                        for (idx, ch) in rest_after_open.char_indices() {
                            if escaped {
                                escaped = false;
                                continue;
                            }
                            if ch == '\\' && in_quotes {
                                escaped = true;
                            } else if ch == '"' {
                                in_quotes = !in_quotes;
                            } else if ch == '}' && !in_quotes {
                                close_idx = Some(idx);
                                break;
                            }
                        }
                        let Some(c_idx) = close_idx else {
                            continue;
                        };
                        let labels_inner = &rest_after_open[..c_idx];
                        let val_rest = rest_after_open[c_idx + 1..].trim();
                        (parse_prom_label_pairs(labels_inner), val_rest)
                    } else {
                        (Vec::new(), after_name.trim())
                    };

                if !label_filters.is_empty() {
                    let all_labels_match = label_filters.iter().all(|flt| {
                        let found_val = line_labels
                            .iter()
                            .find(|(k, _, _)| k == &flt.key)
                            .map(|(_, v, _)| v.as_str());
                        if flt.negated {
                            found_val != Some(flt.value.as_str())
                        } else {
                            found_val == Some(flt.value.as_str())
                        }
                    });
                    if !all_labels_match {
                        continue;
                    }
                }

                if let Some(num_tok) = value_part.split_whitespace().next() {
                    if let Ok(v) = num_tok.parse::<f64>() {
                        if v.is_finite() {
                            max_val = Some(match max_val {
                                Some(prev) => prev.max(v),
                                None => v,
                            });
                        }
                    }
                }
            }
            let best = max_val
                .ok_or_else(|| format!("Prometheus metric '{want}' not found in response"))?;
            Ok(best.round() as i32)
        }
    }
}

fn band_duty_for_temp(temp_c: i32, curve: &[FanBand]) -> u8 {
    let mut pct = curve.first().map_or(0, |b| b.fan_pct);
    for b in curve {
        if temp_c >= b.temp_gte_c {
            pct = b.fan_pct;
        } else {
            break;
        }
    }
    pct
}

/// Evaluate all configured external sensors for a server.
/// Returns `(statuses, max_required_fan_pct, any_emergency, any_stale)`.
pub fn evaluate_external_sensors(
    server_name: &str,
    sensors: &[ExternalSensorConfig],
    store: &ExternalTempStore,
    now_epoch: f64,
) -> (Vec<ExternalSensorStatus>, u8, bool, bool) {
    evaluate_external_sensors_with_zone_isolation(
        server_name,
        sensors,
        &HashSet::new(),
        store,
        now_epoch,
    )
}

/// Evaluate external sensors while keeping `zone_only` sensors (empty top-level `fan_curve` and
/// bound to an independent `fan_zone`) from bleeding `stale_fan_pct` into the top-level curve.
pub fn evaluate_external_sensors_with_zone_isolation(
    server_name: &str,
    sensors: &[ExternalSensorConfig],
    zone_bound_names_lower: &HashSet<String>,
    store: &ExternalTempStore,
    now_epoch: f64,
) -> (Vec<ExternalSensorStatus>, u8, bool, bool) {
    let mut statuses = Vec::with_capacity(sensors.len());
    let mut max_fan: u8 = 0;
    let mut any_emerg = false;
    let mut any_stale = false;

    for cfg in sensors {
        let is_zone_only = cfg.fan_curve.is_empty()
            && zone_bound_names_lower.contains(&cfg.name.trim().to_ascii_lowercase());
        match store.get(server_name, &cfg.name) {
            Some(reading)
                if (now_epoch - reading.updated_epoch) <= cfg.stale_after_seconds as f64 =>
            {
                let req_fan = band_duty_for_temp(reading.temp_c, &cfg.fan_curve);
                let emerg = cfg
                    .emergency_threshold_c
                    .is_some_and(|thresh| reading.temp_c >= thresh);
                if !is_zone_only {
                    max_fan = max_fan.max(req_fan);
                }
                if emerg {
                    any_emerg = true;
                }
                statuses.push(ExternalSensorStatus {
                    name: cfg.name.clone(),
                    temp_c: Some(reading.temp_c),
                    stale: false,
                    required_fan_pct: req_fan,
                    emergency: emerg,
                });
            }
            _ => {
                // Stale or never seen yet: apply safe fallback floor so hot hardware isn't starved.
                // Zone-only sensors apply their `stale_fan_pct` strictly inside the bound zone(s).
                any_stale = true;
                if !is_zone_only {
                    max_fan = max_fan.max(cfg.stale_fan_pct);
                }
                statuses.push(ExternalSensorStatus {
                    name: cfg.name.clone(),
                    temp_c: None,
                    stale: true,
                    required_fan_pct: cfg.stale_fan_pct,
                    emergency: false,
                });
            }
        }
    }

    (statuses, max_fan, any_emerg, any_stale)
}

const MAX_EXTERNAL_HTTP_BYTES: usize = 8 * 1024 * 1024;

fn decode_chunked_body(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < body.len() {
        let Some(rel_crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked HTTP response from external sensor".to_string());
        };
        let size_line = std::str::from_utf8(&body[pos..pos + rel_crlf])
            .map_err(|_| "invalid chunk size header in HTTP response".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid HTTP chunk size '{hex_part}'"))?;
        pos += rel_crlf + 2;

        if chunk_size == 0 {
            break;
        }
        let Some(end) = pos.checked_add(chunk_size) else {
            return Err("HTTP chunk size overflow from external sensor".to_string());
        };
        if end > body.len() {
            return Err("truncated chunked HTTP response from external sensor".to_string());
        }
        out.extend_from_slice(&body[pos..end]);
        pos = end;

        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }

    Ok(out)
}

/// Parse a raw HTTP/1.x response buffer, validating 2xx status and decoding
/// `Transfer-Encoding: chunked` payloads cleanly.
pub fn decode_http_response(raw: &[u8]) -> Result<String, String> {
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("invalid HTTP response from external sensor".to_string());
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let body = &raw[header_end + 4..];

    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!("external sensor HTTP {status}"));
    }

    let is_chunked = head.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });

    if is_chunked {
        let decoded = decode_chunked_body(body)?;
        Ok(String::from_utf8_lossy(&decoded).into_owned())
    } else {
        Ok(String::from_utf8_lossy(body).into_owned())
    }
}

fn sanitize_header_value(s: &str) -> String {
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

/// Build a `curl --config -` stdin script for HTTPS external sensor polling.
/// URLs and optional auth headers travel strictly via stdin (never on `argv`).
pub fn build_curl_sensor_stdin_config(
    url: &str,
    timeout_seconds: u64,
    auth_header: Option<&str>,
    token: Option<&SecretString>,
    insecure_tls: bool,
) -> String {
    let mut script = String::new();
    script.push_str("silent\n");
    script.push_str("show-error\n");
    script.push_str("fail\n");
    script.push_str("location\n");
    script.push_str(&format!("max-time = {}\n", timeout_seconds.max(1)));
    script.push_str(&format!("max-filesize = {MAX_EXTERNAL_HTTP_BYTES}\n"));
    if insecure_tls {
        script.push_str("insecure\n");
    }
    script.push_str(&format!("url = \"{}\"\n", escape_curl_quoted(url)));
    script.push_str(&format!(
        "header = \"User-Agent: dmfc-sensor/{}\"\n",
        env!("CARGO_PKG_VERSION")
    ));
    script.push_str("header = \"Accept-Encoding: identity\"\n");
    if let Some(tok) = token {
        let hdr_name = auth_header.unwrap_or("Authorization");
        script.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_quoted(hdr_name),
            escape_curl_quoted(&sanitize_header_value(tok.expose()))
        ));
    }
    script
}

/// Perform a lightweight HTTP/HTTPS `GET` for an external sensor endpoint (no auth, strict TLS).
pub fn fetch_url_body(url: &str, timeout_seconds: u64) -> Result<String, String> {
    fetch_url_body_with_options(url, timeout_seconds, None, None, false)
}

/// Perform a lightweight HTTP/HTTPS `GET` for an external sensor endpoint with optional auth
/// header (`Authorization` or custom) and optional `insecure_tls` for self-signed LAN HTTPS.
pub fn fetch_url_body_with_options(
    url: &str,
    timeout_seconds: u64,
    auth_header: Option<&str>,
    token: Option<&SecretString>,
    insecure_tls: bool,
) -> Result<String, String> {
    let (scheme, host, port, path) = parse_url(url, "external_sensor.url", true, "/")?;
    let timeout = Duration::from_secs(timeout_seconds.max(1));

    if scheme == "https" {
        let stdin_cfg =
            build_curl_sensor_stdin_config(url, timeout_seconds, auth_header, token, insecure_tls);
        let mut child = Command::new("curl")
            .args(["--config", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn curl for HTTPS sensor: {e}"))?;
        if let Some(mut stdin_pipe) = child.stdin.take() {
            stdin_pipe
                .write_all(stdin_cfg.as_bytes())
                .map_err(|e| format!("failed to write curl stdin config: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("curl wait failed: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "HTTPS sensor fetch failed (rc={})",
                output.status.code().unwrap_or(-1)
            ));
        }
        let body_bytes = if output.stdout.len() > MAX_EXTERNAL_HTTP_BYTES {
            &output.stdout[..MAX_EXTERNAL_HTTP_BYTES]
        } else {
            &output.stdout
        };
        return Ok(String::from_utf8_lossy(body_bytes).into_owned());
    }

    let socket_target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs: Vec<_> = socket_target
        .to_socket_addrs()
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .collect();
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
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: dmfc-sensor/{}\r\nAccept-Encoding: identity\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(tok) = token {
        let hdr_name = auth_header.unwrap_or("Authorization");
        req.push_str(&format!(
            "{hdr_name}: {}\r\n",
            sanitize_header_value(tok.expose())
        ));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    while raw.len() < MAX_EXTERNAL_HTTP_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remain = MAX_EXTERNAL_HTTP_BYTES - raw.len();
                raw.extend_from_slice(&chunk[..n.min(remain)]);
            }
            Err(_) => break,
        }
    }
    decode_http_response(&raw)
}

fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HttpFetchKey {
    url: String,
    auth_header: Option<String>,
    token: Option<String>,
    insecure_tls: bool,
}

struct HttpSensorBinding {
    server_name: String,
    sensor_name: String,
    format: ExternalSensorFormat,
    metric: Option<String>,
    json_path: Option<String>,
}

struct HttpFetchJob {
    url: String,
    auth_header: Option<String>,
    token: Option<SecretString>,
    insecure_tls: bool,
    timeout_seconds: u64,
    bindings: Vec<HttpSensorBinding>,
}

/// Spawn a lightweight background poller for all HTTP-sourced external sensors.
/// Deduplicates identical endpoint fetches within each sweep and polls distinct endpoints
/// concurrently so one slow/offline exporter never stalls other sensors.
pub fn spawn_http_sensor_poller(
    targets: Vec<(String, ExternalSensorConfig)>,
    store: ExternalTempStore,
    poll_interval_seconds: u64,
    stop_flag: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let mut job_index: HashMap<HttpFetchKey, usize> = HashMap::new();
    let mut jobs: Vec<HttpFetchJob> = Vec::new();

    for (server_name, cfg) in targets {
        if let ExternalSensorSource::Http {
            url,
            format,
            metric,
            json_path,
            timeout_seconds,
            auth_header,
            token,
            insecure_tls,
        } = cfg.source
        {
            let key = HttpFetchKey {
                url: url.clone(),
                auth_header: auth_header.clone(),
                token: token.as_ref().map(|t| t.expose().to_string()),
                insecure_tls,
            };
            let binding = HttpSensorBinding {
                server_name,
                sensor_name: cfg.name,
                format,
                metric,
                json_path,
            };
            if let Some(&idx) = job_index.get(&key) {
                jobs[idx].timeout_seconds = jobs[idx].timeout_seconds.max(timeout_seconds);
                jobs[idx].bindings.push(binding);
            } else {
                let idx = jobs.len();
                job_index.insert(key, idx);
                jobs.push(HttpFetchJob {
                    url,
                    auth_header,
                    token,
                    insecure_tls,
                    timeout_seconds,
                    bindings: vec![binding],
                });
            }
        }
    }

    if jobs.is_empty() {
        return None;
    }

    let interval = Duration::from_secs(poll_interval_seconds.clamp(5, 60));
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            thread::scope(|s| {
                for job in &jobs {
                    let store_ref = &store;
                    let stop_ref = &stop_flag;
                    s.spawn(move || {
                        if stop_ref.load(Ordering::SeqCst) {
                            return;
                        }
                        match fetch_url_body_with_options(
                            &job.url,
                            job.timeout_seconds,
                            job.auth_header.as_deref(),
                            job.token.as_ref(),
                            job.insecure_tls,
                        ) {
                            Ok(body) => {
                                let ts = now_epoch();
                                for b in &job.bindings {
                                    match parse_external_temp(
                                        &body,
                                        b.format,
                                        b.metric.as_deref(),
                                        b.json_path.as_deref(),
                                    ) {
                                        Ok(temp_c) => {
                                            store_ref.record(
                                                &b.server_name,
                                                &b.sensor_name,
                                                temp_c,
                                                ts,
                                            );
                                        }
                                        Err(err) => {
                                            log_line(&format!(
                                                "Warning: [{}] external sensor '{}' parse failed ({err})",
                                                b.server_name, b.sensor_name
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                for b in &job.bindings {
                                    log_line(&format!(
                                        "Warning: [{}] external sensor '{}' poll failed ({err})",
                                        b.server_name, b.sensor_name
                                    ));
                                }
                            }
                        }
                    });
                }
            });

            let mut slept = Duration::ZERO;
            while slept < interval && !stop_flag.load(Ordering::SeqCst) {
                let step = Duration::from_millis(250).min(interval - slept);
                thread::sleep(step);
                slept += step;
            }
        }
    });

    Some(handle)
}
