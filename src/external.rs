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

use crate::config::{ExternalSensorConfig, ExternalSensorFormat, ExternalSensorSource, FanBand};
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

/// Extract a numeric temperature from plain text, JSON (optional dot path), or Prometheus text exposition.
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
            let target = if let Some(path) = json_path.filter(|p| !p.trim().is_empty()) {
                let mut cur = &parsed;
                for segment in path.split('.') {
                    cur = cur
                        .get(segment)
                        .ok_or_else(|| format!("JSON path segment '{segment}' not found"))?;
                }
                cur
            } else {
                &parsed
            };
            let val = target
                .as_f64()
                .or_else(|| target.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
                .ok_or_else(|| "JSON value is not numeric".to_string())?;
            if !val.is_finite() {
                return Err("non-finite JSON temperature".to_string());
            }
            Ok(val.round() as i32)
        }
        ExternalSensorFormat::Prometheus => {
            let want = metric
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .ok_or_else(|| "prometheus format requires metric name".to_string())?;
            let (want_name, label_filters): (&str, Vec<&str>) =
                if let Some((name_part, rest)) = want.split_once('{') {
                    let inner = rest.strip_suffix('}').unwrap_or(rest);
                    let filters = inner
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    (name_part.trim(), filters)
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
                if !label_filters.is_empty() {
                    let Some(open_brace) = line.find('{') else {
                        continue;
                    };
                    let Some(close_brace) = line.rfind('}') else {
                        continue;
                    };
                    if close_brace <= open_brace {
                        continue;
                    }
                    let labels_inner = &line[open_brace + 1..close_brace];
                    let all_labels_match = label_filters
                        .iter()
                        .all(|flt| labels_inner.split(',').any(|entry| entry.trim() == *flt));
                    if !all_labels_match {
                        continue;
                    }
                }
                // Parse value token after optional `{labels}`
                let value_part = if let Some(brace_end) = line.rfind('}') {
                    line[brace_end + 1..].trim()
                } else {
                    line[want_name.len()..].trim()
                };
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

/// Perform a lightweight HTTP/HTTPS `GET` for an external sensor endpoint.
pub fn fetch_url_body(url: &str, timeout_seconds: u64) -> Result<String, String> {
    let (scheme, host, port, path) = parse_url(url, "external_sensor.url", true, "/")?;
    let timeout = Duration::from_secs(timeout_seconds.max(1));

    if scheme == "https" {
        let child = Command::new("curl")
            .args([
                "-fsSL",
                "--max-time",
                &timeout_seconds.max(1).to_string(),
                url,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn curl for HTTPS sensor: {e}"))?;
        let output = child
            .wait_with_output()
            .map_err(|e| format!("curl wait failed: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "HTTPS sensor fetch failed (rc={})",
                output.status.code().unwrap_or(-1)
            ));
        }
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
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
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: dmfc-sensor/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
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

/// Spawn a lightweight background poller for all HTTP-sourced external sensors.
pub fn spawn_http_sensor_poller(
    targets: Vec<(String, ExternalSensorConfig)>,
    store: ExternalTempStore,
    poll_interval_seconds: u64,
    stop_flag: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let http_targets: Vec<(String, ExternalSensorConfig)> = targets
        .into_iter()
        .filter(|(_, cfg)| matches!(cfg.source, ExternalSensorSource::Http { .. }))
        .collect();
    if http_targets.is_empty() {
        return None;
    }

    let interval = Duration::from_secs(poll_interval_seconds.clamp(5, 60));
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            for (server_name, cfg) in &http_targets {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                if let ExternalSensorSource::Http {
                    ref url,
                    format,
                    ref metric,
                    ref json_path,
                    timeout_seconds,
                } = cfg.source
                {
                    match fetch_url_body(url, timeout_seconds).and_then(|body| {
                        parse_external_temp(&body, format, metric.as_deref(), json_path.as_deref())
                    }) {
                        Ok(temp_c) => {
                            store.record(server_name, &cfg.name, temp_c, now_epoch());
                        }
                        Err(err) => {
                            log_line(&format!(
                                "Warning: [{server_name}] external sensor '{}' poll failed ({err})",
                                cfg.name
                            ));
                        }
                    }
                }
            }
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
