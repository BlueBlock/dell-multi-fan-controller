use crate::config::{
    ControlStrategy, ControllerConfig, DebugLogMode, FanBand, HaConfig, SecretString, ServerConfig,
};
use crate::controller::log_line;
use crate::ipmi::{IpmiRunner, IpmitoolRunner};
use crate::probe::{run_probe, ProbeReport};
use crate::telemetry::{FanReading, HistoryPoint, HostTickSnapshot, TelemetryState};
use jiff::{SignedDuration, ZonedDateTime};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EMBEDDED_INDEX_HTML: &str = include_str!("../web/index.html");
const MAX_HTTP_HEADER_BYTES: usize = 8192;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub cache_control: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn html(body: &str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            cache_control: "no-cache",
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
            body: body.into_bytes(),
        }
    }

    pub fn json(status_code: u16, status_text: &'static str, payload: &Value) -> Self {
        Self {
            status_code,
            status_text,
            content_type: "application/json; charset=utf-8",
            cache_control: "no-store",
            body: serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn to_http_bytes(&self, head_only: bool) -> Vec<u8> {
        let header = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Cache-Control: {}\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\n\
             Referrer-Policy: no-referrer\r\n\
             Connection: close\r\n\r\n",
            self.status_code,
            self.status_text,
            self.content_type,
            self.body.len(),
            self.cache_control
        );
        let mut out = header.into_bytes();
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

pub struct WebContext {
    pub telemetry: Arc<RwLock<TelemetryState>>,
    pub servers: Arc<Vec<ServerConfig>>,
    pub default_timeout_seconds: u64,
    pub demo_mode: bool,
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
        enabled: true,
        monitor_only: server_index == 2,
        idrac_host: "192.0.2.10".to_string(),
        idrac_username: "root".to_string(),
        idrac_password: SecretString::new("demo"),
        hysteresis_down_c: 2,
        min_step_hold_seconds: 180,
        emergency_threshold_c: 72,
        emergency_release_delta_c: 4,
        reassert_static_every_loops: 10,
        pre_static_raw_commands: Vec::new(),
        pre_static_raw_required: false,
        force_static_mode: true,
        shutdown_fan_pct: Some(25),
        max_fan_rpm_guard: Some(9000),
        command_timeout_seconds: None,
        max_step_down_bands: None,
        auto_damp_hunting: true,
        predictive_lead_seconds: 0,
        inlet_temp_boost_threshold_c: None,
        inlet_fan_offset_pct: 5,
        control_strategy: ControlStrategy::Curve,
        pid: None,
        fan_curve: vec![FanBand {
            temp_gte_c: 0,
            fan_pct: 10,
        }],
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
    if method != "GET" && method != "HEAD" {
        return HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": "Web UI is strictly read-only (GET/HEAD only)"}),
        );
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let now = now_epoch_seconds();

    match path {
        "/" | "/index.html" => HttpResponse::html(EMBEDDED_INDEX_HTML),
        "/healthz" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            let (healthy, payload) = guard.liveness_check(now);
            if healthy {
                HttpResponse::json(200, "OK", &payload)
            } else {
                HttpResponse::json(503, "Service Unavailable", &payload)
            }
        }
        "/metrics" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            HttpResponse::text(
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                guard.prometheus_metrics(now),
            )
        }
        "/api/status" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            HttpResponse::json(200, "OK", &guard.status_json(now))
        }
        "/api/events" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            HttpResponse::json(200, "OK", &json!({"events": guard.events}))
        }
        "/api/history" => {
            let server_idx = parse_query_param(query, "server")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let minutes = parse_query_param(query, "minutes")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(60)
                .min(1440);
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            match guard.history_json(server_idx, minutes, now) {
                Some(payload) => HttpResponse::json(200, "OK", &payload),
                None => {
                    HttpResponse::json(404, "Not Found", &json!({"error": "unknown server index"}))
                }
            }
        }
        "/api/summary" => {
            let guard = ctx.telemetry.read().unwrap_or_else(|e| e.into_inner());
            let md = guard.build_scrubbed_summary(&ctx.servers);
            HttpResponse::json(200, "OK", &json!({"markdown": md}))
        }
        _ if path.starts_with("/api/probe/") => {
            let idx_str = path.trim_start_matches("/api/probe/");
            let Ok(idx) = idx_str.parse::<usize>() else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": "invalid server index"}),
                );
            };
            let Some(server) = ctx.servers.get(idx) else {
                return HttpResponse::json(
                    404,
                    "Not Found",
                    &json!({"error": "unknown server index"}),
                );
            };

            let report = if ctx.demo_mode {
                demo_probe_report(idx)
            } else {
                let timeout = server.effective_timeout(ctx.default_timeout_seconds);
                run_probe(runner, server, timeout)
            };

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
        _ => HttpResponse::json(404, "Not Found", &json!({"error": "not found"})),
    }
}

fn handle_client(mut stream: TcpStream, ctx: Arc<WebContext>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut buf = vec![0u8; MAX_HTTP_HEADER_BYTES];
    let mut total = 0usize;
    loop {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n")
                    || total >= MAX_HTTP_HEADER_BYTES
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    if total == 0 {
        return;
    }

    let req_text = String::from_utf8_lossy(&buf[..total]);
    let first_line = req_text.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    let runner = IpmitoolRunner::default();
    let resp = route_request(method, target, &ctx, &runner);
    let bytes = resp.to_http_bytes(method == "HEAD");
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

/// Spawn the background Web UI HTTP server thread. Returns the bound address if started successfully.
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

    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let c = Arc::clone(&ctx);
                    thread::spawn(move || handle_client(stream, c));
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
    });

    Ok((actual_addr, handle))
}

/// Build realistic RFC 5737 simulated servers + 6h history for `--demo-ui` preview/development mode.
pub fn build_demo_fixture() -> (ControllerConfig, Vec<ServerConfig>, TelemetryState) {
    let ctrl = ControllerConfig {
        loop_interval_seconds: 5,
        command_timeout_seconds: 20,
        max_runtime_minutes: 0,
        debug_log_path: None,
        debug_log_max_mb: 10,
        debug_log_max_files: 3,
        debug_log_mode: DebugLogMode::All,
        web_ui_enabled: true,
        web_ui_bind: "127.0.0.1:8080".to_string(),
        config_watch_seconds: 0,
        mqtt: None,
        ha: HaConfig::default(),
        webhooks: Vec::new(),
    };

    let servers = vec![
        ServerConfig {
            name: "compute-1u-01".to_string(),
            enabled: true,
            monitor_only: false,
            idrac_host: "192.0.2.10".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            emergency_threshold_c: 74,
            emergency_release_delta_c: 4,
            reassert_static_every_loops: 10,
            pre_static_raw_commands: Vec::new(),
            pre_static_raw_required: false,
            force_static_mode: true,
            shutdown_fan_pct: Some(25),
            max_fan_rpm_guard: Some(9000),
            command_timeout_seconds: None,
            max_step_down_bands: Some(1),
            auto_damp_hunting: true,
            predictive_lead_seconds: 30,
            inlet_temp_boost_threshold_c: Some(30),
            inlet_fan_offset_pct: 5,
            control_strategy: ControlStrategy::Curve,
            pid: None,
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
        },
        ServerConfig {
            name: "storage-2u-nvme".to_string(),
            enabled: true,
            monitor_only: false,
            idrac_host: "192.0.2.11".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            emergency_threshold_c: 72,
            emergency_release_delta_c: 4,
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
            pre_static_raw_required: false,
            force_static_mode: true,
            shutdown_fan_pct: Some(30),
            max_fan_rpm_guard: Some(11500),
            command_timeout_seconds: None,
            max_step_down_bands: Some(1),
            auto_damp_hunting: true,
            predictive_lead_seconds: 30,
            inlet_temp_boost_threshold_c: Some(30),
            inlet_fan_offset_pct: 5,
            control_strategy: ControlStrategy::Curve,
            pid: None,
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
        },
        ServerConfig {
            name: "compute-14g-idrac9".to_string(),
            enabled: true,
            monitor_only: true,
            idrac_host: "192.0.2.12".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            emergency_threshold_c: 76,
            emergency_release_delta_c: 4,
            reassert_static_every_loops: 10,
            pre_static_raw_commands: Vec::new(),
            pre_static_raw_required: false,
            force_static_mode: false,
            shutdown_fan_pct: None,
            max_fan_rpm_guard: None,
            command_timeout_seconds: None,
            max_step_down_bands: None,
            auto_damp_hunting: true,
            predictive_lead_seconds: 0,
            inlet_temp_boost_threshold_c: None,
            inlet_fan_offset_pct: 5,
            control_strategy: ControlStrategy::Curve,
            pid: None,
            fan_curve: Vec::new(),
        },
        ServerConfig {
            name: "remote-standby-01".to_string(),
            enabled: true,
            monitor_only: false,
            idrac_host: "198.51.100.20".to_string(),
            idrac_username: "root".to_string(),
            idrac_password: SecretString::new("demo-only"),
            hysteresis_down_c: 2,
            min_step_hold_seconds: 180,
            emergency_threshold_c: 72,
            emergency_release_delta_c: 4,
            reassert_static_every_loops: 10,
            pre_static_raw_commands: Vec::new(),
            pre_static_raw_required: false,
            force_static_mode: false,
            shutdown_fan_pct: None,
            max_fan_rpm_guard: Some(9000),
            command_timeout_seconds: Some(45),
            max_step_down_bands: None,
            auto_damp_hunting: true,
            predictive_lead_seconds: 0,
            inlet_temp_boost_threshold_c: None,
            inlet_fan_offset_pct: 5,
            control_strategy: ControlStrategy::Curve,
            pid: None,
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
        });

        // remote-standby-01
        state.servers[3].push_history(HistoryPoint {
            ts,
            epoch: ep,
            mode: "skip".into(),
            reason: "no-cpu-sensors".into(),
            cpu_temp_c: None,
            cpu_temps_c: BTreeMap::new(),
            inlet_temp_c: Some(21),
            exhaust_temp_c: Some(23),
            fan_pct: None,
            band_index: None,
            max_fan_rpm: Some(1920),
        });
    }

    tick_demo_state(&mut state, 0);
    for srv in &servers {
        state.refresh_curve_advice(srv);
    }
    (ctrl, servers, state)
}

pub fn tick_demo_state(state: &mut TelemetryState, tick: u64) {
    let now = now_epoch_seconds();
    let phase = (tick as f64) * 0.35;

    // Server 0: compute-1u-01 (6 dual-rotor 1U fans)
    let c1_temp = (56.0 + phase.sin() * 5.0).round() as i32;
    let (c1_band, c1_pct, c1_floor) = if c1_temp >= 60 {
        (2, 20, 60)
    } else if c1_temp >= 54 {
        (1, 14, 54)
    } else {
        (0, 10, 0)
    };
    let c1_base_rpm = 2600 + u32::from(c1_pct) * 108;
    let c1_fans = vec![
        FanReading {
            name: "Fan1A".into(),
            rpm: c1_base_rpm,
        },
        FanReading {
            name: "Fan1B".into(),
            rpm: c1_base_rpm + 120,
        },
        FanReading {
            name: "Fan2A".into(),
            rpm: c1_base_rpm - 60,
        },
        FanReading {
            name: "Fan2B".into(),
            rpm: c1_base_rpm + 60,
        },
        FanReading {
            name: "Fan3A".into(),
            rpm: c1_base_rpm + 120,
        },
        FanReading {
            name: "Fan3B".into(),
            rpm: c1_base_rpm,
        },
    ];
    let c1_reason = if tick == 0 {
        "startup-init"
    } else if tick % 6 == 3 {
        "band up"
    } else {
        "hold band"
    };
    state.record_tick(
        "compute-1u-01",
        HostTickSnapshot {
            mode: "static".into(),
            reason: c1_reason.into(),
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
            fans: c1_fans,
            last_change_epoch: now - 75.0,
            loops_since_reassert: (tick % 10) as u32,
            adaptive_damping_level: 0,
            effective_hysteresis_c: 2,
            effective_dwell_seconds: 180,
            reversals_1h: 0,
            tuning_suggestion: None,
            temp_slope_c_per_min: 0.4,
            inlet_boost_active: false,
        },
        now,
    );

    // Server 1: storage-2u-nvme (6 2U fans, occasional RPM-guard demonstration)
    let c2_temp = (62.0 + (phase + 0.8).cos() * 3.5).round() as i32;
    let (c2_band, c2_pct, c2_floor) = if c2_temp >= 64 {
        (3, 55, 64)
    } else {
        (2, 42, 58)
    };
    let guard_spike = tick == 0 || tick % 12 == 5;
    let c2_base_rpm = if guard_spike {
        11880
    } else {
        3200 + u32::from(c2_pct) * 105
    };
    let c2_fans = vec![
        FanReading {
            name: "Fan1".into(),
            rpm: c2_base_rpm,
        },
        FanReading {
            name: "Fan2".into(),
            rpm: c2_base_rpm + 120,
        },
        FanReading {
            name: "Fan3".into(),
            rpm: c2_base_rpm - 120,
        },
        FanReading {
            name: "Fan4".into(),
            rpm: c2_base_rpm,
        },
        FanReading {
            name: "Fan5".into(),
            rpm: c2_base_rpm + 60,
        },
        FanReading {
            name: "Fan6".into(),
            rpm: c2_base_rpm - 60,
        },
    ];
    state.record_tick(
        "storage-2u-nvme",
        HostTickSnapshot {
            mode: "static".into(),
            reason: if guard_spike {
                "hold band-rpm-guard-reassert".into()
            } else {
                "hold band-reassert".into()
            },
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
            fans: c2_fans,
            last_change_epoch: now - 240.0,
            loops_since_reassert: 0,
            adaptive_damping_level: 1,
            effective_hysteresis_c: 3,
            effective_dwell_seconds: 360,
            reversals_1h: 3,
            tuning_suggestion: Some(
                "Oscillating between Band 1 (52C->32%) and Band 2 (58C->42%): try \"hysteresis_down_c\": 3, \"min_step_hold_seconds\": 360, or insert intermediate band {\"temp_gte_c\": 55, \"fan_pct\": 37}".into(),
            ),
            temp_slope_c_per_min: 1.2,
            inlet_boost_active: false,
        },
        now,
    );

    // Server 2: compute-14g-idrac9 (14G PowerEdge R740 on iDRAC9 7.00 in monitor-only mode)
    let c4_temp = (51.0 + (phase * 0.7 + 1.5).sin() * 3.0).round() as i32;
    let c4_base_rpm = 5900 + ((c4_temp - 46).max(0) as u32) * 120;
    let c4_fans = vec![
        FanReading {
            name: "Fan1".into(),
            rpm: c4_base_rpm,
        },
        FanReading {
            name: "Fan2".into(),
            rpm: c4_base_rpm + 120,
        },
        FanReading {
            name: "Fan3".into(),
            rpm: c4_base_rpm - 60,
        },
        FanReading {
            name: "Fan4".into(),
            rpm: c4_base_rpm,
        },
        FanReading {
            name: "Fan5".into(),
            rpm: c4_base_rpm + 60,
        },
        FanReading {
            name: "Fan6".into(),
            rpm: c4_base_rpm - 60,
        },
    ];
    state.record_tick(
        "compute-14g-idrac9",
        HostTickSnapshot {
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
            fan_pct: 0,
            band_index: 0,
            band_floor_c: 0,
            max_fan_rpm: c4_fans.iter().map(|f| f.rpm).max(),
            fans: c4_fans,
            last_change_epoch: 0.0,
            loops_since_reassert: 0,
            adaptive_damping_level: 0,
            effective_hysteresis_c: 2,
            effective_dwell_seconds: 180,
            reversals_1h: 0,
            tuning_suggestion: None,
            temp_slope_c_per_min: 0.2,
            inlet_boost_active: false,
        },
        now,
    );

    // Server 3: remote-standby-01 (powered off / standby)
    let c3_fans = vec![
        FanReading {
            name: "Fan1".into(),
            rpm: 1920,
        },
        FanReading {
            name: "Fan2".into(),
            rpm: 1920,
        },
    ];
    state.record_tick(
        "remote-standby-01",
        HostTickSnapshot {
            mode: "skip".into(),
            reason: "no-cpu-sensors".into(),
            cpu_temp_c: None,
            cpu_temps: Vec::new(),
            cpu_temps_c: BTreeMap::new(),
            inlet_temp_c: Some(21),
            exhaust_temp_c: Some(23),
            fan_pct: 10,
            band_index: 0,
            band_floor_c: 0,
            max_fan_rpm: Some(1920),
            fans: c3_fans,
            last_change_epoch: 0.0,
            loops_since_reassert: 0,
            adaptive_damping_level: 0,
            effective_hysteresis_c: 2,
            effective_dwell_seconds: 180,
            reversals_1h: 0,
            tuning_suggestion: None,
            temp_slope_c_per_min: 0.0,
            inlet_boost_active: false,
        },
        now,
    );
}
