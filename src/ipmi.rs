use crate::config::ServerConfig;
use crate::controller::log_line;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub trait IpmiRunner {
    fn run(
        &self,
        server: &ServerConfig,
        args: &[&str],
        timeout_seconds: u64,
    ) -> Result<String, String>;
}

/// Build the `ipmitool` argv list. Password is never placed on argv; `-E` reads `IPMI_PASSWORD`.
pub fn build_ipmitool_args(server: &ServerConfig, args: &[&str]) -> Vec<String> {
    let mut cmd_args = Vec::with_capacity(7 + args.len());
    cmd_args.push("-I".to_string());
    cmd_args.push("lanplus".to_string());
    cmd_args.push("-H".to_string());
    cmd_args.push(server.idrac_host.clone());
    cmd_args.push("-U".to_string());
    cmd_args.push(server.idrac_username.clone());
    cmd_args.push("-E".to_string());
    for arg in args {
        cmd_args.push((*arg).to_string());
    }
    cmd_args
}

#[derive(Debug, Default, Clone)]
pub struct IpmitoolRunner {
    stop_flag: Option<Arc<AtomicBool>>,
}

impl IpmitoolRunner {
    pub fn with_stop_flag(stop_flag: Arc<AtomicBool>) -> Self {
        Self {
            stop_flag: Some(stop_flag),
        }
    }
}

impl IpmiRunner for IpmitoolRunner {
    fn run(
        &self,
        server: &ServerConfig,
        args: &[&str],
        timeout_seconds: u64,
    ) -> Result<String, String> {
        let cmd_args = build_ipmitool_args(server, args);

        let mut child = Command::new("ipmitool")
            .args(&cmd_args)
            .env("IPMI_PASSWORD", server.idrac_password.expose())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn ipmitool: {e}"))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_handle = thread::spawn(move || {
            let mut buf = String::new();
            if let Some(mut pipe) = stdout_pipe {
                let _ = pipe.read_to_string(&mut buf);
            }
            buf
        });

        let stderr_handle = thread::spawn(move || {
            let mut buf = String::new();
            if let Some(mut pipe) = stderr_pipe {
                let _ = pipe.read_to_string(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + Duration::from_secs(timeout_seconds.max(1));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if self
                        .stop_flag
                        .as_ref()
                        .is_some_and(|f| f.load(Ordering::SeqCst))
                    {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err("ipmitool aborted due to shutdown signal".to_string());
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(format!(
                            "ipmitool timed out after {timeout_seconds}s cmd=ipmitool {}",
                            cmd_args.join(" ")
                        ));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("failed waiting on ipmitool: {e}"));
                }
            }
        };

        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();

        if !status.success() {
            let rc = status.code().unwrap_or(-1);
            return Err(format!("ipmitool failed rc={rc} stderr={}", stderr.trim()));
        }

        Ok(stdout)
    }
}

fn parse_sdr_columns(line: &str) -> Option<(&str, &str, &str)> {
    let mut parts = line.splitn(5, '|');
    let name = parts.next()?.trim();
    let sensor_id = parts.next()?.trim();
    let status = parts.next()?.trim();
    let entity = parts.next()?.trim();
    let reading = parts.next()?.trim();

    if name.is_empty() || status.is_empty() || entity.is_empty() || reading.is_empty() {
        return None;
    }

    // Sensor ID must match `[0-9A-Fa-f]+h` (case-insensitive)
    let hex_part = sensor_id
        .strip_suffix('h')
        .or_else(|| sensor_id.strip_suffix('H'))?;
    if hex_part.is_empty() || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }

    // Status word must match `\w+`
    if !status
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }

    // Entity must match `[0-9.]+`
    if !entity.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }

    Some((name, entity, reading))
}

fn parse_reading_temp(reading: &str) -> Option<i32> {
    let bytes = reading.as_bytes();
    let mut idx = 0;
    if bytes.get(idx) == Some(&b'-') {
        idx += 1;
    }
    let digits_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == digits_start {
        return None;
    }

    let num_str = &reading[..idx];
    let rest = &reading[idx..];

    // Must have at least one whitespace before "degrees C"
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let unit = rest.trim_start();
    if unit.len() < "degrees c".len() {
        return None;
    }
    if !unit[.."degrees c".len()].eq_ignore_ascii_case("degrees c") {
        return None;
    }

    num_str.parse::<i32>().ok()
}

fn parse_reading_rpm(reading: &str) -> Option<u32> {
    let bytes = reading.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == 0 {
        return None;
    }

    let num_str = &reading[..idx];
    let rest = &reading[idx..];

    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let unit = rest.trim_start();
    if unit.len() < 3 || !unit[..3].eq_ignore_ascii_case("rpm") {
        return None;
    }

    num_str.parse::<u32>().ok()
}

/// List of `(sensor_label, temp_c)` temperature readings parsed from IPMI SDR output.
pub type TempSensorList = Vec<(String, i32)>;

/// Parse CPU-zone temperature sensors as `(sensor_label, temp_c)` pairs alongside all temperature
/// SDR readings.
///
/// Dell PowerEdge iDRAC SDR tables commonly label every CPU sensor generically as `Temp` with
/// IPMI entity IDs `3.1`, `3.2`, etc. When `name` is `"Temp"` (case-insensitive) and `entity`
/// starts with `"3."`, this normalizes labels to `CPU1`, `CPU2`, ... so multi-socket readings
/// never collide in JSON maps, Prometheus labels, or the Web UI. Any remaining duplicate labels
/// are deterministically disambiguated (`<label> 1`, `<label> 2`, ...).
pub fn parse_temperature_sensors(sdr_output: &str) -> (TempSensorList, TempSensorList) {
    let mut cpu_zone: Vec<(String, i32)> = Vec::new();
    let mut all_temps: Vec<(String, i32)> = Vec::new();

    for line in sdr_output.lines() {
        let Some((name, entity, reading)) = parse_sdr_columns(line) else {
            continue;
        };
        let Some(temp) = parse_reading_temp(reading) else {
            continue;
        };

        let lower_name = name.to_ascii_lowercase();
        all_temps.push((name.to_string(), temp));

        // Prefer CPU-like sensors. On Dell, entity 3.x commonly maps to CPU zone.
        if lower_name.contains("cpu") || entity.starts_with("3.") {
            let label = if name.eq_ignore_ascii_case("temp") {
                match entity.strip_prefix("3.") {
                    Some(idx) if !idx.is_empty() && idx.chars().all(|c| c.is_ascii_digit()) => {
                        format!("CPU{idx}")
                    }
                    _ => format!("CPU{}", cpu_zone.len() + 1),
                }
            } else {
                name.to_string()
            };
            cpu_zone.push((label, temp));
        }
    }

    if cpu_zone.is_empty() {
        cpu_zone = all_temps
            .iter()
            .filter(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                !lower.contains("inlet") && !lower.contains("exhaust") && !lower.contains("ambient")
            })
            .cloned()
            .collect();
    }

    let mut totals: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (label, _) in &cpu_zone {
        *totals.entry(label.clone()).or_insert(0) += 1;
    }
    if totals.values().any(|&c| c > 1) {
        let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (label, _) in &mut cpu_zone {
            if totals.get(label).copied().unwrap_or(0) > 1 {
                let n = seen.entry(label.clone()).or_insert(0);
                *n += 1;
                *label = format!("{label} {n}");
            }
        }
    }

    (cpu_zone, all_temps)
}

pub fn parse_temperatures(sdr_output: &str) -> (Vec<i32>, Vec<(String, i32)>) {
    let (cpu_sensors, all_temps) = parse_temperature_sensors(sdr_output);
    (cpu_sensors.into_iter().map(|(_, t)| t).collect(), all_temps)
}

pub fn parse_fan_rpms(sdr_output: &str) -> Vec<(String, u32)> {
    let mut fans = Vec::new();
    for line in sdr_output.lines() {
        let Some((name, _entity, reading)) = parse_sdr_columns(line) else {
            continue;
        };
        let Some(rpm) = parse_reading_rpm(reading) else {
            continue;
        };
        fans.push((name.to_string(), rpm));
    }
    fans
}

/// Detect IPMI completion codes / messages returned by newer iDRAC9 (`>= 3.34.34.34`) and iDRAC10
/// firmware when raw manual fan control (`0x30 0x30`) is blocked.
pub fn is_raw_fan_control_rejected(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("rsp=0xc1")
        || lower.contains("rsp=0xd4")
        || lower.contains("rsp=0xc9")
        || lower.contains("invalid command")
        || lower.contains("insufficient privilege")
        || lower.contains("command disabled")
        || lower.contains("command not supported")
        || lower.contains("parameter out of range")
}

fn annotate_manual_fan_write_error(err: String) -> String {
    if is_raw_fan_control_rejected(&err) {
        format!(
            "manual fan control (0x30 0x30) rejected by iDRAC firmware ({err}) - iDRAC9 >= 3.34.34.34 and iDRAC10 block raw manual fan writes; set \"monitor_only\": true for read-only telemetry or see COMPATIBILITY.md"
        )
    } else {
        err
    }
}

pub fn apply_dell_dynamic<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    timeout_seconds: u64,
) -> Result<(), String> {
    runner
        .run(
            server,
            &["raw", "0x30", "0x30", "0x01", "0x01"],
            timeout_seconds,
        )
        .map(|_| ())
        .map_err(annotate_manual_fan_write_error)
}

pub fn apply_user_static<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    fan_pct: u8,
    timeout_seconds: u64,
) -> Result<(), String> {
    let fan_hex = format!("0x{fan_pct:02x}");

    // Some systems with third-party PCIe/NVMe cards need an OEM pre-command
    // before manual fan writes, otherwise iDRAC can force aggressive auto cooling.
    for raw_seq in &server.pre_static_raw_commands {
        let mut args: Vec<&str> = Vec::with_capacity(1 + raw_seq.len());
        args.push("raw");
        for byte in raw_seq {
            args.push(byte.as_str());
        }
        if let Err(err) = runner.run(server, &args, timeout_seconds) {
            let msg = format!(
                "[{}] pre-static-raw-failed seq={} err={err}",
                server.name,
                raw_seq.join(" ")
            );
            if server.pre_static_raw_required {
                return Err(msg);
            }
            log_line(&msg);
        }
    }

    runner
        .run(
            server,
            &["raw", "0x30", "0x30", "0x01", "0x00"],
            timeout_seconds,
        )
        .map_err(annotate_manual_fan_write_error)?;
    runner
        .run(
            server,
            &["raw", "0x30", "0x30", "0x02", "0xff", &fan_hex],
            timeout_seconds,
        )
        .map_err(annotate_manual_fan_write_error)?;
    Ok(())
}
