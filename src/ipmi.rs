use crate::auth::random_bytes;
use crate::config::{
    BmcVendor, FanZoneConfig, IpmiInterface, IpmiPrivilegeLevel, SecretString, ServerConfig,
};
use crate::controller::log_line;
use std::io::{Read, Write};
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

    /// Execute multiple `ipmitool` commands in one RMCP+ session when `server.ipmi_batch_mode`
    /// is enabled, falling back cleanly to sequential `run()` calls on mocks or BMC quirks.
    fn run_batch(
        &self,
        server: &ServerConfig,
        commands: &[&[&str]],
        timeout_seconds: u64,
    ) -> Result<String, String> {
        let mut combined = String::new();
        for cmd in commands {
            let out = self.run(server, cmd, timeout_seconds)?;
            combined.push_str(&out);
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
        }
        Ok(combined)
    }

    /// Execute a multi-line `ipmitool shell` script piped strictly over stdin so sensitive values
    /// (such as newly provisioned IPMI user passwords) never appear on process `argv`.
    fn run_stdin_script(
        &self,
        server: &ServerConfig,
        lines: &[String],
        timeout_seconds: u64,
    ) -> Result<String, String> {
        let mut combined = String::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("exit") {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            let out = self.run(server, &parts, timeout_seconds)?;
            combined.push_str(&out);
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
        }
        Ok(combined)
    }

    /// Optional hardware settle delay after BMC fan-mode transitions or between raw zone writes.
    /// Defaults to a no-op so `MockIpmi` unit tests remain instant; `IpmitoolRunner` sleeps
    /// interruptibly while checking its shutdown stop flag.
    fn settle_delay(&self, _duration: Duration) {}
}

/// Build the `ipmitool` argv list. Password is never placed on argv; `-E` reads `IPMI_PASSWORD`.
/// Supports remote `lanplus` (with optional `-C <cipher>` and `-p <port>`) and local in-band `open`.
pub fn build_ipmitool_args(server: &ServerConfig, args: &[&str]) -> Vec<String> {
    if server.ipmi_interface == IpmiInterface::Open {
        let mut cmd_args = Vec::with_capacity(2 + args.len());
        cmd_args.push("-I".to_string());
        cmd_args.push("open".to_string());
        for arg in args {
            cmd_args.push((*arg).to_string());
        }
        return cmd_args;
    }

    let mut cmd_args = Vec::with_capacity(11 + args.len());
    cmd_args.push("-I".to_string());
    cmd_args.push("lanplus".to_string());
    cmd_args.push("-H".to_string());
    cmd_args.push(server.idrac_host.clone());
    if let Some(port) = server.ipmi_port {
        cmd_args.push("-p".to_string());
        cmd_args.push(port.to_string());
    }
    if let Some(cipher) = server.ipmi_cipher_suite {
        cmd_args.push("-C".to_string());
        cmd_args.push(cipher.to_string());
    }
    if let Some(priv_level) = server.ipmi_privilege_level {
        cmd_args.push("-L".to_string());
        cmd_args.push(priv_level.ipmitool_flag().to_string());
    }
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

    fn execute_with_stdin(
        &self,
        server: &ServerConfig,
        cmd_args: &[String],
        stdin_payload: Option<&str>,
        timeout_seconds: u64,
    ) -> Result<String, String> {
        let mut cmd = Command::new("ipmitool");
        cmd.args(cmd_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if server.ipmi_interface == IpmiInterface::Lanplus {
            cmd.env("IPMI_PASSWORD", server.idrac_password.expose());
        }
        if stdin_payload.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn ipmitool: {e}"))?;

        if let Some(payload) = stdin_payload {
            if let Some(mut stdin_pipe) = child.stdin.take() {
                let _ = stdin_pipe.write_all(payload.as_bytes());
                let _ = stdin_pipe.flush();
            }
        }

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

impl IpmiRunner for IpmitoolRunner {
    fn settle_delay(&self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            if self
                .stop_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::SeqCst))
            {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }

    fn run(
        &self,
        server: &ServerConfig,
        args: &[&str],
        timeout_seconds: u64,
    ) -> Result<String, String> {
        let cmd_args = build_ipmitool_args(server, args);
        self.execute_with_stdin(server, &cmd_args, None, timeout_seconds)
    }

    fn run_batch(
        &self,
        server: &ServerConfig,
        commands: &[&[&str]],
        timeout_seconds: u64,
    ) -> Result<String, String> {
        if !server.ipmi_batch_mode || commands.len() <= 1 {
            let mut combined = String::new();
            for cmd in commands {
                let out = self.run(server, cmd, timeout_seconds)?;
                combined.push_str(&out);
                if !combined.ends_with('\n') {
                    combined.push('\n');
                }
            }
            return Ok(combined);
        }

        let mut script = String::new();
        for cmd in commands {
            script.push_str(&cmd.join(" "));
            script.push('\n');
        }
        script.push_str("exit\n");

        let cmd_args = build_ipmitool_args(server, &["shell"]);
        match self.execute_with_stdin(server, &cmd_args, Some(&script), timeout_seconds) {
            Ok(out) if !out.trim().is_empty() => Ok(out),
            _ => {
                // Graceful automatic fallback to sequential calls if a BMC quirk rejects shell mode.
                let mut combined = String::new();
                for cmd in commands {
                    let out = self.run(server, cmd, timeout_seconds)?;
                    combined.push_str(&out);
                    if !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                }
                Ok(combined)
            }
        }
    }

    fn run_stdin_script(
        &self,
        server: &ServerConfig,
        lines: &[String],
        timeout_seconds: u64,
    ) -> Result<String, String> {
        let mut script = String::new();
        for line in lines {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                script.push_str(trimmed);
                script.push('\n');
            }
        }
        if !script.ends_with("exit\n") {
            script.push_str("exit\n");
        }
        let cmd_args = build_ipmitool_args(server, &["shell"]);
        self.execute_with_stdin(server, &cmd_args, Some(&script), timeout_seconds)
    }
}

fn parse_sdr_columns_with_status(line: &str) -> Option<(&str, &str, &str, &str)> {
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

    Some((name, status, entity, reading))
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

/// Parsed fan SDR sensor with RPM and hardware health status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFan {
    pub name: String,
    pub rpm: u32,
    pub status: String,
    pub degraded: bool,
}

fn is_degraded_sdr_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "cr" | "nc" | "nr" | "lcr" | "lnr" | "lnc" | "ucr" | "unr" | "unc"
    )
}

/// Parse CPU-zone (or custom `control_sensors`) temperature sensors alongside all temperature
/// SDR readings.
pub fn parse_temperature_sensors_with_filter(
    sdr_output: &str,
    control_sensors: &[String],
) -> (TempSensorList, TempSensorList) {
    let mut cpu_zone: Vec<(String, i32)> = Vec::new();
    let mut all_temps: Vec<(String, i32)> = Vec::new();
    let custom_patterns: Vec<String> = control_sensors
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    for line in sdr_output.lines() {
        let Some((name, _status, entity, reading)) = parse_sdr_columns_with_status(line) else {
            continue;
        };
        let Some(temp) = parse_reading_temp(reading) else {
            continue;
        };

        let lower_name = name.to_ascii_lowercase();
        all_temps.push((name.to_string(), temp));

        if !custom_patterns.is_empty() {
            if custom_patterns.iter().any(|p| lower_name.contains(p)) {
                cpu_zone.push((name.to_string(), temp));
            }
        } else if entity.starts_with("3.")
            || (lower_name.contains("cpu") && !lower_name.contains("vrm"))
        {
            // Prefer CPU-like sensors. Entity 3.x maps to Processor; exclude VRM sensors
            // (e.g., Supermicro `VcpuVRM Temp` on entity 8.x) from auto-detected CPU sockets.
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

    if cpu_zone.is_empty() && custom_patterns.is_empty() {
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

/// Parse CPU-zone temperature sensors as `(sensor_label, temp_c)` pairs alongside all temperature
/// SDR readings.
pub fn parse_temperature_sensors(sdr_output: &str) -> (TempSensorList, TempSensorList) {
    parse_temperature_sensors_with_filter(sdr_output, &[])
}

pub fn parse_temperatures(sdr_output: &str) -> (Vec<i32>, Vec<(String, i32)>) {
    let (cpu_sensors, all_temps) = parse_temperature_sensors(sdr_output);
    (cpu_sensors.into_iter().map(|(_, t)| t).collect(), all_temps)
}

/// Parse fan sensors including SDR health status (`ok`, `nc`, `cr`, `nr`) and `0 RPM` stall detection.
pub fn parse_fan_sensors(sdr_output: &str) -> Vec<ParsedFan> {
    let mut fans = Vec::new();
    for line in sdr_output.lines() {
        let Some((name, status, _entity, reading)) = parse_sdr_columns_with_status(line) else {
            continue;
        };
        let status_degraded = is_degraded_sdr_status(status);
        if let Some(rpm) = parse_reading_rpm(reading) {
            fans.push(ParsedFan {
                name: name.to_string(),
                rpm,
                status: status.to_string(),
                degraded: status_degraded || rpm == 0,
            });
        } else if status_degraded && name.to_ascii_lowercase().contains("fan") {
            // A populated fan sensor reporting critical/non-recoverable status with "No Reading".
            fans.push(ParsedFan {
                name: name.to_string(),
                rpm: 0,
                status: status.to_string(),
                degraded: true,
            });
        }
    }
    fans
}

pub fn parse_fan_rpms(sdr_output: &str) -> Vec<(String, u32)> {
    parse_fan_sensors(sdr_output)
        .into_iter()
        .map(|f| (f.name, f.rpm))
        .collect()
}

/// Host chassis power state reported by `ipmitool chassis power status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChassisPowerState {
    On,
    Off,
}

impl ChassisPowerState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChassisPowerState::On => "on",
            ChassisPowerState::Off => "off",
        }
    }
}

/// Parse `ipmitool chassis power status` output (`Chassis Power is on` / `Chassis Power is off`).
pub fn parse_chassis_power_status(raw: &str) -> Option<ChassisPowerState> {
    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some((_, rhs)) = lower.split_once("chassis power is") {
            let token: String = rhs
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            match token.as_str() {
                "on" => return Some(ChassisPowerState::On),
                "off" => return Some(ChassisPowerState::Off),
                _ => {}
            }
        }
    }
    None
}

/// Parse instantaneous system power consumption (Watts) from either:
/// - `ipmitool dcmi power reading` (`Instantaneous power reading: 129 Watts`), OR
/// - `ipmitool sdr type current` (`Pwr Consumption | 76h | ok | 7.1 | 129 Watts`).
pub fn parse_power_watts(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("instantaneous power reading") {
            if let Some((_, rhs)) = line.split_once(':') {
                let digits: String = rhs
                    .trim()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(w) = digits.parse::<u32>() {
                    return Some(w);
                }
            }
        }
        if lower.contains("watts") && (lower.contains("pwr") || lower.contains("power")) {
            for part in line.split('|') {
                let trimmed = part.trim();
                if trimmed.to_ascii_lowercase().contains("watts") {
                    let digits: String =
                        trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(w) = digits.parse::<u32>() {
                        return Some(w);
                    }
                }
            }
        }
    }
    None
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

/// Compute effective per-fan duty percentage for one `FanZoneConfig` given a base chassis duty.
pub fn compute_zone_fan_pct(zone: &FanZoneConfig, base_fan_pct: u8) -> u8 {
    let shifted = (i32::from(base_fan_pct) + i32::from(zone.offset_pct)).clamp(1, 100) as u8;
    let min_b = zone.min_pct.unwrap_or(1);
    let max_b = zone.max_pct.unwrap_or(100).max(min_b);
    shifted.clamp(min_b, max_b)
}

pub fn apply_user_static<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    fan_pct: u8,
    timeout_seconds: u64,
) -> Result<(), String> {
    apply_user_static_with_zones(runner, server, fan_pct, &[], timeout_seconds)
}

pub fn apply_user_static_with_zones<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    fan_pct: u8,
    zone_overrides: &[(u8, u8)],
    timeout_seconds: u64,
) -> Result<(), String> {
    let fan_hex = format!("0x{fan_pct:02x}");

    run_pre_static_raw_commands(runner, server, timeout_seconds)?;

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

    // Optional per-fan-zone overrides (either independent curves in `zone_overrides` or relative offsets).
    for zone in &server.fan_zones {
        let zone_pct = zone_overrides
            .iter()
            .find(|(id, _)| *id == zone.fan_id)
            .map(|(_, pct)| *pct)
            .unwrap_or_else(|| compute_zone_fan_pct(zone, fan_pct));
        if zone_pct == fan_pct {
            continue;
        }
        let id_hex = format!("0x{:02x}", zone.fan_id);
        let pct_hex = format!("0x{zone_pct:02x}");
        runner
            .run(
                server,
                &["raw", "0x30", "0x30", "0x02", &id_hex, &pct_hex],
                timeout_seconds,
            )
            .map_err(annotate_manual_fan_write_error)?;
    }

    Ok(())
}

/// Human-readable label for a Supermicro IPMI fan mode byte (`raw 0x30 0x45 0x00`).
pub fn supermicro_mode_name(mode: u8) -> &'static str {
    match mode {
        0 => "Standard",
        1 => "Full",
        2 => "Optimal",
        3 => "PUE/2",
        4 => "Heavy IO",
        5 => "PUE3",
        6 => "Liquid Cooling",
        7 => "Smart",
        8 => "PUE",
        9 => "Smart Cooling",
        10 => "Performance",
        11 => "Silent",
        _ => "Unknown",
    }
}

/// Parse the single hex byte returned by `ipmitool raw 0x30 0x45 0x00` (e.g. `" 02\n"` -> `Some(2)`).
pub fn parse_supermicro_fan_mode(raw: &str) -> Option<u8> {
    let tok = raw.split_whitespace().next()?;
    let hex = tok
        .strip_prefix("0x")
        .or_else(|| tok.strip_prefix("0X"))
        .unwrap_or(tok);
    if hex.is_empty() || hex.len() > 2 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(hex, 16).ok()
}

/// Read the current Supermicro BMC fan mode byte via `raw 0x30 0x45 0x00` (strictly read-only).
pub fn read_supermicro_fan_mode<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    timeout_seconds: u64,
) -> Result<u8, String> {
    let out = runner.run(server, &["raw", "0x30", "0x45", "0x00"], timeout_seconds)?;
    parse_supermicro_fan_mode(&out).ok_or_else(|| {
        format!(
            "unrecognized Supermicro fan mode response from 0x30 0x45 0x00: '{}'",
            out.trim()
        )
    })
}

/// Read the current duty cycle percentage (`0..=100`) for one Supermicro fan zone via
/// `raw 0x30 0x70 0x66 0x00 <zone>` (strictly read-only).
pub fn read_supermicro_zone_duty<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    zone: u8,
    timeout_seconds: u64,
) -> Result<u8, String> {
    let zone_hex = format!("0x{zone:02x}");
    let out = runner.run(
        server,
        &["raw", "0x30", "0x70", "0x66", "0x00", &zone_hex],
        timeout_seconds,
    )?;
    parse_supermicro_fan_mode(&out).ok_or_else(|| {
        format!(
            "unrecognized Supermicro zone 0x{zone:02x} duty response: '{}'",
            out.trim()
        )
    })
}

/// Choose which Supermicro automatic fan mode byte to restore on emergency or shutdown:
/// explicit `supermicro_auto_mode` wins, else the mode captured before our first override
/// (never restoring `0x01` Full manual mode), else `0x00` (Standard).
pub fn effective_supermicro_auto_mode(server: &ServerConfig, captured_mode: Option<u8>) -> u8 {
    if let Some(explicit) = server.supermicro_auto_mode {
        return explicit;
    }
    match captured_mode {
        Some(m) if m != 0x01 => m,
        _ => 0x00,
    }
}

fn annotate_supermicro_fan_write_error(err: String) -> String {
    let lower = err.to_ascii_lowercase();
    if is_raw_fan_control_rejected(&err)
        || lower.contains("rsp=0xcc")
        || lower.contains("invalid data field")
    {
        format!(
            "manual Supermicro fan control (0x30 0x45 / 0x30 0x70) rejected by BMC ({err}) - check board generation (X14/H14 OpenBMC vs ATEN use different commands), supermicro_zones, or set \"monitor_only\": true"
        )
    } else {
        err
    }
}

fn annotate_supermicro_zone_write_error(zone: u8, err: String) -> String {
    let lower = err.to_ascii_lowercase();
    if is_raw_fan_control_rejected(&err)
        || lower.contains("rsp=0xcc")
        || lower.contains("invalid data field")
    {
        format!(
            "manual Supermicro fan control rejected for zone 0x{zone:02x} ({err}) - if your board only supports zone 0, set \"supermicro_zones\": [0] (or \"monitor_only\": true)"
        )
    } else {
        err
    }
}

/// Set the Supermicro BMC fan mode (`raw 0x30 0x45 0x01 <mode>`).
pub fn apply_supermicro_mode<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    mode: u8,
    timeout_seconds: u64,
) -> Result<(), String> {
    let mode_hex = format!("0x{mode:02x}");
    runner
        .run(
            server,
            &["raw", "0x30", "0x45", "0x01", &mode_hex],
            timeout_seconds,
        )
        .map(|_| ())
        .map_err(annotate_supermicro_fan_write_error)
}

fn run_pre_static_raw_commands<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    timeout_seconds: u64,
) -> Result<(), String> {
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
    Ok(())
}

/// Experimental clean-room Supermicro X9-X13 manual fan control:
/// verifies Full mode (`0x30 0x45 0x00` -> `0x01`), only transitions into Full mode (+ 2.5s BMC
/// settle pause) when not already in Full mode to avoid 100% fan spikes on every step, and sets
/// duty per configured zone (`0x30 0x70 0x66 0x01 <zone> <pct>`) with a 200ms inter-zone pause.
pub fn apply_supermicro_static<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    fan_pct: u8,
    timeout_seconds: u64,
) -> Result<(), String> {
    apply_supermicro_static_with_zones(runner, server, fan_pct, &[], timeout_seconds)
}

pub fn apply_supermicro_static_with_zones<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    fan_pct: u8,
    zone_overrides: &[(u8, u8)],
    timeout_seconds: u64,
) -> Result<(), String> {
    let clamped_pct = fan_pct.clamp(1, 100);

    run_pre_static_raw_commands(runner, server, timeout_seconds)?;

    let already_full = matches!(
        read_supermicro_fan_mode(runner, server, timeout_seconds),
        Ok(0x01)
    );
    if !already_full {
        apply_supermicro_mode(runner, server, 0x01, timeout_seconds)?;
        runner.settle_delay(Duration::from_millis(2500));
    }

    for (idx, &zone) in server.effective_supermicro_zones().iter().enumerate() {
        if idx > 0 {
            runner.settle_delay(Duration::from_millis(200));
        }
        let effective_pct = zone_overrides
            .iter()
            .find(|(id, _)| *id == zone)
            .map(|(_, pct)| (*pct).clamp(1, 100))
            .unwrap_or_else(|| {
                server
                    .fan_zones
                    .iter()
                    .find(|z| z.fan_id == zone)
                    .map_or(clamped_pct, |z| compute_zone_fan_pct(z, clamped_pct))
            });
        let zone_hex = format!("0x{zone:02x}");
        let pct_hex = format!("0x{effective_pct:02x}");
        runner
            .run(
                server,
                &["raw", "0x30", "0x70", "0x66", "0x01", &zone_hex, &pct_hex],
                timeout_seconds,
            )
            .map_err(|e| annotate_supermicro_zone_write_error(zone, e))?;
    }
    Ok(())
}

/// Vendor-dispatched handoff to BMC automatic fan control.
pub fn apply_bmc_dynamic<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    saved_supermicro_mode: Option<u8>,
    timeout_seconds: u64,
) -> Result<(), String> {
    match server.bmc_vendor {
        BmcVendor::Dell => apply_dell_dynamic(runner, server, timeout_seconds),
        BmcVendor::Supermicro => {
            let mode = effective_supermicro_auto_mode(server, saved_supermicro_mode);
            apply_supermicro_mode(runner, server, mode, timeout_seconds)
        }
    }
}

/// Vendor-dispatched manual fan duty write.
pub fn apply_bmc_static<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    fan_pct: u8,
    timeout_seconds: u64,
) -> Result<(), String> {
    apply_bmc_static_with_zones(runner, server, fan_pct, &[], timeout_seconds)
}

/// Vendor-dispatched manual fan duty write with resolved per-zone duty overrides.
pub fn apply_bmc_static_with_zones<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    fan_pct: u8,
    zone_overrides: &[(u8, u8)],
    timeout_seconds: u64,
) -> Result<(), String> {
    match server.bmc_vendor {
        BmcVendor::Dell => {
            apply_user_static_with_zones(runner, server, fan_pct, zone_overrides, timeout_seconds)
        }
        BmcVendor::Supermicro => apply_supermicro_static_with_zones(
            runner,
            server,
            fan_pct,
            zone_overrides,
            timeout_seconds,
        ),
    }
}

/// Parsed user slot entry from `ipmitool user list 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpmiUserSlot {
    pub id: u8,
    pub name: String,
    pub privilege: String,
}

/// Parse `ipmitool user list 1` table rows into `(id, name, privilege)` slots.
pub fn parse_ipmi_user_list(raw: &str) -> Vec<IpmiUserSlot> {
    let mut slots = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("id ") {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(id_tok) = tokens.next() else {
            continue;
        };
        let Ok(id) = id_tok.parse::<u8>() else {
            continue;
        };
        let rest: Vec<&str> = tokens.collect();
        // Format: `ID  Name  Callin  Link Auth  IPMI Msg  Channel Priv Limit`
        // Empty name slots have `true/false` starting at index 0 of `rest` (e.g. `3  true  false  false  NO ACCESS`).
        let (name, priv_tokens) = match rest.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("true" | "false") => (String::new(), rest.get(3..).unwrap_or(&[])),
            Some(_) => (rest[0].to_string(), rest.get(4..).unwrap_or(&[])),
            None => (String::new(), &[][..]),
        };
        slots.push(IpmiUserSlot {
            id,
            name,
            privilege: priv_tokens.join(" "),
        });
    }
    slots
}

/// Validate a dedicated IPMI username (1..=16 ASCII alphanumeric / `-` / `_`, never `root`).
pub fn validate_ipmi_username(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 16 {
        return Err("Dedicated IPMI username must be 1..16 characters".to_string());
    }
    if name.eq_ignore_ascii_case("root") {
        return Err("Dedicated username must be a separate account, not 'root'".to_string());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(
            "Dedicated IPMI username may only contain letters, digits, '-' and '_'".to_string(),
        );
    }
    Ok(name.to_string())
}

/// Find the first unused iDRAC user slot (`3..=16`, never touching slot 1 or `root` in slot 2).
pub fn find_available_user_slot(
    slots: &[IpmiUserSlot],
    desired_username: &str,
) -> Result<u8, String> {
    if slots
        .iter()
        .any(|s| !s.name.is_empty() && s.name.eq_ignore_ascii_case(desired_username))
    {
        return Err(format!(
            "An iDRAC user named '{desired_username}' already exists — choose a different username or enter its password manually"
        ));
    }

    for slot in slots {
        if (3..=16).contains(&slot.id) && slot.name.trim().is_empty() {
            return Ok(slot.id);
        }
    }

    // If `user list 1` only printed populated slots, pick the lowest unused ID in 3..=16.
    for candidate in 3..=16u8 {
        if !slots.iter().any(|s| s.id == candidate) {
            return Ok(candidate);
        }
    }

    Err("No free iDRAC IPMI user slots available (slots 3-16 are all occupied)".to_string())
}

/// Generate a strong random 20-character IPMI 2.0 password satisfying iDRAC9/10 complexity rules
/// (uppercase, lowercase, digit, and safe ASCII symbol; no whitespace or shell quotes).
pub fn generate_ipmi_password() -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*-_=+";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";

    let rnd = random_bytes(40);
    let mut chars = Vec::with_capacity(20);
    chars.push(UPPER[usize::from(rnd[0]) % UPPER.len()] as char);
    chars.push(LOWER[usize::from(rnd[1]) % LOWER.len()] as char);
    chars.push(DIGIT[usize::from(rnd[2]) % DIGIT.len()] as char);
    chars.push(SYM[usize::from(rnd[3]) % SYM.len()] as char);
    for &b in &rnd[4..20] {
        chars.push(ALL[usize::from(b) % ALL.len()] as char);
    }
    // Fisher-Yates shuffle using remaining CSPRNG bytes.
    for i in (1..chars.len()).rev() {
        let j = usize::from(rnd[20 + (i % 20)]) % (i + 1);
        chars.swap(i, j);
    }
    chars.into_iter().collect()
}

/// Result of provisioning a dedicated least-privilege iDRAC IPMI user.
#[derive(Debug, Clone)]
pub struct ProvisionedIpmiAccount {
    pub slot: u8,
    pub username: String,
    pub password: SecretString,
    pub privilege_level: IpmiPrivilegeLevel,
    pub verified: bool,
}

/// Create a dedicated IPMI user on iDRAC using transient admin credentials (e.g. `root`),
/// piping `user set password` strictly via `ipmitool shell` stdin (never `argv`), then
/// immediately verifying read-only login with the new account so the admin password can be
/// discarded without ever touching disk or logs.
pub fn provision_dedicated_idrac_user<R: IpmiRunner>(
    runner: &R,
    admin_server: &ServerConfig,
    desired_username: &str,
    privilege_level: IpmiPrivilegeLevel,
    timeout_seconds: u64,
) -> Result<ProvisionedIpmiAccount, String> {
    let username = validate_ipmi_username(desired_username)?;
    if admin_server.bmc_vendor != BmcVendor::Dell {
        return Err(
            "Dedicated IPMI user auto-provisioning is currently only supported for Dell iDRAC targets; create the account in the Supermicro BMC UI and enter its credentials manually"
                .to_string(),
        );
    }

    let list_out = runner
        .run(admin_server, &["user", "list", "1"], timeout_seconds)
        .map_err(|e| format!("Failed listing iDRAC user slots with admin credentials ({e})"))?;
    let slots = parse_ipmi_user_list(&list_out);
    if slots.is_empty() {
        return Err(
            "Unable to parse iDRAC user list — check that admin credentials have ADMINISTRATOR privilege"
                .to_string(),
        );
    }
    let slot = find_available_user_slot(&slots, &username)?;

    let password_plain = generate_ipmi_password();
    let priv_code = privilege_level.channel_priv_code();

    let script = vec![
        format!("user set name {slot} {username}"),
        format!("user set password {slot} {password_plain}"),
        format!("channel setaccess 1 {slot} link=on ipmi=on callin=on privilege={priv_code}"),
        format!("user enable {slot}"),
    ];
    runner
        .run_stdin_script(admin_server, &script, timeout_seconds)
        .map_err(|e| {
            format!("Failed provisioning dedicated iDRAC user '{username}' in slot {slot} ({e})")
        })?;

    // Immediately verify login with the newly created account + `-L <privilege_level>`.
    let mut verify_server = admin_server.clone();
    verify_server.idrac_username = username.clone();
    verify_server.idrac_password = SecretString::new(password_plain.clone());
    verify_server.ipmi_privilege_level = Some(privilege_level);

    let verified = runner
        .run(&verify_server, &["mc", "info"], timeout_seconds)
        .is_ok();
    if !verified {
        return Err(format!(
            "Created iDRAC user '{username}' in slot {slot}, but verification login at {} privilege failed — check iDRAC password policy or try again",
            privilege_level.ipmitool_flag()
        ));
    }

    Ok(ProvisionedIpmiAccount {
        slot,
        username,
        password: SecretString::new(password_plain),
        privilege_level,
        verified,
    })
}
