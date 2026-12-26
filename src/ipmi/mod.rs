//! IPMI transport, SDR sensor parsing, and vendor-specific BMC fan-control drivers.
//!
//! Internal submodules (public items re-exported below):
//! - `sdr` — Standard IPMI 2.0 SDR temperature, fan RPM/health, chassis power, and wattage parsers.
//! - `dell` — Dell PowerEdge iDRAC OEM (`0x30 0x30`) control and dedicated IPMI user provisioning.
//! - `supermicro` — Experimental Supermicro X9–X13 / ATEN (`0x30 0x45`, `0x30 0x70 0x66`) driver.

mod dell;
mod sdr;
mod supermicro;

pub use dell::*;
pub use sdr::*;
pub use supermicro::*;

use crate::config::{BmcVendor, FanZoneConfig, IpmiInterface, ServerConfig};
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

/// Detect IPMI completion codes / messages returned when raw manual fan control is blocked.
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

/// Compute effective per-fan duty percentage for one `FanZoneConfig` given a base chassis duty.
pub fn compute_zone_fan_pct(zone: &FanZoneConfig, base_fan_pct: u8) -> u8 {
    let shifted = (i32::from(base_fan_pct) + i32::from(zone.offset_pct)).clamp(1, 100) as u8;
    let min_b = zone.min_pct.unwrap_or(1);
    let max_b = zone.max_pct.unwrap_or(100).max(min_b);
    shifted.clamp(min_b, max_b)
}

pub(crate) fn run_pre_static_raw_commands<R: IpmiRunner>(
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
        BmcVendor::Generic => Err(
            "bmc_vendor 'generic' is strictly read-only telemetry and does not issue BMC fan writes"
                .to_string(),
        ),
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
        BmcVendor::Generic => Err(
            "bmc_vendor 'generic' is strictly read-only telemetry and does not issue manual fan writes"
                .to_string(),
        ),
    }
}
