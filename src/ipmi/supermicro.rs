//! Experimental clean-room Supermicro X9–X13 / ATEN BMC fan-control driver
//! (`0x30 0x45` mode control + `0x30 0x70 0x66` per-zone duty).

use super::{
    compute_zone_fan_pct, is_raw_fan_control_rejected, run_pre_static_raw_commands, IpmiRunner,
};
use crate::config::ServerConfig;
use std::time::Duration;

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
