//! Dell PowerEdge iDRAC OEM (`0x30 0x30`) fan control & dedicated IPMI user provisioning.

use super::{
    compute_zone_fan_pct, is_raw_fan_control_rejected, run_pre_static_raw_commands, IpmiRunner,
};
use crate::auth::random_bytes;
use crate::config::{BmcVendor, IpmiInterface, IpmiPrivilegeLevel, SecretString, ServerConfig};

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
            "Dedicated IPMI user auto-provisioning is currently only supported for Dell iDRAC targets; create the account in your BMC UI and enter its credentials manually"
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

/// Result of rotating a dedicated Dell iDRAC IPMI user password with live verify-before-swap.
#[derive(Debug, Clone)]
pub struct RotatedIpmiPassword {
    pub slot: u8,
    pub username: String,
    pub new_password: SecretString,
    pub verified: bool,
    pub used_root_credentials: bool,
}

/// Rotate the configured dedicated Dell iDRAC IPMI user's password to a fresh random 20-char
/// password via `ipmitool shell` over stdin (never `argv`), then run a live
/// `sdr type temperature` verification poll using the NEW password BEFORE returning so callers
/// can atomically swap `<config_dir>/.secrets/<slug>` only after verification succeeds.
///
/// Security invariants:
/// - Strictly refuses `root`, slot `1`, and slot `2`.
/// - Supports zero-`root` self-rotation for `ADMINISTRATOR`-privilege dedicated accounts, and
///   optional transient `root_credentials: Option<(&str, &str)>` (immediately discarded) for
///   `USER`-privilege `monitor_only` accounts that cannot self-rotate on iDRAC.
pub fn rotate_dedicated_idrac_password<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    root_credentials: Option<(&str, &str)>,
    timeout_seconds: u64,
) -> Result<RotatedIpmiPassword, String> {
    if server.bmc_vendor != BmcVendor::Dell {
        return Err(
            "Automated IPMI password rotation is currently only supported for Dell iDRAC targets"
                .to_string(),
        );
    }
    if server.ipmi_interface != IpmiInterface::Lanplus {
        return Err(
            "Automated IPMI password rotation requires a remote 'lanplus' IPMI interface"
                .to_string(),
        );
    }

    let username = validate_ipmi_username(&server.idrac_username)?;

    let transient_root = root_credentials.and_then(|(u, pw)| {
        if pw.is_empty() {
            None
        } else {
            let clean_u = u.trim();
            Some((if clean_u.is_empty() { "root" } else { clean_u }, pw))
        }
    });
    let used_root_credentials = transient_root.is_some();

    if !used_root_credentials && server.ipmi_privilege_level == Some(IpmiPrivilegeLevel::User) {
        return Err(format!(
            "Dedicated iDRAC account '{username}' has USER (read-only) privilege and cannot self-rotate — provide a one-time root password (used over stdin and immediately discarded)"
        ));
    }

    let auth_server = if let Some((root_user, root_pw)) = transient_root {
        let mut s = server.clone();
        s.idrac_username = root_user.to_string();
        s.idrac_password = SecretString::new(root_pw.to_string());
        s.ipmi_privilege_level = Some(IpmiPrivilegeLevel::Administrator);
        s
    } else {
        server.clone()
    };

    let list_out = runner
        .run(&auth_server, &["user", "list", "1"], timeout_seconds)
        .map_err(|e| {
            if !used_root_credentials {
                format!(
                    "Failed listing iDRAC user slots for self-rotation ({e}) — if '{username}' lacks ADMINISTRATOR privilege (e.g. monitor_only USER account), provide a one-time root password"
                )
            } else {
                format!("Failed listing iDRAC user slots with one-time admin credentials ({e})")
            }
        })?;

    let slots = parse_ipmi_user_list(&list_out);
    if slots.is_empty() {
        return Err(
            "Unable to parse iDRAC user list — check that credentials have ADMINISTRATOR privilege"
                .to_string(),
        );
    }

    let Some(slot_entry) = slots
        .iter()
        .find(|s| !s.name.is_empty() && s.name.eq_ignore_ascii_case(&username))
    else {
        return Err(format!(
            "Dedicated iDRAC user '{username}' was not found in 'ipmitool user list 1'"
        ));
    };

    if slot_entry.id <= 2 {
        return Err(format!(
            "Refusing to rotate reserved iDRAC user slot {} ('{username}') — slots 1 and 2 cannot be rotated automatically",
            slot_entry.id
        ));
    }

    let new_password_plain = generate_ipmi_password();
    let script = vec![format!(
        "user set password {} {}",
        slot_entry.id, new_password_plain
    )];
    let set_res = runner.run_stdin_script(&auth_server, &script, timeout_seconds);
    // Immediately discard transient root credentials before verification or returning.
    drop(auth_server);

    set_res.map_err(|e| {
        if !used_root_credentials {
            format!(
                "Failed setting rotated password for '{username}' in slot {} ({e}) — if this is a USER-privilege monitor_only account, provide a one-time root password",
                slot_entry.id
            )
        } else {
            format!(
                "Failed setting rotated password for '{username}' in slot {} ({e})",
                slot_entry.id
            )
        }
    })?;

    // Verify-before-swap: confirm the NEW password authenticates and polls live temperature SDR.
    let mut verify_server = server.clone();
    verify_server.idrac_password = SecretString::new(new_password_plain.clone());
    runner
        .run(&verify_server, &["sdr", "type", "temperature"], timeout_seconds)
        .map_err(|e| {
            format!(
                "Password set on iDRAC slot {} for '{username}', but live verification poll ('sdr type temperature') with the new password failed ({e}) — local secret file was NOT overwritten",
                slot_entry.id
            )
        })?;

    Ok(RotatedIpmiPassword {
        slot: slot_entry.id,
        username,
        new_password: SecretString::new(new_password_plain),
        verified: true,
        used_root_credentials,
    })
}
