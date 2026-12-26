use crate::config::{BmcVendor, ServerConfig};
use crate::ipmi::{
    parse_fan_rpms, parse_supermicro_fan_mode, parse_temperatures, read_supermicro_zone_duty,
    supermicro_mode_name, IpmiRunner,
};

const MC_INFO_ALLOWLIST: &[&str] = &[
    "device id",
    "device revision",
    "firmware revision",
    "ipmi version",
    "manufacturer id",
    "manufacturer name",
    "product id",
    "product name",
    "device available",
];

const FRU_ALLOWLIST: &[&str] = &[
    "chassis type",
    "board mfg",
    "board product",
    "product manufacturer",
    "product name",
    "product version",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub controller_version: String,
    pub bmc_vendor: String,
    pub mc_info: Vec<(String, String)>,
    pub aux_firmware_rev: Option<String>,
    pub fru_info: Vec<(String, String)>,
    pub temp_sdr_lines: Vec<String>,
    pub fan_sdr_lines: Vec<String>,
    pub detected_cpu_temps: Vec<i32>,
    pub all_temp_sensor_count: usize,
    pub fan_rpm_count: usize,
    pub fan_rpm_min: Option<u32>,
    pub fan_rpm_max: Option<u32>,
    pub pcie_response_status: String,
    pub manual_fan_support: String,
    pub notes: Vec<String>,
    pub succeeded_commands: usize,
}

impl ProbeReport {
    pub fn has_any_data(&self) -> bool {
        self.succeeded_commands > 0
    }

    /// Render a sanitized Markdown block ready to paste into a GitHub Hardware Compatibility Report.
    pub fn to_markdown(&self, host_label: &str) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "### Hardware Compatibility Probe ({host_label})\n\n"
        ));
        out.push_str(&format!(
            "- **Controller version:** `dell-multi-fan-controller {}`\n",
            self.controller_version
        ));
        out.push_str("- **Probe mode:** Read-only (no fan speeds or BMC settings modified)\n");
        out.push_str(
            "- **Privacy:** Allowlist-filtered & scrubbed (no IPs, hostnames, credentials, MACs, Service Tags, or serial numbers)\n\n",
        );

        let has_fru_product_name = self
            .fru_info
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("product name"));

        out.push_str("#### System & BMC Identity\n\n");
        if self.fru_info.is_empty() && self.mc_info.is_empty() && self.aux_firmware_rev.is_none() {
            out.push_str("_No FRU or BMC identity data returned._\n\n");
        } else {
            out.push_str("| Field | Value |\n| --- | --- |\n");
            for (k, v) in &self.fru_info {
                out.push_str(&format!("| {} | `{}` |\n", k, escape_md_cell(v)));
            }
            for (k, v) in &self.mc_info {
                if k.eq_ignore_ascii_case("product name") {
                    if has_fru_product_name && v.to_ascii_lowercase().starts_with("unknown") {
                        continue;
                    }
                    out.push_str(&format!("| BMC Product Name | `{}` |\n", escape_md_cell(v)));
                } else {
                    out.push_str(&format!("| {} | `{}` |\n", k, escape_md_cell(v)));
                }
            }
            if let Some(aux) = &self.aux_firmware_rev {
                out.push_str(&format!(
                    "| Aux Firmware Rev Info | `{}` |\n",
                    escape_md_cell(aux)
                ));
            }
            out.push('\n');
        }

        out.push_str("#### Parser Summary\n\n");
        if self.detected_cpu_temps.is_empty() {
            out.push_str(&format!(
                "- **CPU-zone temps detected:** none (`all_temps={}`; controller would skip host as powered off)\n",
                self.all_temp_sensor_count
            ));
        } else {
            let temps_list: Vec<String> = self
                .detected_cpu_temps
                .iter()
                .map(|t| format!("{t}C"))
                .collect();
            out.push_str(&format!(
                "- **CPU-zone temps detected:** {} (`all_temps={}`)\n",
                temps_list.join(", "),
                self.all_temp_sensor_count
            ));
        }

        match (self.fan_rpm_count, self.fan_rpm_min, self.fan_rpm_max) {
            (count, Some(min), Some(max)) if count > 0 => {
                out.push_str(&format!(
                    "- **Fan sensors parsed:** {count} (`{min}-{max} RPM`)\n"
                ));
            }
            _ => {
                out.push_str("- **Fan sensors parsed:** 0\n");
            }
        }
        if self.bmc_vendor == "supermicro" {
            out.push_str(&format!(
                "- **Supermicro fan mode (`0x30 0x45 0x00`):** `{}`\n",
                escape_md_cell(&self.pcie_response_status)
            ));
            out.push_str(&format!(
                "- **BMC stack / manual fan control:** `{}`\n\n",
                escape_md_cell(&self.manual_fan_support)
            ));
        } else if self.bmc_vendor == "generic" {
            out.push_str(&format!(
                "- **BMC vendor mode:** `generic` (`{}`)\n\n",
                escape_md_cell(&self.manual_fan_support)
            ));
        } else {
            out.push_str(&format!(
                "- **Dell 3rd-party PCIe fan response (read-only query):** `{}`\n",
                escape_md_cell(&self.pcie_response_status)
            ));
            out.push_str(&format!(
                "- **Manual IPMI fan control (`0x30 0x30`):** `{}`\n\n",
                escape_md_cell(&self.manual_fan_support)
            ));
        }

        out.push_str("#### Temperature SDR (`ipmitool sdr type temperature`)\n\n```text\n");
        if self.temp_sdr_lines.is_empty() {
            out.push_str("(no SDR temperature rows returned)\n");
        } else {
            for line in &self.temp_sdr_lines {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str("```\n\n");

        out.push_str("#### Fan SDR (`ipmitool sdr type fan`)\n\n```text\n");
        if self.fan_sdr_lines.is_empty() {
            out.push_str("(no SDR fan rows returned)\n");
        } else {
            for line in &self.fan_sdr_lines {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str("```\n");

        if !self.notes.is_empty() {
            out.push_str("\n#### Probe Notes\n\n");
            for note in &self.notes {
                out.push_str(&format!("- {note}\n"));
            }
        }

        out
    }

    /// Generate a ready-to-paste `servers.json` starter server object tailored to the probed hardware.
    /// Never embeds passwords (always emits `idrac_password_env`).
    pub fn to_starter_config_json(&self, host_placeholder: &str, username: &str) -> String {
        let model = self
            .fru_info
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("product name"))
            .or_else(|| {
                self.fru_info
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("board product"))
            })
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "poweredge-01".to_string());

        let slug: String = model
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        let server_name = if slug.is_empty() {
            "poweredge-01".to_string()
        } else {
            slug
        };

        let monitor_only = self.manual_fan_support.starts_with("likely blocked");
        let lower_model = model.to_ascii_lowercase();
        let preset = if lower_model.contains("t3")
            || lower_model.contains("t4")
            || lower_model.contains("t6")
        {
            "tower-quiet"
        } else if lower_model.contains("r7") || lower_model.contains("r5") {
            "quiet-2u"
        } else {
            "balanced-1u"
        };

        if self.bmc_vendor == "generic" {
            let obj = serde_json::json!({
                "name": server_name,
                "enabled": true,
                "bmc_vendor": "generic",
                "monitor_only": true,
                "idrac_host": host_placeholder,
                "idrac_username": username,
                "idrac_password_env": "IDRAC_PW_HOST_01",
                "emergency_threshold_c": 76
            });
            return serde_json::to_string_pretty(&obj).unwrap_or_else(|_| "{}".to_string());
        }

        if self.bmc_vendor == "supermicro" {
            let obj = serde_json::json!({
                "name": server_name,
                "enabled": true,
                "bmc_vendor": "supermicro",
                "monitor_only": true,
                "supermicro_zones": [0, 1],
                "idrac_host": host_placeholder,
                "idrac_username": username,
                "idrac_password_env": "IDRAC_PW_HOST_01",
                "emergency_threshold_c": 76
            });
            return serde_json::to_string_pretty(&obj).unwrap_or_else(|_| "{}".to_string());
        }

        let needs_pcie_pre = self.pcie_response_status.starts_with("enabled");

        let obj = if monitor_only {
            serde_json::json!({
                "name": server_name,
                "enabled": true,
                "monitor_only": true,
                "idrac_host": host_placeholder,
                "idrac_username": username,
                "idrac_password_env": "IDRAC_PW_HOST_01",
                "emergency_threshold_c": 76
            })
        } else {
            let mut map = serde_json::Map::new();
            map.insert("name".into(), serde_json::json!(server_name));
            map.insert("enabled".into(), serde_json::json!(true));
            map.insert("preset".into(), serde_json::json!(preset));
            map.insert("idrac_host".into(), serde_json::json!(host_placeholder));
            map.insert("idrac_username".into(), serde_json::json!(username));
            map.insert(
                "idrac_password_env".into(),
                serde_json::json!("IDRAC_PW_HOST_01"),
            );
            if needs_pcie_pre {
                map.insert(
                    "pre_static_raw_commands".into(),
                    serde_json::json!([[
                        "0x30", "0xce", "0x00", "0x16", "0x05", "0x00", "0x00", "0x00"
                    ]]),
                );
            }
            if let Some(max_rpm) = self.fan_rpm_max {
                let guard = ((max_rpm as f64 * 1.4).round() as u32).max(9000);
                map.insert("max_fan_rpm_guard".into(), serde_json::json!(guard));
            }
            serde_json::Value::Object(map)
        };

        serde_json::to_string_pretty(&obj).unwrap_or_else(|_| "{}".to_string())
    }
}

fn escape_md_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('`', "'")
}

/// Sanitize raw command errors so target hostnames, IPs, usernames, or stderr banners never leak.
pub fn sanitize_command_error(err: &str) -> String {
    if let Some(rest) = err
        .split("manual Supermicro fan control rejected for zone ")
        .nth(1)
    {
        let zone_tok: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == 'x' || *c == 'X')
            .collect();
        if !zone_tok.is_empty() {
            return format!(
                "manual Supermicro fan control rejected for zone {zone_tok} - try setting supermicro_zones: [0] or monitor_only: true"
            );
        }
    }
    if err.contains("manual Supermicro fan control") {
        "manual Supermicro fan control (0x30 0x45 / 0x30 0x70) rejected by BMC - check board generation or set monitor_only: true".to_string()
    } else if err.contains("manual fan control (0x30 0x30) rejected") {
        "manual fan control (0x30 0x30) rejected by iDRAC firmware - set monitor_only: true for read-only telemetry (see COMPATIBILITY.md)".to_string()
    } else if err.contains("timed out") {
        "timed out".to_string()
    } else if let Some(rest) = err.split("rc=").nth(1) {
        let rc: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        if rc.is_empty() {
            "command failed".to_string()
        } else {
            format!("command failed (rc={rc})")
        }
    } else if err.contains("failed to spawn") {
        "ipmitool not found or failed to spawn".to_string()
    } else {
        "command failed".to_string()
    }
}

fn parse_fw_major_minor(fw: &str) -> Option<(u32, u32)> {
    let mut parts = fw.trim().split('.');
    let major: u32 = parts.next()?.trim().parse().ok()?;
    let minor_raw = parts.next()?.trim();
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

fn looks_like_17g_poweredge(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    const MODELS_17G: &[&str] = &[
        "r470", "r570", "r670", "r770", "r6715", "r6725", "r7715", "r7725", "t570", "xe7740",
        "xe7745",
    ];
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| {
            MODELS_17G.iter().any(|m| {
                tok == *m
                    || tok.strip_suffix("xd") == Some(*m)
                    || tok.strip_suffix("csp") == Some(*m)
            })
        })
}

/// Assess whether this iDRAC firmware likely supports Dell raw manual fan control (`0x30 0x30`)
/// using strictly read-only `mc info` and `fru print 0` identity fields.
pub fn assess_manual_fan_support(
    mc_info: &[(String, String)],
    fru_info: &[(String, String)],
) -> String {
    let fw_raw = mc_info
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("firmware revision"))
        .map(|(_, v)| v.trim());

    let model = fru_info
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("product name"))
        .or_else(|| {
            fru_info
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("board product"))
        })
        .map(|(_, v)| v.as_str())
        .unwrap_or_default();

    let Some(fw) = fw_raw else {
        return "unknown (Firmware Revision not reported by mc info)".to_string();
    };

    let Some((major, minor)) = parse_fw_major_minor(fw) else {
        return format!("unknown (unrecognized Firmware Revision '{fw}')");
    };

    if major >= 4 || (major == 3 && minor >= 34) {
        format!(
            "likely blocked (iDRAC9 firmware {fw} >= 3.34; raw 0x30 0x30 fan control removed - use monitor_only: true for read-only telemetry)"
        )
    } else if major == 3 && minor <= 30 {
        format!(
            "supported (iDRAC9 firmware {fw} <= 3.30; avoid upgrading past 3.30.30.30 if you rely on manual fan control)"
        )
    } else if major == 3 {
        format!(
            "verify (iDRAC9 firmware {fw} is near the 3.34 cutoff where raw 0x30 0x30 fan control was removed)"
        )
    } else if major == 1 && looks_like_17g_poweredge(model) {
        format!(
            "likely blocked (iDRAC10 firmware {fw}; raw 0x30 0x30 fan control not supported - use monitor_only: true for read-only telemetry)"
        )
    } else if major <= 2 {
        format!("supported (iDRAC7/iDRAC8 firmware {fw})")
    } else {
        format!("unknown (firmware {fw})")
    }
}

fn build_sensitive_literals(server: &ServerConfig) -> Vec<String> {
    let mut literals = Vec::new();
    if !server.idrac_host.trim().is_empty() {
        literals.push(server.idrac_host.trim().to_string());
    }
    if !server.idrac_password.is_empty() {
        literals.push(server.idrac_password.expose().to_string());
    }
    let user = server.idrac_username.trim();
    if user.len() >= 3 && !user.eq_ignore_ascii_case("root") {
        literals.push(user.to_string());
    }
    if server.name.trim().len() >= 3 && !server.name.eq_ignore_ascii_case("probe") {
        literals.push(server.name.trim().to_string());
    }
    literals
}

fn replace_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let lower_input = input.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if lower_input.len() != input.len() {
        // Non-ASCII fallback: simple exact replace
        return input.replace(needle, replacement);
    }

    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(pos) = lower_input[cursor..].find(&lower_needle) {
        let abs = cursor + pos;
        result.push_str(&input[cursor..abs]);
        result.push_str(replacement);
        cursor = abs + needle.len();
    }
    result.push_str(&input[cursor..]);
    result
}

fn looks_like_ipv4(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

fn looks_like_mac(token: &str) -> bool {
    for sep in [':', '-'] {
        let parts: Vec<&str> = token.split(sep).collect();
        if parts.len() == 6
            && parts
                .iter()
                .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return true;
        }
    }
    false
}

fn looks_like_ipv6(token: &str) -> bool {
    let colon_count = token.chars().filter(|&c| c == ':').count();
    if colon_count < 2 {
        return false;
    }
    if !token.contains("::") && colon_count < 3 {
        return false;
    }
    token
        .split(':')
        .all(|g| g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
}

fn looks_like_email(token: &str) -> bool {
    let Some((local, domain)) = token.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

/// Secondary defense-in-depth scrubber applied to every allowlisted value and SDR row.
pub fn scrub_text(input: &str, sensitive_literals: &[String]) -> String {
    let mut text = input.to_string();
    for secret in sensitive_literals {
        text = replace_case_insensitive(&text, secret, "[REDACTED]");
    }

    // Token-by-token scan preserving whitespace so we never corrupt SDR column alignment.
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();

    while let Some(&(start, ch)) = chars.peek() {
        if ch.is_ascii_whitespace() {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = start + ch.len_utf8();
        chars.next();
        while let Some(&(idx, next_ch)) = chars.peek() {
            if next_ch.is_ascii_whitespace() {
                break;
            }
            end = idx + next_ch.len_utf8();
            chars.next();
        }
        let token = &text[start..end];
        let trimmed = token
            .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\''));
        let prefix_len = token.find(trimmed).unwrap_or(0);
        let prefix = &token[..prefix_len];
        let suffix = &token[prefix_len + trimmed.len()..];
        let trimmed_no_colon = trimmed.trim_end_matches(':');
        let trailing_colons = &trimmed[trimmed_no_colon.len()..];

        if looks_like_mac(trimmed_no_colon) {
            out.push_str(prefix);
            out.push_str("[REDACTED-MAC]");
            out.push_str(trailing_colons);
            out.push_str(suffix);
        } else if looks_like_ipv4(trimmed_no_colon) {
            out.push_str(prefix);
            out.push_str("[REDACTED-IP]");
            out.push_str(trailing_colons);
            out.push_str(suffix);
        } else if looks_like_ipv6(trimmed) {
            out.push_str(prefix);
            out.push_str("[REDACTED-IP]");
            out.push_str(suffix);
        } else if looks_like_email(trimmed_no_colon) {
            out.push_str(prefix);
            out.push_str("[REDACTED-EMAIL]");
            out.push_str(trailing_colons);
            out.push_str(suffix);
        } else {
            out.push_str(token);
        }
    }

    out
}

pub fn filter_mc_info(
    raw: &str,
    sensitive_literals: &[String],
) -> (Vec<(String, String)>, Option<String>) {
    let mut fields = Vec::new();
    let mut aux_bytes: Vec<String> = Vec::new();
    let mut in_aux_section = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_aux_section = false;
            continue;
        }

        if in_aux_section {
            let valid_aux_byte = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .is_some_and(|hex| {
                    (1..=2).contains(&hex.len()) && hex.chars().all(|c| c.is_ascii_hexdigit())
                });
            if valid_aux_byte {
                aux_bytes.push(trimmed.to_ascii_lowercase());
                continue;
            }
            in_aux_section = false;
        }

        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        let lower_key = key.to_ascii_lowercase();

        if lower_key == "aux firmware rev info" {
            in_aux_section = true;
            continue;
        }

        if MC_INFO_ALLOWLIST.contains(&lower_key.as_str()) && !val.is_empty() {
            fields.push((key.to_string(), scrub_text(val, sensitive_literals)));
        }
    }

    let aux = if aux_bytes.is_empty() {
        None
    } else {
        Some(aux_bytes.join(" "))
    };
    (fields, aux)
}

pub fn filter_fru_info(raw: &str, sensitive_literals: &[String]) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    for line in raw.lines() {
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        let lower_key = key.to_ascii_lowercase();

        // Defense in depth: never allow any serial/asset/tag/date/uuid/mac key.
        if lower_key.contains("serial")
            || lower_key.contains("asset")
            || lower_key.contains("tag")
            || lower_key.contains("uuid")
            || lower_key.contains("guid")
            || lower_key.contains("mac")
            || lower_key.contains("date")
        {
            continue;
        }

        if FRU_ALLOWLIST.contains(&lower_key.as_str()) && !val.is_empty() {
            fields.push((key.to_string(), scrub_text(val, sensitive_literals)));
        }
    }
    fields
}

fn is_valid_sdr_row(line: &str) -> bool {
    let mut parts = line.splitn(5, '|');
    let Some(name) = parts.next().map(str::trim) else {
        return false;
    };
    let Some(sensor_id) = parts.next().map(str::trim) else {
        return false;
    };
    let Some(status) = parts.next().map(str::trim) else {
        return false;
    };
    let Some(entity) = parts.next().map(str::trim) else {
        return false;
    };
    let Some(reading) = parts.next().map(str::trim) else {
        return false;
    };

    if name.is_empty() || status.is_empty() || entity.is_empty() || reading.is_empty() {
        return false;
    }

    let valid_id = sensor_id
        .strip_suffix('h')
        .or_else(|| sensor_id.strip_suffix('H'))
        .is_some_and(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()));
    let valid_status = status
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_');
    let valid_entity = entity.chars().all(|c| c.is_ascii_digit() || c == '.');

    valid_id && valid_status && valid_entity
}

pub fn filter_sdr_lines(raw: &str, sensitive_literals: &[String]) -> Vec<String> {
    raw.lines()
        .filter(|line| is_valid_sdr_row(line))
        .map(|line| scrub_text(line.trim_end(), sensitive_literals))
        .collect()
}

pub fn parse_pcie_response_status(raw: &str) -> String {
    let bytes: Vec<String> = raw
        .split_whitespace()
        .filter(|tok| (1..=2).contains(&tok.len()) && tok.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|tok| tok.to_ascii_lowercase())
        .collect();

    if bytes.is_empty() {
        return "unrecognized response".to_string();
    }

    let hex_str = bytes.join(" ");
    // Dell iDRAC response for `raw 0x30 0xce 0x01 0x16 0x05 0x00 0x00 0x00`:
    // `16 05 00 00 00 05 00 01 00 00` => disabled (3rd-party PCIe response off)
    // `16 05 00 00 00 05 00 00 00 00` => enabled  (3rd-party PCIe response active)
    if bytes.len() >= 8 && bytes[0] == "16" && bytes[1] == "05" {
        if bytes[7] == "01" {
            return format!("disabled / off ({hex_str})");
        }
        if bytes[7] == "00" {
            return format!("enabled / active ({hex_str})");
        }
    }

    format!("raw: {hex_str}")
}

/// Run a strictly read-only hardware compatibility probe against one iDRAC target.
pub fn run_probe<R: IpmiRunner>(
    runner: &R,
    server: &ServerConfig,
    timeout_seconds: u64,
) -> ProbeReport {
    let sensitive = build_sensitive_literals(server);
    let mut notes = Vec::new();
    let mut succeeded = 0usize;

    let (mc_info, aux_firmware_rev) = match runner.run(server, &["mc", "info"], timeout_seconds) {
        Ok(out) => {
            succeeded += 1;
            filter_mc_info(&out, &sensitive)
        }
        Err(err) => {
            notes.push(format!("`mc info`: {}", sanitize_command_error(&err)));
            (Vec::new(), None)
        }
    };

    let fru_info = match runner.run(server, &["fru", "print", "0"], timeout_seconds) {
        Ok(out) => {
            succeeded += 1;
            filter_fru_info(&out, &sensitive)
        }
        Err(err) => {
            notes.push(format!("`fru print 0`: {}", sanitize_command_error(&err)));
            Vec::new()
        }
    };

    let (temp_sdr_lines, detected_cpu_temps, all_temp_sensor_count) =
        match runner.run(server, &["sdr", "type", "temperature"], timeout_seconds) {
            Ok(out) => {
                succeeded += 1;
                let lines = filter_sdr_lines(&out, &sensitive);
                let (cpu_temps, all_temps) = parse_temperatures(&out);
                (lines, cpu_temps, all_temps.len())
            }
            Err(err) => {
                notes.push(format!(
                    "`sdr type temperature`: {}",
                    sanitize_command_error(&err)
                ));
                (Vec::new(), Vec::new(), 0)
            }
        };

    let (fan_sdr_lines, fan_rpm_count, fan_rpm_min, fan_rpm_max) =
        match runner.run(server, &["sdr", "type", "fan"], timeout_seconds) {
            Ok(out) => {
                succeeded += 1;
                let lines = filter_sdr_lines(&out, &sensitive);
                let fans = parse_fan_rpms(&out);
                let min = fans.iter().map(|(_, rpm)| *rpm).min();
                let max = fans.iter().map(|(_, rpm)| *rpm).max();
                (lines, fans.len(), min, max)
            }
            Err(err) => {
                notes.push(format!("`sdr type fan`: {}", sanitize_command_error(&err)));
                (Vec::new(), 0, None, None)
            }
        };

    let (pcie_response_status, manual_fan_support) = if server.bmc_vendor == BmcVendor::Generic {
        notes.push(
            "Generic IPMI 2.0 mode is strictly read-only (`monitor_only: true`, 0 OEM fan writes) — works with HPE iLO, Lenovo XClarity, ASRock Rack, Gigabyte, Cisco CIMC, and other standard IPMI 2.0 BMCs. Use `control_sensors`, `inlet_sensor`, and `exhaust_sensor` if your board uses custom SDR names."
                .to_string(),
        );
        (
            "skipped (generic IPMI 2.0 read-only mode)".to_string(),
            "read-only telemetry only (0 OEM fan writes; monitor_only enforced)".to_string(),
        )
    } else if server.bmc_vendor == BmcVendor::Supermicro {
        let mut mode_status =
            match runner.run(server, &["raw", "0x30", "0x45", "0x00"], timeout_seconds) {
                Ok(out) => {
                    succeeded += 1;
                    match parse_supermicro_fan_mode(&out) {
                        Some(mode) => format!("0x{mode:02x} ({})", supermicro_mode_name(mode)),
                        None => format!(
                            "unrecognized response ({})",
                            scrub_text(out.trim(), &sensitive)
                        ),
                    }
                }
                Err(err) => format!(
                    "unsupported or unavailable ({})",
                    sanitize_command_error(&err)
                ),
            };

        let mut zone_parts = Vec::new();
        for &zone in server.effective_supermicro_zones() {
            match read_supermicro_zone_duty(runner, server, zone, timeout_seconds) {
                Ok(pct) => {
                    succeeded += 1;
                    zone_parts.push(format!("zone {zone}={pct}%"));
                }
                Err(err) => {
                    zone_parts.push(format!("zone {zone}=err({})", sanitize_command_error(&err)));
                }
            }
        }
        if !zone_parts.is_empty() {
            mode_status = format!("{mode_status}; {}", zone_parts.join(", "));
        }

        let openbmc_probe = match runner.run(
            server,
            &["raw", "0x2e", "0x04", "0xcf", "0xc2", "0x00", "0x00", "0x01"],
            timeout_seconds,
        ) {
            Ok(out) => {
                succeeded += 1;
                format!(
                    "experimental X9-X13 driver may NOT apply (OpenBMC probe succeeded: {})",
                    scrub_text(out.trim(), &sensitive)
                )
            }
            Err(_) => {
                "OpenBMC probe rejected (expected on X9-X13 / ATEN boards; experimental 0x30 0x45 / 0x30 0x70 driver target)"
                    .to_string()
            }
        };
        notes.push(
            "Supermicro support is experimental. Start with `\"monitor_only\": true`, verify fan/temperature SDR readings and `0x30 0x45 0x00` mode output, then test active control with `\"max_runtime_minutes\": 10`."
                .to_string(),
        );
        (mode_status, openbmc_probe)
    } else {
        let pcie_status = match runner.run(
            server,
            &[
                "raw", "0x30", "0xce", "0x01", "0x16", "0x05", "0x00", "0x00", "0x00",
            ],
            timeout_seconds,
        ) {
            Ok(out) => {
                succeeded += 1;
                parse_pcie_response_status(&out)
            }
            Err(err) => format!(
                "unsupported or unavailable ({})",
                sanitize_command_error(&err)
            ),
        };

        let support = assess_manual_fan_support(&mc_info, &fru_info);
        if support.starts_with("likely blocked") {
            notes.push(
                "iDRAC firmware appears to block raw 0x30 0x30 manual fan writes. Add `\"monitor_only\": true` in `servers.json` for read-only Web UI, Prometheus, MQTT, and thermal-alert support (0 IPMI writes), and tune Dell's built-in thermal profile via `racadm`/Redfish (see `COMPATIBILITY.md`)."
                    .to_string(),
            );
        }
        (pcie_status, support)
    };

    ProbeReport {
        controller_version: env!("CARGO_PKG_VERSION").to_string(),
        bmc_vendor: server.bmc_vendor.as_str().to_string(),
        mc_info,
        aux_firmware_rev,
        fru_info,
        temp_sdr_lines,
        fan_sdr_lines,
        detected_cpu_temps,
        all_temp_sensor_count,
        fan_rpm_count,
        fan_rpm_min,
        fan_rpm_max,
        pcie_response_status,
        manual_fan_support,
        notes,
        succeeded_commands: succeeded,
    }
}
