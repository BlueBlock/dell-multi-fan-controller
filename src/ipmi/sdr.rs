//! Standard IPMI 2.0 SDR temperature, fan RPM/health, chassis power, and wattage parsers.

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

pub(crate) fn parse_sdr_columns_with_status(line: &str) -> Option<(&str, &str, &str, &str)> {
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

pub(crate) fn is_degraded_sdr_status(status: &str) -> bool {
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
