//! Subnet / VLAN BMC auto-discovery via 28-byte UDP RMCP+ ASF Presence Ping (port 623)
//! and unauthenticated Redfish `GET /redfish/v1` vendor/model fingerprinting.
//!
//! Security & SSRF guardrails (non-negotiable):
//! - Zero external Rust crates: uses `std::net::UdpSocket`, `std::net::TcpStream`,
//!   `crate::auth::IpCidr`, and `curl --config -` over stdin.
//! - Strictly restricted to private / RFC 5737 IPv4 CIDRs:
//!   `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`,
//!   `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`.
//! - Hard-capped at `/24` (max 254 usable hosts) and max 16 concurrent worker threads.
//! - Single-flight scan lock in [`DiscoveryManager`] prevents concurrent scan amplification.
//! - No HTTP redirects followed during Redfish probing; strict 2s timeout and 256 KiB cap.
//! - Zero credentials transmitted; `--demo-ui` returns 3 synthetic RFC 5737 hosts with zero I/O.

use crate::auth::IpCidr;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_DISCOVERY_WORKERS: usize = 16;
pub const MAX_DISCOVERY_HOSTS: usize = 254;
pub const IPMI_RMCP_PORT: u16 = 623;
pub const DISCOVERY_UDP_TIMEOUT_MS: u64 = 350;
pub const DISCOVERY_TCP_PROBE_TIMEOUT_MS: u64 = 350;
pub const DISCOVERY_REDFISH_TIMEOUT_SECS: u64 = 2;
pub const DISCOVERY_REDFISH_MAX_BYTES: usize = 262_144;

/// Allowed private and RFC 5737 documentation CIDRs (all public, loopback, and link-local ranges rejected).
const ALLOWED_DISCOVERY_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
];

/// Validated IPv4 subnet range approved for BMC auto-discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryRange {
    pub cidr: String,
    pub network: Ipv4Addr,
    pub prefix_len: u8,
    pub hosts: Vec<Ipv4Addr>,
}

/// Validate a user-supplied discovery CIDR against SSRF allowlists and the `/24` (254-host) cap.
pub fn validate_discovery_cidr(raw: &str) -> Result<DiscoveryRange, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Discovery CIDR is required (e.g. '192.0.2.0/24')".to_string());
    }
    let parsed = IpCidr::parse(trimmed)?;
    let IpAddr::V4(net_v4) = parsed.network() else {
        return Err(
            "Subnet discovery only supports IPv4 CIDRs (/24 to /32) within private or RFC 5737 ranges"
                .to_string(),
        );
    };
    let prefix = parsed.prefix_len();
    if prefix < 24 {
        return Err(format!(
            "Discovery CIDR '/{prefix}' is too large: maximum allowed subnet size is /24 ({MAX_DISCOVERY_HOSTS} hosts)"
        ));
    }

    let mask: u32 = if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    };
    let start_u32 = u32::from(net_v4) & mask;
    let end_u32 = start_u32 | !mask;
    let start_ip = Ipv4Addr::from(start_u32);
    let end_ip = Ipv4Addr::from(end_u32);

    let allowed: Vec<IpCidr> = ALLOWED_DISCOVERY_CIDRS
        .iter()
        .filter_map(|c| IpCidr::parse(c).ok())
        .collect();
    let start_ok = allowed.iter().any(|c| c.contains(IpAddr::V4(start_ip)));
    let end_ok = allowed.iter().any(|c| c.contains(IpAddr::V4(end_ip)));
    if !start_ok || !end_ok {
        return Err(format!(
            "CIDR '{trimmed}' is outside allowed private/RFC 5737 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)"
        ));
    }

    let hosts: Vec<Ipv4Addr> = match prefix {
        32 => vec![start_ip],
        31 => vec![start_ip, end_ip],
        _ => ((start_u32 + 1)..end_u32).map(Ipv4Addr::from).collect(),
    };
    debug_assert!(hosts.len() <= MAX_DISCOVERY_HOSTS);

    Ok(DiscoveryRange {
        cidr: format!("{start_ip}/{prefix}"),
        network: start_ip,
        prefix_len: prefix,
        hosts,
    })
}

/// Build a 28-byte UDP RMCP+ ASF Presence Ping datagram targeting UDP port 623.
///
/// Layout:
/// - Bytes `0..4`: RMCP v1.0 header (`0x06, 0x00, 0xFF, 0x06` = Class ASF, no RMCP ACK)
/// - Bytes `4..8`: DMTF ASF IANA Enterprise Number (`0x00, 0x00, 0x11, 0xBE` = 4542)
/// - Byte `8`: ASF Message Type `0x80` (Presence Ping)
/// - Byte `9`: Message Tag (echoed back in Presence Pong)
/// - Byte `10`: Reserved (`0x00`)
/// - Byte `11`: Data Length (`0x00`)
/// - Bytes `12..28`: 16-byte zero padding (28 bytes total)
pub fn build_asf_presence_ping(tag: u8) -> [u8; 28] {
    let mut pkt = [0u8; 28];
    pkt[0] = 0x06; // RMCP Version 1.0
    pkt[1] = 0x00; // Reserved
    pkt[2] = 0xFF; // RMCP Sequence Number (no ACK)
    pkt[3] = 0x06; // Message Class: ASF
    pkt[4] = 0x00; // IANA Enterprise: 4542 (0x000011BE)
    pkt[5] = 0x00;
    pkt[6] = 0x11;
    pkt[7] = 0xBE;
    pkt[8] = 0x80; // Message Type: Presence Ping
    pkt[9] = tag; // Message Tag
    pkt[10] = 0x00; // Reserved
    pkt[11] = 0x00; // Data Length
    pkt
}

/// Parsed 28-byte RMCP+ ASF Presence Pong response from a BMC on UDP port 623.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsfPongInfo {
    pub tag: u8,
    pub iana_enterprise_id: u32,
    pub oem_defined: u32,
    pub ipmi_supported: bool,
}

/// Parse an RMCP+ ASF Presence Pong datagram (`>= 28` bytes).
pub fn parse_asf_presence_pong(buf: &[u8], expected_tag: Option<u8>) -> Option<AsfPongInfo> {
    if buf.len() < 28 {
        return None;
    }
    // RMCP v1.0 + ASF class
    if buf[0] != 0x06 || buf[3] != 0x06 {
        return None;
    }
    // ASF IANA Enterprise ID 4542 (0x000011BE)
    if buf[4..8] != [0x00, 0x00, 0x11, 0xBE] {
        return None;
    }
    // Message Type: 0x40 = Presence Pong
    if buf[8] != 0x40 {
        return None;
    }
    let tag = buf[9];
    if let Some(exp) = expected_tag {
        if tag != exp {
            return None;
        }
    }
    // Data Length must carry the 16-byte Pong payload
    if buf[11] < 16 {
        return None;
    }
    let iana_enterprise_id = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let oem_defined = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let ipmi_supported = (buf[20] & 0x80) != 0;
    Some(AsfPongInfo {
        tag,
        iana_enterprise_id,
        oem_defined,
        ipmi_supported,
    })
}

/// Map a BMC IANA Enterprise Number to `(bmc_vendor, vendor_label)`.
pub fn vendor_from_iana_enterprise(iana: u32) -> (&'static str, &'static str) {
    match iana {
        674 => ("dell", "Dell iDRAC"),
        10876 | 47488 => ("supermicro", "Supermicro"),
        11 | 232 | 47196 => ("generic", "HPE iLO"),
        19046 => ("generic", "Lenovo XCC"),
        9 => ("generic", "Cisco CIMC"),
        31550 => ("generic", "ASRock Rack"),
        343 => ("generic", "Intel BMC"),
        _ => ("generic", "Generic IPMI"),
    }
}

/// Unauthenticated Redfish `/redfish/v1` service root fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedfishRootInfo {
    pub bmc_vendor: String,
    pub vendor_label: String,
    pub product: Option<String>,
    pub redfish_version: Option<String>,
}

/// Parse an unauthenticated Redfish `GET /redfish/v1` JSON service root into vendor/model info.
pub fn parse_redfish_root_json(val: &Value) -> Option<RedfishRootInfo> {
    let obj = val.as_object()?;
    let has_rf_marker = obj.contains_key("RedfishVersion")
        || obj
            .get("@odata.type")
            .and_then(Value::as_str)
            .is_some_and(|s| s.to_ascii_lowercase().contains("serviceroot"))
        || obj.contains_key("Chassis")
        || obj.contains_key("Managers")
        || obj.contains_key("Systems");
    if !has_rf_marker {
        return None;
    }

    let redfish_version = obj
        .get("RedfishVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let product = obj
        .get("Product")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("Name")
                .and_then(Value::as_str)
                .filter(|n| !n.eq_ignore_ascii_case("Root Service"))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut clues = String::new();
    for field in ["Vendor", "Product", "Name", "Description"] {
        if let Some(s) = obj.get(field).and_then(Value::as_str) {
            clues.push(' ');
            clues.push_str(s);
        }
    }
    if let Some(oem) = obj.get("Oem").and_then(Value::as_object) {
        for (k, v) in oem {
            clues.push(' ');
            clues.push_str(k);
            if let Some(sub) = v.as_object() {
                for sub_k in ["ManagerType", "Model", "Product", "Name"] {
                    if let Some(sv) = sub.get(sub_k).and_then(Value::as_str) {
                        clues.push(' ');
                        clues.push_str(sv);
                    }
                }
            }
        }
    }

    let lower = clues.to_ascii_lowercase();
    let (bmc_vendor, vendor_label) =
        if lower.contains("dell") || lower.contains("idrac") || lower.contains("poweredge") {
            ("dell", "Dell iDRAC")
        } else if lower.contains("supermicro") || lower.contains("smc") {
            ("supermicro", "Supermicro")
        } else if lower.contains("hpe")
            || lower.contains("hewlett")
            || lower.contains("ilo")
            || obj
                .get("Oem")
                .and_then(Value::as_object)
                .is_some_and(|o| o.contains_key("Hpe") || o.contains_key("Hp"))
        {
            ("generic", "HPE iLO")
        } else if lower.contains("lenovo") || lower.contains("xcc") || lower.contains("thinksystem")
        {
            ("generic", "Lenovo XCC")
        } else if lower.contains("cisco") || lower.contains("cimc") || lower.contains("ucs") {
            ("generic", "Cisco CIMC")
        } else if lower.contains("asrock") {
            ("generic", "ASRock Rack")
        } else if lower.contains("openbmc") {
            ("generic", "OpenBMC")
        } else {
            ("generic", "Generic Redfish")
        };

    Some(RedfishRootInfo {
        bmc_vendor: bmc_vendor.to_string(),
        vendor_label: vendor_label.to_string(),
        product,
        redfish_version,
    })
}

/// Build an unauthenticated `curl --config -` stdin config for `GET https://<host>/redfish/v1`.
/// Disables HTTP redirects to prevent SSRF bounce to unintended hosts, and enforces a 2s timeout
/// and 256 KiB response size ceiling.
pub fn build_discovery_redfish_curl_stdin(host: Ipv4Addr, insecure_tls: bool) -> String {
    let mut script = String::new();
    script.push_str("silent\n");
    script.push_str("show-error\n");
    script.push_str("fail\n");
    script.push_str(&format!(
        "connect-timeout = {DISCOVERY_REDFISH_TIMEOUT_SECS}\n"
    ));
    script.push_str(&format!("max-time = {DISCOVERY_REDFISH_TIMEOUT_SECS}\n"));
    script.push_str(&format!("max-filesize = {DISCOVERY_REDFISH_MAX_BYTES}\n"));
    if insecure_tls {
        script.push_str("insecure\n");
    }
    script.push_str(&format!("url = \"https://{host}/redfish/v1\"\n"));
    script.push_str("header = \"Accept: application/json\"\n");
    script.push_str(&format!(
        "header = \"User-Agent: dmfc-discover/{}\"\n",
        env!("CARGO_PKG_VERSION")
    ));
    script
}

/// One discovered BMC endpoint with recommended controller configuration hints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredBmc {
    pub host: String,
    pub ipmi_detected: bool,
    pub redfish_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iana_enterprise_id: Option<u32>,
    pub bmc_vendor: String,
    pub vendor_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redfish_version: Option<String>,
    pub recommended_interface: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_preset: Option<String>,
    pub recommended_monitor_only: bool,
}

/// Result of a bounded subnet BMC discovery scan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryReport {
    pub cidr: String,
    pub scanned_hosts: usize,
    pub duration_ms: u64,
    pub demo_mode: bool,
    pub discovered: Vec<DiscoveredBmc>,
}

impl DiscoveryReport {
    /// Format discovered BMCs as a clean Markdown table for CLI output.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("### BMC Subnet Discovery (`{}`)\n\n", self.cidr));
        out.push_str(&format!(
            "- **Hosts scanned:** {} (completed in {} ms)\n",
            self.scanned_hosts, self.duration_ms
        ));
        out.push_str(&format!(
            "- **BMCs discovered:** {}\n\n",
            self.discovered.len()
        ));
        if self.discovered.is_empty() {
            out.push_str(
                "_No IPMI (UDP 623) or Redfish (`/redfish/v1`) BMCs responded in this subnet._\n",
            );
            return out;
        }
        out.push_str(
            "| Host | Protocols | Vendor | Product | Redfish | Recommended `bmc_vendor` | Recommended `ipmi_interface` |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
        for bmc in &self.discovered {
            let mut protos = Vec::new();
            if bmc.ipmi_detected {
                protos.push("IPMI");
            }
            if bmc.redfish_detected {
                protos.push("Redfish");
            }
            let proto_str = protos.join(" + ");
            let prod = bmc.product.as_deref().unwrap_or("-");
            let rf_ver = bmc.redfish_version.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | `{}` | `{}` | `{}` |\n",
                bmc.host,
                proto_str,
                bmc.vendor_label,
                prod.replace('|', "\\|"),
                rf_ver,
                bmc.bmc_vendor,
                bmc.recommended_interface,
            ));
        }
        out
    }
}

/// Single-flight guard preventing concurrent subnet discovery scans on the HTTP API.
#[derive(Debug, Default)]
pub struct DiscoveryManager {
    in_flight: Arc<AtomicBool>,
}

pub struct DiscoveryScanGuard {
    in_flight: Arc<AtomicBool>,
}

impl Drop for DiscoveryScanGuard {
    fn drop(&mut self) {
        self.in_flight.store(false, Ordering::SeqCst);
    }
}

impl DiscoveryManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_begin_scan(&self) -> Result<DiscoveryScanGuard, String> {
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(
                "A subnet BMC discovery scan is already in progress; wait for it to finish"
                    .to_string(),
            );
        }
        Ok(DiscoveryScanGuard {
            in_flight: Arc::clone(&self.in_flight),
        })
    }
}

fn probe_udp_rmcp_asf(host: Ipv4Addr) -> Option<AsfPongInfo> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let timeout = Duration::from_millis(DISCOVERY_UDP_TIMEOUT_MS);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let tag: u8 = (u32::from(host) & 0xFF) as u8;
    let tag = if tag == 0 { 0x42 } else { tag };
    let ping = build_asf_presence_ping(tag);
    let target = SocketAddr::new(IpAddr::V4(host), IPMI_RMCP_PORT);
    sock.send_to(&ping, target).ok()?;

    let mut buf = [0u8; 256];
    let (n, src) = sock.recv_from(&mut buf).ok()?;
    if src.ip() != IpAddr::V4(host) {
        return None;
    }
    parse_asf_presence_pong(&buf[..n], Some(tag))
}

fn probe_redfish_root(host: Ipv4Addr, insecure_tls: bool) -> Option<RedfishRootInfo> {
    // Fast TCP 443 connect pre-check prevents spawning curl subprocesses on non-HTTPS hosts.
    let addr = SocketAddr::new(IpAddr::V4(host), 443);
    if TcpStream::connect_timeout(&addr, Duration::from_millis(DISCOVERY_TCP_PROBE_TIMEOUT_MS))
        .is_err()
    {
        return None;
    }

    let stdin_cfg = build_discovery_redfish_curl_stdin(host, insecure_tls);
    let mut child = Command::new("curl")
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin_pipe) = child.stdin.take() {
        let _ = stdin_pipe.write_all(stdin_cfg.as_bytes());
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() || output.stdout.is_empty() {
        return None;
    }
    let val: Value = serde_json::from_slice(&output.stdout).ok()?;
    parse_redfish_root_json(&val)
}

fn recommend_preset_for_discovered(vendor: &str, product: Option<&str>) -> Option<String> {
    if vendor != "dell" {
        return None;
    }
    let lower = product.unwrap_or("").to_ascii_lowercase();
    if lower.contains("t3") || lower.contains("t4") || lower.contains("t6") {
        Some("tower-quiet".to_string())
    } else if lower.contains("r7") || lower.contains("r5") {
        Some("quiet-2u".to_string())
    } else {
        Some("balanced-1u".to_string())
    }
}

fn assemble_discovered_bmc(
    host: Ipv4Addr,
    pong: Option<AsfPongInfo>,
    rf: Option<RedfishRootInfo>,
) -> Option<DiscoveredBmc> {
    if pong.is_none() && rf.is_none() {
        return None;
    }
    let ipmi_detected = pong.as_ref().is_some_and(|p| p.ipmi_supported);
    let redfish_detected = rf.is_some();
    if !ipmi_detected && !redfish_detected {
        return None;
    }

    let iana = pong.as_ref().map(|p| p.iana_enterprise_id);
    let (bmc_vendor, vendor_label) = if let Some(ref info) = rf {
        (info.bmc_vendor.clone(), info.vendor_label.clone())
    } else if let Some(id) = iana {
        let (v, lbl) = vendor_from_iana_enterprise(id);
        (v.to_string(), lbl.to_string())
    } else {
        ("generic".to_string(), "Generic IPMI".to_string())
    };

    let product = rf.as_ref().and_then(|r| r.product.clone());
    let redfish_version = rf.as_ref().and_then(|r| r.redfish_version.clone());

    let product_lower = product.as_deref().unwrap_or("").to_ascii_lowercase();
    let prefer_dell_redfish = bmc_vendor == "dell"
        && redfish_detected
        && (product_lower.contains("idrac9")
            || product_lower.contains("idrac10")
            || product_lower.contains("r740")
            || product_lower.contains("r640")
            || product_lower.contains("r750")
            || product_lower.contains("r650"));
    let recommended_interface = if (!ipmi_detected && redfish_detected) || prefer_dell_redfish {
        "redfish".to_string()
    } else {
        "lanplus".to_string()
    };

    let recommended_monitor_only =
        bmc_vendor == "generic" || (recommended_interface == "redfish" && bmc_vendor != "dell");
    let recommended_preset = if recommended_monitor_only {
        None
    } else {
        recommend_preset_for_discovered(&bmc_vendor, product.as_deref())
    };

    Some(DiscoveredBmc {
        host: host.to_string(),
        ipmi_detected,
        redfish_detected,
        iana_enterprise_id: iana,
        bmc_vendor,
        vendor_label,
        product,
        redfish_version,
        recommended_interface,
        recommended_preset,
        recommended_monitor_only,
    })
}

/// Scan an approved private/RFC 5737 subnet (`/24` to `/32`) using at most 16 worker threads.
pub fn scan_subnet(
    cidr: &str,
    insecure_tls: bool,
    stop_flag: Option<&Arc<AtomicBool>>,
) -> Result<DiscoveryReport, String> {
    let range = validate_discovery_cidr(cidr)?;
    let started = Instant::now();
    let total_hosts = range.hosts.len();
    let queue = Arc::new(Mutex::new(VecDeque::from(range.hosts)));
    let results = Arc::new(Mutex::new(Vec::<(Ipv4Addr, DiscoveredBmc)>::new()));

    let worker_count = total_hosts.clamp(1, MAX_DISCOVERY_WORKERS);
    let mut handles = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let q = Arc::clone(&queue);
        let res = Arc::clone(&results);
        let stop = stop_flag.cloned();
        handles.push(thread::spawn(move || loop {
            if stop.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
                break;
            }
            let next_host = {
                let mut guard = q.lock().unwrap_or_else(|e| e.into_inner());
                guard.pop_front()
            };
            let Some(host) = next_host else {
                break;
            };
            let pong = probe_udp_rmcp_asf(host);
            let rf = probe_redfish_root(host, insecure_tls);
            if let Some(bmc) = assemble_discovered_bmc(host, pong, rf) {
                if let Ok(mut out) = res.lock() {
                    out.push((host, bmc));
                }
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let mut collected = results.lock().map(|g| g.clone()).unwrap_or_default();
    collected.sort_by_key(|(ip, _)| u32::from(*ip));
    let discovered: Vec<DiscoveredBmc> = collected.into_iter().map(|(_, b)| b).collect();

    Ok(DiscoveryReport {
        cidr: range.cidr,
        scanned_hosts: total_hosts,
        duration_ms: started.elapsed().as_millis() as u64,
        demo_mode: false,
        discovered,
    })
}

/// Synthetic zero-I/O subnet discovery result for `--demo-ui` preview and Playwright E2E tests.
/// Still validates CIDR SSRF & `/24` rules before returning 3 realistic RFC 5737 hosts.
pub fn demo_discovery_report(cidr: &str) -> Result<DiscoveryReport, String> {
    let range = validate_discovery_cidr(cidr)?;
    let discovered = vec![
        DiscoveredBmc {
            host: "192.0.2.21".to_string(),
            ipmi_detected: true,
            redfish_detected: true,
            iana_enterprise_id: Some(674),
            bmc_vendor: "dell".to_string(),
            vendor_label: "Dell iDRAC".to_string(),
            product: Some("PowerEdge R630 (iDRAC8)".to_string()),
            redfish_version: Some("1.0.0".to_string()),
            recommended_interface: "lanplus".to_string(),
            recommended_preset: Some("balanced-1u".to_string()),
            recommended_monitor_only: false,
        },
        DiscoveredBmc {
            host: "192.0.2.22".to_string(),
            ipmi_detected: true,
            redfish_detected: true,
            iana_enterprise_id: Some(674),
            bmc_vendor: "dell".to_string(),
            vendor_label: "Dell iDRAC".to_string(),
            product: Some("PowerEdge R740 (iDRAC9)".to_string()),
            redfish_version: Some("1.18.0".to_string()),
            recommended_interface: "redfish".to_string(),
            recommended_preset: Some("quiet-2u".to_string()),
            recommended_monitor_only: false,
        },
        DiscoveredBmc {
            host: "192.0.2.23".to_string(),
            ipmi_detected: true,
            redfish_detected: true,
            iana_enterprise_id: Some(10876),
            bmc_vendor: "supermicro".to_string(),
            vendor_label: "Supermicro".to_string(),
            product: Some("Supermicro X12DPi-N6".to_string()),
            redfish_version: Some("1.11.0".to_string()),
            recommended_interface: "lanplus".to_string(),
            recommended_preset: None,
            recommended_monitor_only: false,
        },
    ];
    Ok(DiscoveryReport {
        cidr: range.cidr,
        scanned_hosts: range.hosts.len(),
        duration_ms: 42,
        demo_mode: true,
        discovered,
    })
}
