# Hardware Compatibility Matrix

This page tracks community-tested Dell PowerEdge servers, iDRAC firmware revisions, and third-party PCIe / storage / GPU thermal notes for **`dell-multi-fan-controller`**.

> [!IMPORTANT]
> **Privacy First:** Never submit serial numbers, Dell Service Tags, asset tags, private IP addresses, internal hostnames, or credentials. Always use the built-in read-only `--probe-host` or `--probe` command (which strips sensitive fields automatically) and review the output before posting.

---

## iDRAC Generation Baseline

| Generation | iDRAC / Firmware | Manual Raw IPMI (`0x30 0x30`) | Notes |
|---|---|---|---|
| **12th-gen PowerEdge** (e.g. R420, R620, R720, R720xd, T620) | iDRAC7 | Supported | Enable **IPMI Over LAN** in iDRAC network settings. |
| **13th-gen PowerEdge** (e.g. R430, R630, R730, R730xd, T430, T630) | iDRAC8 | Supported | Enable **IPMI Over LAN**. Common sweet spot for mixed OEM and third-party PCIe/NVMe hardware. |
| **14th-gen PowerEdge** (e.g. R640, R740, R740xd, T640) | iDRAC9 `<= 3.30.30.30` | Supported | Works on older iDRAC9 firmware prior to Dell removing raw manual fan overrides. |
| **14th-gen+ PowerEdge** | iDRAC9 `>= 3.34.34.34` / iDRAC10 | Not supported | Firmware rejects raw `0x30 0x30` manual fan control; use iDRAC thermal profiles / `racadm` instead. |

---

## Community-Tested PowerEdge Matrix

Verified reports submitted via [Hardware Compatibility Reports](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml) are recorded here.

| PowerEdge Model | iDRAC / Firmware | Status | 3rd-Party PCIe / Storage / GPU Class | Recommended Settings & Quirks | Report |
|---|---|---|---|---|---|
| **PowerEdge R630** | iDRAC8 `2.86` (IPMI `2.0`, Aux `0x00 0x06 0x56 0x56`) | Works (`force_static_mode`) | 1U rack (2 CPU sensors, 14 fan sensors) | Verified static curves, hysteresis/dwell, periodic reassert, and read-only `--probe`. | Maintainer verified |
| **PowerEdge R730xd** | iDRAC8 `2.86` (IPMI `2.0`, Aux `0x00 0x06 0x56 0x56`) | Works (`force_static_mode`) | 2U rack (2 CPU sensors, 6 fan sensors; third-party PCIe/NVMe compatible) | Verified static curves, hysteresis/dwell, powered-off skip, and read-only `--probe`. | Maintainer verified |
| **PowerEdge R230** | iDRAC8 `2.86` (IPMI `2.0`, Aux `0x00 0x06 0x56 0x56`) | Works (`force_static_mode`) | 1U entry rack (1 CPU sensor, 4 fan sensors) | Verified over high-latency WAN link using per-host `command_timeout_seconds`. | Maintainer verified |
| *(More models welcome!)* | — | — | — | Run `--probe-host` below to add your model! | [Submit](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml) |

### Status Legend

- **Works:** Standard static curves + automatic Dell dynamic emergency fallback (`force_static_mode: false`) work cleanly.
- **Works (`force_static_mode`):** Recommended when third-party PCIe/NVMe hardware causes Dell dynamic mode to lock fans to high RPM.
- **Works (OEM pre-command):** Requires Dell's 3rd-party PCIe response disable sequence (`0x30 0xce 0x00 0x16 0x05 0x00 0x00 0x00`) in `pre_static_raw_commands`.
- **Blocked:** Firmware rejects manual raw `0x30 0x30` fan writes.

---

## Third-Party Hardware Thermal Guidance

Because `dell-multi-fan-controller` reads **CPU-zone temperature sensors** from iDRAC, always validate chassis airflow against OS-level telemetry when non-Dell expansion hardware is installed:

| Hardware Class | Typical Impact on Dell iDRAC | Practical Guidance |
|---|---|---|
| **PCIe NVMe adapters & M.2/U.2 NVMe drives** | Often triggers Dell's 3rd-party PCIe fan response; NVMe controllers run hot under sustained I/O without steady airflow. | Consider `force_static_mode: true`, a conservative static floor (`fan_curve[0]`, often 20–30% in 2U or higher in 1U), and verify temps with `nvme smart-log` / `smartctl`. |
| **Flashed SAS/SATA HBAs (e.g. LSI / Broadcom IT-mode)** | Passive heatsinks rely heavily on front-to-back server airflow and are rarely visible to iDRAC thermal sensors. | Verify HBA/ROC temperature under load and avoid ultra-low idle fan floors in dense drive chassis. |
| **10GbE / 25GbE / 40GbE SFP+ & Base-T NICs** | High-power transceivers and 10GBASE-T PHYs can overheat at very low fan duty cycles. | Check transceiver/NIC thermal readings (`ethtool -m` / `sensors`) during a 2–3 hour canary window. |
| **Passive / Datacenter GPUs** | Passive server GPUs have no onboard fans and require high static pressure under compute load. | Do **not** rely solely on CPU temperature curves if GPU load can occur while CPUs remain cool; set an adequate static floor or validate with `nvidia-smi` / `rocm-smi`. |
| **Non-Dell SATA / SAS HDDs** | May trigger elevated baseline fan speed in automatic mode on some iDRAC revisions, though thermal behavior is usually predictable. | Confirm drive temps with `smartctl` during scrub/resilver workloads before lowering idle curves. |

---

## How to Add Your Server

Run the built-in **read-only, scrubbed** probe (never changes fan speeds or iDRAC settings, and strips Service Tags, serials, asset tags, IPs, MACs, and credentials):

```bash
docker run --rm -e IPMI_PASSWORD='<your-idrac-password>' \
  ghcr.io/blueblock/dell-multi-fan-controller:1.2.0 \
  --probe-host 192.0.2.10 --probe-user root
```

1. Review the printed Markdown to confirm nothing private is present.
2. Open a [Hardware Compatibility Report](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml) and paste the output along with any third-party PCIe/storage/GPU notes — or open a pull request adding a sanitized row directly to the matrix above.
