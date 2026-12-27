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
| **14th-gen+ PowerEdge** | iDRAC9 `>= 3.34.34.34` / iDRAC10 | Not supported *(Redfish Thermal Profiles or `monitor_only: true`)* | Firmware rejects raw `0x30 0x30` manual fan control; use `"ipmi_interface": "redfish"` with `"redfish_control_mode": "dell_thermal_profile"` for discrete Dell Thermal Profile control (dwell-protected), or `"monitor_only": true` for read-only telemetry. See [Options for Newer iDRAC9 and iDRAC10 Servers](#alternatives-for-newer-idrac9-and-idrac10-servers) below. |

---

## Community-Tested PowerEdge Matrix

Verified reports submitted via [Hardware Compatibility Reports](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml) are recorded here.

| PowerEdge Model | iDRAC / Firmware | Status | 3rd-Party PCIe / Storage / GPU Class | Recommended Settings & Quirks | Report |
|---|---|---|---|---|---|
| **PowerEdge R630** | iDRAC8 `2.86` (IPMI `2.0`, Aux `0x00 0x06 0x56 0x56`) | Works (`force_static_mode`) | 1U rack (2 CPU sensors, 14 fan sensors) | Verified static curves, hysteresis/dwell, periodic reassert, and read-only `--probe`. | Maintainer verified |
| **PowerEdge R730xd** | iDRAC8 `2.86` (IPMI `2.0`, Aux `0x00 0x06 0x56 0x56`) | Works (`force_static_mode`) | 2U rack (2 CPU sensors, 6 fan sensors; third-party PCIe/NVMe compatible) | Verified static curves, hysteresis/dwell, powered-off skip, and read-only `--probe`. | Maintainer verified |
| **PowerEdge R230** | iDRAC8 `2.86` (IPMI `2.0`, Aux `0x00 0x06 0x56 0x56`) | Works (`force_static_mode`) | 1U entry rack (1 CPU sensor, 4 fan sensors) | Verified over high-latency WAN link using per-host `command_timeout_seconds`. | Maintainer verified |
| *(More models welcome!)* | — | — | — | Run `--probe-host` below to add your model! | [Submit](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml) |

---

## Experimental Supermicro Compatibility (`X9`–`X13` / ATEN BMCs)

Starting in **`v1.14.0`**, `dell-multi-fan-controller` includes an opt-in, clean-room **`"bmc_vendor": "supermicro"`** driver for remote fleet control of classic Supermicro BMCs (`0x30 0x45` mode + `0x30 0x70 0x66` per-zone duty, with automatic pre-override mode capture/restore and `inlet_sensor`/`exhaust_sensor` mapping).

| Motherboard | BMC / Firmware | Status | Zones & Sensors | Notes | Report |
|---|---|---|---|---|---|
| **Supermicro X10SRA-F** | AST2400 (`0x0857`), FW `3.88` (IPMI `2.0`) | Works *(Experimental)* | Zone `0x00` (`FAN1`–`FAN4`), Zone `0x01` (`FAN5` / `Fan A`); `CPU Temp` | Verified read-only `--probe`, both remote `lanplus` and local `/dev/ipmi0` (`open`), and independent Zone `0x00` / Zone `0x01` PWM control (`FAN1` empty ok); recommended `"inlet_sensor": "System Temp"`, `"exhaust_sensor": "PCH Temp"`. | [#20](https://github.com/BlueBlock/dell-multi-fan-controller/issues/20), [#23](https://github.com/BlueBlock/dell-multi-fan-controller/issues/23) |

### Generic IPMI 2.0 Read-Only Fleet Monitoring (`"bmc_vendor": "generic"`)

For mixed-vendor racks containing **HPE iLO**, **Lenovo XClarity**, **ASRock Rack**, **Gigabyte**, **Cisco CIMC**, or other standard IPMI 2.0 servers, set `"bmc_vendor": "generic"`:

- Automatically enforces `"monitor_only": true` (**0 OEM raw commands or fan writes** on poll, emergency, probe, or shutdown; explicitly setting `"monitor_only": false` is rejected at config validation).
- Surfaces CPU/socket temps, custom `inlet_sensor`/`exhaust_sensor` mappings, chassis fan RPMs & failed-fan alerts, host power state, optional wattage (`poll_power_watts: true`), Web UI charts, Prometheus `/metrics`, and Home Assistant MQTT Auto-Discovery (`BMC Reachable`).
- Test read-only sensor parsing anytime via `--probe-host <host> --probe-user <user> --probe-vendor generic --generate-config`.

- **Known scope & caveats:**
  - **X14 / H14 OpenBMC stacks** use a different IPMI command set and watchdog; `--probe` checks for OpenBMC read-only and flags it if detected.
  - **Low-RPM threshold loops:** If lowering quiet/Noctua fans trips BMC lower-critical RPM thresholds, the BMC will override raw commands to 100%; adjust thresholds manually with `ipmitool sensor thresh` rather than letting this controller rewrite BMC thresholds automatically.
  - **On-host Supermicro alternative:** For single-host deployments needing local `drivetemp`/`smartctl` HDD standby-guard or deep X14/H14 OpenBMC daemon control, see **[petersulyok/smfc](https://github.com/petersulyok/smfc)** (also acknowledged as a helpful protocol reference for Supermicro IPMI fan modes and BMC quirks).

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

## Alternatives for Newer iDRAC9 and iDRAC10 Servers

Newer iDRAC9 firmware (`>= 3.34.34.34`) and iDRAC10 reject raw IPMI `0x30 0x30` manual fan commands, so arbitrary per-percent PWM overrides are unavailable over IPMI. However, `dell-multi-fan-controller` supports **two built-in options** for iDRAC9/10 hosts:

### Built-In Option 1: Active Dell Redfish Thermal Profile Control (`redfish_control_mode: "dell_thermal_profile"`)

For Dell iDRAC9 (`>= 3.34`) and iDRAC10 servers, you can opt into discrete Dell Thermal Profile automation over Redfish HTTPS (`PATCH /redfish/v1/Managers/iDRAC.Embedded.1/Attributes` with `ThermalSettings.1.ThermalProfile`: `MinimumPower`, `Default`, `SoundCap`, `MaximumPerformance`, plus optional `ThermalSettings.1.FanSpeedOffset` — credentials passed strictly via `curl --config -` stdin, never `argv`):

```json
{
  "name": "compute-14g-idrac9",
  "enabled": true,
  "bmc_vendor": "dell",
  "ipmi_interface": "redfish",
  "redfish_control_mode": "dell_thermal_profile",
  "redfish_profile_dwell_seconds": 120,
  "redfish_insecure_tls": false,
  "idrac_host": "192.0.2.12",
  "idrac_username": "dmfc-fanctrl",
  "idrac_password_env": "IDRAC_PW_14G_01",
  "emergency_threshold_c": 76
}
```

- **Read-only by default:** All non-Dell or unspecified Redfish hosts remain strictly `"read_only"` (`monitor_only: true`). `"dell_thermal_profile"` is only accepted when `ipmi_interface == "redfish" && bmc_vendor == "dell" && !monitor_only`.
- **Flash/audit wear protection:** Non-emergency profile switches enforce `redfish_profile_dwell_seconds` (default `120s`, minimum `60s`), while thermal emergencies and failed fans immediately switch to `MaximumPerformance`.
- **Model-safe fallback & clean shutdown:** If a PowerEdge model rejects `SoundCap`, the controller automatically falls back to `Default`. On startup it captures the existing iDRAC profile and restores it on graceful shutdown.

### Built-In Option 2: Read-Only Fleet Monitoring (`monitor_only: true`)

If you run a mixed fleet (e.g. 12G/13G hosts with active fan curves alongside 14G/15G+ hosts on newer iDRAC9/iDRAC10), add `"monitor_only": true` to those newer servers in `servers.json` (no `fan_curve` required):

```json
{
  "name": "compute-14g-idrac9",
  "enabled": true,
  "monitor_only": true,
  "idrac_host": "192.0.2.12",
  "idrac_username": "root",
  "idrac_password_env": "IDRAC_PW_14G_01",
  "emergency_threshold_c": 76
}
```

This makes **0 IPMI fan writes** (including on shutdown) while still giving you live Web UI per-socket CPU/inlet/exhaust telemetry, animated chassis fan RPMs, full-width temperature/RPM history charts, Prometheus `/metrics`, Home Assistant MQTT Auto-Discovery, thermal health hints, and thermal-threshold alert webhooks.

### Software & iDRAC-Native Options (Start Here)

The approaches below are **independent workarounds outside the scope of this project** (not affiliated with or supported by `dell-multi-fan-controller`), ordered from least invasive to hardware-level modifications.

- **One-time iDRAC thermal profile & per-slot PCIe airflow tuning (`racadm` / Redfish):** These tweak Dell's built-in thermal algorithm rather than overriding it — they cannot drop fans to 5–15% like older IPMI control, and `FanSpeedOffset` is strictly additive (anything other than `Off` makes fans *louder*):
  ```bash
  # SSH to iDRAC (one-time configuration — do not run in a polling loop)
  racadm set System.ThermalSettings.FanSpeedOffset 255          # Off
  racadm set System.ThermalSettings.ThermalProfile "Minimum Power"  # or "Sound Cap" where supported
  racadm set System.ThermalSettings.AirExhaustTemp 70

  # Per-slot PCIe third-party cooling response (replaces legacy global ThirdPartyPCIFanResponse):
  racadm get system.pcieslotlfm
  racadm set System.PCIeSlotLFM.<slot>.LFMMode Disabled         # or Custom + CustomLFM floor
  ```
  - **License caveat:** Granular per-slot `PCIeSlotLFM` overrides (and some advanced cooling controls on newer iDRAC9 builds) commonly require an **iDRAC9 Datacenter license** — lower tiers may return an error or ignore the setting.
  - **Redfish equivalent:** The same thermal attributes are also configurable via a one-time Redfish `PATCH` to `https://<idrac-host>/redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DellAttributes/System.Embedded.1` (`ThermalSettings.1.ThermalProfile`, `ThermalSettings.1.FanSpeedOffset`, `ThermalSettings.1.ThirdPartyPCIFanResponse`).
  - **Keep inlet air cool:** On locked iDRAC9/10 curves, ambient inlet temperature strongly shifts the automatic fan floor — lowering room or rack intake temperature often produces the largest acoustic reduction.
- **14th-gen iDRAC9 firmware downgrade (`<= 3.30.30.30`):** Some 14th-gen homelab operators remain on or downgrade to iDRAC9 `<= 3.30.30.30` to retain `0x30 0x30` IPMI support.
  - **Anti-rollback block (`7.00.x`+):** Starting around June 2024 (`7.00.x` series and later), Dell introduced a bootloader anti-rollback lock on iDRAC9 that permanently prevents downgrading back to `3.30.30.30`.
  - **Security note:** Older iDRAC firmware lacks security fixes — only consider running `<= 3.30.30.30` on a strictly isolated management VLAN with no untrusted access.

### Third-Party / DIY Hardware Approaches

Where software control is unavailable, homelab operators sometimes move PWM fan control outside the BMC:

| Approach | What It Is | Notes & Caveats | Best For |
|---|---|---|---|
| **Arduino PWM fan proxy** (e.g., [haydonryan/dell-fan-proxy](https://github.com/haydonryan/dell-fan-proxy)) | Microcontroller wired inline between motherboard fan headers and fans; overrides PWM while passing/spoofing tach feedback so iDRAC does not flag missing fans | Tested on **R7515** (R540/R7415 similar); **only fits chassis with discrete cabled fan headers** — does *not* fit hot-swap backplane fan cages (e.g., R640/R740/R740xd/R750) | Least invasive hardware override on compatible cabled-fan 14th/15th-gen PowerEdge models |
| **Raspberry Pi Pico / Fanpico** (e.g., [tjko/fanpico](https://github.com/tjko/fanpico)) | Open-source standalone PWM fan controller supporting multiple fans, temp probes, and motherboard PWM/tach mapping | OS-independent; Pico W variants also support MQTT/web monitoring | Clean standalone multi-fan control |
| **ESP32 / ESPHome PWM controller** | Small microcontroller driving 4-pin PWM fans with temperature sensors and Home Assistant integration | Flexible custom curves; requires custom harness/re-pinning for proprietary server fan connectors | Rack exhaust fans or custom internal fan replacements |
| **External rack cooling fans** | Quiet 120 mm / 140 mm PWM rack intake/exhaust fans driven by an ESP32 or Fanpico | Leaves server internals and warranty untouched; lowers ambient inlet temp so iDRAC's own curve stays quieter | Reducing noise without modifying internal server fans |

> [!WARNING]
> **Hardware modification safety:**
> - **Proprietary pinouts & high current:** Server fans often use proprietary connectors and draw substantial 12 V current — verify pinouts and power delivery carefully rather than powering server fans through logic rails.
> - **Fail-safe cooling:** Any DIY controller should monitor temperatures independently and fail **high (100% fan speed)** if the controller loses power, crashes, or temperatures spike. Overheating a server is far worse than fan noise.
> - **Warranty & support:** Splicing fan cables or bypassing BMC thermal control can void warranties and is entirely at your own risk.

---

## How to Add Your Server

Run the built-in **read-only, scrubbed** probe (never changes fan speeds or iDRAC settings, and strips Service Tags, serials, asset tags, IPs, MACs, and credentials):

```bash
docker run --rm -e IPMI_PASSWORD='<your-idrac-password>' \
  ghcr.io/blueblock/dell-multi-fan-controller:1.17.0 \
  --probe-host 192.0.2.10 --probe-user root
```

1. Review the printed Markdown to confirm nothing private is present.
2. Open a [Hardware Compatibility Report](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml) and paste the output along with any third-party PCIe/storage/GPU notes — or open a pull request adding a sanitized row directly to the matrix above.
