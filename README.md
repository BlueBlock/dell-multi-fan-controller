<div align="center">
  <h1>dell-multi-fan-controller</h1>
  <p>
    <a href="https://github.com/BlueBlock/dell-multi-fan-controller/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/BlueBlock/dell-multi-fan-controller/actions/workflows/ci.yml/badge.svg"></a>
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
    <img alt="Rust 1.80+" src="https://img.shields.io/badge/rust-1.80%2B-orange.svg">
    <img alt="100% Safe Rust" src="https://img.shields.io/badge/unsafe-forbid-success.svg">
    <img alt="Docker Image ~25 MB" src="https://img.shields.io/badge/docker-~25%20MB%20Alpine-2496ED.svg">
    <img alt="Telemetry: None" src="https://img.shields.io/badge/telemetry-none-22C55E.svg">
  </p>
  <p><strong>A lightweight, single-container Rust + <code>ipmitool</code> fan controller for managing custom temperature-to-fan curves across multiple Dell PowerEdge iDRAC endpoints.</strong></p>
</div>

---

## Why This Exists

Dell PowerEdge servers equipped with third-party PCIe cards, NVMe adapters, GPUs, or non-Dell drives often trigger iDRAC's third-party PCIe thermal response — locking chassis fans to loud, high RPMs even at idle. Running one fixed-speed script or container per server wastes acoustic headroom at idle, risks under-cooling under load, and creates fleet management sprawl.

**`dell-multi-fan-controller`** manages your entire fleet from **one ~25 MB Alpine container** (a ~700 KB stripped Rust binary + `ipmitool`, running as non-root UID 1000) or as a standalone Linux binary:

- **Per-host multi-band curves:** Map CPU-zone temperatures to exact static fan percentages per server.
- **Anti-oscillation damping:** Step up **immediately** on heat spikes; step down only after **both** a temperature hysteresis drop and a minimum dwell timer are satisfied.
- **Third-party hardware safety:** Supports `force_static_mode` (never hand control back to runaway Dell auto curves), configurable `shutdown_fan_pct`, optional OEM `pre_static_raw_commands`, and a `max_fan_rpm_guard` runaway detector.
- **Prompt graceful shutdown:** Interruptible sleep wakes immediately on `SIGTERM`/`SIGINT` (no waiting out a 30s sleep and getting `SIGKILL`ed by Docker) and applies each host's shutdown safety profile cleanly.
- **Real-world fleet resilience:** Skips powered-off hosts without error spam, supports per-host IPMI timeouts for remote/WAN links, supports bounded canary windows (`max_runtime_minutes`), writes size-capped/rotating JSONL telemetry (including ambient inlet/exhaust temps and sanitized IPMI errors), and exports scrubbed history summaries (`--summarize-log`).
- **Hardened credential handling:** Passes passwords via `IPMI_PASSWORD` with `ipmitool -E` (never `-P` on `argv`), wraps credentials in a redacted `SecretString`, forbids `unsafe` Rust (`unsafe_code = "forbid"`), and supports environment variables (`idrac_password_env`), Docker secrets/files (`idrac_password_file`), and inline fallback (`idrac_password`).

---

## Compatibility & Thermal Safety

> [!WARNING]
> **Use at your own risk — you are overriding Dell's automatic thermal fan control.**
> Always start with **one server** and a bounded canary window (`"max_runtime_minutes": 120` or `180`) while monitoring CPU, inlet/exhaust, NVMe, HBA, and GPU temperatures before enabling continuous operation.

### Hardware & Firmware Support

| Platform / iDRAC | Manual Raw IPMI (`0x30 0x30`) | Notes |
|---|---|---|
| **12th-gen PowerEdge** (iDRAC7, e.g. R620/R720/T620) | Supported | Requires **IPMI Over LAN** enabled in iDRAC network settings. |
| **13th-gen PowerEdge** (iDRAC8, e.g. R630/R730/R730xd) | Supported | Requires **IPMI Over LAN** enabled. Tested with mixed OEM & third-party PCIe/NVMe hardware. |
| **14th-gen PowerEdge** (iDRAC9, older firmware `<= 3.30.30.30`) | Supported | Dell removed raw manual fan control (`0x30 0x30`) in newer iDRAC9 firmware releases (`>= 3.34.34.34`). |
| **14th-gen+ PowerEdge** (iDRAC9 newer firmware / iDRAC10) | Not supported | Newer firmware rejects raw manual fan writes; consider iDRAC thermal offset / `racadm` profiles instead. |

- **CPU-zone visibility only:** This controller reads iDRAC CPU-zone temperature sensors (`entity 3.x` or `CPU` sensor names). If a chassis holds NVMe drives, HBAs, NICs, or GPUs whose temperatures iDRAC cannot read, validate a conservative static floor (`fan_curve[0]`) against OS-level telemetry (`smartctl`, `nvme smart-log`, `nvidia-smi`). See [COMPATIBILITY.md](COMPATIBILITY.md) for the community-tested PowerEdge matrix and third-party hardware thermal notes.

---

## Help Expand Dell Hardware Support (Scrubbed Read-Only Probe)

Because we do not own every Dell PowerEdge chassis, tower, blade, and iDRAC firmware revision, community hardware probes directly improve sensor parsing, entity matching, and firmware quirk handling for everyone.

**Have a Dell PowerEdge server?** Run our built-in, **100% read-only** probe in one command and paste the scrubbed Markdown into a [Hardware Compatibility Report](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml):

**Standalone (no `servers.json` needed):**

```bash
docker run --rm -e IPMI_PASSWORD='<your-idrac-password>' \
  ghcr.io/blueblock/dell-multi-fan-controller:1.2.0 \
  --probe-host 192.0.2.10 --probe-user root
```

**Or against an existing `servers.json`:**

```bash
docker compose -f deploy/docker-compose.yml run --rm dell-multi-fan-controller --probe
# Optional: probe a single named entry
docker compose -f deploy/docker-compose.yml run --rm dell-multi-fan-controller --probe --server compute-1u-01
```

**Share a scrubbed tuning & history summary after a canary or soak run:**

```bash
docker compose -f deploy/docker-compose.yml run --rm dell-multi-fan-controller \
  --summarize-log /logs/dell-multi-fan-controller.jsonl \
  --config /app/config/servers.json
```

This automatically reads rotated backups (`.1`, `.2`, ...), anonymizes server names (`Host #1`, `Host #2`), omits all IPs/credentials, and reports CPU/inlet/exhaust temperature percentiles, fan % & RPM ranges, band residency, hunting rate, and sanitized curve profiles.

> [!NOTE]
> **Privacy & Safety Guarantees (`--probe` / `--probe-host`):**
> - **Strictly read-only:** Only runs `mc info`, `fru print 0`, `sdr type temperature`, `sdr type fan`, and Dell's read-only 3rd-party PCIe response query. It **never** changes fan speeds or iDRAC settings.
> - **Allowlist-filtered & scrubbed:** Automatically drops Dell **Service Tags**, serial numbers, asset tags, manufacturing dates, UUID/GUIDs, MAC addresses, IP addresses, usernames, passwords, internal hostnames (labels become `Host #1`), and raw `stderr` banners.
> - **Clean stdout for easy sharing:** Progress notes go to `stderr` while only the scrubbed Markdown goes to `stdout` (pipe to a file or clipboard, then visually inspect before pasting into GitHub).

---

## Quick Start

### 1. Create your configuration

```bash
cp config/servers.example.json config/servers.json
chmod 600 config/servers.json
```

Edit `config/servers.json` with your target iDRAC host(s) and fan curves. Leave `"max_runtime_minutes": 180` for your first canary run.

Provide iDRAC passwords via environment variables (`idrac_password_env`, recommended), mounted secret files (`idrac_password_file`), or inline (`idrac_password`).

### 2. Validate your config before touching any iDRAC

```bash
docker compose -f deploy/docker-compose.yml run --rm dell-multi-fan-controller --check-config
```

### 3. Start with Docker Compose

**Option A — Build locally (default in `deploy/docker-compose.yml`):**

```bash
cd deploy
docker compose up -d --build
docker logs -f dell-multi-fan-controller
```

**Option B — Pull a pre-built image from GHCR:**

```yaml
services:
  dell-multi-fan-controller:
    image: ghcr.io/blueblock/dell-multi-fan-controller:1.2.0
    container_name: dell-multi-fan-controller
    restart: unless-stopped
    environment:
      CONFIG_PATH: /app/config/servers.json
      IDRAC_PW_COMPUTE_01: "${IDRAC_PW_COMPUTE_01}"
    volumes:
      - ./config:/app/config:ro
      - ./logs:/logs
```

> [!TIP]
> Mount the **config directory** (`./config:/app/config:ro`), not a single file, so atomic editor saves (`vim`, `nano`, Ansible) do not break the bind mount. If your Docker bridge cannot route UDP 623 to your management VLAN, uncomment `network_mode: host`.

### 4. Review canary telemetry & promote to continuous mode

Inspect `logs/dell-multi-fan-controller.jsonl` after the canary window exits cleanly. Once temperatures, RPMs, and band transitions look solid, set `"max_runtime_minutes": 0` and restart the container.

### Bare-Metal / Linux Binary (Optional)

You can also run the compiled Rust binary directly on any Linux host (such as Proxmox or a management VM) with `ipmitool` installed:

```bash
cargo build --release --locked
sudo install -m 0755 target/release/dell-multi-fan-controller /usr/local/bin/dell-multi-fan-controller
dell-multi-fan-controller --config /etc/dell-fan-controller/servers.json --check-config
dell-multi-fan-controller --config /etc/dell-fan-controller/servers.json
```

---

## Docker Tag Strategy

When published via GitHub Container Registry (`ghcr.io/blueblock/dell-multi-fan-controller`), each release tag produces:

- **`:X.Y.Z`** (e.g. `:1.2.0`) — Exact immutable version pin. **Recommended for production/homelab stability.**
- **`:X.Y`** (e.g. `:1.2`) — Receives non-breaking patch updates within a minor release.
- **`:latest`** — Tracks the newest tagged release (may advance across major versions).

---

## CLI Options

```text
dell-multi-fan-controller [--config <path>] [--check-config]
dell-multi-fan-controller --probe [--config <path>] [--server <name>]
IPMI_PASSWORD='<password>' dell-multi-fan-controller --probe-host <host> [--probe-user <user>] [--probe-timeout <sec>]
dell-multi-fan-controller --summarize-log <path> [--config <path>]
```

| Flag | Description |
|---|---|
| `--config <path>` | Path to `servers.json` (overrides `$CONFIG_PATH`; defaults to `/app/config/servers.json`) |
| `--check-config` | Parse and validate configuration, then exit `0`/`1` without contacting any iDRAC hosts |
| `--probe` | Run a read-only, scrubbed hardware compatibility probe for servers in `servers.json` (prints Markdown to stdout) |
| `--server <name>` | Limit `--probe` to a single server entry from `servers.json` |
| `--probe-host <host>` | Run a standalone read-only, scrubbed probe without a config file (reads password from `$IPMI_PASSWORD`) |
| `--probe-user <user>` | iDRAC username for `--probe-host` (default: `root`) |
| `--probe-timeout <sec>` | Per-command IPMI timeout in seconds for `--probe-host` (default: `20`) |
| `--summarize-log <path>` | Summarize JSONL history (including rotated backups) into scrubbed Markdown; add `--config` to include sanitized curve profiles (no live passwords required) |
| `-V`, `--version` | Print binary name and version and exit |
| `-h`, `--help` | Print usage help and exit |

---

## Control Loop Architecture

```mermaid
flowchart TD
    Start["Loop tick for enabled server"] --> ReadSDR["Query IPMI SDR: temperature & fan RPM"]
    ReadSDR --> CheckCPU{"CPU-zone sensors present?"}
    CheckCPU -- No --> Skip["Log skip (host likely powered off)"]
    CheckCPU -- Yes --> MaxTemp["Compute max CPU-zone temp (C)"]
    MaxTemp --> CheckEmerg{"temp >= emergency_threshold_c?"}

    CheckEmerg -- Yes --> CheckForce{"force_static_mode?"}
    CheckForce -- Yes --> EmergStatic["Apply top curve band in static mode"]
    CheckForce -- No --> EmergDyn["Switch to Dell dynamic mode (0x30 0x30 0x01 0x01)"]

    CheckEmerg -- No --> InDyn{"Currently in dell-dynamic?"}
    InDyn -- Yes --> CheckRec{"temp <= emergency - release_delta?"}
    CheckRec -- No --> HoldDyn["Remain in dell-dynamic (await recovery)"]
    CheckRec -- Yes --> ExitDyn["Return to static mode at matching band"]

    InDyn -- No --> CalcBand["Evaluate desired curve band"]
    CalcBand --> CompareBand{"Startup or band change?"}
    CompareBand -- "startup or desired > current" --> StepUp["Apply static % immediately"]
    CompareBand -- "desired < current" --> CheckDamp{"temp <= floor - hysteresis AND held >= min_step_hold_seconds?"}
    CheckDamp -- Yes --> StepDown["Step-down: apply lower static %"]
    CheckDamp -- No --> HoldBand["Hold current static band"]
    CompareBand -- "desired == current" --> HoldBand

    HoldBand --> CheckGuard{"max_fan_rpm > max_fan_rpm_guard OR loops >= reassert_static_every_loops?"}
    CheckGuard -- Yes --> Reassert["Re-apply current static % and reset counter"]
    CheckGuard -- No --> Done["Log telemetry & keep state"]
```

### Example Runtime Logs & JSONL Telemetry

**Stdout:**
```text
2026-12-13 12:00:00 Loading config: /app/config/servers.json
2026-12-13 12:00:00 Controller starting. servers=2 loop_interval=30s timeout=20s
2026-12-13 12:00:01 [compute-1u-01] temp=52C mode=static fan=10% reason=startup-init band=0
2026-12-13 12:00:02 [storage-2u-nvme] mode=skip reason=no-cpu-sensors sensors=Inlet Temp:22C, Exhaust Temp:24C
2026-12-13 12:00:31 [compute-1u-01] temp=58C mode=static fan=12% reason=band up band=1
```

**JSONL (`debug_log_path`):**
```json
{"band_floor_c":56,"band_index":1,"exhaust_temp_c":31,"fan_pct":12,"inlet_temp_c":23,"max_fan_rpm":3720,"mode":"static","reason":"band up","server":"compute-1u-01","temp_c":58,"ts":"2026-12-13 12:00:31"}
```

---

## Configuration Reference

See [config/servers.example.json](config/servers.example.json) for a complete, sanitized multi-host example (1U compute, 2U NVMe storage, and remote WAN site).

### Top-Level Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `loop_interval_seconds` | integer | `30` | Seconds to sleep between full fleet sweeps (`>= 1`) |
| `command_timeout_seconds` | integer | `20` | Default per-command `ipmitool` timeout in seconds (`>= 1`) |
| `max_runtime_minutes` | integer | `0` | `0` = continuous; `> 0` = exit cleanly and apply shutdown safety after N minutes (canary mode) |
| `debug_log_path` | string / null | `null` | Optional path to append structured JSONL telemetry (non-fatal warning if unwritable) |
| `debug_log_max_mb` | integer | `10` | Max JSONL file size in MiB before rotating (`0` = unlimited for external `logrotate`) |
| `debug_log_max_files` | integer | `3` | Number of rotated backups to keep (`.1`, `.2`, ...; `0` = truncate in place) |
| `debug_log_mode` | string | `"all"` | `"all"` logs every loop tick; `"changes"` logs startup, band shifts, emergencies, reasserts, mode changes, and errors |
| `servers` | array | *required* | List of server objects (at least one enabled server required) |

### Per-Server Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | *required* | Host label for logs and JSONL telemetry |
| `enabled` | boolean | `true` | Set `false` to skip this host (disabled hosts may omit live credentials) |
| `idrac_host` | string | *required* | iDRAC IP address or hostname |
| `idrac_username` | string | *required* | iDRAC IPMI username |
| `idrac_password_env` | string | *optional* | Env var name holding the iDRAC password (**recommended**, highest precedence) |
| `idrac_password_file` | string | *optional* | Path to a file containing the iDRAC password (e.g. Docker secret) |
| `idrac_password` | string | *optional* | Plaintext password fallback (backward-compatible; one of the three password keys is required when enabled) |
| `fan_curve` | array | *required* | Non-empty list of `{ "temp_gte_c": int, "fan_pct": int (1..100) }` (auto-sorted ascending) |
| `hysteresis_down_c` | integer | `2` | Degrees C below current band floor required before stepping down |
| `min_step_hold_seconds` | integer | `180` | Minimum dwell seconds in the current band before stepping down |
| `reassert_static_every_loops` | integer | `10` | Loops between periodic static refreshes (`1` = every loop) |
| `emergency_threshold_c` | integer | `72` | CPU temperature (C) triggering emergency handling |
| `emergency_release_delta_c` | integer | `4` | Cooldown margin (C) below `emergency_threshold_c` to exit Dell dynamic mode |
| `force_static_mode` | boolean | `false` | If `true`, never hand back to Dell auto (recommended with non-Dell PCIe/NVMe hardware) |
| `shutdown_fan_pct` | integer / null | `null` | Static fan % applied on graceful stop when `force_static_mode: true` (defaults to `fan_curve[0].fan_pct`) |
| `max_fan_rpm_guard` | integer / null | `null` | Optional RPM threshold; immediately reasserts static control if any fan exceeds it |
| `command_timeout_seconds` | integer / null | `null` | Optional per-host IPMI timeout override (useful over WAN/VPN links) |
| `pre_static_raw_commands` | array of arrays | `[]` | Optional hex-byte sequences (e.g. `0x30`) sent via `ipmitool raw` before manual fan writes |
| `pre_static_raw_required` | boolean | `false` | If `true`, abort the host cycle if any pre-static command fails |

---

## IPMI Commands Used

| Purpose | Raw Bytes |
|---|---|
| Enable Dell automatic (dynamic) fan mode | `0x30 0x30 0x01 0x01` |
| Enable manual (static) fan mode | `0x30 0x30 0x01 0x00` |
| Set all chassis fans to `N%` static duty | `0x30 0x30 0x02 0xff 0x<hex>` |
| Disable Dell 3rd-party PCIe fan response (optional OEM pre-command) | `0x30 0xce 0x00 0x16 0x05 0x00 0x00 0x00` |

### Manual Emergency Reset (Return to Dell Auto)

To immediately restore a server to Dell automatic fan control at any time:

```bash
IPMI_PASSWORD='<password>' ipmitool -I lanplus -H <idrac_host> -U <user> -E raw 0x30 0x30 0x01 0x01
```

---

## Safe Curve Tuning & Troubleshooting

1. **Test one host at a time** with a 2–3 hour canary window (`"max_runtime_minutes": 180`).
2. **Stabilize IPMI transport first:** confirm zero timeouts or container restarts before lowering fan percentages.
3. **Tune one band at a time** and soak for 12–24 hours under realistic workloads. Keep `emergency_threshold_c` conservative.
4. **Fix narrow band hunting cleanly:** if a host oscillates between two adjacent bands, insert an intermediate band with a smaller duty jump or increase `hysteresis_down_c` / `min_step_hold_seconds`.
5. **Remote / VPN iDRAC timeouts:** set a higher per-host `"command_timeout_seconds": 45` on WAN endpoints while keeping local hosts snappy at `20`.
6. **Fans spiking back to 100% mid-run:** enable `"force_static_mode": true`, set `"max_fan_rpm_guard"` slightly above your top curve's normal RPM, and consider adding the Dell 3rd-party PCIe OEM disable sequence to `"pre_static_raw_commands"`.
7. **Unwritable log directory:** if `/logs` has mismatched host permissions, the controller logs a single warning and continues controlling fans safely. Fix ownership on the host (`chown 1000:1000 ./logs`) to enable JSONL logging.

---

## Building & Running Tests

Requires **Rust 1.80+** (`cargo`):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

Build and smoke-test the container locally:

```bash
docker build -f deploy/Dockerfile -t dell-multi-fan-controller:local .
docker run --rm dell-multi-fan-controller:local --version
```

---

## Contributing & Security

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for codebase layout, non-negotiable safety/privacy invariants, test expectations, and PR guidelines.
- **Hardware compatibility:** See [COMPATIBILITY.md](COMPATIBILITY.md) for community-tested PowerEdge models, firmware notes, and third-party PCIe/NVMe/HBA thermal guidance.
- **Security:** Please report vulnerabilities privately via GitHub Security Advisories — see [SECURITY.md](SECURITY.md).
- **Changelog:** Release history is tracked in [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under the [MIT License](LICENSE).

---

*Dell, PowerEdge, and iDRAC are trademarks or registered trademarks of Dell Technologies Inc. This project is an independent open-source tool and is not affiliated with, endorsed by, or sponsored by Dell Technologies.*
