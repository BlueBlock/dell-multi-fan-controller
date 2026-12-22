# Changelog

## 1.14.0

- Added experimental **Supermicro BMC support (`X9`–`X13` / ATEN BMCs)** via `"bmc_vendor": "supermicro"` (remote IPMI `0x30 0x45` / `0x30 0x70 0x66` zone control with prior-mode capture/restore, BMC settle pauses, Supermicro `Probe` output, `SUPERMICRO EXP` UI badge, and Supermicro Home Assistant MQTT Auto-Discovery device metadata; verified on X10SRA-F).
- Added optional `"inlet_sensor"` and `"exhaust_sensor"` SDR mapping for both Dell and Supermicro hosts (e.g., mapping `System Temp` / `PCH Temp` to Web UI cards, history charts, Prometheus, and Home Assistant MQTT).
- Excluded VRM sensors (e.g., `VcpuVRM Temp` on entity `8.x`) from auto-detected CPU sockets to prevent false multi-socket skew hints.

## 1.13.1

- Updated **Auto-Create Dedicated Account** default privilege for active fan control to a dedicated isolated `ADMINISTRATOR` account (`dmfc-fanctrl`, unique 20-char random password, `root` still discarded) because Dell iDRAC requires `ADMINISTRATOR` privilege for OEM NetFn `0x30` raw fan commands (`0x30 0x30` / `0x30 0xce`); `monitor_only` servers automatically select read-only `USER` privilege.
- Added graceful HTTP worker draining on Setup-to-Active handoff so `POST /api/wizard/complete` always flushes its `200 OK` response before releasing port `8080`.
- First release published with Trivy image scan gating, digest-pinned Docker base images, SBOM, and SLSA Build Provenance attestations.

## 1.13.0

- Interactive **First-Time Setup Wizard & Settings UI** over Home Assistant Ingress — add, test, edit, and remove Dell PowerEdge servers directly in the Web UI with live worker hot-reload (zero add-on restart needed).
- **Verified Home Assistant Ingress auto-authentication:** Admin actions work seamlessly inside Home Assistant Ingress (`172.30.32.2` + `X-Ingress-Path` + `SUPERVISOR_TOKEN`) without requiring a separate Web UI password, while direct port `8080/tcp` access (if enabled) stays protected by Admin auth.
- **Strictly write-only per-server credentials** stored in `0600` `.secrets/` files (never sent back to the browser, never stored inside `servers.json`), with optional `DMFC_MASTER_KEY` ChaCha20-Poly1305 encryption at rest via `env_vars`.
- **Auto-Create Dedicated Least-Privilege iDRAC Account** workflow in both the Setup Wizard and Settings: enter `root` once per server to provision a dedicated `fanctl` IPMI user with a unique 20-character random password via `ipmitool shell` stdin and immediately discard `root`.

## 1.12.0

- Initial Home Assistant Add-on packaging with Ingress Web UI support (`X-Frame-Options: SAMEORIGIN` and relative API paths).
- Automatic Home Assistant Mosquitto MQTT service discovery (`services: mqtt:want`).
- Built-in `demo_mode` option to test the Web UI and Home Assistant MQTT Auto-Discovery with a simulated 4-server fleet before connecting real iDRACs.
- Masked `env_vars` add-on option for passing `IDRAC_PW_*` and webhook tokens cleanly without storing secrets in `servers.json`.
