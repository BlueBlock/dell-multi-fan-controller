# Changelog

## 1.17.4

- Hardened controller band indexing against empty `fan_curve` (PID-only / all-independent-zones) and live hot-reloads that shorten `fan_curve` mid-emergency (#34).
- Polished the Web UI History chart for multi-zone independent hosts: omits duplicate aggregate `Fan %`, uses distinct non-colliding zone colors, clearly labels `Peak RPM:` and `Power:` in a tooltip footer, shows `N independent zones` on all-independent-zones cards, and replaces hardcoded `"iDRAC9/10 safe"` with `"Read-only safe"` on non-Dell monitor-only hosts (#21, #33, #34).
- Synced `pid` and `pre_static_raw_commands` into `config/servers.schema.json` and expanded automated tests to 179 Rust + 25 Playwright E2E tests.

## 1.17.3

- Hardened the embedded Web UI HTTP server and frontend for homelab reverse proxies (Traefik, Nginx, Caddy, NPM, Cloudflare Tunnel, Tailscale Serve, HA Ingress) (#32):
  - Default-port normalization (`:443`/`:80`) and peer-verified `X-Forwarded-Host` / RFC 7239 `Forwarded` support for CSRF `Origin` checks when proxies rewrite `Host`.
  - Automatic `; Secure` session cookies when a trusted proxy sends `X-Forwarded-Proto: https`.
  - RFC 9112 `Transfer-Encoding: chunked` request body decoding, `Expect: 100-continue`, `16 KB` header limit, clean blocking-socket/TCP half-close teardown, and trailing-slash-free subpath support (`/fans` and `/fans/`).

## 1.17.2

- Fixed a `min_fan_rpm_guard` BMC-auto deadlock on Supermicro/multi-zone hosts where a healthy (`ok`) fan dipping below `min_fan_rpm_guard` handed control back to BMC auto and stayed permanently locked in `emergency-hold` (#21, #31); healthy low-RPM fans now stay in static mode, boost only affected zone(s), escalate if needed, and hold across the dwell window.
- Eliminated false `Thermal emergency active` alerts (Web UI, Prometheus, Home Assistant MQTT, webhooks, and thermal groups) during failed-fan handoffs and timed BMC-auto overrides when temperatures are below threshold.
- Preserved per-zone chips, Fan Curve tabs, and zone history across emergency/failed-fan/override states, and updated Web UI badges and duty cards to display vendor-neutral `FAILED FAN · BMC AUTO` / `BMC Auto`.

## 1.17.1

- Added clickable **per-zone Fan Curve tabs** (`Z0 CPU`, `Z1 Drive Bays`, etc.) in the Web UI **Fan Curve** card so hosts with independent zones display each zone's exact curve, emergency threshold, hover tooltip, and live operating point.
- Switched HTTP responses from `Referrer-Policy: no-referrer` to `Referrer-Policy: same-origin` for Traefik / reverse-proxy `Referer` matching flexibility while keeping zero outbound cross-origin referrer leakage (#29).
- Updated the host reachability badge to vendor-neutral **`IPMI ONLINE`** / **`IPMI UNREACHABLE`** (and `BMC Auto` for non-Dell monitor-only hosts) and refreshed the pinned `alpine:3.25` base image digest.

## 1.17.0

- Added non-destructive **`ui_profile`** (`"standard"` clean homelab default vs. opt-in `"enterprise"` mode) so Home/Standard users keep a clutter-free dashboard while opting into advanced fleet tools whenever needed.
- Added **Dell iDRAC9 (`>= 3.34`) & iDRAC10 Redfish Thermal Profile Control** (`ipmi_interface: "redfish"` + `redfish_control_mode: "dell_thermal_profile"`), **Automated Fan Calibration** (`--calibrate` + Web UI modal with acoustic/power efficiency knee discovery), and **Dedicated IPMI Password Rotation** (`--rotate-credentials`) with silent external `*_file` secret hot-reload.
- Added **Chassis PSU / Redundancy & SEL Health Monitoring** (`poll_chassis_health`, `poll_sel_events`, surfaced in Web UI PSU chips, Prometheus, Home Assistant MQTT, and alerts) plus **Read-Only Subnet BMC Auto-Discovery** in the Setup Wizard and Settings.
- Added **Rack / Thermal-Group Coordination** (`rack`, `u_position`, `u_height`, `thermal_group`, `tags`, neighbor emergency boost), **Visual Rack Elevation**, **BTU/hr & Electricity Cost Rollups** (`electricity_cost_per_kwh`), and **30-Day Rolling Baseline Drift Detection**.
- Added **Multi-User RBAC** (`Viewer` / `Operator` / `Admin`), **CIDR-Verified Reverse-Proxy Forward-Auth SSO** (Authelia, Authentik, Cloudflare Access, Tailscale Serve), **Commit-Confirmed Auto-Rollback**, **Config History & Rollback**, **Structured Audit Log (`audit.jsonl`)**, **RFC 5424 Syslog Forwarding**, and **PagerDuty / Opsgenie / Alertmanager** incident webhooks.

## 1.16.0

- Added an **Advanced JSON & Backup** tab inside the Admin-authenticated Settings modal (live dry-run validation, atomic save with live reload, 1-click redacted `servers.backup.json` download, write-only `__REDACTED__` secret handling, and Host-Swap protection).
- Added **`bmc_vendor: "generic"`** (standard read-only IPMI 2.0 telemetry for HPE iLO, Lenovo XClarity, ASRock Rack, Gigabyte, Cisco CIMC, etc.) and **`ipmi_interface: "redfish"`** (read-only HTTPS Redfish `/Thermal` + `/Power` polling for locked/IPMI-disabled modern BMCs).
- Added Home Assistant MQTT Auto-Discovery entities for per-zone Fan Duty (`%`) & Zone Temperature (`°C`), `"BMC Auto"` labels on Supermicro hosts, and 24h zone & external sensor overlays in the Web UI history charts.
- Upgraded HTTP external sensors with optional auth headers (`token_env`/`token_file`), `insecure_tls`, JSON `[*]` array wildcards, Prometheus `!=` selectors, endpoint deduplication, and concurrent polling — plus full hot-reload parity for webhooks, external sensors, and MQTT.
- Added per-webhook `min_level` / `events` routing, prolonged stale external sensor alerts, Fleet Maintenance timed BMC Auto overrides, and `Power by fan duty` correlation in Tuning & Diagnostics summaries.

## 1.15.0

- Added **independent per-zone fan curves & per-zone RPM guards** (`fan_zones` with `sensors`, `fan_curve`, `name`, `curve_interpolation`, `hysteresis_down_c`, `min_step_hold_seconds`, `stale_fan_pct`, `emergency_threshold_c`, `fans`, `min_fan_rpm_guard`, and `max_fan_rpm_guard`), with strict zone isolation and per-zone telemetry in Web UI, `/api/status`, Prometheus, and Home Assistant MQTT.
- Added Supermicro (`bmc_vendor`, `supermicro_zones`) and custom `inlet_sensor` / `exhaust_sensor` fields directly in the Web UI Setup Wizard and Settings editor (plus `--probe-vendor`).
- Added offline, client-side **Copy AI Prompt** buttons, Tuning & Diagnostics framing, and a Quick Guide in the Web UI (zero cloud AI keys or outbound requests).
- Hardened HTTP external sensor polling with pure-Rust `Transfer-Encoding: chunked` decoding, an 8 MB response cap (for TrueNAS Netdata Prometheus endpoints), and optional PromQL-style `{label="value"}` filtering in `metric`.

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
