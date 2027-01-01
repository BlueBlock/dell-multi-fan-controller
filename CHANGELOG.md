# Changelog

All notable changes to `dell-multi-fan-controller` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/changes/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Forward-Auth SSO Provider Presets & Optional SSO Sign-Out (`src/config.rs`, `src/settings.rs`, `src/web.rs`, `web/index.html`, `config/servers.schema.json`, `README.md`, `SECURITY.md`):**
  - Added built-in **Provider Presets** in **Settings → Global & Security** (`Authelia / Tinyauth`, `Authentik Proxy Outpost`, `Cloudflare Access`, `Tailscale Serve`, `OAuth2-Proxy`, and `Custom`) that auto-detect current headers on load, pre-fill standard identity headers and default logout paths, and preserve user-customized logout URLs when switching presets.
  - Added optional `forward_auth.logout_url` validated as a same-origin root-relative `/...` path (rejecting `//` and `\`) or an explicit `http(s)://` URL with no embedded `@` userinfo, whitespace, or control characters; exposed on `GET /api/auth/status` strictly to authenticated Forward-Auth callers to enable the Web UI **Sign Out** button for SSO sessions without disclosing internal IdP URLs to anonymous requests.
  - Expanded automated verification to **180** Rust unit/integration/proxy tests and **26** Playwright Web UI E2E tests.

## [1.17.4] - 2026-12-31

### Fixed & Changed
- **Controller `fan_curve` Panic Hardening (`src/controller/mod.rs`, `src/controller/math.rs`, #34):**
  - Replaced 15 unchecked `server.fan_curve.len() - 1` / `server.fan_curve[idx]` accesses with safe `.saturating_sub(1)` and `.get(idx)` helpers so PID-only configs, all-independent-zones configs with no top-level curve, and live hot-reloads that shorten `fan_curve` mid-emergency can never panic.
- **History Chart Legend, Colors & Hover Tooltip Polish (`web/index.html`, #21, #33, #34):**
  - Omitted the redundant aggregate `Fan %` line, legend item, and tooltip entry on all-independent-zones hosts (keeping `Fan %` for single-curve and hybrid hosts).
  - Updated per-zone History series colors (`#e879f9`, `#fb7185`, `#14b8a6`, `#f97316`) so zone dots and lines no longer collide with `CPU` blue, `Inlet` green, `Exhaust` amber, or `Fan %` violet.
  - Separated unplotted summary stats into a clean `.tip-meta` footer row labeled **`Peak RPM:`** (and **`Power:`** when enabled), aligned `monitor_only` legend/tooltip labels consistently to **`Peak RPM`**, updated all-independent-zones `Target Fan Duty` cards to display `N independent zones`, and changed non-Dell `monitor_only` cards from hardcoded `"iDRAC9/10 safe"` to `"Read-only safe"`.
- **JSON Schema Parity & Expanded Automated Verification (`config/servers.schema.json`, `tests/`, #34):**
  - Added missing `pid` and `pre_static_raw_commands` definitions to `config/servers.schema.json`.
  - Expanded automated verification to **179** Rust unit/integration tests (adding dedicated multi-tick scenario matrix, live TCP reverse-proxy, and config/schema parity test suites) and **25** Playwright Web UI E2E tests (adding vendor/state/palette invariant coverage and an `npm run screenshots:audit` interactive HTML gallery generator).

## [1.17.3] - 2026-12-28

### Added & Fixed
- **Reverse-Proxy Hardening (`src/auth.rs`, `src/web.rs`, `web/index.html`, `README.md`, #32):**
  - Normalized scheme default ports (`:443` for `https`, `:80` for `http`) in CSRF `Origin` vs `Host` validation, and added peer-verified `X-Forwarded-Host` / RFC 7239 `Forwarded: host=...` fallback so proxies that rewrite `Host` (vanilla Nginx `$proxy_host`, Apache `ProxyPreserveHost Off`, or Traefik `passHostHeader: false`) still pass CSRF validation on login, Settings, and overrides.
  - Automatically appends `; Secure` to session `Set-Cookie` headers when a trusted proxy sends `X-Forwarded-Proto: https`, `X-Forwarded-Ssl: on`, or RFC 7239 `Forwarded: proto=https` (while preserving plain LAN HTTP login).
  - Added zero-dependency RFC 9112 `Transfer-Encoding: chunked` request body decoding (`400 Bad Request` on malformed chunks, `413 Payload Too Large` on overflow), `Expect: 100-continue` support, and doubled `MAX_HTTP_HEADER_BYTES` from `8 KB` to `16 KB` (with clean `431 Request Header Fields Too Large` handling) so large SSO JWTs/cookies never clip.
  - Switched accepted HTTP client sockets explicitly back to blocking mode (`set_nonblocking(false)`) and half-closed writes cleanly (`Shutdown::Write`) on teardown so multi-packet request bodies and error responses work reliably across Windows, macOS, Linux, and reverse proxies without TCP resets.
  - Updated Web UI `API_BASE` so stripped subpath reverse proxies work both with and without a trailing slash (`/fans` and `/fans/`), and added a **Reverse Proxy Setup (Traefik, Nginx, Caddy, Nginx Proxy Manager)** section to `README.md`.
- **Tests:** Expanded automated verification to **170** Rust unit/integration tests and **24** Playwright Web UI E2E tests.

## [1.17.2] - 2026-12-28

### Fixed
- **Eliminated `min_fan_rpm_guard` BMC-Auto Deadlock (`src/controller/mod.rs`, #21, #31):**
  - Separated true hardware fan faults (`0 RPM` or SDR `cr`/`nc`/`nr`) from healthy (`ok`, `> 0 RPM`) fans dipping below `min_fan_rpm_guard`.
  - Healthy fans below `min_fan_rpm_guard` no longer hand control back to BMC auto (which on Supermicro X10/X11 boards slowed fans down further in `Standard` mode and permanently deadlocked the server in `emergency-hold`, even across container restarts). Instead, the controller stays in static control, actively boosts duty on only the affected zone(s), escalates (`+failed_fan_boost_pct`) on subsequent ticks if RPM stays low, and latches the boosted floor across the dwell window (`min-rpm-guard-hold`).
  - Hardware failed-fan handoffs now hold under `failed-fan-hold` rather than sharing `emergency-hold`.
- **Eliminated False `Thermal emergency active` Alarms (`src/telemetry.rs`, `src/mqtt.rs`, `src/main.rs`, #21, #31):**
  - Added a single `is_thermal_emergency_state(...)` check wired across Web UI warnings, health confirmation, Prometheus (`dmfc_server_emergency_active`), `/api/rack`, `/api/status`, Home Assistant MQTT `emergency` binary sensor, and webhook/thermal-group emergency triggers so failed-fan handoffs, timed BMC-auto overrides, and `min-rpm-guard` boosts never raise thermal-emergency alerts when temperatures are below threshold.
  - Fixed `failed-fan` warning copy during BMC-auto handoff to report automatic BMC control rather than claiming remaining fans were boosted, used vendor-neutral `"BMC unreachable"` text on non-Dell hosts, and changed `override-dell-auto` timeline events from `crit` to `info`.
- **Preserved Per-Zone Telemetry & Vendor-Neutral BMC Auto UI (`src/controller/mod.rs`, `web/index.html`, #21, #31):**
  - Populated `zones` and external-sensor data across all emergency, failed-fan, override, and recovery snapshots so zone chips, Fan Curve tabs, and zone history remain visible.
  - Updated host badges to render `FAILED FAN · BMC AUTO` / `OVERRIDE · BMC AUTO` / `EMERGENCY · BMC AUTO` (with `DELL AUTO` on Dell hosts) and updated the `Fan Control` metric card to show `BMC Auto` / `iDRAC Auto` with the handoff reason instead of a stale static percentage.
- **Tests:** Expanded automated verification to **168** Rust unit/integration tests and **23** Playwright Web UI E2E tests.

## [1.17.1] - 2026-12-27

### Added
- **Per-Zone Fan Curve Switcher (`src/telemetry.rs`, `src/controller/zones.rs`, `src/web.rs`, `web/index.html`, #30):**
  - Exposed optional per-zone curve metadata (`fan_curve`, `curve_interpolation`, `emergency_threshold_c`) on independent `ZoneStatusDto` entries (omitted when empty/non-independent).
  - Added clickable per-zone tabs (`Z0 CPU`, `Z1 Drive Bays`, etc.) right on the Web UI **Fan Curve** card so multi-zone hosts plot each independent zone's own curve, emergency threshold, hover tooltip, and live `(temp, fan %)` operating point accurately.

### Fixed & Changed
- **Reverse-Proxy `Referer` Header Support (`src/web.rs`, #29, #30):**
  - Switched HTTP response headers from `Referrer-Policy: no-referrer` to `Referrer-Policy: same-origin` so same-origin API fetches include the `Referer` header for reverse-proxy matching rules (e.g., Traefik `HeaderRegexp`) while still stripping `Referer` completely on outbound cross-origin links.
- **Vendor-Neutral Reachability Badge (`web/index.html`, #21, #30):**
  - Updated the host reachability badge from `iDRAC ONLINE` / `iDRAC UNREACHABLE` to **`IPMI ONLINE`** / **`IPMI UNREACHABLE`**, and updated non-Dell monitor-only host cards to display **`BMC Auto`**.
- **Container Base Image Refresh (`deploy/Dockerfile`, #28):**
  - Refreshed the pinned `alpine:3.25` base image digest (`deacde4`).
- **Tests:** Expanded automated verification to **166** Rust unit/integration tests and **22** Playwright Web UI E2E tests.

## [1.17.0] - 2026-12-26

### Added
- **Wave A — `ui_profile`, Config History & Commit-Confirmed Auto-Rollback, Audit Log, RFC 5424 Syslog & Incident Webhooks (`src/audit.rs`, `src/syslog.rs`, `src/settings.rs`, `src/webhooks.rs`, `src/web.rs`, `web/index.html`):**
  - Added non-destructive `"ui_profile": "standard" | "enterprise"` (overridable via `UI_PROFILE`, default `"standard"`) keeping the Home/Standard Web UI clean and uncluttered while unlocking Enterprise controls on demand without hiding active security warnings or commit-confirmed countdowns.
  - Added automatic config snapshot history (`.history/`), live rollback (`GET /api/settings/history`, `POST /api/settings/rollback`), and Juniper-style **Commit-Confirmed** (`commit_confirmed_seconds`) timed saves with automatic rollback if unconfirmed before expiration.
  - Added structured JSONL admin/security audit logging (`audit_log_path`, `audit_log_max_mb`, `GET /api/audit`), non-blocking **RFC 5424 Syslog** forwarding (`syslog`: UDP/TCP, configurable facility, audit & alert streams), and native **PagerDuty**, **Opsgenie**, and **Alertmanager** webhook formats with automatic alert resolution.
- **Wave B — Multi-User RBAC & CIDR-Verified Reverse-Proxy Forward-Auth SSO (`src/auth.rs`, `src/web.rs`, `web/index.html`, `README.md`):**
  - Added multi-user local RBAC (`Viewer`, `Operator`, `Admin`) with last-Admin protection (`GET/POST/PUT/DELETE /api/auth/users`), optional `web_ui_require_auth`, and `web_ui_public_metrics_health` controls while preserving single-admin simplicity in `standard` mode.
  - Added CIDR-verified **Forward-Auth SSO** (`forward_auth`) supporting Authelia, Authentik, Cloudflare Access, and Tailscale Serve — trusting identity headers strictly when the actual TCP socket peer matches `trusted_proxy_cidrs` (never `X-Forwarded-For`), audit-logging and alerting on spoofed headers (`auth.forward_auth_spoof`), and defaulting unmapped users to `"none"`.
- **Wave C — Rack / Thermal-Group Coordination, Visual Rack Elevation, BTU/hr & Cost Rollups & 30-Day Rolling Baseline Drift (`src/baseline.rs`, `src/controller/mod.rs`, `src/telemetry.rs`, `src/summary.rs`, `src/web.rs`, `web/index.html`):**
  - Added optional per-server rack metadata (`rack`, `u_position`, `u_height`, `thermal_group`, `tags`) and top-level `thermal_groups` neighbor emergency fan boost (`neighbor_emergency_boost_pct`) so peers in the same thermal group preemptively boost airflow during a neighbor emergency.
  - Added an interactive **Rack Elevation** view, live fleet & per-server **BTU/hr** heat output and optional `electricity_cost_per_kwh` cost rollups, and **30-Day Rolling Baseline Drift Detection** comparing recent thermal/fan efficiency against historical baselines (with `GET /api/baseline` and Prometheus metrics).
- **Wave D — Automated Fan Calibration, IPMI Password Rotation, Silent Secret Hot-Reload & Dell iDRAC9/10 Redfish Thermal Profiles (`src/calibrate.rs`, `src/redfish.rs`, `src/ipmi/dell.rs`, `src/settings.rs`, `src/controller/mod.rs`, `src/web.rs`, `web/index.html`):**
  - Added safety-guarded **Automated Fan Calibration** (`--calibrate <server>` CLI and Admin Web UI modal with offline SVG RPM/Watts chart) stepping Dell and Supermicro fans across duty points to find the acoustic/power efficiency knee (`ΔWatts / ΔRPM`) and generate recommended RPM guards and starter curve JSON, with single-flight isolation and thermal/stall/cancel abort guards.
  - Added **Dedicated Dell IPMI Password Rotation** (`--rotate-credentials <server>` and Web UI action) verifying a live SDR poll with the new password over `ipmitool shell` stdin before atomically updating `.secrets/` (refusing `root` and slots 1–2, preserving `DMFC_MASTER_KEY` encryption, tracking credential age), plus silent live hot-reload for externally rotated `*_file` secrets without config history churn.
  - Added opt-in **Dell iDRAC9 (`>= 3.34`) & iDRAC10 Active Redfish Thermal Profile Control** (`ipmi_interface: "redfish"` + `redfish_control_mode: "dell_thermal_profile"`) switching `MinimumPower` / `Default` / `SoundCap` / `MaximumPerformance` (with optional `FanSpeedOffset`), enforcing minimum dwell (`redfish_profile_dwell_seconds >= 60`), automatic `SoundCap` → `Default` fallback, emergency `MaximumPerformance`, and startup capture + graceful shutdown restore.
- **Wave E — Chassis PSU / Redundancy & SEL Health Watcher & Read-Only Subnet BMC Auto-Discovery (`src/chassis.rs`, `src/discovery.rs`, `src/mqtt.rs`, `src/telemetry.rs`, `src/web.rs`, `web/index.html`):**
  - Added optional periodic **Chassis PSU / Redundancy & SEL Health Monitoring** (`poll_chassis_health`, `poll_sel_events`, `chassis_health_interval_seconds`, minimum `60s`) surfacing PSU status chips on server cards, recent critical SEL entries, Home Assistant MQTT sensors, Prometheus metrics, and alert webhooks.
  - Added read-only **Subnet BMC Auto-Discovery** (`POST /api/discover` and **Scan Local Network** in both the Setup Wizard and Settings) probing private RFC 1918/RFC 5737 subnets for Dell iDRAC, Supermicro, and Generic IPMI/Redfish endpoints with 1-click form pre-fill.
- **Hardened Kubernetes Deployment Pack & Prometheus Alert Rules (`deploy/kubernetes/`, `deploy/prometheus-alerts.yml`):**
  - Added production-ready Kubernetes manifests (`deployment.yaml`, `service.yaml`, `servicemonitor.yaml`, `networkpolicy.yaml`, `README.md`) with non-root `readOnlyRootFilesystem`, dropped capabilities, and strict egress/ingress policies, alongside `deploy/prometheus-alerts.yml` covering thermal emergencies, failed fans, unreachable BMCs, stale loops, HA failover, and excessive hunting.
- **Ownership & Supply-Chain Stewardship Policy (`SECURITY.md`, `README.md`):**
  - Documented explicit maintainer stewardship commitments (no silent handoffs/transfers, public advance notice, clean archive over unvetted handover, CI-only SLSA-attested builds, and SSH-signed commits/tags).

### Changed
- **Zero Dependency Bloat & Expanded Verification:** Maintained strictly **4 runtime Cargo crates** (`ctrlc`, `jiff`, `serde`, `serde_json`) and 100% safe Rust (`unsafe_code = "forbid"`), while expanding the automated test suite to **165** Rust unit/integration tests and **22** Playwright Web UI E2E tests.

## [1.16.0] - 2026-12-26

### Added
- **Authenticated Advanced JSON Config Editor & Redacted Backup Export (`src/settings.rs`, `src/web.rs`, `web/index.html`):**
  - Added an **Advanced JSON & Backup** tab to the Admin-authenticated Settings modal (`GET /api/settings/raw`, `POST /api/settings/raw/validate`, `PUT /api/settings/raw`) so `:rw` Docker, TrueNAS SCALE, Unraid, and Home Assistant Add-on users can edit full `servers.json` options (`fan_zones`, `external_sensors`, `schedules`, `pid`, `webhooks`, `mqtt`) live in the browser with dry-run validation and 1-click `servers.backup.json` download.
  - Strictly preserves write-only secrets: inline credentials are redacted to `"__REDACTED__"` on read, restored only when target hosts/ports/usernames/URLs are unchanged (Host-Swap protection across servers, MQTT, webhooks, and external sensors), arbitrary newly introduced `*_file` paths outside `.secrets/` are blocked, and orphaned `.secrets/` files for removed servers are cleaned up automatically.
- **Generic IPMI 2.0 Read-Only BMC Support (`bmc_vendor: "generic"`) & Read-Only Redfish Telemetry (`ipmi_interface: "redfish"`) (`src/config.rs`, `src/redfish.rs`, `src/ipmi/`, `src/probe.rs`, `src/mqtt.rs`, `web/index.html`):**
  - Added `"bmc_vendor": "generic"` (`--probe-vendor generic`) for standard IPMI 2.0 servers (HPE iLO, Lenovo XClarity, ASRock Rack, Gigabyte, Cisco CIMC, etc.) — automatically enforces `"monitor_only": true` (0 OEM raw commands or fan writes) with `GENERIC IPMI` badges and `Generic IPMI 2.0` Home Assistant MQTT device metadata.
  - Added `"ipmi_interface": "redfish"` (with optional `redfish_insecure_tls` and `redfish_chassis_id`) for read-only HTTPS Redfish `/Thermal` + `/Power` polling via stdin-only `curl --config -` (zero new Rust crates; auto-enforces `monitor_only: true`).
- **24h Zone & External Sensor History Overlays + Home Assistant MQTT Zone Discovery + Grafana Zone Panels (`src/telemetry.rs`, `src/controller/`, `src/mqtt.rs`, `web/index.html`, `deploy/grafana-dashboard.json`):**
  - Extended `HistoryPoint` and JSONL telemetry with optional `zone_fan_pct`, `zone_temp_c`, and `external_temps_c` series (persisted & re-seeded across restarts) and rendered dynamic overlay polylines, legends, and hover tooltips in the Web UI SVG history charts.
  - Added Home Assistant MQTT Auto-Discovery `sensor` entities for per-zone Fan Duty (`%`) and independent Zone Temperature (`°C`), plus `"BMC Auto"` profile labels on Supermicro hosts and Per-Zone Fan Duty & Driving Temperature panels in `deploy/grafana-dashboard.json`.
- **External HTTP Sensor Auth, `insecure_tls`, JSON Wildcards, Prom `!=` & Deduplicated Concurrent Polling (`src/config.rs`, `src/external.rs`):**
  - Added optional `auth_header`, `token_env` / `token_file` / `token` (redacted `SecretString`, stdin-only `curl --config -` for HTTPS), and `insecure_tls: true` for self-signed LAN HTTPS endpoints.
  - Added `[*]` JSON array wildcard `max()` aggregation (`disks[*].temperature`), numeric array index traversal, quoted-comma & `!=` Prometheus label selectors, endpoint fetch deduplication per sweep, and concurrent polling across distinct URLs.
- **Per-Webhook Severity/Event Filtering, Prolonged Stale External Sensor Alerts & Timed Fleet Maintenance (`src/webhooks.rs`, `src/main.rs`, `src/web.rs`, `web/index.html`):**
  - Added optional `min_level` (`"info"` | `"warn"` | `"crit"`) and `events` allowlist per webhook (automatically delivering recovery notices for alerts previously sent to a webhook), plus `external-sensor-stale` (`warn` + recovery) alerts after 5 minutes of staleness.
  - Extended `POST /api/override` with fleet-wide `"server": "*"` support and added a topbar **Maintenance** modal trigger (with quick `15m`/`30m`/`1h`/`2h` TTL pills and 1-click **Resume Normal**) when `web_ui_control_token` is enabled.
- **Power-vs-Fan Efficiency Correlation & TrueNAS `/dev/ipmi0` Docs (`src/summary.rs`, `deploy/truenas-scale/README.md`):**
  - Added a `Power by fan duty` correlation row (`+W low->high` delta) in `--summarize-log` and Web UI Tuning & Diagnostics when `poll_power_watts: true`, and documented TrueNAS SCALE `lanplus` vs `/dev/ipmi0` and Redfish trade-offs.

### Fixed & Changed
- **Full Hot-Reload Parity (`src/main.rs`, `src/webhooks.rs`):**
  - Moved HTTP external sensor polling into `ActiveWorkers` (0 polls in HA Standby; live restart when `external_sensors` change), kept the webhook dispatcher always ready so webhooks added after boot activate without restart, and wired `mqtt` config diffing into live reload.
- **Architecture Modularization (`src/ipmi/`, `src/controller/`):**
  - Split `src/ipmi.rs` into `src/ipmi/{mod.rs, sdr.rs, dell.rs, supermicro.rs}` and `src/controller.rs` into `src/controller/{mod.rs, math.rs, zones.rs}` with zero public API breakage.
- **Tests:** Expanded test suite to **135** Rust unit/integration tests and **11** Playwright Web UI E2E tests.

## [1.15.0] - 2026-12-26

### Added
- **Independent Per-Zone Fan Curves & Per-Zone RPM Guards (`src/config.rs`, `src/controller.rs`, `src/external.rs`, `src/ipmi.rs`, `src/telemetry.rs`, `src/mqtt.rs`, `web/index.html`, #25):**
  - Extended `fan_zones` with optional independent curve mode (`name`, `sensors`, `fan_curve`, `curve_interpolation`, `hysteresis_down_c`, `min_step_hold_seconds`, `stale_fan_pct`, `emergency_threshold_c`) while keeping existing `offset_pct` / `min_pct` / `max_pct` zone configs 100% backward-compatible.
  - Added per-zone fan mapping (`fans`) and per-zone RPM guard overrides (`min_fan_rpm_guard`, `max_fan_rpm_guard`) so mixed fan sizes (e.g., 80mm drive-bay fans vs. smaller high-RPM CPU coolers) can enforce distinct stall/runaway limits and show zone labels on Web UI fan tiles.
  - Enforced strict zone isolation: independent zones never fall back to the top-level CPU curve; missing/stale zone sensors fall back to `stale_fan_pct` only for their bound zone(s), and zone-only `external_sensors` (empty top-level `fan_curve`) do not bleed `stale_fan_pct` into the top-level curve.
  - Top-level `fan_curve` may be omitted on Supermicro hosts where every zone in `supermicro_zones` defines an independent curve; if still configured, the Web UI surfaces an informational `top-level-curve-unused` notice.
  - Any zone hitting `emergency_threshold_c` triggers full-chassis thermal emergency fallback with `emergency_release_delta_c` recovery hysteresis; temporary manual/profile overrides and `force_static_mode` failed-fan boosts apply cleanly across independent zones.
  - Exposed per-zone telemetry in `/api/status` (`zones`), Prometheus (`dmfc_server_zone_fan_duty_percent`, `dmfc_server_zone_temp_celsius`), Home Assistant MQTT state payloads (`zones`), and Web UI zone chips.
- **Supermicro Setup Wizard, Settings UI & `--probe-vendor` CLI (`src/main.rs`, `src/settings.rs`, `web/index.html`, #24):**
  - Added `--probe-vendor dell|supermicro` for standalone `--probe-host` runs, plus `bmc_vendor`, `supermicro_zones`, `inlet_sensor`, and `exhaust_sensor` fields in the First-Time Setup Wizard and Settings editor with BMC-neutral labels.
- **Client-Side Copy AI Prompt, Tuning & Diagnostics Framing, and Quick Guide (`web/index.html`, `README.md`):**
  - Added 100% offline, client-side **Copy AI Prompt** actions (with scrubbed telemetry and full schema keys including independent `fan_zones`) in the Curve Sandbox and Tuning & Diagnostics modal, plus a Quick Guide — zero API keys or outbound AI requests.
- **Prometheus External Sensor Label Selectors (`src/external.rs`, #27):**
  - Added optional PromQL-style `{label="value"}` filtering inside `external_sensors[].metric` (e.g., `smartctl_device_temperature{temperature_type="current"}`) while keeping plain metric-name max arbitration unchanged.

### Fixed
- **Chunked & Large External HTTP Sensor Polling (`src/external.rs`, #27):**
  - Added pure-Rust `Transfer-Encoding: chunked` decoding, sent `Accept-Encoding: identity`, and raised the HTTP response size cap from 1 MB to 8 MB so large chunked endpoints (such as TrueNAS Netdata `/api/v1/allmetrics?format=prometheus`) never split lines or truncate SMART metrics.
- **Documentation & Compatibility (`COMPATIBILITY.md`, `README.md`):**
  - Updated **Supermicro X10SRA-F** in `COMPATIBILITY.md` with verified `lanplus` + `/dev/ipmi0` and independent Zone `0x00`/`0x01` PWM control findings (#21, #23), fixed the `extra_sdr_sensors` `match` key typo in `README.md`, and highlighted `GET /api/status` fleet rollups (`fleet.*`).
- **Tests:** Expanded test suite to **125** Rust unit/integration tests and **9** Playwright Web UI E2E tests.

## [1.14.0] - 2026-12-22

### Added
- **Experimental Supermicro BMC Support (`X9`–`X13` / ATEN BMCs) (`src/config.rs`, `src/ipmi.rs`, `src/controller.rs`, `src/probe.rs`, `src/mqtt.rs`, `web/index.html`):**
  - Opt-in per-server or `defaults` `"bmc_vendor": "supermicro"` mode (existing `v1.x` Dell configs remain unchanged and default to `"dell"`).
  - Clean-room raw IPMI driver using `0x30 0x45` (fan mode) and `0x30 0x70 0x66` (per-zone duty across configurable `supermicro_zones`, default `[0, 1]`, with per-zone `fan_zones` offset/min/max support).
  - Automatically captures the pre-override Supermicro fan mode byte (`0x30 0x45 0x00`, modes `0`–`11`) before entering Full (`0x01`) mode and restores that exact mode on emergency or shutdown (never restoring `0x01` Full; falls back to `0x00` Standard unless `supermicro_auto_mode` is configured).
  - Checks current BMC fan mode before writing so band changes skip redundant `0x30 0x45 0x01 0x01` commands (preventing 100% ramp spikes), adds an interruptible 2.5s BMC settle delay on Full-mode transitions + 200ms inter-zone spacing, and surfaces zone-specific error hints (`zone 0x01`) if a single-zone board rejects zone 1.
  - Community-verified on **Supermicro X10SRA-F** (AST2400 BMC, FW `3.88`) via read-only probe and active remote `lanplus` control (#20).
  - Supermicro targets run read-only `0x30 0x45 0x00`, zone duty readback (`0x30 0x70 0x66 0x00 <zone>`), and an X14/H14 OpenBMC detection check in `--probe` / Web UI **Probe** (skipping Dell's `0x30 0xce` query), display a `SUPERMICRO EXP` badge in the Web UI, and register under Supermicro device metadata (`BMC Reachable`) in Home Assistant MQTT Auto-Discovery.
  - Note: For on-host Supermicro setups requiring local `drivetemp`/`smartctl` HDD standby-guard or deep X14/H14 OpenBMC daemon control, see [petersulyok/smfc](https://github.com/petersulyok/smfc) (also acknowledged as a Supermicro protocol reference).
- **Custom `inlet_sensor` & `exhaust_sensor` SDR Mapping (`src/config.rs`, `src/controller.rs`, `config/servers.schema.json`):**
  - Added optional `"inlet_sensor"` and `"exhaust_sensor"` fields (server-level and `defaults`-inheritable; case-insensitive exact-then-substring match) so Supermicro (`System Temp`, `PCH Temp`, `Peripheral Temp`) and non-standard Dell boards populate the Web UI Inlet/Exhaust cards, history charts, Prometheus metrics, and Home Assistant MQTT sensors.

### Fixed
- **VRM Sensor Auto-Detection Filter (`src/ipmi.rs`):**
  - Excluded VRM sensors (e.g. Supermicro `VcpuVRM Temp` on entity `8.1`) from auto-detected CPU sockets unless the SDR entity is `3.x` (Processor), preventing false multi-socket readouts and socket-skew hints.
- **Settings UI "Test Connection" Vendor Preservation (`src/settings.rs`):**
  - Preserves an existing server's `bmc_vendor` and `supermicro_zones` when running **Test Connection** in the Settings UI, and refuses Dell-only dedicated IPMI user auto-provisioning on Supermicro targets.
- **Tests:** Expanded test suite to **120** Rust unit/integration tests and **9** Playwright Web UI E2E tests.

## [1.13.1] - 2026-12-14

### Fixed
- **Dell iDRAC OEM `0x30` Provisioning Privilege Default (`src/web.rs`, `web/index.html`):**
  - Live verification on Dell PowerEdge R630 (iDRAC8 `2.86`) confirmed that while standard read-only IPMI (`mc info`, `fru`, `sdr`, `chassis power status`) works cleanly at `-L USER` and `-L OPERATOR`, Dell OEM NetFn `0x30` raw commands (`0x30 0x30` manual fan control and `0x30 0xce` PCIe query) require `ADMINISTRATOR` privilege.
  - Updated **Auto-Create Dedicated Account** (in both the First-Run Setup Wizard and Settings Server Editor) to default to an isolated dedicated `ADMINISTRATOR` account (`dmfc-fanctrl`, unique 20-char random password, `root` still discarded immediately) for active fan control, and automatically switch to read-only `USER` privilege when `monitor_only` is checked.
- **Graceful HTTP Worker Drain on Setup-to-Active Handoff (`src/web.rs`):**
  - `spawn_web_server` now drains in-flight HTTP workers (up to `1s`) before exiting on stop so `POST /api/wizard/complete` always flushes its `200 OK` JSON response cleanly before releasing port `8080` to the active controller.

### Security
- **Supply-Chain Hardening (`deploy/Dockerfile`, `deny.toml`, `.github/workflows/ci.yml`, `SECURITY.md`):**
  - Removed unattended Dependabot auto-merge (`.github/workflows/dependabot-automerge.yml`) so all dependency PRs require manual human diff review after the 7-day cooldown.
  - Pinned Docker base images (`rust:1-alpine`, `alpine:3.25`) to immutable multi-arch `@sha256:` OCI digests.
  - Upgraded `deny.toml` `yanked` policy from `warn` to `deny` and switched CI Playwright installs to `npm ci --ignore-scripts`.
  - Added SHA-pinned Trivy image vulnerability & secret scanning gate (`HIGH`/`CRITICAL`) in read-only CI and SBOM + SLSA Build Provenance attestations (`actions/attest-build-provenance`) on GHCR releases.

## [1.13.0] - 2026-12-14

### Added
- **Interactive First-Time Setup Wizard & Settings UI (`src/auth.rs`, `src/settings.rs`, `src/web.rs`, `web/index.html`):**
  - On writable `/app/config:rw` deployments (Unraid, TrueNAS SCALE, Home Assistant Add-on, or `:rw` Docker Compose), starting without `servers.json` launches a guided **First-Time Setup Wizard** — add one or more Dell PowerEdge servers, test connectivity & auto-detect presets (or locked iDRAC9/10 `monitor_only` firmware), configure global timing/canary settings, and start fan control live with **zero container restart**.
  - Added a full **Settings** modal for adding, editing, migrating, and deleting servers or updating global settings anytime with live worker fleet hot-reload (`TelemetryState::replace_servers` + `apply_live_server_list_reload`).
  - Read-only `:ro` config mounts (GitOps / Kubernetes / hardened Compose) automatically keep the Web UI in read-only starter-snippet mode with all settings write APIs disabled (`403`).
- **Auto-Create Dedicated Least-Privilege iDRAC Account Workflow (`src/ipmi.rs`, `src/web.rs`, `web/index.html`):**
  - Available for every server in both the **First-Time Setup Wizard** and **Settings → + Add Server / Edit Server**: enter the server's `root` iDRAC password once, and the controller discovers a free IPMI user slot (`3..=16`), creates a dedicated user (default `fanctl`) at `OPERATOR` (active fan control) or `USER` (`monitor_only`) privilege with a unique 20-character CSPRNG password via `ipmitool shell` over stdin (zero passwords on `argv`), stores the secret write-only, verifies login with `-L <privilege>`, and **immediately discards the `root` password**.
  - Added per-server & `defaults` `ipmi_privilege_level` (`"user"` | `"operator"` | `"administrator"` → `ipmitool -L`) and updated `config/servers.schema.json`.
- **Strictly Write-Only Secret Storage & Zero-Dependency Safe Rust Security (`src/auth.rs`, `src/settings.rs`, `src/config.rs`):**
  - Passwords entered in the Web UI are stored strictly **write-only** in `0600` `.secrets/<slug>` files (never written into `servers.json`, never returned in HTML/JSON/logs/metrics) and automatically deleted when a server is removed or switched away from file-backed secrets.
  - Added optional `DMFC_MASTER_KEY` encryption at rest using zero-dependency, 100% safe Rust RFC 8439 ChaCha20-Poly1305 AEAD (`dmfc-enc-v1:`).
  - Added **Admin authentication** backed by a one-time startup setup token (logged to stdout on first boot), PBKDF2-HMAC-SHA256 (100,000 iterations), `HttpOnly; SameSite=Strict` 256-bit session cookies, per-IP login rate limiting (`5/min` → `429`), `X-DMFC-CSRF: 1` + `Origin`/`Host` validation, and **verified Home Assistant Ingress auto-authentication** (`172.30.32.2` + `X-Ingress-Path` + `SUPERVISOR_TOKEN`).
  - Added a **Host-Swap Credential Exfiltration Guard** on both Save and Test Connection so changing `idrac_host` or `idrac_username` refuses to reuse an existing saved secret.
- **Unraid, TrueNAS SCALE & Home Assistant Packaging Updates (`deploy/unraid-template.xml`, `deploy/truenas-scale/`, `dell-multi-fan-controller/`):**
  - Switched Unraid and TrueNAS SCALE templates to mount `/app/config:rw` by default, replaced the required `IDRAC_PW_MAIN` prompt with optional masked `DMFC_MASTER_KEY`, and updated Home Assistant Add-on docs and translations for the Ingress Setup Wizard.
- **Tests:** Expanded test suite to **107** Rust unit/integration tests (including RFC crypto vectors, auth/CSRF/rate-limit/HA Ingress spoof guards, Host-Swap guard, and `-L` / stdin provisioning) and **9** Playwright Web UI E2E tests (including writable interactive Setup Wizard coverage).

## [1.12.0] - 2026-12-14

### Added
- **Home Assistant Add-on / App Repository Packaging (`repository.yaml`, `dell-multi-fan-controller/`):**
  - This repository can now be added directly in Home Assistant (**Settings -> Apps / Add-ons -> App Store / Add-on Store -> Repositories**) to install **Dell Multi-Fan Controller** on HAOS / Supervised (`amd64` and `aarch64`).
  - Includes **Home Assistant Ingress** sidebar Web UI support (no exposed ports required by default, optional `8080/tcp` for direct LAN / Prometheus scraping), automatic **Mosquitto broker** discovery via `services: [mqtt:want]`, `/addon_configs/.../servers.json` persistence, masked `env_vars` secret inputs for `IDRAC_PW_*` / tokens, and a built-in `demo_mode` toggle.
- **Home Assistant Ingress & Subpath Reverse-Proxy Support (`src/web.rs`, `web/index.html`):**
  - Updated `X-Frame-Options` to `SAMEORIGIN` so the embedded Web UI renders inside Home Assistant's Ingress iframe while still blocking cross-origin clickjacking.
  - Switched all Web UI `fetch(...)` calls to relative path resolution (`API_BASE` / `apiUrl`), allowing seamless operation under `/api/hassio_ingress/<token>/` and reverse-proxy subpaths.
- **Environment-Based MQTT Fallback & Demo-Mode MQTT (`src/config.rs`, `src/main.rs`, `src/web.rs`):**
  - Added `mqtt_config_from_env` (`MQTT_HOST`, `MQTT_PORT`, `MQTT_USERNAME`, `MQTT_PASSWORD`, `MQTT_DISCOVERY_PREFIX`, `MQTT_TOPIC_PREFIX`, `MQTT_CLIENT_ID`, `MQTT_ALLOW_CONTROL`, `MQTT_ENABLED`) as an automatic fallback when `servers.json` omits `"mqtt"` and wired optional live MQTT publishing + `Fan Profile` override simulation into `--demo-ui`.
- **Home Assistant Testing Guide (`docs/home-assistant-testing.md`):**
  - Added a step-by-step guide covering local add-on smoke tests, simulated fleet MQTT testing, Ingress verification, and REST checks.

### Fixed
- **Home Assistant MQTT Auto-Discovery Hardening (`src/mqtt.rs`):**
  - Added `"has_entity_name": true` to all auto-discovered entities for cleaner Home Assistant entity naming.
  - Removed `device_class: "temperature"` from `CPU Socket Skew` so Imperial (`°F`) Home Assistant setups display the true temperature spread instead of converting a delta into an absolute Fahrenheit offset.
  - Guarded per-fan `value_template` (`if value_json.fans is mapping else none`) and populated explicit `null`/`{}` keys in `MqttUpdate::Error` to prevent Jinja `UndefinedError` log spam during IPMI outages.
  - Subscribed to Home Assistant's birth topic (`<discovery_prefix>/status`) to automatically re-publish availability, discovery configs, and latest server states whenever Home Assistant restarts.
  - Immediately echoed updated `profile` state on incoming HA `select` Fan Profile commands so the Home Assistant UI updates right away instead of waiting for the next polling interval.
- **Tests:** Expanded test suite to 103 Rust unit/integration tests and 8 Playwright Web UI E2E tests (including simulated HA Ingress subpath routing).

## [1.11.1] - 2026-12-13

### Added
- **Web UI Footer with GitHub, Docs & Feedback Links (`web/index.html`):**
  - Added a subtle, zero-telemetry 1-line footer visible in both the live dashboard and First-Time Setup mode displaying the running version (`v1.11.1`) alongside direct links (`rel="noopener noreferrer"`) to **GitHub**, **Docs**, and **Feedback & Issues** (`issues/new/choose`).

### Fixed
- **Unraid template (`deploy/unraid-template.xml`):** Removed the blank optional `/dev/ipmi0` `Device` entry (which caused Unraid 7.4.1 `dockerMan` to pass `--device=''`) and redundant `TZ=UTC` override so Unraid's native host timezone passes through automatically; added `<ReadMe>` and `<Requires>` tags and pointed `<TemplateURL>` to `BlueBlock/unraid-ca-templates`.

## [1.11.0] - 2026-12-13

### Added
- **Graceful First-Time Setup Mode (Unraid & TrueNAS SCALE 1-Click Install Ready):**
  - When `servers.json` does not exist yet on startup (with Web UI enabled), the controller now launches cleanly in **First-Time Setup mode** on `:8080` instead of crash-looping: `GET /healthz` returns `200 OK` (`{"status": "awaiting_config"}`) so container healthchecks stay green, the Web UI shows copyable starter `servers.json` instructions plus live privacy-scrubbed validation errors if a draft contains syntax mistakes, and fan control begins automatically within 5 seconds once a valid `servers.json` is saved.
  - `--check-config`, headless mode (`--no-web-ui` / `WEB_UI_ENABLED=false`), and pre-existing invalid `servers.json` files retain strict fail-fast startup validation.
- **Host Chassis Power State & iDRAC Reachability Distinction:**
  - When no CPU sensors are returned, queries `ipmitool chassis power status` to distinguish a cleanly powered-off host (`host-powered-off`) with a reachable iDRAC from an online host missing CPU sensors (`no-cpu-sensors-host-on`).
  - Surfaces `idrac_reachable` and `chassis_power` across `/api/status`, JSONL telemetry, Prometheus (`dmfc_server_idrac_reachable`, `dmfc_server_chassis_power_on`), Home Assistant MQTT Auto-Discovery (`Host Power` binary sensor), and Web UI badges/cards.
- **Unraid Community Applications & TrueNAS SCALE Packaging:**
  - Added root `ca_profile.xml`, `templates/dell-multi-fan-controller.xml` (mirrored at `deploy/unraid-template.xml`), and 512×512 app icon (`docs/images/icon.png` + `docs/images/icon.svg`) ready for Unraid Community Applications (`--user 99:100`, optional blank `/dev/ipmi0` device default, and `TZ`).
  - Added TrueNAS SCALE 24.10+ (Electric Eel / Fangtooth) Custom App Docker Compose & guide (`deploy/truenas-scale/compose.yaml`, `deploy/truenas-scale/README.md`) running as TrueNAS SCALE's built-in non-root `apps` user (`568:568`).
  - Added standard OCI image metadata labels and explicit `0755` binary/directory permissions in `deploy/Dockerfile` for seamless arbitrary non-root UID/GID execution (`1000:1000`, `568:568`, `99:100`).

### Fixed
- **Privacy scrubber (`src/probe.rs`):** Extended `scrub_text` token trimming to handle quoted and trailing-colon IPv4/MAC/email tokens (e.g. `192.0.2.10:`, `"192.0.2.10"`).
- **Unraid template `/dev/ipmi0` default:** Cleared prefilled `/dev/ipmi0` value so non-Dell Unraid hosts managing remote PowerEdge iDRACs do not fail container creation.
- **Tests:** Expanded test suite to 100 Rust unit/integration tests and 7 Playwright Web UI E2E tests.

## [1.10.1] - 2026-12-13

### Added
- **Thermal Health Hint Acknowledge / Snooze & Per-Server Config Overrides (#13):**
  - Unacknowledged thermal maintenance hints (sustained CPU socket skew / elevated CPU-to-inlet delta suggesting dust or aging thermal paste inspection) now surface in the Web UI **top fleet banner** (`MAINTENANCE HINT [host]`), inside each server card, and as a `HINT` badge in **Table View**.
  - Added strictly read-only **Acknowledge (30d)** snooze (`localStorage` key `dmfc-acked-hints`) with a collapsible `N acknowledged thermal hint(s) · Show` toggle, **Restore** button, and automatic re-surfacing if the underlying metric worsens by `>= +3°C`.
  - Added optional `thermal_hints_enabled` (default `true`) and `thermal_hint_skew_threshold_c` (`4..40`°C, default `10`°C) per server and in top-level `defaults` (hot-reloadable in-place).
- **Adaptive Damping Transition Logs & Timeline Events (#14):**
  - Logs adaptive anti-hunting level decays (`adaptive-anti-hunting=L0 (from L1) ...`) to stdout alongside escalations.
  - Emits dedicated `adaptive-damping-up` (`level: "warn"`) and `adaptive-damping-decay` (`level: "info"`) timeline entries in `/api/events` whenever `adaptive_damping_level` changes, including effective hysteresis and dwell.

### Fixed
- **Routine `band up` event severity (#14):** Reduced normal expected curve step-ups in `/api/events` from `"warn"` to `"info"`, reserving `"warn"` for adaptive damping escalations, RPM-guard reasserts, and stale external sensors.
- **Tests:** Expanded test suite to 97 unit & integration tests.

## [1.10.0] - 2026-12-13

### Added
- **Failed / Stalled Fan Protection (`detect_failed_fans`, `failed_fan_boost_pct`, `min_fan_rpm_guard`):**
  - Parses full SDR fan health status (`ok`/`nc`/`cr`/`nr`) alongside RPM; flags `0 RPM`, degraded SDR status, or fans below `min_fan_rpm_guard`.
  - Automatically boosts remaining healthy fans (`+failed_fan_boost_pct` under `force_static_mode: true`) or hands control back to Dell dynamic safety (`force_static_mode: false`), firing critical webhook/recovery alerts and exposing `dmfc_server_failed_fans` + Home Assistant `Failed Fans` entity.
- **Exhaust Temp & Extra iDRAC SDR + Custom Control Sensors (iDRAC6 R710 Support):**
  - Added `exhaust_temp_boost_threshold_c`, `exhaust_delta_boost_c`, `exhaust_emergency_threshold_c`, and `exhaust_fan_offset_pct` with hysteresis latching.
  - Added `extra_sdr_sensors` (match any iDRAC SDR sensor such as PCIe Riser/VRMs/NVMe via `max(duty)` arbitration) and `control_sensors` (override CPU sensor matching to unlock iDRAC6 R710 `CPU1 Temp` / `Ambient Temp`).
- **External Thermal Sensors (`src/external.rs`) — GPU / NVMe / HDD Cooling:**
  - Ingest external temperatures via MQTT subscribe or lightweight HTTP/HTTPS pull (`plain`, `json` dot-path, or `prometheus` exposition max) with `max(duty)` curve arbitration, per-sensor emergency thresholds, and `stale_after_seconds` + `stale_fan_pct` failsafe floors.
- **Smooth Linear Curve Interpolation, Quiet-Hours Schedules, Per-Fan Zones & PID Profiles:**
  - Added `curve_interpolation: "linear"` with `min_fan_delta_pct` write-throttling.
  - Added time-of-day `schedules` (`src/schedule.rs`, supporting overnight wraps like `22:00`–`07:00`, always bypassed on thermal emergency or failed-fan safety).
  - Added per-fan `fan_zones` (`0x30 0x30 0x02 <fan_id> <pct>` offsets after `0xff` base duty) and friendly `pid_profile` presets (`gentle`, `balanced`, `responsive`).
- **HTTPS Alert Webhooks (`discord`, `pushover`, `slack`, `telegram`, `apprise`) & `--test-webhooks`:**
  - Routes `https://` webhooks via `curl --config -` (secrets strictly via stdin, never `argv`) while keeping pure-Rust `TcpStream` for LAN `http://`.
  - Added `--test-webhooks` CLI command to send live test notifications to every enabled target.
- **Local In-Band IPMI (`-I open`), Cipher/Port, Single-Session Batching & Power Wattage:**
  - Added `ipmi_interface: "open"` (auto-selected for `idrac_host: "local"` with zero credentials needed), `ipmi_cipher_suite` (`-C`), `ipmi_port` (`-p`), single-session `ipmi_batch_mode` (`ipmitool shell`), and optional `poll_power_watts: true` (`dcmi power reading` / SDR `Pwr Consumption`) surfaced across Web UI, Prometheus (`dmfc_server_power_watts`), MQTT, and `--summarize-log`.
- **Web UI Overhaul (`web/index.html`) & Opt-In Temporary Overrides:**
  - Replaced 5s full-card `innerHTML` redraws with keyed non-destructive DOM/SVG patching (preserving open `<details>`, tooltips, and fan animations) and incremental `/api/history?since_epoch=` polling with adaptive cadence.
  - Added `°C`/`°F` display toggle, Card vs. compact Fleet Table view, Canary countdown banner, first-class PID envelope chart & badge, Exhaust °C history trace, client-side **Interactive Curve Sandbox** modal, secondary **Diagnostics** modal, and opt-in Bearer-token-gated timed overrides (`POST /api/override`, strictly `405` when `web_ui_control_token_*` is unset) + optional HA MQTT `select` Fan Profile (`mqtt.allow_control: true`, TTL-bounded).
- **Config Presets, `defaults` Inheritance, JSON Schema, `--generate-config`, Multi-Arch Docker & Deploy Templates:**
  - Added top-level `defaults` inheritance, built-in `preset` profiles (`quiet-2u`, `balanced-1u`, `nvme-storage`, `tower-quiet`), `--probe-host ... --generate-config`, `config/servers.schema.json`, streamlined `config/servers.example.json`, and `config/servers.full.example.json`.
  - Added `--healthcheck` CLI probe used by `deploy/Dockerfile` `HEALTHCHECK`, multi-arch `linux/amd64,linux/arm64` GHCR publishing, and `deploy/` templates (`grafana-dashboard.json`, `unraid-template.xml`, `dell-multi-fan-controller.service`, `k8s-deployment.yaml`).
- **Tests:** Expanded test suite to 95 unit & integration tests, including dedicated regression guards for every `v1.9.0` bug class.

### Changed
- **Deterministic 24h Curve Backtester (`src/advisor.rs`):** Replaced confounded OLS cooling-gain estimation with a deterministic 24-hour curve replay backtester comparing current vs. suggested transitions, reversals, and average fan duty; suppressed stepped-curve advice on PID and `monitor_only` hosts.

### Fixed
- **Inlet boost hysteresis (`inlet_boost_release_delta_c`):** Prevents 1°C boundary oscillation when `Inlet Temp` hovers at `inlet_temp_boost_threshold_c`.
- **Unified transition reason matching:** Fixed `DebugLogMode::Changes`, Prometheus `dmfc_server_band_transitions_total`, fleet timeline events, and `--summarize-log` dropping `predictive band up`, `pid-up`/`pid-down`, `linear-up`/`linear-down`, and `+inlet-boost` reasons.
- **Hot-reload consistency:** Live-updates `WebContext` server configs (`/api/summary`, `/api/probe`, PID metadata), `loop_interval_seconds`, active webhooks, and restores Dell auto when hot-reloading a server into `monitor_only: true`.
- **Config & API hardening:** Rejects duplicate `server.name`, duplicate `temp_gte_c`, decreasing `fan_pct`, and `pid.target_temp_c >= emergency_threshold_c`; fixes webhook URL errors leaking `ha.primary_url`; adds `"standby"` to `dmfc_server_mode`; omits control MQTT entities on `monitor_only` hosts; bounds HTTP worker concurrency (`16`) and serializes duplicate per-host probes (`429`).

## [1.9.0] - 2026-12-13

### Added
- **Per-Server Read-Only Monitor Mode (`monitor_only: true`):**
  - Added optional per-server `"monitor_only": true` configuration (making `fan_curve` optional) so newer PowerEdge servers running locked iDRAC9 (`>= 3.34.34.34`) or iDRAC10 firmware — or observation-only hosts — can join the same mixed-generation fleet with **0 IPMI fan writes** (including on graceful shutdown).
  - Streams full read-only telemetry (max & per-socket CPU temperatures, socket skew, inlet/exhaust temps, individual fan RPMs, and thermal-threshold `monitor-emergency` alerts/webhooks) into the Web UI, JSONL logs, `--summarize-log`, Home Assistant MQTT Auto-Discovery, and Prometheus `/metrics` (`dmfc_server_monitor_only`, `dmfc_server_mode{mode="monitor-only"}`).
  - Web UI renders a dedicated `MONITOR-ONLY` badge, `iDRAC Auto / Read-only` status boxes, and a full-width CPU / Inlet / Max-RPM dual-axis history chart (showcased in the updated 4-host `--demo-ui` fixture and `v1.9.0` screenshots).
- **Smarter iDRAC9/iDRAC10 Firmware Detection & `0x30 0x30` Rejection Hints:**
  - `--probe` / `--probe-host` now includes a read-only **Manual IPMI fan control (`0x30 0x30`)** compatibility assessment based on `mc info` `Firmware Revision` and FRU model identity, flagging iDRAC9 `>= 3.34` and 17G/iDRAC10 hosts upfront with actionable `monitor_only: true` + `racadm`/Redfish guidance.
  - Runtime raw `0x30 0x30` rejections (`rsp=0xc1`, `rsp=0xd4`, `rsp=0xc9`, invalid command, insufficient privilege) are now detected and surfaced with clear, privacy-sanitized hints across stdout, JSONL telemetry, `--summarize-log`, and Web UI warnings.
- **Expanded iDRAC9 / iDRAC10 Alternatives Documentation (`COMPATIBILITY.md`, `README.md`):**
  - Documented `"monitor_only": true`, one-time `racadm` & Redfish thermal settings (`FanSpeedOffset`, `ThermalProfile`, `AirExhaustTemp`, per-slot `PCIeSlotLFM`), the iDRAC9 Datacenter license caveat, the `7.00.x`+ bootloader anti-rollback lock, and third-party DIY hardware options (`dell-fan-proxy`, `fanpico`, ESP32/ESPHome, external rack cooling).

## [1.8.0] - 2026-12-13

### Added
- **Per-CPU Socket Temperatures (Zero Extra IPMI Calls):**
  - Added `parse_temperature_sensors` (`src/ipmi.rs`) to preserve individual CPU socket readings from `ipmitool sdr type temperature` while keeping `max(cpu_temps)` as the fan control metric. Normalizes Dell's generic duplicate `Temp` rows (`entity 3.1`, `3.2`, ...) cleanly into `CPU1`, `CPU2`, ... (and deterministically disambiguates any duplicate sensor labels).
  - Exposed `cpu_temps_c` and `cpu_socket_skew_c` in `/api/status`, JSONL telemetry logs (and history replay), and MQTT state payloads.
  - Added compact multi-socket readouts (`CPU1 67°C · CPU2 59°C · Δ8°C`) inside each server card's CPU metric box and history chart tooltips in the Web UI (`web/index.html`).
  - Added Prometheus metrics `dmfc_server_cpu_sensor_temp_celsius{server="...",sensor="..."}` and `dmfc_server_cpu_socket_skew_celsius{server="..."}` on `GET /metrics`.
- **Conservative Informational Thermal Maintenance Hints (`src/advisor.rs`, `src/summary.rs`, `src/telemetry.rs`, `web/index.html`):**
  - Surfaces a calm, informational **Thermal Health Hint** (never an alarm, never increments `warning_count`, and never fires alert webhooks) in both the Web UI and `--summarize-log` when a host sustains either:
    - Multi-socket median (`p50`) CPU skew `>= 10°C` across `>= 30 minutes` (`>= 10` samples), or
    - Persistently elevated median `CPU - Inlet` rise (`>= 48°C`) while fans run at median `>= 55%` duty across `>= 30 minutes` (`>= 10` samples).
  - Added per-socket summary table row (`CPU sockets (p50 / max)`) in `--summarize-log` for multi-socket hosts.
- **Documentation & Screenshots:** Re-captured `docs/images/webui-dark.png` and `docs/images/webui-light.png` against `v1.8.0 --demo-ui` and codified the release screenshot refresh requirement in `AGENTS.md`.

## [1.7.0] - 2026-12-13

### Added
- **Predictive Thermal Velocity (`predictive_lead_seconds`) + Ambient Inlet Protection (`inlet_temp_boost_threshold_c`, `inlet_fan_offset_pct`):**
  - Tracks exponentially smoothed CPU temperature velocity (`°C/min`) and optionally projects rising temperatures ahead for **step-up only** (`predictive band up`, capped at `+12C`) to catch sudden load spikes early while staying silent during flat workloads.
  - Optional ambient intake boost automatically raises fan duty by `+inlet_fan_offset_pct` whenever iDRAC `Inlet Temp` reaches `inlet_temp_boost_threshold_c` (protecting drives/NVMe/VRMs during warm-room/AC events).
  - Exposed in Web UI (`INLET BOOST` badge + `°C/m` velocity) and Prometheus (`dmfc_server_cpu_temp_slope_c_per_min`, `dmfc_server_inlet_boost_active`).
- **Optional Bounded Target-Temp (Smooth PI+D) Control Mode (`control_strategy: "pid"`):**
  - Configure `"control_strategy": "pid"` + `"pid": { "target_temp_c": 58, "min_fan_pct": 12, "max_fan_pct": 55, ... }` for hands-free smooth 1–2% fan gliding with deadband hold, anti-windup integral clamping, and asymmetric up/down step limits — still protected by `emergency_threshold_c`, `force_static_mode`, `max_fan_rpm_guard`, and shutdown preservation.
- **Self-Learning Optimal Curve Advisor (`src/advisor.rs`):**
  - Estimates per-server thermal percentiles and cooling gain (`°C` per `+1%` fan duty) from observed telemetry and emits a conservative, copy-pasteable 5-band `fan_curve` JSON (preserving your configured idle floor) in both the Web UI (collapsible **Learned Curve Advisor** with 1-click Copy JSON) and `--summarize-log --config`.
- **Zero-Downtime Config Hot-Reload (`config_watch_seconds`, default `15`):**
  - Automatically detects edits to `servers.json`, validates the full config before applying (safely rejecting syntax/schema errors without interrupting fan control), and atomically updates per-server curves, PID parameters, hysteresis, dwell, and guards in-place without container restarts, shutdown-safety blips, or lost Web UI chart history.
- **Pure-Rust Alert Webhooks (`src/webhooks.rs`, zero extra crates):**
  - Optional top-level `"webhooks"` list supporting `generic` JSON, `ntfy`, and `gotify` over LAN HTTP `POST` (`std::net::TcpStream`), non-blocking background delivery, per-event cooldown deduplication, secret token resolution (`token_env` / `token_file` / `token`), and alerts/recoveries on thermal emergencies, RPM-guard reasserts, prolonged IPMI outages, and HA failover/failback.
- **Tests:** Expanded test suite to 67 unit & integration tests.

### Fixed
- **Smooth fan-animation toggle & spinning-by-default (`web/index.html`):** Switched pause/resume from `animation: none` + button scale transitions (which caused a jerky restart on click) to smooth `animation-play-state: paused`, and defaulted animations to **spinning (`on`)** rather than auto-pausing on Windows/RDP `prefers-reduced-motion`.

## [1.6.1] - 2026-12-13

### Fixed
- **Staggered concurrent worker phase offsets (`src/main.rs`):** Applies a tiny `250ms * idx` micro-stagger on `startup-init` (preserving near-instant initial cooling) followed by a steady-state phase offset (`idx * clamp(loop_interval / server_count, 1..=3)` seconds) after tick 0 so multi-host `ipmitool` forks and LAN RMCP+ bursts spread smoothly instead of spiking CPU in lockstep.
- **60-minute sliding-window hunting detection in `--summarize-log` (`src/summary.rs`):** Gates hunting warnings and concrete tuning suggestions on **peak reversals within any 60-minute sliding window (`>= 3`)** rather than lifetime total reversals across multi-hour/multi-day logs — eliminating false-positive oscillation warnings on calm hosts.
- **Excluded `startup-init` and `skip` gaps from reversal stitching (`src/summary.rs`):** Container upgrade restarts and power-off intervals reset direction tracking so restarts never count as band hunting.
- **Clean `--summarize-log` Markdown formatting:** Always inserts a blank line between the Markdown summary table and footer bullets (including 0-active powered-off hosts) and formats constant ambient temps cleanly (`24C` instead of `24C-24C`).

## [1.6.0] - 2026-12-13

### Added
- **Optional Hot-Standby High-Availability (Active-Standby) Mode (`src/ha.rs`, zero extra dependencies):**
  - Configure `"ha"` in `servers.json` or override a shared `servers.json` via `HA_ROLE=primary|standby` + `HA_PRIMARY_URL=http://<primary>:8080/healthz` so two hosts share identical fan curves without duplicating config.
  - Pure-Rust HTTP `/healthz` peer monitor (`std::net::TcpStream`, zero new Cargo crates): while Primary is healthy, Standby makes **0 IPMI calls** and keeps MQTT inactive so only one instance ever touches your iDRACs or MQTT broker.
  - **Automatic failover & clean failback:** Promotes to Active after `failover_after_seconds` (default `90s`) of continuous primary failure/staleness (rejecting brief container restart blips), and yields back to Hot Standby after `failback_delay_seconds` (default `60s`) of continuous primary recovery — without sending IPMI shutdown-safety writes or MQTT `offline` overwrites during failback.
  - **Observability & privacy:** Web UI shows `HA PRIMARY` / `HOT STANDBY` / `FAILOVER ACTIVE` badges and status banner; `/healthz` returns `200 OK` (`"status":"standby"`) while standing by; Prometheus `/metrics` exposes `dmfc_ha_active`, `dmfc_ha_role`, `dmfc_ha_primary_healthy`, and `dmfc_ha_failovers_total`; `primary_url` is never exposed in `/api/*`, `/metrics`, or `/healthz`.
- **Tests:** Expanded test suite to 59 unit & integration tests covering HA config/env validation, URL parsing, failover/failback anti-flapping state machine, live `TcpListener` mock primary `200`/`503` probing, and standby `/healthz` + `/metrics` privacy guarantees.

## [1.5.0] - 2026-12-13

### Added
- **Optional Home Assistant MQTT Auto-Discovery (`src/mqtt.rs`, zero extra dependencies):**
  - Pure-Rust, 100% safe MQTT v3.1.1 publisher built directly on `std::net::TcpStream` (keeps the Alpine Docker image ~25.7 MB with zero added crates).
  - Strictly optional and **off by default** — configure the top-level `"mqtt"` block in `servers.json` (also overridable via `MQTT_ENABLED=false`).
  - Automatically registers each enabled PowerEdge server as a native Home Assistant **Device** with 10 base entities (CPU/Inlet/Exhaust temperature, Fan Duty %, Max Fan RPM, Active Band, Control Mode, Adaptive Damping Level, Thermal Emergency binary sensor, iDRAC Reachable binary sensor) plus dynamic per-fan RPM sensors (`publish_individual_fans: true`).
  - Supports MQTT Last Will & Testament (`offline` retained on unexpected disconnect), clean shutdown `offline` + `DISCONNECT`, keepalive pings, background exponential-backoff reconnects, and non-blocking `try_send` so broker outages never stall IPMI fan control.
  - Supports `password_env`, `password_file`, and `password` (all wrapped in redacted `SecretString`) and never publishes iDRAC IPs, usernames, or passwords to MQTT topics.
- **Tests:** Expanded test suite to 54 unit & integration tests including MQTT config/secret validation, MQTT v3.1.1 wire encoding, Home Assistant discovery schema checks, and a live `TcpListener` mock-broker round-trip test.

## [1.4.2] - 2026-12-13

### Added
- **Web UI clickable fan-animation pause toggle (RDP / low-bandwidth mode):** Clicking the top-left fan icon in the Web UI pauses/resumes all spinning fan and pulsing live-dot CSS animations to eliminate continuous frame repaints over RDP/VNC/low-bandwidth links. The setting is persisted in `localStorage` (`dmfc-animations`) across browser reloads and container restarts, automatically respects `prefers-reduced-motion: reduce`, supports `?anim=off|on`, and shows a subtle `Animations paused` indicator when off.

## [1.4.1] - 2026-12-13

### Fixed
- **Immediate static recovery after host reboot or iDRAC outage:** Resetting `initialized = false` whenever a server enters `skip` (`no-cpu-sensors` during power-off/reboot POST) or encounters an IPMI outage ensures the **very first healthy poll** immediately re-sends `pre_static_raw_commands` and manual static fan mode (`startup-init`), rather than waiting up to `reassert_static_every_loops` loops while iDRAC runs Dell automatic curves.
- **Reduced stdout log spam for long-offline hosts:** Consecutive IPMI error logs for an unreachable server now print on failures 1–3 and every 10th cycle thereafter (with an immediate recovery log once back), while every tick continues updating Web UI telemetry, JSONL logs, and Prometheus counters.

### Added
- **Web UI `?theme=light|dark` query parameter** support for direct theme links.
- **Documentation:** Embedded Dark & Light Mode Web UI screenshots (`docs/images/webui-dark.png`, `docs/images/webui-light.png`) and added ready-to-use Prometheus + Home Assistant `rest` integration snippets to `README.md`.

### Tests
- Expanded test suite to 50 unit & integration tests verifying post-reboot `skip` -> immediate static re-init and error recovery state reset.

## [1.4.0] - 2026-12-13

### Added
- **Concurrent per-host polling workers:** Each enabled server now runs on its own independent polling thread so a slow WAN iDRAC or unreachable host timeout never delays thermal reactions on healthy local hosts. Active `ipmitool` calls wake and abort cleanly on `SIGTERM`/`SIGINT`, and shutdown safety writes execute in parallel.
- **Automatic runtime adaptive anti-hunting (`auto_damp_hunting`, default `true`):**
  - Replaced raw transition counts with **direction reversal** (`up <-> down`) tracking over a 60-minute sliding window so normal workload ramps (`0 -> 1 -> 2 -> 1 -> 0`) never false-positive.
  - When `>= 3` reversals occur in 60m, temporarily boosts effective `hysteresis_down_c` (`+1C` at L1; `+2C` at L2 at `>= 5` reversals) and `min_step_hold_seconds` (`2x` / `3x`, capped at `600s`), decaying back to baseline once calm (`<= 1` reversal). **Step-up remains 100% immediate** regardless of damping level.
  - Emits concrete, copy-pasteable curve tuning suggestions in both the Web UI and `--summarize-log` output (showing effective damping level and suggested `hysteresis_down_c`, `min_step_hold_seconds`, intermediate band, or `max_step_down_bands`).
- **Optional gradual step-down (`max_step_down_bands`):** New per-server optional setting (default `null` / unlimited) that limits cooldown steps to at most `N` bands per dwell period (e.g., `1`) to prevent abrupt multi-band drops and immediate reheat bounces. Step-up remains immediate.
- **Read-only Prometheus metrics (`GET /metrics`) & loop-liveness probe (`GET /healthz`):**
  - `GET /metrics` exposes `dmfc_*` Prometheus text-exposition gauges and counters (`dmfc_up`, `dmfc_uptime_seconds`, CPU/inlet/exhaust temps, fan duty %, per-fan RPM, active band/mode, emergency state, adaptive damping level, 1h reversals, IPMI error/RPM-guard/transition counters) — strictly credential-free with labels limited to `server`, `fan`, `mode`, and `direction`.
  - `GET /healthz` returns `200 OK` when the control loop is starting or actively completing host cycles and `503 Service Unavailable` if no cycle completes within the staleness threshold (`max(loop_interval * 4, max_host_timeout * 2, 120)` seconds).

### Changed
- **Safer shutdown default under `force_static_mode: true`:** When `shutdown_fan_pct` is omitted, graceful shutdown now preserves each host's active `fan_pct` (`max(state.fan_pct, fan_curve[0].fan_pct)`, logged as `shutdown-safety-preserve`) instead of dropping a warm server down to its idle `fan_curve[0]` floor during container restarts. Explicit `shutdown_fan_pct` continues to take precedence whenever configured.
- **Supply-chain & CI hardening:** Migrated from `chrono` (`RUSTSEC-2026-0543`) to `jiff 1.1`, set MSRV `1.85`, added `cargo-deny` (`deny.toml`), `zizmor`, OpenSSF Scorecard, and Dependabot automation.

### Tests
- Expanded test suite to 48 unit & integration tests covering concurrent/parallel shutdown preservation, `max_step_down_bands`, reversal-based hunting detection, L1/L2 adaptive damping & decay, concrete tuning hints, `/metrics` Prometheus exposition & credential-free checks, and `/healthz` active vs. stale responses.

## [1.3.0] - 2026-12-13

### Added
- **Built-in, zero-dependency Rust Web UI (`src/web.rs`, `src/telemetry.rs`, `web/index.html`):**
  - Enabled by default on `0.0.0.0:8080`, and cleanly disableable (`web_ui_enabled: false`, `WEB_UI_ENABLED=false`, or `--no-web-ui`) so zero ports or threads are opened for ultra-lightweight headless setups.
  - **Dark Mode by default + Light Mode toggle** (persisted in `localStorage`), zero external CDN/JS dependencies (100% offline-capable).
  - **Graphical animated SVG fan array:** renders an individual spinning rotor + RPM guard ring for every chassis fan reported by iDRAC, scaled dynamically to live RPM.
  - **Interactive SVG fan curve & history charts:** stepped curve plot with live operating point, plus `15m`/`1h`/`6h`/`24h` hoverable CPU/inlet/fan-duty history charts pre-seeded from JSONL logs on startup.
  - **Active warnings banner & filterable event timeline:** flags emergencies, RPM-guard reasserts, possible band hunting, IPMI errors, and unwritable log paths.
  - **One-click "Review & Submit to GitHub" modal:** generates scrubbed hardware probe or tuning summary Markdown right in the browser, requires explicit user review/approval, and opens a pre-filled GitHub issue (with clipboard copy fallback and zero stored GitHub tokens).
  - **Strictly read-only & screenshot-safe:** `GET`/`HEAD` only (`405` on mutations), never exposes iDRAC IPs, usernames, or passwords in API responses.
- **`--demo-ui` mode:** preview and develop the Web UI locally with realistic simulated Dell PowerEdge servers without live iDRAC hardware.
- **Live-verified PowerEdge compatibility entries:** Documented verified `PowerEdge R630`, `PowerEdge R730xd`, and `PowerEdge R230` (iDRAC8 `2.86`, IPMI `2.0`) baselines in `COMPATIBILITY.md`.

### Fixed
- **Clean `rpm_guard` formatting in `--summarize-log`:** Replaced Rust `Debug` formatting (`Some(9000)` / `None`) with `9000 RPM` / `none`.
- **Disambiguated `Product Name` in `--probe`:** Omits redundant `Unknown (...)` BMC product names when FRU `Product Name` is present, and otherwise labels the BMC row `BMC Product Name`.
- **Plain ASCII ranges:** Replaced Unicode en-dash (`U+2013`) with plain ASCII `-` in `--probe` and `--summarize-log` output so non-UTF8 terminals and Windows pipes stay clean.
- **Timezone/DST-safe JSONL timestamps:** JSONL telemetry now writes RFC 3339 timestamps with explicit timezone offsets (e.g., `2026-12-13T13:05:00-05:00`), while `--summarize-log` and Web UI history seeding remain backward-compatible with legacy naive `YYYY-MM-DD HH:MM:SS` logs.

### Tests
- Expanded to 38 unit & integration tests including HTTP routing, read-only enforcement, secret redaction, live `TcpListener` round-trip, RFC 3339 cross-timezone log spans, and probe/summary output formatting.

## [1.2.0] - 2026-12-13

### Added
- **Bounded JSONL log rotation:** Added optional top-level `debug_log_max_mb` (default `10`, `0` = unlimited), `debug_log_max_files` (default `3`), and `debug_log_mode` (`"all"` | `"changes"`, default `"all"`) to prevent unbounded disk growth in continuous operation.
- **Scrubbed history & tuning profile summarizer (`--summarize-log <path> [--config <path>]`):** Reads JSONL telemetry (including rotated `.1`..`.N` backups), anonymizes host labels (`Host #1`, `Host #2`), and outputs a compact Markdown summary covering observation span, CPU min/p50/p95/max temps, inlet/exhaust ranges, fan % & RPM stats, band residency, hunting detection, IPMI error breakdown, and optional sanitized curve profiles (without requiring live iDRAC passwords).
- **Enriched JSONL telemetry (zero extra IPMI calls):** Records `inlet_temp_c` / `exhaust_temp_c` when present in SDR output and logs sanitized IPMI error events (`mode: "error"`) without leaking IPs or raw `stderr`.
- **Bounded Docker stdout logs:** Added a default `json-file` (`10m` x `3`) logging limit to `deploy/docker-compose.yml`.
- **Tests:** Expanded test suite to 31 unit & integration tests covering rotation caps, `changes` mode filtering, ambient/error telemetry, and scrubbed log summarization.

## [1.1.0] - 2026-12-13

### Added
- Built-in **read-only, scrubbed hardware compatibility probe** (`--probe`, `--server <name>`, `--probe-host <host>`, `--probe-user <user>`, `--probe-timeout <sec>`) to help community users submit sanitized Dell PowerEdge & iDRAC reports without modifying fan speeds or iDRAC settings.
- Allowlist-first filtering for `mc info` and `fru print 0` (automatically excludes Service Tags, serial numbers, asset tags, manufacturing dates, and UUID/GUIDs) plus a defense-in-depth scrubber that redacts IPv4/IPv6 addresses, MAC addresses, emails, credentials, hostnames, and raw `stderr` errors.
- Updated `README.md`, `CONTRIBUTING.md`, and `.github/ISSUE_TEMPLATE/hardware_report.yml` with one-line probe commands for community hardware submissions.
- Added unit tests in `tests/controller_tests.rs` verifying read-only probe behavior and strict privacy scrubbing.

## [1.0.0] - 2026-12-13

### Added
- Pure-Rust (`unsafe_code = "forbid"`) multi-server Dell PowerEdge iDRAC fan controller built on `ipmitool` over IPMI `lanplus`.
- Per-host multi-band CPU temperature-to-fan curves with immediate step-up and hysteresis + minimum dwell timer step-down damping.
- Always-static mode (`force_static_mode`), configurable graceful shutdown speed (`shutdown_fan_pct`), optional OEM pre-static raw IPMI commands (`pre_static_raw_commands`), and RPM runaway guard (`max_fan_rpm_guard`).
- Safe credential handling via `ipmitool -E` + `IPMI_PASSWORD` (never `-P` on `argv`), redacted `SecretString`, and support for `idrac_password_env`, `idrac_password_file`, and backward-compatible `idrac_password`.
- Interruptible `SIGTERM`/`SIGINT` sleep loop ensuring graceful shutdown safety profiles execute promptly within Docker's stop grace period.
- CLI flags: `--config <path>`, `--check-config`, `--version`, and `--help`.
- Bounded canary runtime mode (`max_runtime_minutes`) and non-fatal structured JSONL telemetry (`debug_log_path`).
- Minimal multi-stage Alpine Docker image (~25 MB) running as non-root `appuser` (UID 1000).
- Comprehensive test suite (22 unit and integration tests) and GitHub Actions CI (`rustfmt`, `clippy`, `cargo test`, Docker build & smoke test).
