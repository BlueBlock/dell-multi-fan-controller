# Changelog

All notable changes to `dell-multi-fan-controller` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
