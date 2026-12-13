# Changelog

All notable changes to `dell-multi-fan-controller` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
