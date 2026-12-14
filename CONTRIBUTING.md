# Contributing to dell-multi-fan-controller

Thanks for your interest in improving **dell-multi-fan-controller**! Whether you are fixing a bug, adding a safety feature, improving documentation, or sharing Dell PowerEdge / iDRAC hardware compatibility results, contributions are very welcome.

> **Security issues:** Please do not open a public issue for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to report them privately via GitHub Security Advisories.

---

## Before You Start

- **Bug fixes:** Open a [Bug Report](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=bug_report.yml) (or find an existing one) and reference it with `Fixes #N` in your pull request. For small typos or obvious single-line fixes, you can open a PR directly.
- **New features or behavior changes:** Open a [Feature Request](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=feature_request.yml) first and describe the use case in a few sentences before investing time in a large PR. Small, focused proposals get reviewed and merged much faster than broad speculative rewrites.
- **Hardware / iDRAC reports:** Tested on a specific PowerEdge model or iDRAC firmware version? Run our built-in read-only scrubbed probe (`--probe-host <ip> --probe-user root` with `IPMI_PASSWORD`, or `--probe` against `servers.json`) and paste the Markdown output into the [Hardware Compatibility Report](https://github.com/BlueBlock/dell-multi-fan-controller/issues/new?template=hardware_report.yml) template (or submit a PR updating [COMPATIBILITY.md](COMPATIBILITY.md)) so we can expand hardware coverage cleanly.

> **Never share real credentials or private network details** in issues, PRs, fixtures, or logs. Always redact passwords, private IPs, internal hostnames, and personal domains (use [RFC 5737](https://datatracker.ietf.org/doc/html/rfc5737) documentation IPs like `192.0.2.x` and `198.51.100.x`).

---

## Getting Started

You need **Rust 1.85+** (`rustup` / `cargo`). Docker is optional unless you are changing `deploy/Dockerfile` or `deploy/docker-compose.yml`.

```bash
git clone https://github.com/BlueBlock/dell-multi-fan-controller.git
cd dell-multi-fan-controller

cargo test --locked
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

To preview the Web UI locally with simulated Dell PowerEdge servers (no iDRAC required):

```bash
cargo run -- --demo-ui
```

To verify the container image locally:

```bash
docker build -f deploy/Dockerfile -t dell-multi-fan-controller:local .
docker run --rm dell-multi-fan-controller:local --version
```

For testing the Unraid and TrueNAS SCALE packaging templates locally or in a VM, see [docs/nas-app-testing.md](docs/nas-app-testing.md).

---

## Codebase Layout

| Path | Role |
|---|---|
| `src/config.rs` | JSON config schema, validation, `SecretString` redaction, credential precedence (`env` > `file` > inline), and hex raw-command validation. |
| `src/ipmi.rs` | `IpmiRunner` trait, `IpmitoolRunner` subprocess execution (`-E` + `IPMI_PASSWORD`, timeout kill/reap), SDR temperature/RPM parsers, and raw fan writes. |
| `src/controller.rs` | State machine (`ControlMode`, `ServerState`), hysteresis & dwell logic, linear curves, failed-fan guard, exhaust/inlet boosts, emergency handling, RPM guard, JSONL `DebugLogger`, and shutdown safety profiles. |
| `src/external.rs` | External thermal sensor ingestion (GPU/NVMe/HDD via MQTT subscribe or HTTP/Prometheus/JSON pull) with stale-sensor failsafe evaluation. |
| `src/schedule.rs` | Time-of-day quiet/boost schedule evaluator and TTL-bounded temporary fan profile override store. |
| `src/probe.rs` | Read-only hardware compatibility probe (`--probe` / `--probe-host` / `--generate-config`), allowlist FRU/BMC filtering, defense-in-depth PII/IP/MAC/Service-Tag scrubbing, and Markdown formatting. |
| `src/summary.rs` | Offline scrubbed JSONL history & curve profile summarizer (`--summarize-log`), supporting rotated backups, percentile stats, band residency, and hunting detection. |
| `src/telemetry.rs` | Live in-memory telemetry ring buffer (24h per host), warning evaluator (emergency, failed fan, RPM guard, band hunting, IPMI errors), Prometheus `/metrics`, and screenshot-safe JSON DTOs. |
| `src/web.rs` | Embedded pure-Rust HTTP/1.1 server (`std::net::TcpListener`), bounded concurrency, `/api/*` endpoints, opt-in token-gated `/api/override`, security headers, and `--demo-ui` simulator. |
| `web/index.html` | Self-contained offline Dark/Light Web UI SPA (keyed DOM patching, animated SVG fans, curve/PID plot, Curve Sandbox, history charts, and Diagnostics modal). |
| `src/main.rs` | CLI flags (`--config`, `--check-config`, `--healthcheck`, `--test-webhooks`, `--no-web-ui`, `--web-ui-bind`, `--demo-ui`, `--probe`, `--probe-host`, `--generate-config`, `--summarize-log`, `--version`), `SIGTERM`/`SIGINT` interruptible wait loop, and entrypoint. |
| `tests/controller_tests.rs` | Unit and integration tests using an in-memory `MockIpmi` runner (no live iDRAC required). |
| `deploy/Dockerfile` | Multi-stage `rust:1-alpine` -> `alpine:3.25` non-root (`appuser` UID 1000) multi-arch (`amd64`/`arm64`) image with `--healthcheck`. |
| `deploy/docker-compose.yml` | Generic Docker Compose template for operators. |
| `docs/nas-app-testing.md` | Guide for testing Unraid (`deploy/unraid-template.xml`) and TrueNAS SCALE (`deploy/truenas-scale/compose.yaml`) packaging locally and in VMs. |
| `config/servers.example.json` | Sanitized RFC 5737 multi-host example config (validated in CI by `test_example_config_is_valid`). |
| `COMPATIBILITY.md` | Community-tested PowerEdge / iDRAC matrix and third-party PCIe, NVMe, HBA, NIC, and GPU thermal notes. |

---

## Engineering & Safety Invariants

This project directly controls server cooling hardware. Please keep these load-bearing invariants intact:

1. **100% safe Rust:** `Cargo.toml` sets `unsafe_code = "forbid"`. Do not introduce `unsafe` blocks.
2. **Credential hygiene:** Never pass iDRAC passwords on `ipmitool` argv (`-P`). Always use `-E` with `IPMI_PASSWORD`, keep `SecretString` redaction in `Debug` output, and never log credentials in stdout, stderr, or JSONL telemetry.
3. **Strict privacy in repo fixtures & docs:** Never commit real passwords, private LAN IPs (`10.x`, `172.16-31.x`, `192.168.x`), internal hostnames, or personal domains. Use RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
4. **Backward compatibility (`v1.x`):** Preserve backward compatibility with existing `servers.json` files (including `idrac_password`, optional fields, and unknown/comment keys) within the `1.x` series.
5. **Thermal safety & test coverage:** Any change to temperature parsing, band transitions, hysteresis/dwell timers, emergency modes, RPM guards, or shutdown safety must include automated tests in `tests/controller_tests.rs` using `MockIpmi`.
6. **Minimal dependencies:** Keep the dependency tree small and pure-Rust where practical so musl/Alpine builds stay fast, auditable, and tiny.

---

## Commit Style & Licensing

- Keep commits focused and descriptive. Conventional prefixes (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`) are encouraged.
- All contributions are licensed under the repository's [MIT License](LICENSE).
- By submitting a pull request, you certify — consistent with the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) — that you authored the work or have the right to submit it under the MIT License. Commit sign-offs (`git commit -s`) are encouraged.

---

## Pull Request Checklist

Before opening a pull request:

- Keep changes focused on one logical fix or feature.
- Confirm `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --locked` all pass.
- Update `README.md` and `config/servers.example.json` if you add or change a config field or CLI flag.
- Complete the checklist in the pull request template.

---

## Releasing (Maintainers)

The single source of truth for the release version is `version` in `Cargo.toml` (compiled into `--version` via `CARGO_PKG_VERSION`).

1. Update `CHANGELOG.md` and bump `version` in `Cargo.toml`.
2. Run `cargo test --locked` (or `cargo check` first to update `Cargo.lock` for the package version bump, then `cargo test --locked`).
3. Commit, tag the commit as `vX.Y.Z`, and push the branch and tag to GitHub.
4. CI verifies formatting, Clippy, tests, and the container build, and publishes tagged images to GHCR when `publish-ghcr` is enabled.
