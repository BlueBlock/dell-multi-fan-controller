# AGENTS.md

Guidance for AI coding agents working in `dell-multi-fan-controller`.

## Privacy Boundary (Hard Rule)

This is a **public open-source repository**. Never commit or add:
- Private/LAN IP addresses (`10.x`, `172.16-31.x`, `192.168.x`), internal hostnames, or personal domains.
- Real credentials, tokens, passwords, or private deployment paths.
- References to private homelab infrastructure.
- Private deployment configs, private git remotes, or private branches — keep real deployment files in a separate private repository.

Use [RFC 5737](https://datatracker.ietf.org/doc/html/rfc5737) documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) in all examples, docs, and tests.

## Build, Lint & Test Commands

Run all CI-parity checks before committing or tagging:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --lib --no-deps --locked
cargo test --locked
```

(Avoid intra-doc links like ``[`private_mod`]`` in public module docs — use plain backticks when submodules are private and re-exported.)

Verify Docker packaging when touching `deploy/` or `Cargo.*`:

```bash
docker build -f deploy/Dockerfile -t dell-multi-fan-controller:local .
docker run --rm dell-multi-fan-controller:local --version
```

Run the Playwright Web UI E2E suite when touching `web/` or `src/web.rs` (auto-launches an ephemeral local `--demo-ui` unless `BASE_URL` is set). Always rebuild the release binary first because `playwright.config.mjs` prefers `target/release/dell-multi-fan-controller` over `target/debug`:

```bash
cargo build --release --locked
cd tests/webui
npm ci --ignore-scripts
npx playwright install chromium
npm test
```

## Engineering Invariants

- **100% safe Rust:** `Cargo.toml` enforces `unsafe_code = "forbid"`. Do not add `unsafe`.
- **Credential safety:** Always pass iDRAC passwords via `IPMI_PASSWORD` with `ipmitool -E` (never `-P` on `argv`). Keep `SecretString` redaction in `Debug` output.
- **Schema backward compatibility (`v1.x`):** Keep existing `servers.json` configs working — including inline `idrac_password`, optional `shutdown_fan_pct`, explicit `force_static_mode`, and unknown/comment JSON fields.
- **Thermal safety & test coverage:** Every change to SDR parsing, band hysteresis/dwell logic, emergency fallback, RPM guard, or shutdown safety must include unit/integration tests in `tests/controller_tests.rs` using `MockIpmi`.
- **Keep dependencies minimal & supply-chain hardened:** Prefer stdlib and zero-dependency pure Rust so musl/Alpine builds stay small (~25 MB) and auditable. Keep GitHub Actions commit-SHA pinned, Docker base images `@sha256:` digest-pinned, `deny.toml` set to `yanked = "deny"`, and never add unattended dependency auto-merge workflows.
- **Zero external CDNs:** Keep `web/index.html` and all project HTML/UI assets 100% self-contained with no third-party CDN scripts, stylesheets, or fonts.
- **Zero telemetry / no phone-home:** Never add analytics, crash reporting, automatic update checks, or background phone-home network calls; outbound connections must only target endpoints explicitly configured by the user in `servers.json`.
- **Keep README Web UI screenshots & HA Add-on manifests current:** Before cutting any release, rebuild `cargo build --release --locked` and re-capture `docs/images/webui-dark.png` and `docs/images/webui-light.png` from `--demo-ui` (`cd tests/webui && npm run screenshots`) so the embedded version badge and UI features in `README.md` always match the current release, and bump `dell-multi-fan-controller/config.yaml`, `build.yaml`, and `Dockerfile` to the same version. After the tag's `Publish image to GHCR` job succeeds, push a follow-up commit pinning `dell-multi-fan-controller/build.yaml` and `Dockerfile` to `ghcr.io/blueblock/dell-multi-fan-controller:<ver>@sha256:<manifest-digest>`.
- **Unraid Community Applications template (`BlueBlock/unraid-ca-templates`):** The Unraid CA template tracks `:latest`, so routine patch/minor releases do **not** require template updates. Sync `deploy/unraid-template.xml` to `BlueBlock/unraid-ca-templates` (`templates/dell-multi-fan-controller.xml`) only when the container contract changes (ports, volumes, devices, env vars, UID/GID) or when major headline features / search keywords change (e.g., new BMC vendor support).
- **Release cadence (minimize downstream churn):** Every tag triggers GHCR rebuilds, HA add-on manifest bumps, README screenshot refreshes, and TrueNAS Community Apps Renovate PRs. Never cut a release for docs, CI/workflow, or metadata-only diffs — let them ride into the next functional release. Batch routine features, minor fixes, and non-critical dependency bumps (aim for at most ~1 routine release every 2–4 weeks). Cut an immediate patch release only for **(1)** reachable/exploitable security vulnerabilities (skip unreachable base-image CVEs, e.g., `wget` FTP resume when unused) or **(2)** thermal-safety / critical runtime regressions.
