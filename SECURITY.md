# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and released in the latest `v1.x` tag.

| Version | Supported |
| --- | --- |
| Latest `1.x` / `main` | Yes |
| Older tags | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report vulnerabilities privately via GitHub Security Advisories:

- [Report a vulnerability](https://github.com/BlueBlock/dell-multi-fan-controller/security/advisories/new)

Please include as much of the following as you can:

- The affected version or commit (`dell-multi-fan-controller --version`).
- A clear description of the vulnerability and its potential impact.
- Minimal reproduction steps (using sanitized configs and RFC 5737 IPs — never real credentials).

You can expect an initial acknowledgement within 5 business days and updates as the issue is investigated and resolved.

## Scope

Security reports are especially welcome for:

- **Credential exposure:** iDRAC passwords leaking into process arguments (`argv`), stdout/stderr, JSONL debug logs, error messages, or `Debug` formatting.
- **Subprocess / argument injection:** Unsafe construction of `ipmitool` invocations or `pre_static_raw_commands` validation bypasses.
- **Thermal safety bypasses:** Bugs that silently leave servers without emergency cooling, skip shutdown safety profiles on `SIGTERM`/`SIGINT`, or allow malformed configs to panic the control loop.
- **Container & supply-chain security:** Privilege escalation, non-root runtime issues, or vulnerable base image / Cargo dependencies.

## Security Architecture Highlights

- **No `unsafe` Rust:** Enforced at compile time via `unsafe_code = "forbid"`, with all cryptography (SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, RFC 8439 ChaCha20-Poly1305 AEAD) implemented in zero-dependency safe Rust.
- **No passwords on `argv`:** IPMI credentials are passed exclusively via `IPMI_PASSWORD` (`ipmitool -E`), wrapped in a redacted `SecretString`. Auto-created dedicated iDRAC users are provisioned via `ipmitool shell` over stdin so neither the one-time `root` password nor the generated 20-character random password ever appears on process `argv`; `root` is discarded immediately after provisioning.
- **Strictly write-only secret storage:** Passwords stored via the Setup Wizard or Settings UI are written to `0600` `.secrets/<slug>` files (optionally encrypted at rest with `DMFC_MASTER_KEY` using ChaCha20-Poly1305, leaving `servers.json` password-free) and are **never returned** in HTML, JSON APIs, logs, or Prometheus/MQTT output. Orphaned secret files are deleted automatically when a server is removed or switched away from file-backed secrets.
- **Host-Swap Credential Exfiltration Guard:** Changing a server's `idrac_host` or `idrac_username` (during Save or Test Connection) refuses to reuse an existing stored secret — preventing an attacker from redirecting a saved credential to an untrusted IPMI listener.
- **Multi-User RBAC, CIDR-Verified Forward-Auth SSO, CSRF & Verified HA Ingress:** On read-only (`:ro`) config mounts, mutating Settings/Wizard/User endpoints stay disabled. On writable (`:rw`) config mounts, `.auth.json` (`version: 2`, seamlessly reading legacy `v1` single-admin files) supports named PBKDF2-HMAC-SHA256 `Viewer` / `Operator` / `Admin` users with a strict last-enabled-Admin deletion/demotion guard, `HttpOnly; SameSite=Strict` session cookies, 5/min per-IP login rate limiting, `X-DMFC-CSRF: 1` + `Origin`/`Host` validation on all mutations (including under Forward-Auth), and verified Home Assistant Ingress (`172.30.32.2` + `X-Ingress-Path` + `SUPERVISOR_TOKEN`). Optional reverse-proxy Forward-Auth SSO validates the actual TCP socket peer IP (`peer_addr()`, never `X-Forwarded-For`) against IPv4/IPv6 `trusted_proxy_cidrs`, defaults unmapped users to `default_role: "none"`, audit-logs + alerts on spoofed identity headers from untrusted peers, strictly validates optional `forward_auth.logout_url` (allowing only root-relative `/...` paths or explicit `http(s)://` hosts without userinfo, control chars, or `//` protocol-relative redirects), and exposes `forward_auth_logout_url` on `/api/auth/status` exclusively to authenticated Forward-Auth callers. Optional `web_ui_require_auth: true` gates telemetry endpoints while keeping `/metrics` and `/healthz` independently toggleable (`web_ui_public_metrics_health`, default `true`).
- **Least-privilege container:** Runs on minimal Alpine Linux as non-root (`1000:1000`, `568:568` on TrueNAS SCALE, or `99:100` on Unraid), supports read-only config mounts (`:ro`) for headless/GitOps deployments, sets `X-Frame-Options: SAMEORIGIN` and `X-Content-Type-Options: nosniff`, never exposes iDRAC IPs/usernames/passwords in `/api/status`, `/metrics`, or MQTT payloads, and can be disabled completely (`web_ui_enabled: false`, `WEB_UI_ENABLED=false`, `--no-web-ui`).
- **No external telemetry:** The controller never phones home; GitHub issue submissions are strictly user-reviewed and opened in the user's browser on click.
- **Supply-chain hardening:**
  - Only 4 direct runtime Rust dependencies (`ctrlc`, `jiff`, `serde`, `serde_json`), built with `--locked` and audited by `cargo-deny` (failing CI on advisories, yanked crates, wildcard ranges, or unknown registries/git sources).
  - All GitHub Actions are commit-SHA pinned and audited by `zizmor` and OpenSSF Scorecard; Dependabot PRs enforce a 7-day cooldown and require manual human review (no unattended auto-merge).
  - Docker base images (`rust:1-alpine`, `alpine:3.25`) are pinned by immutable `@sha256:` digest, scanned for `HIGH`/`CRITICAL` vulnerabilities and embedded secrets with Trivy in CI before publishing, and published with SBOM + SLSA build provenance attestations (`gh attestation verify oci://ghcr.io/blueblock/dell-multi-fan-controller:<tag> --owner BlueBlock`).
  - Dev-only Web UI E2E tests run with `npm ci --ignore-scripts` and never touch the compiled Rust binary or container image.

## Ownership & Supply-Chain Stewardship

This project is maintained solely by `@BlueBlock`. Because this controller manages BMC credentials and runs on private management networks, I follow these stewardship commitments to guard against silent supply-chain takeovers:

- **Not for sale / no silent handoffs:** I will never quietly sell, monetize, or transfer ownership of this repository, its GHCR container namespace, its Unraid CA / Home Assistant Add-on manifests, or its release pipeline.
- **Public advance notice:** If I ever add another maintainer with commit/release privileges or transfer ownership, I will announce it publicly in a pinned GitHub issue and release notes *before* granting access.
- **Archive over unvetted handover:** If I ever step away from maintaining this project without a vetted, publicly announced successor, I will archive the repository cleanly so anyone can inspect and fork it openly rather than handing control to an unknown third party.
- **CI-only releases & signed commits/tags:** Official container images and static release binaries are built exclusively in GitHub Actions from public source with SLSA build provenance (`gh attestation verify oci://ghcr.io/blueblock/dell-multi-fan-controller:<tag> --owner BlueBlock`) — never uploaded manually. New commits and release tags are cryptographically SSH-signed (`Verified` on GitHub). For strict immutability, pin container deployments by `@sha256:` digest rather than `:latest`.
