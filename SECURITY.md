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

- **No `unsafe` Rust:** Enforced at compile time via `unsafe_code = "forbid"`.
- **No passwords on `argv`:** Credentials are passed exclusively via the `IPMI_PASSWORD` environment variable (`ipmitool -E`) and wrapped in a redacted `SecretString`.
- **Least-privilege container:** Runs on minimal Alpine Linux as non-root `appuser` (UID 1000) with read-only config mounts (`:ro`).
- **Strictly read-only Web UI, Prometheus & MQTT (optional):** The built-in HTTP server accepts only `GET`/`HEAD` requests (`405` on mutating methods), never exposes iDRAC IPs, usernames, or passwords in `/api/*`, Prometheus `/metrics`, or Home Assistant MQTT discovery/state payloads, sets `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`, wraps MQTT passwords in a redacted `SecretString`, and can be disabled completely (`web_ui_enabled: false`, `WEB_UI_ENABLED=false`, `--no-web-ui`; MQTT is off by default unless explicitly configured).
- **No external telemetry:** The controller never phones home; GitHub issue submissions are strictly user-reviewed and opened in the user's browser on click.
