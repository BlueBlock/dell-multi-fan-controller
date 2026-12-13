## Summary

<!-- Briefly describe what changed and why. Link related issues (e.g. `Fixes #123`). -->

## Hardware Tested (if applicable)

<!-- Optional: PowerEdge model, iDRAC version/firmware, and whether canary testing was run. Never include real IPs or credentials. -->

## Safety & Privacy Checklist

- [ ] No real credentials, private LAN IPs, internal hostnames, or personal domains were added (RFC 5737 IPs only).
- [ ] No `unsafe` code was introduced and iDRAC passwords remain off `argv` (`-E` + `IPMI_PASSWORD` only).
- [ ] Existing `servers.json` compatibility is preserved (or a breaking change is explicitly discussed).
- [ ] Thermal control / parsing changes include unit tests in `tests/controller_tests.rs`.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] Docker image builds and passes `--version` (if `deploy/` changed)
- [ ] `README.md` / `config/servers.example.json` updated (if config or CLI changed)
