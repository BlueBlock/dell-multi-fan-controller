# Changelog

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
