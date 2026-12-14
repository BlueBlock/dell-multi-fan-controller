# Changelog

## 1.12.0

- Initial Home Assistant Add-on packaging with Ingress Web UI support (`X-Frame-Options: SAMEORIGIN` and relative API paths).
- Automatic Home Assistant Mosquitto MQTT service discovery (`services: mqtt:want`).
- Built-in `demo_mode` option to test the Web UI and Home Assistant MQTT Auto-Discovery with a simulated 4-server fleet before connecting real iDRACs.
- Masked `env_vars` add-on option for passing `IDRAC_PW_*` and webhook tokens cleanly without storing secrets in `servers.json`.
