# Testing Home Assistant Integration & Add-on

This guide documents how to verify both the **Home Assistant MQTT Auto-Discovery / REST integrations** and the **Home Assistant Add-on** ([repository.yaml](../repository.yaml) + [dell-multi-fan-controller/](../dell-multi-fan-controller/)) locally and against a live HAOS / Supervised instance.

> **Privacy note:** Keep real local Home Assistant URLs, Long-Lived Access Tokens, MQTT broker passwords, and LAN/iDRAC IPs in local untracked notes or a separate private repository. Never commit private infrastructure details to this public repository; all examples below use [RFC 5737](https://datatracker.ietf.org/doc/html/rfc5737) documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).

---

## 1. Local Container Smoke Tests (No HAOS Required)

Build the main image and the Home Assistant Add-on wrapper locally:

```bash
docker build -f deploy/Dockerfile -t dell-multi-fan-controller:local .
docker build --build-arg BUILD_FROM=dell-multi-fan-controller:local \
  -t dell-multi-fan-controller-ha-addon:local \
  ./dell-multi-fan-controller
docker run --rm dell-multi-fan-controller-ha-addon:local --version
```

Simulate an HA Supervisor `/data/options.json` boot in **Demo Mode**:

```bash
mkdir -p ./tmp-ha/data ./tmp-ha/config
cat > ./tmp-ha/data/options.json <<'EOF'
{
  "config_file": "servers.json",
  "demo_mode": true,
  "mqtt_auto_discover_broker": false,
  "mqtt_allow_control": true,
  "mqtt_discovery_prefix": "homeassistant",
  "mqtt_topic_prefix": "dell_fan_controller",
  "env_vars": []
}
EOF

docker run --rm -it \
  -p 8080:8080 \
  -v "$(pwd)/tmp-ha/data:/data" \
  -v "$(pwd)/tmp-ha/config:/config" \
  dell-multi-fan-controller-ha-addon:local
```

Check:
- `http://127.0.0.1:8080/` returns `X-Frame-Options: SAMEORIGIN` and renders the 4 simulated servers.
- `http://127.0.0.1:8080/healthz` returns `200 OK`.
- With `demo_mode: false` and an empty `./tmp-ha/config`, the Web UI opens cleanly in **First-Time Setup mode** without crash-looping.

---

## 2. Live Home Assistant MQTT Auto-Discovery Test (Simulated Fleet)

Test against your local Home Assistant + Mosquitto broker safely without touching any physical Dell iDRAC:

```bash
MQTT_HOST=192.0.2.50 \
MQTT_PORT=1883 \
MQTT_USERNAME=homeassistant \
MQTT_PASSWORD='<your-mqtt-password>' \
MQTT_ALLOW_CONTROL=true \
cargo run -- --demo-ui
```

*(Replace `192.0.2.50` with your local MQTT broker IP.)*

### Verification Checklist in Home Assistant

1. **Device discovery:** Open **Settings -> Devices & Services -> MQTT** and confirm 4 devices appear:
   - `Dell Fan Controller (compute-1u-01)` — active 1U host with 6 dual-rotor fan sensors (`Fan1A`..`Fan3B`), `Power Consumption`, and `Fan Profile` `select`.
   - `Dell Fan Controller (storage-2u-nvme)` — active 2U host with 6 fan sensors, `Adaptive Damping Level = 1`, `Power Consumption`, and `Fan Profile` `select`.
   - `Dell Fan Controller (compute-14g-idrac9)` — `monitor_only: true` host; confirm active-control entities (`Fan Duty`, `Active Band`, `Adaptive Damping Level`, `Inlet Boost Active`, and `Fan Profile` `select`) are **omitted**.
   - `Dell Fan Controller (remote-standby-01)` — powered-off host (`Host Power = Off`, `iDRAC Reachable = On`, `CPU Temperature = Unknown`); confirm **zero template errors** in **Settings -> System -> Logs**.
2. **Imperial (°F) check (if applicable):** Confirm `CPU Socket Skew` displays the raw `°C` spread (e.g., `3 °C` / `5 °C`) rather than converting to an absolute Fahrenheit offset (`37.4 °F`).
3. **Bi-directional `Fan Profile` control:** Change `compute-1u-01` **Fan Profile** to `Turbo` or `Dell Auto` in HA.
   - Confirm the HA dropdown stays on the selected profile immediately (no snap-back).
   - Confirm the Web UI (`http://127.0.0.1:8080`) reflects the override within 5 seconds (and duty/RPMs change).
   - Switch back to `Normal`.
4. **Home Assistant restart / birth resilience:** Reload the MQTT integration (or publish `online` to `homeassistant/status`) and confirm discovery + latest state re-publish cleanly.
5. **Clean LWT / shutdown availability:** Press `Ctrl+C` to stop `--demo-ui` and confirm all entities transition to **`Unavailable`** cleanly via retained `offline` on `dell_fan_controller/status`.

---

## 3. Live HAOS Add-on & Ingress Verification

### Installing on HAOS

- **From GitHub (after pushing/tagging a release):**
  Add `https://github.com/BlueBlock/dell-multi-fan-controller` under **Settings -> Apps** *(or **Add-ons** on older HA)* **-> App Store / Add-on Store -> `⋮` -> Repositories**, then install **Dell Multi-Fan Controller**.
- **From a local unreleased branch (via HAOS `/addons` folder over Samba or SSH):**
  Copy `dell-multi-fan-controller/` into `/addons/local_dell_multi_fan_controller/`, adjust `build.yaml` if testing a locally pushed dev image, click **Check for updates** in the Add-on Store, and install from the **Local add-ons** section.

### Add-on Checklist

1. **Demo Mode + Mosquitto auto-discovery:** Enable `demo_mode: true` and `mqtt_auto_discover_broker: true`, start the add-on, and check the add-on **Log** tab for `Auto-discovered Home Assistant MQTT service at ...` (with no password printed).
2. **Ingress Web UI:** Click **Open Web UI** (and toggle **Show in sidebar**).
   - Confirm the dashboard renders inside the HA iframe (no refused-to-connect / `X-Frame-Options` errors).
   - Open browser DevTools -> Network and verify all API calls (`api/status`, `api/events`, `api/history`) stay under `/api/hassio_ingress/<token>/...` with HTTP `200`.
   - Test theme toggle, `°C`/`°F` toggle, Fleet Table view, Interactive Curve Sandbox, and Diagnostics modal inside Ingress.
3. **Interactive First-Time Setup Wizard & Settings over Ingress:** Switch `demo_mode: false`, restart with no `servers.json`, open the Web UI via Home Assistant Ingress, and confirm the interactive Setup Wizard loads with automatic Home Assistant Ingress authentication (no separate Admin password prompt). Add a test/real server (via **Auto-Create Dedicated Account**, **Store write-only password**, or `IDRAC_PW_*` in `env_vars`), click **Save & Start Fan Control**, and confirm live startup without restarting the add-on.
4. **REST Integration (optional):** Verify the `rest:` YAML snippet in [README.md](../README.md) against `http://<controller-ip>:8080/api/status` (with optional port `8080/tcp` enabled if running as an add-on).
