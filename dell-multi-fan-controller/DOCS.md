# Dell Multi-Fan Controller — Home Assistant Add-on

Manage custom temperature-to-fan curves across one or more Dell PowerEdge iDRAC endpoints directly from Home Assistant, with an embedded **Ingress Web UI** in the sidebar and native **MQTT Auto-Discovery**.

> **Thermal Safety Notice:** Overriding Dell's automatic thermal fan control is at your own risk. Start with `demo_mode: true` or a single server with `"monitor_only": true` or a bounded `"max_runtime_minutes": 180` canary window before running continuously.

---

## Quick Start

### Option 1: Try Demo Mode First (Zero Hardware Needed)

1. Open the add-on **Configuration** tab and enable **`Demo mode (simulated fleet)`**.
2. Optionally enable **`Allow Fan Profile control from Home Assistant`** to test the live `Fan Profile` `select` entity.
3. Click **Save** and **Start** the add-on.
4. Click **Open Web UI** (or enable **Show in sidebar**) to view the live simulated fleet over Home Assistant Ingress.
5. If the **Mosquitto broker** add-on is installed, the 4 simulated PowerEdge servers automatically appear under **Settings -> Devices & Services -> MQTT**.

### Option 2: Real Dell PowerEdge Fleet (Interactive Setup Wizard)

1. Leave **`Demo mode`** disabled and start the add-on.
   - If `servers.json` does not exist yet, the add-on boots cleanly in **First-Time Setup Wizard** mode (no crash-loop).
   - *(Optional)* Add `name: DMFC_MASTER_KEY`, `value: <passphrase>` under **`Secret environment variables`** to encrypt stored `.secrets/` files at rest with ChaCha20-Poly1305.
2. Click **Open Web UI** (over Home Assistant Ingress — you are automatically authenticated by Home Assistant Supervisor, no extra setup token or login needed).
3. Follow the **First-Time Setup Wizard** to add one or more Dell PowerEdge servers:
   - **Recommended:** Choose **Auto-Create Dedicated Account** per server — enter the iDRAC `root` password once, and the add-on creates a dedicated IPMI user (`dmfc-fanctrl`, `ADMINISTRATOR` for active Dell OEM `0x30 0x30` fan control or read-only `USER` for `monitor_only` servers) with a unique 20-character random password, stores it **write-only** under `/addon_configs/<repo>_dell_multi_fan_controller/.secrets/` (`0600`), verifies connectivity, and immediately discards the `root` password.
   - Or choose **Store write-only password** (for an existing iDRAC user) or **Environment variable** (referencing masked `IDRAC_PW_*` entries from the add-on's **`Secret environment variables`** list).
   - Click **Test & Auto-Detect** to verify IPMI reachability and auto-select a recommended preset (or `monitor_only` for locked iDRAC9/10 firmware).
4. Click **Save & Start Fan Control** — workers start immediately with zero add-on restart. You can add, edit, migrate, or remove servers anytime later from the **Settings** button in the Web UI.

<details>
  <summary>Prefer editing <code>servers.json</code> manually?</summary>

You can still create `/addon_configs/<repo>_dell_multi_fan_controller/servers.json` via File Editor, Studio Code Server, Samba, or SSH (with masked `IDRAC_PW_*` entries in **`Secret environment variables`**):

```json
{
  "loop_interval_seconds": 30,
  "command_timeout_seconds": 20,
  "max_runtime_minutes": 180,
  "debug_log_path": "/data/logs/dell-multi-fan-controller.jsonl",
  "servers": [
    {
      "name": "compute-1u-01",
      "enabled": true,
      "preset": "balanced-1u",
      "idrac_host": "192.0.2.10",
      "idrac_username": "dmfc-fanctrl",
      "ipmi_privilege_level": "administrator",
      "idrac_password_env": "IDRAC_PW_COMPUTE_01",
      "emergency_threshold_c": 74,
      "force_static_mode": true
    }
  ]
}
```

Within ~5 seconds of saving `servers.json`, the controller detects the file automatically and starts polling.

</details>

---

## MQTT Auto-Discovery

When **`Auto-discover Home Assistant MQTT broker`** is enabled (default) and you have the official **Mosquitto broker** add-on running, the add-on automatically retrieves the broker host, port, and credentials from Home Assistant Supervisor — no `"mqtt"` block is needed in `servers.json`.

Each enabled server registers as a Home Assistant Device with:
- **Sensors:** CPU Temperature (`°C`), CPU Socket Skew (`°C`), Inlet Temperature (`°C`), Exhaust Temperature (`°C`), Fan Duty (`%`), Max Fan RPM (`RPM`), per-fan RPM sensors, Failed Fans, Active Band, Control Mode, Adaptive Damping Level, and optional Power Consumption (`W`).
- **Binary sensors:** Host Power (`power`), Thermal Emergency (`heat`), iDRAC Reachable (`connectivity`), and Inlet Boost Active.
- **Controls (opt-in):** `Fan Profile` `select` (`Normal`, `Quiet`, `Turbo`, `Dell Auto`) when **`Allow Fan Profile control from Home Assistant`** is enabled (never exposed for `monitor_only` hosts).

If you use an external MQTT broker instead of the Mosquitto add-on, add an `"mqtt"` block to `servers.json` (or set `MQTT_HOST`, `MQTT_PORT`, `MQTT_USERNAME`, `MQTT_PASSWORD` in `env_vars`).

---

## Networking & Optional Direct Port

- **Ingress (default):** The embedded Web UI works directly inside Home Assistant via Ingress with zero exposed ports.
- **Optional Port `8080/tcp`:** Leave disabled unless you want direct LAN access to the Web UI or Prometheus scraping on `http://<ha-ip>:8080/metrics` and `/healthz`.
- **iDRAC Reachability:** Your Home Assistant host must be able to reach UDP port `623` on your iDRAC management subnet (or your custom `ipmi_port`).
