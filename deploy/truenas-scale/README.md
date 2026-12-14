# Deploying on TrueNAS SCALE (24.10+ Electric Eel / Fangtooth)

`dell-multi-fan-controller` runs as a single ~25 MB non-root Alpine container and natively supports TrueNAS SCALE's default `apps` user (`UID/GID 568:568`).

## Quick Install via Custom App (YAML)

1. **Create datasets** on your TrueNAS SCALE pool (for example `tank/apps/dell-multi-fan-controller/config` and `tank/apps/dell-multi-fan-controller/logs`).
   - Grant the built-in `apps` user (`568:568`) **read** access to `config` and **read/write** access to `logs`.
2. In the **TrueNAS SCALE** Web UI, open **Apps -> Discover Apps -> Custom App -> Install via YAML** (the `⋮` menu).
3. Paste the contents of [compose.yaml](compose.yaml), update `/mnt/tank/apps/...` to match your dataset paths, set your `TZ` and `IDRAC_PW_*` environment variables, and click **Install**.
4. Open `http://<truenas-scale-ip>:8080`.
   - If `servers.json` does not exist yet, the container starts cleanly in **First-Time Setup mode** (passing Docker `HEALTHCHECK` without crash-looping) and displays a copyable starter `servers.json`.
   - Save `servers.json` into your `config` dataset; the controller detects it automatically within 5 seconds and starts fan control.

## Networking & Local IPMI Notes

- **Remote iDRAC (`lanplus`, default):** Ensure the TrueNAS SCALE host can reach UDP port `623` on your iDRAC management subnet. If Docker bridge networking cannot reach that VLAN, uncomment `network_mode: host` in [compose.yaml](compose.yaml).
- **Bare-metal Dell PowerEdge running TrueNAS SCALE (`open` interface):** Set `"idrac_host": "local"` in `servers.json` and pass through `/dev/ipmi0` (no iDRAC credentials needed; note `/dev/ipmi0` permissions on the host may require running with access to the device group or `root`).
