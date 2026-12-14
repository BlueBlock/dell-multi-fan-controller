# Deploying on TrueNAS SCALE (24.10+ Electric Eel / Fangtooth)

`dell-multi-fan-controller` runs as a single ~25 MB non-root Alpine container and natively supports TrueNAS SCALE's default `apps` user (`UID/GID 568:568`).

## Quick Install via Custom App (YAML)

1. **Create datasets** on your TrueNAS SCALE pool (for example `tank/apps/dell-multi-fan-controller/config` and `tank/apps/dell-multi-fan-controller/logs`).
   - Grant the built-in `apps` user (`568:568`) **read/write** access to both `config` (for the First-Time Setup Wizard & write-only `.secrets/`) and `logs`.
2. In the **TrueNAS SCALE** Web UI, open **Apps -> Discover Apps -> Custom App -> Install via YAML** (the `⋮` menu).
3. Paste the contents of [compose.yaml](compose.yaml), update `/mnt/tank/apps/...` to match your dataset paths, set your `TZ` (and optional `DMFC_MASTER_KEY` for at-rest encryption of `.secrets/`), and click **Install** — no iDRAC passwords needed in the YAML!
4. Open `http://<truenas-scale-ip>:8080`:
   - On first launch without `servers.json`, the container starts cleanly in **First-Time Setup Wizard** mode (passing Docker `HEALTHCHECK`).
   - Grab the one-time `First-Run Admin Setup Token` from the container logs, create your Admin password, and add one or more Dell PowerEdge servers (each with its own write-only secret or **Auto-Create Dedicated Account** that creates a least-privilege iDRAC account and discards `root`).
   - Click **Save & Start Fan Control** — workers start automatically with zero container restart!

## Networking & Local IPMI Notes

- **Remote iDRAC (`lanplus`, default):** Ensure the TrueNAS SCALE host can reach UDP port `623` on your iDRAC management subnet. If Docker bridge networking cannot reach that VLAN, uncomment `network_mode: host` in [compose.yaml](compose.yaml).
- **Bare-metal Dell PowerEdge running TrueNAS SCALE (`open` interface):** Set `"idrac_host": "local"` in `servers.json` and pass through `/dev/ipmi0` (no iDRAC credentials needed; note `/dev/ipmi0` permissions on the host may require running with access to the device group or `root`).
