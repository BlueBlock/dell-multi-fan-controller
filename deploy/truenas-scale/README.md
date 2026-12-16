# Deploying on TrueNAS SCALE (24.10+ Electric Eel / Fangtooth)

`dell-multi-fan-controller` runs as a single ~25 MB non-root Alpine container and natively supports TrueNAS SCALE's default `apps` user (`UID/GID 568:568`).

## Option 1: Official TrueNAS Community Apps Catalog (Recommended)

`dell-multi-fan-controller` is published in the official [TrueNAS Community Apps Catalog](https://apps.truenas.com/catalog/dell-multi-fan-controller_community/):

1. In the **TrueNAS SCALE** Web UI, open **Apps -> Discover Apps** and search for **Dell Multi-Fan Controller**.
2. Click **Install**, set your timezone (`TZ`), choose your `config` and `logs` storage (TrueNAS `ix_volume` datasets or host paths), and keep the default web port (`30669`, or pick another port).
3. After the container starts, open the **Web UI** portal (`http://<truenas-scale-ip>:30669`), grab the one-time `First-Run Admin Setup Token` from the app logs, set your Admin password, and add your Dell PowerEdge server(s) in the First-Time Setup Wizard.

## Option 2: Quick Install via Custom App (YAML)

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
