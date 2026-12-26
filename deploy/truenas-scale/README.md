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

## Networking & Local `/dev/ipmi0` Notes

- **Remote BMC (`lanplus`, recommended default):** Works out of the box with the official TrueNAS Community App as non-root `apps` (`568:568`) with zero host device passthrough or elevated privileges. Ensure the TrueNAS SCALE host can reach UDP port `623` on your iDRAC/BMC management subnet (or uncomment `network_mode: host` in [compose.yaml](compose.yaml) if Docker bridge networking cannot route to that VLAN).
- **Local bare-metal IPMI (`/dev/ipmi0`, `ipmi_interface: "open"`):**
  - Why it requires a **Custom App** instead of the Community Catalog app: the TrueNAS Community Apps catalog enforces non-root `run_as` (`UID >= 568`) by default, whereas Linux `/dev/ipmi0` is typically `root:root` (`0600`).
  - If you specifically want local in-band `/dev/ipmi0` (for example, on a Supermicro or Dell TrueNAS host without IPMI-over-LAN enabled):
    1. Deploy via **Custom App (YAML)** using [compose.yaml](compose.yaml).
    2. Add `devices: ["/dev/ipmi0:/dev/ipmi0"]` and run as `user: "0:0"` (or grant a matching host udev group to `/dev/ipmi0` and pass `group_add`).
    3. Set `"idrac_host": "local"` (or `"ipmi_interface": "open"`) in `servers.json` (no BMC password required).
  - For most TrueNAS deployments, pointing `lanplus` at the local host's dedicated BMC/iDRAC IP (even on the same machine) is simpler, keeps the container strictly non-root (`568:568`), and works directly with the official TrueNAS Community App.
- **Read-only Redfish (`ipmi_interface: "redfish"`):** For locked iDRAC9/10, HPE iLO 5/6, or OpenBMC hosts where IPMI-over-LAN is disabled, set `"ipmi_interface": "redfish"` (and `"redfish_insecure_tls": true` if using a self-signed BMC certificate) — automatically runs strictly read-only (`monitor_only: true`) as non-root `568:568`.
