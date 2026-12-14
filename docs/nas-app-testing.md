# Testing Unraid and TrueNAS App Packaging

This guide documents practical options for building and testing the repository's NAS deployment templates—[deploy/unraid-template.xml](../deploy/unraid-template.xml), [deploy/truenas-scale/compose.yaml](../deploy/truenas-scale/compose.yaml), and any future official catalog entries—without requiring dedicated physical NAS hardware.

> **Privacy note:** Keep any personal testing details (local VM/LAN IPs, hostnames, Unraid USB GUIDs or license/trial keys, real iDRAC credentials, and private homelab notes) in a separate private repository or local untracked notes. Never commit private infrastructure details to this public repository; use [RFC 5737](https://datatracker.ietf.org/doc/html/rfc5737) documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) in examples and reports.

---

## Why Native Docker Images of Unraid / TrueNAS Do Not Exist

Neither **Unraid** nor **TrueNAS Community Edition (SCALE)** provides an official or practical native Docker image:

- **TrueNAS** is a full storage-appliance OS built around OpenZFS kernel modules, `systemd`, and host middleware (`middlewared`), and it *hosts* Docker itself rather than running inside a container.
- **Unraid** is a Slackware-based OS booted from a USB flash drive with its own array/FUSE storage layer (`shfs`), `emhttp` management daemon, and a licensing model tied to a physical USB flash drive hardware GUID.

Because containers share the host kernel, full OS-level testing requires either a **local VM** (or QEMU-in-Docker where KVM is available), while most container and template checks can be done locally with plain Docker and CLI validators.

---

## Testing Options Overview

| Option | TrueNAS SCALE (24.10+) | Unraid (CA Templates) | Best Used For |
|---|---|---|---|
| **Local Docker + CLI validators** | Yes (`docker compose`, `truenas/apps` `ci.py` + `pytest`) | Yes (`docker run`, XML syntax/schema checks) | 90% of iteration: permissions (`568:568` / `99:100`), First-Time Setup mode, `/healthz`, template rendering |
| **Local VM** (Hyper-V, VirtualBox, VMware, Proxmox, KVM) | Yes (ISO + 2 small virtual disks) | Yes, **with a passed-through physical USB stick** (30-day free trial) | End-to-end Web UI form verification, dataset/appdata path permissions, WebUI launch links |
| **QEMU-in-Docker** (e.g., `qemux/qemu`) | Possible on Linux with `/dev/kvm` (slower without KVM) | Impractical without USB passthrough due to USB GUID requirement | Ephemeral Linux/CI-hosted TrueNAS VM runs; on Windows, a native VM is simpler and faster |

---

## 1. Local Container Verification (No NAS OS Required)

Before booting any NAS VM, verify that the image behaves cleanly under each platform's exact non-root UID/GID and read-only config mount:

### Build the local image

```bash
docker build -f deploy/Dockerfile -t dell-multi-fan-controller:local .
```

### Simulate Unraid runtime (`--user 99:100`, read-only `/app/config`)

Matches [deploy/unraid-template.xml](../deploy/unraid-template.xml):

```bash
mkdir -p ./tmp-unraid/config ./tmp-unraid/logs
docker run --rm -it \
  --user 99:100 \
  -p 8080:8080 \
  -e CONFIG_PATH=/app/config/servers.json \
  -v "$(pwd)/tmp-unraid/config:/app/config:ro" \
  -v "$(pwd)/tmp-unraid/logs:/logs" \
  dell-multi-fan-controller:local
```

### Simulate TrueNAS SCALE runtime (`--user 568:568`, read-only `/app/config`)

Matches [deploy/truenas-scale/compose.yaml](../deploy/truenas-scale/compose.yaml):

```bash
mkdir -p ./tmp-truenas/config ./tmp-truenas/logs
docker run --rm -it \
  --user 568:568 \
  -p 8080:8080 \
  -e CONFIG_PATH=/app/config/servers.json \
  -v "$(pwd)/tmp-truenas/config:/app/config:ro" \
  -v "$(pwd)/tmp-truenas/logs:/logs" \
  dell-multi-fan-controller:local
```

### What to check locally

1. **First-Time Setup mode:** With an empty `config` directory, `http://127.0.0.1:8080` renders First-Time Setup mode and `/healthz` returns `200 OK` (no crash-loop).
2. **Auto-start on config creation:** Saving a valid `servers.json` (for example based on [config/servers.example.json](../config/servers.example.json)) into the mounted `config` directory is detected automatically within ~5 seconds.
3. **Log directory permissions:** Writing rotating JSONL logs into `/logs` succeeds under both `99:100` and `568:568` (make sure the host test directory is writable by those UIDs on Linux).
4. **Compose syntax check:**
   ```bash
   docker compose -f deploy/truenas-scale/compose.yaml config --quiet
   ```

---

## 2. Testing TrueNAS SCALE / Community Edition (24.10+)

### A. Official Catalog Development (`truenas/apps`) Without a VM

TrueNAS SCALE 24.10+ (Electric Eel and newer) deploys apps using **Docker Compose** rendered from app definitions (`item.yaml`, `questions.yaml`, and templates) in [github.com/truenas/apps](https://github.com/truenas/apps).

If packaging an official/community catalog entry for `truenas/apps`:

1. Clone a fork of `truenas/apps`.
2. Add your app definition under the target train directory along with test values.
3. Run the repository's local render and validation suite against your app:
   ```bash
   python3 .github/scripts/ci.py --render-only=true
   pytest -vvv
   ```
4. Inspect and run the rendered `docker-compose.yml` directly against your local Docker engine.

### B. Full Web UI Verification in a Lightweight VM

To verify [deploy/truenas-scale/compose.yaml](../deploy/truenas-scale/compose.yaml) (or a rendered catalog form) inside the real TrueNAS Web UI:

1. Download the TrueNAS Community Edition (SCALE) ISO.
2. Create a small local VM (Hyper-V, VirtualBox, VMware, Proxmox, or QEMU/KVM):
   - **CPU / RAM:** 2 vCPUs, 4–8 GB RAM.
   - **Disks:** Two small virtual disks — e.g., **16 GB** for the OS boot drive and **16 GB** as a dummy data disk (required so you can create a single-disk ZFS pool and initialize the Apps service).
   - **Network:** Bridged or NAT with port forwarding for the Web UI (`80`/`443`) and app port (`8080`).
3. Create a dummy ZFS pool (e.g., `tank`), create `config` and `logs` datasets owned/accessible by `apps` (`568:568`), and install via **Apps -> Discover Apps -> Custom App -> Install via YAML** using [deploy/truenas-scale/compose.yaml](../deploy/truenas-scale/compose.yaml).
4. Verify container startup, healthcheck status, Web UI reachability on `:8080`, and log persistence.

*(Note: On Linux hosts with `/dev/kvm`, you can optionally boot the same ISO inside a QEMU-in-Docker wrapper such as `qemux/qemu` by exposing `/dev/kvm` and `/dev/net/tun` with `NET_ADMIN`, though a regular VM is usually simpler on Windows desktops.)*

---

## 3. Testing Unraid & Community Applications (CA)

### A. Local Template Validation (No VM Required)

Check [deploy/unraid-template.xml](../deploy/unraid-template.xml) for XML well-formedness before testing or submitting to Community Applications (`ca.unraid.net`):

- **Linux / macOS:**
  ```bash
  xmllint --noout deploy/unraid-template.xml
  ```
- **Windows (PowerShell):**
  ```powershell
  [xml](Get-Content -Raw deploy/unraid-template.xml) | Out-Null
  ```

Verify key CA expectations manually:
- `<Repository>`, `<Icon>`, `<Project>`, `<Support>`, and `<TemplateURL>` point to valid public URLs.
- `<WebUI>` uses `http://[IP]:[PORT:8080]/`.
- `<ExtraParams>` sets `--user 99:100` to match Unraid's `nobody:users` appdata ownership.
- Sensitive variables (such as `IDRAC_PW_MAIN`) have `Mask="true"`.

### B. Full WebGUI Verification in a Local VM

Because Unraid boots from a physical USB flash drive and validates its GUID even for the **free 30-day trial**:

1. Prepare a spare physical USB flash drive using the official Unraid USB Creator.
2. Create a local VM (VMware, VirtualBox, Proxmox, or QEMU/KVM) with USB passthrough for that flash drive plus one small virtual disk for a test array/cache pool (required to start the Docker service).
3. Boot the VM, activate the 30-day trial, and enable Docker.
4. Copy [deploy/unraid-template.xml](../deploy/unraid-template.xml) into `/boot/config/plugins/dockerMan/templates-user/` (or point Community Applications at your test template repo).
5. Open **Docker -> Add Container**, select the template, confirm every field (`Port`, `Path`, `Variable`, masked secrets, default `/mnt/user/appdata/...` paths) renders cleanly, apply it, and verify the **WebUI** action opens `http://<unraid-ip>:8080/`.
