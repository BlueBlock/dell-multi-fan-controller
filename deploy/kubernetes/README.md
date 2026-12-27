# Kubernetes Deployment Pack

Hardened, zero-privilege Kubernetes manifests for `dell-multi-fan-controller`:

- **`deployment.yaml`** — Non-root UID/GID `1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp profile, `/healthz` liveness/readiness probes, and optional `UI_PROFILE=enterprise`.
- **`service.yaml`** — ClusterIP `Service` exposing the Web UI, `/healthz`, and Prometheus `/metrics` on port `8080`.
- **`servicemonitor.yaml`** — Prometheus Operator `ServiceMonitor` scraping `/metrics` every 30 seconds.
- **`networkpolicy.yaml`** — Least-privilege `NetworkPolicy` allowing inbound HTTP `8080` and outbound DNS (`53`), IPMI-over-LAN (`UDP 623`), and optional Syslog/webhook egress.
- **`../prometheus-alerts.yml`** — Ready-to-load Prometheus alerting rules (`ThermalEmergency`, `FailedFan`, `IpmiUnreachable`, `ControlLoopStale`, `HaFailover`, `ExcessiveHunting`).

## Quick Start (RFC 5737 Example)

1. **Create the credential `Secret`** (never embed plaintext passwords in a `ConfigMap`):

   ```bash
   kubectl create secret generic dell-idrac-credentials \
     --from-literal=IDRAC_PW_MAIN='replace-with-strong-password'
   ```

2. **Create the `ConfigMap`** containing `servers.json` (replace `192.0.2.10` with your iDRAC IP):

   ```bash
   kubectl create configmap dell-fan-controller-config --from-file=servers.json=config/servers.example.json
   ```

   > **Tip — Writable Web UI Settings, Version History & Commit-Confirmed:** To manage servers, Config Version History (`.history/`), and Commit-Confirmed from the Web UI instead of GitOps `ConfigMap` mounts, replace the read-only `configMap` volume with a `PersistentVolumeClaim` mounted read-write at `/app/config` and optionally set `DMFC_MASTER_KEY` via a Kubernetes `Secret` for ChaCha20-Poly1305 secret encryption at rest.

3. **Optional — Enable Enterprise UI Profile:** Uncomment `UI_PROFILE: enterprise` in `deployment.yaml` (or set `"ui_profile": "enterprise"` in `servers.json`) to unlock the **Audit & History** tab, RFC 5424 Syslog controls, and Commit-Confirmed saves. On `:ro` `ConfigMap` mounts, operators can still switch between Standard and Enterprise views locally in the browser.

4. **Update `networkpolicy.yaml`** CIDRs from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`) to your BMC/iDRAC management and collector subnets, then apply:

   ```bash
   kubectl apply -f deploy/kubernetes/deployment.yaml
   kubectl apply -f deploy/kubernetes/service.yaml
   kubectl apply -f deploy/kubernetes/networkpolicy.yaml
   kubectl apply -f deploy/kubernetes/servicemonitor.yaml
   ```

5. **Pin by immutable digest (recommended for production):** Replace `:latest` in `deployment.yaml` with `ghcr.io/blueblock/dell-multi-fan-controller:<version>@sha256:<digest>`.
