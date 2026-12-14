# Web UI Playwright E2E Suite

Portable, read-only end-to-end tests for the embedded `dell-multi-fan-controller` Web UI (`web/index.html`) running against `--demo-ui`.

## Quick Start (Local Ephemeral `--demo-ui`)

Build the binary once (optional — the runner falls back to `cargo run` if not built) and run the suite:

```bash
cargo build --locked
cd tests/webui
npm ci
npx playwright install chromium
npm test
```

When `BASE_URL` is not set, `playwright.config.mjs` automatically launches an isolated `dell-multi-fan-controller --demo-ui` process on `127.0.0.1:18181` (override with `DEMO_PORT`) and shuts it down when tests finish.

## Running Against an Existing `--demo-ui` URL

Point `BASE_URL` at any running `--demo-ui` instance:

```bash
cd tests/webui
BASE_URL=http://127.0.0.1:8080 npm test
```

## Running via Dockerized Playwright

Useful on any Linux host or test VM with Docker installed (no local browser dependencies needed):

```bash
docker run --rm --ipc=host --network=host \
  -v "$PWD:/work" -w /work/tests/webui \
  -e BASE_URL=http://127.0.0.1:8080 \
  mcr.microsoft.com/playwright:v1.66.0-noble \
  bash -lc "npm ci && npm test"
```

## Refreshing README Screenshots

Before cutting a release, re-capture both `docs/images/webui-dark.png` and `docs/images/webui-light.png` at 1440px full-page:

```bash
cd tests/webui
npm run screenshots
```
