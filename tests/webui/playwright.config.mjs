import { defineConfig } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");

const externalBaseUrl = (process.env.BASE_URL || "").trim().replace(/\/+$/, "");
const demoPort = Number(process.env.DEMO_PORT || 18181);
const localBaseUrl = `http://127.0.0.1:${demoPort}`;
const baseURL = externalBaseUrl || localBaseUrl;

function resolveDemoServerCommand() {
  const exe = process.platform === "win32" ? ".exe" : "";
  const candidates = [
    process.env.DMFC_BIN,
    path.join(repoRoot, "target", "release", `dell-multi-fan-controller${exe}`),
    path.join(repoRoot, "target", "debug", `dell-multi-fan-controller${exe}`),
  ].filter(Boolean);

  for (const bin of candidates) {
    if (fs.existsSync(bin)) {
      return `"${bin}" --demo-ui --web-ui-bind 127.0.0.1:${demoPort}`;
    }
  }
  return `cargo run --quiet -- --demo-ui --web-ui-bind 127.0.0.1:${demoPort}`;
}

export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.mjs",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  timeout: 30_000,
  expect: {
    timeout: 10_000,
  },
  reporter: process.env.CI
    ? [["list"], ["html", { open: "never" }]]
    : [["list"]],
  use: {
    baseURL,
    viewport: { width: 1440, height: 900 },
    reducedMotion: "no-preference",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { browserName: "chromium" },
    },
  ],
  webServer: externalBaseUrl
    ? undefined
    : {
        command: resolveDemoServerCommand(),
        cwd: repoRoot,
        url: `${localBaseUrl}/api/status`,
        reuseExistingServer: false,
        timeout: 120_000,
      },
});
