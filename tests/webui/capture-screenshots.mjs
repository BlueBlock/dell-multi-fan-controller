import { chromium } from "@playwright/test";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const outDir = path.join(repoRoot, "docs", "images");

const externalBaseUrl = (process.env.BASE_URL || "").trim().replace(/\/+$/, "");
const demoPort = Number(process.env.DEMO_PORT || 18182);
const baseUrl = externalBaseUrl || `http://127.0.0.1:${demoPort}`;

function resolveDemoBinary() {
  const exe = process.platform === "win32" ? ".exe" : "";
  const candidates = [
    process.env.DMFC_BIN,
    path.join(repoRoot, "target", "release", `dell-multi-fan-controller${exe}`),
    path.join(repoRoot, "target", "debug", `dell-multi-fan-controller${exe}`),
  ].filter(Boolean);

  for (const bin of candidates) {
    if (fs.existsSync(bin)) return { cmd: bin, args: ["--demo-ui", "--web-ui-bind", `127.0.0.1:${demoPort}`] };
  }
  return { cmd: "cargo", args: ["run", "--quiet", "--", "--demo-ui", "--web-ui-bind", `127.0.0.1:${demoPort}`] };
}

async function waitForApi(url, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${url}/api/status`);
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}/api/status`);
}

let serverProc = null;
try {
  if (!externalBaseUrl) {
    const { cmd, args } = resolveDemoBinary();
    serverProc = spawn(cmd, args, { cwd: repoRoot, stdio: "inherit" });
    await waitForApi(baseUrl);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const browser = await chromium.launch();
  try {
    for (const theme of ["dark", "light"]) {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const page = await context.newPage();
      await page.goto(`${baseUrl}/?theme=${theme}`, { waitUntil: "networkidle" });
      await page.waitForSelector("#servers-grid .server-card");
      await page.waitForSelector("#server-0 svg.chart-svg");
      await page.waitForTimeout(300);
      const outPath = path.join(outDir, `webui-${theme}.png`);
      await page.screenshot({ path: outPath, fullPage: true });
      console.log(`Captured ${outPath}`);
      await context.close();
    }
  } finally {
    await browser.close();
  }
} finally {
  if (serverProc && !serverProc.killed) {
    serverProc.kill();
  }
}
