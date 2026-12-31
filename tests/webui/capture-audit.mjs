import { chromium } from "@playwright/test";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Interactive Visual Audit Screenshot Pack + Offline HTML Gallery Generator.
 *
 * Captures key interactive states that static README screenshots omit:
 * - Hovered multi-zone History tooltip (verifying distinct colors, no duplicate Fan %, Peak RPM footer)
 * - Hovered per-zone Fan Curve tooltip
 * - Supermicro non-Dell failed-fan / BMC Auto card (verifying vendor-neutral copy + preserved zone tabs)
 * - Mobile viewport (390x844) layout sanity check
 *
 * Outputs PNGs and a self-contained zero-CDN `index.html` gallery to `tests/webui/audit-gallery/`
 * (gitignored via `tests/webui/.gitignore` or untracked scratch output).
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const outDir = process.env.AUDIT_OUT_DIR
  ? path.resolve(process.env.AUDIT_OUT_DIR)
  : path.join(__dirname, "audit-gallery");

const externalBaseUrl = (process.env.BASE_URL || "").trim().replace(/\/+$/, "");
const demoPort = Number(process.env.DEMO_PORT || 18183);
const baseUrl = externalBaseUrl || `http://127.0.0.1:${demoPort}`;

function resolveDemoBinary() {
  const exe = process.platform === "win32" ? ".exe" : "";
  const candidates = [
    process.env.DMFC_BIN,
    path.join(repoRoot, "target", "release", `dell-multi-fan-controller${exe}`),
    path.join(repoRoot, "target", "debug", `dell-multi-fan-controller${exe}`),
  ].filter(Boolean);

  for (const bin of candidates) {
    if (fs.existsSync(bin)) {
      return { cmd: bin, args: ["--demo-ui", "--web-ui-bind", `127.0.0.1:${demoPort}`] };
    }
  }
  return {
    cmd: "cargo",
    args: ["run", "--quiet", "--", "--demo-ui", "--web-ui-bind", `127.0.0.1:${demoPort}`],
  };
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

function buildGalleryHtml(shots, generatedAt) {
  const cards = shots
    .map(
      (s, i) => `
      <figure class="card" data-category="${s.category}">
        <img src="${s.file}" alt="${s.title}" data-idx="${i}" loading="lazy">
        <figcaption>
          <div class="title">${s.title}</div>
          <div class="meta">${s.category.toUpperCase()} · ${s.viewport} · ${s.note}</div>
        </figcaption>
      </figure>`
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DMFC Interactive UI Audit Gallery</title>
<style>
  :root { --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
  h1 { margin: 0; font-size: 1.25rem; }
  .sub { color: var(--muted); font-size: 0.85rem; }
  .filters { display: flex; gap: 8px; }
  button { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 12px; cursor: pointer; font-size: 0.85rem; }
  button.active { border-color: var(--accent); color: var(--accent); }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(380px, 1fr)); gap: 18px; }
  .card { margin: 0; background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
  .card img { width: 100%; display: block; cursor: zoom-in; background: #020617; }
  figcaption { padding: 12px; }
  .title { font-weight: 600; margin-bottom: 4px; }
  .meta { color: var(--muted); font-size: 0.8rem; }
  .lightbox { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.92); display: none; align-items: center; justify-content: center; padding: 24px; z-index: 50; }
  .lightbox.open { display: flex; }
  .lightbox img { max-width: 96vw; max-height: 92vh; border-radius: 8px; border: 1px solid var(--border); }
</style>
</head>
<body>
<header>
  <div>
    <h1>Dell Multi-Fan Controller — Interactive UI Audit Gallery</h1>
    <div class="sub">Generated ${generatedAt} · ${shots.length} captures · Offline self-contained viewer (0 external CDNs)</div>
  </div>
  <div class="filters">
    <button class="active" data-filter="all">All (${shots.length})</button>
    <button data-filter="desktop">Desktop</button>
    <button data-filter="mobile">Mobile</button>
  </div>
</header>
<main class="grid">${cards}</main>
<div class="lightbox" id="lb"><img id="lb-img" alt="Zoomed capture"></div>
<script>
  const lb = document.getElementById("lb");
  const lbImg = document.getElementById("lb-img");
  document.querySelectorAll(".card img").forEach((img) => {
    img.addEventListener("click", () => { lbImg.src = img.src; lb.classList.add("open"); });
  });
  lb.addEventListener("click", () => lb.classList.remove("open"));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") lb.classList.remove("open"); });
  document.querySelectorAll("[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const f = btn.dataset.filter;
      document.querySelectorAll(".card").forEach((c) => {
        c.style.display = (f === "all" || c.dataset.category === f) ? "" : "none";
      });
    });
  });
</script>
</body>
</html>`;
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
  const shots = [];

  try {
    // 1. Desktop dark mode — hovered multi-zone History tooltip & hovered Curve tooltip
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 1100 } });
    const page = await ctx.newPage();
    await page.goto(`${baseUrl}/?theme=dark`, { waitUntil: "networkidle" });
    await page.waitForSelector("#server-1 svg.chart-svg");
    await page.waitForTimeout(300);

    const card1 = page.locator("#server-1");
    await card1.scrollIntoViewIfNeeded();
    const hist1 = page.locator('#server-1 [data-history-host="1"]');
    const hb = await hist1.boundingBox();
    await page.mouse.move(hb.x + hb.width * 0.65, hb.y + hb.height * 0.5);
    await page.waitForSelector('#server-1 [data-history-host="1"] .chart-tooltip', { state: "visible" });
    const card1Box = await card1.boundingBox();
    await page.screenshot({
      path: path.join(outDir, "multi-zone-history-hover-dark.png"),
      clip: card1Box,
    });
    shots.push({
      file: "multi-zone-history-hover-dark.png",
      title: "Multi-Zone History Hover Tooltip (Dark)",
      category: "desktop",
      viewport: "1440x1100",
      note: "All-independent zones omit aggregate Fan %, distinct colors, Peak RPM footer",
    });

    const curve1 = page.locator('#server-1 [data-curve-host="1"]');
    await page.locator('#server-1 [data-curve-zone-tab="z:1"]').click();
    const cb = await curve1.boundingBox();
    await page.mouse.move(cb.x + cb.width * 0.55, cb.y + cb.height * 0.5);
    await page.waitForSelector('#server-1 [data-curve-host="1"] .chart-tooltip', { state: "visible" });
    const card1BoxAfter = await card1.boundingBox();
    await page.screenshot({
      path: path.join(outDir, "multi-zone-curve-hover-dark.png"),
      clip: card1BoxAfter,
    });
    shots.push({
      file: "multi-zone-curve-hover-dark.png",
      title: "Per-Zone Fan Curve Tab & Hover (Dark)",
      category: "desktop",
      viewport: "1440x1100",
      note: "Z1 Drive Bays active curve tab with live hover crosshair",
    });
    await ctx.close();

    // 2. Supermicro Failed-Fan BMC Auto state (Light mode)
    const smCtx = await browser.newContext({ viewport: { width: 1440, height: 1100 } });
    const smPage = await smCtx.newPage();
    await smPage.route("**/api/status", async (route) => {
      const resp = await route.fetch();
      const data = await resp.json();
      const sm = {
        ...data.servers[1],
        index: 0,
        name: "truenas-x10",
        bmc_vendor: "supermicro",
        mode: "dell-dynamic",
        reason: "failed-fan-hold",
        cpu_temp_c: 45,
        fan_pct: 25,
        failed_fans: ["FAN5 (0 RPM, cr)"],
        chassis_health: data.servers[1].chassis_health
          ? { ...data.servers[1].chassis_health, bmc_firmware: "Supermicro BMC 3.88" }
          : null,
        warnings: [
          {
            level: "crit",
            code: "failed-fan",
            message: "Failed or stalled fan detected (FAN5 (0 RPM, cr)) — handed off to BMC automatic control",
          },
        ],
      };
      data.servers = [sm];
      data.fleet.total_servers = 1;
      data.fleet.active_servers = 1;
      data.fleet.emergency_servers = 0;
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(data) });
    });
    await smPage.route("**/api/history**", async (route) => {
      const url = new URL(route.request().url());
      url.searchParams.set("server", "1");
      const upstream = await smPage.request.get(url.toString());
      await route.fulfill({ status: upstream.status(), headers: upstream.headers(), body: await upstream.body() });
    });
    await smPage.goto(`${baseUrl}/?theme=light`, { waitUntil: "networkidle" });
    await smPage.waitForSelector("#server-0 svg.chart-svg");
    await smPage.waitForTimeout(250);
    await smPage.locator("#server-0").screenshot({ path: path.join(outDir, "supermicro-failed-fan-light.png") });
    shots.push({
      file: "supermicro-failed-fan-light.png",
      title: "Supermicro Failed-Fan BMC Auto (Light)",
      category: "desktop",
      viewport: "1440x900",
      note: "Vendor-neutral FAILED FAN · BMC AUTO badge, BMC Auto duty box, preserved zone tabs",
    });
    await smCtx.close();

    // 3. Mobile viewport (390x844) Dark mode
    const mobCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const mobPage = await mobCtx.newPage();
    await mobPage.goto(`${baseUrl}/?theme=dark`, { waitUntil: "networkidle" });
    await mobPage.waitForSelector("#server-0 svg.chart-svg");
    await mobPage.waitForTimeout(250);
    await mobPage.screenshot({ path: path.join(outDir, "mobile-dashboard-dark.png"), fullPage: false });
    shots.push({
      file: "mobile-dashboard-dark.png",
      title: "Mobile Viewport Top Fold (Dark)",
      category: "mobile",
      viewport: "390x844",
      note: "Responsive layout & zero horizontal overflow check",
    });
    await mobCtx.close();
  } finally {
    await browser.close();
  }

  const galleryPath = path.join(outDir, "index.html");
  fs.writeFileSync(galleryPath, buildGalleryHtml(shots, new Date().toISOString()), "utf8");
  console.log(`Generated interactive audit gallery (${shots.length} captures): ${galleryPath}`);
} finally {
  if (serverProc && !serverProc.killed) {
    serverProc.kill();
  }
}
