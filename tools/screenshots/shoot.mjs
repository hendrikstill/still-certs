// Captures console screenshots and the usage GIF for the product website. Called by run.sh against a seeded instance.
// Usage: node shoot.mjs <still-certs URL> <devoidc URL> <output dir>
import { spawn } from "node:child_process";
import gifenc from "gifenc";
import { PNG } from "pngjs";
const { GIFEncoder, quantize, applyPalette } = gifenc;
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [base, oidc, out] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const W = 1440, H = 900, PORT = 9339;

const users = {
  alice: "still-certs-team-shop",
  carol: "still-certs-team-shop,still-certs-team-shop-admins,still-certs-team-blog",
  ivy: "it-security",
  aldo: "auditors",
  adam: "still-certs-admins",
};
const token = async (u) => (await fetch(`${oidc}/token?sub=${u}&groups=${encodeURIComponent(users[u])}`)).text();
const api = async (u, path) => (await fetch(base + "/api/v1" + path, { headers: { Authorization: "Bearer " + (await token(u)) } })).json();

const profile = mkdtempSync(join(tmpdir(), "still-certs-shots-"));
const chrome = spawn(process.env.CHROMIUM || "chromium-browser", [
  "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars", `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${profile}`, `--window-size=${W},${H}`, "about:blank",
], { stdio: "ignore" });

async function page() {
  for (let i = 0; i < 50; i++) {
    try {
      const t = (await (await fetch(`http://127.0.0.1:${PORT}/json`)).json()).find((x) => x.type === "page");
      if (t) return t.webSocketDebuggerUrl;
    } catch {}
    await sleep(200);
  }
  throw new Error("Chromium did not start");
}

const ws = new WebSocket(await page());
await new Promise((r) => (ws.onopen = r));
let seq = 0;
const pending = {}, errors = [];
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pending[d.id]) { pending[d.id](d); delete pending[d.id]; }
  if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
};
const send = (method, params = {}) => new Promise((r) => { const id = ++seq; pending[id] = r; ws.send(JSON.stringify({ id, method, params })); });
const ev = async (expression) => {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.result.exceptionDetails) throw new Error(expression + ": " + JSON.stringify(r.result.exceptionDetails.exception?.description));
  return r.result.result.value;
};
await send("Runtime.enable");
await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: 1, mobile: false });

let signedIn = null;
async function show(user, hash, wait = 1500) {
  if (user !== signedIn) {
    await send("Page.navigate", { url: base + "/" });
    await sleep(500);
    await ev(`sessionStorage.setItem("still-certs.token", ${JSON.stringify(await token(user))})`);
    await send("Page.reload");
    await sleep(1500);
    signedIn = user;
  }
  await ev(`location.hash === ${JSON.stringify(hash)} ? (fromHash(false), render()) : (location.hash = ${JSON.stringify(hash)})`);
  await sleep(wait);
  const at = await ev("location.hash");
  if (at !== hash) throw new Error(`expected ${hash}, at ${at}`);
}
async function drawer(kind, id, wait = 1200) {
  await ev(`openDrawer(${JSON.stringify(kind)}, ${JSON.stringify(id)})`);
  await sleep(wait);
}
async function shot(name) {
  const r = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(out, name + ".png"), Buffer.from(r.result.data, "base64"));
  console.log("captured", name);
}
const type = (sel, val) =>
  ev(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); if (!el) throw new Error("no " + ${JSON.stringify(sel)}); el.value = ${JSON.stringify(val)}; el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); })()`);
const clickText = (text, sel = "button") =>
  ev(`(() => { const b = [...document.querySelectorAll(${JSON.stringify(sel)})].find((b) => b.textContent.trim().includes(${JSON.stringify(text)})); if (!b) throw new Error("no " + ${JSON.stringify(text)}); b.click(); })()`);

// The GIF is scaled to 2/3 to keep the file small; each frame is held for `ms`.
const frames = [];
async function frame(ms) {
  await sleep(400);
  const r = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: W, height: H, scale: 2 / 3 } });
  frames.push({ png: PNG.sync.read(Buffer.from(r.result.data, "base64")), ms });
}
const caption = (text) =>
  ev(`(() => { let c = document.getElementById("gif-caption"); if (!c) { c = document.createElement("div"); c.id = "gif-caption"; c.style.cssText = "position:fixed;left:50%;bottom:28px;transform:translateX(-50%);z-index:9999;background:#0f172a;color:#fff;font:600 22px system-ui,sans-serif;padding:14px 26px;border-radius:12px;box-shadow:0 10px 30px rgba(0,0,0,.3);pointer-events:none"; document.body.appendChild(c); } c.textContent = ${JSON.stringify(text)}; })()`);

async function recordFlow() {
  const names = ["status.shop.example.corp", "status-api.shop.example.corp"];
  await show("alice", "#/grants/new");
  await caption("1 · A Team member requests a Grant");
  await frame(1800);
  await type('textarea[oninput*="names"]', names[0]);
  await frame(700);
  await type('textarea[oninput*="names"]', names.join("\n"));
  await frame(900);
  await ev(`[...document.querySelectorAll("label.opt")].find((l) => l.textContent.includes("web-server")).click()`);
  await type('[oninput*="justification"]', "Public status page for the shop.");
  await type('[oninput*="tickets"]', "SHOP-412");
  await ev(`rq.addrs = [{ address: "shop-team@example.corp", categories: CATS.map((c) => c[0]) }]; render()`);
  await frame(1800);
  await ev("A.request()");
  await sleep(1200);
  const failed = await ev("errMsg");
  if (failed) throw new Error("request failed: " + failed);
  await caption("1 · A Team member requests a Grant");
  await frame(2000);

  const g = (await api("ivy", "/grants?limit=100")).items.find((x) => x.names.includes(names[0]));
  if (!g) throw new Error("requested Grant not found");
  await show("ivy", "#/grants");
  await caption("2 · IT-Security sees it in the Triage inbox");
  await frame(2200);
  await drawer("grant", g.id);
  await caption("2 · IT-Security reviews and approves it");
  await frame(1800);
  await ev(`openModal("approve", ${JSON.stringify(g.id)})`);
  await frame(1500);
  await ev(`A.approve(${JSON.stringify(g.id)}, "")`);
  await sleep(1200);
  await frame(1800);

  await show("carol", "#/grants");
  await drawer("grant", g.id);
  await caption("3 · The Team Admin enrolls a machine");
  await frame(1800);
  await clickText("Enroll a machine");
  await sleep(800);
  await caption("3 · The machine gets one-time ACME credentials");
  await frame(3500);

  await show("carol", "#/certificates");
  await caption("4 · Certificates are issued and renewed automatically");
  await frame(3500);

  const gif = GIFEncoder();
  for (const f of frames) {
    const { data, width, height } = f.png;
    const palette = quantize(data, 256);
    gif.writeFrame(applyPalette(data, palette), width, height, { palette, delay: f.ms });
  }
  gif.finish();
  writeFileSync(join(out, "flow.gif"), gif.bytes());
  console.log("captured flow.gif", frames.length, "frames");
}

try {
  const grants = (await api("ivy", "/grants?limit=100")).items;
  const shop = grants.find((g) => g.status === "approved" && g.names.includes("shop.example.corp"));
  const certs = (await api("ivy", "/certificates?limit=100")).items;
  const cert = certs.find((c) => !c.revokedAt && c.names.includes("www.shop.example.corp")) || certs.find((c) => !c.revokedAt);

  await send("Page.navigate", { url: base + "/" });
  await sleep(1200);
  await shot("sign-in");

  await show("alice", "#/grants");
  await shot("grants");
  await drawer("grant", shop.id);
  await shot("grant");
  await clickText("Enroll a machine");
  await sleep(800);
  await shot("enroll");
  await show("alice", "#/grants/new");
  await type('textarea[oninput*="names"]', "status.shop.example.corp\nstatus-api.shop.example.corp");
  await ev(`[...document.querySelectorAll("label.opt")].find((l) => l.textContent.includes("web-server")).click()`);
  await type('[oninput*="justification"]', "Public status page for the shop, replacing the hosted service.");
  await type('[oninput*="tickets"]', "SHOP-412");
  await sleep(500);
  await shot("request-grant");

  await show("ivy", "#/grants");
  await shot("triage");
  await show("ivy", "#/profiles");
  await shot("profiles");
  await show("ivy", "#/teams");
  await shot("teams");

  await show("carol", "#/certificates");
  await shot("certificates");
  await drawer("cert", cert.serial);
  await shot("certificate");
  await show("carol", "#/me/notifications");
  await shot("my-notifications");

  await show("aldo", "#/audit");
  await shot("audit");

  await show("adam", "#/settings");
  await shot("settings");

  // Runs last: it creates and approves a Grant, which would change the screenshots above.
  await recordFlow();

  if (errors.length) { console.error("page errors:", errors); process.exitCode = 1; }
} finally {
  ws.close();
  chrome.kill();
  await sleep(300);
  rmSync(profile, { recursive: true, force: true });
}
