#!/usr/bin/env node
// A browser test of the live map.
//
// It starts the arkgate binary with its own temporary directory, free ports
// and a random password: an admin role with a place for the proxy, a proxy
// with a small country database, and an upstream, all on loopback. Traffic
// comes from tools/demo/live-map-demo.py. Headless Chrome then checks the
// page: the default view, the lists, selecting a country, both projections,
// the long windows, pause, the table view, the wall view, and the numbers
// that the owner asked for: frames a second with 80 arcs at two sizes, no
// frame loop while idle, no growth of the heap, first paint after the data.
//
// Needs Node 22 or later, Python 3 and a Chrome. Uses no packages from npm.
// MEM_SECONDS (default 40) is how long the heap is watched, 300 for the long run.

import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync, openSync } from "node:fs";
import http from "node:http";
import { Socket, createServer as tcp } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const BIN = process.env.ARKGATE_BIN ?? join(ROOT, "target/debug/arkgate");
const DEMO = join(ROOT, "tools/demo/live-map-demo.py");
const MEM_SECONDS = Number(process.env.MEM_SECONDS ?? 40);
// The two limits of speed (the first paint and the frames a second) measure the machine as much as the page.
// SPEED_LIMITS=off prints what was measured and fails on neither, for a machine that draws without a graphics card.
const SPEED_LIMITS = process.env.SPEED_LIMITS !== "off";
const speed = (condition, message) => {
  if (SPEED_LIMITS) assert(condition, message);
  else if (!condition) console.log(`measured, no limit here: ${message}`);
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const assert = (condition, message) => {
  if (!condition) throw new Error(message);
};
const freePort = () =>
  new Promise((resolve, reject) => {
    const server = tcp();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
async function waitFor(what, check, limit = 30_000) {
  const start = Date.now();
  let last = null;
  while (Date.now() - start < limit) {
    try {
      const value = await check();
      if (value) return value;
    } catch (error) {
      last = error;
    }
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${what}${last ? `: ${last.message}` : ""}`);
}
function findChrome() {
  const found = [process.env.CHROME_BIN, "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find((path) => path && existsSync(path));
  assert(found, "no Chrome found, set CHROME_BIN");
  return found;
}

const children = [];
let dir;
function start(command, args, options = {}) {
  const log = openSync(join(dir, `${options.name ?? "proc"}-${children.length}.log`), "a");
  const child = spawn(command, args, { stdio: ["ignore", log, log], cwd: options.cwd ?? dir, env: options.env ?? process.env });
  children.push(child);
  return child;
}
function stopAll() {
  for (const child of children) child.kill("SIGTERM");
}

/** A small server that answers every request. */
function upstream(port, text) {
  const server = http.createServer((request, response) => {
    request.resume();
    response.end(text);
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}

// A minimal client of the Chrome DevTools protocol.
class Page {
  static async launch(chrome, profile, port, size) {
    const child = start(chrome, ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, "--ignore-certificate-errors", "--no-first-run", "--hide-scrollbars", `--window-size=${size[0]},${size[1]}`, "about:blank"], { name: "chrome" });
    const target = await waitFor("Chrome", async () => (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === "page"));
    const socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve) => (socket.onopen = resolve));
    const page = new Page(socket, child);
    await page.send("Page.enable");
    await page.send("Runtime.enable");
    await page.send("Log.enable");
    await page.send("Network.enable");
    return page;
  }
  constructor(socket, child) {
    this.socket = socket;
    this.child = child;
    this.id = 0;
    this.waiting = new Map();
    this.errors = [];
    this.requests = [];
    socket.onmessage = (message) => {
      const data = JSON.parse(message.data);
      if (data.id && this.waiting.has(data.id)) {
        const [resolve, reject] = this.waiting.get(data.id);
        this.waiting.delete(data.id);
        data.error ? reject(new Error(data.error.message)) : resolve(data.result);
      }
      if (data.method === "Runtime.exceptionThrown") this.errors.push(data.params.exceptionDetails.exception?.description ?? data.params.exceptionDetails.text);
      if (data.method === "Log.entryAdded" && data.params.entry.level === "error") this.errors.push(`${data.params.entry.text} ${data.params.entry.url ?? ""}`);
      if (data.method === "Network.requestWillBeSent") this.requests.push(data.params.request.url);
    };
  }
  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = (this.id += 1);
      this.waiting.set(id, [resolve, reject]);
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async js(expression) {
    const answer = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (answer.exceptionDetails) throw new Error(answer.exceptionDetails.exception?.description ?? answer.exceptionDetails.text);
    return answer.result.value;
  }
  waitFor(what, expression, limit) {
    return waitFor(what, () => this.js(expression), limit);
  }
  async size(width, height) {
    await this.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
  }
  async shot(file, width, height) {
    const answer = await this.send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width, height, scale: 1 } });
    writeFileSync(file, Buffer.from(answer.data, "base64"));
  }
}

const stage = "document.querySelector('.lm-canvas').stage";
const stats = "document.querySelector('.lm-canvas').stats";
/** Makes 80 arcs at once, again and again, from the countries of the table, and measures the frames. */
const arcsFor = (seconds) => `(async () => {
  const stage = ${stage};
  const codes = ["ID","SG","US","BR","DE","FR","GB","IN","JP","AU","ZA","NG","RU","CN","KR","TR","MX","CA","EG","AR","NL","SE","VN","UA"];
  const kinds = ["block","respond","divert","shadow","allow"];
  const times = [];
  let running = true;
  const tick = (now) => { times.push(now); if (running) requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
  const end = performance.now() + ${seconds * 1000};
  let live = 0;
  while (performance.now() < end) {
    const batch = [];
    for (let n = 0; n < 80; n += 1) batch.push({ code: codes[n % codes.length], proxy: "proxy", decision: kinds[n % kinds.length], count: 1 + ((n * 7) % 40) });
    stage.launch(batch);
    stage.pulse(true);
    live = Math.max(live, stage.stats.arcs);
    await new Promise((resolve) => setTimeout(resolve, 700));
  }
  running = false;
  await new Promise((resolve) => setTimeout(resolve, 50));
  const gaps = times.slice(1).map((time, at) => time - times[at]).sort((a, b) => a - b);
  const seconds = (times[times.length - 1] - times[0]) / 1000;
  return { fps: Math.round((times.length - 1) / seconds * 10) / 10, p95: gaps[Math.floor(gaps.length * 0.95)], worst: gaps[gaps.length - 1], arcs: live };
})()`;

async function main() {
  assert(existsSync(BIN), `no binary at ${BIN}, run cargo build -p arkgate-cli or set ARKGATE_BIN`);
  dir = mkdtempSync(join(tmpdir(), "livemap-"));
  const [adminPort, proxyPort, metricsPort, appPort, decoyPort, debugPort, barePort, bareMetrics] = [await freePort(), await freePort(), await freePort(), await freePort(), await freePort(), await freePort(), await freePort(), await freePort()];
  const password = randomBytes(12).toString("hex");
  const at = (name) => join(dir, name);
  for (const name of ["files", "store", "state"]) mkdirSync(at(name));
  const servers = [await upstream(appPort, "app"), await upstream(decoyPort, "decoy")];
  const demo = (...args) => spawnSync("python3", ["-I", DEMO, ...args], { encoding: "utf8" });
  assert(demo("geo", at("country.mmdb")).status === 0, "the demo database was not written");
  writeFileSync(at("files/policy.kdl"), `schema-version 1

trust {
    ingress "demo" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Demo-Client"
    }
}

route "local" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    rule "deny" {
        when { path exact="/deny" }
        action "block" status=403 reason="LOCAL_DENY"
    }
    rule "watch" mode="shadow" {
        when { path exact="/watch" }
        action "block" status=403 reason="LOCAL_SHADOW"
    }
    rule "respond" {
        when { path exact="/reply" }
        action "respond" status=429 body="slow" reason="LOCAL_REPLY"
    }
    rule "divert" {
        when { path exact="/trap" }
        action "divert" to="decoy" strip-credentials=#true reason="LOCAL_DIVERT"
    }
}

test "a normal request passes" {
    request method="GET" path="/ok"
    expect "allow"
}
`);
  writeFileSync(at("admin.kdl"), `state "admin"\nstore "store"\nfiles "files"\ninitial "files/policy.kdl"\nbind "127.0.0.1:${adminPort}"\nproxy name="proxy" metrics="127.0.0.1:${metricsPort}"\nproxy name="bare" metrics="127.0.0.1:${bareMetrics}"\nproxy-place name="proxy" latitude="1.29" longitude="103.85" label="Singapore"\nupstream-network "127.0.0.0/8"\n`);
  writeFileSync(at("proxy.kdl"), `managed store="store" key="admin/signing.pub"\nstate "state"\nmetrics "127.0.0.1:${metricsPort}"\nthreads 1\nlistener bind="127.0.0.1:${proxyPort}" mode="waf" fixed="app"\nupstream name="app" address="127.0.0.1:${appPort}"\nupstream name="decoy" address="127.0.0.1:${decoyPort}" honeypot=#true\nupstream_network "127.0.0.0/8"\ngeo country="country.mmdb" max_age=31536000\naddress-list name="feed" path="feed.txt" report=#true\n`);
  // The networks that the demo gives to RU and CN, as a list that reports.
  writeFileSync(at("feed.txt"), "# two noisy sources\n198.51.100.128/27\n198.51.100.160/27\n");
  writeFileSync(at("bare.kdl"), `managed store="store" key="admin/signing.pub"\nstate "state-bare"\nmetrics "127.0.0.1:${bareMetrics}"\nthreads 1\nlistener bind="127.0.0.1:${barePort}" mode="waf" fixed="app"\nupstream name="app" address="127.0.0.1:${appPort}"\nupstream name="decoy" address="127.0.0.1:${decoyPort}" honeypot=#true\nupstream_network "127.0.0.0/8"\n`);
  const set = spawnSync(BIN, ["account", "admin.kdl", "set", "viewer", "--role", "viewer"], { input: `${password}\n`, cwd: dir, encoding: "utf8" });
  assert(set.status === 0, `the account was not made: ${set.stderr}`);
  start(BIN, ["serve", "--role", "admin", "admin.kdl"], { name: "admin" });
  await waitFor("the key of the admin role", () => existsSync(at("admin/signing.pub")), 30_000);
  await waitFor("the admin role", () => new Promise((resolve) => { const socket = new Socket(); socket.once("error", () => resolve(false)); socket.connect(adminPort, "127.0.0.1", () => (socket.destroy(), resolve(true))); }));
  start(BIN, ["serve", "proxy.kdl"], { name: "proxy" });
  await waitFor("the proxy", () => fetch(`http://127.0.0.1:${proxyPort}/`).then(() => true, () => false), 40_000);
  start(BIN, ["serve", "bare.kdl"], { name: "bare" });
  await waitFor("the proxy without a lookup", () => fetch(`http://127.0.0.1:${barePort}/`).then(() => true, () => false), 40_000);
  const traffic = start("python3", ["-I", DEMO, "drive", "--port", String(proxyPort), "--seconds", "900", "--rate", "40"], { name: "traffic" });

  const page = await Page.launch(findChrome(), at("chrome"), debugPort, [1280, 800]);
  const base = `https://127.0.0.1:${adminPort}`;
  // ONLY=new runs the steps of the second pass and the set-up that they need.
  const only = process.env.ONLY;
  const step = async (name, work, tag = "old") => {
    if (only && tag !== "new" && tag !== "setup") return;
    if (process.env.STEP && tag === "new" && !name.includes(process.env.STEP)) return;
    const before = page.errors.length;
    try {
      await work();
    } catch (error) {
      for (let n = 0; n < 2; n += 1) {
        console.error(`stats: ${await page.js(`JSON.stringify(document.querySelector('.lm-canvas')?.stats)`).catch(() => "none")}`);
        await sleep(600);
      }
      console.error(`debug: ${await page.js(`JSON.stringify([document.querySelectorAll('.lm-canvas').length, [...document.querySelectorAll("button[aria-label^='Turn the globe']")].map((b) => b.getAttribute('aria-pressed')), sessionStorage.getItem('arkgate:livemap')])`).catch(() => "none")}`);
      if (page.errors.length > before) console.error(`console errors: ${page.errors.slice(before).join("; ")}`);
      throw error;
    }
    assert(page.errors.length === before, `console errors in "${name}": ${page.errors.slice(before).join("; ")}`);
    console.log(`ok  ${name}`);
  };

  // A new address draws the page again a moment later, and until then the page of before is still there and may
  // look like the new one. So what is on the page is marked, and the new page is there when the mark is gone.
  const DRAWN = `!document.querySelector("main > [data-before]") && !document.querySelector("main[aria-busy]")`;
  const MARK = `document.querySelector("main")?.firstElementChild?.setAttribute("data-before", "")`;
  const move = async (hash, ready = "true") => {
    await page.js(`(() => { const to = ${JSON.stringify(hash)}; if (location.hash !== to) ${MARK}; location.hash = to; return true; })()`);
    await page.waitFor(`the page of ${hash} drawn`, `${DRAWN} && (${ready})`, 40_000);
  };
  // A reload keeps the document of before for a moment too: a mark on the window goes with that document.
  const reload = async (ready) => {
    await page.js(`window.beforeReload = true; location.reload()`).catch(() => {});
    await page.waitFor("the page after a reload", `!window.beforeReload && !!document.querySelector("main") && ${DRAWN} && (${ready})`, 40_000);
  };

  await page.size(1280, 800);
  await page.send("Page.navigate", { url: `${base}/` });
  await page.waitFor("the sign-in form", "!!document.getElementById('password')");
  await page.js(`(() => { const set = (id, v) => { const e = document.getElementById(id); e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); }; set("name", "viewer"); set("password", ${JSON.stringify(password)}); document.getElementById("password").form.requestSubmit(); })()`);
  await page.waitFor("the shell", "!!document.querySelector('aside.side-bar')");

  await step("the live map is the first view and the data comes from the server", async () => {
    await move("#/map", "!!document.querySelector('.lm-canvas')");
    assert(await page.js(`document.querySelector("[aria-label='Map view'] button[aria-pressed=true]").textContent`) === "Live", "Live is not the first view");
    await page.waitFor("countries", "document.querySelectorAll('.lm-rank li button[data-code]').length >= 5", 60_000);
    const label = await page.js(`document.querySelector('.lm-canvas').getAttribute('aria-label')`);
    assert(/^Live map\. [\d,]+ requests? in the last minute, [\d,]+ stopped, from \d+ countr/.test(label), `the picture has no text alternative: ${label}`);
    const lookup = await page.js(`!!document.querySelector('.lm-veil:not([hidden])')`);
    assert(!lookup, "the page says that there is no lookup");
  }, "setup");

  await step("a first paint follows the data within 150 ms", async () => {
    // The list of the countries can be there before the picture has drawn once on a slow machine.
    await page.waitFor("the first frame", `(() => { const s = ${stats}; return !!(s && s.dataAt && s.firstAt) })()`);
    const found = await page.js(`(() => { const s = ${stats}; return { data: s.dataAt, first: s.firstAt } })()`);
    assert(found.data && found.first, "no timing");
    speed(found.first - found.data < 150, `the first frame came ${Math.round(found.first - found.data)} ms after the data`);
  });

  await step("a country is selected from the list, the lists follow, and Events opens with the filter", async () => {
    const code = await page.js(`document.querySelector('.lm-rank li button[data-code]').dataset.code`);
    await page.js(`document.querySelector('.lm-rank li button[data-code="${code}"]').click(); true`);
    await page.waitFor("the pressed row", `document.querySelector('.lm-rank li button[data-code="${code}"]').getAttribute('aria-pressed') === 'true'`);
    assert(await page.js(`document.querySelector('.lm-reasons h2').textContent.startsWith('Reasons from')`), "the reasons did not follow");
    assert(await page.js(`[...document.querySelectorAll('.lm-feed .cc')].every((n) => n.textContent === ${JSON.stringify(code)})`), "the newest list shows other countries");
    await page.js(`${MARK}; document.querySelector('.lm-rank li button[data-code="${code}"]').closest('li').querySelector('button[aria-label^="Open the events"]').click(); true`);
    await page.waitFor("Events", `location.hash.startsWith('#/events') && decodeURIComponent(location.hash).includes(${JSON.stringify(code)}) && ${DRAWN}`);
    await move("#/map", "!!document.querySelector('.lm-canvas')");
  });

  await step("an address list that reports is counted, narrows the page to its addresses, and opens Events with the filter", async () => {
    const row = `document.querySelector('.lm-lists li button[aria-label="Show only requests from addresses on the list feed"]')`;
    const codes = `[...document.querySelectorAll('.lm-rank li button[data-code]')].map((one) => one.dataset.code)`;
    await page.waitFor("the list in its panel", `!!${row} && /stopped/.test(${row}.innerText)`, 40_000);
    assert(await page.js(`${row}.getAttribute('aria-pressed') === 'false' && ${codes}.some((code) => code !== 'RU' && code !== 'CN')`), "the page starts narrowed, or shows no other country");
    await page.js(`${row}.click(); true`);
    await page.waitFor("the pressed list", `${row}?.getAttribute('aria-pressed') === 'true'`);
    await page.waitFor("only the countries of the list", `${codes}.length > 0 && ${codes}.every((code) => code === 'RU' || code === 'CN') && [...document.querySelectorAll('.lm-feed .cc')].every((one) => one.textContent === 'RU' || one.textContent === 'CN')`, 40_000);
    // A country that is opened from the narrowed page keeps the list in its filter.
    await page.js(`${MARK}; ${row}.closest('li').querySelector('button[aria-label="Open the events from addresses on the list feed"]').click(); true`);
    await page.waitFor("Events of the list", `location.hash.startsWith('#/events') && decodeURIComponent(location.hash).includes('list') && decodeURIComponent(location.hash).includes('feed') && ${DRAWN}`);
    await page.waitFor("the filter of Events", `document.querySelector("main").innerText.includes("Address list")`);
    // The choice is not kept: the lists of the proxies change.
    await move("#/map", "!!document.querySelector('.lm-canvas')");
    await page.waitFor("the list again, not pressed", `${row}?.getAttribute('aria-pressed') === 'false'`, 40_000);
    await page.waitFor("every country again", `${codes}.some((code) => code !== 'RU' && code !== 'CN')`, 40_000);
    await page.js(`${row}.click(); true`);
    await page.waitFor("the pressed list", `${row}?.getAttribute('aria-pressed') === 'true'`);
    await page.js(`${row}.click(); true`);
    await page.waitFor("the list let go", `${row}?.getAttribute('aria-pressed') === 'false'`);
  });

  await step("the hover card shows the numbers of a dot", async () => {
    await page.waitFor("countries", "document.querySelectorAll('.lm-rank li button[data-code]').length >= 5", 30_000);
    const code = await page.js(`document.querySelector('.lm-rank li button[data-code]').dataset.code`);
    await waitFor("the card of a dot", async () => {
      const spot = await page.js(`(() => { const at = ${stage}.where(${JSON.stringify(code)}); const box = document.querySelector('.lm-canvas').getBoundingClientRect(); return at?.seen ? { x: box.left + at.x, y: box.top + at.y, size: ${stage}.size, box: [box.left, box.top] } : null; })()`);
      if (!spot) return false;
      await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: spot.x - 3, y: spot.y, button: "none" });
      await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: spot.x, y: spot.y, button: "none" });
      await sleep(150);
      return page.js(`!document.querySelector('.lm-card').hidden && document.querySelector('.lm-card').textContent.includes(${JSON.stringify(code)})`);
    }, 15_000);
    await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 5, y: 5, button: "none" });
  });

  await step("the projection is kept and the flat map draws", async () => {
    await page.js(`[...document.querySelectorAll("[aria-label=Projection] button")].find((b) => b.textContent === "Flat").click(); true`);
    await reload("!!document.querySelector('.lm-canvas') && !!document.querySelector('[aria-label=Projection] button[aria-pressed=true]')");
    assert(await page.js(`document.querySelector("[aria-label=Projection] button[aria-pressed=true]").textContent`) === "Flat", "the projection was not kept");
    const drawn = await page.waitFor("pixels", `(() => { const c = document.querySelector('.lm-canvas'); const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let n = 0; for (let i = 3; i < d.length; i += 4) if (d[i]) n += 1; return n > 500; })()`);
    assert(drawn, "the flat map is empty");
  });

  await step("a long window draws no moving arcs, pause stops the polls, the table lists the same", async () => {
    await page.js(`[...document.querySelectorAll("[aria-label=Window] button")].find((b) => b.textContent === "1 hour").click(); true`);
    await page.waitFor("the arcs of the live view to end and none to come", `${stats}.arcs === 0`, 25_000);
    await sleep(6000);
    assert((await page.js(`${stats}.arcs`)) === 0, "a long window draws moving arcs");
    await page.js(`[...document.querySelectorAll("[aria-label=Window] button")].find((b) => b.textContent === "Live").click(); true`);
    await page.js(`document.querySelector("button[aria-label='Pause the live view']").click(); true`);
    assert(await page.js(`!!document.querySelector("button[aria-label='Resume the live view']")`), "no resume button");
    await sleep(1500);
    page.requests.length = 0;
    await sleep(5000);
    assert(page.requests.filter((url) => url.endsWith("/map/live")).length === 0, "the page polls while paused");
    await page.js(`document.querySelector("button[aria-label='Resume the live view']").click(); true`);
    await page.js(`document.querySelector("button[aria-label='Show the table instead of the map']").click(); true`);
    await page.waitFor("the table", "document.querySelectorAll('.lm-table table tbody tr').length >= 5 && !document.querySelector('.lm-table').hidden");
    await page.js(`document.querySelector("button[aria-label='Show the map']").click(); true`);
  });

  await step("the wall view fills the screen, keeps the numbers, the list and the legend inside, and leaves with Escape", async () => {
    await page.js(`document.querySelector("button[aria-label='Full screen for a wall display']").click(); true`);
    await page.waitFor("the wall", `document.documentElement.classList.contains('lm-wall') && getComputedStyle(document.querySelector('.side-bar')).display === 'none'`);
    assert(await page.js(`getComputedStyle(document.querySelector('.lm-tiles')).display !== 'none' && getComputedStyle(document.querySelector('.lm-latest')).display !== 'none'`), "the numbers or the list are hidden");
    const rects = await page.js(`(() => { const r = (q) => { const b = document.querySelector(q).getBoundingClientRect(); return [b.left, b.top, b.right, b.bottom].map(Math.round); }; return { stage: r('.lm-stage'), legend: r('.lm-legend'), list: r('.lm-latest'), tiles: r('.lm-tiles'), view: [innerWidth, innerHeight] }; })()`);
    assert(rects.stage[0] === 0 && rects.stage[1] === 0 && rects.stage[2] === rects.view[0] && rects.stage[3] === rects.view[1], `the stage does not fill the screen: ${JSON.stringify(rects)}`);
    assert(rects.legend[1] >= rects.stage[1] && rects.legend[3] <= rects.stage[3] && rects.legend[2] <= rects.stage[2], "the legend is outside the stage");
    assert(rects.list[2] <= rects.stage[2] && rects.tiles[2] <= rects.list[0], "the numbers and the list overlap or leave the screen");
    assert(await page.js(`${stage}.box().x1 <= ${stage}.size[0] - 430 + 1`), "the globe lies under the list");
    await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await page.waitFor("the wall to end", `!document.documentElement.classList.contains('lm-wall')`);
  });

  await step("the picture is kept for the keyboard: arrows turn the globe", async () => {
    await page.js(`[...document.querySelectorAll("[aria-label=Projection] button")].find((b) => b.textContent === "Globe").click(); true`);
    const before = await page.js(`${stats}.frames`);
    await page.js(`document.querySelector('.lm-canvas').focus(); true`);
    await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
    await page.waitFor("a frame", `${stats}.frames > ${before}`);
  });


  await step("the first look sweeps the land in once, and not again when the page is left and reopened", async () => {
    await reload(`!!document.querySelector('.lm-canvas')?.stage && ${stats}.frames > 0`);
    const ms = await page.waitFor("the sweep", `${stats}.revealMs`, 5000);
    assert(ms > 100, `the sweep took ${ms} ms`);
    // The end of the sweep is the frame that follows it, so a machine that draws eight frames a second ends it late.
    speed(ms < 700, `the sweep took ${ms} ms`);
    await move("#/events");
    await move("#/map?mode=live", `!!document.querySelector('.lm-canvas')?.stage && ${stats}.frames > 0`);
    await sleep(1500);
    assert((await page.js(`${stats}.revealMs`)) === undefined, "the sweep runs again");
  }, "new");

  await step("a number counts to its new value and does not jump", async () => {
    // The frames and the clock are given by the test, so that a machine that draws late measures the same thing.
    const seen = await page.js(`(async () => {
      const m = await import("/livemap.js");
      const n = document.createElement("b");
      const frames = window.requestAnimationFrame;
      let next = null;
      let clock = 1000;
      window.requestAnimationFrame = (run) => { next = run; return 1; };
      performance.now = () => clock;
      try {
        m.count(n, 0, String);
        m.count(n, 100, String);
        const frame = (at) => { const run = next; next = null; clock = at; run(at); return Number(n.textContent); };
        const start = n.textContent;
        const middle = frame(1150);
        const end = frame(1300);
        return { start, middle, end, more: next !== null };
      } finally {
        window.requestAnimationFrame = frames;
        delete performance.now;
      }
    })()`);
    assert(seen.start === "0" && seen.middle > 0 && seen.middle < 100 && seen.end === 100 && !seen.more, `the number jumped: ${JSON.stringify(seen)}`);
  }, "new");

  await step("a reason has the colour of its decision", async () => {
    await page.waitFor("the reasons", "document.querySelectorAll('.lm-reasons li[data-mark]').length >= 3", 30_000);
    const found = await page.js(`(() => { const out = {}; for (const li of document.querySelectorAll('.lm-reasons li[data-mark]')) out[li.querySelector('.mono').textContent] = [li.dataset.mark, getComputedStyle(li.querySelector('.bar')).backgroundColor]; return out; })()`);
    assert(found.LOCAL_DENY?.[0] === "block" && found.LOCAL_REPLY?.[0] === "respond" && found.LOCAL_DIVERT?.[0] === "divert", `the reasons carry no decision: ${JSON.stringify(found)}`);
    const colours = new Set(Object.values(found).map(([, colour]) => colour));
    assert(colours.size >= 3, `the bars have ${colours.size} colours`);
  }, "new");

  for (const [width, height] of [[1280, 800], [390, 844]]) {
    await step(`arcs stay inside the stage and the flat land fits it at ${width} px`, async () => {
      await page.size(width, height);
      for (const shape of ["Globe", "Flat"]) {
        await page.js(`[...document.querySelectorAll("[aria-label=Projection] button")].find((b) => b.textContent === ${JSON.stringify(shape)}).click(); true`);
        await sleep(800);
        const found = await page.js(`(async () => {
          const stage = ${stage};
          const codes = ["ID","SG","US","BR","DE","FR","GB","IN","JP","AU","ZA","NG","RU","CN","KR","TR","MX","CA","EG","AR","NL","SE","VN","UA"];
          stage.launch(codes.flatMap((code) => ["block", "allow", "divert"].map((decision) => ({ code, proxy: "proxy", decision, count: 5 }))));
          const [w, h] = stage.size;
          const paths = stage.sample();
          let out = 0;
          let drawn = 0;
          for (const path of paths) for (const [x, y, v] of path) if (v) { drawn += 1; if (x < 0 || x > w || y < 0 || y > h) out += 1; }
          return { w, h, out, drawn, paths: paths.length, box: stage.box() };
        })()`);
        assert(await page.js(`document.documentElement.scrollWidth <= innerWidth`), `the page scrolls sideways at ${width} px: ${await page.js(`[...document.querySelectorAll('main *')].filter((n) => n.getBoundingClientRect().right > innerWidth + 1).slice(0, 4).map((n) => n.tagName + '.' + n.className + ':' + Math.round(n.getBoundingClientRect().right)).join(' ')`)}`);
        assert(found.paths >= 40 && found.drawn > 1000, `too few arcs to judge: ${JSON.stringify(found)}`);
        assert(found.out === 0, `${found.out} points of arcs lie outside the stage (${shape}, ${width} px)`);
        if (shape === "Flat") {
          const { box, w, h } = found;
          assert(box.x0 >= 0 && box.x1 <= w && box.y0 >= 0 && box.y1 <= h, `the land leaves the stage: ${JSON.stringify(found)}`);
          assert(box.x1 - box.x0 >= w * 0.85, `the land does not fill the width: ${JSON.stringify(found)}`);
          assert(Math.abs((box.x0 + box.x1) / 2 - w / 2) < 6, "the land is not centred");
          assert(box.y0 > 0 && h - box.y1 < h * 0.3 && box.y0 < h * 0.3, `the land is not set in the stage: ${JSON.stringify(found)}`);
        }
      }
    }, "new");
  }
  await page.size(1280, 800);

  await step("the globe turns while requests arrive, stops under the pointer and after the traffic", async () => {
    await page.js(`[...document.querySelectorAll("[aria-label=Projection] button")].find((b) => b.textContent === "Globe").click(); true`);
    const button = "document.querySelector(\"button[aria-label='Turn the globe slowly while requests arrive']\")";
    assert((await page.js(`${button}.getAttribute('aria-pressed')`)) === "false", "the turn is on in the page by default");
    await page.js(`${button}.click(); true`);
    assert((await page.js(`${button}.getAttribute('aria-pressed')`)) === "true", "the turn did not switch on");
    await page.waitFor("the turn", `${stats}.turning === true`, 15_000);
    const box = await page.js(`(() => { const b = document.querySelector('.lm-canvas').getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; })()`);
    await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: box[0], y: box[1], button: "none" });
    await page.waitFor("the turn to stop under the pointer", `${stats}.turning === false`, 3000);
    await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 4, y: 4, button: "none" });
    await page.waitFor("the turn to go on", `${stats}.turning === true`, 8000);
    await page.js(`${button}.click(); true`);
    await page.waitFor("the turn to stop when it is switched off", `${stats}.turning === false`, 3000);
    await page.js(`${button}.click(); true`);
    await page.waitFor("the turn to come back", `${stats}.turning === true`, 8000);
  }, "new");

  if (process.env.SHOTS) {
    await step("screenshots", async () => {
      mkdirSync(process.env.SHOTS, { recursive: true });
      const take = async (name, width, height, scheme, shape, wall) => {
        await page.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
        await page.size(width, height);
        await page.js(`[...document.querySelectorAll("[aria-label=Projection] button")].find((b) => b.textContent === ${JSON.stringify(shape)}).click(); true`);
        if (wall) {
          await page.js(`document.querySelector("button[aria-label='Full screen for a wall display']").click(); true`);
        }
        await sleep(2600);
        const total = wall ? height : await page.js(`document.documentElement.scrollHeight`);
        const answer = await page.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width, height: total, scale: 1 } });
        writeFileSync(join(process.env.SHOTS, `${name}.png`), Buffer.from(answer.data, "base64"));
        if (wall) await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      };
      await take("globe-dark-1280", 1280, 800, "dark", "Globe");
      await take("globe-light-1280", 1280, 800, "light", "Globe");
      await take("flat-dark-1280", 1280, 800, "dark", "Flat");
      await take("flat-light-1280", 1280, 800, "light", "Flat");
      await take("globe-dark-390", 390, 844, "dark", "Globe");
      await take("flat-light-390", 390, 844, "light", "Flat");
      await take("wall-dark-1920", 1920, 1080, "dark", "Globe", true);
      await sleep(600);
      await page.send("Emulation.setEmulatedMedia", { features: [] });
      await page.size(1280, 800);
    }, "new");
  }

  // The traffic stops, a long window keeps its numbers, and nothing moves: no frame loop.
  await step("no frame is drawn while nothing moves", async () => {
    traffic.kill("SIGTERM");
    await page.js(`[...document.querySelectorAll("[aria-label=Window] button")].find((b) => b.textContent === "24 hours").click(); true`);
    // The slow turn is on and still ends with the traffic.
    await page.waitFor("the turn to end", `${stats}.turning === false`, 20_000);
    // The turn goes on a little past the last round of requests, then the loop stops.
    let before = -1;
    await waitFor("the frame loop to stop", async () => {
      const now = await page.js(`${stats}.frames`);
      const same = now === before;
      before = now;
      await sleep(1500);
      return same;
    }, 30_000);
    const a = await page.js(`${stats}.frames`);
    await sleep(4000);
    const b = await page.js(`${stats}.frames`);
    assert(b === a, `${b - a} frames were drawn in 4 seconds of rest`);
  });

  const report = {};
  for (const [width, height] of [[1280, 800], [2560, 1440]]) {
    await step(`80 arcs at ${width} by ${height}`, async () => {
      await page.size(width, height);
      await page.js(`[...document.querySelectorAll("[aria-label=Window] button")].find((b) => b.textContent === "Live").click(); true`);
      await page.js(`[...document.querySelectorAll("[aria-label=Projection] button")].find((b) => b.textContent === "Globe").click(); true`);
      await sleep(1500);
      const found = await page.js(arcsFor(8));
      found.drawMs = await page.js(`${stats}.cost`);
      report[`${width}x${height}`] = found;
      assert(found.arcs >= 60, `only ${found.arcs} arcs at once`);
      speed(found.fps >= 55, `${found.fps} frames a second at ${width} by ${height}`);
      await page.shot(at(`livemap-${width}.png`), width, height);
    });
  }
  await page.size(1280, 800);

  await step(`the heap does not grow in ${MEM_SECONDS} seconds of synthetic traffic`, async () => {
    const heap = async () => {
      await page.send("HeapProfiler.collectGarbage");
      const metrics = await page.send("Performance.getMetrics");
      return metrics.metrics.find((m) => m.name === "JSHeapUsedSize").value;
    };
    await page.send("Performance.enable");
    await page.js(arcsFor(5));
    const first = await heap();
    const samples = [first];
    const rounds = Math.max(2, Math.round(MEM_SECONDS / 10));
    for (let n = 0; n < rounds; n += 1) {
      await page.js(arcsFor(10));
      samples.push(await heap());
    }
    const growth = samples[samples.length - 1] - first;
    report.heapMB = samples.map((v) => Math.round(v / 1e4) / 100);
    assert(growth < 3e6, `the heap grew by ${Math.round(growth / 1e3)} kB: ${samples.join(", ")}`);
  });

  await step("when nothing comes in, the map says that it is still", async () => {
    await page.js(`[...document.querySelectorAll("[aria-label=Window] button")].find((b) => b.textContent === "Live").click(); true`);
    await page.waitFor("the note that nothing came", `!document.querySelector('.lm-veil').hidden && document.querySelector('.lm-veil').textContent.includes('The map is still')`, 120_000);
  });

  await step("a proxy without a country lookup makes the page say how to add one", async () => {
    for (let n = 0; n < 40; n += 1) await fetch(`http://127.0.0.1:${barePort}/deny`, { headers: { "X-Demo-Client": "198.51.100.7" } }).then((r) => r.arrayBuffer());
    await page.waitFor("the note on the lookup", `!document.querySelector('.lm-veil').hidden && document.querySelector('.lm-veil').textContent.includes('Every source is Unknown') && document.querySelector('.lm-veil').textContent.includes('geo country=')`, 60_000);
    assert(await page.js(`document.body.textContent.includes('198.51.100.7') === false`), "an address is on the page");
  });

  await step("reduced motion draws no moving heads and lets arcs go quickly", async () => {
    await page.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    await reload("!!document.querySelector('.lm-canvas') && !!document.querySelector('.lm-canvas').stage");
    await page.js(`${stage}.launch([{ code: "ID", proxy: "proxy", decision: "block", count: 5 }, { code: "US", proxy: "proxy", decision: "allow", count: 5 }]); true`);
    assert((await page.js(`${stats}.arcs`)) === 2, "the arcs are not there");
    await page.js(`${stage}.spin(true); ${stage}.pulse(true); true`);
    await sleep(2500);
    assert((await page.js(`${stats}.turning`)) === false, "the globe turns under reduced motion");
    await page.waitFor("the arcs to go", `${stats}.arcs === 0`, 6000);
    await page.send("Emulation.setEmulatedMedia", { features: [] });
  });

  console.log(JSON.stringify(report));
  await page.shot(at("livemap-final.png"), 1280, 800);
  console.log(`screens in ${dir}`);
  page.child.kill("SIGTERM");
  for (const server of servers) server.close();
}

try {
  await main();
  stopAll();
  if (!process.env.KEEP) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  process.exit(0);
} catch (error) {
  console.error(error.stack ?? error);
  stopAll();
  console.error(`kept ${dir}`);
  process.exit(1);
}
