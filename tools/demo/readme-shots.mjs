#!/usr/bin/env node
// Takes the screenshots of the README from the dev profile of Docker Compose.
//
//   docker compose --profile dev up -d --build     (in deploy/compose)
//   python3 testkit/test.py                        (requests for the pages)
//   node tools/demo/readme-shots.mjs [docs/assets]
//
// It signs in as the account admin of the dev profile, whose password it
// reads from the log of the service accounts and never prints, and opens
// each page in a headless Chrome. While the map is drawn it runs the demo
// traffic of tools/demo/live-map-demo.py. Everything in the pictures is
// synthetic: the requests of the test kit and documentation addresses.
//
// No package from npm. Needs Node 22 or later, Python 3 and a Chrome.
// CHROME_BIN names the Chrome, ARKGATE_UI the address of the web UI and
// ARKGATE_PORT the port of the proxy, if they are not the usual ones.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(process.argv[2] ?? join(here, "../../docs/assets"));
const base = process.env.ARKGATE_UI ?? "https://localhost";
const port = process.env.ARKGATE_PORT ?? "18080";
const chrome = process.env.CHROME_BIN ?? ["/usr/bin/chromium", "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find(existsSync);
if (!chrome) throw new Error("no Chrome found, set CHROME_BIN");
if (!/^https:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(base)) throw new Error("ARKGATE_UI is an address of this machine, such as https://localhost");

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
async function until(what, check, limit = 30_000) {
  for (const end = Date.now() + limit; Date.now() < end; await sleep(150)) {
    const found = await check();
    if (found) return found;
  }
  throw new Error(`waited too long for ${what}`);
}

const shown = execFileSync("docker", ["compose", "-p", "arkgate-dev", "logs", "--no-log-prefix", "accounts"], { encoding: "utf8" });
const password = shown.split("\n").map((line) => line.trim().split(/\s+/)).find((parts) => parts.length === 2 && parts[0] === "admin")?.[1];
if (!password) throw new Error("the log of the service accounts has no account admin. Is the dev profile running?");

const profile = mkdtempSync(join(tmpdir(), "arkgate-shots-"));
// The certificate of the dev profile is self-signed. The check above keeps the address on this machine.
const browser = spawn(chrome, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--ignore-certificate-errors", "--no-first-run", "--disable-extensions", "--disable-sync", "--password-store=basic", "about:blank"], { stdio: "ignore" });
let demo = null;
try {
  const portFile = join(profile, "DevToolsActivePort");
  const debug = await until("Chrome", () => existsSync(portFile) && readFileSync(portFile, "utf8").split("\n")[0]);
  const target = await until("a page of Chrome", async () => (await (await fetch(`http://127.0.0.1:${debug}/json`)).json()).find((one) => one.type === "page"));
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((done, fail) => (ws.addEventListener("open", done), ws.addEventListener("error", fail)));
  const calls = new Map();
  let next = 0;
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    const call = calls.get(message.id);
    if (!call) return;
    calls.delete(message.id);
    message.error ? call.fail(new Error(message.error.message)) : call.done(message.result);
  });
  const send = (method, params = {}) => new Promise((done, fail) => (calls.set((next += 1), { done, fail }), ws.send(JSON.stringify({ id: next, method, params }))));
  const js = async (expression) => {
    const result = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
    return result.result.value;
  };
  const open = async (hash, ready, settle = 1200) => {
    await js(`location.hash = ${JSON.stringify(hash)}, true`);
    await until(`the page ${hash}`, () => js(ready));
    await sleep(settle);
  };
  const shot = async (name) => {
    const { data } = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(out, name), Buffer.from(data, "base64"));
    console.log(`wrote ${join(out, name)}`);
  };

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1.5, mobile: false });
  await send("Page.navigate", { url: `${base}/` });
  await until("the sign-in form", () => js(`!!document.querySelector(".sign-in form")`));
  const fill = (selector, value) => js(`(() => { const node = document.querySelector(${JSON.stringify(selector)}); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(node, ${JSON.stringify(value)}); node.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`);
  await fill("#name", "admin");
  await fill("#password", password);
  await js(`document.querySelector("form").requestSubmit(), true`);
  await until("the page after the sign-in", () => js(`!!document.querySelector('a[href="#/overview"]')`));

  const heading = (text) => `document.querySelector("main h1")?.innerText.includes(${JSON.stringify(text)})`;
  await open("#/overview", `${heading("Overview")} && !!document.querySelector("main canvas, main svg")`, 2500);
  await shot("web-ui.png");

  // Before a page sets a filter, which the next page would keep.
  await open("#/statistics", heading("Analytics"), 3000);
  await shot("web-ui-analytics.png");

  // One blocked request with its details open.
  await open(`#/events?f=${encodeURIComponent('["decision","is","block"]')}`, `document.querySelectorAll("main tr.event-row").length > 0`);
  await js(`document.querySelector("main tr.event-row button, main tr.event-row")?.click(), true`);
  await sleep(800);
  await shot("web-ui-events.png");

  await open("#/rules", `${heading("Rules")} && document.querySelectorAll("main li, main tr").length > 3`);
  await shot("web-ui-rules.png");

  await open("#/flows/checkout", `document.querySelectorAll(".flow-card").length >= 4`, 2000);
  await shot("web-ui-flow.png");

  // The clients that the cases of the test kit got held. A hold ends after
  // a while, so run the kit shortly before.
  await open("#/scores", heading("Client scores"), 2500);
  await shot("web-ui-scores.png");

  // The map moves only while requests come in.
  demo = spawn("python3", [join(here, "live-map-demo.py"), "drive", "--port", port, "--seconds", "45", "--rate", "30"], { stdio: "ignore" });
  await open("#/map", `!!document.querySelector(".lm-canvas")`, 20_000);
  await shot("web-ui-map.png");
  ws.close();
} finally {
  demo?.kill();
  browser.kill("SIGKILL");
  await sleep(300);
  rmSync(profile, { recursive: true, force: true });
}
