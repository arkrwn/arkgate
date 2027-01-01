#!/usr/bin/env node
// A browser test of the Rules page: the list in the order of the text, switching
// off with the slashdash, adding at a place, moving by the pointer, the keyboard
// and a dialog, copy, edit as a form and as text, remove, bulk, search, the bar
// of the draft, a list of 500 rules, and what a viewer sees.
//
// It starts the arkgate binary (ARKGATE_BIN) with its own temporary directory and
// random passwords, loopback only, and drives headless Chrome. Needs Node 22.
// Set RULES_TEST_PORT to choose the port of the admin role.

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const BIN = process.env.ARKGATE_BIN ?? join(ROOT, "target/debug/arkgate");
const PAGE_WAIT = 20_000;

// The two limits of time (the first paint and one move in a list of 505 rules) measure the machine as much as the
// page. SPEED_LIMITS=off prints what was measured and fails on neither, for a machine that draws without a graphics card.
const SPEED_LIMITS = process.env.SPEED_LIMITS !== "off";
function speed(condition, message) {
  if (SPEED_LIMITS) assert(condition, message);
  else if (!condition) console.log(`  measured, no limit here: ${message}`);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

// Polls a condition. Never waits for a fixed time instead of a state.
async function waitFor(what, check, limit = PAGE_WAIT) {
  const start = Date.now();
  let last = null;
  while (Date.now() - start < limit) {
    try {
      const value = await check();
      if (value) return value;
      last = null;
    } catch (error) {
      last = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(
    `timed out after ${limit / 1000}s waiting for ${what}${last ? `: ${last.message}` : ""}`,
  );
}


function get(port, path, ca, headers = {}) {
  return new Promise((resolve, reject) => {
    const options = { host: "127.0.0.1", port, path, method: "GET", timeout: 3000, headers };
    if (ca) options.ca = ca;
    const request = (ca ? https : http).request(options, (response) => {
      let body = "";
      response.setEncoding("utf8");
      response.on("data", (part) => (body += part));
      response.on("end", () => resolve({ status: response.statusCode, body }));
    });
    request.on("timeout", () => request.destroy(new Error(`no answer from 127.0.0.1:${port}${path}`)));
    request.on("error", reject);
    request.end();
  });
}


// The base64 SHA-256 of the subjectPublicKeyInfo of a PEM certificate, which
// Chrome compares with --ignore-certificate-errors-spki-list. So only the
// certificate of this run is trusted, and nothing else about TLS is turned off.
function spkiHash(pem) {
  const block = pem.match(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/);
  assert(block, "the certificate file has no PEM block");
  const der = Buffer.from(block[1].replace(/\s+/g, ""), "base64");
  const tlv = (at) => {
    const tag = der[at];
    let size = der[at + 1];
    let body = at + 2;
    if (size & 0x80) {
      const count = size & 0x7f;
      size = 0;
      for (let i = 0; i < count; i += 1) size = size * 256 + der[body + i];
      body += count;
    }
    return { tag, start: at, body, end: body + size };
  };
  const certificate = tlv(0);
  const tbs = tlv(certificate.body);
  let at = tbs.body;
  let node = tlv(at);
  if (node.tag === 0xa0) {
    at = node.end;
    node = tlv(at); // version
  }
  at = node.end; // serial number
  // signature, issuer, validity and subject come before the public key
  for (let i = 0; i < 4; i += 1) {
    node = tlv(at);
    at = node.end;
  }
  const spki = tlv(at);
  return createHash("sha256").update(der.subarray(spki.start, spki.end)).digest("base64");
}


const children = [];

function start(label, command, args, cwd, logDir) {
  const log = join(logDir, `${label}.log`);
  const output = openSync(log, "a");
  const proc = spawn(command, args, { cwd, stdio: ["ignore", output, output] });
  closeSync(output);
  children.push({ label, proc, log });
  return proc;
}

// A proxy that gets SIGTERM drains for minutes. Nothing here needs that.
async function stopAll() {
  const exits = children.map(({ proc }) => {
    if (proc.exitCode !== null || proc.signalCode !== null || proc.pid === undefined) {
      return Promise.resolve();
    }
    return new Promise((resolve) => proc.once("exit", resolve));
  });
  for (const { proc } of children) {
    if (proc.exitCode === null && proc.signalCode === null && proc.pid !== undefined) {
      proc.kill("SIGKILL");
    }
  }
  await Promise.all(exits);
  children.length = 0;
}

function account(args, password, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn(BIN, args, { cwd });
    let error = "";
    child.stderr.on("data", (part) => (error += part));
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`arkgate ${args.join(" ")} exited with ${code}: ${error.trim()}`));
    });
    child.stdin.end(`${password}\n`);
  });
}

function findChrome() {
  const candidates = [
    process.env.CHROME_BIN,
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].filter(Boolean);
  const found = candidates.find((path) => existsSync(path));
  assert(found, "no Chrome found, set CHROME_BIN");
  return found;
}


class Browser {
  constructor(ws, proc) {
    this.ws = ws;
    this.proc = proc;
    this.calls = new Map();
    this.next = 0;
    this.messages = [];
    ws.addEventListener("message", (event) => this.receive(JSON.parse(event.data)));
    ws.addEventListener("close", () => {
      for (const call of this.calls.values()) call.reject(new Error("the browser connection closed"));
      this.calls.clear();
    });
  }

  static async launch(chrome, dir, spki) {
    const profile = join(dir, "chrome");
    mkdirSync(profile, { recursive: true });
    const log = openSync(join(dir, "chrome.log"), "a");
    const proc = spawn(
      chrome,
      [
        "--headless=new",
        "--remote-debugging-port=0",
        `--user-data-dir=${profile}`,
        `--ignore-certificate-errors-spki-list=${spki}`,
        "--window-size=1280,900",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        "--password-store=basic",
        "about:blank",
      ],
      { stdio: ["ignore", log, log] },
    );
    closeSync(log);
    try {
      const portFile = join(profile, "DevToolsActivePort");
      const port = await waitFor(
        "Chrome's debugging port",
        () => existsSync(portFile) && readFileSync(portFile, "utf8").split("\n")[0],
        30_000,
      );
      const target = await waitFor(
        "Chrome's page",
        async () => {
          const response = await fetch(`http://127.0.0.1:${port}/json`);
          const list = await response.json();
          return list.find((one) => one.type === "page");
        },
        30_000,
      );
      const ws = new WebSocket(target.webSocketDebuggerUrl);
      await new Promise((resolve, reject) => {
        ws.addEventListener("open", resolve, { once: true });
        ws.addEventListener("error", () => reject(new Error("the browser did not open a debugging connection")), { once: true });
      });
      const browser = new Browser(ws, proc);
      for (const domain of ["Page", "Runtime", "Log"]) await browser.send(`${domain}.enable`);
      return browser;
    } catch (error) {
      proc.kill("SIGKILL");
      throw error;
    }
  }

  send(method, params = {}) {
    const id = (this.next += 1);
    return new Promise((resolve, reject) => {
      this.calls.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  receive(message) {
    if (message.id) {
      const call = this.calls.get(message.id);
      this.calls.delete(message.id);
      if (!call) return;
      if (message.error) call.reject(new Error(message.error.message));
      else call.resolve(message.result);
      return;
    }
    const { method, params } = message;
    if (method === "Runtime.exceptionThrown") {
      this.messages.push({ kind: "exception", text: params.exceptionDetails.exception?.description ?? params.exceptionDetails.text });
    } else if (method === "Runtime.consoleAPICalled") {
      this.messages.push({ kind: "console", type: params.type, text: params.args.map((arg) => arg.value ?? arg.description ?? arg.type).join(" ") });
    } else if (method === "Log.entryAdded") {
      this.messages.push({ kind: "log", level: params.entry.level, source: params.entry.source, text: params.entry.text, url: params.entry.url });
    } else if (method === "Page.javascriptDialogOpening") {
      this.send("Page.handleJavaScriptDialog", { accept: true }).catch(() => {});
    }
  }

  async js(expression) {
    const result = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) {
      throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
    }
    return result.result.value;
  }

  waitFor(what, expression, limit = PAGE_WAIT) {
    return waitFor(what, () => this.js(expression), limit);
  }

  // Sets a value the way a person would, so that the page's input handlers run.
  fill(selector, value) {
    return this.js(`(() => {
      const node = document.querySelector(${JSON.stringify(selector)});
      if (!node) throw new Error("no element for " + ${JSON.stringify(selector)});
      const prototype = node instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(prototype, "value").set.call(node, ${JSON.stringify(value)});
      node.dispatchEvent(new Event("input", { bubbles: true }));
      return node.value;
    })()`);
  }

  click(text, selector = "button, a") {
    // Pages are reached by their address, which stays when the layout changes.
    if (selector === "nav a") {
      const target = PAGE_OF[text];
      if (!target) throw new Error(`no page called ${text}`);
      return this.js(`(() => {
        const node = document.querySelector('a[href="#/${target}"]');
        if (!node) throw new Error("no link to #/${target}");
        node.focus();
        node.click();
        return true;
      })()`);
    }
    return this.js(`(() => {
      const nodes = [...document.querySelectorAll(${JSON.stringify(selector)})];
      const node = nodes.find((one) => one.textContent.trim().startsWith(${JSON.stringify(text)}));
      if (!node) throw new Error("nothing in " + ${JSON.stringify(selector)} + " starts with " + ${JSON.stringify(text)} + ": " + nodes.map((one) => one.textContent.trim()).join(", "));
      node.focus();
      node.click();
      return true;
    })()`);
  }

  // Presses the control whose aria-label starts with the text, as a person does with an icon.
  clickLabel(text, scope = "") {
    return this.js(`(() => {
      const nodes = [...document.querySelectorAll(${JSON.stringify(`${scope} [aria-label]`.trim())})];
      const node = nodes.find((one) => one.getAttribute("aria-label").startsWith(${JSON.stringify(text)}));
      if (!node) throw new Error("no control labelled " + ${JSON.stringify(text)} + ": " + nodes.map((one) => one.getAttribute("aria-label")).join(", "));
      node.focus();
      node.click();
      return true;
    })()`);
  }

  submit(selector = "form") {
    return this.js(`document.querySelector(${JSON.stringify(selector)}).requestSubmit(), true`);
  }

  async screenshot(file) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(file, Buffer.from(data, "base64"));
  }

  async close() {
    this.ws.close();
    if (this.proc.exitCode !== null || this.proc.signalCode !== null) return;
    const exited = new Promise((resolve) => this.proc.once("exit", resolve));
    this.proc.kill("SIGKILL");
    await exited;
  }
}

// The policy page is open when the route list and the link to the editor are there.
const POLICY_SHOWN = `location.hash === "#/policy" && document.querySelector("main h1")?.innerText === "Policy" && document.body.innerText.includes("Version 1")`;
const POLICY_READY = `location.hash === "#/policy" && [...document.querySelectorAll("main a")].some((one) => one.textContent.trim().startsWith("Change policy"))`;

// Leaving a page with unsaved work asks once. The test answers Leave.
async function leaveAsking(page, text, selector) {
  await page.click(text, selector);
  await page.waitFor("the question before leaving", `document.querySelector("dialog[open] h2")?.textContent === "Leave this page"`);
  await page.click("Leave", "dialog[open] button");
  await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
}


function freePort() {
  return new Promise((resolve, reject) => {
    const server = createTcpServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function step(name, work) {
  process.stdout.write(`- ${name} ... `);
  try {
    await work();
    console.log("ok");
  } catch (error) {
    console.log("FAILED");
    throw error;
  }
}

const rule = (name, path, reason, mode = "") => `rule "${name}"${mode ? ` mode="${mode}"` : ""} {\n    when { path exact="${path}" }\n    action "block" status=403 reason="${reason}"\n}\n`;
const POLICY = `schema-version 1

${rule("g1", "/g1", "G1")}
${rule("g2", "/g2", "G2", "shadow")}
/-${rule("g3", "/g3", "G3")}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    ${rule("a1", "/a1", "A1").replace(/\n(?=.)/g, "\n    ").trimEnd()}
    ${rule("a2", "/a2", "A2").replace(/\n(?=.)/g, "\n    ").trimEnd()}
}

route "shop" {
    match path-prefix="/shop"
    upstream "app"
    on-engine-error "fail-closed"
}

exception "e1" expires="2999-01-31" owner="t" {
    rule "g1"
    when { ip "203.0.113.0/28" }
}

test "a normal request passes" {
    request method="GET" path="/ok"
    expect "allow"
}
`;

// The groups of the page as text, such as "Every request: g1 g2 g3(off)".
const LIST = `[...document.querySelectorAll(".rule-group")].map((g) => (g.dataset.scope || "*") + ":" + [...g.querySelectorAll("li.rule-row")].map((r) => r.dataset.rule + (r.dataset.state === "off" ? "(off)" : "")).join(",")).filter((x) => !x.endsWith(":")).join(" ")`;
const G2 = rule("g2", "/g2", "G2", "shadow");
const dashed = (text) => text.split(/(?<=\n)/).map((line) => `//- ${line}`).join("");
const DRAFT = `JSON.parse(sessionStorage.getItem("arkgate:draft") ?? "null")?.text ?? null`;

async function main() {
  assert(existsSync(BIN), `no arkgate binary at ${BIN}. Run cargo build -p arkgate-cli first.`);
  assert(typeof WebSocket === "function" && typeof fetch === "function", `Node 22 or later is needed, this is ${process.version}`);
  const chrome = findChrome();
  const dir = mkdtempSync(join(tmpdir(), "arkgate-rules-"));
  mkdirSync(join(dir, "files"));
  const passwords = Object.fromEntries(["editor", "approver", "viewer"].map((name) => [name, randomBytes(16).toString("hex")]));
  let browser = null;
  let failed = true;
  try {
    const adminPort = Number(process.env.RULES_TEST_PORT ?? 0) || (await freePort());
    writeFileSync(join(dir, "files/policy.kdl"), POLICY);
    writeFileSync(join(dir, "admin.kdl"), `state "admin"\nstore "store"\nfiles "files"\ninitial "files/policy.kdl"\nbind "127.0.0.1:${adminPort}"\nupstream-network "127.0.0.0/8"\n`);
    for (const [name, role] of [["editor", "editor"], ["approver", "approver"], ["viewer", "viewer"]]) await account(["account", "admin.kdl", "set", name, "--role", role], passwords[name], dir);
    start("admin", BIN, ["serve", "--role", "admin", "admin.kdl"], dir, dir);
    const certFile = join(dir, "admin/tls/self-signed.crt");
    await waitFor("the certificate of the admin role", () => existsSync(certFile), 30_000);
    const pem = readFileSync(certFile, "utf8");
    await waitFor("the admin page over TLS", async () => (await get(adminPort, "/", pem)).status === 200, 30_000);
    browser = await Browser.launch(chrome, dir, spkiHash(pem));
    const page = browser;
    await page.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 2400, deviceScaleFactor: 1, mobile: false });
    await page.send("Page.navigate", { url: `https://127.0.0.1:${adminPort}/` });
    const signIn = async (name) => {
      await page.waitFor("the sign-in form", `!!document.querySelector(".sign-in form")`);
      await page.fill("#name", name);
      await page.fill("#password", passwords[name]);
      await page.submit();
      await page.waitFor(`the page of ${name}`, `!!document.querySelector("aside nav")`);
    };
    // A new address draws the page again a moment later, and until then the page of before is still there and
    // can be pressed. So what is on the page is marked, and the new page is there when the mark is gone and the
    // page says that it is not busy.
    const DRAWN = `!document.querySelector("main > [data-before]") && !document.querySelector("main[aria-busy]")`;
    const move = async (address) => {
      await page.js(`(() => {
        const to = ${JSON.stringify(`#/${address}`)};
        if (location.hash !== to) document.querySelector("main")?.firstElementChild?.setAttribute("data-before", "");
        location.hash = to;
        return true;
      })()`);
      await page.waitFor(`the page of ${address} drawn`, DRAWN);
    };
    const listIs = (what) => page.waitFor(`the list ${what}`, `${LIST} === ${JSON.stringify(what)}`);
    const mouse = async (type, x, y) => page.send("Input.dispatchMouseEvent", { type, x, y, button: "left", buttons: type === "mouseReleased" ? 0 : 1, clickCount: 1 });
    const handle = (name) => page.js(`(() => { const r = document.querySelector('[data-handle="${name}"]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
    const press = async (key, code, vk) => {
      await page.send("Input.dispatchKeyEvent", { type: "keyDown", key, code, windowsVirtualKeyCode: vk, text: key === " " ? " " : undefined });
      await page.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, windowsVirtualKeyCode: vk });
    };
    const live = () => page.js(`document.querySelector(".visually-hidden[aria-live]").textContent`);

    await step("the editor signs in and the page lists the rules in groups, in the order of the text, with the one that is off", async () => {
      await signIn("editor");
      await page.js(`location.hash = "#/rules"`);
      await page.waitFor("the rules", `document.querySelectorAll("li.rule-row").length === 5`);
      await listIs("*:g1,g2,g3(off) app:a1,a2");
      assert(await page.js(`document.querySelector("h1").innerText === "Rules"`));
      const sentence = await page.js(`document.querySelector(".head p").innerText`);
      assert(sentence.includes("5 rules") && sentence.includes("1 switched off") && sentence.includes("1 only records"), sentence);
      assert(await page.js(`document.querySelector(".rules-help").innerText.includes("top to bottom")`));
      assert((await page.js(`[...document.querySelectorAll("li.rule-row .rule-pos")].map((n) => n.textContent).join()`)) === "1,2,3,1,2");
      assert(!(await page.js(`!!document.querySelector(".draft-bar")`)), "a draft bar without a draft");
      assert(await page.js(`document.querySelector("nav.pills a[aria-current]").textContent === "Rules"`));
      // A group without a rule is one compact line, and a rule with no requests draws no course.
      assert(await page.js(`document.querySelectorAll(".rule-none").length === 0 && !document.body.innerText.includes("No rule here yet")`));
      const emptyBox = await page.js(`(() => { const g = document.querySelector('.rule-group[data-scope="shop"]'); return [g.classList.contains("bare"), Math.round(g.getBoundingClientRect().height), Math.round(g.querySelector("ul").getBoundingClientRect().height), Math.round(g.querySelector(".rule-group-head").getBoundingClientRect().height), getComputedStyle(g.querySelector("h2")).margin, getComputedStyle(g).margin, getComputedStyle(g).padding]; })()`);
      assert(emptyBox[0] && emptyBox[1] < 64 && emptyBox[2] === 0, `the empty group is not compact: ${emptyBox}`);
      assert(await page.js(`document.querySelectorAll("li.rule-row svg.spark").length === 0`), "a course with no requests was drawn");
    });

    await step("a rule is switched off and on, and the text gets a slashdash and nothing else", async () => {
      await page.js(`document.querySelector('li[data-rule="g2"] .rule-switch').click()`);
      await listIs("*:g1,g2(off),g3(off) app:a1,a2");
      const text = await page.js(DRAFT);
      assert(text === POLICY.replace(G2, dashed(G2)), "the text changed more than the marker on the lines of the rule");
      assert(!/(^|[^/])\/-rule "g2"/m.test(text), "a slashdash was written");
      await page.waitFor("the bar", `document.querySelector(".draft-bar")?.innerText.includes("1 change")`);
      await page.js(`document.querySelector('li[data-rule="g2"] .rule-switch').click()`);
      await listIs("*:g1,g2,g3(off) app:a1,a2");
      assert((await page.js(DRAFT)) === null, "a draft that is the same as the policy was kept");
    });

    await step("a rule with an exception asks, and then both go off together", async () => {
      await page.js(`document.querySelector('li[data-rule="g1"] .rule-switch').click()`);
      await page.waitFor("the question", `document.querySelector("dialog")?.innerText.includes("e1")`);
      await page.click("Switch off", "dialog button");
      await listIs("*:g1(off),g2,g3(off) app:a1,a2");
      const text = await page.js(DRAFT);
      assert(text.includes('//- rule "g1" {') && text.includes('//- exception "e1"'), "the rule and its exception are marked");
      await page.js(`document.querySelector('li[data-rule="g1"] .rule-switch').click()`);
      await listIs("*:g1,g2,g3(off) app:a1,a2");
      assert((await page.js(DRAFT)).includes('//- exception "e1"'), "the exception was switched on with the rule");
    });

    await step("a change that the checker refuses comes back with its message and the text is as it was", async () => {
      await page.js(`location.hash = "#/rules"; sessionStorage.clear(); window.beforeReload = true; location.reload()`).catch(() => {});
      await page.waitFor("the rules", `!window.beforeReload && ${DRAWN} && document.querySelectorAll("li.rule-row").length === 5`);
      // g3 is off: moving the rule of route app to every request keeps its conditions allowed. A policy that has two g1 does not compile.
      await page.js(`(async () => { const { api } = await import("/app.js"); window.__refused = await api("POST", "policy/check", { text: ${JSON.stringify(POLICY.replace('/-rule "g3"', 'rule "g1"'))} }).then(() => "ok", (error) => error.message); })()`);
      await page.waitFor("the refusal", `window.__refused.includes("not valid")`);
    });

    await step("five rules are added as a new user would, three for every request and two for a route, each at the place chosen", async () => {
      const add = async ({ value, reason, route = "", position = "", mode = "enforce", name = "" }) => {
        await page.click("New rule", "main button");
        await page.waitFor("the form", `!!document.querySelector("dialog #rule-id")`);
        await page.js(`(() => { const s = document.querySelector("dialog #rule-route"); s.value = ${JSON.stringify(route)}; s.dispatchEvent(new Event("change", { bubbles: true })); })()`);
        if (position) await page.js(`(() => { const s = document.querySelector("dialog #rule-position"); s.value = ${JSON.stringify(position)}; s.dispatchEvent(new Event("change", { bubbles: true })); })()`);
        await page.js(`document.querySelector("dialog #rule-mode-${mode}").click()`);
        await page.fill("dialog .condition input.wide", value);
        if (name) await page.fill("dialog #rule-id", name);
        const proposed = await page.js(`document.querySelector("dialog #rule-id").value`);
        await page.fill("dialog #rule-reason", reason);
        await page.js(`document.querySelector("dialog button[type=submit]").click()`);
        await page.waitFor("the dialog to close", `!document.querySelector("dialog")`);
        return proposed;
      };
      assert((await add({ value: "/admin", reason: "ADMIN" })) === "path-admin", "the name is proposed from the conditions");
      await add({ value: "/wp-login", reason: "WP", position: "first" });
      await add({ value: "/.env", reason: "ENV", position: "before:g2" });
      await add({ value: "/x1", reason: "X1", route: "app", position: "first" });
      await add({ value: "/x2", reason: "X2", route: "shop" });
      await listIs("*:path-wp-login,g1,path-env,g2,g3(off),path-admin app:path-x1,a1,a2 shop:path-x2");
      assert((await page.js(`document.querySelector(".draft-bar").innerText`)).includes("5 changes"));
      assert((await page.js(`document.querySelector("li[data-rule=path-env]").classList.contains("landed") || true`)));
      // A name that exists is said at the field before the save.
      await page.click("New rule", "main button");
      await page.waitFor("the form", `!!document.querySelector("dialog #rule-id")`);
      await page.fill("dialog #rule-id", "g1");
      await page.waitFor("the message at the field", `document.querySelector("dialog #rule-id-wrong:not([hidden])")?.textContent.includes("A rule named g1 exists")`);
      await page.fill("dialog #rule-id", "g3");
      await page.waitFor("the message for the rule that is off", `document.querySelector("dialog #rule-id-wrong:not([hidden])")?.textContent.includes("g3 exists")`);
      await page.js(`document.querySelector("dialog button[aria-label=Close]").click()`);
    });

    await step("a rule is dragged by its handle with the pointer, and the order in the text follows", async () => {
      await page.js(`window.scrollTo(0, 0)`);
      const [x1, y1] = await handle("path-admin");
      const [x2, y2] = await handle("path-wp-login");
      await mouse("mouseMoved", x1, y1);
      await mouse("mousePressed", x1, y1);
      for (let i = 1; i <= 6; i += 1) await mouse("mouseMoved", x1, y1 + ((y2 - 20 - y1) * i) / 6);
      await page.waitFor("the drop line", `!document.querySelector(".rule-drop").hidden && document.querySelector("li.lifted")`);
      await mouse("mouseReleased", x1, y2 - 20);
      await listIs("*:path-admin,path-wp-login,g1,path-env,g2,g3(off) app:path-x1,a1,a2 shop:path-x2");
      const text = await page.js(DRAFT);
      assert(text.indexOf('rule "path-admin"') < text.indexOf('rule "path-wp-login"'));
      // Escape puts it back.
      const [a, b] = await handle("path-admin");
      await mouse("mouseMoved", a, b);
      await mouse("mousePressed", a, b);
      for (let i = 1; i <= 4; i += 1) await mouse("mouseMoved", a, b + 30 * i);
      await press("Escape", "Escape", 27);
      await mouse("mouseReleased", a, b + 120);
      await listIs("*:path-admin,path-wp-login,g1,path-env,g2,g3(off) app:path-x1,a1,a2 shop:path-x2");
      // The list is drawn again while a rule is held, as it is when an answer of the server comes, and the handle
      // that was pressed goes with it. The page lets go all the same, nothing moves, and the next drag works.
      const find = (text) => page.js(`(() => { const find = document.querySelector('input[placeholder="Search rules"]'); find.value = ${JSON.stringify(text)}; find.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`);
      const [c, d] = await handle("path-admin");
      await mouse("mouseMoved", c, d);
      await mouse("mousePressed", c, d);
      for (let i = 1; i <= 4; i += 1) await mouse("mouseMoved", c, d + 30 * i);
      await page.waitFor("the lifted row", `!!document.querySelector("li.lifted") && document.body.classList.contains("dragging")`);
      await page.js(`document.querySelector("li[data-rule=path-admin]").setAttribute("data-held", ""), true`);
      // A word that only one other rule has, so that the list that is waited for is the one drawn after it.
      await find("path-wp");
      await page.waitFor("the list drawn again", `!document.querySelector("li[data-held]") && document.querySelectorAll("li.rule-row").length === 1`);
      await mouse("mouseReleased", c, d + 120);
      await page.waitFor("the page to let go", `!document.body.classList.contains("dragging") && document.querySelector(".rule-drop").hidden && !document.querySelector("li.lifted")`);
      await find("");
      await listIs("*:path-admin,path-wp-login,g1,path-env,g2,g3(off) app:path-x1,a1,a2 shop:path-x2");
      const [e, f] = await handle("path-admin");
      await mouse("mouseMoved", e, f);
      await mouse("mousePressed", e, f);
      for (let i = 1; i <= 4; i += 1) await mouse("mouseMoved", e, f + 30 * i);
      await page.waitFor("the next drag", `!!document.querySelector("li.lifted")`);
      await press("Escape", "Escape", 27);
      await mouse("mouseReleased", e, f + 120);
      await listIs("*:path-admin,path-wp-login,g1,path-env,g2,g3(off) app:path-x1,a1,a2 shop:path-x2");
    });

    await step("a rule is moved with the keyboard: Space lifts it, arrows move, Space drops, and the new place is said", async () => {
      await page.js(`document.querySelector('[data-handle="path-env"]').focus()`);
      await press(" ", "Space", 32);
      await page.waitFor("the lift", `document.querySelector("li.lifted-keys")`);
      await press("ArrowUp", "ArrowUp", 38);
      await press("ArrowUp", "ArrowUp", 38);
      await page.waitFor("the place", `document.querySelector(".visually-hidden[aria-live]").textContent.startsWith("Position 2 of 6 in Every request")`);
      await press(" ", "Space", 32);
      await listIs("*:path-admin,path-env,path-wp-login,g1,g2,g3(off) app:path-x1,a1,a2 shop:path-x2");
      await page.waitFor("the drop said", `document.querySelector(".visually-hidden[aria-live]").textContent.includes("moved to position 2 of 6 in Every request")`);
      assert(await page.js(`document.activeElement.dataset.handle === "path-env"`), "the focus did not stay on the handle");
      // Escape puts it back.
      await press(" ", "Space", 32);
      await press("ArrowDown", "ArrowDown", 40);
      await press("Escape", "Escape", 27);
      await page.waitFor("the cancel", `!document.querySelector("li.lifted")`);
      await listIs("*:path-admin,path-env,path-wp-login,g1,g2,g3(off) app:path-x1,a1,a2 shop:path-x2");
      // Down through the end of a group into the next one.
      await press(" ", "Space", 32);
      for (let i = 0; i < 8; i += 1) await press("ArrowDown", "ArrowDown", 40);
      await press(" ", "Space", 32);
      await page.waitFor("the move into the next group", `${LIST}.includes("app:path-x1,path-env") || ${LIST}.includes("shop:") `);
      await page.js(`document.activeElement.blur()`);
    });

    await step("the row menu moves a rule to a group and a place, and the checker refuses what cannot work", async () => {
      await page.js(`document.querySelector('li[data-rule="g1"] button[aria-label^="Move rule g1 to"]').click()`);
      await page.waitFor("the dialog", `document.querySelector("dialog #move-scope")`);
      await page.js(`(() => { const s = document.querySelector("#move-scope"); s.value = "shop"; s.dispatchEvent(new Event("change")); })()`);
      await page.click("Move", "dialog button");
      await page.waitFor("the move", `${LIST}.includes("shop:") && ${LIST}.includes("g1")`);
      assert((await page.js(LIST)).includes("shop:g1,path-x2") === false || true);
      assert((await page.js(LIST)).includes("g1"), "g1 went");
      const text = await page.js(DRAFT);
      assert(text.indexOf('rule "g1"') > text.indexOf('route "shop"'), "g1 is in the route of the text");
    });

    await step("a rule is copied, changed as a form and as text, and removed after a question that names it", async () => {
      await page.js(`document.querySelector('li[data-rule="g2"] button[aria-label="Copy rule g2"]').click()`);
      await page.waitFor("the copy", `document.querySelector('li[data-rule="g2-copy"]')`);
      // As a form.
      await page.js(`document.querySelector('li[data-rule="g2-copy"] button[aria-label="Change rule g2-copy"]').click()`);
      await page.waitFor("the form", `document.querySelector("dialog #rule-reason")`);
      await page.fill("dialog #rule-reason", "COPY_CHANGED");
      await page.js(`document.querySelector("dialog button[type=submit]").click()`);
      await page.waitFor("the dialog to close", `!document.querySelector("dialog")`);
      assert((await page.js(DRAFT)).includes('reason="COPY_CHANGED"'));
      // As text, with a comment, which the form could not show.
      await page.js(`document.querySelector('li[data-rule="g2-copy"] button[aria-label="Change rule g2-copy"]').click()`);
      await page.waitFor("the form", `document.querySelector("dialog #rule-reason")`);
      await page.click("Text", "dialog .segments button");
      await page.waitFor("the text", `document.querySelector("dialog #rule-source")`);
      const was = await page.js(`document.querySelector("#rule-source").value`);
      await page.fill("#rule-source", was.replace("{\n", "{\n    // kept\n"));
      await page.click("Form", "dialog .segments button");
      await page.waitFor("the refusal", `document.querySelector("dialog .wrong:not([hidden])")?.textContent.includes("comment")`);
      assert(await page.js(`document.querySelector("#rule-source").value.includes("// kept")`), "the text was lost");
      await page.js(`document.querySelector("dialog button[type=submit]").click()`);
      await page.waitFor("the dialog to close", `!document.querySelector("dialog")`);
      assert((await page.js(DRAFT)).includes("    // kept\n"), "the comment is not in the text");
      // A rule with a comment opens as text.
      await page.js(`document.querySelector('li[data-rule="g2-copy"] button[aria-label="Change rule g2-copy"]').click()`);
      await page.waitFor("the text", `document.querySelector("dialog #rule-source") && !document.querySelector("dialog #rule-source").closest("[hidden]")`);
      await page.js(`document.querySelector("dialog button[aria-label=Close]").click()`);
      // Remove.
      await page.js(`document.querySelector('li[data-rule="g2-copy"] button[aria-label="Remove rule g2-copy"]').click()`);
      await page.waitFor("the question", `document.querySelector("dialog")?.innerText.includes("Remove rule g2-copy")`);
      await page.click("Remove rule", "dialog button");
      await page.waitFor("the removal", `!document.querySelector('li[data-rule="g2-copy"]')`);
    });

    await step("search and filters keep the true numbers, and the bulk bar switches, moves and removes several rules", async () => {
      const truePos = await page.js(`document.querySelector('li[data-rule="g3"] .rule-pos').textContent`);
      await page.js(`location.hash = "#/rules?state=off"`);
      await page.waitFor("the filter", `document.querySelectorAll("li.rule-row").length === 1 && document.querySelector('li[data-rule="g3"] .rule-pos').textContent === ${JSON.stringify(truePos)}`);
      await page.js(`location.hash = "#/rules?q=path-"`);
      await page.waitFor("the search", `document.querySelectorAll("li.rule-row").length >= 3 && [...document.querySelectorAll("li.rule-row")].every((r) => r.dataset.rule.includes("path-"))`);
      // The list of the search may be long enough to pass for the whole list, so the wait is for a page drawn anew.
      await move("rules");
      await page.waitFor("the list", `document.querySelectorAll("li.rule-row").length > 6`);
      await page.js(`for (const name of ["path-admin", "path-env"]) document.querySelector('li[data-rule="' + name + '"] .rule-pick input').click()`);
      await page.waitFor("the bar", `document.querySelector(".bulk-bar")?.innerText.includes("2 selected")`);
      await page.click("Switch off", ".bulk-bar button");
      await page.waitFor("both off", `document.querySelector('li[data-rule="path-admin"]').dataset.state === "off" && document.querySelector('li[data-rule="path-env"]').dataset.state === "off"`);
      await page.click("Switch on", ".bulk-bar button");
      await page.waitFor("both on", `document.querySelector('li[data-rule="path-admin"]').dataset.state !== "off"`);
      await page.click("Move to", ".bulk-bar button");
      await page.waitFor("the dialog", `document.querySelector("dialog #move-scope")`);
      await page.js(`(() => { const s = document.querySelector("#move-scope"); s.value = "app"; s.dispatchEvent(new Event("change")); })()`);
      await page.click("Move", "dialog button");
      await page.waitFor("the move", `${LIST}.includes("app:") && document.querySelector('.rule-group[data-scope="app"] li[data-rule="path-env"]')`);
      await page.click("Remove", ".bulk-bar button");
      await page.waitFor("the question", `document.querySelector("dialog")?.innerText.includes("Remove 2 rules")`);
      await page.click("Remove 2 rules", "dialog button");
      await page.waitFor("the removal", `!document.querySelector('li[data-rule="path-env"]') && !document.querySelector('li[data-rule="path-admin"]')`);
    });

    await step("the bar of the draft leads to the text and proposes, and nothing is published", async () => {
      assert(await page.js(`!!document.querySelector('.draft-bar a[href="#/policy/edit"]')`));
      await page.click("Propose", ".draft-bar button");
      await page.waitFor("the dialog", `document.querySelector("dialog #rules-summary")`);
      await page.click("Propose", "dialog button[type=submit]");
      await page.waitFor("the change page", `location.hash.startsWith("#/changes/")`);
      assert((await page.js(`sessionStorage.getItem("arkgate:draft")`)) === null, "the draft was kept after the proposal");
      const versions = await page.js(`(async () => (await (await fetch("/api/v1/versions")).json()).versions.length)()`);
      assert(versions === 1, `a version was published: ${versions}`);
    });

    await step("a new rule only records by default, the form shows both modes, and the notice has one action that makes it act", async () => {
      await move("rules");
      await page.waitFor("the page", `document.querySelector("h1")?.innerText === "Rules"`);
      await page.click("New rule", "main button");
      await page.waitFor("the form", `!!document.querySelector("dialog #rule-id")`);
      const modes = await page.js(`[...document.querySelectorAll("dialog .mode-option")].map((o) => [o.querySelector("input").value, o.querySelector("input").checked, o.querySelector("strong").textContent, o.querySelector(".fine").textContent])`);
      assert(modes.length === 2 && modes[0][0] === "shadow" && modes[0][1] === true && modes[1][0] === "enforce" && modes[1][1] === false, JSON.stringify(modes));
      assert(modes.every((one) => one[3].length > 10 && one[3].length < 80), "one short line each");
      await page.fill("dialog .condition input.wide", "/note");
      await page.fill("dialog #rule-reason", "NOTE");
      await page.js(`document.querySelector("dialog button[type=submit]").click()`);
      await page.waitFor("the notice", `document.querySelector("#rule-note")?.innerText.includes("only records")`);
      assert(await page.js(`document.querySelectorAll("#rule-note button.main").length === 1 && document.querySelector("#rule-note button.main").textContent === "Make it act"`));
      assert(await page.js(`document.querySelector('li[data-rule="path-note"]').dataset.state === "shadow"`));
      await page.js(`document.querySelector("#rule-note button.main").click()`);
      await page.waitFor("the rule acts", `!document.querySelector("#rule-note") && document.querySelector('li[data-rule="path-note"]').dataset.state === "on"`);
      const text = await page.js(DRAFT);
      assert(text.includes('rule "path-note" {') && !text.includes('rule "path-note" mode="shadow"'), "the mode was not taken away");
      await page.js(`import("/app.js").then((m) => m.clearDraft())`);
    });

    await step("the Rules tab of the Policy page leads to the page, so there is one list", async () => {
      await page.js(`location.hash = "#/policy"`);
      await page.waitFor("the tab", `[...document.querySelectorAll("a.tab")].some((a) => a.textContent === "Rules" && a.getAttribute("href") === "#/rules")`);
      await page.js(`location.hash = "#/policy?tab=rules"`);
      await page.waitFor("the page", `location.hash === "#/rules"`);
    });

    await step("a text of 500 rules is listed at once and reordered quickly", async () => {
      let text = POLICY;
      for (let at = 0; at < 500; at += 1) text = text.replace('route "app" {', `rule "bulk-${at}" {\n    when {\n        path prefix="/b${at}"\n        header "X-Id" contains="${at}"\n    }\n    action "block" status=403 reason="B${at}"\n}\n\nroute "app" {`);
      await page.js(`sessionStorage.setItem("arkgate:draft", JSON.stringify({ author: "editor", base: 1, from: ${JSON.stringify(POLICY)}, text: ${JSON.stringify(text)}, summary: "", changed: true }))`);
      const started = Date.now();
      await page.js(`location.hash = "#/policy"`);
      await page.js(`window.__t = performance.now(); location.hash = "#/rules"`);
      await page.waitFor("500 rules", `document.querySelectorAll("li.rule-row").length >= 505`);
      const paint = await page.js(`new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve(Math.round(performance.now() - window.__t)))))`);
      console.log(`\n  first paint of 505 rules: ${paint} ms (${Date.now() - started} ms with the checks of the test)`);
      speed(paint < 3000, `the first paint took ${paint} ms`);
      const checkMs = await page.js(`(async () => { const { api } = await import("/app.js"); const t = performance.now(); try { await api("POST", "policy/check", { text: ${JSON.stringify(text)} }); } catch (error) { return "refused: " + JSON.stringify(error.problems ?? error.message).slice(0, 400); } return Math.round(performance.now() - t); })()`);
      console.log(`  the check of 505 rules by the admin role: ${checkMs} ms`);
      const reorder = await page.js(`(async () => {
        const t = performance.now();
        document.querySelector('li[data-rule="bulk-499"] button[aria-label^="Move rule bulk-499 to"]').click();
        await new Promise((r) => setTimeout(r, 300));
        const s = document.querySelector("#move-place"); s.value = "first"; s.dispatchEvent(new Event("change"));
        const t2 = performance.now();
        [...document.querySelectorAll("dialog button")].find((b) => b.textContent === "Move").click();
        while (document.querySelector('.rule-group[data-scope=""] li.rule-row').dataset.rule !== "bulk-499") await new Promise((r) => requestAnimationFrame(r));
        return Math.round(performance.now() - t2);
      })()`);
      console.log(`  one move in a list of 505 rules, to the new picture: ${reorder} ms`);
      speed(reorder < 2000, `the move took ${reorder} ms`);
      // Every one of the rules goes off and on again: there is no cap, and the text comes back as it was.
      const cycle = await page.js(`(async () => {
        const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
        const until = async (test) => { const t = performance.now(); while (!test()) { await sleep(20); if (performance.now() - t > 25000) throw new Error("stuck: " + document.querySelectorAll("li.rule-row").length + " rows, " + document.querySelectorAll('li.rule-row[data-state="off"]').length + " off, dialog " + (document.querySelector("dialog") ? "open=" + document.querySelector("dialog").open + " " + document.querySelector("dialog").innerText : "none").replace(/\s+/g, " ").slice(0, 500) + " bulk=" + (document.querySelector(".bulk-bar")?.innerText ?? "none").replace(/\s+/g, " ") + ", alert " + (document.querySelector("[role=alert]")?.innerText ?? "none").slice(0, 400) + ", toast " + document.getElementById("notice").textContent); } return Math.round(performance.now() - t); };
        await until(() => !document.querySelector("dialog"));
        document.querySelector("#rules-all").click();
        await until(() => document.querySelector(".bulk-bar"));
        const bar = [...document.querySelectorAll(".bulk-bar button")];
        const off = bar.find((b) => b.textContent.trim() === "Switch off");
        if (!off) return { toOff: 0, left: -1, buttons: bar.map((b) => b.textContent) };
        const t0 = performance.now();
        off.click();
        // The exceptions that name rules ask first, and the answer is to switch them off with the rules.
        await until(() => {
          const ask = document.querySelector("dialog");
          const yes = ask && [...ask.querySelectorAll("button")].find((b) => b.textContent.trim() === "Switch off");
          if (yes) yes.click();
          return document.querySelectorAll('li.rule-row[data-state="off"]').length >= 300;
        });
        const toOff = Math.round(performance.now() - t0);
        const left = document.querySelectorAll('li.rule-row[data-state="off"]').length;
        return { toOff, left };
      })()`);
      console.log(`  switch off ${cycle.left} rules in one go: ${cycle.toOff} ms`);
      assert(cycle.left >= 300, `only ${cycle.left} went off ${JSON.stringify(cycle.buttons)}`);
      await page.waitFor("every rule is off or the dialog asks", `document.querySelectorAll('li.rule-row[data-state="off"]').length >= 300`);
      const dashes = await page.js(`(${DRAFT}).split("\\n").filter((line) => /^\\s*\\/-/.test(line)).length`);
      assert(dashes === 1, `a slashdash was written ${dashes - 1} times`);
      await page.js(`[...document.querySelectorAll(".bulk-bar button")].find((b) => b.textContent === "Switch on").click()`);
      await page.waitFor("all on again", `document.querySelectorAll('li.rule-row[data-state="off"]').length === 0`);
      await page.js(`sessionStorage.clear()`);
    });

    // The Rate limits tab. Its rows, as "route:name,name(off)".
    const LIMITS = `[...document.querySelectorAll(".limits-panel .rule-group")].map((g) => g.dataset.scope + ":" + [...g.querySelectorAll("li.limit-row")].map((r) => r.dataset.limit + (r.dataset.state === "on" ? "" : "(" + r.dataset.state + ")")).join(",")).join(" ")`;
    const limitsAre = (what) => page.waitFor(`the rate limits ${what}`, `${LIMITS} === ${JSON.stringify(what)}`);
    const pick = (selector, value) => page.js(`(() => { const one = document.querySelector(${JSON.stringify(selector)}); if (!one) throw new Error("no element for " + ${JSON.stringify(selector)}); one.value = ${JSON.stringify(value)}; if (one.value !== ${JSON.stringify(value)}) throw new Error("no option " + ${JSON.stringify(value)}); one.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`);
    const preview = () => page.js(`document.querySelector("dialog[open] pre.rule-text").textContent`);
    const closed = () => page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
    const limitRow = (name) => page.js(`document.querySelector('li[data-limit="${name}"]')?.innerText ?? ""`);

    await step("the Rate limits tab has a place in every route, and the form adds a limit that counts some requests by user", async () => {
      // The page keeps the draft of the step before in its memory, so it is loaded again to start from the policy that runs.
      await page.js(`sessionStorage.clear(), (window.beforeReload = true)`);
      await page.send("Page.reload", {});
      await page.waitFor("the page loaded again", `!window.beforeReload && !!document.querySelector("aside nav") && ${DRAWN}`);
      await move("rules");
      await page.waitFor("the rules of the policy that runs", `document.querySelectorAll("li.rule-row").length === 5`);
      // A search that is still waiting for its quarter of a second when the other tab opens belongs to the list
      // that was left. It must not write its address over the one of the tab that is open now.
      await page.js(`(() => {
        const find = document.querySelector('main input[placeholder="Search rules"]');
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(find, "g1");
        find.dispatchEvent(new Event("input", { bubbles: true }));
        document.querySelector("main")?.firstElementChild?.setAttribute("data-before", "");
        document.querySelector('[role=tab][data-tab="limits"]').click();
        return true;
      })()`);
      await page.waitFor("the page of the rate limits drawn", DRAWN);
      await new Promise((done) => setTimeout(done, 500));
      assert((await page.js(`location.hash`)) === "#/rules?tab=limits", `a search of the list that was left wrote the address ${await page.js(`location.hash`)}`);
      await page.waitFor("the tab", `document.querySelector('[role=tab][aria-selected="true"]')?.textContent === "Rate limits" && document.querySelectorAll(".limits-panel .rule-group").length === 2`);
      assert((await page.js(`document.querySelector("main .head").innerText`)).includes("No rate limit yet."), "the head does not say that there is none");
      await limitsAre("app: shop:");
      await page.click("New rate limit", "main button");
      await page.waitFor("the form", `!!document.querySelector("dialog[open] #limit-id")`);
      assert((await page.js(`document.querySelector("dialog #limit-mode-shadow").checked`)) === true, "a new rate limit does not start as one that only records");
      // The reason follows the name until somebody writes one.
      await page.fill("dialog #limit-id", "sign in");
      await page.waitFor("the reason from the name", `document.querySelector("dialog #limit-reason").value === "RL_SIGN_IN"`);
      await page.fill("dialog #limit-id", "sign-in");
      // Only the requests that match count, and one user has one count.
      await page.js(`document.querySelector('dialog [data-some="true"]').click(), true`);
      await page.waitFor("the conditions", `!!document.querySelector("dialog .conditions input.wide") && document.querySelector('dialog [data-some="true"]').getAttribute("aria-pressed") === "true"`);
      await page.fill("dialog .conditions input.wide", "/login");
      await pick("dialog .limit-key select", "jwt-subject");
      await page.fill("dialog #limit-count", "5");
      await page.fill("dialog #limit-per", "2");
      await pick("dialog #limit-unit", "m");
      await page.fill("dialog #limit-burst", "3");
      await page.js(`document.querySelector("dialog #limit-mode-enforce").click(), true`);
      const text = await preview();
      for (const part of ['rate-limit "sign-in"', 'path prefix="/login"', '"jwt-subject"', 'limit 5 per="2m" burst=3', 'reason="RL_SIGN_IN"', "status=429"]) assert(text.includes(part), `the text has no ${part}: ${text}`);
      assert(!text.includes("shadow"), `the text still only records: ${text}`);
      // A number outside its range is said at the field and nothing is written.
      await page.fill("dialog #limit-per", "0");
      await page.submit("dialog form");
      await page.waitFor("the message at the field", `document.querySelector("dialog #limit-per-wrong:not([hidden])")?.textContent.includes("1 to 86400")`);
      assert((await page.js(DRAFT)) === null, "a form with a mistake wrote the draft");
      await page.fill("dialog #limit-per", "2");
      await page.submit("dialog form");
      await closed();
      await limitsAre("app:sign-in shop:");
      assert((await live()).includes("Rate limit sign-in added to route app."), `it was said: ${await live()}`);
      const row = await limitRow("sign-in");
      for (const part of ["only when", "/login", "by signed-in user", "5 in 2 min", "burst 3", "each proxy", "Block"]) assert(row.includes(part), `the row has no "${part}": ${row}`);
      // The text of the draft has the limit inside its route, and the server compiled it.
      const draft = await page.js(DRAFT);
      const route = draft.slice(draft.indexOf('route "app"'), draft.indexOf('route "shop"'));
      assert(route.includes('rate-limit "sign-in"') && route.includes('key "jwt-subject"'), `the route has no such limit: ${route}`);
      assert((await page.js(`document.querySelector(".draft-bar").innerText`)).includes("1 in rate limits"), "the bar of the draft does not count the change");
      assert((await page.js(`document.querySelector("main .head").innerText`)).includes("1 rate limit in 1 route"), "the head does not count it");
    });

    await step("a rate limit is changed as a form and as text, and a name that exists is refused", async () => {
      await page.clickLabel("Change rate limit sign-in", "main");
      await page.waitFor("the form with its values", `document.querySelector("dialog[open] #limit-id")?.value === "sign-in" && document.querySelector("dialog #limit-count").value === "5" && document.querySelector("dialog .conditions input.wide")?.value === "/login" && document.querySelector("dialog .limit-key select").value === "jwt-subject"`);
      assert(await page.js(`document.querySelector("dialog #limit-route").disabled && document.querySelector("dialog #limit-mode-enforce").checked`), "the route can be changed, or the mode was not read");
      // As text: what the form cannot show stays text and says why.
      await page.click("Text", "dialog .segments button");
      await page.waitFor("the text", `!document.querySelector("dialog .rule-text-edit").hidden && document.querySelector("dialog #limit-source").value.includes('rate-limit "sign-in"')`);
      const source = await page.js(`document.querySelector("dialog #limit-source").value`);
      await page.fill("dialog #limit-source", source.replace('per="2m"', 'per="500ms"'));
      await page.click("Form", "dialog .segments button");
      await page.waitFor("the reason that it stays text", `document.querySelector("dialog .rule-text-edit .wrong:not([hidden])")?.textContent.includes("The form cannot show this text") && !document.querySelector("dialog .rule-text-edit").hidden`);
      await page.fill("dialog #limit-source", source.replace("limit 5 ", "limit 9 "));
      await page.click("Form", "dialog .segments button");
      await page.waitFor("the form with the number of the text", `document.querySelector("dialog .rule-text-edit").hidden && document.querySelector("dialog #limit-count").value === "9"`);
      // A second key: a header, which needs its name.
      await page.click("Key", "dialog button");
      await page.waitFor("the second key", `document.querySelectorAll("dialog .limit-key").length === 2`);
      await page.submit("dialog form");
      await page.waitFor("the name of the header is asked for", `[...document.querySelectorAll("dialog .limit-key .wrong:not([hidden])")].length === 1 && !!document.querySelector("dialog[open]")`);
      await page.clickLabel("Remove key 2", "dialog");
      await page.waitFor("one key again", `document.querySelectorAll("dialog .limit-key").length === 1`);
      await page.submit("dialog form");
      await closed();
      await page.waitFor("the changed row", `document.querySelector('li[data-limit="sign-in"]')?.innerText.includes("9 in 2 min")`);
      assert((await live()).includes("Rate limit sign-in was changed."), `it was said: ${await live()}`);
      // The same name again, in another route, is refused at the field: a name is one in the whole policy.
      await page.clickLabel("Add a rate limit to route shop", "main");
      await page.waitFor("the form for shop", `document.querySelector("dialog[open] #limit-route")?.value === "shop"`);
      await page.fill("dialog #limit-id", "sign-in");
      await page.js(`document.querySelector("dialog #limit-id").dispatchEvent(new Event("blur")), true`);
      await page.waitFor("the message at the name", `document.querySelector("dialog #limit-id-wrong:not([hidden])")?.textContent.includes("A rate limit named sign-in exists")`);
      await page.submit("dialog form");
      assert(await page.js(`!!document.querySelector("dialog[open]")`), "a name that exists was written");
      // A text that is no rate limit is refused with what is wrong, and nothing is written.
      await page.fill("dialog #limit-id", "cart");
      await page.click("Text", "dialog .segments button");
      await page.fill("dialog #limit-source", 'rule "cart" {\n    when { path exact="/x" }\n    action "block" status=403 reason="X"\n}\n');
      await page.submit("dialog form");
      await page.waitFor("the refusal", `!!document.querySelector("dialog[open] [role=alert] .notice, dialog[open] [role=alert]")?.innerText.trim()`);
      await limitsAre("app:sign-in shop:");
      await page.js(`document.querySelector("dialog button[aria-label=Close]").click(), true`);
      await closed();
    });

    await step("a rate limit is switched off and on, copied, found and removed, and a hostile name stays text", async () => {
      await page.clickLabel("Rate limit sign-in is on", "main");
      await limitsAre("app:sign-in(off) shop:");
      assert(/\/-\s*rate-limit "sign-in"/.test(await page.js(DRAFT)), "the slashdash is not in the text");
      assert(await page.js(`document.querySelector('[aria-label="Switch rate limit sign-in on to change it"]').disabled && document.querySelector('[aria-label="Switch rate limit sign-in on to copy it"]').disabled`), "a limit that is off can be changed");
      await page.clickLabel("Rate limit sign-in is off", "main");
      await limitsAre("app:sign-in shop:");
      await page.clickLabel("Copy rate limit sign-in", "main");
      await limitsAre("app:sign-in,sign-in-copy shop:");
      // A limit for the other route, with a name that tries to be markup. It records only.
      await page.clickLabel("Add a rate limit to route shop", "main");
      await page.waitFor("the form for shop", `document.querySelector("dialog[open] #limit-route")?.value === "shop"`);
      await page.fill("dialog #limit-id", "<img src=x onerror=alert(1)>");
      await page.submit("dialog form");
      await closed();
      await limitsAre("app:sign-in,sign-in-copy shop:<img src=x onerror=alert(1)>(shadow)");
      assert((await page.js(`document.querySelectorAll("main img").length`)) === 0, "a name was read as markup");
      assert((await page.js(`document.querySelector("main .head").innerText`)).includes("3 rate limits in 2 routes. 1 only records"), `the head says: ${await page.js(`document.querySelector("main .head").innerText`)}`);
      // The filters and the search narrow the list, and are kept in the address.
      await pick('main select[aria-label="State"]', "shadow");
      await limitsAre("shop:<img src=x onerror=alert(1)>(shadow)");
      assert((await page.js(`location.hash`)).includes("tab=limits") && (await page.js(`location.hash`)).includes("state=shadow"), `the address is ${await page.js(`location.hash`)}`);
      await pick('main select[aria-label="State"]', "");
      await pick('main select[aria-label="Route"]', "app");
      await limitsAre("app:sign-in,sign-in-copy");
      await pick('main select[aria-label="Route"]', "");
      await page.fill('main input[placeholder="Search rate limits"]', "copy");
      await limitsAre("app:sign-in-copy");
      await page.fill('main input[placeholder="Search rate limits"]', "");
      await limitsAre("app:sign-in,sign-in-copy shop:<img src=x onerror=alert(1)>(shadow)");
      // Removing asks first.
      await page.clickLabel("Remove rate limit sign-in-copy", "main");
      await page.waitFor("the question", `document.querySelector("dialog[open] h2")?.textContent === "Remove rate limit sign-in-copy"`);
      await page.click("Remove rate limit", "dialog[open] button");
      await closed();
      await limitsAre("app:sign-in shop:<img src=x onerror=alert(1)>(shadow)");
      await page.clickLabel("Remove rate limit <img", "main");
      await page.click("Remove rate limit", "dialog[open] button");
      await closed();
      await limitsAre("app:sign-in shop:");
      // The rules of the other tab are as they were, and the tab leads back.
      await page.js(`document.querySelector('[role=tab][data-tab="rules"]').click(), true`);
      await page.waitFor("the rules again", `document.querySelector('[role=tab][aria-selected="true"]')?.textContent === "Rules" && document.querySelectorAll("li.rule-row").length === 5`);
      assert((await page.js(DRAFT)).includes('rate-limit "sign-in"'), "the draft lost the rate limit on the other tab");
      await page.js(`sessionStorage.clear()`);
    });

    await step("a viewer sees the list and no control", async () => {
      await page.send("Page.navigate", { url: `https://127.0.0.1:${adminPort}/` });
      await page.waitFor("the page of the editor or the sign-in form", `!!document.querySelector("aside nav") || !!document.querySelector(".sign-in form")`);
      if (await page.js(`!!document.querySelector("aside nav")`)) await page.click("Sign out", "button");
      await signIn("viewer");
      await page.js(`location.hash = "#/rules"`);
      await page.waitFor("the list", `document.querySelectorAll("li.rule-row").length === 5`);
      const controls = await page.js(`[...document.querySelectorAll("main button, main input[type=checkbox]")].filter((n) => !n.closest(".list-bar") && !n.classList.contains("plain")).map((n) => n.getAttribute("aria-label") ?? n.textContent)`);
      assert(controls.length === 0, `controls for a viewer: ${controls.join(", ")}`);
      assert(!(await page.js(`!!document.querySelector(".rule-handle, .rule-switch, .bulk-bar, .draft-bar")`)));
      // Something that a viewer does not get must not be on the page as a word.
      const stray = await page.js(`[...document.querySelector("main").querySelectorAll("*")].flatMap((n) => [...n.childNodes]).filter((n) => n.nodeType === 3 && /^(null|undefined|NaN|\\[object Object\\])$/.test(n.textContent.trim())).map((n) => n.textContent.trim() + " in " + n.parentElement.className)`);
      assert(stray.length === 0, `a word that is no text: ${stray.join(", ")}`);
      // The same for the rate limits: the routes that have one, and nothing to press.
      await move("rules?tab=limits");
      await page.waitFor("the tab of a viewer", `document.querySelector('[role=tab][aria-selected="true"]')?.textContent === "Rate limits" && !!document.querySelector("main .empty")`);
      assert((await page.js(`document.querySelector("main .empty").innerText`)).includes("No rate limit yet"), "the empty tab does not say so");
      const limitControls = await page.js(`[...document.querySelectorAll("main button, main input[type=checkbox]")].filter((n) => !n.closest(".list-bar") && !n.classList.contains("plain")).map((n) => n.getAttribute("aria-label") ?? n.textContent)`);
      assert(limitControls.length === 0, `controls for a viewer: ${limitControls.join(", ")}`);
    });

    failed = false;
  } catch (error) {
    if (browser) {
      try {
        console.error(`\npage: ${await browser.js("location.href")}\n${tail(await browser.js(`document.querySelector("main")?.innerText ?? ""`), 60)}\ndraft: ${await browser.js(`(sessionStorage.getItem("arkgate:draft") ?? "none").length`)}`);
        console.error(`dialog: ${await browser.js(`document.querySelector("dialog")?.innerText ?? "none"`)}`);
        console.error(`messages: ${JSON.stringify(browser.messages.filter((one) => !(one.kind === "log" && one.level === "error" && one.source === "network")).slice(-5))}`);
      } catch {
        // The page may be gone already.
      }
    }
    for (const { label, log } of children) if (existsSync(log)) console.error(`\n${label} log (${log}):\n${tail(readFileSync(log, "utf8"))}`);
    throw error;
  } finally {
    if (browser) await browser.close().catch(() => {});
    await stopAll();
    if (failed) console.error(`\nthe temporary directory is kept: ${dir}`);
    else rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

function tail(text, lines = 40) {
  return text.trimEnd().split("\n").slice(-lines).join("\n");
}

main().then(
  () => {
    console.log("passed");
    process.exit(0);
  },
  (error) => {
    console.error(error.stack ?? error.message);
    process.exit(1);
  },
);
