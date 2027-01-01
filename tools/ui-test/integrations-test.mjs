#!/usr/bin/env node
// A browser test of the Integrations page, the Audit log filters and export,
// and the wording of Settings. It starts the arkgate binary with its own
// temporary directory, free ports and random passwords: one admin server with
// a declared syslog destination, and a UDP receiver on loopback in this
// process. Needs Node 22 or later and a Chrome. Uses no packages from npm.

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http, { createServer } from "node:http";
import https from "node:https";
import dgram from "node:dgram";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const BIN = process.env.ARKGATE_BIN ?? join(ROOT, "target/debug/arkgate");
const PAGE_WAIT = 20_000;
const ARTIFACTS = process.env.UI_TEST_ARTIFACTS ?? null;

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

// One HTTP request. With `ca` it is HTTPS and only that certificate is trusted.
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

// A POST with a JSON body, for the behavior route.
function post(port, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const options = {
      host: "127.0.0.1",
      port,
      path,
      method: "POST",
      timeout: 3000,
      headers: {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
        ...headers,
      },
    };
    const request = http.request(options, (response) => {
      let answer = "";
      response.setEncoding("utf8");
      response.on("data", (part) => (answer += part));
      response.on("end", () => resolve({ status: response.statusCode, body: answer, headers: response.headers }));
    });
    request.on("timeout", () => request.destroy(new Error(`no answer from 127.0.0.1:${port}${path}`)));
    request.on("error", reject);
    request.end(body);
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

function describe(message) {
  if (message.kind === "log") {
    return `log ${message.level} (${message.source}): ${message.text}${message.url ? ` ${message.url}` : ""}`;
  }
  if (message.kind === "console") return `console.${message.type}: ${message.text}`;
  return `exception: ${message.text}`;
}

// The sign-in page asks for the session before anybody has one, and a wrong
// password is a 401 by design. Chrome logs both as a failed resource load, and
// they are the only errors that the test lets pass.
// The browser logs each refused call. Two are part of the test: the session
// before a sign-in, and the one proposal that the admin role must refuse.
let refusedProposals = 0;
// The flow editor asks the admin role to check a flow that the test broke on
// purpose. `brokenFlows` counts how often it did that, and each is one refusal.
let brokenFlows = 0;
let refusedChecks = 0;
function expected(message) {
  if (message.kind !== "log" || message.level !== "error" || message.source !== "network") return false;
  const url = message.url ?? "";
  if (url.endsWith("/api/v1/session") && message.text.includes("401")) return true;
  // Two refusals are part of the test: a header named Host, and a limit that is too large.
  if (url.endsWith("/api/v1/destinations") && message.text.includes("422")) return ++refusedProposals <= 1;
  if (url.includes("/api/v1/audit?limit=99999") && message.text.includes("422")) return true;
  if (url.endsWith("/api/v1/proposals") && message.text.includes("422")) return ++refusedProposals === 1;
  if (url.endsWith("/api/v1/policy/check") && message.text.includes("422")) return ++refusedChecks <= brokenFlows;
  return false;
}

const PAGE_OF = { Overview: "overview", Events: "events", Analytics: "statistics", "Traffic map": "map", "Client scores": "scores", Domains: "domains", Policy: "policy", "Sequence flows": "flows", Changes: "changes", Members: "members", Groups: "groups", Roles: "roles", Settings: "settings", "Access tokens": "tokens", "Audit log": "audit", API: "reference" };
// The elements that reach past the right edge of the window, for the message of a failure.
const WIDE_NODES = `[...document.querySelectorAll("body *")].filter((one) => one.getBoundingClientRect().right > innerWidth + 1 && !one.closest(".scroll")).slice(0, 5).map((one) => one.tagName + "." + one.className + " " + Math.round(one.getBoundingClientRect().right)).join("; ")`;
const SIGNED_IN = `!!document.querySelector('a[href="#/overview"]')`;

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

async function signIn(page, name, password) {
  await page.waitFor("the sign-in form", `!!document.querySelector(".sign-in form")`);
  await page.fill("#name", name);
  await page.fill("#password", password);
  await page.submit();
  await page.waitFor(`the page of ${name}`, SIGNED_IN);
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

async function main() {
  assert(existsSync(BIN), `no arkgate binary at ${BIN}. Run cargo build -p arkgate-cli first.`);
  assert(typeof WebSocket === "function" && typeof fetch === "function", `Node 22 or later is needed, this is ${process.version}`);
  const chrome = findChrome();
  const dir = mkdtempSync(join(tmpdir(), "arkgate-integrations-"));
  mkdirSync(join(dir, "files"));
  const password = randomBytes(16).toString("hex");
  const secretPath = `S${randomBytes(8).toString("hex")}`;
  const secretValue = `V${randomBytes(8).toString("hex")}`;
  const routingKey = `R${randomBytes(16).toString("hex")}`;
  let browser = null;
  let receiver = null;
  try {
    receiver = dgram.createSocket("udp4");
    const lines = [];
    receiver.on("message", (message) => lines.push(message.toString("utf8")));
    await new Promise((resolve) => receiver.bind(0, "127.0.0.1", resolve));
    const syslogPort = receiver.address().port;
    const adminPort = await freePort();
    writeFileSync(join(dir, "files/policy.kdl"), 'schema-version 1\nroute "app" {\n    match path-prefix="/"\n    upstream "app"\n    on-engine-error "fail-closed"\n}\n');
    writeFileSync(
      join(dir, "admin.kdl"),
      `state "admin"\nstore "store"\nfiles "files"\ninitial "files/policy.kdl"\nbind "127.0.0.1:${adminPort}"\nsyslog name="siem" address="127.0.0.1:${syslogPort}" transport="udp" facility="local0" app="arkgate" form="json"\n`,
    );
    await account(["account", "admin.kdl", "set", "root", "--role", "admin"], password, dir);
    start("admin", BIN, ["serve", "--role", "admin", "admin.kdl"], dir, dir);
    const certFile = join(dir, "admin/tls/self-signed.crt");
    await waitFor("the certificate of the admin server", () => existsSync(certFile), 30_000);
    const pem = readFileSync(certFile, "utf8");
    await waitFor("the admin page over TLS", async () => (await get(adminPort, "/", pem)).status === 200, 30_000);
    browser = await Browser.launch(chrome, dir, spkiHash(pem));
    const page = browser;
    const text = () => page.js(`document.querySelector("main")?.innerText ?? ""`);
    // A new address draws the page again a moment later, and until then the page of before is still there and
    // may look like the new one. So what is on the page is marked, and the new page is there when the mark is gone.
    const move = async (address) => {
      await page.js(`(() => {
        const to = ${JSON.stringify(`#/${address}`)};
        if (location.hash !== to) document.querySelector("main")?.firstElementChild?.setAttribute("data-before", "");
        location.hash = to;
        return true;
      })()`);
      await page.waitFor(`the page of ${address} drawn`, `!document.querySelector("main > [data-before]") && !document.querySelector("main[aria-busy]")`);
    };
    const open = async (address, title) => {
      await move(address);
      await page.waitFor(`the page ${title}`, `document.querySelector("main h1")?.innerText === ${JSON.stringify(title)}`);
    };
    const waitDialog = (title) => page.waitFor(`the dialog ${title}`, `document.querySelector("dialog[open] h2")?.textContent === ${JSON.stringify(title)}`);
    const press = (label, scope = "main") => page.click(label, `${scope} button, ${scope} a`);
    const set = (id, value) => page.fill(`#${id}`, value);
    const submitDialog = async () => {
      await page.submit("dialog[open] form");
      await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
    };
    const rows = () => page.js(`[...document.querySelectorAll("main tbody tr")].map((one) => one.innerText)`);
    const noSideways = async (what) => assert(!(await page.js(`document.documentElement.scrollWidth > innerWidth + 1`)), `${what} reaches past the right edge: ${await page.js(WIDE_NODES)}`);

    await page.send("Page.navigate", { url: `https://127.0.0.1:${adminPort}/` });
    await signIn(page, "root", password);

    await step("the page is in the System group and the syslog line is read only", async () => {
      assert(await page.js(`!!document.querySelector('a[href="#/integrations"]')`), "no link to Integrations");
      await open("integrations", "Integrations");
      await page.waitFor("the syslog row", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.includes("siem") && one.innerText.includes("Syslog"))`);
      const labels = await page.js(`[...document.querySelectorAll("main tbody tr")].find((one) => one.innerText.includes("siem")).querySelectorAll("[aria-label]").length && [...document.querySelectorAll("main tbody tr")].find((one) => one.innerText.includes("siem")).innerHTML`);
      assert(!labels.includes('aria-label="Change siem"') && !labels.includes('aria-label="Remove siem"'), "the syslog row can be changed or removed");
      await page.clickLabel("Details of siem");
      await waitDialog("siem");
      const note = await page.js(`document.querySelector("dialog[open]").innerText`);
      assert(note.includes("process file") && note.includes('syslog name="siem"'), "the note and the line are missing");
      await page.js(`document.querySelector("dialog[open]").close(); true`);
      await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
    });

    await step("a chat destination is made, its address and nothing of it is shown again", async () => {
      await press("New destination");
      await waitDialog("New destination");
      await set("dest-name", "chat");
      await set("dest-url", `http://hooks.example.test/${secretPath}`);
      await page.fill("dialog[open] #confirm-password", password);
      await page.submit("dialog[open] form");
      await page.waitFor("the address check", `document.querySelector("#dest-url-wrong")?.textContent.includes("https://")`);
      await set("dest-url", `https://hooks.example.test/${secretPath}`);
      await submitDialog();
      await page.waitFor("the row", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("chat"))`);
      const shown = await page.js(`document.body.innerText + document.body.innerHTML`);
      assert(!shown.includes(secretPath), "the secret path of the address is on the page");
      assert((await text()).includes("hooks.example.test"), "the host is not shown");
    });

    await step("a collector shows its header fields, the value is not shown", async () => {
      await press("New destination");
      await waitDialog("New destination");
      assert(await page.js(`document.getElementById("dest-header").closest(".field").hidden`), "the header field shows for a chat");
      await page.js(`(() => { const s = document.getElementById("dest-kind"); s.value = "collector"; s.dispatchEvent(new Event("change")); return true; })()`);
      assert(!(await page.js(`document.getElementById("dest-header").closest(".field").hidden`)), "the header field is hidden for a collector");
      await set("dest-name", "collector");
      await set("dest-url", "https://siem.example.test/in");
      await set("dest-header", "Host");
      await set("dest-value", secretValue);
      await page.fill("dialog[open] #confirm-password", password);
      await page.submit("dialog[open] form");
      await page.waitFor("the refusal of Host", `document.querySelector("dialog[open] [role=alert]")?.textContent.length > 0`);
      await set("dest-header", "Authorization");
      await submitDialog();
      await page.waitFor("the row", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("collector"))`);
      assert(!(await page.js(`document.body.innerHTML`)).includes(secretValue), "the header value is on the page");
    });

    await step("the actions are in view, and a new address of a collector asks for its value again", async () => {
      const faded = await page.js(`[...document.querySelectorAll("main tbody tr")].filter((one) => one.querySelector("[aria-label^='Send a test']") && getComputedStyle(one.querySelector(".icon-row")).opacity !== "1").length`);
      assert(faded === 0, "a row hides its actions");
      assert(await page.js(`[...document.querySelectorAll("main button")].some((one) => one.textContent.includes("New destination") && one.querySelector("svg"))`), "New destination has no plus icon");
      await page.clickLabel("Change collector");
      await waitDialog("Change collector");
      assert(await page.js(`document.getElementById("dest-value").required === false`), "the value is required without a change");
      await set("dest-url", "https://other.example.test/in");
      assert(await page.js(`document.getElementById("dest-value").required === true && !document.querySelector("dialog[open] p.fine[hidden]:last-of-type")`), "the value is not required for a new address");
      await page.fill("dialog[open] #confirm-password", password);
      await page.submit("dialog[open] form");
      await page.waitFor("the value asked for", `document.getElementById("dest-value-wrong")?.textContent.length > 0`);
      await page.click("Cancel", "dialog[open] button");
      await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
    });

    await step("the service of a destination decides its fields: a chat for Telegram, a key for PagerDuty, and a header that follows", async () => {
      const choose = (id, value) => page.js(`(() => { const s = document.getElementById(${JSON.stringify(id)}); s.value = ${JSON.stringify(value)}; if (s.value !== ${JSON.stringify(value)}) throw new Error("no option " + ${JSON.stringify(value)}); s.dispatchEvent(new Event("change")); return true; })()`);
      const hiddenField = (id) => page.js(`document.getElementById(${JSON.stringify(id)}).closest(".field").hidden`);
      const rowOf = (name) => page.js(`[...document.querySelectorAll("main tbody tr")].find((one) => one.innerText.startsWith(${JSON.stringify(name)}))?.innerText ?? ""`);
      await press("New destination");
      await waitDialog("New destination");
      assert((await page.js(`[...document.getElementById("dest-format").options].map((o) => o.value).join(",")`)) === "slack,discord,teams,telegram", "the services of a chat are not the four");
      assert(await hiddenField("dest-channel"), "the chat field shows for Slack");
      await choose("dest-format", "telegram");
      assert(!(await hiddenField("dest-channel")) && (await page.js(`document.getElementById("dest-channel").required`)), "Telegram does not ask for its chat");
      assert((await page.js(`document.getElementById("dest-url").placeholder`)).includes("api.telegram.org"), "the example of the address is not the one of Telegram");
      await set("dest-name", "discord");
      await set("dest-url", `https://discord.example.test/api/webhooks/${secretPath}`);
      await set("dest-channel", "not a chat");
      await page.fill("dialog[open] #confirm-password", password);
      await page.submit("dialog[open] form");
      await page.waitFor("the form of a chat is said", `document.querySelector("#dest-channel-wrong:not([hidden])")?.textContent.includes("-1001234567890")`);
      // The mistake is in a field that another service does not have. It is hidden with its field and does not hold the form.
      await choose("dest-format", "discord");
      assert(await hiddenField("dest-channel"), "the chat field stays for Discord");
      await submitDialog();
      await page.waitFor("the row of Discord", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("discord"))`);
      assert((await rowOf("discord")).includes("Chat message, Discord"), `the row does not name its service: ${await rowOf("discord")}`);

      await press("New destination");
      await waitDialog("New destination");
      await choose("dest-format", "telegram");
      await set("dest-name", "telegram");
      await set("dest-url", `https://telegram.example.test/bot${secretPath}/sendMessage`);
      await set("dest-channel", "-1001234567890");
      await page.fill("dialog[open] #confirm-password", password);
      await submitDialog();
      await page.waitFor("the row of Telegram", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("telegram"))`);
      assert((await rowOf("telegram")).includes("Chat message, Telegram"), `the row does not name its service: ${await rowOf("telegram")}`);

      await press("New destination");
      await waitDialog("New destination");
      await choose("dest-kind", "collector");
      assert((await page.js(`document.getElementById("dest-format").options.length`)) === 9, "the services of a collector are not the nine");
      assert((await page.js(`document.getElementById("dest-header").value`)) === "Authorization", "JSON lines does not start with its header");
      await choose("dest-format", "datadog");
      assert((await page.js(`document.getElementById("dest-header").value`)) === "DD-API-KEY", "the header does not follow the service");
      await choose("dest-format", "splunk-hec");
      assert((await page.js(`document.getElementById("dest-header").value + "|" + document.getElementById("dest-value").placeholder`)) === "Authorization|Splunk <token>", "Splunk does not say the form of its value");
      // A header name that a person typed stays when the service changes.
      await set("dest-header", "X-Own");
      await choose("dest-format", "new-relic");
      assert((await page.js(`document.getElementById("dest-header").value`)) === "X-Own", "a typed header name was written over");
      await choose("dest-format", "pagerduty");
      assert((await hiddenField("dest-header")) && !(await hiddenField("dest-value")), "PagerDuty shows a header name, or no key");
      assert((await page.js(`document.querySelector('label[for="dest-value"]').textContent`)).startsWith("Routing key"), "the key of PagerDuty is not named");
      await set("dest-name", "pager");
      await set("dest-url", "https://pager.example.test/v2/enqueue");
      await page.fill("dialog[open] #confirm-password", password);
      await page.submit("dialog[open] form");
      await page.waitFor("the key asked for", `document.querySelector("#dest-value-wrong:not([hidden])")?.textContent.length > 0`);
      await set("dest-value", routingKey);
      await submitDialog();
      await page.waitFor("the row of PagerDuty", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("pager"))`);
      assert((await rowOf("pager")).includes("Collector, PagerDuty"), `the row does not name its service: ${await rowOf("pager")}`);
      const shown = await page.js(`document.body.innerText + document.body.innerHTML`);
      assert(!shown.includes(routingKey) && !shown.includes(secretPath), "a key or the secret part of an address is on the page");

      // From a key in the body to a header: the stored value is of another kind, so it is asked for again.
      await page.clickLabel("Change pager");
      await waitDialog("Change pager");
      assert((await page.js(`document.getElementById("dest-format").value`)) === "pagerduty" && (await page.js(`document.getElementById("dest-value").required`)) === false, "the stored service is not shown, or its key is asked for without a change");
      await choose("dest-format", "loki");
      assert(!(await hiddenField("dest-header")) && (await page.js(`document.getElementById("dest-value").required`)) === true, "a header service after a key service does not ask for a value");
      await page.click("Cancel", "dialog[open] button");
      await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
      for (const name of ["discord", "telegram", "pager"]) {
        await page.clickLabel(`Remove ${name}`);
        await page.waitFor("the question", `!!document.querySelector("dialog[open] #confirm-password")`);
        await page.fill("dialog[open] #confirm-password", password);
        await submitDialog();
        await page.waitFor(`${name} gone`, `![...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith(${JSON.stringify(name)}))`);
      }
    });

    await step("a test of a destination ends in a short fixed failure text, and the list filters", async () => {
      await page.clickLabel("Send a test message to chat");
      await page.waitFor("the failure", `[...document.querySelectorAll("main tbody tr")].find((one) => one.innerText.startsWith("chat"))?.querySelector(".state.bad")`, 30_000);
      await page.fill("input[type=search]", "collector");
      await page.waitFor("the filter", `document.querySelector("main .count-line")?.innerText.includes("1 of")`);
      assert(await page.js(`location.hash.includes("q=collector")`), "the search is not in the address");
      await page.clickLabel("Clear search and filters");
      await page.waitFor("all rows", `document.querySelectorAll("main tbody tr").length >= 3`);
    });

    await step("the audit log stream goes to the declared syslog destination", async () => {
      await open("integrations?part=sent", "Integrations");
      await page.waitFor("the stream part", `document.body.innerText.includes("Audit log stream")`);
      await press("Choose destinations");
      await waitDialog("Audit log stream");
      await page.js(`document.querySelector("dialog[open] [data-stream='syslog:siem']").click(); true`);
      await page.fill("dialog[open] #confirm-password", password);
      await page.submit("dialog[open] form");
      await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]") || !!document.querySelector("dialog[open] [role=alert]")?.textContent`).catch(() => {});
      const said = await page.js(`document.querySelector("dialog[open] [role=alert]")?.textContent ?? ""`) + (await page.js(`document.querySelector("dialog[open]") ? document.querySelector("dialog[open]").innerText.slice(-300) : "closed"`));
      assert(said === "closed", `the stream dialog says: ${said}`);
      await page.waitFor("the page again", `document.body.innerText.includes("Destinations of the audit log stream") || document.querySelector("main table")`, 30_000);
      lines.length = 0;
      await page.js(`fetch("/api/v1/session").then(() => true)`);
      await open("integrations", "Integrations");
      await page.waitFor("the list", `document.querySelectorAll("main tbody tr").length >= 3`);
      await press("New destination");
      await waitDialog("New destination").catch(async (e) => { throw new Error(e.message + " " + (await page.js(`JSON.stringify({d: [...document.querySelectorAll("dialog[open]")].map((x) => x.innerText.slice(0, 200)), h: location.hash})`))); });
      await set("dest-name", "second");
      await set("dest-url", "https://second.example.test/in");
      await page.fill("dialog[open] #confirm-password", password);
      await submitDialog();
      await waitFor("a line at the receiver", () => lines.some((line) => line.includes("destination-create")), 30_000);
      const line = lines.find((one) => one.includes("destination-create"));
      assert(/^<\d+>1 /.test(line), `the line is not RFC 5424: ${line}`);
      assert(line.includes("127.0.0.1") || line.includes("peer"), "the declared destination gets no peer");
      assert(!line.includes("second.example.test"), "the address is in the stream");
    });

    await step("the audit log has filters in the address and an export", async () => {
      await open("audit", "Audit log");
      await page.fill("input[type=search]", "destination");
      await page.waitFor("the filtered rows", `document.querySelectorAll("main tbody tr").length > 0 && [...document.querySelectorAll("main tbody tr")].every((one) => /destination|Destination|stream/i.test(one.innerText))`);
      assert(await page.js(`location.hash.includes("q=destination")`), "the search is not in the address");
      // The document of before is there for a moment after a reload is asked for, and it has the filter too. A mark
      // on its window goes with it, so the page that is waited for is the new one.
      await page.js(`window.beforeReload = true; location.reload()`).catch(() => {});
      await page.waitFor("the filter after a reload", `!window.beforeReload && document.querySelector("input[type=search]")?.value === "destination" && !document.querySelector("main[aria-busy]") && [...document.querySelectorAll("main button")].some((one) => one.getAttribute("aria-label") === "Export what is shown")`, 30_000);
      await page.clickLabel("Export what is shown");
      const items = await page.js(`[...document.querySelectorAll("main [role=menuitem]")].map((one) => one.textContent.trim())`);
      assert(items.join() === "CSV,JSON lines", `the export menu is ${items.join()}`);
      const csv = await page.js(`fetch("/api/v1/audit?format=csv&q=destination&limit=50").then(async (r) => ({ type: r.headers.get("content-type"), disposition: r.headers.get("content-disposition"), body: await r.text() }))`);
      assert(csv.type.startsWith("text/csv") && /^attachment; filename="arkgate-audit-/.test(csv.disposition), `the export headers are ${csv.type} ${csv.disposition}`);
      assert(csv.body.startsWith("time,time_utc,who,action,target,detail,peer,contact,subject\r\n"), "the CSV header is wrong");
      assert(csv.body.includes("destination-create"), "the CSV has no destination entry");
      const bad = await page.js(`fetch("/api/v1/audit?limit=99999").then((r) => r.status)`);
      assert(bad === 422, `a limit that is too large gave ${bad}`);
    });

    await step("a destination is removed after a confirmation", async () => {
      await open("integrations", "Integrations");
      await page.waitFor("the row", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("second"))`);
      await page.clickLabel("Remove second");
      await waitDialog("Remove second");
      await page.fill("dialog[open] #confirm-password", password);
      await submitDialog();
      await page.waitFor("the row is gone", `![...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("second"))`);
    });

    await step("Settings says what it is and never calls a process a role", async () => {
      await open("settings", "Settings");
      const tabs = await page.js(`[...document.querySelectorAll("main [role=tab]")].map((one) => one.textContent.trim())`);
      assert(tabs.join() === "Admin server,Proxies,Policy,People", `the tabs are ${tabs.join()}`);
      await move("settings?tab=server");
      await page.waitFor("the settings", `document.querySelectorAll("main tbody tr").length > 3`);
      assert(!(await text()).includes("Not set"), "the page opens on settings that are not set");
      assert(!(await text()).includes("Change the file, restart"), "a row repeats the line of the legend");
      for (const [tab, line] of [["server", "Read from the file the admin server was started with."], ["proxies", "Reported by each proxy."], ["policy", "Part of the published policy."]]) {
        await move(`settings?tab=${tab}`);
        await page.waitFor(`the opener of ${tab}`, `document.querySelector("main .head p")?.innerText.includes(${JSON.stringify(line)})`);
        const body = await text();
        assert(!/\b(this|admin) role\b/i.test(body), `the page ${tab} calls a process a role`);
      }
      await move("settings?tab=server");
      await page.waitFor("the legend", `!!document.querySelector("main .set-legend")`);
    });

    await step("the pages fit 390 pixels in both themes", async () => {
      await page.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 800, deviceScaleFactor: 1, mobile: true });
      for (const scheme of ["light", "dark"]) {
        await page.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
        for (const [address, title] of [["integrations", "Integrations"], ["integrations?part=sent", "Integrations"], ["audit", "Audit log"], ["settings?tab=server", "Settings"]]) {
          await open(address, title);
          await page.waitFor("the page content", `!!document.querySelector("main table, main .empty, main .set-wrap")`);
          await noSideways(`${address} in ${scheme}`);
        }
      }
    });

    const bad = page.messages.filter((m) => !expected(m) && (m.kind === "exception" || (m.kind === "log" && m.level === "error")));
    assert(bad.length === 0, `the console has errors: ${bad.map(describe).join("; ")}`);
    // No secret reached a log of the server.
    for (const name of ["admin.log"]) {
      const log = existsSync(join(dir, name)) ? readFileSync(join(dir, name), "utf8") : "";
      for (const secret of [secretPath, secretValue, password]) assert(!log.includes(secret), `a secret is in ${name}`);
    }
    const journal = readFileSync(join(dir, "admin/audit.jsonl"), "utf8");
    for (const secret of [secretPath, secretValue, password]) assert(!journal.includes(secret), "a secret is in the audit log");
    console.log("integrations test: ok");
  } finally {
    if (browser) await browser.close();
    receiver?.close();
    await stopAll();
    // A process that was stopped can write its last file while the directory goes.
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

main().catch((error) => {
  console.error(error.stack ?? error);
  process.exitCode = 1;
});
