#!/usr/bin/env node
// A browser test of the admin web UI.
//
// It starts the arkgate binary with its own temporary directory, free ports
// and random passwords: an admin role, two proxies and a small upstream, all
// on loopback. Headless Chrome then gets a wrong password refused, signs in,
// proposes a change, cannot approve its own change, and a second account
// approves it. The test ends when both proxies run the new version.
//
// Needs Node 22 or later and a Chrome. Uses no packages from npm.

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http, { createServer } from "node:http";
import https from "node:https";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { blocksWalk, domainsWalk, flowsWalk, mapWalk, membersWalk, policyWalk, settingsWalk, traffic, viewerWalk, walk } from "./walk.mjs";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const BIN = process.env.ARKGATE_BIN ?? join(ROOT, "target/debug/arkgate");
const ARTIFACTS = process.env.UI_TEST_ARTIFACTS ?? join(ROOT, "target/ui-test");
// A page that does not reach the expected state in this time is a failure.
const PAGE_WAIT = 20_000;
// The admin role reads each proxy every five seconds.
const FLEET_WAIT = 90_000;

const POLICY = `schema-version 1

behavior {
    signal "auth-failure-burst" window="1m" min-samples=10 weight=100
    score "auth" {
        stage enter=50 leave=20 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
    }
}

scoring {
    mode "shadow"
    half-life "10m"
    input "auth-failure-burst" weight=60
    stage enter=20 leave=10 {
        action "detect" reason="SCORE_WATCH"
    }
}

route "login" {
    match method="POST" path="/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 4096
        max-inspect-time "100ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}

route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    rule "deny" mode="shadow" {
        when {
            path exact="/deny"
        }
        action "block" status=403 reason="DENY"
    }
}

test "a normal request passes" {
    request method="GET" path="/ok"
    expect "allow"
}
`;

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
async function leaveAsking(page, text, selector) {
  await page.click(text, selector);
  await page.waitFor("the question before leaving", `document.querySelector("dialog[open] h2")?.textContent === "Leave this page"`);
  await page.click("Leave", "dialog[open] button");
  await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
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

async function signIn(page, name, password) {
  await page.waitFor("the sign-in form", `!!document.querySelector(".sign-in form")`);
  await page.fill("#name", name);
  await page.fill("#password", password);
  await page.submit();
  await page.waitFor(`the page of ${name}`, SIGNED_IN);
}

async function signOut(page) {
  await page.click("Sign out", "button");
  await page.waitFor("the sign-in form", `!!document.querySelector(".sign-in form")`);
}

function tail(text, lines = 40) {
  return text.trimEnd().split("\n").slice(-lines).join("\n");
}

async function main() {
  assert(existsSync(BIN), `no arkgate binary at ${BIN}. Run cargo build -p arkgate-cli first.`);
  assert(
    typeof WebSocket === "function" && typeof fetch === "function",
    `Node 22 or later is needed, this is ${process.version}`,
  );
  const chrome = findChrome();
  const dir = mkdtempSync(join(tmpdir(), "arkgate-ui-"));
  mkdirSync(join(dir, "files"));
  const passwords = Object.fromEntries(
    ["editor", "editor2", "approver", "viewer", "root"].map((name) => [name, randomBytes(16).toString("hex")]),
  );

  let upstream = null;
  let browser = null;
  let failed = true;

  try {
    upstream = createServer((request, response) => {
      request.resume();
      request.on("end", () => {
        if (request.method === "POST" && request.url === "/login") {
          response.writeHead(401, { "content-type": "text/plain" });
          response.end("denied\n");
          return;
        }
        response.writeHead(200, { "content-type": "text/plain" });
        response.end("upstream\n");
      });
    });
    await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const app = upstream.address().port;
    const [adminPort, aPort, aMetrics, bPort, bMetrics] = await Promise.all([
      freePort(),
      freePort(),
      freePort(),
      freePort(),
      freePort(),
    ]);

    writeFileSync(join(dir, "files/policy.kdl"), POLICY);
    writeFileSync(
      join(dir, "admin.kdl"),
      `state "admin"\nstore "store"\nfiles "files"\ninitial "files/policy.kdl"\nbind "127.0.0.1:${adminPort}"\nproxy name="proxy-a" metrics="127.0.0.1:${aMetrics}"\nproxy name="proxy-b" metrics="127.0.0.1:${bMetrics}"\nupstream-network "127.0.0.0/8"\n`,
    );
    for (const [name, port, metrics] of [
      ["a", aPort, aMetrics],
      ["b", bPort, bMetrics],
    ]) {
      writeFileSync(
        join(dir, `proxy-${name}.kdl`),
        `managed store="store" key="admin/signing.pub"\nstate "state-${name}"\nmetrics "127.0.0.1:${metrics}"\nlog_header "x-app-version"\nthreads 1\nlistener bind="127.0.0.1:${port}" mode="waf" fixed="app"\nupstream name="app" address="127.0.0.1:${app}"\nupstream_network "127.0.0.0/8"\n`,
      );
    }

    for (const [name, role] of [
      ["editor", "editor"],
      ["editor2", "editor"],
      ["approver", "approver"],
      ["viewer", "viewer"],
      ["root", "admin"],
    ]) {
      await account(["account", "admin.kdl", "set", name, "--role", role], passwords[name], dir);
    }

    start("admin", BIN, ["serve", "--role", "admin", "admin.kdl"], dir, dir);
    const certFile = join(dir, "admin/tls/self-signed.crt");
    await waitFor("the certificate of the admin role", () => existsSync(certFile), 30_000);
    const pem = readFileSync(certFile, "utf8");
    await waitFor("the admin page over TLS", async () => (await get(adminPort, "/", pem)).status === 200, 30_000);

    for (const name of ["a", "b"]) start(`proxy-${name}`, BIN, ["serve", `proxy-${name}.kdl`], dir, dir);
    for (const [port, metrics] of [
      [aPort, aMetrics],
      [bPort, bMetrics],
    ]) {
      await waitFor(`the proxy on 127.0.0.1:${port}`, async () => (await get(port, "/")).status === 200, 30_000);
      await waitFor(
        `version 1 on the metrics listener 127.0.0.1:${metrics}`,
        async () => (await get(metrics, "/metrics")).body.includes('arkgate_policy_info{version="1-'),
        30_000,
      );
    }

    browser = await Browser.launch(chrome, dir, spkiHash(pem));
    const page = browser;
    // UI_TEST_WALK=1 runs only the walk-through, for working on it.
    const ONLY_WALK = process.env.UI_TEST_WALK === "1";
    const legacy = ONLY_WALK ? async () => {} : step;
    const walkContext = { page, step, assert, passwords, adminPort, pem, signIn, signOut, expected, describe, aPort, post, get };
    await page.send("Page.navigate", { url: `https://127.0.0.1:${adminPort}/` });

    await legacy("a wrong password is refused", async () => {
      await page.waitFor("the sign-in form", `!!document.querySelector(".sign-in form")`);
      await page.fill("#name", "editor");
      await page.fill("#password", "not-the-password");
      await page.submit();
      await page.waitFor("the refusal", `document.querySelector(".error")?.innerText.includes("The name or the password is wrong.")`);
    });

    await legacy("the editor signs in", async () => {
      await page.fill("#password", passwords.editor);
      await page.submit();
      await page.waitFor("the overview", `${SIGNED_IN} && !!document.querySelector("main h1")`);
    });

    await legacy("the editor proposes a change", async () => {
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", POLICY_READY);
      await page.click("Change policy", "a");
      await page.waitFor("the editor", `!!document.getElementById("policy-text")`);
      const text = await page.js(`document.getElementById("policy-text").value`);
      const next = text.replace('mode="shadow"', 'mode="enforce"');
      assert(next !== text, "the policy text has no shadow rule to change");
      // Without a change there is no draft to save, and the editor stays usable.
      await page.fill("#summary", "Enforce the deny rule");
      await page.fill("#policy-text", next);
      await page.fill("#policy-text", text);
      assert((await page.js(`sessionStorage.getItem("arkgate:draft")`)) === null, "a draft without a change was saved");
      await page.fill("#policy-text", next);
      const savedDraft = await page.js(`sessionStorage.getItem("arkgate:draft")`);
      assert(savedDraft && savedDraft.includes("Enforce the deny rule"), "the draft was not saved to sessionStorage");
      // Without a real click Chrome refuses the question before leaving the page.
      for (const type of ["mousePressed", "mouseReleased"]) {
        await page.send("Input.dispatchMouseEvent", { type, x: 5, y: 5, button: "left", clickCount: 1 });
      }
      // The mark goes away with the old page, which shows the same text.
      await page.js(`window.beforeReload = true`);
      await page.send("Page.reload", {});
      await page.waitFor("the restored editor", `!window.beforeReload && document.getElementById("summary")?.value === "Enforce the deny rule"`);
      const restoredText = await page.js(`document.getElementById("policy-text").value`);
      assert(restoredText === next, "the policy draft text was not restored after reload");
      await leaveAsking(page, "Policy", "nav a");
      await page.waitFor("Continue draft on Policy", `[...document.querySelectorAll("main a")].some((one) => one.textContent.trim() === "Continue draft")`);
      await page.click("Continue draft", "a");
      await page.waitFor("the editor", `document.getElementById("summary")?.value === "Enforce the deny rule"`);
      await page.click("Check", "button");
      await page.waitFor("the check", `document.body.innerText.includes("The policy compiles and 1 test passed.")`);
      await page.click("Propose change", "button");
      await page.waitFor("the change page", `location.hash === "#/changes/1" && document.querySelector("main h1")?.innerText.includes("Enforce the deny rule")`);
    });

    await legacy("the editor cannot approve their own change", async () => {
      await page.waitFor("the hint", `document.body.innerText.includes("Somebody else has to approve your own change.")`);
      const buttons = await page.js(`[...document.querySelectorAll("main button")].map((one) => one.textContent.trim())`);
      assert(!buttons.some((label) => label.startsWith("Approve")), `an approve button is shown: ${buttons.join(", ")}`);
    });

    await legacy("a second editor does not see the previous editor's draft", async () => {
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", POLICY_READY);
      await page.click("Change policy", "a");
      await page.waitFor("the editor", `!!document.getElementById("policy-text")`);
      await page.fill("#policy-text", `${await page.js(`document.getElementById("policy-text").value`)}\n// unsaved draft\n`);
      assert(await page.js(`!!sessionStorage.getItem("arkgate:draft")`), "the draft was not saved before sign out");
      await signOut(page);
      assert((await page.js(`sessionStorage.getItem("arkgate:draft")`)) === null, "the draft was not cleared on sign out");
      await signIn(page, "editor2", passwords.editor2);
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", POLICY_READY);
      assert(!(await page.js(`[...document.querySelectorAll("main a")].some((one) => one.textContent.trim() === "Continue draft")`)), "the second editor sees Continue your draft");
      await page.click("Change policy", "a");
      await page.waitFor("the clean editor", `!!document.getElementById("policy-text")`);
      const text2 = await page.js(`document.getElementById("policy-text").value`);
      assert(!text2.includes("// unsaved draft"), "the second editor sees the previous editor's draft");
    });

    await legacy("a viewer sees no action buttons", async () => {
      await signOut(page);
      await signIn(page, "viewer", passwords.viewer);
      await page.click("API", "nav a");
      await page.waitFor("OpenAPI operations", '!!document.querySelector("#operation")');
      await page.click("Send", "main form button");
      await page.waitFor("the overview response", 'document.querySelector("#response")?.textContent.includes("replicas")');
      await page.js('const op = document.querySelector("#operation"); op.value = "POST /analytics"; op.dispatchEvent(new Event("change")); true');
      await page.fill("#request-json", '{"last":60}');
      await page.click("Send", "main form button");
      await page.waitFor("the analytics response", 'document.querySelector("#response")?.textContent.includes("stored")');
      // An operation that Takes a password is not sent from this page.
      await page.js('{ const pick = document.querySelector("#operation"); pick.value = "POST /password"; pick.dispatchEvent(new Event("change")); } true');
      await page.waitFor("the note about the password", 'document.querySelector("main").textContent.includes("Takes a password")');
      assert(await page.js('!document.querySelector("#request-json") && ![...document.querySelectorAll("main button")].some((button) => button.textContent === "Send")'));
      await page.click("Access tokens", "nav a");
      await page.waitFor("the token page", `[...document.querySelectorAll("main button")].some((one) => one.textContent.trim() === "New token")`);
      await page.click("New token", "main button");
      await page.waitFor("the form", `!!document.querySelector("dialog[open] #token-name")`);
      await page.fill("#token-name", "report");
      await page.click("Create token", "dialog[open] button");
      await page.waitFor("the one-time secret", `document.querySelector("dialog[open] #secret-value")?.value.length === 64 && document.querySelector("main tbody")?.innerText.includes("report")`);
      await page.click("Done", "dialog[open] button");
      await page.waitFor("the secret is gone", `!document.querySelector("#secret-value")`);
      await page.clickLabel("Revoke token report", "main");
      await page.waitFor("the question", `document.querySelector("dialog[open] h2")?.textContent === "Revoke token"`);
      assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
      await page.js(`document.querySelector("dialog[open]").dispatchEvent(new Event("cancel", { cancelable: true }))`);
      await page.waitFor("the dialog closed by Escape", `!document.querySelector("dialog[open]")`);
      assert(await page.js(`document.activeElement?.getAttribute("aria-label") === "Revoke token report"`), "the focus did not return to the control");
      await page.clickLabel("Revoke token report", "main");
      await page.click("Revoke", "dialog[open] .dialog-foot button");
      await page.waitFor("revocation", `!document.querySelector("dialog[open]") && document.querySelector("main").innerText.includes("No active token")`);
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", POLICY_SHOWN);
      const policyControls = await page.js(`[...document.querySelectorAll("main button, main a.button")].filter((one) => !one.closest("th") && !one.hidden && !(one.getAttribute("aria-label") ?? "").startsWith("About ")).map((one) => one.getAttribute("aria-label") ?? one.textContent.trim())`);
      assert(!policyControls.some((label) => label.startsWith("Change policy") || label.startsWith("Continue draft")), `the viewer sees: ${policyControls.join(", ")}`);
      await page.click("Changes", "nav a");
      await page.waitFor("the changes page", `document.querySelector("main tbody a")?.textContent.includes("Enforce the deny rule")`);
      const listControls = await page.js(`[...document.querySelectorAll("main button, main a.button")].filter((one) => !one.closest("th") && !one.hidden && !(one.getAttribute("aria-label") ?? "").startsWith("About ")).map((one) => one.getAttribute("aria-label") ?? one.textContent.trim())`);
      assert(listControls.length === 0, `the viewer sees: ${listControls.join(", ")}`);
      await page.click("Enforce the deny rule", "main tbody a");
      await page.waitFor("the change page", `document.querySelector("main h1")?.innerText.includes("Enforce the deny rule")`);
      const changeControls = await page.js(`[...document.querySelectorAll("main button")].filter((one) => !one.closest("th") && !one.hidden && !(one.getAttribute("aria-label") ?? "").startsWith("About ")).map((one) => one.getAttribute("aria-label") ?? one.textContent.trim())`);
      assert(changeControls.length === 0, `the viewer sees: ${changeControls.join(", ")}`);
      await page.waitFor("the hint for a viewer", `document.body.innerText.includes("An approver decides on this change.")`);
    });

    await legacy("a second account approves the change", async () => {
      await signOut(page);
      await signIn(page, "approver", passwords.approver);
      await page.click("Changes", "nav a");
      await page.waitFor("the changes page", `document.querySelector("main tbody a")?.textContent.includes("Enforce the deny rule")`);
      await page.click("Enforce the deny rule", "main tbody a");
      await page.waitFor("the approve button", `[...document.querySelectorAll("button")].some((one) => one.textContent.trim() === "Approve")`);
      await page.click("Approve", "main button");
      await page.waitFor("the approved state", `[...document.querySelectorAll(".state")].some((one) => one.textContent.trim() === "Approved")`);
    });

    await legacy("a page that loads slowly does not take the place of the one that was opened after it", async () => {
      // The first visit waits for its answers and the second one does not. The page of the second is there when
      // the first one would show that it is loading, and it has to stay. All of it runs in the page, so that the
      // order is the same on a slow machine.
      const seen = await page.js(`(async () => {
        const real = window.fetch;
        const pause = (ms) => new Promise((done) => setTimeout(done, ms));
        let slow = true;
        window.fetch = (...all) => (slow ? pause(900).then(() => real(...all)) : real(...all));
        try {
          location.hash = "#/policy";
          await pause(40);
          const first = document.querySelector("main").getAttribute("aria-busy");
          slow = false;
          location.hash = "#/changes";
          const start = Date.now();
          const there = () => !!document.querySelector("main tbody a") && !document.querySelector("main[aria-busy]");
          while (!there() && Date.now() - start < 15000) await pause(20);
          const drawn = there();
          await pause(1500);
          return { first, drawn, kept: there(), text: document.querySelector("main").innerText.slice(0, 60) };
        } finally {
          window.fetch = real;
        }
      })()`);
      assert(seen.first === "true", `the first visit did not start: ${JSON.stringify(seen)}`);
      assert(seen.drawn && seen.kept, `the page of the second visit did not stay: ${JSON.stringify(seen)}`);
      assert((await page.js(`location.hash`)) === "#/changes", "the address is not the one of the second visit");
    });

    await legacy("both proxies run version 2", async () => {
      await page.click("Overview", "nav a");
      await page.waitFor("the fleet", `document.querySelector("main")?.innerText.includes("All 2 up to date") && document.querySelector("main").innerText.includes("Version 2")`, FLEET_WAIT);
      for (const port of [aPort, bPort]) {
        await waitFor(`the new policy on 127.0.0.1:${port}`, async () => (await get(port, "/deny")).status === 403, FLEET_WAIT);
      }
    });

    // Text that only shows up when the mouse is over it still has a button.
    const press = (selector, label) =>
      page.js(`(() => { const one = [...document.querySelectorAll(${JSON.stringify(selector)})].find((one) => (one.getAttribute("aria-label") ?? one.textContent).startsWith(${JSON.stringify(label)})); if (!one) throw new Error("no button " + ${JSON.stringify(label)}); one.click(); })()`);
    const fill = (id, value) =>
      page.js(`(() => { const one = document.getElementById(${JSON.stringify(id)}); one.value = ${JSON.stringify(value)}; one.dispatchEvent(new Event("change")); })()`);
    const rows = (wanted) => `(() => { const seen = [...document.querySelectorAll("main tr.event-row")].map((one) => one.children[2].querySelector(".state").textContent + " " + one.children[5].querySelector(".path").textContent); return (${wanted})(seen); })()`;

    await legacy("the events show the blocked and the allowed requests", async () => {
      await page.click("Events", "nav a");
      await page.waitFor("both proxies", rows(`(seen) => seen.filter((one) => one === "Blocked /deny").length >= 2 && seen.includes("Allowed /")`), FLEET_WAIT);
      await press("main .chip", "Blocked");
      await page.waitFor("only blocked requests", rows(`(seen) => seen.length >= 2 && seen.every((one) => one.startsWith("Blocked"))`));
      await page.js(`document.querySelector("main tbody .toggle").click()`);
      const details = await page.js(`document.querySelector("main tr.more").innerText`);
      for (const part of ["Blocked on route app, status 403", "/deny", "DENY"]) {
        assert(details.includes(part), `the details do not say "${part}": ${details}`);
      }
      await press("main .chip", "All");
    });

    await legacy("the rows of every decision keep the columns of the table", async () => {
      // A row is a table row whatever its decision is, each cell starts where
      // its header starts, and the row and its chip have the color of the decision.
      const problems = (mixed) => `(() => {
        const tokens = { Allowed: "allow", Blocked: "block", "Would block": "shadow", "Answered by a rule": "respond", "Sent to the decoy": "divert" };
        const color = (node, name) => getComputedStyle(node).getPropertyValue(name).trim();
        const found = [];
        const seen = new Set();
        const tables = [...document.querySelectorAll("main table")].filter((one) => one.querySelector("tr.event-row"));
        if (!tables.length) found.push("no table of events");
        for (const table of tables) {
          const heads = [...table.querySelectorAll("thead th")];
          for (const row of table.querySelectorAll("tr.event-row")) {
            const name = row.querySelector(".state")?.textContent.trim() ?? "";
            seen.add(name);
            const display = getComputedStyle(row).display;
            if (display !== "table-row") found.push(name + " row: display " + display);
            if (!tokens[name] || color(row, "--mark") !== color(document.documentElement, "--" + tokens[name])) found.push(name + " row: color " + color(row, "--mark"));
            const cells = [...row.children];
            if (cells.length !== heads.length) found.push(name + " row: " + cells.length + " cells under " + heads.length + " headers");
            else cells.forEach((cell, at) => {
              const off = cell.getBoundingClientRect().left - heads[at].getBoundingClientRect().left;
              if (Math.abs(off) > 1) found.push(name + " row: " + (heads[at].textContent || "first") + " cell starts " + off.toFixed(1) + " px from its header");
            });
          }
        }
        const chips = [...document.querySelectorAll("main .chips .chip")];
        for (const chip of chips) {
          const name = chip.firstChild.textContent;
          const display = getComputedStyle(chip).display;
          if (display !== getComputedStyle(chips[0]).display) found.push(name + " chip: display " + display);
          if (tokens[name] && color(chip, "--mark") !== color(document.documentElement, "--" + tokens[name])) found.push(name + " chip: color " + color(chip, "--mark"));
        }
        if (!seen.has("Blocked") || (${mixed} && seen.size < 2)) found.push("the rows are only: " + [...seen].join(", "));
        return [...new Set(found)].slice(0, 12);
      })()`;
      const check = async (where, mixed = true) => {
        const found = await page.js(problems(mixed));
        assert(found.length === 0, `${where}: ${found.join("; ")}`);
      };
      await page.waitFor("allowed and blocked requests", rows(`(seen) => seen.includes("Blocked /deny") && seen.includes("Allowed /")`));
      assert((await page.js(`document.querySelectorAll("main .chips .chip").length`)) >= 3, "the chips of the decisions are missing");
      const look = await page.js(`document.documentElement.dataset.theme ?? null`);
      for (const theme of ["light", "dark"]) {
        await page.js(`document.documentElement.dataset.theme = ${JSON.stringify(theme)}`);
        await check(`Events, ${theme}`);
      }
      await page.js(`(() => { const look = ${JSON.stringify(look)}; if (look) document.documentElement.dataset.theme = look; else delete document.documentElement.dataset.theme; })()`);

      // Too narrow for the table: the rows stack, each cell says what it is
      // by its label, and the page itself never scrolls sideways.
      const wide = await page.js("innerWidth");
      await page.send("Emulation.setDeviceMetricsOverride", { width: 480, height: 900, deviceScaleFactor: 1, mobile: false });
      try {
        await page.waitFor("the rows stacked", `innerWidth === 480 && getComputedStyle(document.querySelector("main tr.event-row")).display === "grid"`);
        const unlabelled = await page.js(`[...document.querySelectorAll("main tr.event-row")].flatMap((row) => [...row.children].filter((cell) => cell.textContent.trim() && !cell.dataset.label).map((cell) => cell.className)).length`);
        assert(unlabelled === 0, `${unlabelled} cells of a stacked row have no label`);
        assert(await page.js(`document.documentElement.scrollWidth <= innerWidth`), `the page scrolls sideways at 480 pixels: ${await page.js(WIDE_NODES)}`);
      } finally {
        await page.send("Emulation.clearDeviceMetricsOverride");
      }
      // The page gets its width back a moment after the answer.
      await page.waitFor("the wide page again", `innerWidth === ${wide}`);

      // The details of a blocked row open and close from the keyboard.
      const enter = async () => {
        await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
        await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
      };
      const blocked = (open) => `[...document.querySelectorAll("main tr.event-row")].find((one) => one.querySelector(".state").textContent === "Blocked" && one.querySelector(".toggle").getAttribute("aria-expanded") === "${open}")`;
      await page.js(`document.querySelectorAll('main tr.event-row .toggle[aria-expanded="true"]').forEach((one) => one.click())`);
      await page.waitFor("closed rows", `!document.querySelector("main tr.more")`);
      await page.js(`${blocked(false)}.querySelector(".toggle").focus()`);
      await enter();
      await page.waitFor("the details under the blocked row", `(() => {
        const more = ${blocked(true)}?.nextElementSibling;
        if (!more?.matches("tr.more") || getComputedStyle(more).display !== "table-row" || !more.innerText.includes("Blocked on route app, status 403")) return false;
        const [cell, table] = [more.firstElementChild.getBoundingClientRect(), more.closest("table").getBoundingClientRect()];
        return Math.abs(cell.left - table.left) <= 1 && Math.abs(cell.right - table.right) <= 1;
      })()`);
      await check("Events, with open details");
      await page.js(`${blocked(true)}.querySelector(".toggle").focus()`);
      await enter();
      await page.waitFor("the details to close", `!document.querySelector("main tr.more")`);

      await page.click("Overview", "nav a");
      // Only the page of the events has the chips.
      await page.waitFor("the latest blocked requests", `!document.querySelector("main .chips") && ${rows(`(seen) => seen.includes("Blocked /deny")`)}`, FLEET_WAIT);
      await check("Overview", false);
      await page.click("Events", "nav a");
      await page.waitFor("the events again", `!!document.querySelector("main .chips") && ${rows(`(seen) => seen.includes("Blocked /deny") && seen.includes("Allowed /")`)}`, FLEET_WAIT);
    });

    await legacy("filters are added, excluded and kept in the address", async () => {
      await page.waitFor("all requests", rows(`(seen) => seen.includes("Allowed /")`));
      await press("main tr.event-row .picks button", "Without Path /deny");
      await page.waitFor("no request for /deny", rows(`(seen) => seen.length > 0 && !seen.some((one) => one.endsWith("/deny"))`));
      assert((await page.js(`document.querySelector(".pill").innerText`)).includes("Path is not /deny"), "the filter has no pill");
      assert((await page.js("location.hash")).includes("is_not"), "the address does not hold the filter");
      await press("main .pill button", "Remove filter Path");
      await press("main button.add-filter", "Add filter");
      await fill("filter-field", "client");
      await fill("filter-value", "127.0.0.0/8");
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("the requests of a network", rows(`(seen) => seen.includes("Blocked /deny") && document.querySelector(".pill")?.innerText.includes("127.0.0.0/8")`));
      await page.js(`[...document.querySelectorAll(".pill button")].find((one) => one.getAttribute("aria-label")?.startsWith("Remove")).click()`);
    });

    await legacy("a trace ID finds its one request", async () => {
      await page.js(`document.querySelector("main tr.more") ?? document.querySelector("main tbody .toggle").click()`);
      const id = /Trace ID\s+(a[0-9a-f]{15})/.exec(await page.js(`document.querySelector("main tr.more").innerText`))?.[1];
      assert(id, "the details show no trace ID");
      await press("main button.add-filter", "Add filter");
      await fill("filter-field", "trace");
      // The last digit is a check digit, so another one there is a typing mistake.
      await fill("filter-value", id.slice(0, 15) + (id.endsWith("0") ? "1" : "0"));
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("the hint", `document.getElementById("filter-value-wrong")?.textContent.includes("is not a trace ID") && document.getElementById("filter-value").getAttribute("aria-invalid") === "true"`);
      await fill("filter-value", ` ${id.toUpperCase()} `);
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("one request", rows(`(seen) => seen.length === 1 && document.querySelector(".pill")?.innerText.includes("${id}")`));
      await press("main .pill button", "Remove filter Trace ID");
    });

    await legacy("a trace ID that is not found offers the whole history", async () => {
      // An ID of the right form: 7 bytes and their CRC-8 with the polynomial 0x07.
      let crc = 0;
      const start = "a0000000000000";
      for (let at = 0; at < 14; at += 2) {
        crc ^= parseInt(start.slice(at, at + 2), 16);
        for (let bit = 0; bit < 8; bit++) crc = (crc & 0x80 ? (crc << 1) ^ 7 : crc << 1) & 0xff;
      }
      const id = start + crc.toString(16).padStart(2, "0");
      // A minute that is over, so the stored requests are outside of it.
      const now = Math.floor(Date.now() / 1000);
      await page.js(`location.hash = "#/events?from=${now - 120}&to=${now - 60}&f=" + encodeURIComponent(JSON.stringify(["trace", "is", "${id}"]))`);
      const empty = (wanted) => `(() => { const one = document.querySelector("main .empty"); return !!one && (${wanted})(one.innerText, [...one.querySelectorAll("button")].map((button) => button.textContent), document.querySelector(".period").innerText); })()`;
      await page.waitFor("the offer", empty(`(text, buttons, period) => text.includes("No request with this trace ID in this period") && buttons.join() === "Search all history" && !period.startsWith("Last")`));
      await press("main .empty button", "Search all history");
      await page.waitFor("the causes", empty(`(text, buttons, period) => text.includes("No stored request has this trace ID") && text.includes("outside the stored sample") && text.includes("Oldest stored request:") && !buttons.some((label) => label.startsWith("Search")) && period.includes("Last 366 days")`));
      assert((await page.js(`location.hash`)).includes(`last=${366 * 86400}`), "the address does not hold the period");
      await page.js(`location.hash = "#/events?last=3600"`);
      await page.waitFor("the requests again", rows(`(seen) => seen.length > 1 && !document.querySelector(".pill")`));
    });

    await legacy("new requests appear while a control has the focus", async () => {
      await fill("refresh", "5");
      await page.js(`document.getElementById("refresh").focus()`);
      await get(aPort, "/seen-later", undefined, { "X-App-Version": "2.1", Referer: "https://shop.example/start?private=1" });
      await page.waitFor("the new request", rows(`(seen) => seen.includes("Allowed /seen-later")`), FLEET_WAIT);
    });

    await legacy("a recorded header and the referer work as filters", async () => {
      await page.js(`document.activeElement.blur()`);
      await press("main button.add-filter", "Add filter");
      await fill("filter-field", "header:x-app-version");
      await fill("filter-value", "2.1");
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("the request with the header", rows(`(seen) => seen.length === 1 && seen[0] === "Allowed /seen-later"`));
      await page.js(`document.querySelector("main tbody .toggle").click()`);
      const details = await page.js(`document.querySelector("main tr.more").innerText`);
      assert(details.includes("https://shop.example/start") && !details.includes("private"), `the referer is wrong: ${details}`);
      // A value with a comma stays one value when the filter is changed.
      await page.js(`location.hash = "#/events?last=86400&f=" + encodeURIComponent(JSON.stringify(["header:x-app-version", "is_not", "one, two"]))`);
      await page.waitFor("the filter of the address", `document.querySelector(".pill")?.innerText.includes("one, two")`);
      await page.js(`document.querySelector(".pill .popover button").click()`);
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("the same filter", rows(`(seen) => seen.length > 1 && !document.querySelector(".sheet") && document.querySelector(".pill").innerText.includes("is not one, two")`));
      await press("main .pill button", "Remove filter Header");
    });

    await legacy("the behavior record is clear in the event details", async () => {
      // Ten failed logins of one client: the tenth crosses the stage threshold.
      for (let n = 0; n < 10; n += 1) {
        const answer = await post(aPort, "/login", JSON.stringify({ username: "synthetic-user", password: "wrong" }));
        assert(answer.status === 401, `login ${n} answered ${answer.status}`);
      }
      await page.js(`location.hash = "#/events?last=3600&f=" + encodeURIComponent(JSON.stringify(["path", "is", "/login"]))`);
      await page.waitFor("the failed logins", rows(`(seen) => seen.filter((one) => one === "Allowed /login").length === 10`), FLEET_WAIT);
      await page.waitFor(
        "the behavior row",
        `[...document.querySelectorAll("main tr.event-row")].some((one) => one.innerText.includes("BHV_AUTH_SEEN"))`,
        FLEET_WAIT,
      );
      await page.js(`(() => {
        const row = [...document.querySelectorAll("main tr.event-row")].find((one) => one.innerText.includes("BHV_AUTH_SEEN"));
        row.querySelector(".toggle").click();
        return true;
      })()`);
      const details = await page.js(`document.querySelector("main tr.more").innerText`);
      for (const part of [
        "Behavior analysis",
        "Mode\nShadow",
        "Authentication level 1, detect",
        "BHV_AUTH_SEEN",
        "Authentication: 50",
        "auth-failure-burst",
        "10 samples",
      ]) {
        assert(details.includes(part), `the behavior details do not say "${part}": ${details}`);
      }
      await page.js(`location.hash = "#/events?last=3600"`);
      await page.waitFor("the requests again", rows(`(seen) => seen.length > 1 && !document.querySelector(".pill")`));
    });

    await legacy("the analytics count, group and filter the requests", async () => {
      await page.click("Analytics", "nav a");
      await page.waitFor("the chart", `document.body.innerText.includes("Requests over time") && !!document.querySelector(".chart svg path.line")`, FLEET_WAIT);
      await page.js(`document.querySelector(".popover .period").click()`);
      await press(".presets button", "Last 24 hours");
      await page.waitFor("the numbers of a day", `document.querySelector(".chart .frame svg")?.getAttribute("aria-label").startsWith("Requests per 15 minutes")`);
      await page.js(`document.querySelector(".popover .period").click()`);
      await page.js(`document.getElementById("amount").value = "20"; document.getElementById("unit").value = "minute"; document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("the last 20 minutes", `document.querySelector(".period").innerText.includes("Last 20 minutes") && document.querySelector(".chart .frame svg")?.getAttribute("aria-label").startsWith("Requests per 10 seconds")`);
      await fill("by", "replica");
      await page.waitFor("both proxies in the legend", `["proxy-a", "proxy-b"].every((name) => document.querySelector(".legend").innerText.includes(name))`);
      await press("main [role=tab]", "Attacks");
      await page.waitFor("the bars", `!!document.querySelector(".chart svg .bars rect")`);
      await press(".ranked .picks button", "Without Path /deny");
      await page.waitFor("nothing left", `document.body.innerText.includes("Nothing matches the filters")`);
      await press("main .pill button", "Remove filter Path");
      await page.waitFor("the bars again", `!!document.querySelector(".chart svg .bars rect")`);
    });

    await legacy("the profile changes the look and the password", async () => {
      await page.js(`document.querySelector(".who .me").click()`);
      await page.waitFor("the own session", `document.querySelector("main table")?.innerText.includes("This browser")`);
      await page.js(`(() => { const one = document.getElementById("theme"); one.value = "dark"; one.dispatchEvent(new Event("change")); })()`);
      assert((await page.js("document.documentElement.dataset.theme")) === "dark", "the look did not change");
      assert((await page.js(`getComputedStyle(document.body).colorScheme`)) === "dark", "the page is not dark");
      const next = randomBytes(12).toString("hex");
      await page.fill("#current", passwords.approver);
      await page.fill("#new", next);
      await page.fill("#again", next);
      await page.js(`document.querySelector("main form").requestSubmit()`);
      await page.waitFor("the confirmation", `document.getElementById("notice").innerText.includes("The password is changed.")`);
      // The session of this browser goes on, and the new password signs in.
      await page.click("Sign out", "button");
      await signIn(page, "approver", next);
      passwords.approver = next;
      await page.waitFor("the pages", SIGNED_IN);
    });

    await legacy("an approver sees no settings and an admin signs in", async () => {
      assert(!(await page.js(`[...document.querySelectorAll("a[href^='#/']")].map((one) => one.textContent).join(" ")`)).includes("Settings"), "an approver sees the settings");
      await signOut(page);
      await signIn(page, "root", passwords.root);
    });

    if (ONLY_WALK) {
      await page.send("Page.navigate", { url: `https://127.0.0.1:${adminPort}/` });
      await signIn(page, "root", passwords.root);
    }
    await walk(walkContext, [membersWalk]);
    if (ONLY_WALK) await traffic(walkContext);
    await walk(walkContext, [mapWalk, settingsWalk, blocksWalk]);
    await signOut(page);
    await signIn(page, "editor", passwords.editor);
    await walk(walkContext, [domainsWalk, policyWalk]);
    if (ONLY_WALK) {
      failed = false;
      console.log("\npassed (walk only)");
      return;
    }
    await legacy("a rule is written with the form and read back from the text", async () => {
      await page.js(`location.hash = "#/statistics?last=3600&f=" + encodeURIComponent(JSON.stringify(["path", "starts_with", "/admin"])) + "&f=" + encodeURIComponent(JSON.stringify(["decision", "is", "block"]))`);
      await page.waitFor("the filters", `document.querySelectorAll(".filters-on .pill").length === 2`);
      await page.clickLabel("More for these filters", "main");
      await page.click("Make a rule", "main [role=menuitem]");
      await page.waitFor("the form with the filter", `document.querySelector("dialog .condition input.wide")?.value === "/admin"`);
      assert((await page.js(`document.getElementById("notice").innerText`)).includes("Left out: Decision"), "what was left out is not said");
      await page.fill("#rule-id", "from-the-form");
      await page.fill("#rule-reason", "FROM_THE_FORM");
      await page.click("Count matches", "dialog button");
      await page.waitFor("the count", `/About [\\d,.]+ of [\\d,.]+ requests/.test(document.querySelector("dialog").innerText)`);
      await page.js(`document.querySelector("dialog form").requestSubmit()`);
      await page.waitFor("the checked draft", `document.querySelector("main").innerText.includes("The policy compiles")`);
      const text = await page.js(`document.getElementById("policy-text").value`);
      assert(text.includes('rule "from-the-form" mode="shadow" {') && text.includes('path prefix="/admin"') && text.includes('action "block" status=403 reason="FROM_THE_FORM"'), "the rule is not in the text");
      await page.waitFor("the rule in the list", `[...document.querySelectorAll("main tbody tr")].some((one) => one.children[0].innerText === "from-the-form")`);
      await page.clickLabel("Change rule from-the-form", "main");
      await page.waitFor("the rule in the form", `document.querySelector("dialog .condition input.wide")?.value === "/admin" && document.getElementById("rule-reason").value === "FROM_THE_FORM"`);
      await page.click("Cancel", "dialog button");
      await page.clickLabel("Discard draft", "main");
      await page.waitFor("the question", `document.querySelector("dialog[open] h2")?.textContent === "Discard draft"`);
      await page.js(`document.querySelector("dialog[open] #confirm-password")?.value; document.querySelector("dialog[open] form").requestSubmit(); true`);
      await page.waitFor("the draft is gone", `!document.querySelector("dialog[open]")`);
    });

    await legacy("upstreams in a change are shown, approved and brought back with a version", async () => {
      const address = `127.0.0.1:${app}`;
      const shows = (...texts) => `(() => { const text = document.querySelector("main")?.textContent ?? ""; return ${JSON.stringify(texts)}.every((one) => text.includes(one)); })()`;
      const base = await page.js(`(async () => (await (await import("/app.js")).api("GET", "policy")).version.sequence)()`);
      await page.js(`location.hash = "#/policy/edit"`);
      await page.waitFor("the form for upstreams", `!!document.getElementById("upstream-name")`);
      assert(await page.js(shows("Allowed networks: 127.0.0.0/8")), "the networks are not shown");
      const set = async (name, value) => {
        await page.fill("#upstream-name", name);
        await page.fill("#upstream-address", value);
        await page.js(`document.getElementById("upstream-name").form.requestSubmit()`);
      };
      // A host name is refused on the page, an address outside the networks by the admin role.
      await set("app", "app.internal:80");
      await page.waitFor("the refusal of a name", `document.getElementById("upstream-address-wrong")?.textContent.includes("Use an IP address and a port")`);
      assert(!(await page.js(shows("What changes in the upstreams"))), "a refused upstream is in the draft");
      await set("app", "192.0.2.1:80");
      await page.waitFor("the draft with the upstream", shows("What changes in the upstreams", "192.0.2.1:80"));
      await page.fill("#summary", "Move the app");
      await page.click("Propose change", "main button");
      await page.waitFor("the refusal of the admin role", shows("outside the allowed networks"));
      await set("app", address);
      await page.waitFor("the corrected draft", `!document.querySelector("main").innerText.includes("192.0.2.1:80")`);
      await page.click("Propose change", "main button");
      await page.waitFor("the page of the change", `location.hash.startsWith("#/changes/")`);
      const id = Number(await page.js(`location.hash.split("/")[2]`));
      await page.waitFor("the upstreams of the change", shows("Move the app", "Upstreams of the proxies", "From the file of each proxy", address, "moves the traffic"));
      await signOut(page);
      await signIn(page, "approver", passwords.approver);
      await page.js(`location.hash = "#/changes/${id}"`);
      await page.waitFor("the approve button", `[...document.querySelectorAll("button")].some((one) => one.textContent.trim() === "Approve")`);
      await page.click("Approve", "main button");
      await page.waitFor("the approved state", `[...document.querySelectorAll(".state")].some((one) => one.textContent.trim() === "Approved")`);
      await page.js(`location.hash = "#/policy?tab=upstreams"`);
      await page.waitFor("the upstreams of the active version", shows(`Version ${base + 1} is active`, address));
      await waitFor("a proxy that still answers", async () => (await get(aPort, "/")).status === 200, FLEET_WAIT);
      // Going back to the version before brings its upstreams, which are none.
      await signOut(page);
      await signIn(page, "editor", passwords.editor);
      await page.js(`location.hash = "#/policy/version/${base}"`);
      await page.waitFor("the older version", `[...document.querySelectorAll("main button")].some((one) => one.textContent.trim() === "Propose again")`);
      assert(!(await page.js(shows("Upstreams of the proxies"))), "a version without upstreams shows a list of them");
      await page.click("Propose again", "main button");
      await page.waitFor("the draft with the upstreams", shows("What changes in the upstreams", "From the file of each proxy", address));
      await page.click("Propose change", "main button");
      await page.waitFor("the change that takes them away", shows(`Return to version ${base}`, "Upstreams of the proxies", address, "From the file of each proxy"));
    });

    // Sequence flows. An editor draws a flow of three steps with the keyboard
    // and with the pointer, the admin role marks a broken step, and the flow
    // goes through the draft, a proposal and an approval like any change.
    const key = (name, modifiers = 0) => {
      const codes = { Enter: [13, "\r"], ArrowLeft: [37], ArrowRight: [39], Delete: [46], z: [90] };
      const [code, text] = codes[name];
      return page.send("Input.dispatchKeyEvent", { type: text ? "keyDown" : "rawKeyDown", key: name, code: name.length === 1 ? `Key${name.toUpperCase()}` : name, windowsVirtualKeyCode: code, modifiers, ...(text ? { text } : {}) }).then(() => page.send("Input.dispatchKeyEvent", { type: "keyUp", key: name, windowsVirtualKeyCode: code, modifiers }));
    };
    const pointer = (type, [x, y]) => page.send("Input.dispatchMouseEvent", { type, x, y, button: type === "mouseMoved" ? "none" : "left", buttons: type === "mousePressed" ? 1 : 0, clickCount: 1 });
    const dragTo = async (from, to) => {
      await pointer("mouseMoved", from);
      await pointer("mousePressed", from);
      for (let at = 1; at <= 6; at += 1) await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: from[0] + ((to[0] - from[0]) * at) / 6, y: from[1] + ((to[1] - from[1]) * at) / 6, button: "left", buttons: 1 });
      await pointer("mouseReleased", to);
    };
    const middleOf = (expression) => page.js(`(() => { const box = (${expression}).getBoundingClientRect(); return [box.left + box.width / 2, box.top + box.height / 2]; })()`);
    const cards = () => page.js(`[...document.querySelectorAll(".flow-card")].map((one) => one.getAttribute("aria-label"))`);
    const card = (name) => `[...document.querySelectorAll(".flow-card")].find((one) => one.querySelector(".flow-name strong").textContent === ${JSON.stringify(name)})`;
    const choose = (id, value) => page.js(`(() => { const one = document.getElementById(${JSON.stringify(id)}); one.value = ${JSON.stringify(value)}; if (one.value !== ${JSON.stringify(value)}) throw new Error("no option " + ${JSON.stringify(value)} + " in " + ${JSON.stringify(id)}); one.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`);
    const focusOn = (expression) => page.js(`(${expression}).focus(), true`);
    const checked = `document.querySelector(".flow-canvas").dataset.checked === "yes"`;
    let flowChange = 0;

    await legacy("an editor draws a flow of three steps by keyboard and by pointer", async () => {
      // The routes of the journey come first, as a draft of the policy.
      await page.js(`location.hash = "#/policy/edit"`);
      await page.waitFor("the editor", `!!document.getElementById("policy-text")`);
      const text = await page.js(`document.getElementById("policy-text").value`);
      const routes = ["start", "confirm", "submit"].map((name) => `route "flow-${name}" {\n    match method="POST" path="/flow/${name}"\n    upstream "app"\n    on-engine-error "fail-closed"\n}\n\n`).join("");
      assert(text.includes('route "app" {'), "the policy has no route app");
      await page.fill("#policy-text", text.replace('route "app" {', `${routes}route "app" {`));
      await leaveAsking(page, "Sequence flows", "nav a");
      await page.waitFor("the empty list", `document.querySelector("main .empty")?.innerText.includes("No flow yet")`);
      await page.click("New flow", "main a");
      await page.waitFor("the gallery of starting points", `location.hash === "#/flows/new" && document.querySelectorAll("a.flow-shape").length === 6`);
      await page.click("An empty flow", "a.flow-shape");
      await page.waitFor("the routes of the draft", `location.hash === "#/flows/new?template=empty" && !!document.getElementById("flow-add-flow-start")`);
      // The route app names no method, so it cannot be a step: no Add, no drag, and it says why.
      const open = "This route matches every method. A step needs a route that names its method.";
      await page.waitFor("the route without a method that is no step", `(() => { const card = document.querySelector('.flow-op[data-route="app"]'); return !!card && !document.getElementById("flow-add-app") && !card.querySelector(".flow-grip") && card.querySelector(".flow-op-note")?.textContent === ${JSON.stringify(open)}; })()`);

      // By keyboard: a route becomes the first step, and each next step follows the one before.
      await focusOn(`document.getElementById("flow-add-flow-start")`);
      await key("Enter");
      // The focus goes to the card of a new step. The next key waits for that.
      await page.waitFor("the first step", `document.querySelectorAll(".flow-card").length === 1 && document.getElementById("step-id")?.value === "start" && document.activeElement === ${card("start")}`);
      for (const [name, count] of [["confirm", 2], ["submit", 3]]) {
        await choose("step-next-route", `flow-${name}`);
        await focusOn(`document.getElementById("step-next-add")`);
        await key("Enter");
        await page.waitFor(`the step ${name}`, `document.querySelectorAll(".flow-card").length === ${count} && document.getElementById("step-id")?.value === ${JSON.stringify(name)} && document.activeElement === ${card(name)}`);
      }
      const drawn = ["Step start, route flow-start, runs at any time", "Step confirm, route flow-confirm, runs after start", "Step submit, route flow-submit, runs after confirm"];
      assert((await cards()).join("|") === drawn.join("|"), `the keyboard drew: ${(await cards()).join(" | ")}`);
      // The arrow keys follow the wires, and Enter opens a step.
      await page.waitFor("the focus on the new card", `document.activeElement === ${card("submit")}`);
      await key("ArrowLeft");
      await page.waitFor("the focus on confirm", `document.activeElement === ${card("confirm")}`);
      await key("ArrowRight");
      await key("ArrowLeft");
      await key("ArrowLeft");
      await page.waitFor("the focus on start", `document.activeElement === ${card("start")}`);
      await key("Enter");
      await page.waitFor("the step in the settings", `document.activeElement?.id === "step-id" && document.activeElement.value === "start"`);
      // The list is the same flow. It connects and takes a connection away.
      await page.click("List", ".flow-bar button");
      await page.waitFor("the list", `document.querySelectorAll(".flow-steps tbody tr").length === 3`);
      const key3 = await page.js(`document.querySelector('.flow-steps tr[data-step="submit"] select[id$="-who"]').id.replace("-who", "")`);
      await choose(`${key3}-who`, await page.js(`[...document.getElementById("${key3}-who").options].find((one) => one.textContent === "start").value`));
      await page.click("Require", `.flow-steps tr[data-step="submit"] button`);
      await page.waitFor("two requirements", `(${card("submit")}).getAttribute("aria-label").includes("runs after confirm and start")`);
      await page.js(`[...document.querySelectorAll('.flow-steps tr[data-step="submit"] .flow-chip button')].find((one) => one.getAttribute("aria-label") === "submit no longer requires start").click(), true`);
      await page.waitFor("one requirement", `(${card("submit")}).getAttribute("aria-label").endsWith("runs after confirm")`);
      await page.click("Canvas", ".flow-bar button");

      // Undo takes the last step back, twice with the list change. The pointer draws it again.
      await focusOn(`document.querySelector(".flow-canvas")`);
      for (let turns = 0; turns < 6 && (await cards()).length === 3; turns += 1) await key("z", 2);
      assert((await cards()).length === 2, `undo left: ${(await cards()).join(" | ")}`);
      await page.js(`document.querySelector('.flow-op[data-route="flow-submit"]').scrollIntoView({ block: "nearest", inline: "nearest" }), true`);
      const field = await page.js(`(() => { const box = document.querySelector(".flow-canvas").getBoundingClientRect(); return [box.left, box.top, box.width, box.height]; })()`);
      // The list of routes is drawn again while the route is held, as it is when a check of the flow comes back.
      // The drag goes on, and ends where the pointer lets go.
      const held = await middleOf(`document.querySelector('.flow-op[data-route="flow-submit"] strong')`);
      const drop = [field[0] + field[2] - 150, field[1] + field[3] - 90];
      const part = (at) => page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: held[0] + ((drop[0] - held[0]) * at) / 6, y: held[1] + ((drop[1] - held[1]) * at) / 6, button: "left", buttons: 1 });
      await pointer("mouseMoved", held);
      await pointer("mousePressed", held);
      for (let at = 1; at <= 3; at += 1) await part(at);
      await page.waitFor("the ghost of the route", `!!document.querySelector(".flow-ghost")`);
      await page.js(`(() => { document.querySelector('.flow-op[data-route="flow-submit"]').setAttribute("data-held", ""); const find = document.getElementById("flow-find"); find.value = "flow-su"; find.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`);
      await page.waitFor("the list of routes drawn again", `!document.querySelector(".flow-op[data-held]") && document.querySelectorAll(".flow-op").length === 1`);
      for (let at = 4; at <= 6; at += 1) await part(at);
      await pointer("mouseReleased", drop);
      await page.waitFor("the dropped step", `document.querySelectorAll(".flow-card").length === 3 && (${card("submit")})?.getAttribute("aria-label").endsWith("runs at any time")`);
      assert(await page.js(`!document.querySelector(".flow-ghost") && document.querySelector(".flow-landing").hidden`), "the ghost of the route stayed");
      await page.js(`(() => { const find = document.getElementById("flow-find"); find.value = ""; find.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`);
      await page.waitFor("every route in the list again", `document.querySelectorAll(".flow-op").length === 5`);
      await dragTo(await middleOf(`(${card("confirm")}).querySelector(".flow-out")`), await middleOf(card("submit")));
      await page.waitFor("the drawn wire", `(${card("submit")}).getAttribute("aria-label").endsWith("runs after confirm") && document.querySelectorAll("path.flow-wire").length === 2`);
      assert((await page.js(`document.querySelector(".flow-inspector h2").textContent`)) === "Requirement", "the new wire is not selected");
      // A wire that would close a circle is refused, and says why.
      const [out, back] = [await middleOf(`(${card("submit")}).querySelector(".flow-out")`), await middleOf(card("start"))];
      await pointer("mouseMoved", out);
      await pointer("mousePressed", out);
      for (const part of [0.5, 0.9, 1]) await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: out[0] + (back[0] - out[0]) * part, y: out[1] + (back[1] - out[1]) * part, button: "left", buttons: 1 });
      await page.waitFor("the refusal of a circle", `document.querySelector(".flow-hint").textContent.startsWith("Would make a cycle") && (${card("start")}).classList.contains("is-denied")`);
      await pointer("mouseReleased", back);
      await page.waitFor("the end of the wire", `!document.querySelector(".flow-wire.is-temp") && document.querySelector(".flow-hint").hidden`);
      assert((await cards()).join("|") === drawn.join("|"), `the pointer drew: ${(await cards()).join(" | ")}`);
      // A card moves to the grid.
      const before = await page.js(`(${card("start")}).style.translate`);
      const grip = await page.js(`(() => { const box = (${card("start")}).getBoundingClientRect(); return [box.left + 30, box.top + 12]; })()`);
      await dragTo(grip, [grip[0] + 6, grip[1] + 53]);
      await page.waitFor("the moved card", `(${card("start")}).style.translate !== ${JSON.stringify(before)}`);
      const place = (await page.js(`(${card("start")}).style.translate`)).split(" ").map((one) => Number.parseFloat(one));
      assert(place.every((one) => one % 20 === 0), `the card is not on the grid: ${place}`);
      await page.waitFor("the check of the admin role", `${checked} && document.querySelector(".flow-strip").innerText.includes("No problem")`);
    });

    await legacy("the admin role marks a broken step on its card", async () => {
      await pointer("mouseMoved", await middleOf(`(${card("submit")}).querySelector(".flow-name")`));
      await pointer("mousePressed", await middleOf(`(${card("submit")}).querySelector(".flow-name")`));
      await pointer("mouseReleased", await middleOf(`(${card("submit")}).querySelector(".flow-name")`));
      await page.waitFor("the step in the settings", `document.getElementById("step-id")?.value === "submit"`);
      brokenFlows += 1;
      await page.fill("#step-id", "confirm");
      // The page marks it at once, and the words of the admin role take the place of its own.
      await page.waitFor("the mark of the page", `[...document.querySelectorAll(".flow-card.has-problem")].length >= 1`);
      const said = "The step id is used more than once in this flow.";
      await page.waitFor("the problem of the admin role on the card", `${checked} && [...document.querySelectorAll(".flow-card.has-problem")].some((one) => one.getAttribute("aria-label").includes(${JSON.stringify(said)}) && one.querySelector(".flow-mark"))`);
      for (const place of [".flow-strip", ".flow-inspector"]) {
        assert(await page.js(`document.querySelector(${JSON.stringify(place)}).innerText.includes(${JSON.stringify(said)})`), `the problem is not in ${place}: ${await page.js(`document.querySelector(${JSON.stringify(place)}).innerText`)}`);
      }
      await page.fill("#step-id", "submit");
      await page.waitFor("the flow without a problem", `${checked} && !document.querySelector(".flow-card.has-problem") && document.querySelector(".flow-strip").innerText.includes("No problem")`);
    });

    await legacy("an editor counts the tries of a step, gives the flow a budget and closes a path", async () => {
      const inspector = (words) => `document.querySelector(".flow-inspector").innerText.includes(${JSON.stringify(words)})`;
      // The step that is selected takes tries, with the bound of the compiler.
      await page.waitFor("the tries of the step", `document.getElementById("step-id")?.value === "submit" && document.getElementById("step-tries")?.value === ""`);
      await page.fill("#step-tries", "256");
      await page.waitFor("the bound of the tries", `${inspector("Tries are 1 to 255 requests.")} && !!(${card("submit")}).classList.contains("has-problem")`);
      await page.fill("#step-tries", "3");
      await page.waitFor("the tries of the step taken", `${checked} && !document.querySelector(".flow-card.has-problem") && document.getElementById("step-tries").value === "3"`);
      // A step that starts a journey counts none, so it has no such field.
      for (const where of ["mouseMoved", "mousePressed", "mouseReleased"]) await pointer(where, await middleOf(`(${card("start")}).querySelector(".flow-name")`));
      await page.waitFor("the entry step in the settings", `document.getElementById("step-id")?.value === "start"`);
      assert(await page.js(`!document.getElementById("step-tries")`), "an entry step offers tries");
      // The settings of the flow: a budget, with its bound.
      await page.js(`document.getElementById("flow-back").click(), true`);
      await page.waitFor("the settings of the flow", `document.querySelector(".flow-inspector h2").textContent === "Flow" && !!document.getElementById("flow-budget")`);
      await page.js(`[...document.querySelectorAll(".flow-inspector details")].forEach((one) => (one.open = true)), true`);
      // A field says what is wrong with it once it was left, as every field of the settings does.
      await page.fill("#flow-budget", "70000");
      await page.js(`document.getElementById("flow-budget").dispatchEvent(new Event("blur")), true`);
      await page.waitFor("the bound of the budget", `document.getElementById("flow-budget-wrong")?.textContent === "A budget is 1 to 65535 requests." && !document.querySelector(".flow-strip").innerText.includes("No problem")`);
      await page.fill("#flow-budget", "40");
      await page.waitFor("the budget taken", `${checked} && document.getElementById("flow-budget").value === "40" && document.getElementById("flow-budget-wrong").hidden && document.querySelector(".flow-strip").innerText.includes("No problem")`);
      // A guard: a path that has to start with a slash, and a route that stays open.
      assert(await page.js(`!document.getElementById("guard-0-prefix")`), "the flow has a guard already");
      await page.js(`document.getElementById("guard-add").click(), true`);
      await page.waitFor("the guard", `!!document.getElementById("guard-0-prefix") && !!document.getElementById("guard-0-add")`);
      await page.fill("#guard-0-prefix", "flow");
      await page.waitFor("the refusal of a path without a slash", inspector("Guard 1: the path starts with a slash, such as /checkout."));
      await page.fill("#guard-0-prefix", "/flow/");
      await page.fill("#guard-0-host", "http://shop.example");
      await page.waitFor("the refusal of a host with a scheme", inspector("Guard 1: the host is a name such as shop.example.com, without a scheme or a path."));
      await page.fill("#guard-0-host", "");
      // A step of the flow is never outside, so it is not offered. The route beside the steps is.
      const offered = await page.js(`[...document.getElementById("guard-0-add").options].map((one) => one.value).filter(Boolean)`);
      assert(offered.includes("app") && !offered.some((id) => id.startsWith("flow-")), `the guard offers: ${offered.join(", ")}`);
      await choose("guard-0-add", "app");
      await page.waitFor("the open route", `document.getElementById("guard-0-open-0")?.getAttribute("aria-label") === "Route app no longer stays open"`);
      await page.waitFor("the note on a guard in shadow", inspector("In shadow mode a guard records a request beside the steps and refuses nothing."));
      // A second guard comes and goes.
      await page.js(`document.getElementById("guard-add").click(), true`);
      await page.waitFor("the second guard", `!!document.getElementById("guard-1-prefix")`);
      await page.js(`document.getElementById("guard-1-remove").click(), true`);
      await page.waitFor("one guard again", `!document.getElementById("guard-1-prefix") && document.getElementById("guard-0-prefix").value === "/flow/"`);
      // A flow for all proxies says what happens while the store is away. The proxies of this test have no store, so it goes back.
      assert(await page.js(`document.getElementById("flow-scope").value === "local" && !document.getElementById("flow-store-error")`), "a new flow is shared already");
      await choose("flow-scope", "global");
      await page.waitFor("the choice for a store that is away", `document.getElementById("flow-store-error")?.value === "local"`);
      await choose("flow-store-error", "refuse");
      await page.waitFor("the refusal while the store is away", `document.getElementById("flow-store-error")?.value === "refuse" && ${inspector("503")}`);
      await choose("flow-scope", "local");
      await page.waitFor("the flow of one proxy again", `document.getElementById("flow-scope").value === "local" && !document.getElementById("flow-store-error")`);
      await page.waitFor("the check of the admin role", `${checked} && !document.querySelector(".flow-card.has-problem") && document.querySelector(".flow-strip").innerText.includes("No problem")`);
    });

    await legacy("the flow is saved to the draft, proposed and approved", async () => {
      // Leaving with changes that are not saved asks once.
      await page.click("Events", "nav a");
      await page.waitFor("the question", `document.querySelector("dialog[open] h2")?.textContent === "Leave this page"`);
      await page.click("Cancel", "dialog[open] button");
      await page.waitFor("the dialog closed", `!document.querySelector("dialog[open]")`);
      assert(await page.js(`location.hash === "#/flows/new?template=empty" && document.querySelectorAll(".flow-card").length === 3`), `the page did not stay: ${await page.js("location.hash")}`);
      await page.click("Save draft", "main button");
      await page.waitFor("the saved flow", `location.hash === "#/flows/flow" && document.querySelector("main").innerText.includes("Saved to your draft")`);
      await page.click("Open the draft", "main a");
      await page.waitFor("the draft", `!!document.getElementById("policy-text")`);
      const text = await page.js(`document.getElementById("policy-text").value`);
      for (const part of ['flow "flow" {\n    mode "shadow"', '    budget 40\n    guard path-prefix="/flow/" { open "app" }\n    step "start"', 'step "confirm" route="flow-confirm" { after "start"; at ', 'step "submit" route="flow-submit" { after "confirm"; tries 3; at ']) {
        assert(text.includes(part), `the draft has no ${part}:\n${text.slice(text.indexOf('flow "flow"'))}`);
      }
      await page.fill("#summary", "Add the flow");
      await page.click("Propose change", "main button");
      await page.waitFor("the page of the change", `location.hash.startsWith("#/changes/") && document.querySelector("main h1")?.innerText.includes("Add the flow")`);
      flowChange = Number(await page.js(`location.hash.split("/")[2]`));
      await signOut(page);
      await signIn(page, "approver", passwords.approver);
      await page.js(`location.hash = "#/changes/${flowChange}"`);
      await page.waitFor("the approve button", `[...document.querySelectorAll("main button")].some((one) => one.textContent.trim() === "Approve")`);
      await page.click("Approve", "main button");
      await page.waitFor("the approved state", `[...document.querySelectorAll(".state")].some((one) => one.textContent.trim() === "Approved")`);
      // After a reload the active policy has the flow, in shadow mode.
      await page.js(`window.beforeReload = true`);
      await page.send("Page.reload", {});
      await page.waitFor("the page again", `!window.beforeReload && ${SIGNED_IN}`);
      await page.click("Sequence flows", "nav a");
      await page.waitFor("the flow in the list", `(() => { const row = [...document.querySelectorAll("main tbody tr")].find((one) => one.querySelector("strong")?.textContent === "flow"); return row?.querySelector(".state")?.textContent === "Shadow" && row.innerText.includes("3 steps: flow-start, flow-confirm, flow-submit"); })()`);
    });

    await legacy("the simulator shows a refusal and sends nothing", async () => {
      await signOut(page);
      await signIn(page, "editor", passwords.editor);
      await page.js(`location.hash = "#/flows/flow"`);
      await page.waitFor("the flow", `document.querySelectorAll(".flow-card").length === 3 && !!document.querySelector(".flow-sim .flow-sim-add")`);
      // A client that starts and then goes straight to the last step.
      await page.click("start", ".flow-sim-steps button");
      await page.click("submit", ".flow-sim-steps button");
      await page.waitFor("the verdicts", `[...document.querySelectorAll(".flow-event[data-request]")].map((one) => one.dataset.verdict).join() === "start,reject"`);
      const lines = await page.js(`[...document.querySelectorAll(".flow-event[data-request]")].map((one) => one.innerText.replace(/\\s+/g, " "))`);
      assert(lines[0].includes("Passed start complete Journey starts"), `the first request: ${lines[0]}`);
      assert(lines[1].includes("Would refuse Strike 1 The client skipped a step."), `the second request: ${lines[1]}`);
      await page.waitFor("the journey on the canvas", `(${card("start")}).classList.contains("is-done") && (${card("start")}).querySelector(".flow-status").textContent === "Complete" && (${card("submit")}).classList.contains("is-refused") && (${card("submit")}).querySelector(".flow-status").textContent === "Would refuse"`);
      const summary = await page.js(`document.querySelector(".flow-sim-end").innerText`);
      const said = summary.split("\n").map((one) => one.trim()).filter(Boolean);
      for (const part of ["2 requests", "1 would be refused", "Complete: start"]) assert(said.includes(part), `the summary is ${JSON.stringify(said)}`);
      // The whole journey in order passes and draws the way it took.
      await page.clickLabel("Clear the script", ".flow-sim");
      for (const name of ["start", "confirm", "submit"]) await page.click(name, ".flow-sim-steps button");
      await page.waitFor("three passes", `[...document.querySelectorAll(".flow-event[data-request]")].map((one) => one.dataset.verdict).join() === "start,pass,pass"`);
      await page.waitFor("the walked wires", `document.querySelectorAll("path.flow-wire.is-walked").length === 2 && document.querySelectorAll(".flow-card.is-done").length === 3`);
      await page.clickLabel("Clear the script", ".flow-sim");
    });

    await legacy("the live view counts what the proxies recorded for the flow", async () => {
      // The proxies get the flow with the approved version. A journey has started when a ticket comes back.
      let ticket = "";
      await waitFor(
        "a ticket from a proxy",
        async () => {
          const answer = await post(aPort, "/flow/start", "{}");
          ticket = [answer.headers["set-cookie"] ?? []].flat().map((one) => one.split(";")[0]).find((one) => one.startsWith("__Host-arkgate-flow-flow=")) ?? "";
          return ticket !== "";
        },
        FLEET_WAIT,
      );
      // This client goes on in order. Another one has no ticket and calls the last step: shadow mode forwards it.
      assert((await post(aPort, "/flow/confirm", "{}", { cookie: ticket })).status === 200, "the second step did not reach the upstream");
      assert((await post(aPort, "/flow/submit", "{}")).status === 200, "shadow mode refused a request");
      await page.js(`location.hash = "#/flows/flow/live"`);
      const count = (name, kind) => `Number((${card(name)})?.querySelector('[data-count="${kind}"]')?.textContent.replace(/\\D/g, "") || 0)`;
      await page.waitFor("the numbers on the steps", `${count("start", "pass")} >= 1 && ${count("confirm", "pass")} >= 1 && ${count("submit", "would")} >= 1`, FLEET_WAIT);
      assert(await page.js(`${count("submit", "refused")} === 0 && ${count("confirm", "would")} === 0`), "shadow mode shows a refusal");
      await page.js(`location.hash = "#/flows/flow/live?tab=causes"`);
      await page.waitFor("the cause in words", `document.querySelector("main").innerText.includes("no-journey") && document.querySelector("main").textContent.includes("The client sent no ticket, or the ticket of a journey that is gone.")`);
      assert(!(await page.js(`document.querySelector("main").innerText.includes("No request reached this flow")`)), "the page says there is no request");
      // A number leads to the requests behind it.
      await page.js(`location.hash = "#/flows/flow/live?tab=steps"`);
      await page.waitFor("the steps", `!!document.querySelector("main tbody a")`);
      await page.js(`[...document.querySelectorAll("main tbody a")].find((one) => one.getAttribute("aria-label")?.endsWith("would be refused at submit")).click(), true`);
      await page.waitFor("the events of the step", `location.hash.startsWith("#/events?") && document.querySelectorAll("main tr.event-row").length >= 1 && [...document.querySelectorAll("main tr.event-row .path")].every((one) => one.textContent === "/flow/submit")`);
      await page.click("Sequence flows", "nav a");
      await page.waitFor("the numbers in the list", `(() => { const row = [...document.querySelectorAll("main tbody tr")].find((one) => one.querySelector("strong")?.textContent === "flow"); return row && row.children[2].innerText.trim() === "0" && Number(row.children[3].innerText.trim()) >= 1 && !row.children[4].innerText.includes("No request"); })()`);
    });

    await legacy("the list saves the flow as a case for the test kit", async () => {
      // The file is made in the page. The test reads what the page hands to the browser and lets nothing be saved.
      await page.js(`(() => {
        window.kitText = null;
        const make = URL.createObjectURL.bind(URL);
        URL.createObjectURL = (blob) => (blob.text().then((text) => (window.kitText = text)), make(blob));
        const click = HTMLAnchorElement.prototype.click;
        HTMLAnchorElement.prototype.click = function () { return this.hasAttribute("download") ? (window.kitName = this.download) : click.call(this); };
        return true;
      })()`);
      await page.js(`document.querySelector('main button[aria-label="Test kit case of flow flow"]').click(), true`);
      await page.waitFor("the case", `typeof window.kitText === "string"`);
      const kit = JSON.parse(await page.js(`window.kitText`));
      assert((await page.js(`window.kitName`)) === "case-flow-flow.json", "the file has another name");
      // The flow is in shadow mode: the steps in order and nothing that has to be refused.
      assert(kit.steps.length === 3 && kit.steps.every((step) => step.name.startsWith("in order:")), `the case has other steps: ${kit.steps.map((step) => step.name).join(", ")}`);
      assert(kit.steps[0].request.path === "/flow/start" && !kit.steps[0].request.cookies, "the first step is not the start without a ticket");
      assert(kit.steps[1].request.cookies["__Host-arkgate-flow-flow"] === "${ticket}" && kit.steps[1].save.ticket.cookie === "__Host-arkgate-flow-flow", "the second step does not carry the ticket");
      await page.waitFor("the note that says what was saved", `document.body.innerText.includes("Saved case-flow-flow.json")`);
    });

    await legacy("a viewer sees the flow and cannot change it", async () => {
      await signOut(page);
      await signIn(page, "viewer", passwords.viewer);
      await page.click("Sequence flows", "nav a");
      await page.waitFor("the list", `[...document.querySelectorAll("main tbody strong")].some((one) => one.textContent === "flow")`);
      const controls = await page.js(`[...document.querySelectorAll("main button, main a.button")].filter((one) => !one.closest("th") && !one.hidden && !(one.getAttribute("aria-label") ?? "").startsWith("About ")).map((one) => one.getAttribute("aria-label") ?? one.textContent.trim())`);
      // Saving the case for the test kit changes nothing, so a viewer has it as well.
      assert(controls.join() === "Open flow flow,Live view of flow flow,Test kit case of flow flow", `the viewer sees: ${controls.join(", ")}`);
      await page.clickLabel("Open flow flow", "main");
      await page.waitFor("the flow", `document.querySelectorAll(".flow-card").length === 3 && !!document.querySelector(".flow-editor.is-readonly")`);
      const state = await page.js(`(() => {
        const main = document.querySelector("main");
        return {
          fields: [...main.querySelectorAll(".flow-inspector input, .flow-inspector select, .flow-inspector .segments button")].filter((one) => !one.disabled).length,
          handles: main.querySelectorAll(".flow-out, .flow-next, .flow-grip, .flow-op button").length,
          buttons: [...main.querySelectorAll("button:not(:disabled)")].map((one) => (one.getAttribute("aria-label") ?? one.textContent).trim()).filter((label) => !["Canvas", "List", "Zoom out", "Zoom in", "Fit", "Arrange", "Select", "Copy the text of the flow", "Clear search and filters"].includes(label) && !/^\\d+%$/.test(label) && !label.startsWith("About ") && !label.startsWith("Sort routes")),
          text: main.textContent,
        };
      })()`);
      assert(state.fields === 0, `${state.fields} settings can be changed`);
      assert(state.handles === 0, `${state.handles} handles are on the page`);
      assert(state.buttons.length === 0, `the viewer sees: ${state.buttons.join(", ")}`);
      assert(state.text.includes("Your account can look at it and cannot change it."), "the page does not say that it is read only");
      // Neither the keyboard nor the pointer changes anything.
      const before = await page.js(`(${card("start")}).style.translate`);
      await focusOn(card("confirm"));
      await key("Delete");
      const grip = await page.js(`(() => { const box = (${card("start")}).getBoundingClientRect(); return [box.left + 30, box.top + 12]; })()`);
      await dragTo(grip, [grip[0] + 80, grip[1] + 60]);
      await page.click("List", ".flow-bar button");
      await page.waitFor("the list", `document.querySelectorAll(".flow-steps tbody tr").length === 3`);
      assert(await page.js(`document.querySelectorAll(".flow-steps button, .flow-steps select, .flow-steps input:not(:disabled)").length === 0`), "the list of a viewer has controls");
      assert((await cards()).length === 3 && (await page.js(`(${card("start")}).style.translate`)) === before, "the viewer changed the flow");
      // The live view is open to a viewer, and does not call a request out of order an attack.
      await page.js(`location.hash = "#/flows/flow/live"`);
      await page.waitFor("the live view", `document.querySelector("main h1")?.innerText === "Flow flow, live" && document.querySelectorAll(".flow-card .flow-counts").length === 3`);
      await page.js(`location.hash = "#/flows/flow/live?tab=causes"`);
      await page.waitFor("the words about a request out of order", `document.querySelector("main").textContent.includes("A request out of order is not by itself an attack.")`);
      await page.js(`location.hash = "#/flows/flow/live?tab=steps"`);
      await page.waitFor("the steps", `!!document.querySelector("main tbody a")`);
      assert(!(await page.js(`[...document.querySelectorAll("main a, main button")].some((one) => one.textContent.trim() === "Edit")`)), "the viewer is offered the editor");
      const link = await page.js(`document.querySelector("main tbody a").getAttribute("href")`);
      assert(link === `#/events?last=86400&f=${encodeURIComponent('["flow","is","flow"]')}&f=${encodeURIComponent('["flow_step","is","start"]')}`, `the link to the events is ${link}`);
    });

    await signOut(page);
    await signIn(page, "editor", passwords.editor);
    await walk(walkContext, [flowsWalk]);
    await walk(walkContext, [viewerWalk]);
    await legacy("no console error and no policy violation", async () => {
      const bad = page.messages.filter((message) => !expected(message) && !walkContext.planned?.(message));
      assert(bad.length === 0, bad.map(describe).join("\n"));
    });

    failed = false;
    console.log("\npassed");
  } catch (error) {
    console.error(`\nFAILED: ${error.message}`);
    if (browser) {
      const lines = browser.messages.map(describe);
      console.error(`\nconsole messages (${lines.length}):`);
      for (const line of lines) console.error(`  ${line}`);
      mkdirSync(ARTIFACTS, { recursive: true });
      writeFileSync(join(ARTIFACTS, "console.txt"), `${lines.join("\n")}\n`);
      try {
        const where = await browser.js("location.href");
        const text = await browser.js(`document.querySelector("main")?.innerText ?? ""`);
        console.error(`\npage: ${where}\n${tail(text, 30)}`);
      } catch {
        // The page may be gone already.
      }
      try {
        const file = join(ARTIFACTS, "failure.png");
        await browser.screenshot(file);
        console.error(`\nscreenshot: ${file}`);
      } catch (shot) {
        console.error(`\nno screenshot: ${shot.message}`);
      }
    }
    for (const { label, log } of children) {
      if (existsSync(log)) console.error(`\n${label} log (${log}):\n${tail(readFileSync(log, "utf8"))}`);
    }
    throw error;
  } finally {
    if (browser) await browser.close().catch(() => {});
    await stopAll();
    if (upstream) await new Promise((resolve) => upstream.close(resolve));
    if (failed) console.error(`\nthe temporary directory is kept: ${dir}`);
    else rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

main().then(
  () => process.exit(0),
  (error) => {
    console.error(error.stack ?? error.message);
    process.exit(1);
  },
);
