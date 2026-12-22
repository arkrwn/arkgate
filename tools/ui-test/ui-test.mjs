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
      response.on("end", () => resolve({ status: response.statusCode, body: answer }));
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
function expected(message) {
  if (message.kind !== "log" || message.level !== "error" || message.source !== "network") return false;
  const url = message.url ?? "";
  if (url.endsWith("/api/v1/session") && message.text.includes("401")) return true;
  if (url.endsWith("/api/v1/proposals") && message.text.includes("422")) return ++refusedProposals === 1;
  return false;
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
    return this.js(`(() => {
      const nodes = [...document.querySelectorAll(${JSON.stringify(selector)})];
      const node = nodes.find((one) => one.textContent.trim().startsWith(${JSON.stringify(text)}));
      if (!node) throw new Error("nothing in " + ${JSON.stringify(selector)} + " starts with " + ${JSON.stringify(text)} + ": " + nodes.map((one) => one.textContent.trim()).join(", "));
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
  await page.waitFor(`the page of ${name}`, `!!document.querySelector("aside nav")`);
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
    await page.send("Page.navigate", { url: `https://127.0.0.1:${adminPort}/` });

    await step("a wrong password is refused", async () => {
      await page.waitFor("the sign-in form", `!!document.querySelector(".sign-in form")`);
      await page.fill("#name", "editor");
      await page.fill("#password", "not-the-password");
      await page.submit();
      await page.waitFor("the refusal", `document.querySelector(".error")?.innerText.includes("The name or the password is wrong.")`);
    });

    await step("the editor signs in", async () => {
      await page.fill("#password", passwords.editor);
      await page.submit();
      await page.waitFor("the overview", `!!document.querySelector("aside nav") && !!document.querySelector("main h1")`);
    });

    await step("the editor proposes a change", async () => {
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", `document.body.innerText.includes("Version 1 is active")`);
      await page.click("Change the policy", "a");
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
      await page.click("Policy", "nav a");
      await page.waitFor("Continue your draft on Policy", `document.body.innerText.includes("Continue your draft")`);
      await page.click("Continue your draft", "a");
      await page.waitFor("the editor", `document.getElementById("summary")?.value === "Enforce the deny rule"`);
      await page.click("Check", "button");
      await page.waitFor("the check", `document.body.innerText.includes("The policy compiles and 1 test passed.")`);
      await page.click("Propose change", "button");
      await page.waitFor("the change page", `location.hash === "#/changes/1" && document.querySelector("main h1")?.innerText.includes("Enforce the deny rule")`);
    });

    await step("the editor cannot approve their own change", async () => {
      await page.waitFor("the hint", `document.body.innerText.includes("Somebody else has to approve your own change.")`);
      const buttons = await page.js(`[...document.querySelectorAll("main button")].map((one) => one.textContent.trim())`);
      assert(!buttons.some((label) => label.startsWith("Approve")), `an approve button is shown: ${buttons.join(", ")}`);
    });

    await step("a second editor does not see the previous editor's draft", async () => {
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", `document.body.innerText.includes("Version 1 is active")`);
      await page.click("Change the policy", "a");
      await page.waitFor("the editor", `!!document.getElementById("policy-text")`);
      await page.fill("#policy-text", `${await page.js(`document.getElementById("policy-text").value`)}\n// unsaved draft\n`);
      assert(await page.js(`!!sessionStorage.getItem("arkgate:draft")`), "the draft was not saved before sign out");
      await signOut(page);
      assert((await page.js(`sessionStorage.getItem("arkgate:draft")`)) === null, "the draft was not cleared on sign out");
      await signIn(page, "editor2", passwords.editor2);
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", `document.body.innerText.includes("Version 1 is active")`);
      assert(!(await page.js(`document.body.innerText.includes("Continue your draft")`)), "the second editor sees Continue your draft");
      await page.click("Change the policy", "a");
      await page.waitFor("the clean editor", `!!document.getElementById("policy-text")`);
      const text2 = await page.js(`document.getElementById("policy-text").value`);
      assert(!text2.includes("// unsaved draft"), "the second editor sees the previous editor's draft");
    });

    await step("a viewer sees no action buttons", async () => {
      await signOut(page);
      await signIn(page, "viewer", passwords.viewer);
      await page.click("API", "nav a");
      await page.waitFor("OpenAPI operations", '!!document.querySelector("#operation")');
      await page.click("Send request");
      await page.waitFor("the overview response", 'document.querySelector("#response")?.textContent.includes("replicas")');
      await page.js('const op = document.querySelector("#operation"); op.value = "POST /analytics"; op.dispatchEvent(new Event("change")); true');
      await page.fill("#request-json", '{"last":60}');
      await page.click("Send request");
      await page.waitFor("the analytics response", 'document.querySelector("#response")?.textContent.includes("stored")');
      // An operation that takes a password is not sent from this page.
      await page.js('{ const pick = document.querySelector("#operation"); pick.value = "POST /password"; pick.dispatchEvent(new Event("change")); } true');
      await page.waitFor("the note about the password", 'document.querySelector("main").textContent.includes("takes a password")');
      assert(await page.js('!document.querySelector("#request-json") && ![...document.querySelectorAll("main button")].some((button) => button.textContent === "Send request")'));
      await page.click("Access tokens", "nav a");
      await page.waitFor("the token page", '!!document.querySelector("#token-name")');
      await page.fill("#token-name", "report");
      await page.click("Create token");
      await page.waitFor("the one-time secret", 'document.querySelector("#token-secret")?.value.length === 64 && document.querySelector("main tbody")?.innerText.includes("report")');
      await page.click("Revoke");
      await page.waitFor("revocation", '!document.querySelector("#token-secret") && document.querySelector("main").innerText.includes("No active tokens.")');
      await page.click("Policy", "nav a");
      await page.waitFor("the policy page", `document.body.innerText.includes("Version 1 is active")`);
      const policyControls = await page.js(`[...document.querySelectorAll("main button, main a.button")].map((one) => one.textContent.trim())`);
      assert(!policyControls.some((label) => label.startsWith("Change the policy")), `the viewer sees: ${policyControls.join(", ")}`);
      await page.click("Changes", "nav a");
      await page.waitFor("the changes page", `document.querySelector("main tbody a")?.textContent.includes("Enforce the deny rule")`);
      const listControls = await page.js(`[...document.querySelectorAll("main button, main a.button")].map((one) => one.textContent.trim())`);
      assert(listControls.length === 0, `the viewer sees: ${listControls.join(", ")}`);
      await page.click("Enforce the deny rule", "main tbody a");
      await page.waitFor("the change page", `document.querySelector("main h1")?.innerText.includes("Enforce the deny rule")`);
      const changeControls = await page.js(`[...document.querySelectorAll("main button")].map((one) => one.textContent.trim())`);
      assert(changeControls.length === 0, `the viewer sees: ${changeControls.join(", ")}`);
      await page.waitFor("the hint for a viewer", `document.body.innerText.includes("An approver decides on this change.")`);
    });

    await step("a second account approves the change", async () => {
      await signOut(page);
      await signIn(page, "approver", passwords.approver);
      await page.click("Changes", "nav a");
      await page.waitFor("the changes page", `document.querySelector("main tbody a")?.textContent.includes("Enforce the deny rule")`);
      await page.click("Enforce the deny rule", "main tbody a");
      await page.waitFor("the approve button", `[...document.querySelectorAll("button")].some((one) => one.textContent.trim().startsWith("Approve and activate version 2"))`);
      await page.click("Approve and activate version 2", "button");
      await page.waitFor("the approved state", `[...document.querySelectorAll(".state")].some((one) => one.textContent.trim() === "Approved")`);
    });

    await step("both proxies run version 2", async () => {
      await page.click("Overview", "nav a");
      await page.waitFor("the fleet", `document.querySelector("main h1")?.innerText.includes("Both proxies run version 2")`, FLEET_WAIT);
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

    await step("the events show the blocked and the allowed requests", async () => {
      await page.click("Events", "nav a");
      await page.waitFor("both proxies", rows(`(seen) => seen.filter((one) => one === "Blocked /deny").length >= 2 && seen.includes("Allowed /")`), FLEET_WAIT);
      await press("main .chip", "Blocked");
      await page.waitFor("only blocked requests", rows(`(seen) => seen.length >= 2 && seen.every((one) => one.startsWith("Blocked"))`));
      await page.js(`document.querySelector("main tbody .toggle").click()`);
      const details = await page.js(`document.querySelector("main tr.more").innerText`);
      for (const part of ["the application did not see the request", "/deny", "DENY"]) {
        assert(details.includes(part), `the details do not say "${part}": ${details}`);
      }
      await press("main .chip", "All");
    });

    await step("filters are added, excluded and kept in the address", async () => {
      await page.waitFor("all requests", rows(`(seen) => seen.includes("Allowed /")`));
      await press("main tr.event-row .picks button", "Without Path /deny");
      await page.waitFor("no request for /deny", rows(`(seen) => seen.length > 0 && !seen.some((one) => one.endsWith("/deny"))`));
      assert((await page.js(`document.querySelector(".pill").innerText`)).includes("Path is not /deny"), "the filter has no pill");
      assert((await page.js("location.hash")).includes("is_not"), "the address does not hold the filter");
      await press("main .pill button", "Remove the filter Path");
      await press("main .toolbar button", "Add filter");
      await fill("filter-field", "client");
      await fill("filter-value", "127.0.0.0/8");
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("the requests of a network", rows(`(seen) => seen.includes("Blocked /deny") && document.querySelector(".pill")?.innerText.includes("127.0.0.0/8")`));
      await page.js(`[...document.querySelectorAll(".pill button")].find((one) => one.getAttribute("aria-label")?.startsWith("Remove")).click()`);
    });

    await step("a trace ID finds its one request", async () => {
      await page.js(`document.querySelector("main tr.more") ?? document.querySelector("main tbody .toggle").click()`);
      const id = /Trace ID\s+(a[0-9a-f]{15})/.exec(await page.js(`document.querySelector("main tr.more").innerText`))?.[1];
      assert(id, "the details show no trace ID");
      await press("main .toolbar button", "Add filter");
      await fill("filter-field", "trace");
      // The last digit is a check digit, so another one there is a typing mistake.
      await fill("filter-value", id.slice(0, 15) + (id.endsWith("0") ? "1" : "0"));
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("the hint", `document.querySelector(".sheet [role=alert]")?.textContent.includes("is not a trace ID")`);
      await fill("filter-value", ` ${id.toUpperCase()} `);
      await page.js(`document.querySelector(".sheet form").requestSubmit()`);
      await page.waitFor("one request", rows(`(seen) => seen.length === 1 && document.querySelector(".pill")?.innerText.includes("${id}")`));
      await press("main .pill button", "Remove the filter Trace ID");
    });

    await step("a trace ID that is not found offers the whole history", async () => {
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
      await page.waitFor("the offer", empty(`(text, buttons, period) => text.includes("No request with this trace ID in this period.") && buttons.join() === "Search the whole history" && !period.startsWith("Last")`));
      await press("main .empty button", "Search the whole history");
      await page.waitFor("the causes", empty(`(text, buttons, period) => text.includes("No stored request has this trace ID.") && text.includes("only a sample is kept") && text.includes("The oldest stored request is from") && !buttons.length && period.includes("Last 366 days")`));
      assert((await page.js(`location.hash`)).includes(`last=${366 * 86400}`), "the address does not hold the period");
      await page.js(`location.hash = "#/events?last=3600"`);
      await page.waitFor("the requests again", rows(`(seen) => seen.length > 1 && !document.querySelector(".pill")`));
    });

    await step("new requests appear while a control has the focus", async () => {
      await fill("refresh", "5");
      await page.js(`document.getElementById("refresh").focus()`);
      await get(aPort, "/seen-later", undefined, { "X-App-Version": "2.1", Referer: "https://shop.example/start?private=1" });
      await page.waitFor("the new request", rows(`(seen) => seen.includes("Allowed /seen-later")`), FLEET_WAIT);
    });

    await step("a recorded header and the referer work as filters", async () => {
      await page.js(`document.activeElement.blur()`);
      await press("main .toolbar button", "Add filter");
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
      await press("main .pill button", "Remove the filter Header");
    });

    await step("the behavior record is clear in the event details", async () => {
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
        "Shadow only",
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

    await step("the analytics count, group and filter the requests", async () => {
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
      await press("main .segments button", "Attacks");
      await page.waitFor("the bars", `!!document.querySelector(".chart svg .bars rect")`);
      await press(".ranked .picks button", "Without Path /deny");
      await page.waitFor("nothing left", `document.body.innerText.includes("No request matches the filters.")`);
      await press("main .pill button", "Remove the filter Path");
      await page.waitFor("the bars again", `!!document.querySelector(".chart svg .bars rect")`);
    });

    await step("the profile changes the look and the password", async () => {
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
      await page.waitFor("the pages", `!!document.querySelector("nav a")`);
    });

    await step("an admin creates, changes and removes an account", async () => {
      assert(!(await page.js(`document.querySelector("nav").innerText`)).includes("Settings"), "an approver sees the settings");
      await page.click("Sign out", "button");
      await signIn(page, "root", passwords.root);
      await page.click("Settings", "nav a");
      await page.waitFor("the accounts", `document.querySelector("main table")?.innerText.includes("editor2")`);
      const confirm = async (values) => {
        for (const [selector, value] of Object.entries({ ...values, "#own-password": passwords.root })) await page.fill(selector, value);
        await page.js(`document.querySelector("dialog form").requestSubmit()`);
        await page.waitFor("the form to close", `!document.querySelector("dialog")`);
      };
      const first = randomBytes(12).toString("hex");
      await page.click("New account", "main button");
      await page.js(`document.getElementById("role-editor").click()`);
      await confirm({ "#new-name": "newcomer", "#set-password": first });
      const line = `[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText === "newcomer")`;
      await page.waitFor("the new account", `${line}?.children[1].innerText === "editor"`);
      await page.js(`${line}.querySelectorAll("button")[0].click()`);
      await page.js(`document.getElementById("role-editor").click(); document.getElementById("role-approver").click()`);
      await confirm({});
      await page.waitFor("the new role", `${line}?.children[1].innerText === "approver"`);

      // A group of the operator's own making, given to the account and taken away again.
      const group = `[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText === "oncall")`;
      await page.click("New group", "main button");
      await page.js(`document.getElementById("permission-notify").click()`);
      await confirm({ "#group-name": "oncall" });
      await page.waitFor("the new group", `${group}?.children[1].innerText === "notify" && ${group}.children[2].innerText === "0 accounts"`);
      assert((await page.js(`[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText === "admin")?.children[3].innerText`)) === "Built in", "the built-in groups are not shown");
      await page.js(`${line}.querySelectorAll("button")[0].click()`);
      await page.js(`document.getElementById("group-oncall").click()`);
      await confirm({});
      await page.waitFor("the account in the group", `${line}?.children[2].innerText === "oncall" && ${group}.children[2].innerText === "1 account"`);
      assert(await page.js(`${group}.querySelectorAll("button")[1].disabled`), "a group in use can be removed");

      // The member sees the part of the settings that the group gives, and no more.
      const titles = `[...document.querySelectorAll("main h2")].map((one) => one.innerText)`;
      await page.click("Sign out", "button");
      await signIn(page, "newcomer", first);
      await page.click("Settings", "nav a");
      await page.waitFor("the webhooks of a member", `${titles}.includes("Webhooks")`);
      const seen = await page.js(titles);
      assert(!seen.includes("Accounts") && !seen.includes("Groups") && !seen.includes("Process"), `a member of the group sees ${seen}`);
      await page.click("Sign out", "button");
      await signIn(page, "root", passwords.root);
      await page.click("Settings", "nav a");
      await page.waitFor("the accounts again", `${line}?.children[2].innerText === "oncall"`);
      await page.js(`${group}.querySelectorAll("button")[0].click()`);
      await page.js(`document.getElementById("permission-settings").click()`);
      await confirm({});
      await page.waitFor("the new permissions", `${group}?.children[1].innerText === "notify, settings"`);
      await page.js(`${line}.querySelectorAll("button")[0].click()`);
      await page.js(`document.getElementById("group-oncall").click()`);
      await confirm({});
      await page.waitFor("the account out of the group", `${group}?.children[2].innerText === "0 accounts"`);
      await page.js(`${group}.querySelectorAll("button")[1].click()`);
      await confirm({});
      await page.waitFor("the group to go", `!${group}`);

      await page.js(`${line}.querySelectorAll("button")[2].click()`);
      await confirm({});
      await page.waitFor("the account to go", `!${line}`);
      assert((await page.js(`[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText === "root").querySelectorAll("button").length`)) === 0, "an admin can change their own account");
    });

    await step("the settings show the process file without a secret", async () => {
      const line = `[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText === "history-days")`;
      await page.waitFor("the settings of the process", `${line}?.children[1].innerText === "31"`);
      assert(!(await page.js(`document.querySelector("main").textContent`)).includes(passwords.root));
      // The days of history are the one setting that changes on the page.
      assert((await page.js(`document.querySelectorAll("main tbody tr button").length`)) > 0, "no setting can change");
      await page.js(`${line}.querySelector("button").click()`);
      await page.waitFor("the dialog", `document.getElementById("history-days")?.value === "31"`);
      await page.fill("#history-days", "7");
      await page.fill("#own-password", passwords.root);
      await page.js(`document.querySelector("dialog form").requestSubmit()`);
      await page.waitFor("the changed days", `${line}?.children[1].innerText === "7 (set here, the file says 31)"`);
      await page.js(`[...${line}.querySelectorAll("button")].find((one) => one.textContent === "Use the file").click()`);
      await page.waitFor("the dialog", `!!document.getElementById("own-password")`);
      await page.fill("#own-password", passwords.root);
      await page.js(`document.querySelector("dialog form").requestSubmit()`);
      await page.waitFor("the days of the file", `${line}?.children[1].innerText === "31"`);
    });

    await step("an admin creates, tests and removes a webhook", async () => {
      const confirm = async (values) => {
        for (const [selector, value] of Object.entries({ ...values, "#own-password": passwords.root })) await page.fill(selector, value);
        await page.js(`document.querySelector("dialog form").requestSubmit()`);
      };
      await page.click("New webhook", "main button");
      // A receiver on this machine is refused, so nothing leaves the test.
      await confirm({ "#hook-name": "chat", "#hook-url": "https://localhost:9/in" });
      await page.waitFor("the secret", `document.getElementById("secret")?.value.length === 64`);
      await page.click("Done", "dialog button");
      const line = `[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText.startsWith("chat"))`;
      await page.waitFor("the webhook", `${line}?.children[1].innerText === "Changes"`);
      await page.js(`${line}.querySelectorAll("button")[0].click()`);
      await page.waitFor("the refused delivery", `${line}?.children[2].innerText.includes("Test failed")`, 20_000);
      assert((await page.js(`document.querySelector("details.more").textContent`)).includes("not allowed for webhooks"), "the reason is not shown");
      await page.js(`${line}.querySelectorAll("button")[3].click()`);
      await confirm({});
      await page.waitFor("the webhook to go", `!${line}`);
    });

    await step("an admin makes an alert from the filters of Analytics", async () => {
      await page.js(`location.hash = "#/statistics?last=3600&f=" + encodeURIComponent(JSON.stringify(["decision", "is", "block"]))`);
      await page.waitFor("the filter", `document.querySelector(".pill")?.innerText.includes("Blocked")`);
      await page.click("Alert on these filters", "main button");
      await page.waitFor("the new alert", `location.hash === "#/settings" && document.querySelector("dialog #alert-name")`);
      assert((await page.js(`document.querySelector("dialog .watches").innerText`)).includes("Decision is Blocked"), "the filters are not taken over");
      for (const [selector, value] of Object.entries({ "#alert-name": "blocked", "#alert-limit": "3", "#alert-minutes": "10", "#own-password": passwords.root })) await page.fill(selector, value);
      await page.js(`document.querySelector("dialog form").requestSubmit()`);
      const line = `[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText === "blocked")`;
      await page.waitFor("the alert", `${line}?.children[2].innerText === "3 in 10 minutes" && ${line}.children[1].innerText.includes("Decision is Blocked")`);
      assert((await page.js(`document.querySelector("main").innerText`)).includes("No webhook tells about alerts yet"), "nothing says that no webhook listens");
      await page.js(`${line}.querySelectorAll("button")[1].click()`);
      await page.fill("#own-password", passwords.root);
      await page.js(`document.querySelector("dialog form").requestSubmit()`);
      await page.waitFor("the alert to go", `!${line}`);
    });

    await step("a rule is written with the form and read back from the text", async () => {
      await page.click("Sign out", "button");
      await signIn(page, "editor", passwords.editor);
      await page.waitFor("the pages", `!!document.querySelector("nav a")`);
      await page.js(`location.hash = "#/statistics?last=3600&f=" + encodeURIComponent(JSON.stringify(["path", "starts_with", "/admin"])) + "&f=" + encodeURIComponent(JSON.stringify(["decision", "is", "block"]))`);
      await page.waitFor("the filters", `document.querySelectorAll(".filters-on .pill").length === 2`);
      await page.click("Make a rule from these filters", "main button");
      await page.waitFor("the form with the filter", `document.querySelector("dialog .condition input.wide")?.value === "/admin"`);
      assert((await page.js(`document.getElementById("notice").innerText`)).includes("Left out: Decision"), "what was left out is not said");
      await page.fill("#rule-id", "from-the-form");
      await page.fill("#rule-reason", "FROM_THE_FORM");
      await page.click("Count matching requests", "dialog button");
      await page.waitFor("the count", `/About [\\d,.]+ of [\\d,.]+ requests/.test(document.querySelector("dialog").innerText)`);
      await page.js(`document.querySelector("dialog form").requestSubmit()`);
      await page.waitFor("the checked draft", `document.querySelector("main").innerText.includes("The policy compiles")`);
      const text = await page.js(`document.getElementById("policy-text").value`);
      assert(text.includes('rule "from-the-form" mode="shadow" {') && text.includes('path prefix="/admin"') && text.includes('action "block" status=403 reason="FROM_THE_FORM"'), "the rule is not in the text");
      const line = `[...document.querySelectorAll("main tbody tr")].find((one) => one.children[0].innerText === "from-the-form")`;
      await page.waitFor("the rule in the list", `!!${line}`);
      await page.js(`${line}.querySelector("button").click()`);
      await page.waitFor("the rule in the form", `document.querySelector("dialog .condition input.wide")?.value === "/admin" && document.getElementById("rule-reason").value === "FROM_THE_FORM"`);
      await page.click("Cancel", "dialog button");
      await page.click("Discard draft", "main button");
    });

    await step("upstreams in a change are shown, approved and brought back with a version", async () => {
      const address = `127.0.0.1:${app}`;
      const shows = (...texts) => `(() => { const text = document.querySelector("main")?.innerText ?? ""; return ${JSON.stringify(texts)}.every((one) => text.includes(one)); })()`;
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
      await page.waitFor("the refusal of a name", shows("Names are not looked up"));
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
      await page.waitFor("the approve button", `[...document.querySelectorAll("button")].some((one) => one.textContent.trim() === "Approve and activate version ${base + 1}")`);
      await page.click(`Approve and activate version ${base + 1}`, "button");
      await page.waitFor("the approved state", `[...document.querySelectorAll(".state")].some((one) => one.textContent.trim() === "Approved")`);
      await page.js(`location.hash = "#/policy"`);
      await page.waitFor("the upstreams of the active version", shows(`Version ${base + 1} is active`, "Upstreams of the proxies", address));
      await waitFor("a proxy that still answers", async () => (await get(aPort, "/")).status === 200, FLEET_WAIT);
      // Going back to the version before brings its upstreams, which are none.
      await signOut(page);
      await signIn(page, "editor", passwords.editor);
      await page.js(`location.hash = "#/policy/version/${base}"`);
      await page.waitFor("the older version", `[...document.querySelectorAll("main button")].some((one) => one.textContent.trim() === "Propose this version again")`);
      assert(!(await page.js(shows("Upstreams of the proxies"))), "a version without upstreams shows a list of them");
      await page.click("Propose this version again", "main button");
      await page.waitFor("the draft with the upstreams", shows("What changes in the upstreams", "From the file of each proxy", address));
      await page.click("Propose change", "main button");
      await page.waitFor("the change that takes them away", shows(`Return to version ${base}`, "Upstreams of the proxies", address, "From the file of each proxy"));
    });

    await step("no console error and no policy violation", async () => {
      const bad = page.messages.filter((message) => !expected(message));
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
