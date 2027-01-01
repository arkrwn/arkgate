// The walk-through of the pages of the admin web UI, for ui-test.mjs.
//
// Every step drives the page as a person does: by the address, the accessible
// name of a control and the id of a field, never by the layout around them.
// `context` brings the browser, the accounts and the helpers of ui-test.mjs.

import https from "node:https";

// One session of an account over HTTPS, for the calls that the page does not make.
function session(port, pem) {
  const call = (method, path, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const data = body === undefined ? null : JSON.stringify(body);
      const request = https.request(
        { host: "127.0.0.1", port, path: `/api/v1/${path}`, method, ca: pem, timeout: 5000, headers: { origin: `https://127.0.0.1:${port}`, ...(data ? { "content-type": "application/json" } : {}), ...headers } },
        (response) => {
          let text = "";
          response.setEncoding("utf8");
          response.on("data", (part) => (text += part));
          response.on("end", () => {
            let json = null;
            try {
              json = JSON.parse(text);
            } catch {
              // Not JSON.
            }
            resolve({ status: response.statusCode, json, cookie: response.headers["set-cookie"]?.map((one) => one.split(";")[0]).join("; ") ?? "" });
          });
        },
      );
      request.on("error", reject);
      if (data) request.write(data);
      request.end();
    });
  return {
    call,
    async login(name, password) {
      const answer = await call("POST", "session", { name, password });
      return { ...answer, as: (method, path, body) => call(method, path, body, { cookie: answer.cookie, "x-arkgate-token": answer.json?.csrf ?? "" }) };
    },
  };
}

// What the walk-through refused on purpose lives for the whole run, since the last check of ui-test.mjs looks at all of it.
const refusals = [];
const approved = new Set();

export async function walk(context, parts) {
  const { page, step, assert, passwords, adminPort, pem, signIn, signOut, expected, describe } = context;
  const root = passwords.root;
  const admin = session(adminPort, pem);

  // What the page shows, asked in the page.
  const text = () => page.js(`document.querySelector("main")?.innerText ?? ""`);
  const hash = () => page.js("location.hash");
  const exists = (selector) => page.js(`!!document.querySelector(${JSON.stringify(selector)})`);
  const gone = (selector) => `!document.querySelector(${JSON.stringify(selector)})`;
  // The message of the toast, which says what changed.
  const said = () => page.js(`document.getElementById("notice")?.textContent ?? ""`);

  // Opens a page by its address and waits for its heading.
  async function open(address, heading) {
    // The same address again draws nothing new, so the page is read once more.
    if ((await page.js("location.hash")) === `#/${address}`) {
      await page.js(`window.beforeReload = true`);
      await page.send("Page.reload", {});
      await page.waitFor("the page again", `!window.beforeReload`);
    }
    await page.js(`location.hash = ${JSON.stringify(`#/${address}`)}; true`);
    await page.waitFor(`the page ${address}`, `location.hash === ${JSON.stringify(`#/${address}`)} && document.querySelector("main h1")?.innerText.trim() === ${JSON.stringify(heading)}`);
    // A value that is no text must not be on a page as a word. Code samples are left out, they may say null.
    const stray = await page.js(`[...document.querySelector("main").querySelectorAll("*")].filter((n) => !n.closest("pre, code, textarea, .mono")).flatMap((n) => [...n.childNodes]).filter((n) => n.nodeType === 3 && /^(null|undefined|NaN|\\[object Object\\])$/.test(n.textContent.trim())).map((n) => n.textContent.trim() + " in " + (n.parentElement.className || n.parentElement.tagName))`);
    assert(stray.length === 0, `${address}: a word that is no text: ${stray.join(", ")}`);
  }
  const pressText = (label, scope = "main") =>
    page.js(`(() => {
      const nodes = [...document.querySelectorAll(${JSON.stringify(`${scope} button, ${scope} a`)})];
      const node = nodes.find((one) => one.textContent.trim() === ${JSON.stringify(label)});
      if (!node) throw new Error("nothing says " + ${JSON.stringify(label)} + ": " + nodes.map((one) => one.textContent.trim()).join(", "));
      node.focus();
      node.click();
      return true;
    })()`);
  const pressLabel = (label, scope = "main") => page.clickLabel(label, scope);
  const hasLabel = (label, scope = "main") =>
    page.js(`[...document.querySelectorAll(${JSON.stringify(`${scope} [aria-label]`)})].some((one) => one.getAttribute("aria-label").startsWith(${JSON.stringify(label)}))`);
  const labels = (scope = "main") => page.js(`[...document.querySelectorAll(${JSON.stringify(`${scope} [aria-label]`)})].map((one) => one.getAttribute("aria-label"))`);
  const set = (id, value) => page.fill(`#${id}`, value);
  const choose = (id, value) =>
    page.js(`(() => { const one = document.getElementById(${JSON.stringify(id)}); one.value = ${JSON.stringify(value)}; one.dispatchEvent(new Event("change", { bubbles: true })); return one.value; })()`);
  const tick = (id, on = true) =>
    page.js(`(() => { const one = document.getElementById(${JSON.stringify(id)}); if (one.checked !== ${on}) one.click(); return one.checked; })()`);
  const blur = (id) => page.js(`document.getElementById(${JSON.stringify(id)}).dispatchEvent(new Event("blur")); true`);
  const wrong = (id) => page.js(`document.getElementById(${JSON.stringify(`${id}-wrong`)})?.textContent ?? ""`);
  const rowsOf = (selector = "main tbody tr") => page.js(`[...document.querySelectorAll(${JSON.stringify(selector)})].map((one) => one.innerText.replace(/\\s+/g, " ").trim())`);
  const countText = () => page.js(`document.querySelector(".count-line")?.textContent ?? ""`);

  // The open dialog: its title, and the answer with the password of the admin.
  const dialogTitle = () => page.js(`document.querySelector("dialog[open] h2")?.textContent ?? ""`);
  const waitDialog = (title) => page.waitFor(`the dialog ${title}`, `document.querySelector("dialog[open] h2")?.textContent === ${JSON.stringify(title)}`);
  const closed = () => page.waitFor("the dialog to close", `!document.querySelector("dialog[open]")`);
  const submitDialog = (password = root) =>
    page.js(`(() => {
      const box = document.querySelector("dialog[open]");
      const own = box.querySelector("#confirm-password");
      if (own) { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(own, ${JSON.stringify(password)}); own.dispatchEvent(new Event("input", { bubbles: true })); }
      box.querySelector("form").requestSubmit();
      return true;
    })()`);
  // Escape closes a dialog, and the focus goes back to the control that opened it.
  async function escapeReturns(opener, what) {
    const key = async (type) => page.send("Input.dispatchKeyEvent", { type, key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await page.waitFor(`the dialog of ${what}`, `!!document.querySelector("dialog[open]")`);
    await key("rawKeyDown");
    await key("keyUp");
    await closed();
    assert(await page.js(`(${opener})`), `the focus did not return after Escape on ${what}`);
  }

  // Every page is walked with the console watched: a new error is a failure.
  let watched = page.messages.length;
  // The browser logs each refused call. A step that refuses on purpose says so first.
  const refusal = (status, ending, times = 1) => refusals.push({ status, ending, times });
  const planned = (message) => {
    if (approved.has(message)) return true;
    if (message.kind !== "log" || message.level !== "error" || message.source !== "network") return false;
    const one = refusals.find((r) => r.times > 0 && message.text.includes(`status of ${r.status}`) && (message.url ?? "").endsWith(r.ending));
    if (!one) return false;
    one.times -= 1;
    approved.add(message);
    return true;
  };
  function consoleClean(where) {
    const fresh = page.messages.slice(watched).filter((message) => !expected(message) && !planned(message));
    watched = page.messages.length;
    assert(fresh.length === 0, `console errors on ${where}:\n${fresh.map(describe).join("\n")}`);
  }
  // No page scrolls sideways.
  const noSideways = async (where) => {
    // The layout settles a moment after the window changes its width.
    await page.waitFor("the layout", `document.documentElement.scrollWidth <= innerWidth`, 3000).catch(() => {});
    return noSidewaysNow(where);
  };
  const noSidewaysNow = async (where) => assert(await page.js(`document.documentElement.scrollWidth <= innerWidth`), `${where} scrolls sideways: ${await page.js(`[...document.querySelectorAll("body *")].filter((one) => one.getBoundingClientRect().right > innerWidth + 1 && !one.closest(".scroll")).slice(0, 5).map((one) => one.tagName + "." + one.className + " " + Math.round(one.getBoundingClientRect().right)).join("; ")`)}`);
  const narrow = async (work) => {
    await page.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
    try {
      await page.waitFor("390 pixels", `innerWidth === 390`);
      await work();
    } finally {
      await page.send("Emulation.clearDeviceMetricsOverride");
      await page.waitFor("the wide window", `innerWidth !== 390`);
    }
  };

  // The state of a list in the address survives a reload.
  async function reloadKeeps(expectation, what) {
    const before = await hash();
    await page.js(`window.beforeReload = true`);
    await page.send("Page.reload", {});
    await page.waitFor(`${what} after the reload`, `!window.beforeReload && !!document.querySelector("main h1")`);
    assert((await hash()) === before, `${what}: the address changed over a reload, ${before} then ${await hash()}`);
    await page.waitFor(`${what} kept`, expectation);
  }
  const sortHead = (name) => `[...document.querySelectorAll("main th")].find((one) => one.textContent.trim() === ${JSON.stringify(name)})`;
  const ariaSort = (name) => page.js(`${sortHead(name)}?.getAttribute("aria-sort")`);
  const sortBy = (name) => page.js(`(() => { const head = ${sortHead(name)}; if (!head) throw new Error("no head ${name} among " + [...document.querySelectorAll("main th")].map((one) => one.textContent.trim()).join("/") + " at " + location.hash); head.querySelector("button").click(); return true; })()`);
  const selectOf = (label) => `[...document.querySelectorAll("main select")].find((one) => one.getAttribute("aria-label") === ${JSON.stringify(label)})`;
  const pickFilter = (label, value) =>
    page.js(`(() => { const one = ${selectOf(label)}; if (!one) throw new Error("no filter ${label}"); one.value = ${JSON.stringify(value)}; one.dispatchEvent(new Event("change", { bubbles: true })); return one.value; })()`);
  const search = (value) => page.js(`(() => {
    const node = document.querySelector("main input[type=search]");
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(node, ${JSON.stringify(value)});
    node.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  })()`);
  const clearList = () => pressLabel("Clear search and filters");

  context.planned = planned;
  const helpers = {
    page, assert, step, passwords, admin, refusal, text, hash, exists, gone, said, open, pressText, pressLabel, hasLabel, labels, set, choose, tick, blur, wrong, rowsOf, countText, dialogTitle, waitDialog,
    closed, submitDialog, escapeReturns, consoleClean, noSideways, narrow, reloadKeeps, sortHead, ariaSort, sortBy, selectOf, pickFilter, search, clearList, signIn, signOut,
  };
  for (const part of parts) await part(helpers);
}

// Members, groups and roles, signed in as the administrator.
export async function membersWalk(h) {
  const { refusal, page, assert, step, passwords, admin, text, hash, open, pressText, pressLabel, hasLabel, labels, set, tick, blur, wrong, rowsOf, countText, waitDialog, closed, submitDialog, escapeReturns, consoleClean, noSideways, narrow, reloadKeeps, ariaSort, sortBy, pickFilter, search, clearList, said, dialogTitle } = h;

  await step("members: search, filter and sort stay in the address", async () => {
    await open("members", "Members");
    await page.waitFor("the members", `document.querySelectorAll("main tbody tr").length === 5`);
    assert((await countText()).trim() === "5", `the count is ${await countText()}`);
    await search("edit");
    await page.waitFor("two editors", `document.querySelectorAll("main tbody tr").length === 2 && document.querySelector(".count-line").textContent.trim() === "2 of 5"`);
    assert((await hash()).includes("q=edit"), "the search is not in the address");
    await clearList();
    await page.waitFor("every member", `document.querySelectorAll("main tbody tr").length === 5 && !location.hash.includes("q=")`);
    await pickFilter("Role", "approver");
    await page.waitFor("the approver only", `document.querySelectorAll("main tbody tr").length === 1 && location.hash.includes("role=approver")`);
    await pickFilter("Status", "disabled");
    await page.waitFor("nothing matches", `document.body.innerText.includes("Nothing matches")`);
    await clearList();
    await page.waitFor("every member again", `document.querySelectorAll("main tbody tr").length === 5`);
    // The first order is by name. A click on the head turns it, and a reload keeps it.
    assert((await ariaSort("Name")) === "ascending", `Name is ${await ariaSort("Name")}`);
    await sortBy("Name");
    await page.waitFor("descending", `location.hash.includes("dir=desc")`);
    assert((await ariaSort("Name")) === "descending", "the head does not say descending");
    const names = (await rowsOf()).map((line) => line.split(" ")[0]);
    assert(names.join() === [...names].sort().reverse().join(), `the order is ${names}`);
    await reloadKeeps(`document.querySelector("main th[aria-sort=descending]")?.textContent.trim() === "Name"`, "the order of the members");
    await sortBy("Name");
    await page.waitFor("ascending", `!location.hash.includes("dir=desc")`);
    consoleClean("the member list");
  });

  await step("members: add a member, with the form checking each field", async () => {
    await pressText("Add member");
    await waitDialog("Add member");
    // A name of the wrong form is said next to its field when the field is left.
    await set("m-new-name", "Bad Name");
    await blur("m-new-name");
    assert((await wrong("m-new-name")).includes("Use small letters"), `the name says "${await wrong("m-new-name")}"`);
    await set("m-new-secret", "short");
    await blur("m-new-secret");
    assert((await wrong("m-new-secret")).includes("12 to 256"), `the password says "${await wrong("m-new-secret")}"`);
    // A name that exists is refused by the server, and the form keeps what was typed.
    await set("m-new-name", "editor");
    await set("m-new-secret", "a-long-first-password-1");
    await tick("role-editor");
    refusal(409, "/api/v1/members");
    await submitDialog();
    await page.waitFor("the message of the server", `document.querySelector("dialog[open] [role=alert]")?.textContent.trim().length > 0`);
    assert((await page.js(`document.getElementById("m-new-name").value`)) === "editor" && (await page.js(`document.getElementById("role-editor").checked`)), "the form lost what was typed");
    assert(await page.js(`!document.querySelector("dialog[open] button[type=submit]").disabled`), "the button stays disabled after a refusal");
    await set("m-new-name", "newcomer");
    await tick("m-new-force", false);
    await submitDialog();
    await page.waitFor("the page of the new member", `location.hash === "#/members/newcomer" && document.querySelector("main h1")?.innerText.includes("newcomer")`);
    assert((await said()).includes("newcomer is added"), `the notice says "${await said()}"`);
    consoleClean("a new member");
  });

  await step("members: edit the profile, the roles and the groups", async () => {
    await pressLabel("Edit the profile of newcomer");
    await waitDialog("Profile of newcomer");
    await set("m-edit-display", "New Comer");
    await set("m-edit-note", "Night shift");
    await submitDialog();
    await page.waitFor("the profile", `document.querySelector("main h1")?.innerText === "New Comer (newcomer)" && document.querySelector("main").innerText.includes("Night shift")`);
    // A group of its own is made for the member, and the member is added to it from here.
    await open("groups", "Groups");
    await pressText("New group");
    await waitDialog("New group");
    await set("m-group-name", "Bad Group");
    await blur("m-group-name");
    assert((await wrong("m-group-name")).includes("Use small letters"), "the group name has no message");
    await submitDialog();
    await page.waitFor("the message about permissions", `document.querySelector("dialog[open] [role=alert]")?.textContent.includes("Choose at least one permission") || document.getElementById("m-group-name-wrong").textContent.length > 0`);
    await set("m-group-name", "oncall");
    await tick("permission-notify");
    await submitDialog();
    await page.waitFor("the page of the group", `location.hash === "#/groups/oncall"`);
    await open("members/newcomer", "New Comer (newcomer)");
    await pressLabel("Change the roles and groups of newcomer");
    await waitDialog("Roles and groups of newcomer");
    await tick("role-editor", false);
    await tick("role-approver");
    await tick("group-oncall");
    await page.waitFor("the preview", `document.querySelector("dialog[open]").innerText.includes("Gains:")`);
    await submitDialog();
    await page.waitFor("the new roles", `document.querySelector("main").innerText.includes("approver") && document.querySelector("main").innerText.includes("oncall")`);
    consoleClean("a member page");
  });

  await step("members: sessions, disable and enable, a new password, and end sessions", async () => {
    // A session of the member is opened the way a program would.
    const opened = await admin.login("newcomer", "a-long-first-password-1");
    assert(opened.status === 200, `the member could not sign in, ${opened.status} ${JSON.stringify(opened.json)}`);
    await open("members/newcomer", "New Comer (newcomer)");
    await page.waitFor("the session", `document.querySelectorAll("main table[aria-label=Sessions] tbody tr, main section tbody tr").length > 0 && document.body.innerText.includes("Sessions")`);
    assert(await hasLabel("End all sessions of newcomer"), "no control ends all sessions");
    await pressLabel("End all sessions of newcomer");
    await waitDialog("End all sessions of newcomer");
    await submitDialog();
    await closed();
    await page.waitFor("no session", `document.body.innerText.includes("No open sessions")`);
    assert((await opened.as("GET", "overview")).status === 401, "the ended session still works");
    // Disable asks, names the consequence and does not focus the destructive button.
    await pressLabel("Disable newcomer");
    await waitDialog("Disable newcomer");
    assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
    await escapeReturns(`document.activeElement?.getAttribute("aria-label") === "Disable newcomer"`, "disable");
    await pressLabel("Disable newcomer");
    await waitDialog("Disable newcomer");
    await submitDialog();
    await page.waitFor("disabled", `document.querySelector("main .state")?.textContent.trim() === "Disabled"`);
    assert((await admin.login("newcomer", "a-long-first-password-1")).status === 401, "a disabled member signs in");
    await pressLabel("Enable newcomer");
    await waitDialog("Enable newcomer");
    await submitDialog();
    await page.waitFor("enabled", `document.querySelector("main .state")?.textContent.trim() === "Enabled"`);
    // The password is replaced and the next sign-in has to change it.
    await pressLabel("More actions for newcomer");
    await page.js(`[...document.querySelectorAll("main [role=menuitem]")].find((one) => one.textContent.trim() === "Require new password").click()`);
    await waitDialog("Require a new password from newcomer");
    await submitDialog();
    await page.waitFor("the state", `document.querySelector("main .state")?.textContent.trim() === "Must change password"`);
    consoleClean("the actions on a member");
  });

  await step("members: the last administrator and one's own account cannot be removed", async () => {
    await open("members/root", "root");
    await pressLabel("More actions for root");
    await page.js(`[...document.querySelectorAll("main [role=menuitem]")].find((one) => one.textContent.trim() === "Remove member").click()`);
    assert(!(await page.js(`!!document.querySelector("dialog[open]")`)), "a dialog asks to remove one's own account");
    assert((await said()).includes("your account"), `the notice says "${await said()}"`);
    // Asked of the API directly, it is refused as well.
    const mine = await admin.login("root", passwords.root);
    const refused = await mine.as("POST", "members/root/remove", { password: passwords.root });
    assert(refused.status >= 400 && refused.status < 500, `removing the last admin answered ${refused.status}`);
    await open("members", "Members");
    await page.waitFor("root still listed", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("root"))`);
  });

  await step("members: remove a member, typing its name", async () => {
    await open("members/newcomer", "New Comer (newcomer)");
    await pressLabel("More actions for newcomer");
    await page.js(`[...document.querySelectorAll("main [role=menuitem]")].find((one) => one.textContent.trim() === "Remove member").click()`);
    await waitDialog("Remove newcomer");
    assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
    await set("m-remove-name", "wrong");
    await blur("m-remove-name");
    assert((await wrong("m-remove-name")).includes("does not match"), "no message about the name");
    await set("m-remove-name", "newcomer");
    await submitDialog();
    await page.waitFor("the list", `location.hash === "#/members" && !document.body.innerText.includes("New Comer")`);
  });

  await step("groups: the matrix, the members of a group, and removal", async () => {
    await open("groups", "Groups");
    await search("on");
    await page.waitFor("the group", `document.querySelectorAll("main tbody tr").length >= 1 && location.hash.includes("q=on")`);
    await clearList();
    await pickFilter("Kind", "built");
    await page.waitFor("the built in roles", `[...document.querySelectorAll("main tbody tr")].every((one) => one.innerText.includes("Built-in role")) && location.hash.includes("kind=built")`);
    await clearList();
    await open("groups/oncall", "oncall");
    // A change of the matrix is marked, and leaving asks once.
    await tick("cell-policy-propose");
    await page.waitFor("the mark", `document.querySelector("main").innerText.includes("Unsaved changes")`);
    await page.js(`location.hash = "#/groups"`);
    await page.waitFor("the question", `document.querySelector("dialog[open] h2")?.textContent === "Leave this page"`);
    await pressText("Cancel", "dialog[open]");
    await closed();
    assert((await hash()) === "#/groups/oncall", "the page was left");
    await pressText("Save");
    await waitDialog("Permissions of oncall");
    await submitDialog();
    await page.waitFor("saved", `!document.querySelector("main").innerText.includes("Unsaved changes") && document.querySelector("#cell-policy-propose")?.checked`);
    // Add a member from the group page and take it out again.
    await pressText("Add members");
    await waitDialog("Add members to oncall");
    await tick("member-editor2");
    await submitDialog();
    await page.waitFor("the member in the group", `[...document.querySelectorAll("main table tbody tr")].some((one) => one.innerText.includes("editor2"))`);
    await pressLabel("Take editor2 out of oncall");
    await waitDialog("Take editor2 out of oncall");
    await submitDialog();
    await page.waitFor("the member out", `![...document.querySelectorAll("main table tbody tr")].some((one) => one.innerText.includes("editor2"))`);
    await pressLabel("Remove the group oncall");
    await waitDialog("Remove oncall");
    assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
    await submitDialog();
    await page.waitFor("the list", `location.hash === "#/groups" && !document.body.innerText.includes("oncall")`);
    consoleClean("the groups");
  });

  await step("roles: the reference lists every role", async () => {
    await open("roles", "Roles and permissions");
    const body = await text();
    for (const word of ["admin", "approver", "editor", "viewer"]) assert(body.includes(word), `the roles do not show ${word}`);
    consoleClean("the roles");
  });

  await step("members and groups at 390 pixels", async () => {
    await narrow(async () => {
      for (const [address, heading] of [["members", "Members"], ["groups", "Groups"], ["roles", "Roles and permissions"]]) {
        await open(address, heading);
        await page.waitFor("the page", `!!document.querySelector("main table")`);
        await noSideways(address);
      }
    });
  });
}

// Domains, signed in as an editor who has no draft yet.
export async function domainsWalk(h) {
  const { page, assert, step, text, hash, open, pressText, pressLabel, hasLabel, labels, set, choose, blur, wrong, rowsOf, countText, waitDialog, closed, submitDialog, escapeReturns, consoleClean, narrow, noSideways, reloadKeeps, ariaSort, sortBy, pickFilter, search, clearList, said } = h;

  await step("domains: search, status filter and sort stay in the address", async () => {
    await open("domains", "Domains");
    await page.waitFor("the domains", `document.querySelectorAll("main tbody tr").length >= 1`);
    const all = (await rowsOf()).length;
    await search("zzz-no-such-host");
    await page.waitFor("nothing matches", `document.body.innerText.includes("Nothing matches") && location.hash.includes("q=zzz")`);
    await clearList();
    await page.waitFor("the domains again", `document.querySelectorAll("main tbody tr").length === ${all}`);
    await pickFilter("Status", "draft");
    await page.waitFor("no draft domain yet", `document.body.innerText.includes("Nothing matches") && location.hash.includes("status=draft")`);
    await reloadKeeps(`document.querySelector("main select[aria-label=Status]").value === "draft"`, "the status filter");
    await clearList();
    await page.waitFor("every domain", `document.querySelectorAll("main tbody tr").length === ${all}`);
    await sortBy("Routes");
    await page.waitFor("the sort in the address", `location.hash.includes("by=routes")`);
    assert((await ariaSort("Routes")) === "ascending", `Routes is ${await ariaSort("Routes")}`);
    await reloadKeeps(`document.querySelector("main th[aria-sort=ascending]")?.textContent.trim() === "Routes"`, "the order of the domains");
    await sortBy("Domain");
    consoleClean("the domain list");
  });

  await step("domains: add a domain through the form, then it is a draft", async () => {
    await pressText("Add domain");
    await page.waitFor("the form", `location.hash === "#/domains/new" && !!document.getElementById("dm-host")`);
    await set("dm-host", "Bad_Host");
    await blur("dm-host");
    assert((await wrong("dm-host")).length > 0, "the host name has no message");
    await set("dm-host", "shop.example.com");
    await blur("dm-host");
    assert((await wrong("dm-host")) === "", `the host says "${await wrong("dm-host")}"`);
    await page.js(`document.querySelector("form.dm-form").requestSubmit()`);
    await page.waitFor("the new domain", `location.hash === "#/domains/shop.example.com" && document.querySelector("main h1")?.innerText === "shop.example.com"`);
    assert((await said()).includes("shop.example.com is added to your draft"), `the notice says "${await said()}"`);
    await open("domains", "Domains");
    await page.waitFor("the draft badge", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.includes("shop.example.com") && one.innerText.includes("New in your draft"))`);
    await pickFilter("Status", "draft");
    await page.waitFor("only the draft", `document.querySelectorAll("main tbody tr").length === 1 && location.hash.includes("status=draft")`);
    await clearList();
    consoleClean("a new domain");
  });

  await step("domains: edit and remove a route, rename and remove the domain", async () => {
    await open("domains/shop.example.com?tab=routes", "shop.example.com");
    await page.waitFor("the routes", `document.querySelectorAll("main table tbody tr").length >= 1`);
    const edit = (await labels()).find((one) => one.startsWith("Edit route "));
    assert(edit, `no edit control: ${await labels()}`);
    const first = edit.slice("Edit route ".length);
    await pressLabel(edit);
    await waitDialog(`Edit route ${first}`);
    await set("dm-path", "no-slash");
    await blur("dm-path");
    assert((await wrong("dm-path")).length > 0, "a path without a slash is accepted");
    await set("dm-path", "/store");
    await submitDialog();
    await closed();
    await page.waitFor("the route changed", `document.querySelector("main table")?.innerText.includes("/store")`);
    await pressText("Add route");
    await waitDialog("Add a route to shop.example.com");
    await set("dm-path", "/api");
    // What behavior analysis counts on the route. An object by its ID asks where the ID is, and the place is checked.
    const draftText = () => page.js(`JSON.parse(sessionStorage.getItem("arkgate:draft") ?? "null")?.text ?? ""`);
    const pairHidden = () => page.js(`document.getElementById("dm-watch-where").closest(".dm-pair").hidden`);
    const shownChange = () => page.js(`document.querySelector("dialog[open] [aria-live=polite]").innerText`);
    assert((await page.js(`[...document.getElementById("dm-watch").options].map((one) => one.textContent).join(",")`)) === "Not watched,API,Login,Object by ID", "the choices of behavior analysis are not the four");
    assert(await pairHidden(), "a route that is not watched asks where an ID is");
    await choose("dm-watch", "object");
    assert(!(await pairHidden()), "an object route does not ask where its ID is");
    await set("dm-watch-where", "0");
    await blur("dm-watch-where");
    assert((await wrong("dm-watch-where")).includes("1 to 16"), `segment 0 is taken: ${await wrong("dm-watch-where")}`);
    assert(!(await shownChange()).includes("behavior"), "a change is shown while a field is wrong");
    await choose("dm-watch-place", "query");
    await set("dm-watch-where", "an id");
    await blur("dm-watch-where");
    assert((await wrong("dm-watch-where")).includes("name of the parameter"), `a name with a space is taken: ${await wrong("dm-watch-where")}`);
    await set("dm-watch-where", "id");
    await page.waitFor("the change with a parameter", `document.querySelector("dialog[open] [aria-live=polite]").innerText.includes('id query="id"')`);
    await choose("dm-watch-place", "segment");
    await set("dm-watch-where", "2");
    await page.waitFor("the change with a segment", `document.querySelector("dialog[open] [aria-live=polite]").innerText.includes("id segment=2")`);
    // Given objects: the kind of the object that the ID names, and a place of the answers that names objects. Both are checked as the compiler checks them.
    await set("dm-watch-kind", "Order");
    await blur("dm-watch-kind");
    assert((await wrong("dm-watch-kind")).includes("lower case"), `a kind with a capital is taken: ${await wrong("dm-watch-kind")}`);
    await set("dm-watch-kind", "order");
    await page.waitFor("the change with a kind", `document.querySelector("dialog[open] [aria-live=polite]").innerText.includes('id segment=2 kind="order"')`);
    // The draft has no node that remembers what an answer gave, and the form says where to turn it on.
    assert(await page.js(`[...document.querySelectorAll("dialog[open] .dm-watch a")].some((a) => a.getAttribute("href") === "#/settings?tab=policy" && !a.closest("[hidden]"))`), "a kind without the given node of the draft is not pointed out");
    await page.js(`document.querySelector("dialog[open] .dm-given > button").click(), true`);
    await page.waitFor("a place of the answers", `document.getElementById("dm-gives-0-kind")?.value === "order" && document.getElementById("dm-gives-0-json")?.value === ""`);
    assert(!(await shownChange()).includes("gives"), "a change is shown while a place has no pointer");
    await set("dm-gives-0-json", "items");
    await blur("dm-gives-0-json");
    assert((await wrong("dm-gives-0-json")).includes("Start with a slash"), `a pointer without a slash is taken: ${await wrong("dm-gives-0-json")}`);
    await set("dm-gives-0-json", "/items/*/id");
    await page.waitFor("the change with a place", `document.querySelector("dialog[open] [aria-live=polite]").innerText.includes('gives "order" json="/items/*/id"')`);
    await submitDialog();
    await closed();
    await page.waitFor("two routes", `document.querySelectorAll("main table tbody tr").length === 2`);
    assert(/behavior role="object" \{\s+id segment=2 kind="order"\s+gives "order" json="\/items\/\*\/id"\s+\}/.test(await draftText()), "the draft has no behavior node for the object route");
    // The form reads the node back, and a route that is not watched any more loses it.
    const other = (await labels()).find((one) => one.startsWith("Edit route ") && one !== edit);
    assert(other, `no edit control for the new route: ${await labels()}`);
    await pressLabel(other);
    await waitDialog(other);
    assert((await page.js(`[document.getElementById("dm-watch").value, document.getElementById("dm-watch-place").value, document.getElementById("dm-watch-where").value].join(",")`)) === "object,segment,2", "the form does not read the behavior node back");
    assert((await page.js(`[document.getElementById("dm-watch-kind").value, document.getElementById("dm-gives-0-kind").value, document.getElementById("dm-gives-0-json").value, document.querySelectorAll("dialog[open] .dm-gives").length].join(",")`)) === "order,order,/items/*/id,1", "the form does not read the objects of the node back");
    await choose("dm-watch", "login");
    assert(await page.js(`document.querySelector("dialog[open] .dm-given").hidden`), "a login route asks for the objects in its answers");
    assert(await pairHidden(), "a login route asks where an ID is");
    await page.waitFor("the change to a login route", `document.querySelector("dialog[open] [aria-live=polite]").innerText.includes('behavior role="login"')`);
    await choose("dm-watch", "");
    // The page is drawn again after the change. What follows waits for that page, as a person has to: until then the page of before cannot be used.
    await page.js(`document.querySelector("main")?.firstElementChild?.setAttribute("data-before", ""), true`);
    await submitDialog();
    await closed();
    await page.waitFor("the page drawn again", `!document.querySelector("main > [data-before]") && !document.querySelector("main[aria-busy]")`);
    assert(!(await draftText()).includes('behavior role="object"'), "a route that is not watched keeps its behavior node");
    await pressLabel(`Remove route ${first}`);
    await waitDialog(`Remove route ${first}`);
    assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
    await escapeReturns(`document.activeElement?.getAttribute("aria-label") === "Remove route ${first}"`, "remove route");
    assert(await page.js(`document.querySelectorAll("main table tbody tr").length === 2`), "Escape removed the route");
    await pressLabel(`Remove route ${first}`);
    await waitDialog(`Remove route ${first}`);
    await submitDialog();
    await closed();
    await page.waitFor("one route", `document.querySelectorAll("main table tbody tr").length === 1`);
    await pressLabel("Rename shop.example.com");
    await waitDialog("Rename shop.example.com");
    await set("dm-rename", "Bad Host");
    await blur("dm-rename");
    assert((await wrong("dm-rename")).length > 0, "a bad host name is accepted");
    await set("dm-rename", "store.example.com");
    await submitDialog();
    await page.waitFor("the renamed domain", `location.hash.startsWith("#/domains/store.example.com") && document.querySelector("main h1")?.innerText === "store.example.com"`);
    await pressLabel("Remove store.example.com");
    await waitDialog("Remove store.example.com");
    assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
    await submitDialog();
    await page.waitFor("the list", `location.hash === "#/domains"`);
    await page.waitFor("no draft domain left", `![...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.includes("example.com"))`);
    consoleClean("the routes of a domain");
  });

  await step("domains at 390 pixels", async () => {
    await narrow(async () => {
      await open("domains", "Domains");
      await page.waitFor("the table", `!!document.querySelector("main table")`);
      await noSideways("domains");
      
    });
  });
}

// A group of buttons with a label, as `segments` draws them.
const segment = (page, group, text) =>
  page.js(`(() => {
    const node = [...document.querySelectorAll(${JSON.stringify(`main [role=group][aria-label="${group}"] button`)})].find((one) => one.textContent.trim() === ${JSON.stringify(text)});
    if (!node) throw new Error("no ${text} in ${group}");
    node.focus();
    node.click();
    return true;
  })()`);

// Traffic that the map and the scores show: failed logins and blocked requests.
export async function traffic(context) {
  const { aPort, post, get, assert } = context;
  for (let n = 0; n < 12; n += 1) {
    const answer = await post(aPort, "/login", JSON.stringify({ username: "synthetic-user", password: "wrong" }));
    assert(answer.status === 401, `login ${n} answered ${answer.status}`);
  }
  for (let n = 0; n < 3; n += 1) await get(aPort, "/deny");
  await get(aPort, "/ok");
}

// The traffic map and the client scores, as the administrator.
export async function mapWalk(h) {
  const { page, assert, step, open, text, hash, pressLabel, set, rowsOf, countText, consoleClean, narrow, noSideways, reloadKeeps, ariaSort, sortBy, pickFilter, search, clearList, choose } = h;

  await step("traffic map: controls, the table view and a node click", async () => {
    await open("map", "Traffic map");
    // Live is the first view of the page now, and the paths are one press away.
    await segment(page, "Map view", "Paths");
    await page.waitFor("the map", `!!document.querySelector(".map-svg") && document.querySelectorAll(".map-svg g.node").length > 0`, 60_000);
    await segment(page, "View", "Table");
    await page.waitFor("the table view", `location.hash.includes("view=table") && !!document.querySelector("main table")`);
    await reloadKeeps(`document.querySelector("main [role=group][aria-label=View] button[aria-pressed=true]")?.textContent.trim() === "Table"`, "the map view");
    await segment(page, "Requests to show", "Blocked only");
    await page.waitFor("blocked only", `location.hash.includes("blocked=1")`);
    await segment(page, "Requests to show", "All requests");
    await choose("map-sources", "network");
    await page.waitFor("sources by network", `location.hash.includes("sources=network")`);
    await choose("map-sources", "country");
    await search("login");
    await page.waitFor("the search in the address", `location.hash.includes("q=login")`);
    await clearList();
    await segment(page, "View", "Flow");
    await page.waitFor("the flow view", `!!document.querySelector(".map-svg") && !location.hash.includes("view=table")`);
    await page.js(`document.querySelector(".map-svg g.node:not(.rest)").dispatchEvent(new MouseEvent("click", { bubbles: true }))`);
    await page.waitFor("the filter of the node", `document.querySelector(".chips .pill")?.innerText.includes("Only through")`);
    await pressLabel("Show everything");
    await page.waitFor("the filter is gone", `!document.querySelector(".chips .pill")`);
    consoleClean("the traffic map");
  });

  await step("client scores: search, stage filter and sort", async () => {
    await open("scores", "Client scores");
    await page.waitFor("the clients", `document.querySelectorAll("main tbody tr").length >= 1`, 30_000);
    const all = (await rowsOf()).length;
    await search("zzz");
    await page.waitFor("nothing matches", `document.body.innerText.includes("Nothing matches") && location.hash.includes("q=zzz")`);
    await clearList();
    await page.waitFor("the clients again", `document.querySelectorAll("main tbody tr").length === ${all}`);
    await pickFilter("Stage", "free");
    await page.waitFor("the filter in the address", `location.hash.includes("stage=free")`);
    await reloadKeeps(`document.querySelector("main select[aria-label=Stage]").value === "free"`, "the stage filter");
    await clearList();
    await sortBy("Client");
    await page.waitFor("the sort in the address", `location.hash.includes("sort=client")`);
    assert((await ariaSort("Client")) === "ascending", `Client is ${await ariaSort("Client")}`);
    await sortBy("Client");
    await page.waitFor("descending", `location.hash.includes("dir=desc")`);
    await reloadKeeps(`document.querySelector("main th[aria-sort=descending]")?.textContent.trim() === "Client"`, "the order of the scores");
    consoleClean("the client scores");
  });

  await step("traffic map and scores at 390 pixels", async () => {
    await narrow(async () => {
      for (const [address, heading] of [["map", "Traffic map"], ["scores", "Client scores"], ["events", "Events"], ["statistics", "Analytics"], ["overview", "Overview"]]) {
        await open(address, heading);
        await noSideways(address);
      }
    });
  });
}

// Settings, then webhooks and alerts on the Integrations page, as the administrator.
export async function settingsWalk(h) {
  const { page, assert, step, text, hash, open, pressText, pressLabel, hasLabel, labels, set, blur, wrong, rowsOf, countText, waitDialog, closed, submitDialog, consoleClean, refusal, narrow, noSideways, reloadKeeps, ariaSort, sortBy, pickFilter, search, clearList, said, passwords } = h;
  const tabs = ["Admin server", "Proxies", "Policy", "People"];

  await step("settings: every tab opens, the catalog searches, filters and sorts", async () => {
    await open("settings", "Settings");
    for (const [key, label] of [["server", "Admin server"], ["proxies", "Proxies"], ["policy", "Policy"], ["accounts", "People"]]) {
      await page.js(`location.hash = "#/settings?tab=${key}"; true`);
      await page.waitFor(`the tab ${label}`, `document.querySelector("main [role=tab][aria-selected=true]")?.textContent.trim() === ${JSON.stringify(label)} && !document.querySelector("main [role=status].loading")`);
      await page.waitFor(`the content of ${label}`, `document.querySelector(".set-body")?.children.length > 0`);
      consoleClean(`the settings tab ${label}`);
    }
    await page.js(`location.hash = "#/settings?tab=server"; true`);
    await page.waitFor("the catalog", `document.querySelectorAll("main tbody tr").length > 3`);
    const all = (await rowsOf()).length;
    await search("history");
    await page.waitFor("the search", `location.hash.includes("q=history") && document.querySelectorAll("main tbody tr").length < ${all}`);
    await clearList();
    await page.waitFor("every setting", `document.querySelectorAll("main tbody tr").length === ${all}`);
    await pickFilter("Where it changes", "page");
    await page.waitFor("the filter", `location.hash.includes("change=page") && document.querySelectorAll("main tbody tr").length < ${all}`);
    await reloadKeeps(`document.querySelector("main select[aria-label='Where it changes']").value === "page"`, "the filter of the settings");
    await clearList();
    await sortBy("Setting");
    await page.waitFor("the sort", `location.hash.includes("sort=name")`);
    assert((await ariaSort("Setting")) === "ascending", `Setting is ${await ariaSort("Setting")}`);
    consoleClean("the settings catalog");
  });

  await step("settings: the days of history change and go back to the file", async () => {
    await page.js(`location.hash = "#/settings?tab=server"; true`);
    await page.waitFor("the catalog", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.includes("history-days"))`);
    const line = `[...document.querySelectorAll("main tbody tr")].find((one) => one.innerText.includes("history-days"))`;
    await pressLabel("Change the days of history");
    await waitDialog("Days of history");
    await set("history-days", "0");
    await blur("history-days");
    assert((await wrong("history-days")).length > 0, "0 days are accepted");
    await set("history-days", "7");
    await submitDialog();
    await page.waitFor("the new days", `${line}?.innerText.includes("7") && ${line}.innerText.includes("Set here")`);
    await pressLabel("Give the days of history back");
    await waitDialog("Days of history from the file");
    await submitDialog();
    await page.waitFor("the days of the file", `!${line}.innerText.includes("Set here")`);
    consoleClean("the days of history");
  });

  await step("settings: a webhook is made, tested and removed", async () => {
    await page.js(`location.hash = "#/integrations"; true`);
    await page.waitFor("the page", `[...document.querySelectorAll("main button")].some((one) => one.textContent.trim() === "New destination")`);
    await pressText("New destination");
    await waitDialog("New destination");
    await page.js(`(() => { const kind = document.getElementById("dest-kind"); kind.value = "webhook"; kind.dispatchEvent(new Event("change")); return true; })()`);
    await set("dest-url", "http://not-https");
    await blur("dest-url");
    assert((await wrong("dest-url")).length > 0, "an address without https is accepted");
    await set("dest-name", "chat");
    // A receiver on this machine is refused, so nothing leaves the test.
    await set("dest-url", "https://localhost:9/in");
    await submitDialog();
    await page.waitFor("the secret", `document.getElementById("secret-value")?.value.length === 64`);
    await pressText("Done", "dialog[open]");
    await page.waitFor("the webhook", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("chat"))`);
    await pressLabel("Send a test message to chat");
    await page.waitFor("the refused delivery", `document.querySelector("main").innerText.includes("Test failed") || document.querySelector("main").innerText.includes("not allowed for webhooks")`, 30_000);
    await pressLabel("Remove chat");
    await waitDialog("Remove chat");
    assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
    await submitDialog();
    await page.waitFor("the webhook is gone", `![...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("chat"))`);
    consoleClean("the webhooks");
  });

  await step("settings: an alert is made from the filters of Analytics and removed", async () => {
    await page.js(`location.hash = "#/statistics?last=3600&f=" + encodeURIComponent(JSON.stringify(["decision", "is", "block"]))`);
    await page.waitFor("the filter", `document.querySelector(".pill")?.innerText.includes("Blocked")`);
    await pressLabel("More for these filters");
    await page.js(`[...document.querySelectorAll("main [role=menuitem]")].find((one) => one.textContent.trim() === "Alert on these").click()`);
    await page.waitFor("the new alert", `location.hash === "#/integrations?part=sent" && !!document.querySelector("dialog[open] #alert-name")`);
    await set("alert-name", "blocked");
    await set("alert-limit", "0");
    await blur("alert-limit");
    assert((await wrong("alert-limit")).length > 0, "a limit of 0 is accepted");
    await set("alert-limit", "3");
    await set("alert-minutes", "10");
    await submitDialog();
    await page.waitFor("the alert", `[...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("blocked") && one.innerText.includes("Decision is Blocked"))`);
    await pressLabel("Remove alert blocked");
    await waitDialog("Remove blocked");
    await submitDialog();
    await page.waitFor("the alert is gone", `![...document.querySelectorAll("main tbody tr")].some((one) => one.innerText.startsWith("blocked"))`);
    consoleClean("the alerts");
  });

  await step("settings at 390 pixels", async () => {
    await narrow(async () => {
      for (const tab of ["server", "proxies", "policy"]) {
        await page.js(`location.hash = "#/settings?tab=${tab}"; true`);
        await page.waitFor("the tab", `document.querySelector("main [role=tab][aria-selected=true]")?.getAttribute("data-tab") === ${JSON.stringify(tab)} && document.querySelector(".set-body")?.children.length > 0`);
        await noSideways(`settings ${tab}`);
      }
    });
  });
}

// The blocks of the policy on the Settings page, as somebody who manages the settings and may also propose.
export async function blocksWalk(h) {
  const { page, assert, step, admin, passwords, signIn, signOut, pressLabel, set, tick, blur, wrong, waitDialog, closed, submitDialog, consoleClean } = h;
  const owner = "a-long-password-of-the-owner-1";
  /** Chooses an option of a list, as a person does. */
  const choose = (id, value) =>
    page.js(`(() => { const one = document.getElementById(${JSON.stringify(id)}); one.value = ${JSON.stringify(value)}; one.dispatchEvent(new Event("change", { bubbles: true })); return one.value; })()`);

  await step("settings: behavior analysis has twelve signals, three kinds of client and the order of the routes, the client score has its inputs, a campaign and its stages, and both blocks go into the draft", async () => {
    // The page of the settings needs one permission and a draft another one, so the account has both roles.
    const root = await admin.login("root", passwords.root);
    const made = await root.as("POST", "members", { password: passwords.root, name: "owner", roles: ["admin", "editor"], new_password: owner, must_change: false });
    assert(made.status < 300, `the account with both roles was refused: ${made.status} ${JSON.stringify(made.json)}`);
    await signOut(page);
    await signIn(page, "owner", owner);
    await page.js(`location.hash = "#/settings?tab=policy"; true`);
    await page.waitFor("the blocks of the policy", `[...document.querySelectorAll("main [aria-label]")].some((one) => one.getAttribute("aria-label") === "Edit the behavior block in your draft")`);
    await pressLabel("Edit the behavior block in your draft");
    await waitDialog("Behavior analysis");
    const ticks = await page.js(`[...document.querySelectorAll('dialog[open] input[type=checkbox][id^="signal-"]')].map((one) => one.closest("label").innerText.trim() + (one.checked ? " on" : ""))`);
    assert(JSON.stringify(ticks) === JSON.stringify(["Failed logins in a burst on", "Many accounts from one address", "Many paths that do not exist", "Object IDs in steps of one", "Many refused or missing objects", "Many different objects", "One account from many networks", "Requests out of the usual order", "Requests on most of the routes", "Refused input on several routes", "Many forbidden paths", "Many names of query parameters"]), `the signals are ${JSON.stringify(ticks)}`);
    const preview = () => page.js(`document.querySelector("dialog[open] pre.rule-text").textContent`);
    assert((await preview()).includes('signal "auth-failure-burst"') && !(await preview()).includes("sequential-id"), `the text of the block is ${await preview()}`);
    // Who is counted: the address alone at first, and nothing of it in the text.
    const who = () => page.js(`["ip", "network", "subject"].map((one) => document.getElementById("entity-" + one).checked).join()`);
    assert((await who()) === "true,false,false", `the kinds of client start as ${await who()}`);
    assert(!(await preview()).includes('entity "') && !(await page.js(`!!document.getElementById("f-entity-factor")`)), "a block that counts the address alone names a kind or asks for a factor");
    // A network asks for its factor, and the usual one is not written.
    await tick("entity-network");
    await page.waitFor("the factor of a network", `document.getElementById("f-entity-factor")?.value === "4"`);
    await page.waitFor("the network in the text", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('entity "ip"\\n    entity "network"\\n')`);
    await set("f-entity-factor", "17");
    await blur("f-entity-factor");
    assert((await wrong("f-entity-factor")).includes("1 to 16"), `a factor of 17 is taken: ${await wrong("f-entity-factor")}`);
    await set("f-entity-factor", "6");
    await page.waitFor("the factor in the text", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('entity "network" factor=6\\n')`);
    // The signal of a subject has networks and no least samples, and it
    // needs the subjects to be counted.
    await tick("signal-6");
    await page.waitFor("the numbers of the subject signal", `document.getElementById("f-signal-6-window")?.value === "1h" && document.getElementById("f-signal-6-distinct")?.value === "8"`);
    assert(!(await page.js(`!!document.getElementById("f-signal-6-samples")`)), "the signal of a subject asks for least samples");
    assert((await page.js(`document.querySelector('label[for="f-signal-6-distinct"]')?.textContent ?? ""`)).includes("Networks"), "the networks of a subject are not named");
    await page.js(`document.querySelector("dialog[open] form").requestSubmit(), true`);
    await page.waitFor("the refusal of a subject signal without subjects", `document.getElementById("f-entities-wrong")?.textContent.includes("Count each signed-in subject") && !!document.querySelector("dialog[open]")`);
    await tick("entity-subject");
    await page.waitFor("the subject in the text", `['entity "subject"\\n', 'signal "identity-change" window="1h" distinct=8 weight='].every((part) => document.querySelector("dialog[open] pre.rule-text").textContent.includes(part)) && !document.getElementById("f-entities-wrong")?.textContent`);
    assert(!(await preview()).split("\n").find((one) => one.includes("identity-change")).includes("min-samples"), "the signal of a subject is written with least samples");
    // The order of the routes comes with its signal. A visit needs a start,
    // the routes are the ones of the policy, and the text follows the form.
    await tick("signal-7");
    await page.waitFor("the order of the routes", `document.getElementById("f-order-gap")?.value === "10m" && !!document.getElementById("f-order-first-add")`);
    assert((await preview()) === "The form has a mistake.", "an order without a start is shown as text");
    await page.js(`document.querySelector("dialog[open] form").requestSubmit(), true`);
    await page.waitFor("the refusal of an order without a start", `document.getElementById("f-order-first-wrong")?.textContent.includes("a visit starts with") && !!document.querySelector("dialog[open]")`);
    const offered = await page.js(`[...document.getElementById("f-order-first-add").options].map((one) => one.value)`);
    assert(JSON.stringify(offered) === JSON.stringify(["", "login", "app"]), `the routes that an order can name are ${JSON.stringify(offered)}`);
    await choose("f-order-first-add", "login");
    await page.waitFor("the start of a visit in the text", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('    order {\\n        first "login"\\n    }\\n    signal')`);
    assert(JSON.stringify(await page.js(`[...document.getElementById("f-order-first-add").options].map((one) => one.value)`)) === JSON.stringify(["", "app"]), "a route that starts a visit is offered a second time");
    await choose("order-step", "login");
    await page.waitFor("a step of the order", `!!document.getElementById("f-order-after-0-add")`);
    assert((await preview()) === "The form has a mistake.", "a step that nothing follows is shown as text");
    await choose("f-order-after-0-add", "app");
    await page.waitFor("the route after the step", `[...document.querySelectorAll("#f-order-after-0 .flow-chip")].map((one) => one.textContent).join() === "app"`);
    await choose("f-order-after-0-add", "login");
    await set("f-order-gap", "25h");
    await blur("f-order-gap");
    assert((await wrong("f-order-gap")).includes("1s to 24h"), `a gap of 25 hours is taken: ${await wrong("f-order-gap")}`);
    await set("f-order-gap", "5m");
    await page.waitFor("the order in the text", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('    order gap="5m" {\\n        first "login"\\n        after "login" "app" "login"\\n    }\\n    signal')`);
    await pressLabel("Remove login from the routes after login", "dialog[open]");
    await page.waitFor("the step without the route", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('        after "login" "app"\\n    }')`);
    assert((await preview()).includes('signal "unusual-order" window="10m" min-samples=5 weight=50'), `the signal of the order is written as ${await preview()}`);
    // Learning asks the admin server and puts nothing into the form by itself.
    const before = await preview();
    await page.js(`document.getElementById("order-learn").click(), true`);
    await page.waitFor("the answer of the traffic", `!!document.getElementById("order-result")?.textContent.trim()`);
    assert((await preview()) === before, "learning from traffic changed the form");
    // The answer is a text that reads as lines, not a column of single words.
    const lines = await page.js(`(() => { const one = document.querySelector("#order-result p") ?? document.getElementById("order-result"); return { wide: one.getBoundingClientRect().width, box: document.querySelector("dialog[open] .order-box").getBoundingClientRect().width }; })()`);
    assert(lines.wide * 2 > lines.box, `the answer of the traffic is ${lines.wide} px wide in a box of ${lines.box} px`);
    assert(!/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(await page.js(`document.querySelector("dialog[open] .order-box").innerText`)), "the answer of the traffic shows an address");
    // A signal that is switched on shows its numbers, with the ones that fit it.
    await tick("signal-3");
    await page.waitFor("the numbers of the signal", `document.getElementById("f-signal-3-window")?.value === "5m" && document.getElementById("f-signal-3-samples")?.value === "8"`);
    assert(!(await page.js(`!!document.getElementById("f-signal-3-distinct")`)), "steps of one ask for a number of different IDs");
    await tick("signal-4");
    await page.waitFor("the numbers of the second signal", `document.getElementById("f-signal-4-distinct")?.value === "10"`);
    await set("f-signal-4-distinct", "151");
    await blur("f-signal-4-distinct");
    assert((await wrong("f-signal-4-distinct")).includes("1 to 150"), `151 different objects are taken: ${await wrong("f-signal-4-distinct")}`);
    assert((await preview()) === "The form has a mistake.", "a block with a mistake is shown as text");
    await set("f-signal-4-distinct", "12");
    await set("f-signal-3-window", "2m");
    // Given objects: off until it is asked for, and then written with what differs from its defaults. A cookie needs its name.
    assert(!(await preview()).includes("given"), "a block has the node of the given objects before it is asked for");
    await tick("given-on");
    await page.waitFor("the node of the given objects", `document.querySelector("dialog[open] pre.rule-text").textContent.includes("    given\\n")`);
    await choose("given-by", "cookie");
    await page.waitFor("the field for the name of the cookie", `!!document.getElementById("f-given-name")`);
    await set("f-given-name", "a b");
    await blur("f-given-name");
    assert((await wrong("f-given-name")).includes("name of the cookie"), `a cookie name with a space is taken: ${await wrong("f-given-name")}`);
    assert((await preview()) === "The form has a mistake.", "a node with a mistake is shown as text");
    await set("f-given-name", "session");
    await set("f-given-keep", "12h");
    await page.waitFor("the node with its holder", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('    given keep="12h" {\\n        holder cookie="session"\\n    }')`);
    // Shapes: off until it is asked for. A session needs the name of its cookie, and a shape is 16 hex digits.
    assert(!(await preview()).includes("shapes"), "a block has the node of the shapes before it is asked for");
    await tick("shapes-on");
    await page.waitFor("the node of the shapes", `document.querySelector("dialog[open] pre.rule-text").textContent.includes("    shapes\\n")`);
    await set("f-shapes-listed", "3F9A0C1D22B4E6F8");
    await blur("f-shapes-listed");
    assert((await wrong("f-shapes-listed")).includes("is no shape"), `a shape in capital letters is taken: ${await wrong("f-shapes-listed")}`);
    assert((await preview()) === "The form has a mistake.", "a list with a mistake is shown as text");
    await set("f-shapes-listed", "3f9a0c1d22b4e6f8");
    await choose("shapes-by", "cookie");
    await page.waitFor("the field for the name of the session cookie", `!!document.getElementById("f-shapes-name")`);
    await set("f-shapes-name", "session");
    await set("f-shapes-header", "X-Client-Shape");
    await page.waitFor("the node with its session and its list", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('    shapes header="x-client-shape" {\\n        holder cookie="session"\\n        listed "3f9a0c1d22b4e6f8"\\n    }')`);
    // Prompts: off until it is asked for. A mark is a random text, and what becomes of a client over a budget or of an answer with a mark is asked only when there is one.
    const changed = (id) => page.js(`document.getElementById(${JSON.stringify(id)}).dispatchEvent(new Event("change", { bubbles: true })); true`);
    assert(!(await preview()).includes("prompts"), "a block has the node of the prompts before it is asked for");
    await tick("prompts-on");
    await page.waitFor("the node of the prompts", `document.querySelector("dialog[open] pre.rule-text").textContent.includes("    prompts\\n")`);
    assert(!(await page.js(`!!document.getElementById("prompts-refuse") || !!document.getElementById("prompts-cut")`)), "a node without a budget or a mark asks what becomes of one");
    await set("f-prompts-marks", "short");
    await blur("f-prompts-marks");
    assert((await wrong("f-prompts-marks")).includes("is no mark"), `a short mark is taken: ${await wrong("f-prompts-marks")}`);
    await set("f-prompts-marks", "kept-apart-7f3a9c41d2e8");
    await changed("f-prompts-marks");
    await page.waitFor("the choice for an answer with a mark", `!!document.getElementById("prompts-cut")`);
    await tick("prompts-cut");
    await set("f-prompts-asked", "200000");
    await changed("f-prompts-asked");
    await page.waitFor("the choice for a client over its budget", `!!document.getElementById("prompts-refuse")`);
    await tick("prompts-refuse");
    await set("f-prompts-tries", "5");
    await page.waitFor("the node with its budget and its mark", `document.querySelector("dialog[open] pre.rule-text").textContent.includes('    prompts tries=5 asked=200000 over="refuse" leak="cut" {\\n        marks "kept-apart-7f3a9c41d2e8"\\n    }')`);
    await page.waitFor("the text of the block", `["signal \\"sequential-id\\" window=\\"2m\\"", "signal \\"object-probing\\"", "12"].every((part) => document.querySelector("dialog[open] pre.rule-text").textContent.includes(part))`);
    await submitDialog(owner);
    await closed();
    await page.waitFor("the block in the draft", `["signal \\"sequential-id\\" window=\\"2m\\"", "signal \\"object-probing\\"", "signal \\"auth-failure-burst\\"", "order gap=\\"5m\\" {", "after \\"login\\" \\"app\\"", "signal \\"unusual-order\\"", "given keep=\\"12h\\" {", "holder cookie=\\"session\\"", "shapes header=\\"x-client-shape\\" {", "listed \\"3f9a0c1d22b4e6f8\\"", "prompts tries=5 asked=200000 over=\\"refuse\\" leak=\\"cut\\" {", "marks \\"kept-apart-7f3a9c41d2e8\\""].every((part) => (JSON.parse(sessionStorage.getItem("arkgate:draft") ?? "null")?.text ?? "").includes(part))`);
    // The form reads its own text back, and a block without a signal is refused.
    await page.waitFor("the page of the settings again", `[...document.querySelectorAll("main [aria-label]")].some((one) => one.getAttribute("aria-label") === "Edit the behavior block in your draft") && !document.querySelector("main[aria-busy]")`);
    await pressLabel("Edit the behavior block in your draft");
    await waitDialog("Behavior analysis");
    assert((await page.js(`[document.getElementById("signal-3").checked, document.getElementById("f-signal-3-window").value, document.getElementById("signal-4").checked, document.getElementById("f-signal-4-distinct").value, document.getElementById("signal-5").checked].join(",")`)) === "true,2m,true,12,false", "the form does not read the block back");
    assert((await who()) === "true,true,true" && (await page.js(`document.getElementById("f-entity-factor").value`)) === "6", `the kinds of client are read back as ${await who()}`);
    const order = await page.js(`[document.getElementById("signal-7").checked, document.getElementById("f-order-gap")?.value, ...["f-order-first", "f-order-after-0"].map((id) => [...document.querySelectorAll("#" + id + " .flow-chip")].map((one) => one.textContent).join("+"))].join(",")`);
    assert(order === "true,5m,login,app", `the order is read back as ${order}`);
    const givenBack = await page.js(`[document.getElementById("given-on").checked, document.getElementById("f-given-keep").value, document.getElementById("f-given-memory").value, document.getElementById("given-by").value, document.getElementById("f-given-name").value].join(",")`);
    assert(givenBack === "true,12h,16,cookie,session", `the node of the given objects is read back as ${givenBack}`);
    const shapesBack = await page.js(`[document.getElementById("shapes-on").checked, document.getElementById("f-shapes-keep").value, document.getElementById("f-shapes-many").value, document.getElementById("shapes-by").value, document.getElementById("f-shapes-name").value, document.getElementById("f-shapes-header").value, document.getElementById("f-shapes-listed").value].join(",")`);
    assert(shapesBack === "true,1h,50,cookie,session,x-client-shape,3f9a0c1d22b4e6f8", `the node of the shapes is read back as ${shapesBack}`);
    const promptsBack = await page.js(`[document.getElementById("prompts-on").checked, document.getElementById("f-prompts-keep").value, document.getElementById("f-prompts-tries").value, document.getElementById("f-prompts-asked").value, document.getElementById("f-prompts-answered").value, document.getElementById("prompts-refuse").checked, document.getElementById("prompts-cut").checked, document.getElementById("prompts-by").value, document.getElementById("f-prompts-marks").value].join(",")`);
    assert(promptsBack === "true,30m,5,200000,,true,true,none,kept-apart-7f3a9c41d2e8", `the node of the prompts is read back as ${promptsBack}`);
    for (const at of [0, 3, 4, 6, 7]) await tick(`signal-${at}`, false);
    await page.js(`document.querySelector("dialog[open] form").requestSubmit(), true`);
    await page.waitFor("the refusal of a block without a signal", `document.getElementById("f-signals-wrong")?.textContent.includes("at least one signal") && !!document.querySelector("dialog[open]")`);
    await page.js(`document.querySelector("dialog[open]").close(), true`);
    await closed();
    consoleClean("behavior analysis in the settings");

    // The client score. The policy has a block with one input and one
    // stage. A block needs an input, an input has a weight, and a behavior
    // signal is an input only while the behavior block of the draft has it on.
    const scoreText = (parts) => `${JSON.stringify(parts)}.every((part) => document.querySelector("dialog[open] pre.rule-text").textContent.includes(part))`;
    await page.waitFor("the page of the settings after the behavior block", `[...document.querySelectorAll("main [aria-label]")].some((one) => one.getAttribute("aria-label") === "Edit the client score block in your draft") && !document.querySelector("main[aria-busy]")`);
    await pressLabel("Edit the client score block in your draft");
    await waitDialog("Client score");
    await page.waitFor("the block of the policy as text", scoreText(['scoring {\n    mode "shadow"\n\n    input "auth-failure-burst" weight=60\n\n    stage enter=20 leave=10 {\n        action "detect" reason="SCORE_WATCH"\n    }\n}']));
    await tick("input-auth-failure-burst", false);
    await page.js(`document.querySelector("dialog[open] form").requestSubmit(), true`);
    await page.waitFor("the refusal of a score without an input", `document.getElementById("f-score-inputs-wrong")?.textContent.includes("at least one input") && !!document.querySelector("dialog[open]")`);
    await tick("input-auth-failure-burst");
    await tick("input-rule-block");
    await page.waitFor("the weight of the input", `document.getElementById("f-input-rule-block-weight")?.value === "30"`);
    await page.waitFor("the input in the text", scoreText(['    input "rule-block" weight=30\n    input "auth-failure-burst" weight=60\n']));
    await set("f-input-rule-block-weight", "101");
    await blur("f-input-rule-block-weight");
    assert((await wrong("f-input-rule-block-weight")).includes("1 to 100"), `a weight of 101 is taken: ${await wrong("f-input-rule-block-weight")}`);
    await set("f-input-rule-block-weight", "35");
    await tick("input-enumeration");
    await page.waitFor("the weight of a signal", `!!document.getElementById("f-input-enumeration-weight")`);
    await blur("f-input-enumeration-weight");
    assert((await wrong("f-input-enumeration-weight")).includes("off in Behavior analysis"), `an input of a signal that is off is taken: ${await wrong("f-input-enumeration-weight")}`);
    await tick("input-enumeration", false);
    await tick("input-sequential-id");
    await page.waitFor("the input of a signal that is on", scoreText(['    input "rule-block" weight=35\n', '    input "sequential-id" weight=60\n']));
    // A campaign has its node and its input, and neither is written without the other.
    assert(!(await preview()).includes("campaign"), "a block without a campaign names one");
    await tick("campaign-on");
    await page.waitFor("the numbers of a campaign", `["f-campaign-window", "f-campaign-clients", "f-campaign-samples", "f-campaign-share", "f-campaign-weight"].map((id) => document.getElementById(id)?.value).join() === "10m,5,20,50,100"`);
    await page.waitFor("the campaign in the text", scoreText(['    campaign\n\n', '    input "campaign" weight=100\n']));
    await set("f-campaign-clients", "30");
    await blur("f-campaign-samples");
    assert((await wrong("f-campaign-samples")).includes("At least as many"), `20 requests from 30 addresses are taken: ${await wrong("f-campaign-samples")}`);
    await set("f-campaign-samples", "40");
    await set("f-campaign-share", "70");
    await page.waitFor("the campaign with its numbers", scoreText(['    campaign clients=30 min-samples=40 share=70\n']));
    // So has a rhythm, and its longest pause has room for more than one length of a pause.
    assert(!(await preview()).includes("rhythm"), "a block without a rhythm names one");
    await tick("rhythm-on");
    await page.waitFor("the numbers of a rhythm", `["f-rhythm-run", "f-rhythm-pause", "f-rhythm-idle", "f-rhythm-spread", "f-rhythm-weight"].map((id) => document.getElementById(id)?.value).join() === "12,500ms,60s,30,40"`);
    await page.waitFor("the rhythm in the text", scoreText(['    rhythm\n\n', '    input "rhythm" weight=40\n']));
    await set("f-rhythm-pause", "4s");
    await set("f-rhythm-idle", "6s");
    await blur("f-rhythm-idle");
    assert((await wrong("f-rhythm-idle")).includes("At least twice"), `a longest pause of 6s after a shortest of 4s is taken: ${await wrong("f-rhythm-idle")}`);
    await set("f-rhythm-idle", "2m");
    await set("f-rhythm-run", "20");
    await page.waitFor("the rhythm with its numbers", scoreText(['    rhythm run=20 pause="4s" idle="2m"\n']));
    // A new stage is above the one before it and records. One that refuses has a status and a hold.
    await page.js(`[...document.querySelectorAll("dialog[open] .set-form button")].find((one) => one.textContent.trim() === "Stage").click(), true`);
    await page.waitFor("the stage", `document.getElementById("f-stage-1-enter")?.value === "40" && document.getElementById("f-stage-1-leave")?.value === "20"`);
    assert((await preview()) === "The form has a mistake." && !(await page.js(`!!document.getElementById("f-stage-1-hold")`)), "a stage without a reason code is shown as text, or a stage that records asks for a hold");
    await set("f-stage-1-reason", "SCORE_HOLD");
    // The steps of the ladder. One that slows asks for a wait, and one that answers for a status and a body.
    await choose("stage-1-action", "slow");
    await page.waitFor("the wait of a stage that slows", `document.getElementById("f-stage-1-delay")?.value === "2s" && document.getElementById("f-stage-1-jitter")?.value === "" && document.getElementById("f-stage-1-hold")?.value === "10m" && !document.getElementById("f-stage-1-status")`);
    await set("f-stage-1-delay", "50ms");
    await blur("f-stage-1-delay");
    assert((await wrong("f-stage-1-delay")).includes("100ms to 30s"), `a wait of 50 ms is taken: ${await wrong("f-stage-1-delay")}`);
    await set("f-stage-1-delay", "3s");
    await set("f-stage-1-jitter", "1s");
    await page.waitFor("the stage that slows as text", scoreText(['        action "slow" reason="SCORE_HOLD" delay="3s" jitter="1s" hold="10m"\n']));
    await choose("stage-1-action", "respond");
    await page.waitFor("the answer of a stage that answers", `document.getElementById("f-stage-1-status")?.value === "200" && document.getElementById("f-stage-1-body")?.value === "" && !document.getElementById("f-stage-1-delay")`);
    assert((await preview()) === "The form has a mistake.", "a stage that answers without a body is shown as text");
    await set("f-stage-1-body", '{"items":[]}');
    await set("f-stage-1-media", "application/json");
    await page.waitFor("the stage that answers as text", scoreText(['        action "respond" reason="SCORE_HOLD" status=200 body="{\\"items\\":[]}" content-type="application/json" hold="10m"\n']));
    // One that asks for work: how much, for how long it is good, and the status of the answer that asks.
    await choose("stage-1-action", "challenge");
    await page.waitFor("the work of a stage that asks for it", `["f-stage-1-bits", "f-stage-1-valid", "f-stage-1-status", "f-stage-1-hold"].map((id) => document.getElementById(id)?.value).join() === "18,5m,429,10m" && !document.getElementById("f-stage-1-body")`);
    await page.waitFor("the stage that asks for work as text", scoreText(['        action "challenge" reason="SCORE_HOLD" bits=18 valid="5m" status=429 hold="10m"\n']));
    await set("f-stage-1-bits", "30");
    await blur("f-stage-1-bits");
    assert((await wrong("f-stage-1-bits")).includes("8 to 26"), `work of 30 bits is taken: ${await wrong("f-stage-1-bits")}`);
    await set("f-stage-1-bits", "20");
    await set("f-stage-1-valid", "2m");
    await page.waitFor("the work with its numbers", scoreText(['        action "challenge" reason="SCORE_HOLD" bits=20 valid="2m" status=429 hold="10m"\n']));
    await choose("stage-1-action", "block");
    await page.waitFor("the status and the hold of a refusal", `document.getElementById("f-stage-1-status")?.value === "429" && document.getElementById("f-stage-1-hold")?.value === "10m"`);
    await set("f-stage-1-leave", "21");
    await blur("f-stage-1-leave");
    assert((await wrong("f-stage-1-leave")).includes("half of enter"), `a stage that leaves at 21 of 40 is taken: ${await wrong("f-stage-1-leave")}`);
    await set("f-stage-1-leave", "15");
    await choose("score-mode", "enforce");
    await tick("score-network");
    await page.waitFor("the block as text", scoreText(['    mode "enforce"\n    network\n    campaign clients=30', '    stage enter=40 leave=15 {\n        action "block" reason="SCORE_HOLD" status=429 hold="10m"\n    }\n}']));
    await submitDialog(owner);
    await closed();
    await page.waitFor("the score in the draft", `['scoring {', 'campaign clients=30 min-samples=40 share=70', 'input "campaign" weight=100', 'rhythm run=20 pause="4s" idle="2m"', 'input "rhythm" weight=40', 'action "block" reason="SCORE_HOLD"', 'signal "sequential-id" window="2m"'].every((part) => (JSON.parse(sessionStorage.getItem("arkgate:draft") ?? "null")?.text ?? "").includes(part))`);
    // The form reads its own text back.
    await page.waitFor("the page of the settings with the score", `[...document.querySelectorAll("main [aria-label]")].some((one) => one.getAttribute("aria-label") === "Edit the client score block in your draft") && !document.querySelector("main[aria-busy]")`);
    await pressLabel("Edit the client score block in your draft");
    await waitDialog("Client score");
    const back = await page.js(`[document.getElementById("score-mode").value, document.getElementById("input-rule-block").checked, document.getElementById("f-input-rule-block-weight").value, document.getElementById("input-enumeration").checked, document.getElementById("score-network").checked, document.getElementById("score-subject").checked, document.getElementById("campaign-on").checked, document.getElementById("f-campaign-clients").value, document.getElementById("f-campaign-share").value, document.getElementById("stage-1-action").value, document.getElementById("f-stage-1-leave").value].join(",")`);
    assert(back === "enforce,true,35,false,true,false,true,30,70,block,15", `the score is read back as ${back}`);
    await page.js(`document.querySelector("dialog[open]").close(), true`);
    await closed();
    consoleClean("the client score in the settings");
    // The signed agents: a block needs an agent and an agent a
    // key, a refusal has a status, and the form reads its own text back.
    const agentKey = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
    const agentsText = (parts) => `${JSON.stringify(parts)}.every((part) => document.querySelector("dialog[open] pre.rule-text").textContent.includes(part))`;
    const agentsButton = `[...document.querySelectorAll("main [aria-label]")].some((one) => one.getAttribute("aria-label") === "Edit the signed agents block in your draft") && !document.querySelector("main[aria-busy]")`;
    await page.waitFor("the page of the settings after the score", agentsButton);
    await pressLabel("Edit the signed agents block in your draft");
    await waitDialog("Signed agents");
    await page.js(`document.querySelector("dialog[open] form").requestSubmit(), true`);
    await page.waitFor("the refusal of a block without an agent", `document.getElementById("f-agents-list-wrong")?.textContent.includes("Add an agent") && !!document.querySelector("dialog[open]")`);
    await page.js(`[...document.querySelectorAll("dialog[open] .set-form button")].find((one) => one.textContent.trim() === "Agent").click(), true`);
    await page.waitFor("the fields of an agent", `!!document.getElementById("f-agent-0-name") && !!document.getElementById("f-agent-0-keys")`);
    await set("f-agent-0-name", "Example Crawler");
    await blur("f-agent-0-name");
    assert((await wrong("f-agent-0-name")).includes("small letters"), `a name with a space is taken: ${await wrong("f-agent-0-name")}`);
    await set("f-agent-0-name", "example-crawler");
    await set("f-agent-0-keys", "not-a-key");
    await blur("f-agent-0-keys");
    assert((await wrong("f-agent-0-keys")).includes("43 characters"), `a text that is no key is taken: ${await wrong("f-agent-0-keys")}`);
    await set("f-agent-0-keys", agentKey);
    await blur("f-agent-0-keys");
    assert((await wrong("f-agent-0-keys")) === "", `a key is refused: ${await wrong("f-agent-0-keys")}`);
    await page.waitFor("the agent as text", agentsText([`agents {\n    agent "example-crawler" {\n        key "${agentKey}"\n    }\n}`]));
    // An impostor needs a word to be one by.
    await choose("f-agents-impostor", "block");
    await page.waitFor("the status of the refusal", `document.getElementById("f-agents-status")?.value === "403"`);
    await blur("f-agents-impostor");
    assert((await wrong("f-agents-impostor")).includes("User-Agent word"), `an impostor without a word is taken: ${await wrong("f-agents-impostor")}`);
    await set("f-agent-0-words", "ExampleCrawler/");
    await set("f-agents-forward", "X-Forwarded-For");
    await blur("f-agents-forward");
    assert((await wrong("f-agents-forward")).includes("Proxies write"), `a header of a proxy is taken: ${await wrong("f-agents-forward")}`);
    await set("f-agents-forward", "x-verified-agent");
    await set("f-agents-age", "1h");
    await tick("agent-0-scored", false);
    await page.waitFor("the block as text", agentsText([`agents {\n    max-age "1h"\n    forward "x-verified-agent"\n    impostor "block" status=403\n    agent "example-crawler" {\n        key "${agentKey}"\n        user-agent "ExampleCrawler/"\n        scored #false\n    }\n}`]));
    await submitDialog(owner);
    await closed();
    await page.waitFor("the agents in the draft", `['agents {', 'impostor "block" status=403', 'agent "example-crawler" {', 'scored #false'].every((part) => (JSON.parse(sessionStorage.getItem("arkgate:draft") ?? "null")?.text ?? "").includes(part))`);
    await page.waitFor("the page of the settings with the agents", agentsButton);
    await pressLabel("Edit the signed agents block in your draft");
    await waitDialog("Signed agents");
    const agentsBack = await page.js(`[document.getElementById("f-agent-0-name").value, document.getElementById("f-agent-0-keys").value, document.getElementById("f-agent-0-words").value, document.getElementById("agent-0-refused").checked, document.getElementById("agent-0-scored").checked, document.getElementById("f-agents-impostor").value, document.getElementById("f-agents-status").value, document.getElementById("agents-scheme").value, document.getElementById("f-agents-skew").value, document.getElementById("f-agents-age").value, document.getElementById("f-agents-forward").value].join(",")`);
    assert(agentsBack === `example-crawler,${agentKey},ExampleCrawler/,false,false,block,403,https,1m,1h,x-verified-agent`, `the agents are read back as ${agentsBack}`);
    // An agent that is refused has a status and no score to be kept out of.
    await tick("agent-0-refused");
    await page.waitFor("the status of a refused agent", `document.getElementById("f-agent-0-status")?.value === "403" && !document.getElementById("agent-0-scored")`);
    await page.js(`document.querySelector("dialog[open]").close(), true`);
    await closed();
    consoleClean("the signed agents in the settings");
    // Nothing of this stays for the steps that follow: neither the draft nor the account.
    await page.js(`sessionStorage.removeItem("arkgate:draft"), true`);
    await signOut(page);
    const gone = await (await admin.login("root", passwords.root)).as("POST", "members/owner/remove", { password: passwords.root });
    assert(gone.status < 300, `the account was not removed: ${gone.status} ${JSON.stringify(gone.json)}`);
    await signIn(page, "root", passwords.root);
  });
}


// The policy page and the rule builder, as an editor.
export async function policyWalk(h) {
  const { page, assert, step, text, hash, open, pressText, pressLabel, set, blur, wrong, rowsOf, waitDialog, closed, submitDialog, consoleClean, narrow, noSideways, reloadKeeps, sortBy, search, clearList, said, escapeReturns } = h;

  await step("policy: the routes tab searches and filters, and keeps both in the address", async () => {
    await open("policy?tab=routes", "Policy");
    await page.waitFor("the routes", `document.querySelectorAll("main tbody tr").length >= 2`);
    const all = (await rowsOf()).length;
    await search("login");
    await page.waitFor("the search", `document.querySelectorAll("main tbody tr").length === 1 && location.hash.includes("q=login")`);
    await clearList();
    await page.waitFor("every route", `document.querySelectorAll("main tbody tr").length === ${all}`);
    // The first filter of the list has an option that hides at least one route.
    const picked = await page.js(`(() => {
      const select = document.querySelector("main .list-bar select");
      const option = [...select.options].find((one) => one.value);
      select.value = option.value;
      select.dispatchEvent(new Event("change", { bubbles: true }));
      return [select.getAttribute("aria-label"), option.value];
    })()`);
    await page.waitFor("the filter in the address", `location.hash.includes(${JSON.stringify(`${picked[1]}`)})`);
    await reloadKeeps(`document.querySelector("main .list-bar select").value === ${JSON.stringify(picked[1])}`, `the filter ${picked[0]}`);
    await clearList();
    await open("policy?tab=versions", "Policy");
    await page.waitFor("the versions", `document.querySelectorAll("main tbody tr").length >= 1`);
    await open("policy?tab=text", "Policy");
    consoleClean("the policy page");
  });

  await step("policy: the rule builder writes the new conditions and the check shows its warnings", async () => {
    await open("policy/edit", "Change policy");
    await page.waitFor("the editor", `!!document.getElementById("policy-text")`);
    const rule = async (id, field, fill) => {
      await pressText("New rule");
      await waitDialog("New rule").catch(() => {});
      await page.waitFor("the form", `!!document.querySelector("dialog[open] #rule-id")`);
      await set("rule-id", id);
      await page.js(`(() => { const one = document.querySelector("dialog[open] select[aria-label=Field]"); one.value = ${JSON.stringify(field)}; one.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`);
      await fill();
      await set("rule-reason", id.toUpperCase().replaceAll("-", "_"));
      const shown = await page.js(`document.querySelector("dialog[open] .rule-text").textContent`);
      await page.js(`document.querySelector("dialog[open] form.builder").requestSubmit()`);
      return shown;
    };
    const bot = await rule("walk-bot", "bot", async () => {
      await page.js(`(() => { const one = document.querySelector("dialog[open] .condition select:not([aria-label])"); one.value = "tool-user-agent"; one.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`);
    });
    assert(bot.includes("bot") && bot.includes("tool-user-agent"), `the rule text is ${bot}`);
    await page.waitFor("the dialog to close and the check", `!document.querySelector("dialog[open]") && document.querySelector("main").innerText.includes("The policy compiles")`, 30_000);
    assert((await page.js(`document.getElementById("policy-text").value`)).includes('rule "walk-bot"'), "the rule is not in the text");
    const ssrf = await rule("walk-ssrf", "ssrf-target", async () => {
      await set(await page.js(`document.querySelector("dialog[open] .condition input.wide").id`), "callback");
    });
    assert(ssrf.includes("ssrf") && ssrf.includes("callback"), `the rule text is ${ssrf}`);
    await page.waitFor("the dialog to close", `!document.querySelector("dialog[open]")`, 30_000);
    await page.waitFor("both rules", `document.getElementById("policy-text").value.includes('rule "walk-ssrf"')`);
    const listed = await rule("walk-list", "address-list", async () => {
      await set(await page.js(`document.querySelector("dialog[open] .condition input.wide").id`), "edge-block");
    });
    assert(listed.includes("address") && listed.includes("edge-block"), `the rule text is ${listed}`);
    await page.waitFor("the answer of the check", `!document.querySelector("dialog[open]") && /warning|compiles|does not|cannot|unknown/i.test(document.querySelector("main").innerText)`, 30_000);
    assert((await text()).includes("warning"), `the check shows no warning: ${(await text()).slice(-700)}`);
    consoleClean("the rule builder");
  });

  await step("policy: the draft is discarded after one question", async () => {
    await pressLabel("Discard draft");
    await waitDialog("Discard draft");
    assert(await page.js(`document.activeElement?.textContent === "Cancel"`), "the destructive button has the focus");
    await escapeReturns(`document.activeElement?.getAttribute("aria-label") === "Discard draft"`, "discard");
    await pressLabel("Discard draft");
    await waitDialog("Discard draft");
    await submitDialog();
    await page.waitFor("the draft is gone", `!document.querySelector("dialog[open]") && !sessionStorage.getItem("arkgate:draft")`);
    consoleClean("the draft");
  });

  await step("policy at 390 pixels", async () => {
    await narrow(async () => {
      for (const address of ["policy?tab=routes", "rules", "policy?tab=versions", "changes", "audit", "flows", "domains"]) {
        await open(address, await page.js(`document.querySelector("main h1")?.innerText ?? ""`).then(() => address.startsWith("policy") ? "Policy" : address === "rules" ? "Rules" : address === "changes" ? "Changes" : address === "audit" ? "Audit log" : address === "flows" ? "Sequence flows" : "Domains"));
        await noSideways(address);
      }
    });
  });
}

// Sequence flows, as an editor, after a flow named "flow" is in the active policy.
export async function flowsWalk(h) {
  const { page, assert, step, hash, rowsOf, pressText, pressLabel, consoleClean, escapeReturns, waitDialog, closed, search, clearList, sortBy, ariaSort, narrow, noSideways, reloadKeeps } = h;
  // A page that was left by a sign-in may put its own address back once, so the address is set again until it holds.
  // A new address draws the page again a moment later, and until then the page of before is still there and may
  // already look ready. So what is on the page now is marked, and the page counts as ready when the mark is gone.
  const go = async (address, ready, what) => {
    const path = `#/${address.split("?")[0]}`;
    await page.js(`(() => {
      const to = ${JSON.stringify(`#/${address}`)};
      if (location.hash !== to) document.querySelector("main")?.firstElementChild?.setAttribute("data-before", "");
      location.hash = to;
      return true;
    })()`);
    await page.waitFor(what, `location.hash.split("?")[0] === ${JSON.stringify(path)} ? (!document.querySelector("main > [data-before]") && !document.querySelector("main[aria-busy]") && (${ready})) : (location.hash = ${JSON.stringify(`#/${address}`)}, false)`);
  };


  await step("flows: search and sort stay in the address, and a strange sort key is ignored", async () => {
    await go("flows", `!!document.getElementById("flows-search") && document.querySelectorAll("main tbody tr").length >= 1`, "the list of flows");
    await search("flow");
    await page.waitFor("the search in the address", `location.hash.includes("q=flow")`).catch(async (error) => {
      throw new Error(`${error.message}; the address is ${await page.js("location.hash")} and the heading ${await page.js("document.querySelector('main h1')?.textContent")}`);
    });
    await reloadKeeps(`document.querySelector('main input[type=search]')?.value === "flow"`, "the search of the flows");
    await clearList();
    await page.waitFor("the search cleared", `!location.hash.includes("q=")`);
    assert((await hash()).split("?")[0] === "#/flows", `after clearing the address is ${await hash()}`);
    await sortBy("Refused");
    await page.waitFor("the sort in the address", `location.hash.includes("sort=refused")`);
    assert(["ascending", "descending"].includes(await ariaSort("Refused")), "the sort head does not say how it sorts");
    await reloadKeeps(`location.hash.includes("sort=refused")`, "the sort of the flows");
    // A sort key that is no column is dropped, and the page still draws.
    await go("flows?sort=__proto__", `!!document.getElementById("flows-search") && document.querySelectorAll("main tbody tr").length >= 1 && document.querySelector("main h1")`, "the list with a key that is no column");
    await go("flows?sort=constructor&dir=desc", `!!document.getElementById("flows-search") && document.querySelectorAll("main tbody tr").length >= 1`, "the list with another key that is no column");
    consoleClean("the list of flows");
  });

  await step("flows: delete asks once, Escape cancels and the focus returns", async () => {
    await go("flows", `!!document.getElementById("flows-search") && document.querySelectorAll("main tbody tr").length >= 1`, "the list of flows");
    const opener = `document.activeElement?.getAttribute("aria-label") === "Delete flow flow"`;
    await pressLabel("Delete flow flow");
    await escapeReturns(opener, "deleting a flow");
    assert((await rowsOf()).some((row) => row.startsWith("flow")), "the flow is gone after Escape");
    // The page can be drawn again while a dialog is open. The focus then goes to the control that has the name now.
    await pressLabel("Delete flow flow");
    await waitDialog("Delete flow flow");
    await page.js(`window.beforeDraw = document.querySelector('main [aria-label="Delete flow flow"]'); window.dispatchEvent(new HashChangeEvent("hashchange")); true`);
    await page.waitFor("the list drawn again under the dialog", `(() => { const now = document.querySelector('main [aria-label="Delete flow flow"]'); return !!now && now !== window.beforeDraw && !!document.querySelector("dialog[open]"); })()`);
    await escapeReturns(opener, "deleting a flow after the page was drawn again");
  });

  await step("flows: the starting points, the validation of a name, the live view and the suggestion page", async () => {
    await go("flows/new", `document.querySelectorAll("a.flow-shape").length === 6`, "the gallery");
    await go("flows/new?template=empty", `!!document.getElementById("flow-id")`, "the new flow");
    await page.fill("#flow-id", "Not Valid!");
    await page.js(`document.getElementById("flow-id").dispatchEvent(new Event("blur")); true`);
    await page.waitFor("the problem next to the name", `(document.getElementById("flow-id-wrong")?.textContent ?? "") !== ""`);
    await page.fill("#flow-id", "walked");
    await page.waitFor("the problem gone", `(document.getElementById("flow-id-wrong")?.textContent ?? "") === ""`);
    // A flow with changes asks before it is left.
    await page.js(`location.hash = "#/flows/flow/live"; true`);
    await waitDialog("Leave this page");
    await pressText("Leave", "dialog[open]");
    await go("flows/flow/live", `!!document.querySelector("main [role=tablist]")`, "the live view");
    consoleClean("the live view");
    await go("flows/suggest", `!!document.querySelector("main [role=tablist]")`, "the suggestion page");
    consoleClean("the suggestion page");
  });

  await step("flows: no sideways scroll at 390 px", async () => {
    await narrow(async () => {
      await go("flows", `!!document.getElementById("flows-search") && document.querySelectorAll("main tbody tr").length >= 1`, "the list of flows");
      await noSideways("the list of flows");
      await go("flows/flow", `document.querySelectorAll(".flow-card").length >= 1`, "the flow");
      await noSideways("the flow");
    });
  });
}

// The viewer sees no page and no action that changes anything, and the server refuses the calls.
export async function viewerWalk(h) {
  const { page, assert, step, passwords, admin, signIn, signOut, hash, consoleClean } = h;

  await step("viewer: no forbidden page, no forbidden action, and the server refuses the calls", async () => {
    await signOut(page);
    await signIn(page, "viewer", passwords.viewer);
    const links = await page.js(`[...document.querySelectorAll("a[href^='#/']")].map((one) => one.getAttribute("href"))`);
    for (const forbidden of ["#/members", "#/settings"]) assert(!links.includes(forbidden), `the viewer is offered ${forbidden}`);
    for (const [address, title] of [["members", "Members"], ["settings", "Settings"], ["policy/edit", "Policy"]]) {
      await page.js(`location.hash = ${JSON.stringify(`#/${address}`)}; true`);
      await page.waitFor(`the answer for ${address}`, `location.hash === ${JSON.stringify(`#/${address}`)} && !!document.querySelector("main h1")`);
      await page.js(`new Promise((done) => setTimeout(done, 700))`);
      assert(await page.js(`!document.querySelector("main textarea, #members-search") && !document.title.startsWith(${JSON.stringify(`${title} -`)}) || (${JSON.stringify(address)} === "policy/edit" && !document.querySelector("main textarea"))`), `the viewer got the page ${address}`);
    }
    const viewer = await admin.login("viewer", passwords.viewer);
    assert(viewer.status === 200, `the viewer could not sign in by the API: ${viewer.status}`);
    for (const [method, path, body] of [
      ["GET", "members"],
      ["POST", "members", { name: "intruder", role: "viewer", password: "x".repeat(16) }],
      ["GET", "groups"],
      ["PUT", "settings/alerts", {}],
      ["POST", "proposals", { summary: "no", text: "" }],
      ["POST", "tokens", { name: "no", role: "viewer" }],
    ]) {
      const answer = await viewer.as(method, path, body);
      assert(answer.status >= 400 && answer.status < 500, `${method} ${path} answered ${answer.status} to the viewer`);
    }
    consoleClean("the viewer");
    await signOut(page);
    assert(await page.js(`Object.keys(sessionStorage).filter((key) => key.startsWith("arkgate:")).length === 0`), "a sign-out left arkgate keys in the session storage");
    await signIn(page, "root", passwords.root);
  });
}
