// The Settings area: every setting of the process files and of the policy
// outside its routes, the fleet, webhooks, alerts and the export. Text from
// the server only ever reaches the page as text nodes.
import { api, el, go, may } from "/app.js";
import { confirmDialog, empty, facts, failure, field, head, icon, iconButton, listControls, modal, mono, notice, numbers, row, state, table, tabBar, toast } from "/parts.js";
import * as views from "/views.js";
import { sharedDraft, writeDraft } from "/views.js";
import { AGENTS, BOUNDS, CAMPAIGN, ENTITIES, FACTOR, GIVEN, HOLDERS, INPUT_GROUPS, ORDER, PROMPTS, RHYTHM, SCOPES, SCORES, SESSIONS, SHAPES, SIGNALS, STAGE, STAGE_ACTIONS, STORE_ERRORS, agentsFromModel, agentsText, applyAgents, applyBehavior, applyCrs, applyScoring, applyTrust, behaviorFromModel, behaviorText, blankAgent, blankIngress, blankList, blankStage, checkAgents, checkBehavior, checkCrs, checkScoring, checkTrust, crsFromModel, crsText, drop, hasComment, listText, mergeOrder, orderRoutes, scoringFromModel, scoringText, setStageAction, trustFromModel, trustText } from "/policy-blocks.js";

const TABS = [
  ["server", "Admin server", "settings"],
  ["proxies", "Proxies", "settings"],
  ["policy", "Policy", "settings"],
  ["accounts", "People", "accounts"],
];
const SOURCE = { file: ["", "File"], default: ["", "Default"], "set here": ["good", "Set here"], policy: ["", "Policy"], host: ["", "Host"] };
const HOW = { page: "This page, at once", policy: "Policy change, after approval", file: "Process file, then restart" };
const BLOCK_OF = (name) => (/^(trust|cidr-list)$/.test(name) ? "trust" : name.startsWith("crs") ? "crs" : name.startsWith("behavior") ? "behavior" : name.startsWith("scoring") ? "scoring" : name.startsWith("agents") ? "agents" : null);
const BLOCK_NAMES = { trust: "trust", crs: "CRS", behavior: "behavior", scoring: "client score", agents: "signed agents" };
const AREA_TAB = { admin: "server", policy: "policy", proxy: "proxies" };

/** The page. The hash query holds the tab, the search, the filters and the sort. */
export async function settings(_parts, question) {
  const tabs = TABS.filter(([, , permission]) => may(permission));
  const query = new URLSearchParams(question ?? "");
  const tab = tabs.some(([key]) => key === query.get("tab")) ? query.get("tab") : tabs[0]?.[0];
  if (!tab) return [head("Settings"), empty("Nothing to show", "Your account has no permission for the settings.")];
  const nav = tabBar("Settings area", tabs.map(([key, label]) => ({ key, label, href: `#/settings?tab=${key}` })), tab);
  const tools = [];
  if (may("settings")) tools.push(iconButton("download", "Download the settings for support", () => exportAll()));
  const body = el("div", { class: "set-body" });
  // Each part says what it is, where its values come from and how they change.
  const LINES = {
    server: "Read from the file the admin server was started with. Change the file and restart. A few values can change on this page.",
    proxies: "Reported by each proxy. Change its file and reload it.",
    policy: "Part of the published policy. Change it in a draft and propose it.",
    accounts: "Members, groups and roles live under Access. Webhooks and alerts moved to Integrations.",
  };
  const page = [head("Settings", LINES[tab] ?? "", ...tools), nav, body];
  try {
    if (tab === "server" || tab === "policy") body.append(await catalog(tab === "server" ? "admin" : "policy", query));
    else if (tab === "proxies") body.append(await proxies(query));
    else body.append(el("div", { class: "row" }, [["members", "Members"], ["groups", "Groups"], ["roles", "Roles"]].map(([target, label]) => el("a", { class: "button", href: `#/${target}` }, label))));
  } catch (error) {
    if (error.status === 401) return page;
    body.append(failure(error, () => go(`settings?tab=${tab}`)));
  }
  return page;
}

// The list of settings, with search, filters and sort.

async function catalog(area, query) {
  const all = (await api("GET", "settings/catalog")).items.filter((one) => one.area === area);
  const sections = [...new Set(all.map((one) => one.section))];
  const filters = [{ key: "section", label: "Section", options: [["", "All sections"], ...sections.map((name) => [name, name])] }];
  // Open on what is set. The ones that are not set are one choice away.
  if (area === "admin") filters.push({ key: "shown", label: "Which settings", options: [["", "Set values"], ["all", "All, with not set"]] });
  if (area === "admin") filters.push({ key: "change", label: "Where it changes", options: [["", "Any change"], ["page", "Page"], ["file", "File"]] });
  const holder = el("div");
  const controls = listControls({ path: "settings", question: query.toString(), label: "settings", filters, sort: "order", keep: { tab: AREA_TAB[area] }, change: () => draw() });
  const draw = () => {
    const needle = controls.state.q.toLowerCase();
    const matched = all.filter((one) => (!controls.state.section || one.section === controls.state.section) && (!controls.state.change || one.change === controls.state.change) && (area !== "admin" || controls.state.shown === "all" || needle || one.value.length > 0) && (!needle || [one.name, one.what, one.section, ...one.value].some((text) => text.toLowerCase().includes(needle))));
    const shown = controls.sorted(matched, (one, key) => (key === "name" ? one.name : key === "source" ? one.source : all.indexOf(one)));
    controls.count(shown.length, all.length);
    holder.replaceChildren(shown.length ? rows(shown, controls) : controls.none(all.length, empty("No settings", "This area lists none.")));
  };
  draw();
  const note = area === "policy" && sharedDraft() ? notice("warn", "Your draft has changes. ", el("a", { href: "#/policy/edit" }, "Open the draft")) : null;
  return el("div", { class: "set-wrap" }, note, legend(), controls.bar, holder);
}

/** What the chips of the Source column mean. */
function legend() {
  const items = [["File", "Read from the process file. Change the file and restart."], ["Default", "Nothing is set, the built-in value is used."], ["Policy", "Part of the published policy. Change it in a draft."], ["Set here", "Changed on this page."], ["Host", "Lives on the host of a proxy."]];
  return el("dl", { class: "set-legend", "aria-label": "Where a value comes from" }, items.map(([name, text]) => el("div", {}, el("dt", {}, state(SOURCE[name.toLowerCase()]?.[0] ?? "", name)), el("dd", {}, text))));
}

function rows(shown, controls) {
  const trs = shown.map((one) => {
    const [kind, text] = SOURCE[one.source] ?? ["", one.source];
    const value = one.value.length ? one.value.map((line) => el("div", { class: "set-value mono" }, line)) : el("span", { class: "soft" }, one.area === "proxy" ? "On the host" : "Not set");
    const edit = editor(one);
    const tools = [...edit, iconButton("info", `Details of ${one.name}`, () => modal({ title: one.name }, detail(one)))];
    return row(el("td", {}, mono(one.name), el("small", { class: "soft block" }, one.section)), el("td", {}, value), el("td", {}, state(kind, text), edit.length ? el("small", { class: "soft block" }, "Edit with the pencil") : null), el("td", { class: "actions shown" }, el("span", { class: "icon-row" }, tools)));
  });
  return table([{ key: "name", label: "Setting" }, "Value", { key: "source", label: "Source" }, { label: "Actions", sr: true }], trs, "Settings", controls);
}

function detail(one) {
  const copy = iconButton("copy", `Copy the line for ${one.name}`, async () => {
    try {
      await navigator.clipboard.writeText(one.line);
      toast("Line copied");
    } catch {
      toast("The browser did not allow the copy");
    }
  });
  return facts([
    ["What it does", one.what],
    ["Default", one.default],
    ["Changes", HOW[one.change]],
    [one.change === "file" ? "Line for the file" : "Where", el("span", { class: "set-line" }, el("code", {}, one.line), one.change === "file" ? copy : null)],
    ["Not on a page", one.why],
    ["The file says", one.file_value],
  ]);
}

/** The edit controls of a row, or none when it cannot change here. */
function editor(one) {
  if (one.id === "admin.history-days") {
    const tools = [iconButton("edit", "Change the days of history", () => changeDays(one))];
    if (one.source === "set here") tools.push(iconButton("undo", "Give the days of history back to the file", () => useFile()));
    return tools;
  }
  if (one.area !== "policy" || !may("propose")) return [];
  const block = BLOCK_OF(one.name);
  if (block) return [iconButton("edit", `Edit the ${BLOCK_NAMES[block]} block in your draft`, () => openBlock(block))];
  const to = one.name === "upstreams" ? "#/policy" : "#/policy/edit";
  return [el("a", { class: "button quiet", href: to, "aria-label": `Open ${one.name} on the Policy page`, title: `Open ${one.name} on the Policy page` }, icon("edit"))];
}

function changeDays(one) {
  const days = field("history-days", "Days", el("input", { "data-value": "days", type: "number", inputmode: "numeric", required: true, min: 1, max: 366, step: 1, value: one.value[0] }), { bound: "1 to 366", info: "Fewer days remove the older requests for good." });
  views.confirmed("Days of history", null, days, "Change", async ({ password, days: value }) => {
    if (!days.validate()) throw new Error("Days: 1 to 366");
    await api("POST", "settings/history-days", { password, days: value });
    toast("Days of history changed");
    go("settings?tab=server");
  });
}
function useFile() {
  views.confirmed("Days of history from the file", "If the file says fewer days, the older requests are removed for good.", null, "Use the file", async ({ password }) => {
    await api("POST", "settings/history-days", { password });
    toast("The file decides the days of history");
    go("settings?tab=server");
  });
}

// The fleet.

async function proxies(query) {
  const fleet = await api("GET", "settings/fleet");
  const known = fleet.proxies.map((proxy) => {
    const versions = [...new Set(proxy.replicas.map((r) => r.version).filter(Boolean))];
    const failing = proxy.replicas.some((r) => r.reload_failing);
    const status = !proxy.replicas.length ? state("", "No answer yet") : proxy.up === proxy.replicas.length ? state("good", "Up") : proxy.up ? state("warn", "Partly up") : state("bad", "Down");
    return row(mono(proxy.name), mono(proxy.place), el("td", {}, status, failing ? " " : null, failing ? state("bad", "Reload fails") : null), el("td", { class: "num" }, `${proxy.up} of ${proxy.replicas.length}`), versions.length ? versions.map((v) => mono(v)) : el("span", { class: "soft" }, "None"));
  });
  const fleetTable = fleet.proxies.length ? table(["Proxy", "Looks at", "State", "#Replicas", "Policy"], known, "Proxies of the fleet") : empty("No proxy is named", "Add a proxy line to the process file of the admin server.");
  const ups = fleet.upstreams.length
    ? el("details", { class: "more" }, el("summary", {}, `Upstreams of version ${fleet.version.sequence}, ${fleet.upstreams.length}`), table(["Name", "Address", "Kind"], fleet.upstreams.map((u) => row(mono(u.name), mono(u.address), u.honeypot ? state("shadow", "Honeypot") : "")), "Upstreams"))
    : null;
  const networks = fleet.upstream_networks.length ? facts([["Upstream networks", fleet.upstream_networks.map((n, at) => [at ? ", " : "", mono(n)])]]) : null;
  const listing = await catalog("proxy", query);
  return el("div", { class: "set-wrap" }, fleetTable, ups, networks, el("h2", { class: "set-title" }, "Process file of a proxy"), listing);
}

// The export.

async function exportAll() {
  try {
    const document = await api("GET", "settings/export");
    const blob = new Blob([`${JSON.stringify(document, null, 2)}\n`], { type: "application/json" });
    const link = el("a", { href: URL.createObjectURL(blob), download: `arkgate-settings-${new Date().toISOString().slice(0, 10)}.json` });
    window.document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    toast("Settings downloaded, no secret in them");
  } catch (error) {
    if (error.status !== 401) toast(error.message);
  }
}

// The blocks of the policy.

let busy = false;
async function openBlock(kind) {
  if (busy) return;
  busy = true;
  try {
    const { version } = await api("GET", "policy");
    const draft = sharedDraft();
    const base = draft?.text ?? version.text;
    let model;
    try {
      model = (await api("POST", "policy/check", { text: base })).model;
    } catch (error) {
      if (error.status === 401) return;
      toast(draft ? "Your draft does not compile yet. Fix it on the Policy page first" : error.message);
      return;
    }
    const start = { trust: trustFromModel, crs: crsFromModel, behavior: behaviorFromModel, scoring: scoringFromModel, agents: agentsFromModel }[kind](model);
    BLOCKS[kind].open({ version, base, state: start });
  } catch (error) {
    if (error.status !== 401) toast(error.message);
  } finally {
    busy = false;
  }
}

/** One dialog for the forms of the blocks. `build` returns the fields. */
function dialog({ title, state: value, check, text, apply, build, name, comments, existing, version, base }) {
  const preview = el("pre", { class: "rule-text", "aria-label": "The block as text" });
  const box = el("div", { class: "set-form" });
  const refresh = () => {
    preview.textContent = Object.keys(check(value)).length ? "The form has a mistake." : text(value);
  };
  /** A labelled input that is checked next to it, on blur and on submit. */
  const mine = (key, label, input, more = {}) => field(`f-${key}`, label, input, { ...more, check: () => check(value)[key] });
  const redraw = () => box.replaceChildren(...build({ field: mine, redraw: () => (redraw(), refresh()), refresh }));
  redraw();
  const remove = () => confirmDialog({
    title: `Remove ${title}`,
    text: `The ${title} block leaves your draft. The running policy changes only after a proposal is approved.`,
    label: "Remove",
    kind: "danger",
    work: async () => {
      const next = drop(base, name);
      await api("POST", "policy/check", { text: next });
      writeDraft(version, next);
      toast("Block removed from your draft");
      dlg.close();
      go("settings?tab=policy");
    },
  });
  const effects = ["Takes effect after the change is proposed and approved"];
  if (comments && hasComment(base, name)) effects.push("Comments inside this block are not kept");
  const dlg = confirmDialog({
    title,
    wide: true,
    effects,
    label: "Put into draft",
    fields: el("div", { class: "set-form" }, box, existing ? el("div", { class: "icon-row" }, iconButton("trash", `Remove the ${title} block from your draft`, remove, "danger")) : null),
    preview: el("div", {}, el("h3", { class: "set-sub" }, "As text"), preview),
    work: async () => {
      const next = apply(base, value);
      await api("POST", "policy/check", { text: next });
      writeDraft(version, next);
      toast("In your draft, not yet in force");
      go("settings?tab=policy");
    },
  });
  refresh();
}

const input = (value, more = {}) => el("input", { value: value ?? "", autocomplete: "off", spellcheck: "false", ...more });
const number = (value, more = {}) => input(value, { type: "number", inputmode: "numeric", step: 1, ...more });
const area = (value, more = {}) => el("textarea", { rows: 2, autocomplete: "off", spellcheck: "false", ...more }, value ?? "");
const choose = (options, value, onchange, more = {}) => {
  const select = el("select", { ...more, onchange: () => onchange(select.value) }, options.map(([key, label]) => el("option", { value: key, selected: key === value }, label)));
  return select;
};
const small = (label, node) => field(node.id, label, node);
// The `given` node of the behavior block: whether the proxy remembers what the answers gave, for how long, and what tells one client from another.
function given(g, { field, redraw, bind }) {
  const named = g.by !== "address";
  return el("div", { class: "set-item" },
    tick("given-on", "Remember which client was given which object", g.on, (on) => ((g.on = on), redraw())),
    g.on ? el("div", { class: "set-grid" },
      field("given-keep", "Remember for", input(g.keep, { maxlength: 12, placeholder: GIVEN.keep, oninput: bind(g, "keep") }), { info: "1m to 168h, counted from the last answer that gave the object. Set it to how long a client goes on using a list that it loaded once." }),
      field("given-memory", `Memory in MiB, ${GIVEN.memories[0]} to ${GIVEN.memories[1]}`, number(g.memory, { min: GIVEN.memories[0], max: GIVEN.memories[1], oninput: bind(g, "memory") }), { info: "One MiB holds 65,536 objects, each with one client. It is taken at the start and never grows. When it is full, objects that were given long ago are forgotten, and a forgotten object is unknown, never foreign." }),
      field("given-bytes", "Read of one answer, bytes", number(g.bytes, { min: GIVEN.sizes[0], max: GIVEN.sizes[1], oninput: bind(g, "bytes") }), { info: "An answer that is longer gives the objects that stand before this point. A copy this long is held for each request on a route that gives, until the request ends." })) : null,
    g.on ? el("div", { class: "set-grid" },
      small("A client without a verified token is told by", choose(HOLDERS, g.by, (v) => ((g.by = v), redraw()), { id: "given-by" })),
      named ? field("given-name", g.by === "cookie" ? "Name of the cookie" : "Name of the header", input(g.name, { maxlength: GIVEN.name, placeholder: g.by === "cookie" ? "session" : "x-session-id", oninput: bind(g, "name") }), { info: "The value that your application gives a session. The proxy hashes it with its key and keeps no value. A request without it is told by its address." }) : null) : null);
}
// The `prompts` node of the behavior block: how long a client is followed, when a prompt was tried too often, the budgets of a client and what one over them gets, which session a client is told by, and the marks that no answer may carry.
function prompts(p, { field, redraw, bind }) {
  const named = p.by !== "none";
  const budget = String(p.asked ?? "").trim() !== "" || String(p.answered ?? "").trim() !== "";
  const marked = p.marks.trim() !== "";
  return el("div", { class: "set-item" },
    tick("prompts-on", "Read what the requests have a model read", p.on, (on) => ((p.on = on), redraw())),
    p.on ? el("div", { class: "set-grid" },
      field("prompts-keep", "Remember for", input(p.keep, { maxlength: 12, placeholder: PROMPTS.keep, oninput: bind(p, "keep") }), { info: "1m to 24h, counted from the last prompt of a client. So long the proxy knows the prompt before and what the client has used of its budgets." }),
      field("prompts-tries", `Tries in a row, ${PROMPTS.trieses[0]} to ${PROMPTS.trieses[1]}`, number(p.tries, { min: PROMPTS.trieses[0], max: PROMPTS.trieses[1], oninput: bind(p, "tries") }), { info: "A prompt that is near the one before and not the same is a try. After this many in a row the client is recorded as one that searches for the wording that gets through. An application that wraps every prompt in one long text of its own makes every prompt near the last: leave the input of the Client score off there." })) : null,
    p.on ? el("div", { class: "set-grid" },
      field("prompts-window", "Window of a budget", input(p.window, { maxlength: 12, placeholder: PROMPTS.window, oninput: bind(p, "window") }), { info: "10s to 24h, and at most as long as a client is remembered. The budgets below are for one window, which begins with the first prompt of a client in it." }),
      field("prompts-asked", "Bytes a client may ask", number(p.asked, { min: PROMPTS.budgets[0], max: PROMPTS.budgets[1], placeholder: "No budget", oninput: bind(p, "asked"), onchange: () => redraw() }), { info: "The bytes of the prompts of one client in a window, as a measure of what its requests cost. Only a prompt that goes on to the application is counted. Empty for no budget." }),
      field("prompts-answered", "Bytes a client may be answered", number(p.answered, { min: PROMPTS.budgets[0], max: PROMPTS.budgets[1], placeholder: "No budget", oninput: bind(p, "answered"), onchange: () => redraw() }), { info: "The bytes of the answers to one client in a window. An answer that began is not cut for it: the next prompt of the client is the one that is over. Empty for no budget." })) : null,
    p.on && budget ? tick("prompts-refuse", "Refuse a client that is over a budget with 429 until its window ends", p.refuse, (on) => ((p.refuse = on), redraw())) : null,
    p.on ? el("div", { class: "set-grid" },
      small("A client without a verified token is told by", choose(SESSIONS, p.by, (v) => ((p.by = v), redraw()), { id: "prompts-by" })),
      named ? field("prompts-name", p.by === "cookie" ? "Name of the cookie" : "Name of the header", input(p.name, { maxlength: PROMPTS.name, placeholder: p.by === "cookie" ? "session" : "x-session-id", oninput: bind(p, "name") }), { info: "The value that your application gives a session. The proxy hashes it with its key and keeps no value. A request without it is told by its address." }) : null) : null,
    p.on ? field("prompts-marks", `Marks of your instructions, at most ${PROMPTS.marks}`, area(p.marks, { rows: 2, placeholder: "kept-apart-7f3a9c41d2e8", oninput: bind(p, "marks"), onchange: () => redraw() }), { info: "One mark in a line: a random text of 16 to 128 letters, digits, . _ ~ and - that you write at the start of the instructions of your model and nowhere else. An answer that carries it gave the instructions away. A mark is found whatever its capitals. One that the model wrote in another alphabet or spelling is not." }) : null,
    p.on && marked ? tick("prompts-cut", "End an answer at a mark, before the client has it", p.cut, (on) => ((p.cut = on), redraw())) : null);
}
// The `shapes` node of the behavior block: whether the proxy notes what a connection looks like, when a shape is rare, which session it follows, and the shapes that are listed.
function shapes(sh, { field, redraw, bind }) {
  const named = sh.by !== "none";
  return el("div", { class: "set-item" },
    tick("shapes-on", "Note what the connection of a client looks like", sh.on, (on) => ((sh.on = on), redraw())),
    sh.on ? el("div", { class: "set-grid" },
      field("shapes-keep", "Remember for", input(sh.keep, { maxlength: 12, placeholder: SHAPES.keep, oninput: bind(sh, "keep") }), { info: "10m to 24h. So long a client counts for the shape that it came with, and so long the shape of a session is remembered." }),
      field("shapes-many", `Clients of the usual shape, ${SHAPES.manys[0]} to ${SHAPES.manys[1]}`, number(sh.many, { min: SHAPES.manys[0], max: SHAPES.manys[1], oninput: bind(sh, "many") }), { info: "The proxy learns what each browser looks like from the clients that name it. Until one shape of a browser has this many clients, no shape of it is called rare." }),
      field("shapes-share", `Rare below, percent of the usual (${SHAPES.shares[0]} to ${SHAPES.shares[1]})`, number(sh.share, { min: SHAPES.shares[0], max: SHAPES.shares[1], oninput: bind(sh, "share") }), { info: "A shape whose clients are fewer than this share of the clients of the usual shape is rare for its browser. A new version of a browser is rare for a while, so the Client score counts this only for a request that did something else too." })) : null,
    sh.on ? el("div", { class: "set-grid" },
      small("A session is told by", choose(SESSIONS, sh.by, (v) => ((sh.by = v), redraw()), { id: "shapes-by" })),
      named ? field("shapes-name", sh.by === "cookie" ? "Name of the cookie" : "Name of the header", input(sh.name, { maxlength: SHAPES.name, placeholder: sh.by === "cookie" ? "session" : "x-session-id", oninput: bind(sh, "name") }), { info: "The value that your application gives a session. The proxy hashes it with its key and keeps no value. A session that began in one program and comes from another is recorded." }) : null,
      field("shapes-header", "Header of a trusted ingress", input(sh.header, { maxlength: SHAPES.name, placeholder: "x-client-shape", oninput: bind(sh, "header") }), { info: "Leave it empty when clients connect to the proxy itself. Behind a trusted ingress the connection is the one of the ingress: name the header in which it says what the client looked like, in any form of its own. The proxy takes this header off every request that came through no ingress." })) : null,
    sh.on ? field("shapes-listed", `Listed shapes, at most ${SHAPES.listed}`, area(sh.listed, { rows: 3, placeholder: "3f9a0c1d22b4e6f8", oninput: bind(sh, "listed") }), { info: "One shape in a line, as the Events page shows it for a request. The Client score can count every request that comes with one of them." }) : null);
}
const tick = (id, label, on, onchange) => el("label", { class: "checks one", for: id }, el("input", { type: "checkbox", id, checked: on, onchange: (event) => onchange(event.target.checked) }), el("span", {}, label));

// The usual order of the routes, inside the item of its signal: the gap,
// the routes that a visit starts with and the routes that follow each
// route. "Learn from traffic" asks the admin server for a proposal from the
// stored requests and for a replay, which says how many clients the signal
// would have seen. Nothing is put into the form without a click.
const PERIODS = [[60, "Last hour"], [360, "Last 6 hours"], [1440, "Last 24 hours"]];
function orderEditor(s, base, { field, redraw, refresh }) {
  const order = s.order;
  const learned = s.learned;
  const proposal = learned?.proposal ?? null;
  const free = (taken) => s.routes.filter((name) => !taken.includes(name));
  /** The routes of one list as chips, what a proposal adds as dashed ones, and a list to add from. */
  const chips = (id, names, what, proposed = []) => {
    const add = free(names);
    return el("div", { class: "order-chips", id, tabindex: -1 },
      ...names.map((name, n) => el("span", { class: "flow-chip" }, name, iconButton("close", `Remove ${name} from ${what}`, () => (names.splice(n, 1), redraw())))),
      ...proposed.filter((name) => !names.includes(name)).map((name) => el("button", { type: "button", class: "order-ghost", title: "Seen in the traffic. Click to add", onclick: () => (names.push(name), redraw()) }, icon("plus"), name)),
      add.length ? choose([["", "Add route"], ...add.map((name) => [name, name])], "", (name) => name && (names.push(name), redraw()), { "aria-label": `Add a route to ${what}`, id: `${id}-add` }) : null);
  };
  const rows = order.after.map((row, n) => el("div", { class: "order-row" },
    field(`order-after-${n}`, ["After ", mono(row.route)], chips(`f-order-after-${n}`, row.next, `the routes after ${row.route}`, proposal?.after?.find((one) => one.route === row.route)?.next)),
    iconButton("trash", `Remove the step after ${row.route}`, () => (order.after.splice(n, 1), redraw()), "danger")));
  const open = free(order.after.map((row) => row.route));
  const step = open.length ? choose([["", "Add a step after"], ...open.map((name) => [name, name])], "", (name) => name && (order.after.push({ route: name, next: [] }), redraw()), { "aria-label": "Add a step after a route", id: "order-step" }) : null;

  const learn = async () => {
    s.learning = true;
    redraw();
    try {
      // The form as it stands when it is valid, so the replay is the replay of the form.
      const formed = !Object.keys(checkBehavior(s)).length;
      s.learned = { ...(await api("POST", "behavior/order", { last: s.period ?? 1440, text: formed ? applyBehavior(base, s) : base })), formed };
    } catch (error) {
      if (error.status !== 401) toast(error.message);
    } finally {
      s.learning = false;
      redraw();
    }
  };
  const use = (next) => (Object.assign(order, next), redraw());
  const replayRow = (label, one) => row(label, el("td", { class: "num", "data-label": "In order" }, numbers.format(one.usual)), el("td", { class: "num", "data-label": "Out of order" }, numbers.format(one.unusual)), el("td", { class: "num", "data-label": "Clients seen" }, numbers.format(one.seen)), el("td", { class: "num", "data-label": "Refused clients seen" }, `${numbers.format(one.refused_seen)} of ${numbers.format(learned.left_out)}`));
  let result = null;
  if (learned && !learned.events) result = el("p", { class: "soft", id: "order-result" }, "No stored request on a route of the policy in this period.");
  else if (learned) {
    const replays = [learned.formed && learned.replay.now ? replayRow("This form", learned.replay.now) : null, learned.replay.proposal ? replayRow("Proposal", learned.replay.proposal) : null].filter(Boolean);
    const strays = (learned.formed ? learned.replay.now?.strays : null) ?? [];
    // Routes with traffic that the proposal does not name: too few clients took them for a place.
    const named = proposal ? new Set([...proposal.first, ...proposal.after.flatMap((one) => [one.route, ...one.next])]) : new Set();
    const thin = proposal ? learned.routes.filter((one) => !named.has(one.id)).slice(0, 5) : [];
    // A proposal that sees fewer of the refused clients than the form is no step forward on its own.
    const weaker = Boolean(proposal && learned.formed && learned.replay.now && learned.replay.proposal && learned.replay.proposal.refused_seen < learned.replay.now.refused_seen);
    const list = (routes) => routes.map((one, at) => [at ? ", " : "", mono(one.id ?? one.route), ` (${numbers.format(one.clients)})`]);
    result = el("div", { class: "order-result", id: "order-result" },
      el("p", { class: "soft" }, `${numbers.format(learned.events)} requests of ${numbers.format(learned.clients)} clients.${learned.left_out ? ` ${numbers.format(learned.left_out)} of them were refused by the gateway and teach nothing.` : ""}`),
      replays.length ? table(["Replay", "#In order", "#Out of order", "#Clients seen", "#Refused clients seen"], replays, "What the signal would have done in this period") : null,
      strays.length ? el("p", { class: "soft" }, "Out of order with this form, by clients: ", list(strays.slice(0, 5))) : null,
      thin.length ? el("p", { class: "soft", id: "order-thin" }, `Not in the proposal, fewer than ${learned.least} clients took them in order: `, list(thin)) : null,
      weaker ? el("p", { id: "order-weaker" }, "The proposal sees fewer of the refused clients than this form. Add what is missing keeps the steps of this form.") : null,
      proposal
        ? el("div", { class: "order-learn" },
          el("button", { type: "button", id: "order-use", onclick: () => use({ gap: proposal.gap, first: [...proposal.first], after: proposal.after.map((one) => ({ route: one.route, next: [...one.next] })) }) }, icon("check"), " Use the proposal"),
          el("button", { type: "button", id: "order-merge", onclick: () => use(mergeOrder(order, proposal)) }, icon("plus"), " Add what is missing"))
        : el("p", { class: "soft" }, `Too little traffic for a proposal: a start or a step needs ${learned.least} clients.`));
  }
  return el("div", { class: "order-box" },
    el("div", { class: "set-grid" }, field("order-gap", "A visit ends after a pause of", input(order.gap, { maxlength: 12, oninput: (e) => ((order.gap = e.target.value), refresh()) }))),
    field("order-first", "A visit starts with", chips("f-order-first", order.first, "the routes that a visit starts with", proposal?.first), { info: `A request is in order when a visit starts with its route, or when its route follows one of the last four different routes that the client asked for. A route that the order does not name counts nothing. At most ${ORDER.routes} routes, now ${orderRoutes(order).length}.` }),
    ...rows,
    el("div", { class: "order-learn" },
      step,
      choose(PERIODS.map(([minutes, label]) => [String(minutes), label]), String(s.period ?? 1440), (v) => (s.period = Number(v)), { "aria-label": "Period to learn from", id: "order-period" }),
      el("button", { type: "button", id: "order-learn", disabled: Boolean(s.learning), onclick: learn }, icon("statistics"), s.learning ? " Reading the traffic" : " Learn from traffic")),
    result);
}

const BLOCKS = {
  trust: {
    open: (c) => dialog({ ...c, title: "Trusted ingress", name: "trust", existing: c.state.ingress.length > 0 || c.state.lists.length > 0, comments: true, check: checkTrust, text: (s) => [...s.lists.map(listText), trustText(s)].join("\n"), apply: applyTrust, build: ({ field, redraw, refresh }) => {
      const s = c.state;
      const lists = s.lists.map((one, index) => el("div", { class: "set-item" },
        field(`list-${index}-id`, "List name", input(one.id, { maxlength: BOUNDS.id, oninput: (e) => ((one.id = e.target.value), refresh()) })),
        field(`list-${index}-networks`, "Networks", area(one.networks, { oninput: (e) => ((one.networks = e.target.value), refresh()) })),
        iconButton("trash", `Remove list ${one.id || index + 1}`, () => (s.lists.splice(index, 1), redraw()))));
      const ingress = s.ingress.map((one, index) => {
        const names = [["", "Networks"], ...s.lists.filter((l) => l.id).map((l) => [l.id, `List ${l.id}`])];
        return el("div", { class: "set-item" },
          field(`ingress-${index}-id`, "Ingress name", input(one.id, { maxlength: BOUNDS.id, oninput: (e) => ((one.id = e.target.value), refresh()) })),
          small("Peers", choose(names, one.list, (value) => ((one.list = value), redraw()), { id: `peers-${index}`, "aria-label": "Peers" })),
          one.list ? null : field(`ingress-${index}-networks`, "Peer networks", area(one.networks, { oninput: (e) => ((one.networks = e.target.value), refresh()) })),
          small("Client address from", choose([["header", "A header"], ["hops", "Forwarded-for hops"]], one.by, (value) => ((one.by = value), redraw()), { id: `by-${index}` })),
          one.by === "header" ? field(`ingress-${index}-header`, "Header", input(one.header, { maxlength: 128, placeholder: "CF-Connecting-IP", oninput: (e) => ((one.header = e.target.value), refresh()) })) : field(`ingress-${index}-hops`, `Trusted hops, 1 to ${BOUNDS.hops}`, number(one.hops, { min: 1, max: BOUNDS.hops, oninput: (e) => ((one.hops = e.target.value), refresh()) })),
          tick(`mtls-${index}`, "Needs a client certificate", one.mtls, (on) => ((one.mtls = on), refresh())),
          iconButton("trash", `Remove ingress ${one.id || index + 1}`, () => (s.ingress.splice(index, 1), redraw())));
      });
      return [
        el("h3", {}, "Lists"),
        ...lists,
        el("button", { type: "button", disabled: s.lists.length >= BOUNDS.lists, onclick: () => (s.lists.push(blankList()), redraw()) }, icon("plus"), " List"),
        el("h3", {}, "Ingress"),
        ...ingress,
        el("button", { type: "button", disabled: s.ingress.length >= BOUNDS.ingress, onclick: () => (s.ingress.push(blankIngress()), redraw()) }, icon("plus"), " Ingress"),
      ];
    } }),
  },
  crs: {
    open: (c) => dialog({ ...c, title: "CRS", name: "crs", existing: c.state.on, comments: true, check: checkCrs, text: crsText, apply: applyCrs, build: ({ field, redraw, refresh }) => {
      const s = c.state;
      const bind = (key) => (e) => ((s[key] = e.target.value), refresh());
      return [
        field("path", "Report file", input(s.path, { maxlength: BOUNDS.path, placeholder: "crs/report.json", oninput: bind("path") })),
        el("div", { class: "pair" },
          small("Mode", choose([["enforce", "Enforce"], ["shadow", "Shadow, record only"]], s.mode, (v) => ((s.mode = v), refresh()), { id: "crs-mode" })),
          field("bytes", `Largest body, 1 to ${numbers.format(BOUNDS.bytes)}`, number(s.bytes, { min: 1, max: BOUNDS.bytes, oninput: bind("bytes") }))),
        el("div", { class: "pair" },
          field("time", "Longest inspection", input(s.time, { maxlength: 12, placeholder: "50ms", oninput: bind("time") })),
          small("Request not inspected in full", choose([["block", "Block"], ["pass", "Pass"]], s.incomplete, (v) => ((s.incomplete = v), redraw()), { id: "crs-incomplete" }))),
        s.incomplete === "block" ? field("status", "Status, 400 to 599", number(s.status, { min: 400, max: 599, oninput: bind("status") })) : null,
        el("div", { class: "pair" },
          field("detection", "Detection level, 1 to 4", number(s.detection, { min: 1, max: BOUNDS.level, oninput: bind("detection") })),
          field("blocking", "Blocking level, 1 to 4", number(s.blocking, { min: 1, max: BOUNDS.level, oninput: bind("blocking") }))),
        tick("crs-responses", "Also inspect responses", s.responses, (on) => ((s.responses = on), refresh())),
      ].filter(Boolean);
    } }),
  },
  behavior: {
    open: (c) => dialog({ ...c, title: "Behavior analysis", name: "behavior", existing: c.state.has, comments: true, check: checkBehavior, text: behaviorText, apply: applyBehavior, build: ({ field, redraw, refresh }) => {
      const s = c.state;
      const bind = (target, key) => (e) => ((target[key] = e.target.value), refresh());
      const signals = s.signals.map((one, index) => {
        const known = SIGNALS[index];
        return el("div", { class: "set-item" },
          tick(`signal-${index}`, known.label, one.on, (on) => ((one.on = on), redraw())),
          one.on ? el("div", { class: "set-grid" },
            field(`signal-${index}-window`, "Window", input(one.window, { maxlength: 12, oninput: bind(one, "window") })),
            known.samples === null ? null : field(`signal-${index}-samples`, "Least samples", number(one.samples, { min: 1, max: 65535, oninput: bind(one, "samples") })),
            known.distinct === null ? null : field(`signal-${index}-distinct`, known.subject ? "Networks" : (known.unit ?? "Distinct"), number(one.distinct, { min: known.least ?? 1, max: known.most ?? 150, oninput: bind(one, "distinct") })),
            field(`signal-${index}-weight`, "Weight, 0 to 100", number(one.weight, { min: 0, max: 100, oninput: bind(one, "weight") }))) : null,
          one.on && known.order ? orderEditor(s, c.base, { field, redraw, refresh }) : null);
      });
      const scores = s.scores.map((one, index) => el("div", { class: "set-item" },
        tick(`score-${index}`, `${SCORES[index].label} score`, one.on, (on) => ((one.on = on), redraw())),
        one.on ? el("div", {},
          field(`score-${index}-life`, "Half-life", input(one.life, { maxlength: 12, oninput: bind(one, "life") })),
          ...one.stages.map((stage, at) => el("div", { class: "set-grid" },
            field(`score-${index}-stage-${at}-enter`, "Enter", number(stage.enter, { min: 1, max: BOUNDS.enter, oninput: bind(stage, "enter") })),
            field(`score-${index}-stage-${at}-leave`, "Leave", number(stage.leave, { min: 0, max: BOUNDS.enter / 2, oninput: bind(stage, "leave") })),
            field(`score-${index}-stage-${at}-reason`, "Reason code", input(stage.reason, { maxlength: BOUNDS.reason, placeholder: "BHV_AUTH_SEEN", oninput: bind(stage, "reason") })),
            iconButton("trash", `Remove stage ${at + 1} of ${SCORES[index].label}`, () => (one.stages.splice(at, 1), redraw())))),
          el("button", { type: "button", disabled: one.stages.length >= BOUNDS.stages, onclick: () => (one.stages.push({ enter: 150, leave: 50, reason: "" }), redraw()) }, icon("plus"), " Stage")) : null));
      return [
        el("div", { class: "pair" },
          field("bhv-scope", "Counted by", choose(SCOPES, s.scope, (v) => ((s.scope = v), redraw())), { info: "Each proxy alone counts what it sees itself. All proxies together tell each other of every request through the store, so a client that spreads its requests over them is counted once. That needs store and behavior-key in the process file of every proxy." }),
          small("When the layer fails", choose([["allow", "Let the request go on"], ["route", "Follow the route"]], s.error, (v) => ((s.error = v), refresh()), { id: "bhv-error" }))),
        s.scope === "global" ? small("When the store is away", choose(STORE_ERRORS, s.store, (v) => ((s.store = v), refresh()), { id: "bhv-store" })) : null,
        field("entities", "Who is counted", el("span", { tabindex: -1 }), { info: ENTITIES.map((one) => el("p", {}, el("b", {}, one.label), ` ${one.what}`)) }),
        el("div", { class: "set-item set-who" },
          ...ENTITIES.map((one) => tick(`entity-${one.id}`, one.label, s.entities[one.id], (on) => ((s.entities[one.id] = on), redraw()))),
          s.entities.network ? field("entity-factor", `Samples of a network, times one address (${FACTOR.least} to ${FACTOR.most})`, number(s.entities.factor, { min: FACTOR.least, max: FACTOR.most, oninput: bind(s.entities, "factor") })) : null),
        field("signals", "Signals", el("span", { tabindex: -1 }), { info: "Only shadow runs. The proxy counts and records. The three object signals count on routes that are watched as Object by ID, which is set in the route on the Domains page. One account from many networks counts for a signed-in subject only. Requests out of the usual order needs the order of your routes, which it shows when it is on." }),
        ...signals,
        field("given", "Given objects", el("span", { tabindex: -1 }), { info: "An application says whose an object is by listing it. The proxy reads the answers of the routes that you mark on the Domains page, and notes which client was given which object. A client that then asks for an object that another client was given is recorded, and the Client score can count it. The proxy only counts and records here. It keeps a keyed hash of each ID and of each client, never the values." }),
        given(s.given, { field, redraw, bind }),
        field("shapes", "Shapes", el("span", { tabindex: -1 }), { info: "A program writes its User-Agent as it likes. The ciphers that it offers when it opens TLS and the way in which it opens HTTP/2 come from its libraries. The proxy hashes each into a shape of 16 hex digits, which names software and no person, and records it beside what the request says that it is. The proxy only counts and records here." }),
        shapes(s.shapes, { field, redraw, bind }),
        field("prompts", "Prompts", el("span", { tabindex: -1 }), { info: "For an application with a language model behind it. On the routes that you mark on the Domains page, the proxy reads the text that a request carries for the model, and keeps none of it: a count, a keyed hash of the client and a sketch of 32 bytes that tells a near prompt from another one. It records text that no reader sees, the marks that separate the turns of a conversation inside a model, a client that tries one prompt in many wordings, a client over its budget, and an answer that carries a mark of your instructions. The Client score can count each of them." }),
        prompts(s.prompts, { field, redraw, bind }),
        el("h3", {}, "Scores"),
        ...scores,
      ].filter(Boolean);
    } }),
  },
  scoring: {
    open: (c) => dialog({ ...c, title: "Client score", name: "scoring", existing: c.state.has, comments: true, check: checkScoring, text: scoringText, apply: applyScoring, build: ({ field, redraw, refresh }) => {
      const s = c.state;
      const bind = (target, key) => (e) => ((target[key] = e.target.value), refresh());
      const weight = (id, label, target) => field(id, label, number(target.weight, { min: 1, max: BOUNDS.weight, oninput: bind(target, "weight") }));
      // One group of inputs: a row for each, with its weight beside it once it is on.
      const groups = INPUT_GROUPS.map((group) => el("div", { class: "set-item score-inputs" },
        el("h4", {}, group.title),
        ...group.inputs.map((known) => {
          const one = s.inputs.find((x) => x.id === known.id);
          return el("div", { class: "score-input" },
            tick(`input-${known.id}`, known.label, one.on, (on) => ((one.on = on), redraw())),
            one.on ? weight(`input-${known.id}-weight`, ["Weight of ", el("span", { class: "visually-hidden" }, `${known.label}, `), "1 to 100"], one) : null);
        })));
      const stages = s.stages.map((st, at) => el("div", { class: "set-item set-stage" },
        field(`stage-${at}-enter`, "Enter at", number(st.enter, { min: 1, max: BOUNDS.enter, oninput: bind(st, "enter") })),
        field(`stage-${at}-leave`, "Leave at", number(st.leave, { min: 0, max: BOUNDS.enter / 2, oninput: bind(st, "leave") })),
        small("What it does", choose(STAGE_ACTIONS, st.action, (v) => (setStageAction(st, v), redraw()), { id: `stage-${at}-action` })),
        field(`stage-${at}-reason`, "Reason code", input(st.reason, { maxlength: BOUNDS.reason, placeholder: "SCORE_BLOCK", oninput: bind(st, "reason") })),
        st.action === "block" ? field(`stage-${at}-status`, "Status, 400 to 599", number(st.status, { min: 400, max: 599, oninput: bind(st, "status") })) : null,
        st.action === "challenge" ? field(`stage-${at}-bits`, "Work, 8 to 26 bits", number(st.bits, { min: 8, max: 26, oninput: bind(st, "bits") }), { info: "The client has to find a value whose hash begins with this many zero bits. Each bit doubles the work: 18 bits are 262 thousand hashes on average, 22 are 4 million and 26 are 67 million. A browser does it by itself on a page of the proxy. Any other client has to be written for it, so a plain script stops here." }) : null,
        st.action === "challenge" ? field(`stage-${at}-valid`, "One piece of work is good for", input(st.valid, { maxlength: 12, placeholder: STAGE.valid, oninput: bind(st, "valid") }), { info: "30s to 1h. After that the client works again." }) : null,
        st.action === "challenge" ? field(`stage-${at}-status`, "Status of the answer that asks, 400 to 599", number(st.status, { min: 400, max: 599, oninput: bind(st, "status") })) : null,
        st.action === "slow" ? field(`stage-${at}-delay`, "Wait before each request", input(st.delay, { maxlength: 12, placeholder: STAGE.delay, oninput: bind(st, "delay") }), { info: "100ms to 30s. Every request of the client waits this long and then goes on to the upstream. It is still scored, so a client that keeps on reaches the stage above. At most 4 requests of one client wait at a time, and one more is refused with 429." }) : null,
        st.action === "slow" ? field(`stage-${at}-jitter`, "Up to this much more", input(st.jitter, { maxlength: 12, placeholder: "none", oninput: bind(st, "jitter") }), { info: "Drawn anew for each request, so the wait is no clock that a client can read." }) : null,
        st.action === "respond" ? field(`stage-${at}-status`, "Status, 200 to 599", number(st.status, { min: 200, max: 599, oninput: bind(st, "status") })) : null,
        st.action === "respond" ? field(`stage-${at}-body`, "Body", area(st.body, { rows: 4, maxlength: STAGE.body, oninput: bind(st, "body") }), { info: "What every request of the client gets instead of the upstream, for as long as the stage holds it. No request of it reaches the upstream." }) : null,
        st.action === "respond" ? field(`stage-${at}-media`, "Media type", input(st.media, { maxlength: 96, placeholder: "application/json", oninput: bind(st, "media") })) : null,
        st.action === "divert" ? field(`stage-${at}-upstream`, "Honeypot upstream", input(st.upstream, { maxlength: BOUNDS.id, oninput: bind(st, "upstream") })) : null,
        st.action === "detect" ? null : field(`stage-${at}-hold`, "Longest hold", input(st.hold, { maxlength: 12, placeholder: "10m", oninput: bind(st, "hold") })),
        iconButton("trash", `Remove stage ${at + 1}`, () => (s.stages.splice(at, 1), redraw()), "danger")));
      const [campaign, rhythm] = [s.campaign, s.rhythm];
      return [
        el("div", { class: "pair" },
          small("Mode", choose([["shadow", "Shadow, record only"], ["enforce", "Enforce"]], s.mode, (v) => ((s.mode = v), refresh()), { id: "score-mode" })),
          field("score-life", "Half-life", input(s.life, { maxlength: 12, placeholder: "10m", oninput: bind(s, "life") }), { info: "A score halves in this time. A request adds the weights of its inputs, up to 1000, and a request with no input only lets the score fall." })),
        field("score-scope", "Scored by", choose(SCOPES, s.scope, (v) => ((s.scope = v), refresh())), { info: "Each proxy alone scores what it sees itself. All proxies together tell each other of every request that gave an input, so a client has one score on all of them. That needs store and behavior-key in the process file of every proxy." }),
        field("score-inputs", "Inputs", el("span", { tabindex: -1 }), { info: "What a request adds to the score of its client. An input that is off adds nothing. A behavior signal is an input only while it is on in Behavior analysis." }),
        ...groups,
        el("h3", {}, "Who else is scored"),
        el("div", { class: "set-item set-who" },
          tick("score-network", "The network of the address", s.network.on, (on) => ((s.network.on = on), redraw())),
          s.network.on ? tick("score-whole", "A stage of a network holds every address of it", s.network.whole, (on) => ((s.network.whole = on), refresh())) : null,
          tick("score-subject", "The signed-in subject", s.subject.on, (on) => ((s.subject.on = on), redraw())),
          s.subject.on ? tick("score-spares", "A subject that no stage holds goes on from a held address", s.subject.spares, (on) => ((s.subject.spares = on), refresh())) : null),
        field("score-campaign", "Campaign", el("span", { tabindex: -1 }), { info: "Sees clients of many addresses that are one program: the same headers in the same order with the same client name. While enough of their requests had an input, from enough addresses, a request of them with an input gets this weight on top. A request that did nothing is never touched." }),
        el("div", { class: "set-item" },
          tick("campaign-on", "One program from many addresses", campaign.on, (on) => ((campaign.on = on), redraw())),
          campaign.on ? el("div", { class: "set-grid" },
            field("campaign-window", "Window", input(campaign.window, { maxlength: 12, placeholder: CAMPAIGN.window, oninput: bind(campaign, "window") })),
            field("campaign-clients", "Addresses, 2 to 100", number(campaign.clients, { min: 2, max: 100, oninput: bind(campaign, "clients") })),
            field("campaign-samples", "Requests with an input", number(campaign.samples, { min: 1, max: 1000000, oninput: bind(campaign, "samples") })),
            field("campaign-share", "Share of all, in percent", number(campaign.share, { min: 1, max: 100, oninput: bind(campaign, "share") })),
            weight("campaign-weight", "Weight, 1 to 100", campaign)) : null),
        field("score-rhythm", "Rhythm", el("span", { tabindex: -1 }), { info: "Sees a client that sends one request at a time and takes a while over each answer, never quite the same while, as a program does that plans its next request from the last answer. A browser asks for many things at once, a script asks again at once, and a timer always waits as long. While a client has the rhythm, a request of it with another input gets this weight on top. A request that did nothing is never touched." }),
        el("div", { class: "set-item" },
          tick("rhythm-on", "One request at a time, with a pause to think", rhythm.on, (on) => ((rhythm.on = on), redraw())),
          rhythm.on ? el("div", { class: "set-grid" },
            field("rhythm-run", "Pauses in a row, 5 to 500", number(rhythm.run, { min: 5, max: 500, oninput: bind(rhythm, "run") })),
            field("rhythm-pause", "Shortest pause", input(rhythm.pause, { maxlength: 12, placeholder: RHYTHM.pause, oninput: bind(rhythm, "pause") }), { info: "100ms to 10s, from the end of an answer to the next request. A shorter one is too short to have read the answer." }),
            field("rhythm-idle", "Longest pause", input(rhythm.idle, { maxlength: 12, placeholder: RHYTHM.idle, oninput: bind(rhythm, "idle") }), { info: "5s to 10m. After a longer one the client starts anew." }),
            field("rhythm-spread", "Pauses differ by, in percent", number(rhythm.spread, { min: 0, max: 400, oninput: bind(rhythm, "spread") }), { info: "One pause in four has to differ from the one before it by this much, which leaves out a timer. With 0 a timer has the rhythm too." }),
            weight("rhythm-weight", "Weight, 1 to 100", rhythm)) : null),
        field("score-stages", "Stages", el("span", { tabindex: -1 }), { info: `Up to ${BOUNDS.stages}. Each enters and leaves above the one before, and leaves at half of its enter at the most. In shadow a stage only records.` }),
        ...stages,
        el("button", { type: "button", disabled: s.stages.length >= BOUNDS.stages, onclick: () => (s.stages.push(blankStage(s.stages.at(-1))), redraw()) }, icon("plus"), " Stage"),
      ].filter(Boolean);
    } }),
  },
  agents: {
    open: (c) => dialog({ ...c, title: "Signed agents", name: "agents", existing: c.state.has, comments: true, check: checkAgents, text: agentsText, apply: applyAgents, build: ({ field, redraw, refresh }) => {
      const s = c.state;
      const bind = (target, key) => (e) => ((target[key] = e.target.value), refresh());
      const agents = s.agents.map((one, index) => el("div", { class: "set-item" },
        field(`agent-${index}-name`, "Name", input(one.name, { maxlength: AGENTS.name, placeholder: "example-crawler", oninput: bind(one, "name") })),
        field(`agent-${index}-keys`, "Public keys, one on a line", area(one.keys, { rows: 2, class: "mono", placeholder: "The x of the Ed25519 JWK, 43 characters", oninput: bind(one, "keys") }), { info: `Up to ${AGENTS.keys}. A request with a signature of one of them that is good is from this agent, whatever its address and its User-Agent. List the old and the new key while the agent changes its key.` }),
        field(`agent-${index}-words`, "User-Agent words, one on a line", area(one.words, { rows: 2, placeholder: "ExampleCrawler/", oninput: bind(one, "words") }), { info: "Optional. A request with one of these words in its User-Agent and no good signature of this agent is an impostor. Upper and lower case count as the same." }),
        tick(`agent-${index}-refused`, "Refuse every request of this agent", one.refused, (on) => ((one.refused = on), redraw())),
        one.refused ? field(`agent-${index}-status`, "Status of the refusal", number(one.status, { min: 400, max: 599, oninput: bind(one, "status") })) : tick(`agent-${index}-scored`, "Count and hold its requests in the client score", one.scored, (on) => ((one.scored = on), refresh())),
        iconButton("trash", `Remove agent ${one.name || index + 1}`, () => (s.agents.splice(index, 1), redraw()))));
      return [
        field("agents-list", "Agents", el("span", { tabindex: -1 }), { info: "A program that signs its requests as RFC 9421 says, with the tag web-bot-auth. The keys are listed here, and the proxy fetches nothing." }),
        ...agents,
        el("button", { type: "button", disabled: s.agents.length >= AGENTS.agents, onclick: () => (s.agents.push(blankAgent()), redraw()) }, icon("plus"), " Agent"),
        el("h3", {}, "A request that only says it"),
        el("div", { class: "set-grid" },
          field("agents-impostor", "Impostor", choose([["detect", "Record"], ["block", "Refuse"]], s.impostor, (v) => ((s.impostor = v), redraw()), { id: "f-agents-impostor" }), { info: "A request whose User-Agent has a word of an agent and that has no good signature of it. Either way the input false-agent of the client score counts it." }),
          s.impostor === "block" ? field("agents-status", "Status of the refusal", number(s.status, { min: 400, max: 599, oninput: bind(s, "status") })) : null),
        el("h3", {}, "Signatures"),
        el("div", { class: "set-grid" },
          small("Address that agents ask for", choose([["https", "https"], ["http", "http"]], s.scheme, (v) => ((s.scheme = v), refresh()), { id: "agents-scheme" })),
          field("agents-skew", "Clock may be off by", input(s.skew, { maxlength: 12, oninput: bind(s, "skew") })),
          field("agents-age", "Longest life of a signature", input(s.age, { maxlength: 12, oninput: bind(s, "age") }))),
        field("agents-forward", "Header that tells the upstream", input(s.forward, { maxlength: AGENTS.header, placeholder: "x-verified-agent", oninput: bind(s, "forward") }), { info: "Optional. The upstream gets the name of a verified agent in this header. The proxy takes the header out of every other request, so no client can write it." }),
      ].filter(Boolean);
    } }),
  },
};
