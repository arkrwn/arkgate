// Overview, policy, changes, the audit log, the profile, webhooks, alerts and tokens. Each returns the nodes of a page.
import { DRAFT_KEY, account, action, api, look, clearDraft, el, every, forgetDraft, go, may, me, problem, resting, say, waiting } from "/app.js";
import { ring, tile } from "/charts.js";
import { CHOICES, chosen, choice, compact, percent, confirmDialog, empty, facts, failure, field, guardLeave, head, icon, iconButton, info, listControls, mono, modal, notice, numbers, panel, plural, row, state, table, tabBar, tag, validateForm, when } from "/parts.js";
import { blocks, handedOver, openBuilder, place } from "/builder.js";
import { ask, filterText, keptForAlert } from "/query.js";
import { activity, decisionSeries, eventTable, openEvents } from "/traffic.js";

export { reference } from "/api.js";
export { events, statistics } from "/traffic.js";
export { flows } from "/flows.js";
export { scores } from "/scores.js";
export { settings } from "/settings.js";
export { integrations } from "/integrations.js";
export { audit } from "/audit.js";
export { groups, members, roles } from "/members.js";
export { domains } from "/domains.js";
export { rules } from "/rules.js";
export { map } from "/map.js";

// Shared by the lists of this file.

/** The query of the address, for a page that is drawn inside another one. */
export const hashQuestion = () => location.hash.split("?")[1] ?? "";

/** Lists that show the newest first when nobody chose an order. */
function newestFirst(list, question) {
  const query = new URLSearchParams(question ?? "");
  if (!query.has("dir") && !query.has("sort")) list.state.dir = "desc";
}

/**
 * A list with search, filters, sort, count and clear. `items` is a function
 * that gives the rows now, `test(item, state, has)` says whether one shows
 * (`has(...texts)` is the search), `by(item, key)` is the value of a column,
 * `rowOf(item)` the row. It returns `{ list, holder, paint, nodes }`.
 */
export function listing({ path, label, keep, question, filters = [], sort, items, test, by, columns, rowOf, caption, nothing, newest = false, placeholder }) {
  const heads = () => (typeof columns === "function" ? columns() : columns);
  const holder = el("div");
  const list = listControls({ path, question, label, filters, sort, keep, placeholder, change: () => paint() });
  if (newest) newestFirst(list, question);
  const has = (...texts) => {
    const q = list.state.q.toLowerCase();
    return !q || texts.filter((text) => text !== null && text !== undefined && text !== false).join(" ").toLowerCase().includes(q);
  };
  const paint = () => {
    const all = items();
    const shown = all.filter((item) => test(item, list.state, has));
    list.count(shown.length, all.length);
    holder.replaceChildren(shown.length ? table(heads(), list.sorted(shown, by).map(rowOf), caption, list) : list.none(all.length, nothing));
  };
  paint();
  return { list, holder, paint, nodes: [list.bar, holder] };
}

const section = (title, tools, ...content) => el("section", { class: "view" }, el("div", { class: "row" }, el("h2", {}, title), tools), ...content);
export const actionsCell = (...buttons) => el("td", { class: "actions" }, el("span", { class: "icon-row" }, buttons));
export const ACTIONS_HEAD = { label: "Actions", sr: true };

// Overview: is the fleet healthy, does a change wait, what gets blocked.

export async function overview(_, question) {
  const view = el("div", { class: "view" });
  const top = el("div", { class: "view" });
  let latest = null;
  const load = (background) => Promise.all([api("GET", "overview", undefined, background), ask({ last: 3600 }, background), ask({ last: 86400, filters: [{ field: "decision", op: "is_not", values: ["allow"] }], rows: 6 }, background)]);
  const first = await load(false);
  const proxies = first[0].replicas.map((r) => r.name);
  const poolsOf = () => (latest?.replicas ?? []).flatMap((r) => (r.pools ?? []).map((p) => ({ ...p, proxy: r.name })));
  const many = () => (latest?.replicas.length ?? 0) > 1;
  const kind = { closed: "good", open: "bad", "half-open": "warn" };
  const poolList = listing({
    path: "overview", label: "upstreams", question,
    filters: [
      ...(proxies.length > 1 ? [{ key: "proxy", label: "Proxy", options: [["", "All proxies"], ...proxies.map((name) => [name, name])] }] : []),
      { key: "state", label: "State", options: [["", "Any state"], ["attention", "Needs attention"]] },
    ],
    sort: "name",
    items: poolsOf,
    test: (p, s, has) => has(p.name, p.proxy) && (!s.proxy || p.proxy === s.proxy) && (s.state !== "attention" || p.unhealthy || p.ejected || (p.breaker && p.breaker !== "closed")),
    by: (p, key) => (key === "usable" ? p.usable : key === "proxy" ? p.proxy : p.name),
    columns: () => [{ key: "name", label: "Pool" }, ...(many() ? [{ key: "proxy", label: "Proxy" }] : []), { key: "usable", label: "Usable", num: true }, "Health", "Outliers", "Breaker"],
    rowOf: (p) =>
      row(
        p.name,
        ...(many() ? [p.proxy] : []),
        el("td", { class: "num" }, `${p.usable} of ${p.usable + p.unhealthy + p.ejected + p.half_open}`),
        p.unhealthy ? state("bad", `${p.unhealthy} down`) : "",
        p.ejected ? state("warn", `${p.ejected} ejected`) : "",
        p.breaker ? state(kind[p.breaker] ?? "", p.breaker) : "",
      ),
    caption: "Upstream pools",
    nothing: empty("No upstream pool", "A proxy reports its pools here."),
    placeholder: "Search pools",
  });
  const poolPanel = section("Upstreams", null, ...poolList.nodes);
  const splitHolder = el("div");
  const paintSide = () => {
    const pools = poolsOf();
    poolPanel.hidden = !pools.length;
    if (pools.length) poolList.paint();
    const splits = (latest?.replicas ?? []).flatMap((r) => (r.splits ?? []).map((s) => ({ ...s, proxy: r.name })));
    const rows = splits.map((s) => row(s.name, ...(many() ? [s.proxy] : []), s.sides.map(([target, weight]) => `${target} ${weight}`).join(", ")));
    splitHolder.replaceChildren(rows.length ? panel("Splits", {}, table(["Split", ...(many() ? ["Proxy"] : []), "Weights"], rows, "Traffic splits")) : "");
  };
  const draw = ([data, hour, { rows }]) => {
    latest = data;
    waiting(data.waiting.length);
    top.replaceChildren(...overviewParts(data, hour, rows));
    paintSide();
  };
  view.append(top, poolPanel, splitHolder);
  draw(first);
  every(async () => {
    // Do not pull the page away from somebody who is reading it.
    if (!resting() || view.querySelector("tr.more, .pop:not([hidden])")) return;
    try {
      draw(await load(true));
    } catch (error) {
      if (error.status !== 401 && !view.querySelector(".error")) view.prepend(problem(error));
    }
  });
  return view;
}

function fleetSentence(replicas, active) {
  if (!replicas.length) return "No proxy is listed in the admin process file, so this page cannot show their status.";
  const down = replicas.filter((r) => !r.up);
  const behind = replicas.filter((r) => r.up && r.sequence !== active);
  if (down.length) return `${down.map((r) => r.name).join(", ")} ${down.length === 1 ? "does" : "do"} not answer on the metrics address.`;
  if (behind.length) return `${behind.map((r) => r.name).join(", ")} ${behind.length === 1 ? "has" : "have"} not loaded version ${active} yet.`;
  return replicas.length === 1 ? `The proxy runs version ${active}.` : `${replicas.length === 2 ? "Both" : `All ${replicas.length}`} proxies run version ${active}.`;
}

function fleetState(replicas, active) {
  if (!replicas.length) return ["warn", "None listed"];
  const down = replicas.filter((r) => !r.up).length;
  if (down) return ["bad", `${down} of ${replicas.length} not answering`];
  const behind = replicas.filter((r) => r.up && r.sequence !== active).length;
  if (behind) return ["warn", `${behind} behind`];
  return ["good", replicas.length === 1 ? "Up to date" : `All ${replicas.length} up to date`];
}

function replicaState(replica, active) {
  if (!replica.up) return state("bad", replica.seen ? "No answer" : "Never answered");
  if (replica.reload_failing) return state("bad", "Refused the new policy");
  if (replica.sequence !== active) return state("warn", replica.sequence ? "Behind" : "Not managed");
  if (replica.recovered) return state("warn", "Started from its cache");
  return state("good", "Up to date");
}

function adminRows(processes) {
  return processes.map((p) => row(el("span", {}, mono(p.bind), p.own ? el("span", { class: "soft" }, "  this one") : null), p.leader ? state("good", "Leader") : "Follower", p.alive ? state("good", "Up") : state("bad", "No beat"), when(p.started)));
}

function overviewParts(data, hour, acted) {
  const active = data.active.sequence;
  const series = decisionSeries(hour);
  const sum = (...names) => series.filter((s) => names.includes(s.name)).reduce((total, s) => total + s.total, 0);
  const length = Math.round((hour.last - hour.first) / hour.step) + 1;
  const valuesOf = (...names) => Array.from({ length }, (_, at) => series.filter((s) => names.includes(s.name)).reduce((total, s) => total + (s.values[at] ?? 0), 0));
  const all = series.reduce((total, s) => total + s.total, 0);
  const stopped = sum("block", "respond", "divert");
  const wouldBlock = sum("shadow");
  const seen = data.replicas.some((r) => r.seen);
  const [fleetKind, fleetText] = fleetState(data.replicas, active);
  let sentence;
  if (!seen) sentence = "No proxy has answered yet.";
  else if (!all) sentence = "No request reached a proxy in the last hour.";
  else if (!stopped) sentence = `All ${numbers.format(all)} requests in the last hour were allowed${wouldBlock ? `, and ${numbers.format(wouldBlock)} would have been stopped by a rule in shadow mode` : ""}.`;
  else sentence = `${numbers.format(stopped)} of ${numbers.format(all)} requests in the last hour were stopped by a rule${wouldBlock ? `, and ${numbers.format(wouldBlock)} more would have been` : ""}.`;
  const side = el(
    "div",
    { class: "head-side" },
    el("span", {}, "Policy ", el("b", {}, `version ${active}`), ", active since ", when(data.active.published)),
    el("span", {}, "Proxies ", state(fleetKind, fleetText), info("the proxies", fleetSentence(data.replicas, active))),
  );
  const parts = [
    el("div", { class: "head" }, el("div", {}, el("h1", {}, "Overview"), el("p", {}, sentence)), side),
    el(
      "div",
      { class: "top-row" },
      el("section", { class: "panel ring-card", "aria-label": "Decisions in the last hour" }, ...ring({ name: "Requests in the last hour by decision", label: "requests, last hour", parts: series, total: all })),
      el(
        "div",
        { class: "tiles" },
        tile({ label: "Requests", value: all, values: all ? valuesOf(...series.map((s) => s.name)) : null, color: "total" }),
        tile({ label: "Stopped", value: stopped, note: all ? percent(stopped, all) : null, values: stopped ? valuesOf("block", "respond", "divert") : null, color: "block" }),
        tile({ label: "Would block", value: wouldBlock, note: all ? percent(wouldBlock, all) : null, values: wouldBlock ? valuesOf("shadow") : null, color: "shadow" }),
        tile({ label: "Inspection time", value: hour.inspection_ms === null || hour.inspection_ms === undefined ? "No data" : `${numbers.format(Math.round(hour.inspection_ms * 100) / 100)} ms`, note: hour.inspection_ms === null || hour.inspection_ms === undefined ? null : "p99", color: "total" }),
      ),
    ),
  ];
  if (data.waiting.length) {
    const links = data.waiting.map((p) => el("a", { href: `#/changes/${p.id}` }, el("strong", {}, p.summary), el("span", { class: "soft" }, `by ${p.author}, `, when(p.created))));
    parts.push(panel(`${plural(data.waiting.length, "change")} waiting for approval`, {}, el("div", { class: "waiting" }, links)));
  }
  parts.push(panel("Requests in the last hour", { ink: true, tools: iconButton("statistics", "Open analytics", () => go("statistics")) }, data.replicas.some((r) => r.seen) ? activity(hour, series) : empty("No proxy has answered yet", "Check the proxy lines in the admin process file, and the metrics address of each proxy.")));
  parts.push(
    panel(
      "Latest requests that a rule acted on",
      { tools: acted.length ? iconButton("events", "Show all events that a rule acted on", () => openEvents()) : null },
      acted.length ? eventTable(acted, new Set()) : empty("Nothing was blocked yet", "Requests that a rule blocks, or would block in shadow mode, appear here within a few seconds."),
    ),
  );
  if (data.replicas.length) {
    const rows = data.replicas.map((r) => row(r.name, replicaState(r, active), r.sequence ? `Version ${r.sequence}` : "Unknown", r.seen ? when(r.seen) : "Never"));
    parts.push(panel("Proxies", {}, table(["Proxy", "State", "Policy", "Last answer"], rows, "Proxies")));
  }
  // Only when more than one admin process serves this state.
  if (data.admins?.processes?.length) parts.push(panel("Admin processes", {}, table(["Process", "Role", "State", "Started"], adminRows(data.admins.processes), "Admin processes")));
  return parts;
}

// Policy: what runs now, older versions, and the editor.

// Kept outside the page and in sessionStorage, so reload or another page does not lose it.
let draft = null;
function saveDraft() {
  try {
    if (draft?.changed) sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ ...draft, author: me() }));
    else forgetDraft();
  } catch {
    // Ignore storage errors when sessionStorage is unavailable or full.
  }
}
function loadDraft() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(DRAFT_KEY) ?? "null");
    if (saved?.changed && saved.author === me()) return saved;
  } catch {
    clearDraft();
  }
  return null;
}
export function resetDraft() {
  draft = null;
}
function currentDraft() {
  if (!draft) draft = loadDraft();
  if (draft && draft.author !== me()) {
    draft = null;
    clearDraft();
  }
  return draft;
}
/** The draft of the policy when it holds a change, for a page that writes into it. */
export const sharedDraft = () => (currentDraft()?.changed ? draft : null);
/** Puts `text` into the draft. Without a draft one starts from the active version. */
export function writeDraft(active, text) {
  if (!currentDraft()?.changed) draft = { author: me(), base: active.sequence, from: active.text, text: active.text, summary: "", changed: false };
  draft.text = text;
  draft.changed = draft.text !== draft.from || Boolean(draft.settings);
  saveDraft();
}
window.addEventListener("beforeunload", (event) => {
  if (currentDraft()?.changed) event.preventDefault();
});

const back = (href, label) => el("a", { href }, icon("back"), ` ${label}`);

export async function policy(parts, question) {
  if (parts[0] === "edit") return editor(question);
  if (parts[0] === "version") return version(Number(parts[1]));
  const query = new URLSearchParams(question ?? "");
  // The list of rules has its own page, so there is one list.
  if (query.get("tab") === "rules") {
    go("rules");
    return [];
  }
  const [{ version: active, model }, { versions }] = await Promise.all([api("GET", "policy"), api("GET", "versions")]);
  const tabs = [...(model ? [["routes", "Routes"], ["rules", "Rules"]] : []), ["versions", "Versions"], ...(upstreamsOf(active).length ? [["upstreams", "Upstreams"]] : []), ["text", "Text"]];
  const tab = tabs.some(([key]) => key === query.get("tab")) ? query.get("tab") : tabs[0][0];
  const edit = may("propose") && el("a", { class: "button main", href: "#/policy/edit" }, currentDraft()?.changed ? "Continue draft" : "Change policy");
  const body = el("div", { class: "view" });
  body.append(...(await policyTab(tab, { active, model, versions, question })));
  return [
    head("Policy", el("span", {}, `Version ${active.sequence} is active: ${active.summary}. By ${active.author}${active.approver ? `, approved by ${active.approver}` : ""}, since `, when(active.published), "."), ...(edit ? [edit] : [])),
    model ? null : notice("bad", "The active policy no longer compiles here. Check the files that it refers to."),
    tabBar("Policy", tabs.map(([key, label]) => ({ key, label, href: key === "rules" ? "#/rules" : `#/policy?tab=${key}` })), tab),
    body,
  ].filter(Boolean);
}

async function policyTab(tab, { active, model, versions, question }) {
  if (tab === "text") return [code(active.text)];
  if (tab === "routes") return routeList(model, question).nodes;
  if (tab === "upstreams") return upstreamTab(active, question).nodes;
  return versionList(versions, question).nodes;
}

function versionList(versions, question) {
  const authors = [...new Set(versions.map((v) => v.author))].sort();
  return listing({
    path: "policy", label: "versions", keep: { tab: "versions" }, question, newest: true,
    filters: [{ key: "author", label: "Author", options: [["", "Any author"], ...authors.map((name) => [name, name])] }],
    sort: "sequence",
    items: () => versions,
    test: (v, s, has) => has(v.sequence, v.summary, v.author, v.approver) && (!s.author || v.author === s.author),
    by: (v, key) => ({ sequence: v.sequence, summary: v.summary, author: v.author, published: v.published })[key],
    columns: [{ key: "sequence", label: "Version", num: true }, { key: "summary", label: "Change" }, { key: "author", label: "Author" }, "Approved by", { key: "published", label: "Active since" }],
    rowOf: (v) => row(el("td", { class: "num" }, String(v.sequence)), el("a", { href: `#/policy/version/${v.sequence}` }, v.summary), v.author, v.approver ?? "Not needed", when(v.published)),
    caption: "Versions",
    nothing: empty("No version yet", "The first version is published when the admin server starts."),
  });
}

function routeList(model, question) {
  const items = model.routes.map((r) => {
    const match = r.match ?? {};
    const shadow = (r.rules ?? []).filter((x) => x.mode === "shadow").length;
    const enforced = (r.rules ?? []).length - shadow;
    const crs = r["crs-off"] ? null : (r.crs ?? model["crs-default"]);
    return {
      id: r.id,
      where: [match.methods?.join(" "), match.host, match.path ?? (match["path-prefix"] && `${match["path-prefix"]}*`)].filter(Boolean).join(" ") || "everything",
      upstream: r.upstream,
      crs: crs ? (crs.mode === "shadow" ? "shadow" : "enforced") : "off",
      rules: [enforced && `${enforced} enforced`, shadow && `${shadow} in shadow`].filter(Boolean).join(", ") || "None",
      limits: (r["rate-limits"] ?? []).map((l) => `${l.limit} per ${l.per}${l.mode === "shadow" ? " (shadow)" : ""}`).join(", ") || "None",
      onError: r["on-engine-error"] === "fail-open" ? "Let through" : "Block",
    };
  });
  const crsState = { shadow: state("shadow", "Shadow"), enforced: state("good", "Enforced"), off: state("", "Off") };
  return listing({
    path: "policy", label: "routes", keep: { tab: "routes" }, question,
    filters: [{ key: "crs", label: "CRS", options: [["", "Any CRS state"], ["enforced", "CRS enforced"], ["shadow", "CRS shadow"], ["off", "CRS off"]] }],
    sort: "id",
    items: () => items,
    test: (i, s, has) => has(i.id, i.where, i.upstream) && (!s.crs || i.crs === s.crs),
    by: (i, key) => i[key],
    columns: [{ key: "id", label: "Route" }, "Matches", { key: "upstream", label: "Upstream" }, { key: "crs", label: "CRS" }, "Own rules", "Rate limits", "If inspection fails"],
    rowOf: (i) => row(i.id, mono(i.where), i.upstream, crsState[i.crs], i.rules, i.limits, i.onError),
    caption: "Routes",
    nothing: empty("No route", "A policy needs at least one route."),
  });
}

/** The upstreams that a version sends to the proxies. */
function upstreamTab(holder, question) {
  const items = upstreamsOf(holder);
  return listing({
    path: "policy", label: "upstreams", keep: { tab: "upstreams" }, question,
    sort: "name",
    items: () => items,
    test: (one, _s, has) => has(one.name, one.address),
    by: (one, key) => (key === "address" ? one.address : upstreamName(one)),
    columns: [{ key: "name", label: "Upstream" }, { key: "address", label: "Address" }],
    rowOf: (one) => row(mono(upstreamName(one)), mono(one.address)),
    caption: "Upstreams of the proxies",
    nothing: empty("No upstream comes with this version", "The file of each proxy decides."),
  });
}

/** The panel of the upstreams that a version carries, without a list. */
function upstreamList(holder) {
  const list = upstreamsOf(holder);
  if (!list.length) return null;
  const rows = list.map((one) => row(mono(upstreamName(one)), mono(one.address)));
  return panel("Upstreams of the proxies", { tools: info("upstreams of the proxies", "These addresses come with this version and go before the file of a proxy. A proxy uses them only inside the networks that its own file allows.") }, table(["Upstream", "Address"], rows, "Upstreams of the proxies"));
}

const nameProblem = (name) => (/^[A-Za-z0-9_-]{1,64}$/.test(name) ? "" : "Use 1 to 64 letters, digits, underscores or hyphens.");
function addressProblem(address) {
  const found = /^(?:\[([0-9A-Fa-f:.]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})$/.exec(address);
  const port = Number(found?.[3]);
  if (!found || port < 1 || port > 65535) return "Use an IP address and a port, such as 10.0.0.5:8080 or [fd00::5]:8080.";
  if (found[2] && found[2].split(".").some((part) => Number(part) > 255)) return "This is not an IP address.";
  return "";
}

/**
 * The upstreams of a draft, to write. Without a network in the file of the
 * admin server nothing can be written, and the panel says how to open it.
 */
function upstreamForm(active, networks, changed) {
  const title = "Upstreams of the proxies";
  if (!networks.length) {
    if (!upstreamsOf(active).length && !draft.settings) return null;
    return panel(title, { tools: info("upstream networks", "A line such as upstream-network \"10.0.0.0/8\" in the file of the admin server opens this.") }, notice("info", "This admin server allows no network for upstreams, so they come from the file of each proxy."));
  }
  const body = el("div");
  const name = el("input", { maxlength: 64, autocomplete: "off", spellcheck: "false", placeholder: "app", required: true });
  const address = el("input", { maxlength: 64, autocomplete: "off", spellcheck: "false", placeholder: "10.0.0.5:8080", required: true });
  const trap = el("input", { id: "upstream-honeypot", type: "checkbox" });
  const list = () => upstreamsOf(draft.settings ? draft : active);
  const same = (one, other) => one.name === other.name && Boolean(one.honeypot) === Boolean(other.honeypot);
  const write = (next) => {
    // A list like the active one is no change, and the draft keeps quiet about it.
    if (sameUpstreams({ settings: { upstreams: next } }, active)) delete draft.settings;
    else draft.settings = { upstreams: next };
    draft.changed = true;
    saveDraft();
    show();
    changed();
  };
  const show = () => {
    const rows = list().map((one) =>
      row(
        mono(upstreamName(one)),
        mono(one.address),
        actionsCell(
          iconButton("edit", `Edit upstream ${upstreamName(one)}`, () => ((name.value = one.name), (address.value = one.address), (trap.checked = Boolean(one.honeypot)), address.focus())),
          iconButton("trash", `Remove upstream ${upstreamName(one)} from the draft`, () => write(list().filter((other) => !same(one, other))), "danger"),
        ),
      ),
    );
    body.replaceChildren(rows.length ? table(["Upstream", "Address", ACTIONS_HEAD], rows, title) : empty("No upstream in the draft", "The file of each proxy decides."));
  };
  const form = el(
    "form",
    {
      class: "builder", novalidate: true,
      onsubmit: (event) => {
        event.preventDefault();
        if (!validateForm(form)) return;
        const one = { name: name.value.trim(), address: address.value.trim(), honeypot: trap.checked };
        write([...list().filter((other) => !same(one, other)), one]);
        form.reset();
        say(`Upstream ${one.name} is in the draft.`);
      },
    },
    el("div", { class: "row" },
      field("upstream-name", "Name", name, { bound: "1 to 64 letters, digits, _ or -", check: (value) => nameProblem(value.trim()) }),
      field("upstream-address", "IP address and port", address, { bound: "Names are not looked up", check: (value) => addressProblem(value.trim()) }),
      el("div", { class: "checks one" }, el("label", { for: "upstream-honeypot" }, trap, el("span", {}, "Honeypot", info("honeypot", "For a divert action.")))),
      el("button", { type: "submit" }, "Save upstream"),
    ),
  );
  show();
  return panel(title, { tools: info("upstreams in the draft", `An upstream here goes before the one with the same name in the file of a proxy, once the change is approved. Allowed networks: ${networks.join(", ")}. A proxy also checks the networks of its own file.`) }, body, form);
}

/** The upstreams of the proxies that a version or a proposal carries. */
const upstreamsOf = (holder) => holder?.settings?.upstreams ?? [];
const sameUpstreams = (a, b) => JSON.stringify(upstreamsOf(a)) === JSON.stringify(upstreamsOf(b));
const upstreamName = (one) => (one.honeypot ? `${one.name} (honeypot)` : one.name);

/**
 * What changes in the upstreams between two holders, as a panel. Nothing
 * when neither has upstreams, so that an installation without them sees no
 * difference.
 */
function upstreamChanges(title, before, after, warning) {
  const [old, next] = [upstreamsOf(before), upstreamsOf(after)];
  if (!old.length && !next.length) return null;
  const key = (one) => `${one.honeypot ? "h" : "a"}:${one.name}`;
  const was = new Map(old.map((one) => [key(one), one]));
  const rows = [];
  for (const one of next) {
    const found = was.get(key(one));
    was.delete(key(one));
    if (!found) rows.push(row(mono(upstreamName(one)), "From the file of each proxy", mono(one.address)));
    else if (found.address !== one.address) rows.push(row(mono(upstreamName(one)), mono(found.address), mono(one.address)));
  }
  for (const one of was.values()) rows.push(row(mono(upstreamName(one)), mono(one.address), "From the file of each proxy"));
  const tools = warning ? info("this change", warning) : null;
  if (!rows.length) return panel(title, { tools }, el("p", { class: "soft" }, `The ${plural(next.length, "upstream")} of the proxies stay as they are.`));
  return panel(title, { tools }, table(["Upstream", "Was", "Becomes"], rows, title));
}

async function version(number) {
  const { version: shown } = await api("GET", `versions/${number}`);
  const [before, { version: active }] = await Promise.all([number > 1 ? api("GET", `versions/${number - 1}`) : null, api("GET", "policy")]);
  const old = shown.sequence !== active.sequence;
  const propose = () => {
    draft = { author: me(), base: active.sequence, from: active.text, text: shown.text, summary: `Return to version ${shown.sequence}`, changed: true };
    // A version is the policy and its upstreams. Going back brings both.
    if (!sameUpstreams(shown, active)) draft.settings = { upstreams: upstreamsOf(shown) };
    saveDraft();
    go("policy/edit");
  };
  const again =
    old &&
    may("propose") &&
    el(
      "button",
      {
        type: "button",
        onclick: () => {
          if (!currentDraft()?.changed) return propose();
          confirmDialog({ title: "Replace your draft", text: `Your unfinished draft is lost and version ${shown.sequence} takes its place.`, label: "Replace draft", kind: "danger", work: async () => propose() });
        },
      },
      "Propose again",
    );
  return [
    back("#/policy?tab=versions", "Versions"),
    head(`Version ${shown.sequence}: ${shown.summary}`, [`By ${shown.author}${shown.approver ? `, approved by ${shown.approver}` : ""}, `, when(shown.published), old ? "" : ". Active now"], ...(again ? [again] : [])),
    before ? panel(`Changes since version ${number - 1}`, {}, difference(before.version.text, shown.text)) : null,
    before ? upstreamChanges(`Upstreams since version ${number - 1}`, before.version, shown) : null,
    upstreamList(shown),
    panel("Full text", {}, code(shown.text)),
  ].filter(Boolean);
}

let releaseGuard = null;

async function editor(question) {
  if (!may("propose")) return [head("Change policy"), empty("Your account cannot propose changes", "An administrator of the host can give it the editor role.")];
  const { version: active, upstream_networks: networks = [] } = await api("GET", "policy");
  if (!currentDraft()?.changed) draft = { author: me(), base: active.sequence, from: active.text, text: active.text, summary: "", changed: false };
  releaseGuard?.();
  releaseGuard = guardLeave("#/policy/edit", () => Boolean(currentDraft()?.changed));
  const moved = el("div");
  const showMoved = () => moved.replaceChildren(...[draft.settings && upstreamChanges("What changes in the upstreams", active, draft, "Approving this draft moves the traffic of the proxies to these addresses. Discard the draft to leave them as they are.")].filter(Boolean));
  showMoved();
  const mark = el("span");
  const marked = () => mark.replaceChildren(draft?.changed ? tag("Draft, not proposed") : "");
  marked();
  const gutter = el("pre", { "aria-hidden": "true" });
  const area = el("textarea", { id: "policy-text", spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", "aria-label": "Policy text", value: draft.text });
  const summary = el("input", { maxlength: 200, placeholder: "Put the login limit in shadow mode", autocomplete: "off", required: true, value: draft.summary, oninput: () => ((draft.summary = summary.value), saveDraft()) });
  const summaryField = field("summary", "What does this change do?", summary, { bound: "1 to 200 characters", check: (value) => (value.trim() ? "" : "Say in one line what the change does, so the approver knows what to look for.") });
  const result = el("div", { "aria-live": "polite" });
  const changes = el("div");
  const count = () => {
    const lines = area.value.split("\n").length;
    if (gutter.dataset.lines !== String(lines)) {
      gutter.dataset.lines = lines;
      gutter.textContent = `${Array.from({ length: lines }, (_, at) => at + 1).join("\n")}\n\n\n`;
    }
    gutter.scrollTop = area.scrollTop;
  };
  let timer;
  const compare = () => draft && changes.replaceChildren(draft.text === draft.from ? el("p", { class: "soft" }, "Nothing changed yet.") : difference(draft.from, draft.text));
  area.addEventListener("input", () => {
    draft.text = area.value;
    draft.changed = draft.text !== draft.from;
    saveDraft();
    marked();
    count();
    clearTimeout(timer);
    timer = setTimeout(compare, 300);
  });
  area.addEventListener("scroll", () => (gutter.scrollTop = area.scrollTop));
  const jump = (p) => {
    const lines = area.value.split("\n");
    const start = lines.slice(0, p.line - 1).join("\n").length + (p.line > 1 ? 1 : 0);
    area.focus();
    area.setSelectionRange(start, start + (lines[p.line - 1]?.length ?? 0));
    area.scrollTop = Math.max(0, (p.line - 6) * 20);
  };
  const failed = (error) => {
    if (error.status === 401) return;
    const box = problem(error);
    error.problems?.forEach((p, at) => {
      if (p.line) box.querySelectorAll("li")[at].append(" ", el("button", { type: "button", class: "plain", onclick: () => jump(p) }, "Go to line"));
    });
    result.replaceChildren(box);
  };
  const run = (work) => async () => {
    result.replaceChildren(el("p", { class: "soft", role: "status" }, "Compiling the policy and running its tests"));
    try {
      await work();
    } catch (error) {
      failed(error);
    }
  };
  // The form for one rule. It works on the text, which stays what is proposed.
  const build = (model, rule, route, start) =>
    openBuilder({ model, rule, route, start, done: (made, home, replaces) => {
      area.value = place(area.value, made, home, replaces);
      area.dispatchEvent(new Event("input"));
      check.click();
    } });
  let draftRules = [];
  let compiled = null;
  const rules = listing({
    path: "policy/edit", label: "rules of this draft", question,
    filters: [{ key: "mode", label: "Mode", options: [["", "Any mode"], ["acts", "Acts"], ["shadow", "Records only"]] }],
    sort: "id",
    items: () => draftRules,
    test: ([rule, route], s, has) => has(rule.id, route) && (!s.mode || (s.mode === "shadow") === (rule.mode === "shadow")),
    by: ([rule, route], key) => (key === "route" ? route : key === "mode" ? rule.mode : rule.id),
    columns: [{ key: "id", label: "Rule" }, { key: "route", label: "Applies to" }, { key: "mode", label: "Mode" }, ACTIONS_HEAD],
    rowOf: ([rule, route]) => row(mono(rule.id), route ? `Route ${route}` : "Every request", rule.mode === "shadow" ? state("shadow", "Records only") : state("bad", "Acts"), actionsCell(iconButton("edit", `Change rule ${rule.id}`, () => build(compiled, rule, route)))),
    caption: "Rules of this draft",
    nothing: empty("No rule in this draft", "Add one with New rule."),
    placeholder: "Search rules",
  });
  const listRules = (model) => {
    // The answer can come after the draft was discarded.
    if (!draft) return;
    compiled = model;
    const all = [...(model.rules ?? []).map((rule) => [rule, ""]), ...(model.routes ?? []).flatMap((route) => (route.rules ?? []).map((rule) => [rule, route.id]))];
    // A rule that comes from somewhere else than this text has no place in it.
    const here = new Set(blocks(draft.text).filter((one) => one.node === "rule").map((one) => one.name));
    draftRules = all.filter(([rule]) => here.has(rule.id));
    rules.paint();
  };
  let compileWarnings = [];
  const checked = async () => {
    const answer = await api("POST", "policy/check", { text: draft.text });
    compileWarnings = answer.warnings ?? [];
    return answer.model;
  };
  const check = action("Check", run(async () => {
    const model = await checked();
    listRules(model);
    result.replaceChildren(el("p", { class: "hint" }, state("good", `The policy compiles and ${plural(model.tests?.length ?? 0, "test")} passed.`)), warned(compileWarnings));
  }));
  // The form needs the routes and rules of the draft, so the draft has to compile.
  const fresh = (start) => run(async () => {
    const model = await checked();
    result.replaceChildren();
    listRules(model);
    build(model, null, "", start);
  })();
  const newRule = el("button", { type: "button", class: "main", onclick: () => fresh() }, "New rule");
  checked().then(listRules, () => rules.holder.replaceChildren(empty("The draft does not compile", "Fix the text, then press Check.")));
  const start = handedOver();
  if (start) {
    setTimeout(() => fresh(start.when), 0);
    if (start.left.length) say(`Left out: ${start.left.join(", ")}. A rule cannot ask for them.`);
  }
  const propose = action("Propose change", run(async () => {
    if (!summaryField.validate()) {
      result.replaceChildren();
      summary.focus();
      return;
    }
    const { base, summary: title, text, settings } = draft;
    // Without settings the upstreams of the active version stay.
    const { proposal } = await api("POST", "proposals", { base, summary: title.trim(), text, ...(settings ? { settings } : {}) });
    if (draft && (draft.text !== text || draft.summary !== title)) {
      result.replaceChildren(el("p", { class: "hint" }, "The change is waiting for approval. What you typed after that is still here as a draft."));
      return;
    }
    clearDraft();
    say("The change is waiting for approval.");
    go(`changes/${proposal.id}`);
  }), { kind: "main" });
  const discard = iconButton("trash", "Discard draft", () =>
    confirmDialog({ title: "Discard draft", text: `Your draft on version ${draft.base} is deleted. The policy stays as it is.`, label: "Discard", kind: "danger", work: async () => (clearDraft(), say("The draft is discarded."), go("policy")) }), "danger");
  const stale = draft.base !== active.sequence;
  compare();
  requestAnimationFrame(count);
  return [
    back("#/policy", "Policy"),
    head("Change policy", `Based on version ${draft.base}. Nothing reaches a proxy before somebody else approves it.`, mark),
    stale
      ? notice(
          "warn",
          `Version ${active.sequence} became active after you started. Your draft can continue on top of it.`,
          " ",
          el("button", { type: "button", class: "plain", onclick: () => (Object.assign(draft, { base: active.sequence, from: active.text, changed: true }), saveDraft(), go("policy/edit")) }, `Continue on version ${active.sequence}`),
        )
      : null,
    section("Rules", el("span", { class: "icon-row" }, info("the rules form", "A form changes the text below, and the text is what gets proposed."), newRule), ...rules.nodes),
    el("div", { class: "editor" }, gutter, area),
    summaryField,
    result,
    el("div", { class: "row" }, propose, check, discard),
    panel(`Compared with version ${draft.base}`, {}, changes),
    upstreamForm(active, networks, showMoved),
    moved,
  ].filter(Boolean);
}

// Changes: proposals and the decision on one of them.

const STATES = { pending: ["warn", "Waiting"], approved: ["good", "Approved"], rejected: ["bad", "Rejected"], withdrawn: ["", "Withdrawn"] };

export async function changes(parts, question) {
  if (parts[0]) return change(Number(parts[0]));
  const { proposals } = await api("GET", "proposals");
  waiting(proposals.filter((p) => p.state === "pending").length);
  const authors = [...new Set(proposals.map((p) => p.author))].sort();
  const shown = listing({
    path: "changes", label: "changes", question, newest: true,
    filters: [
      { key: "state", label: "State", options: [["", "Any state"], ...Object.entries(STATES).map(([key, [, text]]) => [key, text])] },
      { key: "author", label: "Author", options: [["", "Any author"], ...authors.map((name) => [name, name])] },
    ],
    sort: "created",
    items: () => proposals,
    test: (p, s, has) => has(p.summary, p.author, p.decided_by) && (!s.state || p.state === s.state) && (!s.author || p.author === s.author),
    by: (p, key) => ({ state: p.state, summary: p.summary, author: p.author, created: p.created })[key],
    columns: [{ key: "state", label: "State" }, { key: "summary", label: "Change" }, { key: "author", label: "Author" }, { key: "created", label: "Proposed" }, "Decided by"],
    rowOf: (p) => row(state(...STATES[p.state]), el("a", { href: `#/changes/${p.id}` }, p.summary), p.author, when(p.created), p.decided_by ?? ""),
    caption: "Changes",
    nothing: empty("No change was proposed yet", "An editor proposes one from the Policy page. It then waits here for an approver.", may("propose") ? el("a", { class: "button", href: "#/policy/edit" }, "Change policy") : null),
  });
  return [
    head("Changes", proposals.length ? `${plural(proposals.length, "change")}, ${proposals.filter((p) => p.state === "pending").length} waiting for approval.` : "No change was proposed yet.", info("changes", "A change becomes active when somebody other than its author approves it."), ...(may("propose") ? [el("a", { class: "button", href: "#/policy/edit" }, currentDraft()?.changed ? "Continue draft" : "Change policy")] : [])),
    ...shown.nodes,
  ];
}

/** Warnings of the compiler: they do not block, and they are shown as text. */
function warned(list) {
  const lines = (list ?? []).slice(0, 32);
  return lines.length ? notice("warn", el("strong", {}, plural(lines.length, "warning")), el("ul", { class: "effects" }, lines.map((line) => el("li", {}, String(line))))) : null;
}

async function change(id) {
  const [{ proposal: p, base, warnings }, { version: active }] = await Promise.all([api("GET", `proposals/${id}`), api("GET", "policy")]);
  const stale = p.state === "pending" && p.base !== active.sequence;
  const result = el("div", { "aria-live": "polite" });
  const parts = [
    back("#/changes", "Changes"),
    head(p.summary, [`Proposed by ${p.author}, `, when(p.created), `, for version ${p.base}`]),
    warned(warnings),
    facts([
      ["State", state(...STATES[p.state])],
      ["Decided by", p.decided_by && el("span", {}, `${p.decided_by}, `, when(p.decided))],
      ["Note", p.note],
    ]),
    panel("What changes", {}, difference(base.text, p.text)),
    upstreamChanges("Upstreams of the proxies", base, p, "Approving this change moves the traffic of the proxies to these addresses."),
  ].filter(Boolean);
  if (p.state !== "pending") return parts;
  if (stale) parts.push(notice("warn", `Version ${active.sequence} became active after this was written, so it cannot be approved. Its author has to propose it again.`));
  const done = (text) => {
    say(text);
    go(`changes/${id}`);
  };
  const buttons = [];
  if (p.author === me()) {
    if (!stale) parts.push(notice("info", "Somebody else has to approve your own change."));
    buttons.push(
      el("button", {
        type: "button",
        onclick: () => confirmDialog({
          title: "Withdraw change", text: `Withdraw "${p.summary}"? It leaves the list of changes that wait, and it cannot be approved any more.`, label: "Withdraw", kind: "danger",
          work: async () => (await api("POST", `proposals/${id}/withdraw`), done("The change is withdrawn.")),
        }),
      }, "Withdraw"),
    );
  } else if (may("approve")) {
    const note = el("input", { maxlength: 1000, autocomplete: "off" });
    parts.push(field("note", "Note", note, { bound: "Optional, up to 1000 characters, visible to everybody" }));
    if (!stale) {
      buttons.push(action("Approve", async () => {
        const { sequence } = await api("POST", `proposals/${id}/approve`, { note: note.value });
        done(`Version ${sequence} is published. The proxies load it within seconds.`);
      }, { kind: "main", target: result }));
    }
    buttons.push(action("Reject", async () => (await api("POST", `proposals/${id}/reject`, { note: note.value }), done("The change is rejected.")), { target: result }));
  } else {
    parts.push(notice("info", "An approver decides on this change. Your account does not have that role."));
  }
  parts.push(result, el("div", { class: "row" }, buttons));
  return parts;
}

// Audit log.

export const ACTIONS = {
  "sign-in": "Signed in",
  "sign-in-failed": "Sign-in failed",
  "sign-out": "Signed out",
  propose: "Proposed a change",
  approve: "Approved a change",
  reject: "Rejected a change",
  withdraw: "Withdrew a change",
  publish: "Published the first version",
  "account-create": "Created an account",
  "account-roles": "Changed the roles of an account",
  "account-password": "Set the password of an account",
  "account-remove": "Removed an account",
  "account-change-failed": "Gave a wrong password for a change of an account",
  "member-create": "Created a member",
  "member-profile": "Changed the profile of a member",
  "member-disable": "Disabled a member",
  "member-enable": "Enabled a member",
  "member-force-change": "Required a new password from a member",
  "member-reset-password": "Reset the password of a member",
  "member-roles": "Changed the roles and groups of a member",
  "member-remove": "Removed a member",
  "member-session-end": "Ended a session of a member",
  "member-sessions-end": "Ended the sessions of a member",
  "member-token-revoke": "Revoked an access token of a member",
  "member-refused": "Was refused a change of a member",
  "member-change-failed": "Gave a wrong password for a change of a member",
  "group-create": "Created a group",
  "group-change": "Changed the permissions of a group",
  "group-remove": "Removed a group",
  "group-member-add": "Added members to a group",
  "group-member-remove": "Took members out of a group",
  "group-change-failed": "Gave a wrong password for a change of a group",
  "sign-in-refused": "Sign-in refused",
  "webhook-create": "Created a webhook",
  "webhook-change": "Changed a webhook",
  "webhook-secret": "Replaced the secret of a webhook",
  "webhook-remove": "Removed a webhook",
  "webhook-test": "Sent a test message to a webhook",
  "webhook-change-failed": "Gave a wrong password for a change of a webhook",
  "alert-create": "Created an alert",
  "alert-change": "Changed an alert",
  "alert-remove": "Removed an alert",
  "alert-change-failed": "Gave a wrong password for a change of an alert",
  "destination-create": "Created a destination",
  "destination-change": "Changed a destination",
  "destination-remove": "Removed a destination",
  "destination-test": "Sent a test message to a destination",
  "destination-stream": "Changed the destinations of the audit log stream",
  "destination-change-failed": "Gave a wrong password for a change of a destination",
  "stream-gap": "The audit log stream skipped entries for a destination",
  "audit-export": "Exported the audit log",
  "change-refused": "A change was refused after it was started",
  "approve-incomplete": "An approval was left incomplete",
  "session-end": "Ended a session",
  "password-change": "Changed the password",
  "password-change-failed": "Gave a wrong password for a change",
  "publish-failed": "Publication failed",
};

export const AREAS = [["", "Any area"], ["session", "Sign-in"], ["change", "Changes"], ["people", "People"], ["hook", "Integrations"], ["other", "Other"]];
export function areaOf(name) {
  if (/^(sign-in|sign-out|session|password)/.test(name)) return "session";
  if (["propose", "approve", "reject", "withdraw", "publish", "publish-failed"].includes(name)) return "change";
  if (/^(account|member|group)-/.test(name)) return "people";
  if (/^(webhook|destination|stream|alert)-/.test(name)) return "hook";
  return "other";
}

// Profile: what a person can change about their own account.

export async function profile() {
  const who = account();
  const sessions = el("div");
  const list = async () => {
    const { sessions: open } = await api("GET", "sessions");
    const rows = open.map((s) =>
      row(
        when(s.created),
        when(s.seen),
        mono(s.peer ?? "Unknown"),
        s.current
          ? el("td", { class: "actions" }, el("span", { class: "soft" }, "This browser"))
          : actionsCell(iconButton("signout", `End the session from ${s.peer ?? "an unknown address"}`, () =>
              confirmDialog({ title: "End session", text: `The browser that signed in at ${s.peer ?? "an unknown address"} has to sign in again.`, label: "End session", kind: "danger", work: async () => (await api("DELETE", `sessions/${s.id}`), say("The session is ended."), list()) }), "danger")),
      ),
    );
    sessions.replaceChildren(rows.length ? table(["Signed in", "Last used", "From", ACTIONS_HEAD], rows, "Your sessions") : empty("No session", "Sessions appear here."));
  };
  await list();
  const secret = (autocomplete) => el("input", { type: "password", autocomplete, required: true, minlength: autocomplete === "new-password" ? 12 : null, maxlength: 256 });
  const [current, next, again] = [secret("current-password"), secret("new-password"), secret("new-password")];
  const currentField = field("current", "Current password", current);
  const nextField = field("new", "New password", next, { bound: "At least 12 characters", info: "A changed password ends your sessions in other browsers." });
  const againField = field("again", "New password again", again, { check: (value) => (value === next.value ? "" : "The two new passwords are not the same.") });
  const result = el("div", { role: "alert" });
  const send = el("button", { type: "submit", class: "main" }, "Change password");
  const password = el(
    "form",
    {
      class: "narrow-form", novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault();
        result.replaceChildren();
        if (!validateForm(password)) return;
        send.disabled = true;
        send.textContent = "Working";
        try {
          await api("POST", "password", { current: current.value, new: next.value });
          password.reset();
          say("The password is changed. Your other sessions are ended.");
          if (who.must_change) {
            who.must_change = false;
            return go("overview");
          }
          await list();
        } catch (error) {
          if (error.status !== 401) result.replaceChildren(problem(error));
        } finally {
          send.disabled = false;
          send.textContent = "Change password";
        }
      },
    },
    // Password managers look for the name next to a new password.
    el("input", { type: "text", autocomplete: "username", value: who.name, hidden: true, readonly: true }),
    currentField,
    nextField,
    againField,
    result,
    send,
  );
  const keep = (key, after) => (value) => {
    try {
      if (value) localStorage.setItem(CHOICES[key], value);
      else localStorage.removeItem(CHOICES[key]);
    } catch {
      return say("This browser does not keep the choice.");
    }
    after(value);
    say("Saved for this browser.");
  };
  const roles = who.roles.length ? who.roles.join(", ") : "viewer";
  return [
    head("Profile", `Signed in as ${who.name}, ${roles}.`, info("your account", "An admin changes your roles and groups on the Members page.")),
    who.must_change ? notice("bad", "An admin asked you to choose a new password. Nothing else works until you have.") : null,
    panel("Account", {}, facts([["Name", who.name], ["Roles", roles], ["Signs in with", who.local ? "A password" : "The sign-in provider"]])),
    who.local ? panel("Password", {}, password) : null,
    panel("Sessions", { tools: info("sessions", "A session ends after 30 minutes without use, and after 12 hours in any case.") }, sessions),
    panel(
      "This browser",
      { tools: info("these choices", "These choices stay in this browser.") },
      el(
        "div",
        { class: "row" },
        choice("theme", "Look", [["", "As the system"], ["light", "Light"], ["dark", "Dark"]], chosen("theme"), keep("theme", look)),
        choice("zone", "Times", [["", "Time zone of this browser"], ["utc", "UTC"]], chosen("zone"), keep("zone", () => location.reload())),
      ),
    ),
  ].filter(Boolean);
}

// Settings: the process, webhooks and alerts. People are on the Members and Groups pages.

/**
 * A form over the page. Every change of an account asks for the password of
 * the person who makes it. `work` gets the values by the id of their field.
 */
export function confirmed(title, text, fields, label, work, kind = "main") {
  return confirmDialog({
    title, text, fields, label, kind, password: true,
    work: async (form, password) => {
      const bad = [...form.querySelectorAll("[data-value]")].find((input) => !input.checkValidity());
      if (bad) {
        bad.focus();
        throw new Error(bad.validationMessage || "Check the value.");
      }
      const values = { password };
      for (const input of form.querySelectorAll("[data-value]")) values[input.dataset.value] = input.type === "number" ? Number(input.value) : input.value;
      const checked = (name) => [...form.querySelectorAll(`[data-${name}]`)].filter((one) => one.checked).map((one) => one.dataset[name]);
      values.roles = checked("role");
      values.groups = checked("group");
      values.permissions = checked("permission");
      values.events = checked("event");
      values.enabled = form.querySelector("[data-enabled]")?.checked;
      await work(values);
    },
  });
}

export const KINDS = [
  ["change", "Changes", "A change is proposed, approved, rejected or withdrawn, and a version is active on every proxy"],
  ["proxy", "Proxies", "A proxy does not answer, answers again, or refused a new policy"],
  ["account", "Accounts", "An account, a webhook or an alert changes, and wrong passwords repeat"],
  ["alert", "Alerts", "The requests that an alert counts reach its limit, and fall under it again"],
];

/** Shows a secret once. Nothing gives it out a second time. */
export function once(secret, title) {
  const input = el("input", { class: "mono", readonly: true, value: secret, autocomplete: "off" });
  const shown = modal(
    { title },
    el(
      "div",
      { class: "narrow-form" },
      notice("warn", "It is not shown again."),
      field("secret-value", "Secret", input),
      el("div", { class: "row" }, iconButton("copy", "Copy the secret", async () => {
        try {
          await navigator.clipboard.writeText(secret);
          say("The secret is copied.");
        } catch {
          say("The browser did not allow the copy. Select the secret and copy it by hand.");
        }
      }), el("button", { type: "button", class: "main", onclick: () => shown.close() }, "Done")),
    ),
  );
  input.select();
}

export const hostOf = (url) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

/** Alerts count the requests that match filters and tell the webhooks. */
export async function alerts() {
  let all = [];
  let hooks = [];
  const watched = (filters) => (filters.length ? el("ul", { class: "watches" }, filters.map((f) => el("li", {}, filterText(f)))) : "All requests");
  const fields = (alert, filters) => {
    const number = (id, key, value, label, more, options) => {
      const input = el("input", { "data-value": key, type: "number", inputmode: "numeric", required: true, min: 1, step: 1, value, ...more });
      return field(id, label, input, options);
    };
    const name = el("input", { "data-value": "name", required: true, maxlength: 64, value: alert?.name ?? "", autocomplete: "off" });
    const on = alert && el("label", { class: "checks one", for: "alert-on" }, el("input", { type: "checkbox", id: "alert-on", "data-enabled": true, checked: alert.enabled }), el("span", {}, "On", info("switch", "An alert that is off counts nothing and tells nothing.")));
    const whole = (low, high) => (value) => (Number.isInteger(Number(value)) && Number(value) >= low && Number(value) <= high ? "" : `Use a whole number from ${low} to ${high}.`);
    return [
      field("alert-name", "Name", name, { bound: "1 to 64 characters" }),
      el("div", { class: "field" }, el("div", { class: "label-line" }, el("span", { class: "label" }, "Counts"), !alert && info("what is counted", "To count other requests, set filters in Analytics and choose Alert on these filters.")), watched(filters)),
      el("div", { class: "pair" },
        number("alert-limit", "limit", alert?.limit ?? 100, "Requests", {}, { bound: "At least 1", info: "The alert starts at this many requests.", check: whole(1, 1_000_000_000) }),
        number("alert-minutes", "minutes", alert?.minutes ?? 5, "In minutes", { max: 60 }, { bound: "1 to 60", check: whole(1, 60) })),
      on,
    ];
  };
  const load = async () => {
    const [data, more] = await Promise.all([api("GET", "webhooks"), api("GET", "destinations")]);
    all = data.alerts;
    hooks = [...data.webhooks, ...more.destinations];
  };
  const refresh = async () => {
    try {
      await load();
      shown.paint();
      deaf.replaceChildren(...(all.length && !hooks.some((hook) => hook.enabled && hook.events.includes("alert")) ? [notice("warn", "No destination tells about alerts yet. ", el("a", { href: "#/integrations?part=destinations" }, "Turn on Alerts in a destination"))] : []));
    } catch (error) {
      if (error.status !== 401) shown.holder.replaceChildren(failure(error, refresh));
    }
  };
  const send = (alert, kind, text) => async ({ password, name, limit, minutes, enabled }) => {
    await api("POST", `alerts/${alert.id}/${kind}`, { password, ...(kind === "change" ? { name, limit, minutes, enabled } : {}) });
    say(text);
    await refresh();
  };
  const now = (alert) => {
    if (!alert.enabled) return state("", "Off");
    if (alert.count == null) return el("span", { class: "soft" }, "Not counted yet");
    return state(alert.firing ? "bad" : "good", `${alert.firing ? "Over the limit" : "Under the limit"}, ${numbers.format(alert.count)}`);
  };
  await load();
  const create = (filters) =>
    confirmed("New alert", null, fields(null, filters), "Create alert", async ({ password, name, limit, minutes }) => {
      await api("POST", "alerts", { password, name, filters, limit, minutes });
      say(`The alert ${name} is created.`);
      await refresh();
    });
  const deaf = el("div");
  const shown = listing({
    path: "integrations", label: "alerts", keep: { part: "sent" }, question: hashQuestion(),
    filters: [{ key: "state", label: "State", options: [["", "Any state"], ["firing", "Over the limit"], ["under", "Under the limit"], ["off", "Off"]] }],
    sort: "name",
    items: () => all,
    test: (alert, s, has) => has(alert.name, alert.filters.map(filterText).join(" ")) && (!s.state || (s.state === "off" ? !alert.enabled : alert.enabled && (s.state === "firing" ? Boolean(alert.firing) : !alert.firing))),
    by: (alert, key) => (key === "limit" ? alert.limit : key === "count" ? (alert.count ?? -1) : alert.name),
    columns: [{ key: "name", label: "Name" }, "Counts", { key: "limit", label: "Limit", num: true }, { key: "count", label: "Now" }, ACTIONS_HEAD],
    rowOf: (alert) =>
      row(
        alert.name,
        watched(alert.filters),
        el("td", { class: "num" }, `${numbers.format(alert.limit)} in ${plural(alert.minutes, "minute")}`),
        now(alert),
        actionsCell(
          iconButton("edit", `Change alert ${alert.name}`, () => confirmed(`Change ${alert.name}`, null, fields(alert, alert.filters), "Save", send(alert, "change", `The alert ${alert.name} is changed.`))),
          iconButton("trash", `Remove alert ${alert.name}`, () => confirmed(`Remove ${alert.name}`, `The alert ${alert.name} is removed and tells nothing any more.`, null, "Remove", send(alert, "remove", `The alert ${alert.name} is removed.`), "danger"), "danger"),
        ),
      ),
    caption: "Alerts",
    nothing: empty("No alert yet", "An alert tells the webhooks when many requests match, for example blocked requests on one path.", el("button", { type: "button", class: "main", onclick: () => create([]) }, "New alert")),
    placeholder: "Search alerts",
  });
  shown.list.bar.append(el("button", { type: "button", class: "main", onclick: () => create([]) }, "New alert"), info("alerts", "The requests of the last minutes are counted twice a minute. A message goes out when the count reaches the limit, and one when it is under it again."));
  const kept = keptForAlert();
  // After the page is drawn, so that the dialog lies over it.
  if (kept) setTimeout(() => create(kept));
  if (all.length && !hooks.some((hook) => hook.enabled && hook.events.includes("alert"))) deaf.append(notice("warn", "No destination tells about alerts yet. ", el("a", { href: "#/integrations?part=destinations" }, "Turn on Alerts in a destination")));
  return el("div", { class: "view" }, deaf, ...shown.nodes);
}

// A secret exists only in the creation response and the dialog that shows it.
export async function tokens(_, question) {
  const title = head("Access tokens", null, info("access tokens", "Give a program access to the admin API. A token can never approve a change."));
  if (me().startsWith("oidc:")) return [title, empty("A local account is needed", "Sign in with a local account to manage tokens.")];
  let items = [];
  const load = async () => {
    items = (await api("GET", "tokens")).tokens;
  };
  const refresh = async () => {
    try {
      await load();
      shown.paint();
    } catch (error) {
      if (error.status !== 401) shown.holder.replaceChildren(failure(error, refresh));
    }
  };
  const create = () => {
    const name = el("input", { maxlength: 64, autocomplete: "off", required: true });
    const days = el("input", { type: "number", min: 1, max: 365, step: 1, value: 30, required: true });
    const scope = el("select", {}, el("option", { value: "read" }, "Read"), may("propose") && el("option", { value: "write" }, "Write, can propose changes"));
    confirmDialog({
      title: "New token", label: "Create token",
      fields: [
        field("token-name", "Name", name, { bound: "1 to 64 characters" }),
        field("token-days", "Expires in days", days, { bound: "1 to 365", check: (value) => (Number.isInteger(Number(value)) && Number(value) >= 1 && Number(value) <= 365 ? "" : "Use a whole number from 1 to 365.") }),
        field("token-scope", "Scope", scope, { info: "Read can look at everything. Write can also propose changes, never approve them." }),
      ],
      work: async () => {
        const expires = Math.floor(Date.now() / 1000) + Number(days.value) * 86400;
        const made = await api("POST", "tokens", { name: name.value.trim(), scope: scope.value, expires });
        say(`The token ${name.value.trim()} is created.`);
        await refresh();
        setTimeout(() => once(made.token, "Copy this token now"), 0);
      },
    });
  };
  const revoke = (token) =>
    confirmDialog({
      title: "Revoke token", text: `The token ${token.name} stops working at once. A program that uses it loses access.`, label: "Revoke", kind: "danger",
      work: async () => {
        await api("DELETE", `tokens/${token.id}`);
        say(`The token ${token.name} is revoked.`);
        await refresh();
      },
    });
  await load();
  const week = Math.floor(Date.now() / 1000) + 7 * 86400;
  const shown = listing({
    path: "tokens", label: "tokens", question,
    filters: [
      { key: "scope", label: "Scope", options: [["", "Any scope"], ["read", "Read"], ["write", "Write"]] },
      { key: "state", label: "State", options: [["", "Any state"], ["unused", "Never used"], ["soon", "Expires within 7 days"]] },
    ],
    sort: "name",
    items: () => items,
    test: (token, s, has) => has(token.name, token.scope) && (!s.scope || token.scope === s.scope) && (!s.state || (s.state === "unused" ? !token.used : token.expires <= week)),
    by: (token, key) => ({ name: token.name, scope: token.scope, expires: token.expires, used: token.used ?? 0 })[key],
    columns: [{ key: "name", label: "Name" }, { key: "scope", label: "Scope" }, { key: "expires", label: "Expires" }, { key: "used", label: "Last used" }, ACTIONS_HEAD],
    rowOf: (token) => row(token.name, token.scope, when(token.expires), token.used ? when(token.used) : "Not since startup", actionsCell(iconButton("ban", `Revoke token ${token.name}`, () => revoke(token), "danger"))),
    caption: "Access tokens",
    nothing: empty("No active token", "A token gives a program access to the admin API.", el("button", { type: "button", class: "main", onclick: create }, "New token")),
    placeholder: "Search tokens",
  });
  const unused = items.filter((token) => !token.used).length;
  const soon = items.filter((token) => token.expires <= week).length;
  const line = items.length ? `${plural(items.length, "active token")}${unused ? `, ${unused} never used` : ""}${soon ? `, ${soon} expire within 7 days` : ""}.` : "No active token.";
  return [head("Access tokens", line, info("access tokens", "Give a program access to the admin API. A token can never approve a change."), items.length ? el("button", { type: "button", class: "main", onclick: create }, "New token") : null), ...shown.nodes];
}

// Policy text and differences.

// A character that hides a line break or reorders text is drawn as its
// number. New policies cannot hold one, a version from before that rule can.
const MISLEADING = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;
const plain = (text) => text.replace(MISLEADING, (sign) => `<U+${sign.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}>`);
const line = (number, sign, text, kind) => el("div", { class: kind }, el("i", {}, number), el("span", {}, sign), el("span", {}, plain(text)));

function code(text) {
  return el("pre", { class: "code", tabindex: 0 }, text.replace(/\n$/, "").split("\n").map((part, at) => line(String(at + 1), "", part)));
}

/** Line operations from a to b: the longest common subsequence of the part that differs. */
export function compareLines(a, b) {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start += 1;
  let [endA, endB] = [a.length, b.length];
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) [endA, endB] = [endA - 1, endB - 1];
  const out = a.slice(0, start).map((text) => [" ", text]);
  const [n, m] = [endA - start, endB - start];
  if (n * m > 4_000_000) {
    // Too large to align. Show the old part and then the new one.
    out.push(...a.slice(start, endA).map((text) => ["-", text]), ...b.slice(start, endB).map((text) => ["+", text]));
  } else {
    const size = m + 1;
    const common = new Uint16Array((n + 1) * size);
    for (let i = n - 1; i >= 0; i -= 1)
      for (let j = m - 1; j >= 0; j -= 1)
        common[i * size + j] = a[start + i] === b[start + j] ? common[(i + 1) * size + j + 1] + 1 : Math.max(common[(i + 1) * size + j], common[i * size + j + 1]);
    let [i, j] = [0, 0];
    while (i < n || j < m) {
      if (i < n && j < m && a[start + i] === b[start + j]) out.push([" ", a[start + i]]), (i += 1), (j += 1);
      else if (i < n && (j === m || common[(i + 1) * size + j] >= common[i * size + j + 1])) out.push(["-", a[start + i]]), (i += 1);
      else out.push(["+", b[start + j]]), (j += 1);
    }
  }
  out.push(...a.slice(endA).map((text) => [" ", text]));
  return out;
}

function difference(before, after) {
  const changes = compareLines(before.split("\n"), after.split("\n"));
  const near = new Set();
  changes.forEach(([sign], at) => {
    if (sign !== " ") for (let k = at - 3; k <= at + 3; k += 1) near.add(k);
  });
  if (!near.size) return el("p", { class: "soft" }, "The text is the same.");
  const rows = [];
  let [a, b, hidden] = [0, 0, 0];
  const flush = () => {
    if (hidden) rows.push(line("", "", plural(hidden, "unchanged line"), "skip-lines"));
    hidden = 0;
  };
  changes.forEach(([sign, text], at) => {
    if (sign !== "+") a += 1;
    if (sign !== "-") b += 1;
    if (!near.has(at)) {
      hidden += 1;
      return;
    }
    flush();
    rows.push(line(String(sign === "-" ? a : b), sign, text, { "+": "add", "-": "del" }[sign]));
  });
  flush();
  return el("pre", { class: "code", tabindex: 0 }, rows);
}
