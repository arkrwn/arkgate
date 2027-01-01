// Analytics and events: what the proxies saw and what they did about it.
import { el, every } from "/app.js";
import { chart, ranked, split, tile } from "/charts.js";
import { choice, compact, empty, facts, failure, head, icon, iconButton, info, listControls, loading, moment, mono, notice, numbers, panel, percent, plural, state, tabBar, table, when } from "/parts.js";
import { agentDetails, givenDetails, judgmentDetails, scoreBadge, promptDetails, scoringDetails, shapeDetails } from "/scores.js";
import { causeText } from "/flow-model.js";
import { DECISION_NAMES, address, ask, filtersWith, nameOf, period, picks, query, questionBar, readAddress, remember, valueName } from "/query.js";

/** The one sentence under the title: how many requests, and how many a rule stopped. */
function requestsLine(data) {
  if (!data.stored) return "No request matches this period and these filters.";
  const stopped = decisionSeries(data).filter((s) => ["block", "respond", "divert"].includes(s.name)).reduce((sum, s) => sum + s.total, 0);
  return `${plural(data.total, "request")} in this period${stopped ? `, ${numbers.format(stopped)} stopped by a rule` : ", none stopped by a rule"}${data.total !== data.stored ? ". The numbers are estimated from a sample" : ""}.`;
}

const KINDS = { allow: "allow", block: "bad", shadow: "shadow", respond: "warn", divert: "decoy" };
const decision = (name) => state(KINDS[name] ?? "", DECISION_NAMES[name] ?? name);

// What the codes mean.

const REASONS = {
  CRS_ANOMALY_SCORE: "The request looks like an attack. The Core Rule Set rules that matched add up to the limit of this route.",
  CRS_INCOMPLETE: "The Core Rule Set could not read the whole request, for example because the body is too large or malformed.",
  CRS_RESPONSE_SCORE: "The answer of the application looks like a leak, such as an error message with internal details.",
  CRS_RESPONSE_INCOMPLETE: "The answer of the application could not be inspected completely.",
  INSPECT_OVERLOAD: "The proxy had more requests to inspect than it can handle and refused this one.",
  INSPECT_TIMEOUT: "The inspection took longer than the route allows.",
  ENGINE_ERROR: "The inspection failed inside Arkgate. The log of the proxy has the cause.",
  INVALID_HTTP: "The request breaks the HTTP rules in a way that servers read differently, such as two lengths or a malformed path.",
  BODY_CONTENT_TYPE: "The body has a content type that this route does not accept.",
  BODY_ENCODING: "The body is compressed or encoded in a way that this route does not accept.",
  BODY_OVERSIZE: "The body is larger than this route accepts.",
  BODY_READ_ERROR: "The body did not arrive completely.",
  BODY_SCHEMA: "The body does not follow the JSON schema of this route.",
  BODY_UNPARSEABLE: "The body is not valid for its content type.",
  JWT_INVALID: "The sign-in token is missing, expired or not valid.",
  GEO_LOOKUP_ERROR: "The country or network of the client could not be looked up.",
  NO_ROUTE: "No route of the policy matches this host, method and path.",
  DIVERT_FALLBACK_BLOCK: "A rule wanted to send the request to the decoy. That was not possible, so it was blocked.",
  TRAP_PATH: "The request asked for a trap path of this policy. No page of the application links to it, so a person does not get there.",
  TRAP_PARAMETER: "The request has a query parameter that is a trap of this policy. The application never uses that name.",
  TRAP_HEADER: "The request has a header that is a trap of this policy. No browser and no client of the application sends it.",
  TRAP_COOKIE: "The request has a cookie that is a trap of this policy. The application never sets it.",
  TRAP_CREDENTIAL: "The request carries a canary credential of this policy. That value exists only in a decoy file, so the client read a decoy and then tried what it found.",
  TRAP_DECOY: "The request asked for a decoy file of this policy and got its planted content.",
  TRAP_LURE: "The request followed a lure, a path that Arkgate plants where no person looks, such as a header, an HTML comment or robots.txt.",
  PROMPT_BUDGET: "The client was over a budget of prompts of this policy, the bytes that it may have a model read or write in a window. The answer says when the window ends.",
  PROMPT_LEAK: "The answer carried a mark that this policy says stands only in the instructions of the model, so the answer ended there.",
  AGENT_IMPOSTOR: "The User-Agent of the request names an agent of this policy, and the request has no good signature of that agent. Anybody can write a User-Agent.",
  AGENT_REFUSED: "The request is signed by an agent that this policy refuses.",
  TRAP_LURE_SHARED: "The lure that the request followed was shown to another client. The two clients share what they find, as the parts of one tool do.",
};
/** The cause that a reason code of a sequence flow stands for: FLOW_OUT_OF_SEQUENCE is out-of-sequence. */
const flowCause = (reason) => reason.slice(5).toLowerCase().replaceAll("_", "-");
const explain = (reason) => REASONS[reason] ?? (reason.startsWith("FLOW_") ? `A sequence flow of this policy. ${causeText(flowCause(reason))}` : reason.startsWith("BHV_") ? "A behavior stage of this policy was reached. While behavior analysis is in shadow mode it only records and changes no answer." : "A rule or limit of your policy. The name comes from the policy text.");

// Families of the OWASP Core Rule Set, by the first three digits of a rule.
const FAMILIES = {
  911: "a method that is not allowed",
  913: "known scanners",
  920: "broken or unusual HTTP",
  921: "HTTP protocol attacks, such as header injection",
  922: "attacks in multipart bodies",
  930: "access to local files and path traversal",
  931: "inclusion of remote files",
  932: "commands for the operating system",
  933: "PHP code injection",
  934: "injection into other languages and templates, and server side requests",
  941: "cross-site scripting (XSS)",
  942: "SQL injection",
  943: "session fixation",
  944: "Java attacks",
  950: "leaks in the answer",
  951: "SQL error messages in the answer",
  952: "Java errors in the answer",
  953: "PHP errors in the answer",
  954: "IIS errors in the answer",
  955: "web shells in the answer",
  956: "Ruby errors in the answer",
};
function ruleMeaning(id) {
  const family = /^crs-(\d{3})\d{3}$/.exec(id)?.[1];
  if (!family) return "A rule, limit or exception of your policy";
  return FAMILIES[family] ?? "A rule of the Core Rule Set";
}
const reasonsOf = (e) => (e.reasons?.length ? e.reasons : e.shadow_reasons ?? []);

/** Which part of Arkgate acted. */
const SOURCES = ["Core Rule Set", "HTTP and body checks", "Access token checks", "Limits of the inspection", "Your rules and rate limits", "Sequence flows", "Traps and lures", "Signed agents"];
function source(reason) {
  if (reason.startsWith("CRS_")) return SOURCES[0];
  if (reason === "INVALID_HTTP" || (reason.startsWith("BODY_") && REASONS[reason])) return SOURCES[1];
  if (reason.startsWith("JW")) return SOURCES[2];
  if (reason.startsWith("FLOW_")) return SOURCES[5];
  if (reason.startsWith("TRAP_")) return SOURCES[6];
  if (reason.startsWith("AGENT_")) return SOURCES[7];
  if (["INSPECT_OVERLOAD", "INSPECT_TIMEOUT", "ENGINE_ERROR", "GEO_LOOKUP_ERROR", "NO_ROUTE", "DIVERT_FALLBACK_BLOCK"].includes(reason)) return SOURCES[3];
  return SOURCES[4];
}

// Analytics.

const GROUPS = {
  decision: "Decision",
  source: "Protection",
  ...Object.fromEntries(["reason", "rule", "route", "path", "host", "client", "method", "status", "user_agent", "country", "asn", "referer", "origin", "replica"].map((field) => [field, nameOf(field)])),
};
const SLOTS = 5;
const ACTED = { field: "decision", op: "is_not", values: ["allow"] };

const total = (list) => list.reduce((sum, s) => sum + s.total, 0);
const together = (list) => list[0].values.map((_, at) => list.reduce((sum, s) => sum + s.values[at], 0));

/** The series of an answer with names for people and colors. */
export function decisionSeries(data) {
  return Object.keys(DECISION_NAMES).flatMap((name) => data.decisions.filter((s) => s.name === name).map((s) => ({ ...s, label: DECISION_NAMES[name], color: name })));
}
function groupSeries(data, by) {
  if (by === "decision") return decisionSeries(data);
  let all = data.groups.map((s) => ({ ...s, label: s.name === null ? "Other" : valueName(by, s.name) }));
  if (by === "source") {
    const parts = Map.groupBy(all, (s) => (s.name === null ? "Other" : s.name === "" ? "No rule matched" : source(s.name)));
    all = [...parts].map(([name, list]) => ({ name, label: name, total: total(list), values: together(list) })).sort((a, b) => b.total - a.total);
  }
  const plain = (s) => s.name === null || s.name === "" || s.name === "No rule matched";
  const named = all.filter((s) => !plain(s)).slice(0, SLOTS);
  // The color belongs to the name, so a filter does not repaint the rest.
  for (const s of named) s.color = slotOf(by, s.name, named);
  const nothing = all.filter((s) => s.name !== null && plain(s)).map((s) => ({ ...s, label: s.label === "nothing" ? "Not set" : s.label, color: "other" }));
  const rest = all.filter((s) => !named.includes(s) && !(s.name !== null && plain(s)));
  if (rest.length) named.push({ name: null, label: "Other", color: "other", total: total(rest), values: together(rest) });
  return [...named, ...nothing];
}
const slots = new Map();
function slotOf(by, name, present) {
  const key = (other) => `${by} ${other}`;
  const taken = new Set(present.filter((s) => s.name !== name).map((s) => slots.get(key(s.name))));
  if (!slots.has(key(name)) || taken.has(slots.get(key(name)))) slots.set(key(name), Array.from({ length: SLOTS }, (_, at) => `s${at + 1}`).find((slot) => !taken.has(slot)));
  return slots.get(key(name));
}

const UNITS = [[86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]];
function stepName(step) {
  const [size, name] = UNITS.find(([seconds]) => step % seconds === 0);
  return step === size ? name : `${step / size} ${name}s`;
}
export function activity(data, series, { kind = "lines", extra, zoom } = {}) {
  if (!series.length) return empty("No requests in this period", "Send one through a proxy.");
  return chart({ name: `Requests per ${stepName(data.step)}`, first: data.first, step: data.step, series, kind, extra, zoom });
}

/** The main numbers of a period, each with its course. */
export function figures(data, id) {
  const series = decisionSeries(data);
  const length = (data.last - data.first) / data.step + 1;
  const of = (name) => series.find((s) => s.name === name) ?? { total: 0, values: new Array(length).fill(0) };
  const all = total(series);
  const one = (name, label) => tile({ id: `${id} ${name}`, label, value: of(name).total, note: percent(of(name).total, all), values: of(name).values, color: name });
  return el(
    "div",
    { class: "tiles five" },
    tile({ id: `${id} total`, label: "All requests", value: all, values: series.length ? together(series) : of("allow").values, color: "total" }),
    one("allow", "Allowed"),
    one("block", "Blocked"),
    one("shadow", "Would block"),
    tile({ label: "Inspection time", value: data.inspection_ms === null ? "No data" : `${numbers.format(Math.round(data.inspection_ms * 100) / 100)} ms`, note: data.inspection_ms === null ? null : "p99", color: "total" }),
  );
}

const chosen = { tab: "traffic", by: "decision", split: "source", more: false };

export async function statistics(_, link) {
  readAddress(link);
  let data;
  const line = el("span", {});
  const body = el("div", { class: "view" }, loading());
  const load = async (background) => {
    const attacks = chosen.tab === "attacks";
    const by = attacks ? chosen.split : chosen.by;
    const question = { ...period(), filters: filtersWith(...(attacks ? [ACTED] : [])), group: by === "source" ? "reason" : by };
    try {
      data = await ask(question, background);
    } catch (error) {
      // The numbers of an old question must not stand under a new one.
      if (error.status !== 401 && !background) body.replaceChildren(failure(error, () => load(false)));
      return;
    }
    remember(data.top);
    line.textContent = requestsLine(data);
    if (!background || !body.querySelector("details[open]")) draw();
  };
  const set = (key) => (value) => {
    chosen[key] = value;
    for (const one of tabs.querySelectorAll("[data-tab]")) {
      const on = one.dataset.tab === chosen.tab;
      one.setAttribute("aria-selected", String(on));
      one.tabIndex = on ? 0 : -1;
    }
    if (key === "more") draw();
    else bar.changed();
  };
  const tabs = tabBar("View", [{ key: "traffic", label: "Traffic" }, { key: "attacks", label: "Attacks" }], chosen.tab, set("tab"));
  const bar = questionBar("statistics", load, tabs);
  const draw = () => {
    // New nodes replace the old ones, so keyboard focus and places in lists go along.
    const focus = body.contains(document.activeElement) ? document.activeElement : null;
    const mark = focus && (focus.id || focus.getAttribute("aria-label") || focus.textContent);
    const places = [...body.querySelectorAll(".ranked ol")].map((list) => list.scrollTop);
    body.replaceChildren(...analytics(data, set, bar.changed));
    body.querySelectorAll(".ranked ol").forEach((list, at) => (list.scrollTop = places[at] ?? 0));
    if (mark) [...body.querySelectorAll("button, select")].find((one) => [one.id, one.getAttribute("aria-label"), one.textContent].includes(mark))?.focus({ preventScroll: true });
  };
  await load(false);
  every(bar.tick, 1, body);
  return [head("Analytics", line, info("Analytics", "Every request that the proxies counted, also the allowed ones.")), bar.bar, bar.pills, body];
}

/** How good the numbers are: a count, and the details behind an info icon. */
function basis(data) {
  const sampled = data.stored !== data.total;
  const notes = [];
  if (sampled) notes.push(`Estimated from a sample of ${numbers.format(data.stored)}. Rare values can be missing. `);
  if (data.oldest && data.oldest > data.from + data.step) notes.push("The oldest stored request is from ", when(data.oldest), ".");
  return el(
    "div",
    {},
    el("p", { class: "soft basis" }, sampled ? "About " : "", plural(data.total, "request"), notes.length ? info("these numbers", notes) : null),
    data.degraded ? notice("warn", "ClickHouse did not answer. These numbers come from the admin files and can be incomplete.") : null,
  );
}

function analytics(data, set, changed) {
  if (!data.stored) {
    const filtered = query.filters.length > 0;
    const clear = filtered ? el("button", { type: "button", onclick: () => ((query.filters = []), changed()) }, "Clear filters") : null;
    return [empty(filtered ? "Nothing matches the filters" : chosen.tab === "attacks" ? "No rule acted in this period" : "No requests in this period", data.oldest === null ? "Send one through a proxy." : filtered ? "Change the period or the filters." : "Try a longer period.", clear)];
  }
  const attacks = chosen.tab === "attacks";
  const axis = attacks ? "split" : "by";
  const by = chosen[axis];
  const headers = Object.keys(data.top).filter((name) => name.startsWith("header:"));
  const group = choice("by", "Group by", [...Object.entries(GROUPS), ...headers.map((name) => [name, nameOf(name)])], by, set(axis));
  const zoom = (from, to) => {
    Object.assign(query, { last: null, from, to: Math.min(to, data.to) });
    changed();
  };
  const buttons = (field) => (value) => picks(field, value, changed);
  const extra = by === "source" ? undefined : (s) => (s.name === null ? null : picks(by, s.name, changed));
  const series = groupSeries(data, by);
  const tools = el("div", { class: "row tight" }, group, info("the chart", "Mark a part of the chart with the pointer to look at that time only."));
  const parts = [];
  if (attacks) parts.push(panel("Requests that a rule acted on", { tools, ink: true }, activity(data, series, { kind: "bars", extra, zoom })));
  else parts.push(figures(data, "analytics"), panel("Requests over time", { tools, ink: true }, activity(data, series, { extra, zoom })));
  if (by !== "decision") parts.push(panel("Decisions", {}, split("Requests by decision", decisionSeries(data), (s) => picks("decision", s.name, changed))));
  const list = (field, meaning) => ranked(`${nameOf(field)}`, (data.top[field] ?? []).slice(0, 15).map(([value, amount]) => [value, amount, meaning?.(value), valueName(field, value)]), buttons(field), data.total);
  const first = [list("path"), list("client"), list("host"), attacks ? list("rule", ruleMeaning) : list("user_agent"), list("route"), list("reason", explain)];
  const more = [list("status"), list("method"), attacks ? list("user_agent") : list("rule", ruleMeaning), list("country"), list("asn"), list("referer"), list("origin"), list("protocol"), list("replica"), ...headers.map((name) => list(name))];
  parts.push(
    el("div", { class: "title row" }, el("h2", {}, "Most frequent values"), el("a", { href: `#/events?${address()}` }, "Show requests")),
    el("section", { class: "panel grid" }, first, chosen.more ? more : []),
    el("button", { type: "button", class: "more-button", onclick: () => set("more")(!chosen.more) }, chosen.more ? "Fewer lists" : "More lists"),
    basis(data),
  );
  return parts;
}

// Events.

/** Opens the events with one filter, or with none. */
export function openEvents(field, value) {
  Object.assign(query, { last: 86400, from: null, to: null, filters: field ? [{ field, op: "is", values: [value] }] : [ACTED] });
  location.hash = `#/events?${address()}`;
}

const key = (e) => `${e.replica} ${e.timestamp} ${e.request_id}`;

// The most days that the history can keep, see history-days. The admin server
// cuts a longer period down to the days that it keeps.
const WHOLE = 366 * 86400;

/**
 * What to say when no request has the trace ID. Somebody who pastes an ID of
 * yesterday into the period of one hour gets one button for the whole history.
 */
function noTrace(data, changed) {
  const id = query.filters.filter((f) => f.field === "trace").flatMap((f) => f.values).length > 1 ? "one of these trace IDs" : "this trace ID";
  const older = query.to || (data.oldest !== null && data.oldest < data.from);
  if ((query.last ?? 0) < WHOLE && older) {
    const all = el("button", { type: "button", onclick: () => (Object.assign(query, { last: WHOLE, from: null, to: null }), changed()) }, "Search all history");
    return empty(`No request with ${id} in this period`, ["It can be from another time. ", all]);
  }
  const text = ["It can be older than the history, or outside the stored sample.", info("trace IDs", "Of a busy hour and of older hours only a sample is kept. A proxy from before trace IDs gave none.")];
  if (data.oldest !== null) text.push(" Oldest stored request: ", when(data.oldest), ".");
  if (query.filters.length > 1) text.push(" Another filter can also leave it out.");
  return empty(`No stored request has ${id}`, text);
}
const PAGE = 100;

const matches = (e, text) => {
  const needle = text.toLowerCase();
  return [e.method, e.host, e.path, e.client, e.decision, e.route, e.status, e.request_id, ...reasonsOf(e)].some((one) => one !== null && one !== undefined && String(one).toLowerCase().includes(needle));
};
const BY = { time: (e) => e.timestamp, decision: (e) => e.decision, method: (e) => e.method, host: (e) => e.host, path: (e) => e.path, status: (e) => e.status ?? 0, client: (e) => e.client };

export async function events(_, link) {
  readAddress(link);
  let data;
  const line = el("span", {});
  let rows = PAGE;
  let shell = null;
  const open = new Set();
  const sums = el("div", { class: "chips" });
  const body = el("div", {}, loading());
  const own = () => {
    const parts = new URLSearchParams();
    if (list.state.q) parts.set("q", list.state.q);
    if (list.state.sort) parts.set("sort", list.state.sort);
    if (list.state.dir === "desc") parts.set("dir", "desc");
    return parts.size ? `&${parts}` : "";
  };
  const list = listControls({
    path: "events", question: link, label: "requests", sorts: Object.keys(BY), placeholder: "Search these requests",
    change: () => (history.replaceState(null, "", `#/events?${address()}${own()}`), fill()),
  });
  const load = async (background) => {
    if (!background) rows = PAGE;
    return fetchRows(background);
  };
  const fetchRows = async (background) => {
    try {
      data = await ask({ ...period(), filters: filtersWith(), rows }, background);
    } catch (error) {
      if (error.status !== 401 && !background) body.replaceChildren(failure(error, () => load(false)));
      return;
    }
    remember(data.top);
    line.textContent = requestsLine(data);
    if (!background || !String(getSelection())) draw();
  };
  const bar = questionBar("events", load);
  bar.keep(own);
  const results = el("div");
  const older = el("div");
  const basisAt = el("div");
  const fill = () => {
    if (!data?.stored) return;
    const shown = data.rows.filter((e) => !list.state.q || matches(e, list.state.q));
    list.count(shown.length, data.rows.length);
    const rowsOf = list.state.sort && BY[list.state.sort] ? list.sorted(shown, (e, by) => BY[by](e)) : shown;
    results.replaceChildren(shown.length ? eventTable(rowsOf, open, bar.changed, list) : list.none(data.rows.length, empty("No requests", "Nothing was stored for this period.")));
  };
  const draw = () => {
    const only = query.filters.find((f) => f.field === "decision" && f.op === "is" && f.values.length === 1)?.values[0];
    const without = () => (query.filters = query.filters.filter((f) => !(f.field === "decision" && f.op === "is")));
    sums.replaceChildren(
      el("button", { type: "button", class: "chip total", "aria-pressed": String(!only), onclick: () => (without(), bar.changed()) }, "All", only ? null : el("b", {}, compact(data.total))),
      ...decisionSeries(data).map((s) => el("button", { type: "button", class: "chip", "data-decision": s.name, "aria-pressed": String(only === s.name), onclick: () => (without(), query.filters.push({ field: "decision", op: "is", values: [s.name] }), bar.changed()) }, s.label, el("b", {}, compact(s.total)))),
    );
    if (!data.stored) {
      const filtered = query.filters.length > 0;
      if (query.filters.some((f) => f.field === "trace")) {
        // A refresh draws again, and the button keeps the keyboard focus.
        const focus = body.contains(document.activeElement);
        body.replaceChildren(noTrace(data, bar.changed));
        if (focus) body.querySelector("button")?.focus({ preventScroll: true });
        return;
      }
      const clear = filtered ? el("button", { type: "button", onclick: () => ((query.filters = []), bar.changed()) }, "Clear filters") : null;
      body.replaceChildren(empty(filtered ? "No event matches the filters" : "No events in this period", filtered ? "Change the period or the filters." : "Send a request through a proxy.", clear));
      return;
    }
    if (!shell) shell = panel("Requests", {}, list.bar, results);
    if (body.firstChild !== shell) body.replaceChildren(shell, older, basisAt);
    const more = data.rows.length < data.stored && rows < 1000;
    older.replaceChildren(more ? el("button", { type: "button", class: "more-button", onclick: () => ((rows = Math.min(1000, rows * 3)), fetchRows(false)) }, "Load older") : "");
    basisAt.replaceChildren(basis(data));
    fill();
  };
  await load(false);
  every(bar.tick, 1, body);
  return [head("Events", line, info("Events", "Single requests with the reason why they were blocked or allowed. Arkgate does not record queries, bodies, cookies or tokens.")), bar.bar, bar.pills, sums, body];
}

/**
 * Rows that open. `open` keeps the keys of those that are. With `changed`
 * each value has buttons that filter. With `sort` (from `listControls`) the
 * heads order the rows.
 */
export function eventTable(list, open, changed, sort = null) {
  const cell = (field, value, node) => (changed && value !== null && value !== undefined ? el("span", { class: "pickable" }, node, picks(field, String(value), changed)) : node);
  const rows = list.flatMap((e) => {
    const id = key(e);
    const object = `${e.method ?? ""} ${(e.path ?? "request").slice(0, 60)}`.trim();
    const button = el("button", { type: "button", class: "toggle", "aria-label": `Open details of ${object}`, title: "Details", "aria-expanded": "false" }, icon("chevron"));
    const why = reasonsOf(e);
    const line = el("tr", { class: "event-row", "data-decision": e.decision }, [
      button,
      moment(e.timestamp),
      el("span", { class: "verdict" }, cell("decision", e.decision, decision(e.decision)), why.length ? el("small", { class: "mono" }, why.join(", ")) : null),
      cell("method", e.method, el("span", { class: "method" }, e.method || "None")),
      cell("host", e.host, el("span", { class: "mono clip" }, e.host ?? "Not recorded")),
      cell("path", e.path, el("span", { class: "mono clip path" }, e.path ?? "Not recorded")),
      cell("status", e.status || null, e.status ? String(e.status) : "None"),
      cell("client", e.client, el("span", {}, mono(e.client ?? "Unknown"), scoreBadge(e))),
    ].map((one) => el("td", {}, one)));
    let more = null;
    const turn = (on) => {
      button.setAttribute("aria-expanded", String(on));
      button.setAttribute("aria-label", `${on ? "Close" : "Open"} details of ${object}`);
      more?.remove();
      more = on ? el("tr", { class: "more" }, el("td", { colspan: 8 }, details(e, cell))) : null;
      if (more) line.after(more);
      on ? open.add(id) : open.delete(id);
    };
    line.addEventListener("click", () => {
      // Somebody who selects text does not want the row to open.
      if (!String(getSelection())) turn(!more);
    });
    if (open.has(id)) queueMicrotask(() => turn(true));
    return line;
  });
  const columns = [
    { label: "Details", sr: true },
    { key: "time", label: "Time" },
    { key: "decision", label: "Decision" },
    { key: "method", label: "Method" },
    { key: "host", label: "Host" },
    { key: "path", label: "Path" },
    { key: "status", label: "Status" },
    { key: "client", label: "Client" },
  ];
  return table(columns, rows, "Events", sort);
}

/** What happened to the request, in a few words. */
function story(e) {
  const status = e.status ? `, status ${e.status}` : "";
  // Without a route no rule of the policy ran: a check of the proxy stopped the request, or no route matches it.
  if (!e.route && e.decision === "block") return reasonsOf(e).includes("NO_ROUTE") ? `Blocked, no route matches${status}` : `Blocked before a route was chosen${status}`;
  const route = e.route ? `route ${e.route}` : "no route";
  if (e.decision === "block" && reasonsOf(e).some((reason) => reason.startsWith("CRS_RESPONSE_"))) return `Answer blocked on ${route}${status}`;
  if (e.decision === "block") return `Blocked on ${route}${status}`;
  if (e.decision === "shadow") return `Passed, would block on ${route}${status}`;
  if (e.decision === "respond") return `Answered by a rule on ${route}${status}`;
  if (e.decision === "divert") return `Sent to the decoy on ${route}${status}`;
  return `Passed on ${route}${status}`;
}

/**
 * Why a request passed although rules matched it. A rule of the Core Rule
 * Set stops nothing by itself: it adds points, and the request is stopped
 * when the points reach the limit of the route.
 */
function passedWhy(e) {
  if (!e.matched?.length) return "No rule matched";
  const crs = e.matched.some((name) => /^crs-\d+$/.test(name));
  if (crs && e.score !== null && e.score !== undefined) return `Passed: the rules that matched add up to ${plural(e.score, "point")}, under the limit of this route. A Core Rule Set rule adds points and stops a request only when the total reaches the limit.`;
  return "Passed: the rules that matched record or count, and none of them stops a request.";
}

const BEHAVIOR_SCORES = { auth: "Authentication", bot: "Automation", recon: "Reconnaissance" };
const asText = (value, limit = 256) => (typeof value === "string" ? value.slice(0, limit) : "");
const asNumber = (value) => (typeof value === "number" && Number.isFinite(value) ? value : null);

/** The behavior analysis record of an event, when it has one.
 *
 * Every name and number is written as text: nothing from the record becomes
 * markup or an attribute. Unknown fields are ignored and lists are capped so
 * a stored record cannot grow the page without bound.
 */
function behaviorDetails(e, cell) {
  const b = e.behavior;
  if (!b || typeof b !== "object" || Array.isArray(b)) return null;
  // The record is of one kind of client, and `also` has the other kinds of the same request: at most two.
  const others = (Array.isArray(b.also) ? b.also : []).filter((one) => one && typeof one === "object" && !Array.isArray(one)).slice(0, 2);
  return el(
    "div",
    { class: "behavior" },
    el("h3", {}, "Behavior analysis"),
    facts([["Mode", b.mode === "shadow" ? "Shadow" : asText(b.mode, 64) || "Recorded"], ...[b, ...others].flatMap((part) => behaviorPart(part, cell))]),
  );
}

const BEHAVIOR_ENTITIES = { ip: "Client address (IPv6 by /64)", network: "Network of the address (/24, IPv6 by /48)", subject: "Signed-in subject of the token" };

// What a signal of the behavior layer counted, in plain words, by its id.
const SIGNAL_MEANS = {
  "auth-failure-burst": "Failed sign-ins in a burst",
  "credential-stuffing": "Failed sign-ins for many accounts",
  enumeration: "Many paths that do not exist",
  "sequential-id": "Object IDs in steps of one",
  "object-probing": "Many objects that were refused or missing",
  "object-spread": "Many different objects",
  "identity-change": "One account from many networks",
  "unusual-order": "Requests out of the usual order of the routes",
  "route-sweep": "Requests on most of the routes of the application",
  "input-probing": "Input that the application refused, on several routes",
  "access-probing": "Many paths that the application forbade",
  "parameter-probing": "Many different names of query parameters",
};

/** What the layer says about one kind of client of a request: who it is, its stage, its scores and the signals that fired for it. */
function behaviorPart(b, cell) {
  const scoreNames = Object.entries(b.scores && typeof b.scores === "object" && !Array.isArray(b.scores) ? b.scores : {})
    .filter(([name, value]) => typeof name === "string" && asNumber(value) !== null)
    .slice(0, 16)
    .map(([name, value]) => `${BEHAVIOR_SCORES[name] ?? asText(name, 64)}: ${value}`);
  const stage = b.stage && typeof b.stage === "object" && !Array.isArray(b.stage) ? b.stage : null;
  const signals = (Array.isArray(b.signals) ? b.signals : [])
    .filter((one) => one && typeof one === "object" && !Array.isArray(one))
    .slice(0, 8)
    .map((s) => {
      const parts = [asText(s.id, 64) || "Unknown signal"];
      const contribution = asNumber(s.contribution);
      const confidence = asNumber(s.confidence);
      const window = asNumber(s.window_s);
      const samples = s.evidence && typeof s.evidence === "object" && !Array.isArray(s.evidence) ? asNumber(s.evidence.samples) : null;
      if (contribution !== null) parts.push(`+${contribution}`);
      if (confidence !== null) parts.push(`${confidence}% confidence`);
      if (window !== null) parts.push(`window ${window} s`);
      if (samples !== null) parts.push(`${samples} samples`);
      return [Object.hasOwn(SIGNAL_MEANS, s.id) ? SIGNAL_MEANS[s.id] : "", parts.join(", ")];
    });
  const none = (text) => el("span", { class: "soft" }, text);
  let stageValue = none("No stage");
  if (stage) {
    const score = asText(stage.score, 64);
    const level = asNumber(stage.level);
    const action = asText(stage.action, 64) || "detect";
    const reason = asText(stage.reason, 128);
    const label = `${BEHAVIOR_SCORES[score] ?? (score || "Score")} level ${level ?? "?"}, ${action}`;
    stageValue = reason ? el("span", {}, `${label} `, cell("reason", reason, mono(reason))) : label;
  }
  return [
    ["Entity", Object.hasOwn(BEHAVIOR_ENTITIES, b.entity) ? BEHAVIOR_ENTITIES[b.entity] : asText(b.entity, 64) || "Recorded"],
    ["Stage", stageValue],
    ["Scores", scoreNames.length ? scoreNames.join(", ") : none("None yet")],
    ["Signals", signals.length ? el("ul", { class: "meanings" }, signals.map(([means, line]) => el("li", {}, means ? el("span", {}, means) : null, mono(line)))) : none("None")],
  ];
}

function details(e, cell) {
  const reasons = [...new Set([...(e.reasons ?? []), ...(e.shadow_reasons ?? [])])];
  const none = (text) => el("span", { class: "soft" }, text);
  // A reason that is the one of a stage of the combined score is no rule: the score of the address, of its network or of its subject said it.
  const scored = e.scoring && typeof e.scoring === "object" ? e.scoring : {};
  const stages = new Set([scored, scored.network, scored.subject].map((part) => (part && typeof part === "object" ? asText(part.reason, 128) : "")).filter(Boolean));
  const staged = scored.enforced === true ? "Combined score. A stage of the score holds this client, so the request was stopped before the rules ran. Client score says whose stage it is." : "Combined score. A score is in this stage after this request, which itself went on. Client score says whose score it is.";
  const why = el("ul", { class: "meanings" }, reasons.map((name) => el("li", {}, cell("reason", name, mono(name)), el("span", {}, stages.has(name) ? staged : `${source(name)}. ${explain(name)}`))));
  const rules = el("ul", { class: "meanings" }, (e.matched ?? []).map((name) => el("li", {}, cell("rule", name, mono(name)), el("span", {}, ruleMeaning(name)))));
  const client = e.client === e.peer || !e.peer ? (e.client ?? "Unknown") : `${e.client} via ${e.peer}`;
  const ms = (us) => `${numbers.format((us ?? 0) / 1000)} ms`;
  const hasScore = e.score !== null && e.score !== undefined;
  return el(
    "div",
    { class: "event" },
    el("p", { class: "story" }, story(e)),
    behaviorDetails(e, cell),
    scoringDetails(e, cell),
    agentDetails(e, cell),
    givenDetails(e, cell),
    shapeDetails(e, cell),
    promptDetails(e, cell),
    judgmentDetails(e),
    el("div", {}, el("h3", {}, "Decision"), facts([
      ["Why", reasons.length ? why : none(passedWhy(e))],
      ["Rules matched", e.matched?.length ? rules : none(e.route ? "None" : "None, no rule ran")],
      ["CRS score", hasScore ? el("div", { class: "row tight" }, String(e.score), info("the CRS score", "Each rule adds points by severity. The policy sets the limit.")) : none("Not run")],
      ["Route", e.route ? cell("route", e.route, e.route) : none("None")],
      ["Policy", mono(e.policy)],
      ["Duration", `${ms(e.total_us)}, inspection ${ms(e.engine_us)}${Number.isInteger(e.held_ms) ? `, answer held ${e.held_ms} ms` : ""}`],
    ])),
    el("div", {}, el("h3", {}, "Request"), facts([
      ["Method", cell("method", e.method, e.method)],
      ["Host", e.host ? cell("host", e.host, mono(e.host)) : none("Not recorded")],
      ["Path", e.path ? cell("path", e.path, mono(e.path)) : none("Not recorded")],
      ["Protocol", cell("protocol", e.protocol, e.protocol)],
      ["User agent", e.user_agent ? cell("user_agent", e.user_agent, mono(e.user_agent)) : none("None")],
      ["Referer", e.referer ? cell("referer", e.referer, mono(e.referer)) : null],
      ["Origin", e.origin ? cell("origin", e.origin, mono(e.origin)) : null],
      ...Object.entries(e.headers ?? {}).map(([name, value]) => [`Header ${name}`, cell(`header:${name}`, value, mono(value))]),
      ["Client", cell("client", e.client, mono(client))],
      ["Country", e.country ? cell("country", e.country, e.country) : none("Not known")],
      ["Network", e.asn ? cell("asn", e.asn, `AS${e.asn}`) : none("Not known")],
      ["Address lists", e.lists?.length ? el("span", { class: "row tight" }, e.lists.map((name) => cell("list", name, mono(name)))) : null],
      ["Client header", e.identity_discarded ? "Not trusted, not used" : null],
      ["Ingress", e.ingress],
      ["Proxy", cell("replica", e.replica, e.replica)],
      ["Trace ID", e.trace ? mono(e.trace) : none("Not recorded")],
      ["In the log", mono(`request_id ${e.request_id}`)],
      ["Stands for", e.weight > 1.5 ? `About ${plural(Math.round(e.weight), "request")} (sample)` : null],
    ])),
    el("div", { class: "row" },
      e.client ? iconButton("profile", `Events of client ${e.client}`, () => openEvents("client", e.client)) : null,
      e.path ? iconButton("link", `Events on path ${e.path.slice(0, 60)}`, () => openEvents("path", e.path)) : null),
  );
}
