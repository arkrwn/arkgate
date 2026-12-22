// Analytics and events: what the proxies saw and what they did about it.
import { el, every, problem } from "/app.js";
import { chart, ranked, split, tile } from "/charts.js";
import { choice, compact, empty, facts, head, icon, moment, mono, numbers, panel, percent, plural, segments, state, table, when } from "/parts.js";
import { DECISION_NAMES, address, ask, filtersWith, nameOf, period, picks, query, questionBar, readAddress, remember, valueName } from "/query.js";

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
};
const explain = (reason) => REASONS[reason] ?? (reason.startsWith("BHV_") ? "A behavior stage of this policy was reached. While behavior analysis is in shadow mode it only records and changes no answer." : "A rule or limit of your policy. The name comes from the policy text.");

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
const SOURCES = ["Core Rule Set", "HTTP and body checks", "Access token checks", "Limits of the inspection", "Your rules and rate limits"];
function source(reason) {
  if (reason.startsWith("CRS_")) return SOURCES[0];
  if (reason === "INVALID_HTTP" || (reason.startsWith("BODY_") && REASONS[reason])) return SOURCES[1];
  if (reason.startsWith("JW")) return SOURCES[2];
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
  if (!series.length) return empty("No requests in this period.", "Send a request through a proxy. It is counted here within a few seconds.");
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
    { class: "tiles" },
    tile({ id: `${id} total`, label: "All requests", value: all, values: series.length ? together(series) : of("allow").values, color: "total" }),
    one("allow", "Allowed"),
    one("block", "Blocked"),
    one("shadow", "Would block"),
    tile({ label: "Inspection time", value: data.inspection_ms === null ? "No data" : `${numbers.format(Math.round(data.inspection_ms * 100) / 100)} ms`, note: data.inspection_ms === null ? null : "or less for 99% of requests", color: "total" }),
  );
}

const chosen = { tab: "traffic", by: "decision", split: "source", more: false };

export async function statistics(_, link) {
  readAddress(link);
  let data;
  const body = el("div", { class: "view" });
  const load = async (background) => {
    const attacks = chosen.tab === "attacks";
    const by = attacks ? chosen.split : chosen.by;
    const question = { ...period(), filters: filtersWith(...(attacks ? [ACTED] : [])), group: by === "source" ? "reason" : by };
    try {
      data = await ask(question, background);
    } catch (error) {
      // The numbers of an old question must not stand under a new one.
      if (error.status !== 401 && !background) body.replaceChildren(problem(error));
      return;
    }
    remember(data.top);
    if (!background || !body.querySelector("details[open]")) draw();
  };
  const set = (key) => (value) => {
    chosen[key] = value;
    tabs.querySelectorAll("button").forEach((one) => one.setAttribute("aria-pressed", String(one.textContent.toLowerCase() === chosen.tab)));
    if (key === "more") draw();
    else bar.changed();
  };
  const tabs = segments("View", [["traffic", "Traffic"], ["attacks", "Attacks"]], chosen.tab, set("tab"));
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
  return [head("Analytics", "Every request that the proxies counted, also the allowed ones."), bar.bar, bar.pills, body];
}

/** How good the numbers are, in one sentence. */
function basis(data) {
  const parts = [data.stored === data.total ? `${plural(data.total, "request")}, each one stored.` : `About ${plural(data.total, "request")}, estimated from a sample of ${numbers.format(data.stored)}. Rare values can be missing.`];
  if (data.oldest && data.oldest > data.from + data.step) parts.push(" The oldest stored request is from ", when(data.oldest), ".");
  if (data.degraded) parts.push(" ClickHouse did not answer, so these numbers come from the files of the admin role and can be incomplete.");
  return el("p", { class: "soft basis" }, parts);
}

function analytics(data, set, changed) {
  if (!data.stored) {
    const text = data.oldest === null ? "Send a request through a proxy. It is counted here within a few seconds." : query.filters.length ? "Choose another period or remove a filter." : chosen.tab === "attacks" ? "Requests that a rule blocks, or would block in shadow mode, are counted here." : "Choose a longer period.";
    return [empty(query.filters.length ? "No request matches the filters." : chosen.tab === "attacks" ? "No rule acted in this period." : "No requests in this period.", text)];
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
  const note = "Mark a part of the chart with the pointer to look at that time only.";
  const parts = [];
  if (attacks) parts.push(panel("Requests that a rule acted on", { tools: group, note }, activity(data, series, { kind: "bars", extra, zoom })));
  else parts.push(figures(data, "analytics"), panel("Requests over time", { tools: group, note }, activity(data, series, { extra, zoom })));
  if (by !== "decision") parts.push(panel("What happened to them", {}, split("Requests by decision", decisionSeries(data), (s) => picks("decision", s.name, changed))));
  const list = (field, meaning) => ranked(`${nameOf(field)}`, (data.top[field] ?? []).slice(0, 15).map(([value, amount]) => [value, amount, meaning?.(value), valueName(field, value)]), buttons(field));
  const first = [list("path"), list("client"), list("host"), attacks ? list("rule", ruleMeaning) : list("user_agent"), list("route"), list("reason", explain)];
  const more = [list("status"), list("method"), attacks ? list("user_agent") : list("rule", ruleMeaning), list("country"), list("asn"), list("referer"), list("origin"), list("protocol"), list("replica"), ...headers.map((name) => list(name))];
  parts.push(
    el("div", { class: "title row" }, el("h2", {}, "Most frequent values"), el("a", { href: `#/events?${address()}` }, "Show these requests")),
    el("section", { class: "panel grid" }, first, chosen.more ? more : []),
    el("button", { type: "button", class: "more-button", onclick: () => set("more")(!chosen.more) }, chosen.more ? "Show fewer lists" : "Show more lists"),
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

// The most days that the history can keep, see history-days. The admin role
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
    const all = el("button", { type: "button", onclick: () => (Object.assign(query, { last: WHOLE, from: null, to: null }), changed()) }, "Search the whole history");
    return empty(`No request with ${id} in this period.`, ["The request can be from another time. ", all]);
  }
  const text = ["The request can be older than the history keeps. Of a busy hour and of older hours only a sample is kept. A proxy from before trace IDs gave none."];
  if (data.oldest !== null) text.push(" The oldest stored request is from ", when(data.oldest), ".");
  if (query.filters.length > 1) text.push(" Another filter can also leave it out.");
  return empty(`No stored request has ${id}.`, text);
}
const PAGE = 100;

export async function events(_, link) {
  readAddress(link);
  let data;
  let rows = PAGE;
  const open = new Set();
  const sums = el("div", { class: "chips" });
  const body = el("div");
  const load = async (background) => {
    if (!background) rows = PAGE;
    return fetchRows(background);
  };
  const fetchRows = async (background) => {
    try {
      data = await ask({ ...period(), filters: filtersWith(), rows }, background);
    } catch (error) {
      if (error.status !== 401 && !background) body.replaceChildren(problem(error));
      return;
    }
    remember(data.top);
    if (!background || !String(getSelection())) draw();
  };
  const bar = questionBar("events", load);
  const draw = () => {
    const only = query.filters.find((f) => f.field === "decision" && f.op === "is" && f.values.length === 1)?.values[0];
    const without = () => (query.filters = query.filters.filter((f) => !(f.field === "decision" && f.op === "is")));
    sums.replaceChildren(
      el("button", { type: "button", class: "chip total", "aria-pressed": String(!only), onclick: () => (without(), bar.changed()) }, "All", only ? null : el("b", {}, compact(data.total))),
      ...decisionSeries(data).map((s) => el("button", { type: "button", class: `chip ${s.name}`, "aria-pressed": String(only === s.name), onclick: () => (without(), query.filters.push({ field: "decision", op: "is", values: [s.name] }), bar.changed()) }, s.label, el("b", {}, compact(s.total)))),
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
      body.replaceChildren(empty(filtered ? "No event matches the filters." : "No events in this period.", filtered ? "Choose another period or remove a filter." : "Send a request through a proxy. It appears here within a few seconds, whether it is allowed or blocked."));
      return;
    }
    const more = data.rows.length < data.stored && rows < 1000;
    const title = data.rows.length < data.stored ? `The latest ${numbers.format(data.rows.length)} requests` : plural(data.rows.length, "request");
    body.replaceChildren(
      panel(title, {}, eventTable(data.rows, open, bar.changed)),
      more ? el("button", { type: "button", class: "more-button", onclick: () => ((rows = Math.min(1000, rows * 3)), fetchRows(false)) }, "Show older requests") : "",
      basis(data),
    );
  };
  await load(false);
  every(bar.tick, 1, body);
  return [head("Events", "Single requests with the reason why they were blocked or allowed. Arkgate does not record queries, bodies, cookies or tokens."), bar.bar, bar.pills, sums, body];
}

/**
 * Rows that open. `open` keeps the keys of those that are. With `changed`
 * each value has buttons that filter.
 */
export function eventTable(list, open, changed) {
  const cell = (field, value, node) => (changed && value !== null && value !== undefined ? el("span", { class: "pickable" }, node, picks(field, String(value), changed)) : node);
  const rows = list.flatMap((e) => {
    const id = key(e);
    const button = el("button", { type: "button", class: "toggle", "aria-label": "Details", "aria-expanded": "false" }, icon("chevron"));
    const why = reasonsOf(e);
    const line = el("tr", { class: `event-row ${e.decision}` }, [
      button,
      moment(e.timestamp),
      el("span", { class: "verdict" }, cell("decision", e.decision, decision(e.decision)), why.length ? el("small", { class: "mono" }, why.join(", ")) : null),
      cell("method", e.method, el("span", { class: "method" }, e.method || "None")),
      cell("host", e.host, el("span", { class: "mono clip" }, e.host ?? "Not recorded")),
      cell("path", e.path, el("span", { class: "mono clip path" }, e.path ?? "Not recorded")),
      cell("status", e.status || null, e.status ? String(e.status) : "None"),
      cell("client", e.client, mono(e.client ?? "Unknown")),
    ].map((one) => el("td", {}, one)));
    let more = null;
    const turn = (on) => {
      button.setAttribute("aria-expanded", String(on));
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
  return table(["", "Time", "Decision", "Method", "Host", "Path", "Status", "Client"], rows, "Events");
}

/** One sentence on what happened to the request. */
function story(e) {
  const route = e.route ? `on route ${e.route}` : "without a matching route";
  const status = e.status ? ` with status ${e.status}` : "";
  if (e.decision === "block" && reasonsOf(e).some((reason) => reason.startsWith("CRS_RESPONSE_"))) return `The application answered ${route}, and that answer was blocked. The client got another one${status}.`;
  if (e.decision === "block") return `Blocked ${route}. The client got an answer${status} and the application did not see the request.`;
  if (e.decision === "shadow") return `Passed to the application ${route}, answered${status}. An enforcing rule would have blocked it.`;
  if (e.decision === "respond") return `Answered by a rule ${route}${status}. The application did not see the request.`;
  if (e.decision === "divert") return `Sent to the decoy ${route}, answered${status}. The application did not see the request.`;
  return `Inspected and passed to the application ${route}, answered${status}. ${e.matched?.length ? "Single rules matched, but not enough to block it." : "No rule matched."}`;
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
      return parts.join(", ");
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
  return el(
    "div",
    { class: "behavior" },
    el("h3", {}, "Behavior analysis"),
    facts([
      ["Mode", b.mode === "shadow" ? "Shadow only: it records what a later stage would do and changes no answer." : asText(b.mode, 64) || "Recorded"],
      ["Entity", b.entity === "ip" ? "Client address, with IPv6 counted by /64" : asText(b.entity, 64) || "Recorded"],
      ["Stage", stageValue],
      ["Scores", scoreNames.length ? scoreNames.join(", ") : none("No score yet")],
      ["Signals fired", signals.length ? el("ul", { class: "meanings" }, signals.map((line) => el("li", {}, mono(line)))) : none("No signal fired at this request")],
    ]),
  );
}

function details(e, cell) {
  const reasons = [...new Set([...(e.reasons ?? []), ...(e.shadow_reasons ?? [])])];
  const list = (field, names, meaning) => el("ul", { class: "meanings" }, names.map((name) => el("li", {}, cell(field, name, mono(name)), el("span", {}, meaning(name)))));
  const none = (text) => el("span", { class: "soft" }, text);
  const client = e.client === e.peer || !e.peer ? (e.client ?? "Unknown") : `${e.client}, connected through ${e.peer}`;
  const ms = (us) => `${numbers.format((us ?? 0) / 1000)} ms`;
  return el(
    "div",
    { class: "event" },
    el("p", { class: "story" }, story(e)),
    behaviorDetails(e, cell),
    el("div", {}, el("h3", {}, "Decision"), facts([
      ["Why", reasons.length ? list("reason", reasons, explain) : none("No rule acted")],
      ["Rules that matched", e.matched?.length ? list("rule", e.matched, ruleMeaning) : none("None")],
      ["CRS score", e.score === null || e.score === undefined ? none("The Core Rule Set did not run") : `${e.score}. Each rule adds points by severity, and the policy sets the limit.`],
      ["Route", e.route ? cell("route", e.route, e.route) : none("None")],
      ["Policy", mono(e.policy)],
      ["Duration", `${ms(e.total_us)} in total, of that ${ms(e.engine_us)} of inspection`],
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
      ["Country", e.country ? cell("country", e.country, e.country) : none("Needs a country database")],
      ["Network", e.asn ? cell("asn", e.asn, `AS${e.asn}`) : none("Needs an ASN database")],
      ["Client header", e.identity_discarded ? "Not used, because it could not be trusted" : null],
      ["Ingress", e.ingress],
      ["Proxy", cell("replica", e.replica, e.replica)],
      ["Trace ID", e.trace ? mono(e.trace) : none("Not recorded")],
      ["In the log", mono(`request_id ${e.request_id}`)],
      ["Stands for", e.weight > 1.5 ? `About ${plural(Math.round(e.weight), "request")} like this one, because only a sample is stored` : null],
    ])),
    el("div", { class: "row" },
      el("button", { type: "button", onclick: () => openEvents("client", e.client) }, "Events of this client"),
      e.path ? el("button", { type: "button", onclick: () => openEvents("path", e.path) }, "Events on this path") : null),
  );
}
