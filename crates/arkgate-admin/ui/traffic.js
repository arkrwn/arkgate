// Analytics and events: what the proxies saw and what they did about it.
import { api, el, every, go, say } from "/app.js";
import { chart, ranked, split, tile } from "/charts.js";
import { choice, compact, empty, facts, head, icon, moment, mono, numbers, panel, percent, plural, segments, state, table } from "/parts.js";

const DECISIONS = {
  allow: ["allow", "Allowed"],
  block: ["bad", "Blocked"],
  shadow: ["shadow", "Would block"],
  respond: ["warn", "Answered by a rule"],
  divert: ["decoy", "Sent to the decoy"],
};
const DECISION_CHOICES = [["", "All decisions"], ...Object.entries(DECISIONS).map(([value, [, label]]) => [value, label])];
const decision = (name) => state(...(DECISIONS[name] ?? ["", name]));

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
const explain = (reason) => REASONS[reason] ?? "A rule or limit of your policy. The name comes from the policy text.";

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

// Counted requests: an hour in minutes or a day in quarters of an hour.

const decisionsOf = (g) => ({ name: g.decision, label: DECISIONS[g.decision]?.[1] ?? g.decision, color: g.decision });
const GROUPS = {
  decision: ["Decision", decisionsOf],
  route: ["Route", (g) => ({ name: g.route || "No route" })],
  source: ["Protection", (g) => (g.reason === "NONE" ? { name: "No rule matched", color: "other" } : { name: source(g.reason) })],
  reason: ["Reason", (g) => (g.reason === "NONE" ? { name: "No rule matched", color: "other" } : { name: g.reason })],
};
const SLOTS = 5;

/** The groups of `data` as series over time, the largest first. */
function seriesOf(data, by, fits = () => true) {
  const length = (data.last - data.first) / data.step + 1;
  const found = new Map();
  for (const { start, groups } of data.steps) {
    for (const g of groups.filter(fits)) {
      const { name, label = name, color } = GROUPS[by][1](g);
      const series = found.get(name) ?? { name, label, color, values: new Array(length).fill(0), total: 0 };
      series.values[(start - data.first) / data.step] += g.count;
      series.total += g.count;
      found.set(name, series);
    }
  }
  if (by === "decision") return Object.keys(DECISIONS).map((name) => found.get(name)).filter(Boolean);
  const sorted = [...found.values()].sort((a, b) => b.total - a.total);
  const named = sorted.filter((s) => !s.color).slice(0, SLOTS);
  // The color belongs to the name, so a filter does not repaint the rest.
  for (const s of named) s.color = slotOf(by, s.name, named);
  const rest = sorted.filter((s) => !s.color);
  if (rest.length) named.push({ name: "Other", label: "Other", color: "other", total: rest.reduce((all, s) => all + s.total, 0), values: rest[0].values.map((_, at) => rest.reduce((all, s) => all + s.values[at], 0)) });
  return [...named, ...sorted.filter((s) => s.color === "other")];
}
const slots = new Map();
function slotOf(by, name, present) {
  const key = (other) => `${by} ${other}`;
  const taken = new Set(present.filter((s) => s.name !== name).map((s) => slots.get(key(s.name))));
  if (!slots.has(key(name)) || taken.has(slots.get(key(name)))) slots.set(key(name), Array.from({ length: SLOTS }, (_, at) => `s${at + 1}`).find((slot) => !taken.has(slot)));
  return slots.get(key(name));
}

export function activity(data, by, { fits, kind = "lines" } = {}) {
  const series = seriesOf(data, by, fits);
  if (!series.length) return empty("No requests in this period.", "Send a request through a proxy. It is counted here within a few seconds.");
  const per = data.step === 60 ? "minute" : "15 minutes";
  return chart({ name: `Requests per ${per}`, first: data.first, step: data.step, series, kind });
}

/** The main numbers of a period, each with its course. */
export function figures(data, id, fits) {
  const series = seriesOf(data, "decision", fits);
  const length = (data.last - data.first) / data.step + 1;
  const of = (name) => series.find((s) => s.name === name) ?? { total: 0, values: new Array(length).fill(0) };
  const all = { total: series.reduce((sum, s) => sum + s.total, 0), values: Array.from({ length }, (_, at) => series.reduce((sum, s) => sum + s.values[at], 0)) };
  const one = (name, label) => tile({ id: `${id} ${name}`, label, value: of(name).total, note: percent(of(name).total, all.total), values: of(name).values, color: name });
  return el(
    "div",
    { class: "tiles" },
    tile({ id: `${id} total`, label: "All requests", value: all.total, values: all.values, color: "total" }),
    one("allow", "Allowed"),
    one("block", "Blocked"),
    one("shadow", "Would block"),
    tile({ label: "Inspection time", value: data.inspection_ms === null ? "No data" : `≤ ${numbers.format(data.inspection_ms)} ms`, note: data.inspection_ms === null ? null : "for 99% of all requests", color: "total" }),
  );
}

// A value that is chosen stays in the list, also when no row has it now.
const choices = (all, values, chosen) => [["", all], ...[...new Set([...values, chosen].filter(Boolean))].sort().map((value) => [value, value])];
const top = (values, limit = 10) => {
  const sums = new Map();
  for (const value of values) if (value) sums.set(value, (sums.get(value) ?? 0) + 1);
  return [...sums].sort((a, b) => b[1] - a[1]).slice(0, limit);
};

const chosen = { tab: "traffic", range: "hour", by: "decision", split: "source", route: "", decision: "", reason: "", more: false };

export async function statistics() {
  const load = (background) => Promise.all([api("GET", `statistics/${chosen.range}`, undefined, background), api("GET", "events", undefined, background)]);
  let [data, { events: list }] = await load(false);
  const bar = el("div", { class: "toolbar" });
  const body = el("div", { class: "view" });
  const set = (key) => (value) => {
    chosen[key] = value;
    draw();
  };
  const again = async () => {
    [data, { events: list }] = await load(true);
    draw();
  };
  const draw = () => {
    const groups = data.steps.flatMap((step) => step.groups);
    const focus = document.activeElement;
    const [id, text] = [focus?.id, focus?.textContent];
    bar.replaceChildren(
      segments("View", [["traffic", "Traffic"], ["attacks", "Attacks"]], chosen.tab, set("tab")),
      segments("Period", [["hour", "Last hour"], ["day", "Last 24 hours"]], chosen.range, (value) => {
        chosen.range = value;
        again().catch((error) => error.status !== 401 && say(error.message));
      }),
      choice("route", "Route", choices("All routes", groups.map((g) => g.route), chosen.route), chosen.route, set("route")),
      choice("decision", "Decision", DECISION_CHOICES, chosen.decision, set("decision")),
      choice("reason", "Reason", choices("All reasons", groups.map((g) => g.reason).filter((name) => name !== "NONE"), chosen.reason), chosen.reason, set("reason")),
    );
    body.replaceChildren(...analytics(data, list, set));
    // The controls are new nodes. Keyboard focus goes to the same control.
    if (focus && !focus.isConnected) {
      const same = id ? document.getElementById(id) : [...bar.querySelectorAll("button"), ...body.querySelectorAll("button")].find((one) => one.textContent === text);
      same?.focus({ preventScroll: true });
    }
  };
  draw();
  every(async () => {
    if (body.querySelector(".chart:hover, :focus-visible, details[open]") || bar.contains(document.activeElement)) return;
    try {
      await again();
    } catch {
      // The numbers on the page stay. The next round tries again.
    }
  });
  return [head("Analytics", "Every request that the proxies counted, also the allowed ones. The counts live in the memory of the admin role and start again when it restarts."), bar, body];
}

function analytics(data, list, set) {
  const matches = (g) => (!chosen.route || g.route === chosen.route) && (!chosen.decision || g.decision === chosen.decision) && (!chosen.reason || g.reason === chosen.reason);
  const attacks = chosen.tab === "attacks";
  const fits = (g) => matches(g) && (!attacks || g.decision !== "allow");
  const groups = data.steps.flatMap((step) => step.groups).filter(fits);
  if (!groups.length) {
    if (chosen.route || chosen.decision || chosen.reason) return [empty("No request matches the filter.", "Choose another period or remove a filter.")];
    return [attacks ? empty("No rule acted in this period.", "Requests that a rule blocks, or would block in shadow mode, are counted here.") : empty("No requests in this period.", "Send a request through a proxy. It is counted here within a few seconds.")];
  }
  const axis = attacks ? "split" : "by";
  const by = chosen[axis];
  const group = choice("by", "Group by", Object.entries(GROUPS).map(([key, [label]]) => [key, label]), by, set(axis));
  const parts = [];
  if (attacks) {
    parts.push(panel("Requests that a rule acted on", { tools: group }, activity(data, by, { fits, kind: "bars" })));
    if (by !== "source") parts.push(panel("What recognized them", {}, split("Requests by protection", seriesOf(data, "source", fits))));
  } else {
    parts.push(figures(data, "analytics", matches));
    parts.push(panel("Requests over time", { tools: group }, activity(data, by, { fits })));
    if (by !== "decision") parts.push(panel("What happened to them", {}, split("Requests by decision", seriesOf(data, "decision", fits))));
  }
  const ranks = (key, open) => seriesTotals(groups, key).map(([name, amount]) => [name, amount, key === "reason" ? explain(name) : null]);
  parts.push(
    el("section", { class: "panel grid" },
      ranked("Routes", ranks("route"), (route) => openEvents({ route })),
      ranked("Reasons", ranks("reason"), (reason) => openEvents({ text: reason }))),
  );

  // Addresses, hosts and paths are not counters. They come from the events.
  const since = Date.now() / 1000 - (chosen.range === "day" ? 86400 : 3600);
  const kept = list.filter((e) => e.timestamp >= since && (attacks ? e.decision !== "allow" : e.decision === "allow") && matches({ route: e.route ?? "", decision: e.decision, reason: reasonsOf(e)[0] ?? "NONE" }));
  if (kept.length) {
    const search = (text) => openEvents({ text, decision: attacks ? "" : "allow" });
    const lists = [
      ranked("Client addresses", top(kept.map((e) => e.client)), search),
      ranked("Hosts", top(kept.map((e) => e.host)), search),
      ranked("Paths", top(kept.map((e) => e.path)), search),
      attacks ? ranked("Rules", top(kept.flatMap((e) => e.matched ?? [])).map(([id, amount]) => [id, amount, ruleMeaning(id)]), search) : ranked("User agents", top(kept.map((e) => e.user_agent)), search),
    ];
    if (chosen.more) {
      lists.push(ranked("Methods", top(kept.map((e) => e.method)), search), ranked("Status codes", top(kept.map((e) => e.status && String(e.status))), search));
      lists.push(attacks ? ranked("User agents", top(kept.map((e) => e.user_agent)), search) : ranked("Protocols", top(kept.map((e) => e.protocol)), search));
      lists.push(ranked("Countries and networks", top(kept.flatMap((e) => [e.country, e.asn && `AS${e.asn}`])), search));
    }
    parts.push(
      el("div", { class: "title" }, el("h2", {}, attacks ? "Where do they come from?" : "Who sends normal traffic?"),
        el("p", { class: "soft" }, `From the latest ${plural(kept.length, "request")} of this kind in the period. Each proxy keeps 500, so under heavy traffic this is a sample.`)),
      el("section", { class: "panel grid" }, lists),
      el("button", { type: "button", class: "more-button", onclick: () => set("more")(!chosen.more) }, chosen.more ? "Show fewer lists" : "Show more lists"),
    );
  }
  return parts;
}

function seriesTotals(groups, key) {
  const sums = new Map();
  for (const g of groups) {
    const name = g[key];
    if (name && name !== "NONE") sums.set(name, (sums.get(name) ?? 0) + g.count);
  }
  return [...sums].sort((a, b) => b[1] - a[1]).slice(0, 10);
}

// Events.

const NO_FILTER = { text: "", decision: "", route: "", proxy: "", minutes: "" };
const filter = { ...NO_FILTER };
export function openEvents(set) {
  Object.assign(filter, NO_FILTER, set);
  go("events");
}

const key = (e) => `${e.replica} ${e.timestamp} ${e.request_id}`;
const words = (e) => [e.method, e.host, e.path, e.protocol, e.user_agent, e.country, e.asn && `AS${e.asn}`, e.route, e.client, e.replica, e.status, e.request_id, ...(e.reasons ?? []), ...(e.shadow_reasons ?? []), ...(e.matched ?? []).flatMap((id) => [id, ruleMeaning(id)])].join(" ").toLowerCase();

export async function events() {
  let list = (await api("GET", "events")).events;
  const open = new Set();
  const bar = el("div", { class: "toolbar" });
  const sums = el("div", { class: "chips" });
  const body = el("div");
  const set = (name) => (value) => {
    filter[name] = value;
    draw();
  };
  const draw = () => {
    const wanted = filter.text.toLowerCase().split(/\s+/).filter(Boolean);
    const since = filter.minutes ? Date.now() / 1000 - filter.minutes * 60 : 0;
    const others = list.filter((e) => {
      if ((filter.route && e.route !== filter.route) || (filter.proxy && e.replica !== filter.proxy) || e.timestamp < since) return false;
      const text = words(e);
      return wanted.every((word) => text.includes(word));
    });
    const kept = others.filter((e) => !filter.decision || e.decision === filter.decision);
    sums.replaceChildren(
      ...DECISION_CHOICES.map(([value, label]) => {
        const amount = value ? others.filter((e) => e.decision === value).length : others.length;
        return amount || value === filter.decision ? el("button", { type: "button", class: `chip ${value || "total"}`, "aria-pressed": String(filter.decision === value), onclick: () => (set("decision")(value), sums.querySelector("[aria-pressed=true]")?.focus()) }, value ? label : "All", el("b", {}, compact(amount))) : null;
      }).filter(Boolean),
    );
    if (!list.length) body.replaceChildren(empty("No events yet.", "Send a request through a proxy. It appears here within a few seconds, whether it is allowed or blocked."));
    else if (!kept.length) body.replaceChildren(empty("No event matches the filter.", `${plural(list.length, "event")} without it.`));
    else body.replaceChildren(panel(kept.length > 200 ? `The latest 200 of ${numbers.format(kept.length)} events` : plural(kept.length, "event"), {}, eventTable(kept.slice(0, 200), open)));
  };
  const text = el("input", { id: "text", type: "search", value: filter.text, placeholder: "Path, address, rule, user agent", oninput: () => ((filter.text = text.value), draw()) });
  const controls = () =>
    bar.replaceChildren(
      el("div", { class: "choice search" }, el("label", { for: "text" }, "Search"), icon("search"), text),
      choice("route", "Route", choices("All routes", list.map((e) => e.route), filter.route), filter.route, set("route")),
      choice("proxy", "Proxy", choices("All proxies", list.map((e) => e.replica), filter.proxy), filter.proxy, set("proxy")),
      choice("minutes", "Period", [["", "All kept events"], ["5", "Last 5 minutes"], ["15", "Last 15 minutes"], ["60", "Last hour"], ["1440", "Last 24 hours"]], filter.minutes, set("minutes")),
      el("button", { type: "button", onclick: () => (Object.assign(filter, NO_FILTER), (text.value = ""), controls(), draw()) }, "Clear filters"),
    );
  controls();
  draw();
  every(async () => {
    if (body.contains(document.activeElement) || sums.contains(document.activeElement)) return;
    try {
      list = (await api("GET", "events", undefined, true)).events;
      if (!bar.contains(document.activeElement)) controls();
      draw();
    } catch {
      // The list on the page stays. The next round tries again.
    }
  });
  return [head("Events", "The latest requests of each proxy: 500 that a rule acted on and 500 that were allowed. Arkgate does not record queries, bodies, cookies or tokens."), bar, sums, body];
}

/** Rows that open. `open` keeps the keys of those that are. */
export function eventTable(list, open) {
  const rows = list.flatMap((e) => {
    const id = key(e);
    const button = el("button", { type: "button", class: "toggle", "aria-label": "Details", "aria-expanded": "false" }, icon("chevron"));
    const line = el("tr", { class: `event-row ${e.decision}` }, [button, moment(e.timestamp), el("span", { class: "verdict" }, decision(e.decision), reasonsOf(e).length ? el("small", { class: "mono" }, reasonsOf(e).join(", ")) : null), el("span", { class: "method" }, e.method || "None"), el("span", { class: "mono clip" }, e.host ?? "Not recorded"), el("span", { class: "mono clip path" }, e.path ?? "Not recorded"), e.status ? String(e.status) : "None", mono(e.client ?? "Unknown")].map((cell) => el("td", {}, cell)));
    let more = null;
    const turn = (on) => {
      button.setAttribute("aria-expanded", String(on));
      more?.remove();
      more = on ? el("tr", { class: "more" }, el("td", { colspan: 8 }, details(e))) : null;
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

function details(e) {
  const reasons = [...new Set([...(e.reasons ?? []), ...(e.shadow_reasons ?? [])])];
  const list = (names, meaning) => el("ul", { class: "meanings" }, names.map((name) => el("li", {}, mono(name), el("span", {}, meaning(name)))));
  const none = (text) => el("span", { class: "soft" }, text);
  const client = e.client === e.peer || !e.peer ? (e.client ?? "Unknown") : `${e.client}, connected through ${e.peer}`;
  const ms = (us) => `${numbers.format((us ?? 0) / 1000)} ms`;
  return el(
    "div",
    { class: "event" },
    el("p", { class: "story" }, story(e)),
    el("div", {}, el("h3", {}, "Decision"), facts([
      ["Why", reasons.length ? list(reasons, explain) : none("No rule acted")],
      ["Rules that matched", e.matched?.length ? list(e.matched, ruleMeaning) : none("None")],
      ["CRS score", e.score === null || e.score === undefined ? none("The Core Rule Set did not run") : `${e.score}. Each rule adds points by severity, and the policy sets the limit.`],
      ["Route", e.route ?? none("None")],
      ["Policy", mono(e.policy)],
      ["Duration", `${ms(e.total_us)} in total, of that ${ms(e.engine_us)} of inspection`],
    ])),
    el("div", {}, el("h3", {}, "Request"), facts([
      ["Method", e.method],
      ["Host", e.host ? mono(e.host) : none("Not recorded")],
      ["Path", e.path ? mono(e.path) : none("Not recorded")],
      ["Protocol", e.protocol],
      ["User agent", e.user_agent ? mono(e.user_agent) : none("None")],
      ["Client", mono(client)],
      ["Country", e.country ?? none("Needs a country database")],
      ["Network", e.asn ? `AS${e.asn}` : none("Needs an ASN database")],
      ["Client header", e.identity_discarded ? "Not used, because it could not be trusted" : null],
      ["Ingress", e.ingress],
      ["In the log", mono(`request_id ${e.request_id}, ${e.replica}`)],
    ])),
    el("div", { class: "row" },
      el("button", { type: "button", onclick: () => openEvents({ text: e.client }) }, "Events of this client"),
      e.path ? el("button", { type: "button", onclick: () => openEvents({ text: e.path }) }, "Events on this path") : null),
  );
}
