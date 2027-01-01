// The question that analytics and events share: a period and filters. It is
// part of the address of the page, after the #, so it never reaches a server
// log, and a link can be given to a colleague.
import { forgetters } from "/forget.js";
import { api, el, go, keepInTab, may, resting } from "/app.js";
import { fromFilters, handOver } from "/builder.js";
import { UTC, field, icon, iconButton, moment, overflow, tag, times, validateForm } from "/parts.js";

export const FIELDS = {
  decision: "Decision",
  path: "Path",
  host: "Host",
  client: "Client address",
  method: "Method",
  status: "Status",
  user_agent: "User agent",
  referer: "Referer",
  origin: "Origin",
  country: "Country",
  asn: "Network (ASN)",
  list: "Address list",
  route: "Route",
  reason: "Reason",
  rule: "Rule",
  replica: "Proxy",
  mode: "Listener mode",
  protocol: "Protocol",
  peer: "Connected from",
  policy: "Policy version",
  score: "CRS score",
  duration: "Duration in ms",
  trace: "Trace ID",
  flow: "Flow",
  flow_step: "Flow step",
  flow_verdict: "Flow verdict",
  flow_cause: "Flow cause",
  flow_journey: "Flow journey",
  agent: "Signed agent",
  agent_verdict: "Agent verdict",
  given: "Object verdict",
  given_kind: "Object kind",
  shape: "Connection shape",
  shape_h2: "HTTP/2 shape",
  shape_says: "Named browser",
  shape_sign: "Shape sign",
  prompt_sign: "Prompt sign",
};
/**
 * Whether a text has the form of a trace ID: `a`, 13 hex digits and two
 * check digits. It only finds a typing mistake early. The admin server checks
 * the value itself.
 */
export function isTrace(text) {
  if (!/^a[0-9a-f]{15}$/.test(text)) return false;
  let crc = 0;
  for (let at = 0; at < 14; at += 2) {
    crc ^= parseInt(text.slice(at, at + 2), 16);
    for (let bit = 0; bit < 8; bit++) crc = (crc & 0x80 ? (crc << 1) ^ 7 : crc << 1) & 0xff;
  }
  return crc === parseInt(text.slice(14), 16);
}
const NUMBERS = ["status", "score", "duration"];
const HEADER = "header:";
export const nameOf = (field) => (field.startsWith(HEADER) ? `Header ${field.slice(HEADER.length)}` : (FIELDS[field] ?? field));
const OPS = {
  is: "is",
  is_not: "is not",
  contains: "contains",
  not_contains: "does not contain",
  starts_with: "starts with",
  not_starts_with: "does not start with",
  at_least: "is at least",
  at_most: "is at most",
};
export const DECISION_NAMES = { allow: "Allowed", block: "Blocked", shadow: "Would block", respond: "Answered by a rule", divert: "Sent to the decoy" };
export const valueName = (field, value) => (value === "" ? "nothing" : field === "decision" ? (DECISION_NAMES[value] ?? value) : field === "asn" ? `AS${value}` : value);

/** A filter as one sentence, for a place that only shows it. */
export const filterText = (f) => `${nameOf(f.field)} ${OPS[f.op] ?? f.op} ${f.values.map((value) => valueName(f.field, value)).join(" or ")}`;

const UNITS = { minute: 60, hour: 3600, day: 86400, week: 604800, month: 2592000 };
const PRESETS = [[5, "minute"], [15, "minute"], [30, "minute"], [1, "hour"], [3, "hour"], [6, "hour"], [12, "hour"], [1, "day"], [3, "day"], [1, "week"], [2, "week"], [1, "month"]];
const lastLabel = (amount, unit) => (unit === "day" && amount === 1 ? "Last 24 hours" : amount === 1 ? `Last ${unit}` : `Last ${amount} ${unit}s`);
function split(seconds) {
  const unit = Object.keys(UNITS).reverse().find((name) => seconds % UNITS[name] === 0) ?? "minute";
  return [Math.max(1, Math.round(seconds / UNITS[unit])), unit];
}

const START = { last: 3600, from: null, to: null, filters: [] };
export const query = { ...START };
/** Filters as the admin server expects them, without the period. */
export const filtersWith = (...more) => [...query.filters, ...more];
export const period = () => (query.last ? { last: query.last } : { from: query.from, ...(query.to ? { to: query.to } : {}) });
export const ask = (question, background) => api("POST", "analytics", question, background);

const FOR_ALERT = "arkgate:alert";
/** Keeps the filters for the settings page, which opens a new alert with them. */
const keepForAlert = () => keepInTab(FOR_ALERT, JSON.stringify(query.filters));
forgetters.push(() => Object.assign(query, START, { filters: [] }));
export function keptForAlert() {
  try {
    const kept = sessionStorage.getItem(FOR_ALERT);
    sessionStorage.removeItem(FOR_ALERT);
    const filters = kept && JSON.parse(kept);
    return Array.isArray(filters) ? filters : null;
  } catch {
    return null;
  }
}

const same = (a, b) => a.field === b.field && a.op === b.op;
/** Adds a value to the filter with the same field and operator, or a filter. */
export function add(field, op, value) {
  const found = query.filters.find((f) => same(f, { field, op }));
  if (found) found.values = [...new Set([...found.values, value])];
  else query.filters.push({ field, op, values: [value] });
}
const opposite = { is: "is_not", is_not: "is" };
export function pick(field, op, value) {
  // "Is" after "is not" for the same value means a change of mind.
  query.filters = query.filters.map((f) => (f.field === field && f.op === opposite[op] ? { ...f, values: f.values.filter((v) => v !== value) } : f)).filter((f) => f.values.length);
  add(field, op, value);
}

export function address() {
  const parts = new URLSearchParams();
  if (query.last) parts.set("last", query.last);
  if (query.from) parts.set("from", query.from);
  if (query.to) parts.set("to", query.to);
  for (const f of query.filters) parts.append("f", JSON.stringify([f.field, f.op, ...f.values]));
  return parts.toString();
}
/** Reads a link. Without a question in it the last one stays. */
export function readAddress(text) {
  if (!text) return;
  const parts = new URLSearchParams(text);
  const number = (name) => Math.max(0, Math.floor(Number(parts.get(name)) || 0)) || null;
  const filters = parts.getAll("f").flatMap((one) => {
    try {
      const [field, op, ...values] = JSON.parse(one);
      const known = typeof field === "string" && OPS[op] && (FIELDS[field] || field.startsWith(HEADER));
      return known && values.length ? [{ field, op, values: values.map(String) }] : [];
    } catch {
      return [];
    }
  });
  Object.assign(query, { last: number("last"), from: number("from"), to: number("to"), filters });
  if (!query.last && !query.from) query.last = START.last;
}

// Refresh.

const KEEP = "arkgate:refresh";
const RATES = [[0, "Off"], [5, "5 seconds"], [10, "10 seconds"], [30, "30 seconds"], [60, "1 minute"], [300, "5 minutes"]];
let rate = 10;
try {
  const kept = Number(localStorage.getItem(KEEP) ?? rate);
  if (RATES.some(([seconds]) => seconds === kept)) rate = kept;
} catch {
  // Without storage each visit starts with the usual rate.
}

/** A button with a box under it. `build` gets a function that closes it. */
let shut = null;
function popover(label, build, { kind = "" } = {}) {
  const holder = el("div", { class: "popover" });
  const button = el("button", { type: "button", class: kind, "aria-expanded": "false", "aria-haspopup": "dialog" }, label);
  const close = (focus = true) => {
    holder.querySelector(".sheet")?.remove();
    button.setAttribute("aria-expanded", "false");
    if (shut === close) shut = null;
    if (focus && button.isConnected) button.focus();
  };
  button.addEventListener("click", () => {
    if (holder.querySelector(".sheet")) return close();
    shut?.(false);
    shut = close;
    button.setAttribute("aria-expanded", "true");
    const sheet = el("div", { class: "sheet", role: "dialog", "aria-label": button.textContent }, build(close));
    holder.append(sheet);
    const over = sheet.getBoundingClientRect().right - document.documentElement.clientWidth + 12;
    if (over > 0) sheet.style.left = `${-over}px`;
    sheet.querySelector("input, select, button")?.focus();
  });
  holder.append(button);
  return holder;
}
document.addEventListener("pointerdown", (event) => shut && !event.target.closest(".popover") && shut(false));
document.addEventListener("keydown", (event) => event.key === "Escape" && shut?.());

const exact = times({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
const periodLabel = () => (query.last ? lastLabel(...split(query.last)) : `${exact.format(query.from * 1000)} to ${query.to ? exact.format(query.to * 1000) : "now"}`);
// What a datetime-local field needs: local time without a zone.
const local = (seconds) => new Date(seconds * 1000 - (UTC ? 0 : new Date(seconds * 1000).getTimezoneOffset() * 60000)).toISOString().slice(0, 16);
const secondsOf = (input) => Math.floor(new Date(input.value + (UTC ? "Z" : "")).getTime() / 1000);

function periodSheet(apply) {
  const [amount, unit] = split(query.last ?? 3600);
  const many = el("input", { type: "number", min: 1, max: 999, step: 1, value: String(amount), required: true, inputmode: "numeric" });
  const units = el("select", {}, Object.keys(UNITS).map((name) => el("option", { value: name, selected: name === unit }, `${name}s`)));
  const now = Math.floor(Date.now() / 1000);
  const from = el("input", { type: "datetime-local", value: local(query.from ?? now - (query.last ?? 3600)), required: true });
  const to = el("input", { type: "datetime-local", value: local(query.to ?? now), required: true });
  const last = el(
    "form",
    {
      novalidate: true,
      onsubmit: (event) => {
        event.preventDefault();
        if (!validateForm(last)) return;
        apply({ last: Math.round(Number(many.value)) * UNITS[units.value], from: null, to: null });
      },
    },
    el("div", { class: "inline" }, field("amount", "Last", many, { bound: "1 to 999", check: (value) => (Number.isInteger(Number(value)) ? "" : "Use a whole number") }), field("unit", "Unit", units)),
    el("div", { class: "row" }, el("button", { class: "main" }, "Apply")),
  );
  const range = el(
    "form",
    {
      novalidate: true,
      onsubmit: (event) => {
        event.preventDefault();
        if (!validateForm(range)) return;
        apply({ last: null, from: secondsOf(from), to: secondsOf(to) });
      },
    },
    field("from", "From", from),
    field("to", "To", to, { check: () => (secondsOf(from) < secondsOf(to) ? "" : "Must be after the start") }),
    el("div", { class: "row" }, el("button", { class: "main" }, "Apply range")),
  );
  return [
    el("div", { class: "presets" }, PRESETS.map(([n, name]) => el("button", { type: "button", "aria-pressed": String(query.last === n * UNITS[name]), onclick: () => apply({ last: n * UNITS[name], from: null, to: null }) }, lastLabel(n, name)))),
    last,
    range,
  ];
}

/** Values to choose from, as the last answer had them. */
let known = {};
export const remember = (top) => (known = top);

const VALUE_HELP = "Client and connected address: an address or a network such as 192.0.2.0/24. Network (ASN): the number, such as 64500. Path: without the query. Trace ID: the 16 digits of the header x-arkgate-trace. An empty line finds requests without a value.";

function filterSheet(old, apply, remove) {
  const headers = Object.keys(known).filter((name) => name.startsWith(HEADER));
  const isHeader = old?.field.startsWith(HEADER);
  const fields = [...Object.entries(FIELDS), ...[...new Set([...headers, ...(isHeader ? [old.field] : [])])].map((name) => [name, nameOf(name)]), ...(headers.length ? [] : [["header", "Another header"]])];
  const named = el("select", {}, fields.map(([name, label]) => el("option", { value: name, selected: name === (old?.field ?? "path") }, label)));
  const op = el("select", {});
  const header = el("input", { placeholder: "x-app-version", autocapitalize: "none", spellcheck: "false", maxlength: 128 });
  // One value per line, because a value can hold any other character.
  const value = el("textarea", { rows: 3, autocapitalize: "none", autocomplete: "off", spellcheck: "false" });
  value.value = old ? old.values.join("\n") : "";
  const list = el("div", { class: "known" });
  const lines = () => value.value.split("\n").map((one) => one.trim());
  const headerNode = field("filter-header", "Header name", header, { info: "The proxy has to record it, see log_header in its process file.", check: (text) => (named.value === "header" && !text.trim() ? "Required" : "") });
  const valueNode = field("filter-value", "Value", value, {
    hint: "One per line",
    info: VALUE_HELP,
    check: () => {
      if (named.value !== "trace") return "";
      const ids = [...new Set(lines().filter(Boolean).map((one) => one.toLowerCase()))];
      const bad = ids.find((one) => !isTrace(one));
      if (!ids.length) return "Give the trace ID to look for";
      return bad === undefined ? "" : `${bad} is not a trace ID`;
    },
  });
  const fill = () => {
    const name = named.value;
    // One request has one ID, so it is looked for as a whole.
    const usable = Object.entries(OPS).filter(([key]) => (name === "trace" ? key === "is" : NUMBERS.includes(name) || !key.startsWith("at_")));
    const chosen = op.value || old?.op || "is";
    op.replaceChildren(...usable.map(([key, label]) => el("option", { value: key, selected: key === chosen }, label)));
    headerNode.hidden = name !== "header";
    const offers = name === "decision" ? Object.entries(DECISION_NAMES) : (known[name] ?? []).slice(0, 6).map(([one]) => [one, valueName(name, one)]);
    const take = (one) => {
      value.value = [...new Set([...lines().filter(Boolean), one])].join("\n");
      value.focus();
    };
    list.replaceChildren(...offers.map(([one, label]) => el("button", { type: "button", class: "offer", title: `Add ${label}`, onclick: () => take(one) }, label)));
    list.hidden = !offers.length;
  };
  named.addEventListener("change", () => {
    fill();
    if (value.getAttribute("aria-invalid")) valueNode.validate();
  });
  fill();
  const form = el(
    "form",
    {
      novalidate: true,
      onsubmit: (event) => {
        event.preventDefault();
        if (!validateForm(form)) return;
        const name = named.value === "header" ? HEADER + header.value.trim().toLowerCase() : named.value;
        if (name === "trace") return apply({ field: name, op: "is", values: [...new Set(lines().filter(Boolean).map((one) => one.toLowerCase()))] });
        const values = [...new Set(lines())];
        apply({ field: name, op: op.value, values: values.length > 1 ? values.filter(Boolean) : values });
      },
    },
    field("filter-field", "Field", named),
    headerNode,
    field("filter-op", "Operator", op),
    valueNode,
    list,
    el("div", { class: "row" }, el("button", { class: "main" }, old ? "Change filter" : "Add filter"), remove && iconButton("trash", `Remove filter ${nameOf(old.field)}`, remove, "danger")),
  );
  return form;
}

/**
 * The bar with period, filters and refresh. `load` asks the admin server again
 * and draws. It gets true when nobody asked for it. `keep(fn)` adds more to
 * the address of the page: `fn` returns text such as "&q=a" or nothing.
 */
export function questionBar(page, load, ...more) {
  const bar = el("div", { class: "toolbar" });
  const pills = el("div", { class: "chips filters-on" });
  let running = false;
  let tail = () => "";
  const run = async (background = false) => {
    if (running && background) return;
    running = true;
    bar.classList.add("loading");
    try {
      await load(background);
    } finally {
      running = false;
      bar.classList.remove("loading");
    }
  };
  const changed = () => {
    history.replaceState(null, "", `#/${page}?${address()}${tail()}`);
    draw();
    return run();
  };
  const draw = () => {
    const apply = (close) => (next) => (close(false), Object.assign(query, next), changed());
    const refresh = el("select", { id: "refresh", "aria-label": "Refresh every", title: "Refresh every", onchange: () => {
      rate = Number(refresh.value);
      try {
        localStorage.setItem(KEEP, rate);
      } catch {
        // The choice then lasts until the page is loaded again.
      }
    } }, RATES.map(([seconds, label]) => el("option", { value: seconds, selected: seconds === rate }, label)));
    bar.replaceChildren(
      ...more,
      popover([icon("clock"), periodLabel()], (close) => periodSheet(apply(close)), { kind: "period" }),
      popover([icon("filter"), "Add filter"], (close) => filterSheet(null, (f) => (close(false), f.values.forEach((value) => add(f.field, f.op, value)), changed())), { kind: "add-filter" }),
      el("div", { class: "refresh" }, refresh, iconButton("refresh", "Refresh now", () => run(), "now")),
    );
    const acts = [
      may("propose") && query.filters.length ? { label: "Make a rule", icon: "policy", run: () => (handOver(fromFilters(query.filters, nameOf)), go("policy/edit")) } : null,
      may("notify") && query.filters.length ? { label: "Alert on these", icon: "warn", run: () => keepForAlert() && go("integrations?part=sent") } : null,
    ].filter(Boolean);
    pills.replaceChildren(
      ...query.filters.map((f, at) => {
        const text = [`${nameOf(f.field)} `, el("i", {}, OPS[f.op]), ` ${f.values.map((value) => valueName(f.field, value)).join(" or ")}`];
        const without = () => (query.filters.splice(at, 1), changed());
        const chip = tag("", popover(el("span", {}, text), (close) => filterSheet(f, (next) => (close(false), query.filters.splice(at, 1, next), changed()), () => (close(false), without()))), iconButton("close", `Remove filter ${nameOf(f.field)}`, without));
        chip.classList.add("pill");
        return chip;
      }),
      query.filters.length > 1 ? iconButton("trash", "Clear all filters", () => ((query.filters = []), changed())) : "",
      acts.length ? overflow("More for these filters", acts) : "",
    );
    pills.hidden = !query.filters.length;
  };
  draw();
  let last = Date.now();
  return {
    bar,
    pills,
    changed,
    keep: (text) => (tail = text),
    /** For the timer of the page, which runs every second. */
    tick: () => {
      // A long period reads many files and hardly changes in seconds.
      const wait = rate && Math.max(rate, (query.last ?? 0) > 86400 ? 60 : 0);
      if (!wait || query.to || document.querySelector(".sheet") || !resting() || Date.now() - last < wait * 1000) return;
      last = Date.now();
      return run(true);
    },
  };
}

/** Two small buttons that filter for a value or leave it out. */
export function picks(field, value, changed) {
  const name = `${nameOf(field)} ${valueName(field, value)}`;
  const one = (op, label, glyph) => iconButton(glyph, label, (event) => (event.stopPropagation(), pick(field, op, value), changed()));
  return el("span", { class: "picks" }, one("is", `Only ${name}`, "only"), one("is_not", `Without ${name}`, "without"));
}
export const since = (seconds) => moment(seconds);
