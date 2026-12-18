// A form for one rule of the policy. It writes the same text that a person
// would type, and reads a rule back from the model that the admin role
// returns for a policy. The text stays what is proposed and approved.
import { api, el, say } from "/app.js";
import { numbers } from "/parts.js";

const TEXT_OPS = [
  ["exact", "is"],
  ["prefix", "starts with"],
  ["suffix", "ends with"],
  ["contains", "contains"],
  ["regex", "matches the pattern"],
];
const THERE = [
  ["present", "is there"],
  ["absent", "is missing"],
];
const LIST = [["in", "is one of"]];
/** Field, label, operators, whether it takes a name, and a hint for the value. */
const FIELDS = [
  ["path", "Path", TEXT_OPS, null, "/admin"],
  ["host", "Host", TEXT_OPS, null, "api.example.com"],
  ["method", "Method", LIST, null, "POST, PUT"],
  ["header", "Header", [...TEXT_OPS, ...THERE], "Name of the header", "curl"],
  ["query", "Query parameter", [...TEXT_OPS, ...THERE], "Name of the parameter", "1"],
  ["ip", "Client address", LIST, null, "203.0.113.0/24, 2001:db8::/32"],
  ["country", "Country", LIST, null, "ID, SG"],
  ["asn", "Network (ASN)", LIST, null, "64496, 64511"],
  ["json", "Field of a JSON body", [...TEXT_OPS, ...THERE, ...LIST, ["gt", "is more than"], ["lt", "is less than"]], "Pointer, such as /user/role", "admin"],
  ["json-key-anywhere", "Key anywhere in a JSON body", LIST, null, "$where, __proto__"],
];
const field = (name) => FIELDS.find((one) => one[0] === name);
const lone = (op) => op === "present" || op === "absent";

// From the model of a policy to the rows of the form, and back.

const shown = (value) => (typeof value === "string" && !/^(true|false|-?\d+(\.\d+)?)$/.test(value) && !/[,"]/.test(value) ? value : JSON.stringify(value));

export function fromModel(condition) {
  const [kind, value] = Object.entries(condition)[0];
  if (kind === "all" || kind === "any") return { group: kind, not: false, items: value.map(fromModel) };
  if (kind === "not") {
    const inner = fromModel(value);
    return { ...inner, not: !inner.not };
  }
  const row = { field: kind, not: false, name: "", op: "in", value: "" };
  if (Array.isArray(value)) return { ...row, value: value.join(", ") };
  if (kind === "host" || kind === "path") {
    const [op, text] = Object.entries(value)[0];
    return { ...row, op, value: text };
  }
  const matcher = value.matcher;
  row.name = value.name ?? value.pointer;
  if (typeof matcher === "string") return { ...row, op: matcher };
  const [op, text] = Object.entries(matcher)[0];
  return { ...row, op, value: op === "in" ? text.map(shown).join(", ") : String(text) };
}

const words = (text) => text.split(/[,\s]+/).filter(Boolean);
/** A value of a JSON list: true, 12 and "12" are three different things. */
function scalar(text) {
  const word = text.trim();
  if (word.startsWith('"')) {
    try {
      return JSON.parse(word);
    } catch {
      return word;
    }
  }
  if (word === "true" || word === "false") return word === "true";
  return /^-?\d+(\.\d+)?$/.test(word) ? Number(word) : word;
}

export function toModel(item) {
  const inner = (() => {
    if (item.group) return { [item.group]: item.items.map(toModel) };
    const { field: kind, name, op, value } = item;
    if (kind === "asn") return { asn: words(value).map(Number) };
    if (kind === "json") {
      const matcher = lone(op) ? op : { [op]: op === "in" ? value.split(",").filter((one) => one.trim()).map(scalar) : op === "gt" || op === "lt" ? Number(value) : value };
      return { json: { pointer: name, matcher } };
    }
    if (kind === "header" || kind === "query") return { [kind]: { name, matcher: lone(op) ? op : { [op]: value } } };
    if (kind === "host" || kind === "path") return { [kind]: { [op]: value } };
    return { [kind]: words(value) };
  })();
  return item.not ? { not: inner } : inner;
}

// The text of a rule.

const quote = (text) => `"${String(text).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t")}"`;
const literal = (value) => (typeof value === "boolean" ? `#${value}` : typeof value === "number" ? String(value) : quote(value));

function conditionText(condition, pad) {
  const [kind, value] = Object.entries(condition)[0];
  const block = (children) => `${pad}${kind} {\n${children.map((child) => conditionText(child, `${pad}    `)).join("")}${pad}}\n`;
  if (kind === "all" || kind === "any") return block(value);
  if (kind === "not") return block([value]);
  if (Array.isArray(value)) return `${pad}${kind} ${value.map(literal).join(" ")}\n`;
  if (kind === "host" || kind === "path") {
    const [op, text] = Object.entries(value)[0];
    return `${pad}${kind} ${op}=${quote(text)}\n`;
  }
  const start = `${pad}${kind} ${quote(value.name ?? value.pointer)}`;
  if (typeof value.matcher === "string") return `${start} ${value.matcher}=#true\n`;
  const [op, text] = Object.entries(value.matcher)[0];
  if (op === "in") return `${start} { in ${text.map(literal).join(" ")} }\n`;
  return `${start} ${op}=${literal(text)}\n`;
}

export function ruleText(rule, pad = "") {
  const inside = `${pad}    `;
  // Conditions directly under `when` must all be true.
  const conditions = rule.when.all ?? [rule.when];
  const a = rule.action;
  const action = [
    `action ${quote(a.kind)}`,
    a.status ? `status=${a.status}` : "",
    a.body ? `body=${quote(a.body)}` : "",
    a.to ? `to=${quote(a.to)}` : "",
    a.kind === "divert" && a["strip-credentials"] !== undefined ? `strip-credentials=#${a["strip-credentials"]}` : "",
    `reason=${quote(a.reason)}`,
  ];
  return [
    `${pad}rule ${quote(rule.id)}${rule.mode === "shadow" ? ' mode="shadow"' : ""} {\n`,
    `${inside}when {\n`,
    conditions.map((one) => conditionText(one, `${inside}    `)).join(""),
    `${inside}}\n`,
    `${inside}${action.filter(Boolean).join(" ")}\n`,
    `${pad}}\n`,
  ].join("");
}

/**
 * The rules and routes that have a block in a policy text, with the place
 * of each. Strings and comments are skipped, so a brace inside them does
 * not count.
 */
export function blocks(text) {
  const found = [];
  const open = [];
  let at = 0;
  let fresh = true;
  const skipString = () => {
    for (at += 1; at < text.length && text[at] !== '"'; at += 1) if (text[at] === "\\") at += 1;
  };
  while (at < text.length) {
    const char = text[at];
    if (text.startsWith("//", at)) {
      at = text.indexOf("\n", at);
      if (at < 0) break;
      continue;
    }
    if (text.startsWith("/*", at)) {
      at = text.indexOf("*/", at);
      if (at < 0) break;
      at += 2;
      continue;
    }
    const raw = /^(#+)"/.exec(text.slice(at, at + 8));
    if (raw) {
      const end = text.indexOf(`"${raw[1]}`, at + raw[0].length);
      if (end < 0) break;
      at = end + raw[0].length;
      fresh = false;
      continue;
    }
    if (char === '"') {
      skipString();
    } else if (char === "{") {
      open.push(found.find((one) => one.open === at) ?? null);
      fresh = true;
    } else if (char === "}") {
      const block = open.pop();
      if (block) block.end = at + 1;
      fresh = true;
    } else if (char === "\n" || char === ";") {
      fresh = true;
    } else if (fresh && /[a-z]/.test(char)) {
      const node = /^(rule|route)[ \t]+"((?:[^"\\\n]|\\.)*)"([^\n;{}"]|"(?:[^"\\\n]|\\.)*")*\{/.exec(text.slice(at, at + 600));
      if (node) {
        const line = text.lastIndexOf("\n", at) + 1;
        found.push({ node: node[1], name: JSON.parse(`"${node[2]}"`), start: line, pad: text.slice(line, at), open: at + node[0].length - 1, end: null, inside: open.filter(Boolean).at(-1)?.name ?? null });
        at += node[0].length - 1;
        continue;
      }
      fresh = false;
    } else if (!/\s/.test(char)) {
      fresh = false;
    }
    at += 1;
  }
  return found.filter((one) => one.end !== null);
}

/**
 * Puts a rule into a policy text: in place of the rule with the same name,
 * or at the end of its route, or at the end of the policy.
 */
export function place(text, rule, route, replaces) {
  const all = blocks(text);
  const old = all.find((one) => one.node === "rule" && one.name === (replaces ?? rule.id));
  if (old) {
    const rest = text.slice(old.end).replace(/^[ \t]*\n/, "");
    return text.slice(0, old.start) + ruleText(rule, old.pad) + rest;
  }
  const home = route && all.find((one) => one.node === "route" && one.name === route);
  if (home) {
    const close = text.lastIndexOf("\n", home.end - 1) + 1;
    const made = ruleText(rule, `${home.pad}    `);
    // A route on one line gets its closing brace on a line of its own.
    if (close <= home.open) return `${text.slice(0, home.end - 1).trimEnd()}\n${made}${home.pad}${text.slice(home.end - 1)}`;
    return text.slice(0, close) + made + text.slice(close);
  }
  return `${text.replace(/\n*$/, "\n")}\n${ruleText(rule)}`;
}

// Stored requests can answer only some conditions.

const HEADERS = { "user-agent": "user_agent", referer: "referer", origin: "origin" };
const OPS = { exact: "is", prefix: "starts_with", contains: "contains" };
const NOT = { is: "is_not", starts_with: "not_starts_with", contains: "not_contains" };

/** Filters of the analytics for a condition, or the reason why there are none. */
export function toFilters(item) {
  const rows = item.group ? item.items : [item];
  if (item.group === "any" && rows.length > 1) return { reason: "The stored requests can be counted only when all conditions have to be true." };
  if (item.not && item.group) return { reason: "A group with Not cannot be counted." };
  const filters = [];
  for (const row of rows) {
    if (row.group) return { reason: "A group inside a group cannot be counted." };
    const named = { path: "path", host: "host", method: "method", country: "country", asn: "asn", ip: "client" }[row.field];
    const name = row.field === "header" ? (HEADERS[row.name.toLowerCase()] ?? `header:${row.name.toLowerCase()}`) : named;
    const op = row.op === "in" ? "is" : OPS[row.op];
    const values = row.op === "in" ? words(row.value) : [row.value];
    if (!name || !op) return { reason: `${field(row.field)[1]} with "${field(row.field)[2].find((one) => one[0] === row.op)?.[1]}" is not in the stored requests.` };
    if (row.field === "ip" && values.some((one) => one.includes("/"))) return { reason: "A range of client addresses cannot be counted, only single addresses." };
    filters.push({ field: name, op: row.not ? NOT[op] : op, values: row.field === "country" || row.field === "method" ? values.map((one) => one.toUpperCase()) : values });
  }
  return { filters, headers: rows.some((row) => row.field === "header" && !HEADERS[row.name.toLowerCase()]) };
}

const BACK = { is: "exact", starts_with: "prefix", contains: "contains" };
const FROM = { path: "path", host: "host", method: "method", country: "country", asn: "asn", client: "ip", user_agent: "header", referer: "header", origin: "header" };
const HEADER_NAMES = { user_agent: "User-Agent", referer: "Referer", origin: "Origin" };

/** The start of a rule from the filters of the analytics, and what was left out. */
export function fromFilters(filters, nameOf) {
  const items = [];
  const left = [];
  for (const f of filters) {
    const positive = Object.entries(NOT).find(([, negative]) => negative === f.op)?.[0];
    const op = BACK[positive ?? f.op];
    const kind = f.field.startsWith("header:") ? "header" : FROM[f.field];
    if (!kind || !op) {
      left.push(nameOf(f.field));
      continue;
    }
    const name = kind === "header" ? (HEADER_NAMES[f.field] ?? f.field.slice(7)) : "";
    const list = field(kind)[2] === LIST;
    if (list && op !== "exact") {
      left.push(nameOf(f.field));
      continue;
    }
    const rows = list ? [{ field: kind, not: false, name, op: "in", value: f.values.join(", ") }] : f.values.map((value) => ({ field: kind, not: false, name, op, value }));
    const one = rows.length > 1 ? { group: "any", not: false, items: rows } : rows[0];
    items.push({ ...one, not: Boolean(positive) });
  }
  return { when: { group: "all", not: false, items }, left };
}

// The form.

const KEEP = "arkgate:rule";
/** Keeps the start of a rule for the editor, which opens the form with it. */
export function handOver(start) {
  sessionStorage.setItem(KEEP, JSON.stringify(start));
}
export function handedOver() {
  const kept = sessionStorage.getItem(KEEP);
  sessionStorage.removeItem(KEEP);
  try {
    return kept && JSON.parse(kept);
  } catch {
    return null;
  }
}

const EMPTY_ROW = () => ({ field: "path", not: false, name: "", op: "prefix", value: "" });
const select = (options, value, more = {}) => el("select", more, options.map(([key, label]) => el("option", { value: key, selected: key === value }, label)));

/**
 * Opens the form. `model` is the checked policy, `rule` an existing rule of
 * it or null, `start` conditions to begin with. `done` gets the rule, the
 * route it belongs to, and the name of the rule that it replaces.
 */
export function openBuilder({ model, rule, route, start, done }) {
  const routes = (model?.routes ?? []).map((one) => one.id);
  const top = rule ? fromModel(rule.when) : (start ?? { group: "all", not: false, items: [EMPTY_ROW()] });
  const state = {
    id: rule?.id ?? "",
    route: route ?? "",
    mode: rule?.mode ?? "shadow",
    when: top.group && !top.not ? top : { group: "all", not: false, items: [top] },
    action: { kind: "block", status: 403, reason: "", body: "", to: "", ...(rule?.action ?? {}) },
  };
  let serial = 0;
  const preview = el("pre", { class: "rule-text", "aria-label": "The rule as text" });
  const counted = el("p", { class: "soft", "aria-live": "polite" });
  const result = el("div", { role: "alert" });
  const built = () => ({
    id: state.id.trim(),
    mode: state.mode,
    when: toModel(state.when.items.length === 1 && !state.when.items[0].group ? state.when.items[0] : state.when),
    action: {
      kind: state.action.kind,
      ...(state.action.kind === "divert" ? { to: state.action.to.trim(), "strip-credentials": state.action["strip-credentials"] } : { status: Number(state.action.status) }),
      ...(state.action.kind === "respond" ? { body: state.action.body.trim() } : {}),
      reason: state.action.reason.trim(),
    },
  });
  const show = () => {
    preview.textContent = ruleText(built());
    counted.replaceChildren();
  };

  const rowNode = (row, list, redraw) => {
    const id = `c${(serial += 1)}`;
    const [, , ops, named, hint] = field(row.field);
    if (!ops.some(([op]) => op === row.op)) row.op = ops[0][0];
    const kind = select(FIELDS.map(([key, label]) => [key, label]), row.field, { "aria-label": "Field", onchange: (event) => ((row.field = event.target.value), redraw()) });
    const name = named && el("input", { "aria-label": named, placeholder: named, value: row.name, maxlength: 256, oninput: (event) => ((row.name = event.target.value), show()) });
    const op = select(ops, row.op, { "aria-label": "Comparison", onchange: (event) => ((row.op = event.target.value), redraw()) });
    const value = !lone(row.op) && el("input", { class: "wide", "aria-label": "Value", placeholder: hint, value: row.value, oninput: (event) => ((row.value = event.target.value), show()) });
    const not = el("input", { type: "checkbox", id, checked: row.not, onchange: (event) => ((row.not = event.target.checked), show()) });
    const remove = el("button", { type: "button", class: "plain", "aria-label": "Remove this condition", onclick: () => (list.splice(list.indexOf(row), 1), redraw()) }, "Remove");
    return el("div", { class: "condition" }, el("label", { class: "not", for: id }, not, "Not"), kind, name, op, value, remove);
  };
  const groupNode = (group, list, redraw) => {
    const id = `c${(serial += 1)}`;
    const kind = select([["all", "All of these are true"], ["any", "One of these is true"]], group.group, { "aria-label": "How the conditions join", onchange: (event) => ((group.group = event.target.value), show()) });
    const not = list && el("label", { class: "not", for: id }, el("input", { type: "checkbox", id, checked: group.not, onchange: (event) => ((group.not = event.target.checked), show()) }), "Not");
    const remove = list && el("button", { type: "button", class: "plain", onclick: () => (list.splice(list.indexOf(group), 1), redraw()) }, "Remove group");
    const add = (item) => () => (group.items.push(item()), redraw());
    return el(
      "fieldset",
      { class: "conditions" },
      el("legend", { class: "visually-hidden" }, "Conditions"),
      el("div", { class: "condition" }, not, kind, remove),
      group.items.map((item) => (item.group ? groupNode(item, group.items, redraw) : rowNode(item, group.items, redraw))),
      el("div", { class: "row tight" }, el("button", { type: "button", onclick: add(EMPTY_ROW) }, "Add condition"), el("button", { type: "button", onclick: add(() => ({ group: "any", not: false, items: [EMPTY_ROW()] })) }, "Add group")),
    );
  };
  const conditions = el("div");
  const redraw = () => {
    conditions.replaceChildren(groupNode(state.when, null, redraw));
    show();
  };

  const text = (id, label, key, target, more = {}) => {
    const input = el("input", { id, value: target[key] ?? "", oninput: () => ((target[key] = input.value), show()), ...more });
    return el("div", { class: "field" }, el("label", { for: id }, label), input);
  };
  const actionFields = el("div", { class: "row" });
  const drawAction = () => {
    const a = state.action;
    const fields = [
      a.kind === "divert" ? text("rule-to", "Upstream that gets the request", "to", a, { placeholder: "honeypot", required: true }) : text("rule-status", "Status", "status", a, { type: "number", min: 200, max: 599, required: true }),
      a.kind === "respond" ? text("rule-body", "Name of the answer", "body", a, { required: true }) : null,
      text("rule-reason", "Reason code", "reason", a, { placeholder: "ADMIN_FROM_ABROAD", required: true, maxlength: 64 }),
    ];
    actionFields.replaceChildren(...fields.filter(Boolean));
    show();
  };
  const actionKind = select([["block", "Block"], ["respond", "Answer with a prepared body"], ["divert", "Send to a decoy"]], state.action.kind, { id: "rule-action", onchange: (event) => ((state.action.kind = event.target.value), drawAction()) });
  const where = select([["", "Every request"], ...routes.map((one) => [one, `Route ${one}`])], state.route, { id: "rule-route", disabled: Boolean(rule), onchange: (event) => (state.route = event.target.value) });
  const mode = select([["shadow", "Only record what it would do"], ["enforce", "Act on requests"]], state.mode, { id: "rule-mode", onchange: (event) => ((state.mode = event.target.value), show()) });

  const count = async () => {
    const answer = toFilters(state.when);
    if (answer.reason) return counted.replaceChildren(`${answer.reason} A test in the policy is the way to try this rule.`);
    counted.replaceChildren("Counting");
    try {
      const [some, all] = await Promise.all([api("POST", "analytics", { last: 86400, filters: answer.filters, rows: 1 }), api("POST", "analytics", { last: 86400, rows: 1 })]);
      const note = answer.headers ? " Only headers that the proxies record can be counted." : "";
      counted.replaceChildren(`About ${numbers.format(Math.round(some.total))} of ${numbers.format(Math.round(all.total))} requests of the last 24 hours match these conditions.${note}`);
    } catch (error) {
      if (error.status !== 401) counted.replaceChildren(error.message);
    }
  };
  const close = () => (box.close(), box.remove());
  const form = el(
    "form",
    {
      class: "builder",
      onsubmit: (event) => {
        event.preventDefault();
        const made = built();
        const none = (item) => (item.group ? !item.items.length || item.items.some(none) : false);
        if (none(state.when)) return result.replaceChildren(el("p", { class: "error" }, "A rule needs at least one condition, and so does every group."));
        const taken = !rule && [...(model?.rules ?? []), ...(model?.routes ?? []).flatMap((one) => one.rules ?? [])].some((one) => one.id === made.id);
        if (taken) return result.replaceChildren(el("p", { class: "error" }, `A rule with the name ${made.id} exists. Change that one, or choose another name.`));
        close();
        done(made, state.route, rule?.id);
        say("The rule is in the policy text. Check the policy next.");
      },
    },
    el("h2", { id: "builder-title" }, rule ? `Rule ${rule.id}` : "New rule"),
    el("div", { class: "row" }, text("rule-id", "Name", "id", state, { required: true, maxlength: 64, autocomplete: "off", spellcheck: "false" }), el("div", { class: "field" }, el("label", { for: "rule-route" }, "Applies to"), where), el("div", { class: "field" }, el("label", { for: "rule-mode" }, "Mode"), mode)),
    el("h3", {}, "When"),
    conditions,
    el("div", { class: "row tight" }, el("button", { type: "button", onclick: count }, "Count matching requests"), counted),
    el("h3", {}, "Then"),
    el("div", { class: "row" }, el("div", { class: "field" }, el("label", { for: "rule-action" }, "Action"), actionKind), actionFields),
    el("h3", {}, "As text"),
    preview,
    result,
    el("div", { class: "row" }, el("button", { class: "main" }, rule ? "Replace the rule in the text" : "Put the rule into the text"), el("button", { type: "button", onclick: close }, "Cancel")),
  );
  const box = el("dialog", { class: "confirm wide", "aria-labelledby": "builder-title" }, form);
  box.addEventListener("cancel", () => box.remove());
  document.body.append(box);
  redraw();
  drawAction();
  box.showModal();
}
