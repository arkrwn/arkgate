// The pure part of the rule form: the model, the text a rule is written as and
// the policy text editing. It imports nothing, so it loads without the app.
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
export const SIGNALS = [
  ["no-user-agent", "No User-Agent"],
  ["tool-user-agent", "Tool or scanner User-Agent"],
  ["browser-missing-headers", "Browser without Accept headers"],
  ["browser-missing-fetch-metadata", "Browser without Sec-Fetch headers"],
];
export const SPECIAL = new Set(["address-list", "bot", "ssrf-target"]);
/** Field, label, operators, whether it takes a name, and a hint for the value. */
export const FIELDS = [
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
  ["address-list", "Client address in a list", [["in-list", "is in the list"]], null, "edge-block", "The name of an address list of the process file. A policy that names a list that the process file does not have is refused. The policy test has no lists, so this condition is false there."],
  ["bot", "Bot signal", [["is", "is seen"]], null, "", "A hint from the request head, not proof: the client chooses its headers. Start the rule in shadow mode."],
  ["ssrf-target", "Internal place in a value", [["query", "in the query parameter"], ["json", "in the JSON field"], ["form", "in the form field"]], null, "url", "True when the value names a loopback, private, link-local or metadata address. A JSON or form value needs a body block on the route. No host name is looked up."],
];
export const field = (name) => FIELDS.find((one) => one[0] === name);
export const lone = (op) => op === "present" || op === "absent";

// From the model of a policy to the rows of the form, and back.

export const shown = (value) => (typeof value === "string" && !/^(true|false|-?\d+(\.\d+)?)$/.test(value) && !/[,"]/.test(value) ? value : JSON.stringify(value));

export function fromModel(condition) {
  const [kind, value] = Object.entries(condition)[0];
  if (kind === "all" || kind === "any") return { group: kind, not: false, items: value.map(fromModel) };
  if (kind === "not") {
    const inner = fromModel(value);
    return { ...inner, not: !inner.not };
  }
  const row = { field: kind, not: false, name: "", op: "in", value: "" };
  if (kind === "address-list" || kind === "bot") return { ...row, op: kind === "bot" ? "is" : "in-list", value };
  if (kind === "ssrf-target") {
    const [op, text] = Object.entries(value)[0];
    return { ...row, op, value: text };
  }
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

/** The text of a captured KDL string. Escapes that JSON does not know leave the raw text. */
const unescaped = (raw) => {
  try {
    return JSON.parse(`"${raw}"`);
  } catch {
    return raw;
  }
};
export const words = (text) => text.split(/[,\s]+/).filter(Boolean);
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
    if (kind === "address-list") return { "address-list": value.trim() };
    if (kind === "bot") return { bot: value };
    if (kind === "ssrf-target") return { "ssrf-target": { [op]: value.trim() } };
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
  if (kind === "address-list") return `${pad}address in-list=${quote(value)}\n`;
  if (kind === "bot") return `${pad}bot ${quote(value)}\n`;
  if (kind === "ssrf-target") {
    const [op, text] = Object.entries(value)[0];
    return `${pad}ssrf-target ${op}=${quote(text)}\n`;
  }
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

/** One key of a rate limit as its line of text. */
function keyLine(key) {
  if (key.kind === "client-prefix") return `key "client-prefix" v4=${key.v4} v6=${key.v6}`;
  if (key.kind === "header") return `key "header" ${quote(key.name)}`;
  if (key.kind === "json") return `key "json" ${quote(key.pointer)}${key.lowercase ? " lowercase=#true" : ""}${key.hash ? " hash=#true" : ""}`;
  return `key ${quote(key.kind)}`;
}

/** The text of a rate limit from the model that the form holds. `when` may be null: every request of the route counts. */
export function limitText(limit, pad = "") {
  const inside = `${pad}    `;
  const a = limit.action;
  const action = [
    `action ${quote(a.kind)}`,
    a.status ? `status=${a.status}` : "",
    a.body ? `body=${quote(a.body)}` : "",
    a.to ? `to=${quote(a.to)}` : "",
    a.kind === "divert" && a["strip-credentials"] !== undefined ? `strip-credentials=#${a["strip-credentials"]}` : "",
    `reason=${quote(a.reason)}`,
  ];
  const conditions = limit.when ? (limit.when.all ?? [limit.when]) : [];
  return [
    `${pad}rate-limit ${quote(limit.id)}${limit.mode === "shadow" ? ' mode="shadow"' : ""} {\n`,
    conditions.length ? `${inside}when {\n${conditions.map((one) => conditionText(one, `${inside}    `)).join("")}${inside}}\n` : "",
    limit.keys.map((key) => `${inside}${keyLine(key)}\n`).join(""),
    `${inside}limit ${limit.limit} per=${quote(limit.per)}${limit.burst ? ` burst=${limit.burst}` : ""}\n`,
    `${inside}scope ${quote(limit.scope)}\n`,
    `${inside}on-store-error ${quote(limit["on-store-error"])}\n`,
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
        found.push({ node: node[1], name: unescaped(node[2]), start: line, pad: text.slice(line, at), open: at + node[0].length - 1, end: null, inside: open.filter(Boolean).at(-1)?.name ?? null });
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
    if (SPECIAL.has(row.field)) return { reason: `${field(row.field)[1]} is not in the stored requests.` };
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
