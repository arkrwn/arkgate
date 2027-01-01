// The part of the Domains page that needs no page: how the routes of a
// policy text are read, how a route and a rate limit are written, and the
// edits of the text for a domain. A domain is the set of routes with the same
// `host`. Nothing here touches the document or the network, so it runs in
// Node as it is. A route that this file cannot read with certainty is never
// rewritten: it is shown, and the page sends the person to the text.
import { flowBlocks, quote, topNodes } from "./flow-model.js";

export const ANY = "_any";
export const LIMITS = { host: 253, id: 48, paths: 16, methods: 9, path: 512, rate: 1_000_000, burst: 1_000_000 };
const ID = /^[a-z][a-z0-9-]{0,47}$/;
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
export const COMPRESS = { level: [1, 9], minBytes: [20, 1_048_576], defaultLevel: 5, defaultMinBytes: 1024 };
/** How behavior analysis watches a route: the roles of its `behavior` node and the bounds of the place of an object ID. */
export const WATCH = { roles: [["", "Not watched"], ["api", "API"], ["login", "Login"], ["object", "Object by ID"]], places: [["segment", "Path segment"], ["query", "Query parameter"]], segment: [1, 16], query: 64, kind: 32, gives: 4, texts: 4, pointer: 1032, steps: 8, step: 64 };
export const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
export const UNITS = [["s", "second"], ["m", "minute"], ["h", "hour"]];

/** A refusal with words for a person. */
export class Refused extends Error {}

// What is allowed in a name.

/** A host as the compiler keeps it: lower case, without the dot at its end. */
export const normal = (host) => String(host ?? "").toLowerCase().replace(/\.$/, "");

/** Why a host name cannot be used, or an empty text. */
export function hostProblem(text) {
  const host = String(text ?? "");
  if (!host.trim()) return "Enter a host name, such as api.example.com.";
  if (host !== host.trim()) return "Leave out the spaces around the host name.";
  if (/[/@?#\s]/.test(host)) return "A host name has no slash, space, at sign or query. Write only the name, such as api.example.com.";
  if (host.includes(":")) return "Leave out the port. The policy compares the host without it.";
  if (host.length > LIMITS.host) return `A host name has at most ${LIMITS.host} characters.`;
  if (host !== host.toLowerCase()) return "Write the host name in lower case.";
  if (host.endsWith(".")) return "Leave out the dot at the end of the name.";
  if (!host.split(".").every((label) => LABEL.test(label))) return "Use letters, digits and hyphens in labels that are separated by dots, such as api.example.com.";
  return "";
}

/** Why a path or a prefix cannot be used, or an empty text. */
export function pathProblem(text) {
  const path = String(text ?? "");
  if (!path.startsWith("/")) return "A path starts with a slash, such as /login.";
  if (path.length > LIMITS.path) return `A path has at most ${LIMITS.path} characters.`;
  if (!/^[\x21-\x7e]+$/.test(path)) return "A path has printable characters and no spaces.";
  if (/(^|\/)\.\.?(\/|$)/.test(path)) return "A path has no dot segments (. or ..).";
  return "";
}

export const isRouteId = (text) => ID.test(String(text ?? ""));

const slug = (text) => String(text ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
/** A name that is not in `taken`, made from `base`. It is added to `taken`. */
export function freeId(base, taken) {
  let start = slug(base).slice(0, 40).replace(/-+$/, "");
  if (!/^[a-z]/.test(start)) start = `d-${start}`.slice(0, 40);
  let name = start;
  for (let n = 2; taken.has(name); n += 1) name = `${start}-${n}`;
  taken.add(name);
  return name;
}
/** A name for a route that is free, from a host and a path. */
export const routeId = (host, path, taken) => freeId([slug(host), slug(path) || "all"].join("-"), taken);

/** Every id that the text uses for a route, a rule or a rate limit, so a new one cannot repeat it. */
export function usedIds(text) {
  const found = new Set();
  for (const one of text.matchAll(/(?:route|rule|rate-limit|flow|exception)\s+"((?:[^"\\\n]|\\.)*)"/g)) found.add(one[1]);
  return found;
}

// Reading.

/**
 * One node of the text: its name, its values, its properties and the range of
 * its block. `bad` says why it is not read with certainty.
 */
function readNode(text, start, end) {
  const node = { name: "", args: [], props: Object.create(null), block: null, bad: null, start, end };
  let at = start;
  const bad = (why) => {
    node.bad ??= why;
  };
  const space = () => {
    while (at < end && (text[at] === " " || text[at] === "\t" || text[at] === "\r")) at += 1;
  };
  const quoted = () => {
    if (text.startsWith('"""', at)) {
      bad("a text over several lines");
      at = end;
      return "";
    }
    let out = "";
    at += 1;
    while (at < end) {
      const c = text[at];
      if (c === '"') {
        at += 1;
        return out;
      }
      if (c === "\\") {
        const plain = { n: "\n", r: "\r", t: "\t", "\\": "\\", '"': '"', s: " ", "/": "/" }[text[at + 1]];
        if (plain === undefined) bad("a text with an escape that this page does not read");
        out += plain ?? "";
        at += 2;
        continue;
      }
      out += c;
      at += 1;
    }
    bad("a text that does not end");
    return out;
  };
  const value = () => {
    const c = text[at];
    if (c === '"') return { kind: "text", value: quoted() };
    if ((c === "#" && (text[at + 1] === '"' || text[at + 1] === "#")) || (c === "r" && (text[at + 1] === '"' || text[at + 1] === "#"))) {
      bad("a raw text");
      at = end;
      return { kind: "text", value: "" };
    }
    if (c === "(") {
      bad("a type in brackets");
      at = end;
      return { kind: "text", value: "" };
    }
    const begin = at;
    while (at < end && !/[\s{}=;"()\\]/.test(text[at]) && !(text[at] === "/" && (text[at + 1] === "/" || text[at + 1] === "*"))) at += 1;
    const word = text.slice(begin, at);
    if (!word) {
      bad("a sign where a value belongs");
      at = end;
    }
    return { kind: /^[+-]?[0-9][0-9_]*$/.test(word) ? "number" : "word", value: word };
  };
  node.name = value().value;
  for (;;) {
    space();
    if (at >= end) break;
    const c = text[at];
    if (c === "\n" || c === ";") break;
    if (c === "/" && text[at + 1] === "/") break;
    if (c === "/" && (text[at + 1] === "*" || text[at + 1] === "-")) {
      bad("a comment or a switch inside a line");
      break;
    }
    if (c === "\\") {
      bad("a line that goes on in the next one");
      break;
    }
    if (c === "{") {
      if (text[end - 1] === "}") node.block = { start: at + 1, end: end - 1 };
      else bad("a block that does not end the node");
      break;
    }
    if (c === "=" || c === "}") {
      bad("a sign in the wrong place");
      break;
    }
    const one = value();
    if (text[at] === "=") {
      at += 1;
      const second = value();
      if (one.value in node.props) bad(`two properties ${one.value}`);
      node.props[one.value] = second;
    } else {
      node.args.push(one);
    }
  }
  return node;
}

/** The nodes inside a block, read one by one. */
function inside(text, block) {
  if (!block) return [];
  return topNodes(text.slice(block.start, block.end)).map((one) => readNode(text, one.start + block.start, one.end + block.start));
}

const numberOf = (one) => (one && one.kind === "number" ? Number(one.value.replace(/_/g, "")) : null);
const textOf = (one) => (one && one.kind !== "number" ? one.value : null);

function readLimit(text, node) {
  const limit = { id: textOf(node.args[0]) ?? "", mode: textOf(node.props.mode) ?? "enforce", start: node.start, end: node.end, limit: null, per: "", burst: 0, scope: "local", simple: !node.bad && node.args.length === 1 && Boolean(node.block) };
  for (const key of Object.keys(node.props)) if (key !== "mode") limit.simple = false;
  for (const child of inside(text, node.block)) {
    if (child.bad) limit.simple = false;
    if (child.name === "limit") {
      limit.limit = numberOf(child.args[0]);
      limit.per = textOf(child.props.per) ?? "";
      limit.burst = numberOf(child.props.burst) ?? 0;
    } else if (child.name === "scope") {
      limit.scope = textOf(child.args[0]) ?? "local";
    } else if (child.name === "key") {
      if (child.args.length !== 1 || textOf(child.args[0]) !== "client-ip" || Object.keys(child.props).length) limit.simple = false;
    } else if (child.name === "on-store-error") {
      if (textOf(child.args[0]) !== "local") limit.simple = false;
    } else if (child.name !== "action") {
      limit.simple = false;
    }
  }
  if (limit.limit === null || !limit.per) limit.simple = false;
  return limit;
}

/** The `compress-response` block of a route. `simple` says whether this page can write it: only known lines, each once. */
function readCompress(text, node) {
  const found = { start: node.start, end: node.end, level: null, minBytes: null, children: {}, simple: !node.bad && node.args.length === 0 && !Object.keys(node.props).length };
  for (const child of inside(text, node.block)) {
    const key = child.name === "level" ? "level" : child.name === "min-bytes" ? "minBytes" : null;
    if (child.bad) found.simple = false;
    if (!key) {
      if (!["coding", "max-bytes", "content-type"].includes(child.name)) found.simple = false;
      continue;
    }
    if (found.children[key] || child.args.length !== 1 || child.args[0].kind !== "number" || Object.keys(child.props).length || child.block) {
      found.simple = false;
      continue;
    }
    found.children[key] = child;
    found[key] = numberOf(child.args[0]);
  }
  return found;
}

/**
 * The `behavior` node of a route. `simple` says whether this page can write
 * it. `kept` says that it has an account or failure statuses, which only the
 * text edits and which stay while the role stays. `kind` is the kind of the
 * object that its `id` names, and `gives` the places of its answers that
 * name objects. `prompt` and `answer` are the places where its
 * requests carry text for a model and its answers the text of one.
 */
function readWatch(text, node) {
  const role = node.props.role === undefined ? "api" : textOf(node.props.role);
  const found = { start: node.start, end: node.end, role, place: null, value: "", kind: "", gives: [], prompt: [], answer: [], kept: false, simple: !node.bad && node.args.length === 0 && Object.keys(node.props).every((key) => key === "role") && ["api", "login", "object"].includes(role) };
  let ids = 0;
  for (const child of inside(text, node.block)) {
    if (child.bad) found.simple = false;
    if (child.name === "account" || child.name === "failure-status") {
      found.kept = true;
      continue;
    }
    const keys = Object.keys(child.props);
    if (child.name === "gives") {
      const [kind, json] = [textOf(child.args[0]), textOf(child.props.json)];
      if (child.args.length !== 1 || child.block || keys.length !== 1 || kind === null || json === null) found.simple = false;
      else found.gives.push({ kind, json });
      continue;
    }
    if (child.name === "prompt" || child.name === "answer") {
      const json = textOf(child.props.json);
      if (child.args.length || child.block || keys.length !== 1 || json === null) found.simple = false;
      else found[child.name].push(json);
      continue;
    }
    ids += 1;
    const places = keys.filter((key) => key !== "kind");
    if (child.name !== "id" || ids > 1 || child.args.length || child.block || places.length !== 1) found.simple = false;
    else if (places[0] === "segment" && child.props.segment.kind === "number") [found.place, found.value] = ["segment", String(numberOf(child.props.segment))];
    else if (places[0] === "query" && child.props.query.kind !== "number") [found.place, found.value] = ["query", child.props.query.value];
    else found.simple = false;
    if (child.name === "id" && child.props.kind !== undefined) {
      if (textOf(child.props.kind) === null) found.simple = false;
      else found.kind = child.props.kind.value;
    }
  }
  if ((role === "object") !== (found.place !== null)) found.simple = false;
  // The answer of a sign-in gives no objects on this page, and it has no more places than the compiler takes.
  if (found.gives.length && (role === "login" || found.gives.length > WATCH.gives)) found.simple = false;
  // A sign-in route takes no prompt on this page either.
  const texts = found.prompt.length + found.answer.length;
  if (texts && (role === "login" || found.prompt.length > WATCH.texts || found.answer.length > WATCH.texts)) found.simple = false;
  return found;
}

/** What is wrong with the name of a kind of object, in words, or "". */
export function kindProblem(value) {
  return /^[a-z0-9][a-z0-9-]*$/.test(String(value ?? "")) && String(value).length <= WATCH.kind ? "" : `Use 1 to ${WATCH.kind} lower case letters, digits and hyphens, starting with a letter or a digit: order`;
}

/** What is wrong with the pointer to an ID in an answer, in words, or "". The rules are the ones of the compiler. */
export function pointerProblem(value) {
  const text = String(value ?? "");
  if (!text.startsWith("/")) return "Start with a slash, and use * for every element of a list: /items/*/id";
  if (text.length > WATCH.pointer) return `Use at most ${WATCH.pointer} characters`;
  const steps = text.slice(1).split("/");
  if (steps.length > WATCH.steps) return `Use at most ${WATCH.steps} steps`;
  if (/~(?![01])/.test(text)) return "Write a ~ in a name as ~0, and a slash in a name as ~1";
  // A name is counted as the bytes that it has once ~0 and ~1 are read.
  const long = steps.some((step) => new TextEncoder().encode(step.replace(/~[01]/g, "x")).length > WATCH.step);
  if (steps.some((step) => step === "") || long) return `Each step is a name of 1 to ${WATCH.step} bytes, or *`;
  return /[\u0000-\u001f\u007f-\u009f]/.test(text) ? "A name has no control character" : "";
}

/** What is wrong with the objects of a `behavior` node, in words, or "": the kind of its ID and the places of its answers. */
export function givenProblem({ role, kind = "", gives = [] }) {
  if (role === "object" && kind.trim() && kindProblem(kind.trim())) return kindProblem(kind.trim());
  if (role === "login") return "";
  const rows = gives.map((one) => ({ kind: one.kind.trim(), json: one.json.trim() }));
  const wrong = rows.map((one) => kindProblem(one.kind) || pointerProblem(one.json)).find(Boolean);
  if (wrong) return wrong;
  return rows.some((one, at) => rows.findIndex((other) => other.kind === one.kind && other.json === one.json) !== at) ? "The same place is written twice" : "";
}

/** What is wrong with the places of the text for a model of a `behavior` node, in words, or "". The rules are the ones of the compiler. */
export function textsProblem({ role, prompt = [], answer = [] }) {
  if (role === "login") return "";
  const [asked, answered] = [prompt, answer].map((places) => places.map((one) => String(one ?? "").trim()));
  const wrong = [...asked, ...answered].map(pointerProblem).find(Boolean);
  if (wrong) return wrong;
  if ([asked, answered].some((places) => new Set(places).size !== places.length)) return "The same place is written twice";
  if (asked.length > WATCH.texts || answered.length > WATCH.texts) return `Use at most ${WATCH.texts} places of each`;
  return answered.length && !asked.length ? "Say where a request carries the prompt first" : "";
}

/** The places of the text for a model of a `behavior` node, as the form writes them: trimmed, and none for a sign-in route. */
function textsOf({ role, prompt = [], answer = [] }) {
  if (role === "login") return { prompt: [], answer: [] };
  return { prompt: prompt.map((one) => String(one).trim()), answer: answer.map((one) => String(one).trim()) };
}

/** What is wrong with the place of an object ID, in words, or "". */
export function watchProblem({ place, value }) {
  const text = String(value ?? "").trim();
  if (place === "segment") return /^[0-9]{1,2}$/.test(text) && Number(text) >= WATCH.segment[0] && Number(text) <= WATCH.segment[1] ? "" : `Use a whole number from ${WATCH.segment[0]} to ${WATCH.segment[1]}: 3 is the 42 of /api/orders/42`;
  return /^[\x21-\x7e]+$/.test(text) && text.length <= WATCH.query ? "" : `Use the name of the parameter, 1 to ${WATCH.query} characters without a space`;
}

/** The kind of the ID and the places of the answers of a `behavior` node, as the form writes them: trimmed, and none for a role that has none. */
function givenOf({ role, kind = "", gives = [] }) {
  return { kind: role === "object" ? kind.trim() : "", gives: role === "login" ? [] : gives.map((one) => ({ kind: one.kind.trim(), json: one.json.trim() })) };
}

/** The text of a `behavior` node that the form writes: `{ role, place, value, kind, gives, prompt, answer }`. */
export function watchText(spec, pad = "") {
  const { role, place, value } = spec;
  const { kind, gives } = givenOf(spec);
  const lines = [];
  if (role === "object") lines.push(`${place === "segment" ? `id segment=${whole(String(value).trim())}` : `id query=${quote(String(value).trim())}`}${kind ? ` kind=${quote(kind)}` : ""}`);
  for (const one of gives) lines.push(`gives ${quote(one.kind)} json=${quote(one.json)}`);
  const texts = textsOf(spec);
  for (const one of texts.prompt) lines.push(`prompt json=${quote(one)}`);
  for (const one of texts.answer) lines.push(`answer json=${quote(one)}`);
  if (!lines.length) return `${pad}behavior role=${quote(role)}`;
  return [`${pad}behavior role=${quote(role)} {`, ...lines.map((line) => `${pad}    ${line}`), `${pad}}`].join("\n");
}

/** Whether the `behavior` block of a policy text has a node of this name. */
function behaviorHas(text, name) {
  for (const { start, end } of topNodes(text)) {
    if (!/^(?:behavior|"behavior")(?=[\s"{;\\#])/.test(text.slice(start, start + 11))) continue;
    const head = readNode(text, start, end);
    if (head.name === "behavior" && !head.bad) return inside(text, head.block).some((one) => one.name === name);
  }
  return false;
}

/** Whether the `behavior` block of a policy text has the `given` node. Without it a route that gives objects or asks for one does not compile. */
export const remembersGiven = (text) => behaviorHas(text, "given");

/** Whether the `behavior` block of a policy text has the `prompts` node. Without it a route that says where its prompt stands does not compile. */
export const readsPrompts = (text) => behaviorHas(text, "prompts");

/** The `body` section that the form gives a route that takes a prompt and reads no body yet: JSON of at most 1 MiB. */
export const PROMPT_BODY = 'body content-type="application/json" {\n    max-bytes 1048576\n    max-inspect-time "20ms"\n    on-oversize "block" status=413\n    on-unparseable "block" status=400\n}';

/**
 * The routes of a policy text in the order of the text. A route that cannot
 * be read with certainty has `why` and is never rewritten.
 */
export function readRoutes(text) {
  const found = [];
  for (const { start, end } of topNodes(text)) {
    if (!/^(?:route|"route")(?=[\s"{;\\#])/.test(text.slice(start, start + 8))) continue;
    const head = readNode(text, start, end);
    if (head.name !== "route") continue;
    const line = text.lastIndexOf("\n", start - 1) + 1;
    const before = text.slice(line, start);
    const route = {
      id: textOf(head.args[0]) ?? "", start, end, pad: /^[ \t]*$/.test(before) ? before : "", why: null, host: null, methods: [], path: null, prefix: null,
      upstream: "", onError: "", rules: [], limits: [], crs: null, compress: null, behavior: null, nodes: {}, matchOk: false, block: head.block,
    };
    if (head.bad || !head.block || head.args.length !== 1 || Object.keys(head.props).length) {
      route.why = `its first line has ${head.bad ?? "a form that this page does not read"}`;
      found.push(route);
      continue;
    }
    for (const child of inside(text, head.block)) {
      const only = textOf(child.args[0]);
      if (child.name === "match") {
        route.nodes.match = child;
        let ok = !child.bad && child.args.length === 0;
        for (const [key, one] of Object.entries(child.props)) {
          if (one.kind === "number") ok = false;
          else if (key === "host") route.host = one.value;
          else if (key === "method") route.methods = [one.value];
          else if (key === "path") route.path = one.value;
          else if (key === "path-prefix") route.prefix = one.value;
          else ok = false;
        }
        for (const part of inside(text, child.block)) {
          if (part.name === "methods" && !part.bad && !part.block && !Object.keys(part.props).length && part.args.every((a) => a.kind !== "number")) route.methods = [...route.methods, ...part.args.map((a) => a.value)];
          else ok = false;
        }
        route.matchOk = ok;
      } else if (child.name === "upstream") {
        route.nodes.upstream = child;
        route.upstream = only ?? "";
      } else if (child.name === "on-engine-error") {
        route.nodes.error = child;
        route.onError = only ?? "";
      } else if (child.name === "rule") {
        route.rules.push({ id: only ?? "", mode: textOf(child.props.mode) ?? "enforce", start: child.start, end: child.end });
      } else if (child.name === "rate-limit") {
        route.limits.push(readLimit(text, child));
      } else if (child.name === "compress-response") {
        route.nodes.compress = child;
        route.compress = route.compress ? { ...route.compress, simple: false } : readCompress(text, child);
      } else if (child.name === "body") {
        route.nodes.body = child;
      } else if (child.name === "behavior") {
        route.nodes.behavior = child;
        route.behavior = route.behavior ? { ...route.behavior, simple: false } : readWatch(text, child);
      } else if (child.name === "crs") {
        route.nodes.crs = child;
        route.crs = only === "off" ? "off" : (textOf(child.props.mode) ?? "enforce");
      }
    }
    found.push(route);
  }
  return found;
}

/** The domains of a text: the host (or null) to its routes. */
export function domainsOf(routes) {
  const map = new Map();
  for (const route of routes) {
    const host = route.host === null ? null : normal(route.host);
    if (!map.has(host)) map.set(host, []);
    map.get(host).push(route);
  }
  return map;
}

/**
 * What changes between two texts for each host: `added`, `removed` or
 * `changed`. A route is compared by the text of its block.
 */
export function draftChanges(activeText, draftText) {
  const side = (text) => {
    const map = new Map();
    for (const [host, routes] of domainsOf(readRoutes(text))) map.set(host, routes.map((r) => text.slice(r.start, r.end)).join("\n"));
    return map;
  };
  const [was, now] = [side(activeText), side(draftText)];
  const changes = new Map();
  for (const [host, body] of now) {
    if (!was.has(host)) changes.set(host, "added");
    else if (was.get(host) !== body) changes.set(host, "changed");
  }
  for (const host of was.keys()) if (!now.has(host)) changes.set(host, "removed");
  return changes;
}

/** Whether an earlier route takes every request that this one is for. Hosts that differ never do. */
export function shadowedBy(routes, at) {
  const later = routes[at];
  if (later.why || !later.matchOk) return null;
  const covers = (earlier) => {
    if (earlier.why || !earlier.matchOk) return false;
    if (earlier.host !== null && normal(earlier.host) !== normal(later.host)) return false;
    if (earlier.methods.length && !(later.methods.length && later.methods.every((m) => earlier.methods.includes(m)))) return false;
    const flat = (p) => p.toLowerCase().replace(/\/+$/, "");
    const want = later.path ?? later.prefix;
    if (earlier.path) return later.path !== null && flat(earlier.path) === flat(later.path);
    if (earlier.prefix) {
      const [from, to] = [flat(earlier.prefix), flat(want ?? "")];
      return want !== null && (from === "" || to === from || to.startsWith(`${from}/`));
    }
    return true;
  };
  return routes.slice(0, at).find(covers) ?? null;
}

// Writing.

export const matchLine = (route) => {
  const methods = route.methods ?? [];
  const parts = ["match"];
  if (route.host) parts.push(`host=${quote(route.host)}`);
  if (methods.length === 1) parts.push(`method=${quote(methods[0])}`);
  if (route.path) parts.push(`path=${quote(route.path)}`);
  else if (route.prefix) parts.push(`path-prefix=${quote(route.prefix)}`);
  if (methods.length > 1) parts.push(`{ methods ${methods.map(quote).join(" ")} }`);
  return parts.join(" ");
};

const whole = (value) => (Number.isFinite(Number(value)) ? Math.max(0, Math.trunc(Number(value))) : 0);
const reasonOf = (id) => `RL_${id.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`.slice(0, 64).replace(/_+$/, "");

/** The text of a rate limit that the form writes. */
export function limitText(limit, pad = "") {
  const inner = `${pad}    `;
  const mode = limit.mode === "shadow" ? ` mode="shadow"` : "";
  const burst = whole(limit.burst) ? ` burst=${whole(limit.burst)}` : "";
  return [
    `${pad}rate-limit ${quote(limit.id)}${mode} {`,
    `${inner}key "client-ip"`,
    `${inner}limit ${whole(limit.limit)} per=${quote(limit.per)}${burst}`,
    `${inner}scope ${quote(limit.scope ?? "local")}`,
    `${inner}on-store-error "local"`,
    `${inner}action "block" status=429 reason=${quote(reasonOf(limit.id))}`,
    `${pad}}`,
  ].join("\n");
}

/** The text of a `compress-response` block that the form writes. `level` and `minBytes` may be null for the default. */
export function compressText({ level, minBytes }, pad = "") {
  const inner = `${pad}    `;
  return [`${pad}compress-response {`, `${inner}level ${whole(level ?? COMPRESS.defaultLevel)}`, ...(minBytes === null || minBytes === undefined ? [] : [`${inner}min-bytes ${whole(minBytes)}`]), `${pad}}`].join("\n");
}

/** The text of the CRS setting of a route. `mode` is `enforce` or `shadow`. */
export function crsText(mode, pad = "") {
  const inner = `${pad}    `;
  return [`${pad}crs${mode === "shadow" ? ` mode="shadow"` : ""} {`, `${inner}max-bytes 65536`, `${inner}max-inspect-time "50ms"`, `${inner}on-incomplete "block" status=400`, `${pad}}`].join("\n");
}

/** The text of a route. `extra` are blocks that are already written for the inside, without a pad. */
export function routeText(route, pad = "", extra = []) {
  const inner = `${pad}    `;
  const lines = [`${pad}route ${quote(route.id)} {`, `${inner}${matchLine(route)}`, `${inner}upstream ${quote(route.upstream)}`, `${inner}on-engine-error ${quote(route.onError)}`];
  for (const block of extra) lines.push(...block.split("\n").map((one) => (one ? `${inner}${one}` : one)));
  lines.push(`${pad}}`);
  return lines.join("\n");
}

// The presets of a new domain.

export const PRESETS = {
  observe: { title: "Observe only", mode: "shadow", limit: 300, per: "1m", burst: 0, onError: "fail-open" },
  standard: { title: "Standard", mode: "enforce", limit: 600, per: "1m", burst: 0, onError: "fail-closed" },
  strict: { title: "Strict", mode: "enforce", limit: 120, per: "1m", burst: 20, onError: "fail-closed" },
};

const perWords = { "1s": "second", "1m": "minute", "1h": "hour" };

/** What a preset creates, in plain words. `crs` says whether the policy names a CRS report. */
export function presetWords(name, crs) {
  const one = PRESETS[name];
  const rate = `A rate limit of ${one.limit} requests per ${perWords[one.per]} for each client address${one.burst ? `, with a burst of ${one.burst}` : ""}.`;
  const effect = one.mode === "shadow" ? "It only records what it would block. No request is refused." : "A client over the limit gets status 429.";
  const failure = one.onError === "fail-open" ? "If the inspection fails, the request goes through." : "If the inspection fails, the request is refused.";
  const crsWords = crs ? (one.mode === "shadow" ? "The CRS rules run in shadow: they record and let the request pass." : "The CRS rules run and refuse a request that reaches the score of the report.") : "The policy names no CRS report, so no CRS rules are added.";
  return [rate, effect, crsWords, failure];
}

/** The route that a preset makes for one path. */
export function presetRoute(name, { host, upstream, path, prefix, methods = [] }, taken, crs) {
  const one = PRESETS[name];
  const id = routeId(host, path ?? prefix, taken);
  const limitId = freeId(`${id}-rate`, taken);
  const route = { id, host, methods, path: path ?? null, prefix: prefix ?? null, upstream, onError: one.onError };
  const blocks = [limitText({ id: limitId, mode: one.mode, limit: one.limit, per: one.per, burst: one.burst, scope: "local" })];
  if (crs) blocks.push(crsText(one.mode));
  return { route, blocks, limitId };
}

// Edits of the text. Each returns the new text, or throws `Refused`.

const readable = (route, what) => {
  if (route.why) throw new Refused(`The route ${route.id} cannot be changed here: ${route.why}. Change it in the text on the Policy page.`);
  if (what === "match" && !route.matchOk) throw new Refused(`The match line of the route ${route.id} has a form that this page does not write. Change it in the text on the Policy page.`);
};
const find = (text, id) => {
  const route = readRoutes(text).find((one) => one.id === id);
  if (!route) throw new Refused(`The route ${id} is not in the text any more.`);
  return route;
};
const splice = (text, from, to, value) => text.slice(0, from) + value + text.slice(to);

/** Takes a node out, with the line that it stood on when it stood alone. */
function cut(text, start, end) {
  const lineStart = text.lastIndexOf("\n", start - 1) + 1;
  const alone = /^[ \t]*$/.test(text.slice(lineStart, start));
  let rest = text.slice(end);
  let before = text.slice(0, alone ? lineStart : start);
  if (alone) rest = rest.replace(/^[ \t]*\r?\n/, "");
  if (alone && before.endsWith("\n\n") && (rest === "" || rest.startsWith("\n"))) before = before.slice(0, -1);
  return before + rest;
}

/** Puts a block in front of the closing brace of a route, one level deeper than the route. */
function insertChild(text, route, block) {
  const close = route.end - 1;
  const lineStart = text.lastIndexOf("\n", close - 1) + 1;
  if (!/^[ \t]*$/.test(text.slice(lineStart, close))) throw new Refused(`The route ${route.id} is written on one line. Change it in the text on the Policy page.`);
  const lines = block.split("\n").map((one) => (one ? `${route.pad}    ${one}` : one)).join("\n");
  return splice(text, lineStart, lineStart, `${lines}\n`);
}

/** Replaces a node of a route or adds it when the route has none. */
function setChild(text, route, name, line) {
  const node = route.nodes[name];
  return node ? splice(text, node.start, node.end, line.replace(/\n/g, `\n${route.pad}    `)) : insertChild(text, route, line);
}

/** After which route a new route of `host` goes: the last one of the same host, or the last route. */
function afterRoute(routes, host) {
  const same = routes.filter((one) => (host === null ? one.host === null : one.host !== null && normal(one.host) === host));
  return (same.length ? same : routes).at(-1) ?? null;
}

/** Adds a route to the text, after the last route of its domain. */
export function addRoute(text, route, blocks = []) {
  const routes = readRoutes(text);
  const at = afterRoute(routes, route.host ? normal(route.host) : null);
  const made = routeText(route, at?.pad ?? "", blocks);
  if (!at) {
    const gap = text === "" || text.endsWith("\n\n") ? "" : text.endsWith("\n") ? "\n" : "\n\n";
    return `${text}${gap}${made}\n`;
  }
  return splice(text, at.end, at.end, `\n\n${made}`);
}

/** Changes the match, the upstream and the behaviour on error of a route. Nothing else of it moves. */
export function changeRoute(text, id, change) {
  let route = find(text, id);
  readable(route, "match");
  let out = text;
  const next = { ...route, ...change };
  out = setChild(out, route, "match", matchLine(next));
  route = find(out, id);
  if (change.upstream !== undefined) {
    out = setChild(out, route, "upstream", `upstream ${quote(next.upstream)}`);
    route = find(out, id);
  }
  if (change.onError !== undefined) {
    out = setChild(out, route, "error", `on-engine-error ${quote(next.onError)}`);
    route = find(out, id);
  }
  if (change.compress !== undefined) out = setCompress(out, id, change.compress);
  if (change.watch !== undefined) out = setWatch(out, id, change.watch);
  return out;
}

/**
 * Sets how behavior analysis watches a route: `{ role, place, value, kind,
 * gives, prompt, answer }`, or `null` for not at all. A node that says the same already stays as it is,
 * with the account and the failure statuses of a login route. A change of the
 * role writes the node anew, because those lines belong to the old role.
 */
function setWatch(text, id, spec) {
  const route = find(text, id);
  const now = route.behavior;
  if (now && !now.simple) throw new Refused(`The behavior node of the route ${id} has a form that this page does not write. Change it in the text on the Policy page.`);
  if (spec === null) return now ? cut(text, now.start, now.end) : text;
  // A prompt is read from the body, so a route that takes one and reads no body gets the section.
  const texts = textsOf(spec);
  const body = texts.prompt.length && !route.nodes.body ? `${PROMPT_BODY}\n` : "";
  if (!now) return insertChild(text, route, `${body}${watchText(spec)}`);
  const place = spec.role === "object" && (now.place !== spec.place || now.value !== (spec.place === "segment" ? String(whole(String(spec.value).trim())) : String(spec.value).trim()));
  // The objects of the node. A sign-in route has none on this page, so its lines stay as they are.
  const next = givenOf(spec);
  const given = spec.role !== "login" && (now.kind !== next.kind || JSON.stringify(now.gives) !== JSON.stringify(next.gives));
  const asked = spec.role !== "login" && JSON.stringify([now.prompt, now.answer]) !== JSON.stringify([texts.prompt, texts.answer]);
  if (now.role === spec.role && !place && !given && !asked && !body) return text;
  return splice(text, now.start, now.end, `${body}${watchText(spec)}`.replace(/\n/g, `\n${route.pad}    `));
}

/** Turns response compression of a route on (`{ level, minBytes }`) or off (`null`). Lines of the block that this page does not edit stay as they are. */
function setCompress(text, id, spec) {
  let route = find(text, id);
  const now = route.compress;
  if (now && !now.simple) throw new Refused(`The compress-response block of the route ${id} has a form that this page does not write. Change it in the text on the Policy page.`);
  if (spec === null) return now ? cut(text, now.start, now.end) : text;
  if (!now) return insertChild(text, route, compressText(spec));
  let out = text;
  const lines = [["level", "level", spec.level ?? COMPRESS.defaultLevel], ["minBytes", "min-bytes", spec.minBytes ?? null]];
  for (const [key, name, value] of lines) {
    route = find(out, id);
    const block = route.compress;
    const child = block.children[key];
    if (value === null) {
      if (child) out = cut(out, child.start, child.end);
    } else if (child) {
      out = splice(out, child.start, child.end, `${name} ${whole(value)}`);
    } else {
      out = insertInside(out, block, `${name} ${whole(value)}`);
    }
  }
  return out;
}

/** Puts a line in front of the closing brace of a block that stands on its own lines. */
function insertInside(text, block, line) {
  const close = block.end - 1;
  if (text[close] !== "}") throw new Refused("The compress-response block has no closing brace of its own. Change it in the text on the Policy page.");
  const lineStart = text.lastIndexOf("\n", close - 1) + 1;
  const pad = /^[ \t]*/.exec(text.slice(lineStart))[0];
  if (!/^[ \t]*$/.test(text.slice(lineStart, close))) throw new Refused("The compress-response block is written on one line. Change it in the text on the Policy page.");
  return splice(text, lineStart, lineStart, `${pad}    ${line}\n`);
}

/** Takes a route out of the text. A flow with a step on it must be changed first. */
export function removeRoute(text, id) {
  const route = find(text, id);
  const using = flowsOn(text, [id]);
  if (using.length) throw new Refused(`The flow ${using[0]} has a step on the route ${id}. Take the step out in the flow editor first.`);
  return cut(text, route.start, route.end);
}

/** The ids of flows that have a step on one of the routes. A flow that cannot be read stops the edit. */
export function flowsOn(text, ids) {
  const found = [];
  for (const block of flowBlocks(text)) {
    if (block.error) throw new Refused(`The flow ${block.id || "(unnamed)"} cannot be read by this page, so it cannot tell whether it has a step on these routes. Change the text on the Policy page.`);
    if (block.flow.steps.some((step) => ids.includes(step.route))) found.push(block.flow.id);
  }
  return found;
}

/** Moves a route one place up or down among the routes of its domain. */
export function moveRoute(text, id, direction) {
  const routes = readRoutes(text);
  const at = routes.findIndex((one) => one.id === id);
  if (at < 0) throw new Refused(`The route ${id} is not in the text any more.`);
  const host = routes[at].host === null ? null : normal(routes[at].host);
  const group = routes.filter((one) => (one.host === null ? null : normal(one.host)) === host);
  const place = group.findIndex((one) => one.id === id);
  const other = group[place + direction];
  if (!other) throw new Refused(direction < 0 ? "This route is the first one already." : "This route is the last one already.");
  const [a, b] = routes.indexOf(group[place]) < routes.indexOf(other) ? [group[place], other] : [other, group[place]];
  if (a.why || b.why) throw new Refused("A route that cannot be read here is in the way. Change the order in the text on the Policy page.");
  return text.slice(0, a.start) + text.slice(b.start, b.end) + text.slice(a.end, b.start) + text.slice(a.start, a.end) + text.slice(b.end);
}

/** Gives every route of a domain another host. */
export function renameHost(text, from, to) {
  const group = domainsOf(readRoutes(text)).get(from) ?? [];
  if (!group.length) throw new Refused("This domain has no route in the text.");
  for (const route of group) readable(route, "match");
  let out = text;
  for (const route of [...group].reverse()) {
    const node = route.nodes.match;
    out = splice(out, node.start, node.end, matchLine({ ...route, host: to }));
  }
  return out;
}

/** Takes every route of a domain out. */
export function removeDomain(text, host) {
  const group = domainsOf(readRoutes(text)).get(host) ?? [];
  if (!group.length) throw new Refused("This domain has no route in the text.");
  const using = flowsOn(text, group.map((one) => one.id));
  if (using.length) throw new Refused(`The flow ${using[0]} has a step on a route of this domain. Take the step out in the flow editor first.`);
  let out = text;
  for (const route of [...group].reverse()) out = cut(out, route.start, route.end);
  return out;
}

/** Adds a rate limit to a route, or replaces the one with the id `replaces`. */
export function setLimit(text, routeIdName, limit, replaces = null) {
  const route = find(text, routeIdName);
  readable(route);
  const old = replaces ? route.limits.find((one) => one.id === replaces) : null;
  if (replaces && !old) throw new Refused(`The rate limit ${replaces} is not in the text any more.`);
  if (old && !old.simple) throw new Refused(`The rate limit ${replaces} has settings that this form does not write. Change it in the text on the Policy page.`);
  if (!old && usedIds(text).has(limit.id)) throw new Refused(`The name ${limit.id} is used already. Choose another one.`);
  if (old) return splice(text, old.start, old.end, limitText(limit, "").replace(/\n/g, `\n${route.pad}    `));
  return insertChild(text, route, limitText(limit));
}

export function removeLimit(text, routeIdName, limitId) {
  const route = find(text, routeIdName);
  readable(route);
  const old = route.limits.find((one) => one.id === limitId);
  if (!old) throw new Refused(`The rate limit ${limitId} is not in the text any more.`);
  return cut(text, old.start, old.end);
}

/** `state` is `inherit` (no line), `off`, `shadow` or `enforce`. */
export function setCrs(text, routeIdName, state) {
  const route = find(text, routeIdName);
  readable(route);
  const node = route.nodes.crs;
  if (state === "inherit") return node ? cut(text, node.start, node.end) : text;
  if (state === "off") return setChild(text, route, "crs", `crs "off"`);
  if (node?.block && !node.bad) {
    // Keep the settings that are written and change the mode in the first line.
    const open = node.block.start - 1;
    return splice(text, node.start, open, `crs${state === "shadow" ? ` mode="shadow"` : ""} `);
  }
  return setChild(text, route, "crs", crsText(state));
}

/** The lines of a text change, for a preview: what goes and what comes. */
export function changedLines(before, after) {
  const a = before.split("\n");
  const b = after.split("\n");
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start += 1;
  let [endA, endB] = [a.length, b.length];
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) [endA, endB] = [endA - 1, endB - 1];
  return { removed: a.slice(start, endA), added: b.slice(start, endB), at: start + 1 };
}

/**
 * Where the Events page shows the requests of a domain: by its host, or by
 * its routes when it has none. `decisions` and `reason` narrow it down.
 */
export function eventsLink({ host, routes = [] }, { decisions, reason, last = 86400 } = {}) {
  const parts = new URLSearchParams();
  parts.set("last", String(last));
  if (host !== null) parts.append("f", JSON.stringify(["host", "is", host]));
  else if (routes.length) parts.append("f", JSON.stringify(["route", "is", ...routes.slice(0, 50)]));
  if (decisions) parts.append("f", JSON.stringify(["decision", "is", ...decisions]));
  if (reason) parts.append("f", JSON.stringify(["reason", "is", reason]));
  return `#/events?${parts}`;
}

/** The address of the page of a domain. */
export const domainLink = (host, tab) => `#/domains/${host === null ? ANY : encodeURIComponent(host)}${tab ? `?tab=${tab}` : ""}`;
