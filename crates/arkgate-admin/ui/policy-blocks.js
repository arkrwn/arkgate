// The part of the Settings area that needs no page: the text of the blocks of
// a policy outside its routes (trust, CRS, behavior), the checks that the
// compiler also makes, and the placing of a block in a policy text. Nothing
// here touches the document or the network. The admin server still decides.
import { quote, topNodes } from "./flow-model.js";

export const BOUNDS = { ingress: 64, lists: 64, networks: 256, id: 64, hops: 32, header: 128, path: 256, bytes: 1 << 20, level: 4, stages: 4, weight: 100, enter: 1000, reason: 64 };
const WORD = /^["']?([A-Za-z][A-Za-z0-9_-]*)/;
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEADER = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const REASON = /^[A-Z][A-Z0-9_]{0,63}$/;
const DURATION = /^(\d{1,9})(ms|s|m|h)$/;
const UNIT = { ms: 1, s: 1000, m: 60000, h: 3600000 };

/** The length of a duration text in milliseconds, or null when it is none. */
export function millis(text) {
  const found = DURATION.exec(String(text).trim());
  return found ? Number(found[1]) * UNIT[found[2]] : null;
}

/** Whether a text is an address or a network, as the compiler reads one. */
export function isNetwork(text) {
  const [address, prefix, extra] = String(text).split("/");
  if (extra !== undefined || !address) return false;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
  if (v4) return v4.slice(1).every((part) => Number(part) <= 255) && (prefix === undefined || (/^\d{1,2}$/.test(prefix) && Number(prefix) <= 32));
  if (!/^[0-9A-Fa-f:.]+$/.test(address) || !address.includes(":") || address.split(":").length > 8 || (address.match(/::/g) ?? []).length > 1) return false;
  return prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= 128);
}
export const networksOf = (text) => String(text).split(/[\s,]+/).filter(Boolean);

// Where a block is in a text.

/** The top-level nodes of a text with this name, each with its place. */
export function findNodes(text, name) {
  return topNodes(text)
    .filter(({ start }) => WORD.exec(text.slice(start, start + 80))?.[1] === name)
    .map(({ start, end }) => {
      const line = text.lastIndexOf("\n", start - 1) + 1;
      const before = text.slice(line, start);
      return { start, end, pad: /^[ \t]*$/.test(before) ? before : "" };
    });
}
/** Whether a node of this name has a comment inside. A rewrite loses it. */
export function hasComment(text, name) {
  return findNodes(text, name).some(({ start, end }) => /\/\/|\/\*/.test(text.slice(start, end).replace(/"(?:[^"\\\n]|\\.)*"/g, '""')));
}
const gap = (text) => (text === "" || text.endsWith("\n\n") ? "" : text.endsWith("\n") ? "\n" : "\n\n");

/** Takes every node with this name out, with the line that it stood on. */
export function drop(text, name) {
  let out = text;
  for (const { start, end, pad } of findNodes(text, name).reverse()) {
    let before = out.slice(0, start - pad.length);
    let rest = out.slice(end).replace(/^[ \t]*\r?\n/, "");
    if (before.endsWith("\n\n") && (rest === "" || rest.startsWith("\n"))) before = before.slice(0, -1);
    out = before + rest;
  }
  return out;
}
/** The first node with this name becomes `block`, or `block` goes to the end. No other byte changes. */
export function put(text, name, block) {
  const [old] = findNodes(text, name);
  if (old) return text.slice(0, old.start) + block.replace(/\n/g, `\n${old.pad}`) + text.slice(old.end);
  return `${text}${gap(text)}${block}\n`;
}
/** Every `cidr-list` becomes these, placed before `trust` when there is one. */
export function putLists(text, blocks) {
  const cleared = drop(text, "cidr-list");
  if (!blocks.length) return cleared;
  const added = `${blocks.join("\n")}\n`;
  const trust = findNodes(cleared, "trust")[0];
  if (!trust) return `${cleared}${gap(cleared)}${added}`;
  const at = trust.start - trust.pad.length;
  return `${cleared.slice(0, at)}${added}\n${cleared.slice(at)}`;
}

// Trusted ingress.

export function trustFromModel(model) {
  const lists = (model?.["cidr-lists"] ?? []).map((one) => ({ id: one.id, networks: (one.networks ?? []).join("\n") }));
  const ingress = (model?.trust ?? []).map((one) => {
    const peers = Array.isArray(one["peer-cidrs"]) ? { list: "", networks: one["peer-cidrs"].join("\n") } : { list: one["peer-cidrs"]?.list ?? "", networks: "" };
    const client = one["client-ip"] ?? {};
    const hops = client["forwarded-for"] ? (client["forwarded-for"].trusted_hops ?? client["forwarded-for"]["trusted-hops"] ?? 1) : 1;
    return { id: one.id, ...peers, mtls: Boolean(one["mtls-required"]), by: client.header === undefined && client["forwarded-for"] ? "hops" : "header", header: client.header ?? "", hops };
  });
  return { lists, ingress };
}
export const blankIngress = () => ({ id: "", list: "", networks: "", mtls: false, by: "header", header: "", hops: 1 });
export const blankList = () => ({ id: "", networks: "" });

export function listText(list) {
  return `cidr-list ${quote(list.id)} ${networksOf(list.networks).map(quote).join(" ")}`;
}
export function trustText(state) {
  const lines = ["trust {"];
  for (const one of state.ingress) {
    lines.push(`    ingress ${quote(one.id)} {`);
    lines.push(one.list ? `        peer-cidrs list=${quote(one.list)}` : `        peer-cidrs ${networksOf(one.networks).map(quote).join(" ")}`);
    if (one.mtls) lines.push("        mtls-required #true");
    lines.push(one.by === "hops" ? `        client-ip forwarded-for-hops=${Math.trunc(Number(one.hops))}` : `        client-ip header=${quote(one.header)}`);
    lines.push("    }");
  }
  lines.push("}");
  return lines.join("\n");
}
/** The text of the whole change, from the text of the policy. */
export function applyTrust(text, state) {
  const lists = state.lists.map(listText);
  let out = state.ingress.length ? put(text, "trust", trustText(state)) : drop(text, "trust");
  out = putLists(out, lists);
  return out;
}
export function checkTrust(state) {
  const problems = {};
  const set = (key, message) => (problems[key] ??= message);
  if (state.lists.length > BOUNDS.lists) set("lists", `At most ${BOUNDS.lists} lists.`);
  if (state.ingress.length > BOUNDS.ingress) set("ingress", `At most ${BOUNDS.ingress} ingress.`);
  const names = new Set();
  state.lists.forEach((one, at) => {
    if (!ID.test(one.id)) set(`list-${at}-id`, "1 to 64 letters, digits, dot, dash or underscore.");
    else if (names.has(`l${one.id}`)) set(`list-${at}-id`, "This name is taken.");
    names.add(`l${one.id}`);
    const nets = networksOf(one.networks);
    if (!nets.length) set(`list-${at}-networks`, "At least one network.");
    else if (nets.length > BOUNDS.networks) set(`list-${at}-networks`, `At most ${BOUNDS.networks}.`);
    else if (!nets.every(isNetwork)) set(`list-${at}-networks`, "An address or a network such as 192.0.2.0/24.");
  });
  state.ingress.forEach((one, at) => {
    if (!ID.test(one.id)) set(`ingress-${at}-id`, "1 to 64 letters, digits, dot, dash or underscore.");
    else if (names.has(`i${one.id}`)) set(`ingress-${at}-id`, "This name is taken.");
    names.add(`i${one.id}`);
    if (one.list) {
      if (!state.lists.some((list) => list.id === one.list)) set(`ingress-${at}-networks`, "No such list.");
    } else {
      const nets = networksOf(one.networks);
      if (!nets.length) set(`ingress-${at}-networks`, "At least one network.");
      else if (nets.length > BOUNDS.networks) set(`ingress-${at}-networks`, `At most ${BOUNDS.networks}.`);
      else if (!nets.every(isNetwork)) set(`ingress-${at}-networks`, "An address or a network such as 192.0.2.0/24.");
    }
    if (one.by === "header" && !HEADER.test(one.header)) set(`ingress-${at}-header`, "A header name, such as CF-Connecting-IP.");
    if (one.by === "hops" && !(Number.isInteger(Number(one.hops)) && Number(one.hops) >= 1 && Number(one.hops) <= BOUNDS.hops)) set(`ingress-${at}-hops`, `1 to ${BOUNDS.hops}.`);
  });
  return problems;
}

// CRS.

export function crsFromModel(model) {
  const d = model?.["crs-default"];
  const failure = d?.["on-incomplete"];
  return {
    path: model?.crs ?? "",
    on: Boolean(model?.crs),
    mode: d?.mode ?? "enforce",
    bytes: d?.["max-bytes"] ?? 65536,
    time: d?.["max-inspect-time"] ?? "50ms",
    incomplete: failure && failure !== "pass" ? "block" : failure === "pass" ? "pass" : "block",
    status: failure?.block?.status ?? 400,
    responses: Boolean(d?.["inspect-responses"]),
    detection: d?.["detection-level"] ?? 1,
    blocking: d?.["blocking-level"] ?? 1,
    has: Boolean(d),
  };
}
export function crsText(s) {
  const body = [
    `    max-bytes ${Math.trunc(Number(s.bytes))}`,
    `    max-inspect-time ${quote(s.time.trim())}`,
    s.incomplete === "pass" ? '    on-incomplete "pass"' : `    on-incomplete "block" status=${Math.trunc(Number(s.status))}`,
    s.responses ? "    inspect-responses #true" : "",
    Number(s.detection) !== 1 ? `    detection-level ${Math.trunc(Number(s.detection))}` : "",
    Number(s.blocking) !== 1 ? `    blocking-level ${Math.trunc(Number(s.blocking))}` : "",
  ].filter(Boolean);
  return `crs ${quote(s.path.trim())} mode=${quote(s.mode)} {\n${body.join("\n")}\n}`;
}
export const applyCrs = (text, state) => put(text, "crs", crsText(state));
export function checkCrs(s) {
  const problems = {};
  const set = (key, message) => (problems[key] ??= message);
  const path = s.path.trim();
  if (!path || path.length > BOUNDS.path || path.startsWith("/") || path.split("/").includes("..") || /[\u0000-\u001f]/.test(path)) set("path", "A file inside the policy directory, such as crs/report.json.");
  const bytes = Number(s.bytes);
  if (!Number.isInteger(bytes) || bytes < 1 || bytes > BOUNDS.bytes) set("bytes", `1 to ${BOUNDS.bytes}.`);
  if (millis(s.time) === null || millis(s.time) < 1) set("time", "A time such as 50ms.");
  const status = Number(s.status);
  if (s.incomplete === "block" && !(Number.isInteger(status) && status >= 400 && status <= 599)) set("status", "400 to 599.");
  const [detection, blocking] = [Number(s.detection), Number(s.blocking)];
  if (!(Number.isInteger(detection) && detection >= 1 && detection <= BOUNDS.level)) set("detection", "1 to 4.");
  if (!(Number.isInteger(blocking) && blocking >= 1 && blocking <= BOUNDS.level)) set("blocking", "1 to 4.");
  else if (blocking > detection) set("blocking", "Not above the detection level.");
  return problems;
}

// Behavior analysis.

export const SIGNALS = [
  { id: "auth-failure-burst", label: "Failed logins in a burst", window: "5m", samples: 10, distinct: null },
  { id: "credential-stuffing", label: "Many accounts from one address", window: "10m", samples: 10, distinct: 5 },
  { id: "enumeration", label: "Many paths that do not exist", window: "5m", samples: 20, distinct: 15 },
  { id: "sequential-id", label: "Object IDs in steps of one", window: "5m", samples: 8, distinct: null, object: true },
  { id: "object-probing", label: "Many refused or missing objects", window: "5m", samples: 20, distinct: 10, object: true },
  { id: "object-spread", label: "Many different objects", window: "5m", samples: 50, distinct: 40, object: true },
  // Its samples are the networks themselves, so it has no least samples.
  { id: "identity-change", label: "One account from many networks", window: "1h", samples: null, distinct: 8, least: 2, subject: true },
  // It counts the requests that leave the order of the routes, which the block carries beside it.
  { id: "unusual-order", label: "Requests out of the usual order", window: "10m", samples: 5, distinct: null, order: true },
  // Exploration: what a client does that maps an application instead of using it.
  // A sweep counts the routes that have a behavior node, each once, so it needs two at the least and one client.
  { id: "route-sweep", label: "Requests on most of the routes", window: "10m", samples: 16, distinct: 8, least: 2, most: 64, unit: "Routes", alone: true, routes: true, sweep: true },
  { id: "input-probing", label: "Refused input on several routes", window: "5m", samples: 15, distinct: 3, most: 64, unit: "Routes", routes: true },
  { id: "access-probing", label: "Many forbidden paths", window: "5m", samples: 10, distinct: 6, unit: "Paths" },
  { id: "parameter-probing", label: "Many names of query parameters", window: "10m", samples: 40, distinct: 40, unit: "Names" },
];
// The usual order of the routes: at most this many routes, and a visit ends after the gap.
export const ORDER = { routes: 64, gap: "10m" };
// Given objects: what the block has when the node says nothing, and the bounds of the compiler.
export const GIVEN = { keep: "24h", memory: 16, bytes: 262144, memories: [1, 1024], sizes: [1024, 4194304], name: 64 };
const wholeWithin = (value, least, most) => String(value).trim() !== "" && Number.isInteger(Number(value)) && Number(value) >= least && Number(value) <= most;
// What tells one client from another when a request has no subject of a verified token.
export const HOLDERS = [["address", "Its address"], ["cookie", "A cookie"], ["header", "A request header"]];
// Shapes: what the node has when it says nothing, and the bounds of the compiler.
export const SHAPES = { keep: "1h", many: 50, share: 5, manys: [10, 150], shares: [1, 50], listed: 64, name: 64 };
// Where a request says which session it is of. Without one no session is followed.
export const SESSIONS = [["none", "No session"], ["cookie", "A cookie"], ["header", "A request header"]];
// The headers that a request needs for something else, so none of them is the one of an ingress.
const NEEDED = ["accept", "authorization", "connection", "content-length", "content-type", "cookie", "forwarded", "host", "origin", "referer", "transfer-encoding", "upgrade", "user-agent", "x-forwarded-for"];
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
// Prompts: what the node has when it says nothing, and the bounds of the compiler. A budget is in bytes.
export const PROMPTS = { keep: "30m", tries: 8, window: "1m", trieses: [3, 1000], budgets: [1024, 1073741824], marks: 16, name: 64 };
/** What is wrong with a mark of the instructions of a model, in words, or "". The rule is the one of the compiler. */
export const markProblem = (value) => (/^[A-Za-z0-9._~-]{16,128}$/.test(value) && new Set(value).size >= 6 ? "" : "16 to 128 letters, digits, . _ ~ and -, with at least 6 different ones.");
/** The shapes of a list as a form holds it: one in a line, or with spaces or commas between them. */
export const shapesOf = (text) => String(text ?? "").split(/[\s,]+/).filter(Boolean);
/** The routes that an order names, each once. */
export const orderRoutes = (order) => [...new Set([...order.first, ...order.after.flatMap((one) => [one.route, ...one.next])])];
/** Adds what a proposal has and the order lacks, and changes nothing else. */
export function mergeOrder(order, proposal) {
  for (const name of proposal.first ?? []) if (!order.first.includes(name)) order.first.push(name);
  for (const row of proposal.after ?? []) {
    let mine = order.after.find((one) => one.route === row.route);
    if (!mine) order.after.push((mine = { route: row.route, next: [] }));
    for (const name of row.next ?? []) if (!mine.next.includes(name)) mine.next.push(name);
  }
  return order;
}
// Whom the layer counts. The network of an address is its /24, or its /48 for IPv6.
export const ENTITIES = [
  { id: "ip", label: "Each address", what: "One client is one address, an IPv6 address as its /64." },
  { id: "network", label: "Each network", what: "The /24 of an address, or the /48 for IPv6. It sees a client that changes its address inside one network. A network needs more samples than one address: the factor below." },
  { id: "subject", label: "Each signed-in subject", what: "The subject of a token that the route verified. It sees one account that comes from many addresses." },
];
export const FACTOR = { least: 1, most: 16, usual: 4 };
export const SCORES = [
  { id: "auth", label: "Auth" },
  { id: "bot", label: "Bot" },
  { id: "recon", label: "Recon" },
];
export const STORE_ERRORS = [["local", "Share the thresholds"], ["local-full", "Full thresholds on each"], ["detect", "Only record"]];
// Who counts a client: each proxy what it sees, or all proxies what any of them sees.
export const SCOPES = [["local", "Each proxy alone"], ["global", "All proxies together"]];

// The routes of a sweep that a policy with this many counted routes gets when it does not say: three fifths
// of them and at least 8, as the compiler has it. The form never proposes more routes than there are.
export const sweepOf = (routes) => Math.max(2, Math.min(Math.max(8, Math.ceil((routes * 3) / 5)), routes));
export function behaviorFromModel(model) {
  const b = model?.behavior;
  const all = Array.isArray(model?.routes) ? model.routes : [];
  // The routes that the block counts by their node. The order adds those that it names.
  const nodes = all.filter((one) => one?.behavior && typeof one.id === "string").map((one) => one.id);
  const signals = SIGNALS.map((known) => {
    const one = (b?.signals ?? []).find((s) => s.id === known.id);
    const usual = known.sweep ? sweepOf(nodes.length) : known.distinct;
    return { id: known.id, on: Boolean(one), window: one?.window ?? known.window, samples: one?.["min-samples"] ?? known.samples, distinct: one?.distinct ?? usual, weight: one?.weight ?? 50 };
  });
  // A block that names no entity counts the address alone.
  const named = Array.isArray(b?.entities) ? b.entities : [];
  const kind = (id) => named.find((one) => one?.kind === id);
  const entities = { ip: !named.length || Boolean(kind("ip")), network: Boolean(kind("network")), factor: kind("network")?.factor ?? FACTOR.usual, subject: Boolean(kind("subject")) };
  const scores = SCORES.map((known) => {
    const one = (b?.scores ?? []).find((s) => s.id === known.id);
    return { id: known.id, on: Boolean(one), life: one?.["half-life"] ?? "10m", stages: (one?.stages ?? []).map((st) => ({ enter: st.enter, leave: st.leave, reason: st.action?.reason ?? "" })) };
  });
  const names = (list) => (Array.isArray(list) ? list.filter((name) => typeof name === "string") : []);
  const order = { gap: b?.order?.gap ?? ORDER.gap, first: names(b?.order?.first), after: (Array.isArray(b?.order?.after) ? b.order.after : []).map((one) => ({ route: String(one?.route ?? ""), next: names(one?.next) })) };
  // The routes of the policy, which are what an order can name.
  const routes = (Array.isArray(model?.routes) ? model.routes : []).map((one) => one?.id).filter((id) => typeof id === "string");
  const g = b?.given;
  const by = typeof g?.holder?.cookie === "string" ? "cookie" : typeof g?.holder?.header === "string" ? "header" : "address";
  // The routes whose node gives objects or asks for one, which need the node of the block.
  const uses = all.filter((one) => one?.behavior?.gives?.length || one?.behavior?.id?.kind).length;
  const given = { on: Boolean(g), keep: g?.keep ?? GIVEN.keep, memory: g?.memory ?? GIVEN.memory, bytes: g?.["max-bytes"] ?? GIVEN.bytes, by, name: g?.holder?.[by] ?? "", uses };
  const sh = b?.shapes;
  const session = typeof sh?.holder?.cookie === "string" ? "cookie" : typeof sh?.holder?.header === "string" ? "header" : "none";
  const shapes = { on: Boolean(sh), keep: sh?.keep ?? SHAPES.keep, many: sh?.many ?? SHAPES.many, share: sh?.share ?? SHAPES.share, header: typeof sh?.header === "string" ? sh.header : "", by: session, name: sh?.holder?.[session] ?? "", listed: names(sh?.listed).join("\n") };
  const pr = b?.prompts;
  const told = typeof pr?.holder?.cookie === "string" ? "cookie" : typeof pr?.holder?.header === "string" ? "header" : "none";
  // The routes that say where a prompt stands, which need the node of the block.
  const asks = all.filter((one) => one?.behavior?.prompt?.length || one?.behavior?.answer?.length).length;
  const prompts = { on: Boolean(pr), keep: pr?.keep ?? PROMPTS.keep, tries: pr?.tries ?? PROMPTS.tries, window: pr?.window ?? PROMPTS.window, asked: pr?.asked ?? "", answered: pr?.answered ?? "", refuse: pr?.over === "refuse", cut: pr?.leak === "cut", by: told, name: pr?.holder?.[told] ?? "", marks: names(pr?.marks).join("\n"), uses: asks };
  return { has: Boolean(b), scope: b?.scope === "global" ? "global" : "local", store: b?.["on-store-error"] ?? "local", error: b?.["on-error"] ?? "allow", entities, signals, scores, order, given, shapes, prompts, routes, nodes };
}
export function behaviorText(s) {
  const lines = ["behavior {", '    mode "shadow"'];
  if (s.scope === "global") lines.push('    scope "global"');
  if (s.store !== "local") lines.push(`    on-store-error ${quote(s.store)}`);
  if (s.error !== "allow") lines.push(`    on-error ${quote(s.error)}`);
  // The address alone is what a block without an entity counts, so it is not written.
  const who = s.entities ?? { ip: true };
  if (who.network || who.subject || !who.ip) {
    if (who.ip) lines.push('    entity "ip"');
    if (who.network) lines.push(`    entity "network"${Number(who.factor) !== FACTOR.usual ? ` factor=${Math.trunc(Number(who.factor))}` : ""}`);
    if (who.subject) lines.push('    entity "subject"');
  }
  // What the answers of the application gave. A value that the node has by itself is not written.
  if (s.given?.on) {
    const g = s.given;
    const [keep, memory, bytes] = [g.keep.trim(), Math.trunc(Number(g.memory)), Math.trunc(Number(g.bytes))];
    const node = `    given${keep === GIVEN.keep ? "" : ` keep=${quote(keep)}`}${memory === GIVEN.memory ? "" : ` memory=${memory}`}${bytes === GIVEN.bytes ? "" : ` max-bytes=${bytes}`}`;
    if (g.by === "address") lines.push(node);
    else lines.push(`${node} {`, `        holder ${g.by}=${quote(g.name.trim())}`, "    }");
  }
  // What the connections of the clients look like. A value that the node has by itself is not written.
  if (s.shapes?.on) {
    const sh = s.shapes;
    const [keep, many, share, header] = [sh.keep.trim(), Math.trunc(Number(sh.many)), Math.trunc(Number(sh.share)), sh.header.trim()];
    const node = `    shapes${keep === SHAPES.keep ? "" : ` keep=${quote(keep)}`}${many === SHAPES.many ? "" : ` many=${many}`}${share === SHAPES.share ? "" : ` share=${share}`}${header ? ` header=${quote(header.toLowerCase())}` : ""}`;
    const inside = [];
    if (sh.by !== "none") inside.push(`        holder ${sh.by}=${quote(sh.name.trim())}`);
    const listed = shapesOf(sh.listed);
    if (listed.length) inside.push(`        listed ${listed.map(quote).join(" ")}`);
    if (inside.length) lines.push(`${node} {`, ...inside, "    }");
    else lines.push(node);
  }
  // What the requests have a model read. A value that the node has by itself is not written, and neither is a choice that has nothing to act on.
  if (s.prompts?.on) {
    const p = s.prompts;
    const [keep, tries, window] = [p.keep.trim(), Math.trunc(Number(p.tries)), p.window.trim()];
    const [asked, answered] = [p.asked, p.answered].map((bytes) => (String(bytes ?? "").trim() === "" ? null : Math.trunc(Number(bytes))));
    const marks = shapesOf(p.marks);
    const over = p.refuse && (asked !== null || answered !== null);
    const node = `    prompts${keep === PROMPTS.keep ? "" : ` keep=${quote(keep)}`}${tries === PROMPTS.tries ? "" : ` tries=${tries}`}${window === PROMPTS.window ? "" : ` window=${quote(window)}`}${asked === null ? "" : ` asked=${asked}`}${answered === null ? "" : ` answered=${answered}`}${over ? ' over="refuse"' : ""}${p.cut && marks.length ? ' leak="cut"' : ""}`;
    const inside = [];
    if (p.by !== "none") inside.push(`        holder ${p.by}=${quote(p.name.trim())}`);
    if (marks.length) inside.push(`        marks ${marks.map(quote).join(" ")}`);
    if (inside.length) lines.push(`${node} {`, ...inside, "    }");
    else lines.push(node);
  }
  lines.push("");
  // The order is written with its signal: one without the other does not compile.
  if (s.order && s.signals.some((x) => x.on && x.id === "unusual-order")) {
    const gap = s.order.gap.trim();
    lines.push(`    order${gap === ORDER.gap ? "" : ` gap=${quote(gap)}`} {`);
    lines.push(`        first ${s.order.first.map(quote).join(" ")}`);
    for (const row of s.order.after) lines.push(`        after ${[row.route, ...row.next].map(quote).join(" ")}`);
    lines.push("    }");
  }
  for (const one of s.signals.filter((x) => x.on)) {
    const known = SIGNALS.find((k) => k.id === one.id);
    lines.push(`    signal ${quote(one.id)} window=${quote(one.window.trim())}${known.samples !== null ? ` min-samples=${Math.trunc(Number(one.samples))}` : ""}${known.distinct !== null ? ` distinct=${Math.trunc(Number(one.distinct))}` : ""} weight=${Math.trunc(Number(one.weight))}`);
  }
  for (const one of s.scores.filter((x) => x.on)) {
    lines.push("");
    lines.push(`    score ${quote(one.id)} half-life=${quote(one.life.trim())}${one.stages.length ? " {" : ""}`);
    if (one.stages.length) {
      for (const st of one.stages) {
        lines.push(`        stage enter=${Math.trunc(Number(st.enter))} leave=${Math.trunc(Number(st.leave))} {`);
        lines.push(`            action "detect" reason=${quote(st.reason.trim())}`);
        lines.push("        }");
      }
      lines.push("    }");
    }
  }
  if (lines.at(-1) === "") lines.pop();
  lines.push("}");
  return lines.join("\n");
}
export const applyBehavior = (text, state) => put(text, "behavior", behaviorText(state));
export function checkBehavior(s) {
  const problems = {};
  const set = (key, message) => (problems[key] ??= message);
  const on = s.signals.filter((x) => x.on);
  if (!on.length) set("signals", "Turn at least one signal on.");
  const who = s.entities ?? { ip: true };
  if (!who.ip && !who.network && !who.subject) set("entities", "Count at least one kind of client.");
  const g = s.given;
  if (g?.on) {
    const keep = millis(g.keep);
    if (keep === null || keep < 60000 || keep > 604800000 || keep % 100 !== 0) set("given-keep", "1m to 168h.");
    if (!wholeWithin(g.memory, ...GIVEN.memories)) set("given-memory", `${GIVEN.memories[0]} to ${GIVEN.memories[1]}.`);
    if (!wholeWithin(g.bytes, ...GIVEN.sizes)) set("given-bytes", `${GIVEN.sizes[0]} to ${GIVEN.sizes[1]}.`);
    const name = g.name.trim();
    if (g.by === "cookie" && !(name.length <= GIVEN.name && /^[A-Za-z0-9_.-]+$/.test(name))) set("given-name", "The name of the cookie: letters, digits, _ . and -.");
    if (g.by === "header" && !(name.length <= GIVEN.name && /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(name) && name.toLowerCase() !== "cookie")) set("given-name", "The name of a request header, and not Cookie.");
  } else if (g?.uses) set("given", `${g.uses === 1 ? "One route gives objects or asks for one" : `${g.uses} routes give objects or ask for one`}. Keep this on, or remove that from the routes on the Domains page.`);
  const sh = s.shapes;
  if (sh?.on) {
    const keep = millis(sh.keep);
    if (keep === null || keep < 600000 || keep > 86400000 || keep % 100 !== 0) set("shapes-keep", "10m to 24h.");
    if (!wholeWithin(sh.many, ...SHAPES.manys)) set("shapes-many", `${SHAPES.manys[0]} to ${SHAPES.manys[1]}.`);
    if (!wholeWithin(sh.share, ...SHAPES.shares)) set("shapes-share", `${SHAPES.shares[0]} to ${SHAPES.shares[1]}.`);
    const header = sh.header.trim();
    if (header && !(header.length <= SHAPES.name && HEADER_NAME.test(header))) set("shapes-header", "The name of a request header.");
    else if (NEEDED.includes(header.toLowerCase())) set("shapes-header", "A request needs this header. An ingress names the shape in a header of its own.");
    const name = sh.name.trim();
    if (sh.by === "cookie" && !(name.length <= SHAPES.name && /^[A-Za-z0-9_.-]+$/.test(name))) set("shapes-name", "The name of the cookie: letters, digits, _ . and -.");
    if (sh.by === "header" && !(name.length <= SHAPES.name && HEADER_NAME.test(name) && name.toLowerCase() !== "cookie")) set("shapes-name", "The name of a request header, and not Cookie.");
    const listed = shapesOf(sh.listed);
    const bad = listed.find((one) => !/^[0-9a-f]{16}$/.test(one) || /^0+$/.test(one));
    if (bad !== undefined) set("shapes-listed", `${bad.slice(0, 24)} is no shape. A shape is the 16 hex digits of an event, in small letters.`);
    else if (new Set(listed).size !== listed.length) set("shapes-listed", "A shape is listed twice.");
    else if (listed.length > SHAPES.listed) set("shapes-listed", `At most ${SHAPES.listed} shapes.`);
  }
  const p = s.prompts;
  if (p?.on) {
    const [keep, window] = [millis(p.keep), millis(p.window)];
    const kept = keep !== null && keep >= 60000 && keep <= 86400000 && keep % 100 === 0;
    if (!kept) set("prompts-keep", "1m to 24h.");
    if (window === null || window < 10000 || window > 86400000 || window % 100 !== 0) set("prompts-window", "10s to 24h.");
    else if (kept && window > keep) set("prompts-window", "At most as long as a client is remembered.");
    if (!wholeWithin(p.tries, ...PROMPTS.trieses)) set("prompts-tries", `${PROMPTS.trieses[0]} to ${PROMPTS.trieses[1]}.`);
    for (const side of ["asked", "answered"]) if (String(p[side] ?? "").trim() !== "" && !wholeWithin(p[side], ...PROMPTS.budgets)) set(`prompts-${side}`, "Empty for no budget, or 1024 to 1073741824 bytes.");
    const name = p.name.trim();
    if (p.by === "cookie" && !(name.length <= PROMPTS.name && /^[A-Za-z0-9_.-]+$/.test(name))) set("prompts-name", "The name of the cookie: letters, digits, _ . and -.");
    if (p.by === "header" && !(name.length <= PROMPTS.name && HEADER_NAME.test(name) && name.toLowerCase() !== "cookie")) set("prompts-name", "The name of a request header, and not Cookie.");
    const marks = shapesOf(p.marks);
    const bad = marks.find((one) => markProblem(one));
    if (bad !== undefined) set("prompts-marks", `${bad.slice(0, 24)} is no mark. ${markProblem(bad)}`);
    else if (new Set(marks.map((one) => one.toLowerCase())).size !== marks.length) set("prompts-marks", "A mark is written twice. A capital and a small letter are the same letter.");
    else if (marks.length > PROMPTS.marks) set("prompts-marks", `At most ${PROMPTS.marks} marks.`);
  } else if (p?.uses) set("prompts", `${p.uses === 1 ? "One route says" : `${p.uses} routes say`} where a prompt stands. Keep this on, or remove that from the routes on the Domains page.`);
  const factor = Number(who.factor);
  if (who.network && !(Number.isInteger(factor) && factor >= FACTOR.least && factor <= FACTOR.most)) set("entity-factor", `${FACTOR.least} to ${FACTOR.most}.`);
  s.signals.forEach((one, at) => {
    if (!one.on) return;
    const known = SIGNALS[at];
    if (known.subject && !who.subject) set("entities", `The signal "${known.label}" counts for a signed-in subject. Count each signed-in subject, or turn the signal off.`);
    if ((known.order || known.alone) && !who.ip && !who.subject) set("entities", `The signal "${known.label}" counts for an address or a signed-in subject. Count one of them, or turn the signal off.`);
    if (known.order) {
      const order = s.order ?? { gap: ORDER.gap, first: [], after: [] };
      const gap = millis(order.gap);
      if (gap === null || gap < 1000 || gap > 86400000 || gap % 100 !== 0) set("order-gap", "1s to 24h.");
      const unknown = Array.isArray(s.routes) ? orderRoutes(order).find((name) => !s.routes.includes(name)) : undefined;
      if (!order.first.length) set("order-first", "Name a route that a visit starts with.");
      else if (unknown !== undefined) set("order-first", `"${unknown}" is no route of the policy. Remove it from the order.`);
      else if (orderRoutes(order).length > ORDER.routes) set("order-first", `An order names at most ${ORDER.routes} routes.`);
      order.after.forEach((row, n) => {
        if (!row.next.length) set(`order-after-${n}`, "Name a route that follows, or remove the step.");
      });
    }
    const window = millis(one.window);
    if (window === null || window < 1000 || window > 86400000 || window % 100 !== 0) set(`signal-${at}-window`, "1s to 24h.");
    const samples = Number(one.samples);
    if (known.samples !== null && !(Number.isInteger(samples) && samples >= 1 && samples <= 65535)) set(`signal-${at}-samples`, "1 to 65535.");
    if (known.distinct !== null) {
      const [distinct, least, most] = [Number(one.distinct), known.least ?? 1, known.most ?? 150];
      if (!(Number.isInteger(distinct) && distinct >= least && distinct <= most)) set(`signal-${at}-distinct`, `${least} to ${most}.`);
      else if (known.routes && Array.isArray(s.nodes)) {
        // A signal that needs more routes than the block counts never fires, and the compiler refuses it.
        const named = s.signals.some((x) => x.on && x.id === "unusual-order") ? orderRoutes(s.order ?? { first: [], after: [] }) : [];
        const counted = new Set([...s.nodes, ...named]).size;
        if (distinct > counted) set(`signal-${at}-distinct`, `The policy counts ${counted} ${counted === 1 ? "route" : "routes"}. Give more routes a role on the page Domains, or ask for fewer here.`);
      }
    }
    const weight = Number(one.weight);
    if (!(Number.isInteger(weight) && weight >= 0 && weight <= BOUNDS.weight)) set(`signal-${at}-weight`, "0 to 100.");
  });
  s.scores.forEach((one, at) => {
    if (!one.on) return;
    const life = millis(one.life);
    if (life === null || life < 60000 || life > 86400000 || life % 100 !== 0) set(`score-${at}-life`, "1m to 24h.");
    if (one.stages.length > BOUNDS.stages) set(`score-${at}-stages`, `At most ${BOUNDS.stages} stages.`);
    let before = null;
    one.stages.forEach((st, index) => {
      const [enter, leave] = [Number(st.enter), Number(st.leave)];
      const key = `score-${at}-stage-${index}`;
      if (!(Number.isInteger(enter) && enter >= 1 && enter <= BOUNDS.enter)) set(`${key}-enter`, "1 to 1000.");
      else if (before && enter <= before.enter) set(`${key}-enter`, "Higher than the stage before.");
      if (!(Number.isInteger(leave) && leave >= 0)) set(`${key}-leave`, "A whole number.");
      else if (Number.isInteger(enter) && leave > enter / 2) set(`${key}-leave`, "At most half of enter.");
      else if (before && leave <= before.leave) set(`${key}-leave`, "Higher than the stage before.");
      if (!REASON.test(st.reason.trim())) set(`${key}-reason`, "Capital letters, digits and _, such as BHV_AUTH_SEEN.");
      before = { enter, leave };
    });
  });
  return problems;
}

// The score of a client: the inputs with their weights, the stages and what they do, the scores of
// the network and of the subject, the campaign and the rhythm.

// Every input, in the groups that the form shows. `signal` is an input that a signal of the behavior block gives,
// which then has to be on there. `campaign` and `rhythm` are the inputs of their nodes, and each is written with its node.
// The inputs of the form that bring no client to a stage by themselves: a limit says how much and not what, and the other two add to a request that another input fired at.
const ON_TOP = ["rate-limited", "persistence", "false-browser"];
export const INPUT_GROUPS = [
  { title: "What the request did", inputs: [
    { id: "rule-block", label: "A rule stopped it", weight: 30 },
    { id: "crs-block", label: "The CRS stopped it", weight: 30 },
    { id: "rate-limited", label: "A rate limit answered it", weight: 15 },
    { id: "strict-http", label: "It was no valid HTTP", weight: 20 },
    { id: "honeypot", label: "A rule sent it to a honeypot", weight: 40 },
    { id: "persistence", label: "It came while a stage held its client", weight: 10 },
    { id: "false-agent", label: "It said it was a signed agent and was not", weight: 60 },
  ] },
  // Given objects: they fire with the node of the behavior block and the routes that give and ask.
  { title: "Objects", inputs: [
    { id: "object-foreign", label: "It asked for an object that another client was given", weight: 50 },
    { id: "object-ungiven", label: "It asked for an object that nobody was given", weight: 20 },
  ] },
  // Shapes: they fire with the node of the behavior block. The last one adds to a request that has another input.
  { title: "Shapes", inputs: [
    { id: "shape-listed", label: "Its connection has a shape that you listed", weight: 30 },
    { id: "shape-changed", label: "Its session came from another program or shape", weight: 40 },
    { id: "false-browser", label: "It did something, and names a browser that it does not look like", weight: 40 },
  ] },
  // Prompts: they fire with the node of the behavior block, on the routes that say where a prompt stands.
  { title: "Prompts", inputs: [
    { id: "prompt-injected", label: "Its prompt hid text or carried the marks of a turn", weight: 30 },
    { id: "prompt-varied", label: "It sent one prompt again and again with a part changed", weight: 30 },
    { id: "prompt-over", label: "It was over its budget of prompts", weight: 20 },
    { id: "prompt-leaked", label: "An answer to it carried a mark of your instructions", weight: 60 },
  ] },
  { title: "Traps", inputs: [
    { id: "trap", label: "It touched a trap or asked for a decoy", weight: 50 },
    { id: "canary", label: "It carried a canary credential", weight: 100 },
    { id: "lure", label: "It followed a lure", weight: 60 },
  ] },
  { title: "Sequence flows", inputs: [
    { id: "flow-refused", label: "A flow refused it, any cause", weight: 25 },
    { id: "flow-forged", label: "A ticket that is not ours or not theirs", weight: 40 },
    { id: "flow-skipped", label: "A step without the steps before it", weight: 30 },
    { id: "flow-replayed", label: "A step again, or a journey that is over", weight: 30 },
    { id: "flow-rushed", label: "Faster than the least time", weight: 20 },
    { id: "flow-tampered", label: "A fixed value was changed", weight: 40 },
    { id: "flow-outside", label: "A path that a flow closes", weight: 30 },
  ] },
  { title: "Behavior signals", inputs: SIGNALS.map((one) => ({ id: one.id, label: one.label, weight: 60, signal: true, subject: one.subject === true })) },
];
export const INPUTS = INPUT_GROUPS.flatMap((group) => group.inputs);
export const CAMPAIGN = { window: "10m", clients: 5, samples: 20, share: 50, weight: 100 };
export const RHYTHM = { run: 12, pause: "500ms", idle: "60s", spread: 30, weight: 40 };
// By how hard a step is on the client: the order of a ladder, though a policy may put them in any.
export const STAGE_ACTIONS = [["detect", "Record"], ["slow", "Slow down"], ["challenge", "Ask for work first"], ["respond", "Answer with a prepared body"], ["divert", "Send to a honeypot"], ["block", "Refuse"]];
export const STAGE = { status: 429, answer: 200, delay: "2s", body: 4096, bits: 18, valid: "5m" };
const MEDIA = /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+(; *[A-Za-z0-9!#$&^_.+-]+=[A-Za-z0-9!#$&^_.+-]+)?$/;
/** Gives a stage another action, with the status that the new one starts from when the old one cannot be its own. */
export function setStageAction(st, action) {
  const status = Number(st.status);
  if (action === "respond" && st.action !== "respond" && status === STAGE.status) st.status = STAGE.answer;
  if ((action === "block" || action === "challenge") && !(status >= 400 && status <= 599)) st.status = STAGE.status;
  st.action = action;
}
/** A new stage: twice the stage before it, which enters and leaves above that one and leaves at half of its enter at the most. */
export function blankStage(before) {
  const enter = before ? Math.min(BOUNDS.enter, Math.max(Number(before.enter) * 2, Number(before.enter) + 1) || 200) : 200;
  const leave = before ? Math.min(Math.floor(enter / 2), Math.max(Number(before.leave) * 2, Number(before.leave) + 1) || 80) : 80;
  return { enter, leave, action: "detect", reason: "", status: STAGE.status, upstream: "", hold: "10m", delay: STAGE.delay, jitter: "", body: "", media: "", bits: STAGE.bits, valid: STAGE.valid };
}

export function scoringFromModel(model) {
  const b = model?.scoring;
  const named = Array.isArray(b?.inputs) ? b.inputs : [];
  const inputs = INPUTS.map((known) => {
    const one = named.find((x) => x?.id === known.id);
    return { id: known.id, on: Boolean(one), weight: one?.weight ?? known.weight };
  });
  const stages = (Array.isArray(b?.stages) ? b.stages : []).map((st) => ({ enter: st?.enter ?? 0, leave: st?.leave ?? 0, action: st?.action?.kind ?? "detect", reason: st?.action?.reason ?? "", status: st?.action?.status ?? (st?.action?.kind === "respond" ? STAGE.answer : STAGE.status), upstream: st?.action?.upstream ?? "", hold: st?.action?.hold ?? "10m", delay: st?.action?.delay ?? STAGE.delay, jitter: st?.action?.jitter ?? "", body: st?.action?.body ?? "", media: st?.action?.["content-type"] ?? "", bits: st?.action?.bits ?? STAGE.bits, valid: st?.action?.valid ?? STAGE.valid }));
  const c = b?.campaign;
  const campaign = { on: Boolean(c), window: c?.window ?? CAMPAIGN.window, clients: c?.clients ?? CAMPAIGN.clients, samples: c?.["min-samples"] ?? CAMPAIGN.samples, share: c?.share ?? CAMPAIGN.share, weight: named.find((x) => x?.id === "campaign")?.weight ?? CAMPAIGN.weight };
  const r = b?.rhythm;
  const rhythm = { on: Boolean(r), run: r?.run ?? RHYTHM.run, pause: r?.pause ?? RHYTHM.pause, idle: r?.idle ?? RHYTHM.idle, spread: r?.spread ?? RHYTHM.spread, weight: named.find((x) => x?.id === "rhythm")?.weight ?? RHYTHM.weight };
  // The signals that the behavior block of the policy has on: an input of another one never fires.
  const signals = (Array.isArray(model?.behavior?.signals) ? model.behavior.signals : []).map((one) => one?.id).filter((id) => typeof id === "string");
  return { has: Boolean(b), mode: b?.mode === "enforce" ? "enforce" : "shadow", life: b?.["half-life"] ?? "10m", scope: b?.scope === "global" ? "global" : "local", inputs, stages, network: { on: Boolean(b?.network), whole: b?.network?.whole === true }, subject: { on: Boolean(b?.subject), spares: b?.subject?.spares === true }, campaign, rhythm, signals };
}
export function scoringText(s) {
  const whole = (value) => Math.trunc(Number(value));
  const lines = ["scoring {", `    mode ${quote(s.mode)}`];
  if (s.life.trim() !== "10m") lines.push(`    half-life ${quote(s.life.trim())}`);
  if (s.scope === "global") lines.push('    scope "global"');
  if (s.network.on) lines.push(`    network${s.network.whole ? " whole=#true" : ""}`);
  if (s.subject.on) lines.push(`    subject${s.subject.spares ? " spares=#true" : ""}`);
  if (s.campaign.on) {
    const c = s.campaign;
    // A value that is the default is not written, as in the other blocks.
    const parts = [c.window.trim() === CAMPAIGN.window ? "" : ` window=${quote(c.window.trim())}`, whole(c.clients) === CAMPAIGN.clients ? "" : ` clients=${whole(c.clients)}`, whole(c.samples) === CAMPAIGN.samples ? "" : ` min-samples=${whole(c.samples)}`, whole(c.share) === CAMPAIGN.share ? "" : ` share=${whole(c.share)}`];
    lines.push(`    campaign${parts.join("")}`);
  }
  if (s.rhythm.on) {
    const r = s.rhythm;
    const parts = [whole(r.run) === RHYTHM.run ? "" : ` run=${whole(r.run)}`, r.pause.trim() === RHYTHM.pause ? "" : ` pause=${quote(r.pause.trim())}`, r.idle.trim() === RHYTHM.idle ? "" : ` idle=${quote(r.idle.trim())}`, whole(r.spread) === RHYTHM.spread ? "" : ` spread=${whole(r.spread)}`];
    lines.push(`    rhythm${parts.join("")}`);
  }
  lines.push("");
  for (const one of s.inputs.filter((x) => x.on)) lines.push(`    input ${quote(one.id)} weight=${whole(one.weight)}`);
  if (s.campaign.on) lines.push(`    input "campaign" weight=${whole(s.campaign.weight)}`);
  if (s.rhythm.on) lines.push(`    input "rhythm" weight=${whole(s.rhythm.weight)}`);
  if (s.stages.length) lines.push("");
  for (const st of s.stages) {
    const hold = ` hold=${quote(st.hold.trim())}`;
    const more = {
      block: () => ` status=${whole(st.status)}${hold}`,
      challenge: () => ` bits=${whole(st.bits)} valid=${quote(st.valid.trim())} status=${whole(st.status)}${hold}`,
      divert: () => ` upstream=${quote(st.upstream.trim())}${hold}`,
      slow: () => ` delay=${quote(st.delay.trim())}${st.jitter.trim() ? ` jitter=${quote(st.jitter.trim())}` : ""}${hold}`,
      respond: () => ` status=${whole(st.status)} body=${quote(st.body)}${st.media.trim() ? ` content-type=${quote(st.media.trim())}` : ""}${hold}`,
    }[st.action]?.() ?? "";
    lines.push(`    stage enter=${whole(st.enter)} leave=${whole(st.leave)} {`);
    lines.push(`        action ${quote(st.action)} reason=${quote(st.reason.trim())}${more}`);
    lines.push("    }");
  }
  lines.push("}");
  return lines.join("\n");
}
export const applyScoring = (text, state) => put(text, "scoring", scoringText(state));
export function checkScoring(s) {
  const problems = {};
  const set = (key, message) => (problems[key] ??= message);
  const within = (value, least, most) => Number.isInteger(Number(value)) && String(value).trim() !== "" && Number(value) >= least && Number(value) <= most;
  const life = millis(s.life);
  if (life === null || life < 60000 || life > 86400000 || life % 100 !== 0) set("score-life", "1m to 24h.");
  const on = s.inputs.filter((x) => x.on);
  if (!on.length) set("score-inputs", "Turn at least one input on.");
  for (const one of on) {
    const known = INPUTS.find((k) => k.id === one.id);
    if (!within(one.weight, 1, BOUNDS.weight)) set(`input-${one.id}-weight`, "1 to 100.");
    // The compiler lets these through with a warning. The form says it where the input is.
    else if (known.signal && Array.isArray(s.signals) && !s.signals.includes(one.id)) set(`input-${one.id}-weight`, "This signal is off in Behavior analysis, so the input never fires. Turn the signal on there first.");
    else if (known.subject && !s.subject.on) set(`input-${one.id}-weight`, "This signal fires for a signed-in subject only. Score the subject below, or turn the input off.");
    // It lifts a client that a stage holds already: a stage has to hold one, and another input has to bring it there.
    else if (one.id === "persistence" && !s.stages.some((st) => st.action !== "detect")) set(`input-${one.id}-weight`, "No stage holds a request, so this input never fires. Give a stage something to do first.");
    else if (one.id === "persistence" && on.length === 1 && !s.campaign.on && !s.rhythm.on) set("score-inputs", "This input only counts a client that a stage holds already. Turn on another input that brings a client there.");
    // It says something more of a request that did something, so the block needs an input that it adds to.
    else if (one.id === "false-browser" && !on.some((x) => !ON_TOP.includes(x.id))) set("score-inputs", "A false browser adds to a request that has another input, and a rate limit or a held request does not count. Turn another input on.");
  }
  if (s.campaign.on) {
    const c = s.campaign;
    const window = millis(c.window);
    if (window === null || window < 10000 || window > 86400000 || window % 100 !== 0) set("campaign-window", "10s to 24h.");
    if (!within(c.clients, 2, 100)) set("campaign-clients", "2 to 100.");
    if (!within(c.samples, 1, 1000000)) set("campaign-samples", "1 to 1000000.");
    else if (within(c.clients, 2, 100) && Number(c.samples) < Number(c.clients)) set("campaign-samples", "At least as many as the addresses.");
    if (!within(c.share, 1, 100)) set("campaign-share", "1 to 100.");
    if (!within(c.weight, 1, BOUNDS.weight)) set("campaign-weight", "1 to 100.");
    // A limit does not count for a campaign, so the block needs another input.
    if (on.length && !on.some((x) => !ON_TOP.includes(x.id))) set("score-inputs", "A campaign is seen by the other inputs of its clients, and a rate limit or a held request does not count. Turn another input on.");
  }
  if (s.rhythm.on) {
    const r = s.rhythm;
    const [pause, idle] = [millis(r.pause), millis(r.idle)];
    if (!within(r.run, 5, 500)) set("rhythm-run", "5 to 500.");
    if (pause === null || pause < 100 || pause > 10000) set("rhythm-pause", "100ms to 10s.");
    if (idle === null || idle < 5000 || idle > 600000) set("rhythm-idle", "5s to 10m.");
    else if (pause !== null && idle < pause * 2) set("rhythm-idle", "At least twice the shortest pause.");
    if (!within(r.spread, 0, 400)) set("rhythm-spread", "0 to 400.");
    if (!within(r.weight, 1, BOUNDS.weight)) set("rhythm-weight", "1 to 100.");
    // How a client sends says nothing of what it sends, so the block needs an input that the rhythm adds to.
    if (on.length && !on.some((x) => !ON_TOP.includes(x.id))) set("score-inputs", "A rhythm adds to a request that has another input, and a rate limit or a held request does not count. Turn another input on.");
  }
  if (s.stages.length > BOUNDS.stages) set("score-stages", `At most ${BOUNDS.stages} stages.`);
  let before = null;
  s.stages.forEach((st, index) => {
    const [enter, leave] = [Number(st.enter), Number(st.leave)];
    const key = `stage-${index}`;
    if (!within(st.enter, 1, BOUNDS.enter)) set(`${key}-enter`, "1 to 1000.");
    else if (before && enter <= before.enter) set(`${key}-enter`, "Higher than the stage before.");
    if (!within(st.leave, 0, BOUNDS.enter)) set(`${key}-leave`, "A whole number.");
    else if (Number.isInteger(enter) && leave > Math.floor(enter / 2)) set(`${key}-leave`, "At most half of enter.");
    else if (before && leave <= before.leave) set(`${key}-leave`, "Higher than the stage before.");
    if (!REASON.test(st.reason.trim())) set(`${key}-reason`, "Capital letters, digits and _, such as SCORE_BLOCK.");
    if ((st.action === "block" || st.action === "challenge") && !within(st.status, 400, 599)) set(`${key}-status`, "400 to 599.");
    if (st.action === "challenge") {
      const valid = millis(st.valid);
      if (!within(st.bits, 8, 26)) set(`${key}-bits`, "8 to 26.");
      if (valid === null || valid < 30000 || valid > 3600000 || valid % 1000 !== 0) set(`${key}-valid`, "30s to 1h, in whole seconds.");
    }
    if (st.action === "divert" && !/^[^\r\n]{1,64}$/.test(st.upstream.trim())) set(`${key}-upstream`, "The name of a honeypot upstream.");
    if (st.action === "slow") {
      const [delay, jitter] = [millis(st.delay), st.jitter.trim() ? millis(st.jitter) : 0];
      const waits = delay !== null && delay >= 100 && delay <= 30000;
      if (!waits) set(`${key}-delay`, "100ms to 30s.");
      if (jitter === null || (st.jitter.trim() && jitter < 1) || jitter > 30000) set(`${key}-jitter`, "1ms to 30s, or empty for none.");
      // A wait that is wrong by itself is said once, and not again as a sum.
      else if (waits && delay + jitter > 30000) set(`${key}-jitter`, "With the wait, at most 30s.");
    }
    if (st.action === "respond") {
      if (!within(st.status, 200, 599)) set(`${key}-status`, "200 to 599.");
      const bytes = new TextEncoder().encode(st.body).length;
      if (bytes < 1 || bytes > STAGE.body) set(`${key}-body`, `1 to ${STAGE.body} bytes. It has ${bytes}.`);
      else if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(st.body)) set(`${key}-body`, "Text only: no control characters.");
      const media = st.media.trim();
      if (media && (media.length > 96 || !MEDIA.test(media))) set(`${key}-media`, "A media type such as application/json, with at most one parameter.");
    }
    if (st.action !== "detect") {
      const hold = millis(st.hold);
      if (hold === null || hold < 10000 || hold > 86400000 || hold % 100 !== 0) set(`${key}-hold`, "10s to 24h.");
    }
    before = { enter, leave };
  });
  return problems;
}

// Signed agents: the programs that sign their requests, each with its Ed25519 public keys, and what a
// request gets that only says it is one of them.

export const AGENTS = { agents: 64, keys: 8, words: 8, name: 32, word: [4, 64], header: 64, skew: "1m", age: "24h", status: 403 };
const AGENT_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;
// The `x` of an Ed25519 public JWK: 32 bytes as 43 characters of base64url, the last of which has no bit left over.
const AGENT_KEY = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const AGENT_WORD = /^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/;
// Headers that proxies write an address or a scheme into: the block does not take one of them for its own.
const PROXY_HEADER = /^x-(forwarded|arkgate|real)-/;
const linesOf = (text) => String(text ?? "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
export const blankAgent = () => ({ name: "", keys: "", words: "", refused: false, status: AGENTS.status, scored: true });
export function agentsFromModel(model) {
  const b = model?.agents;
  const texts = (list) => (Array.isArray(list) ? list.filter((one) => typeof one === "string").join("\n") : "");
  const agents = (Array.isArray(b?.agents) ? b.agents : []).map((one) => ({ name: one?.name ?? "", keys: texts(one?.keys), words: texts(one?.["user-agents"]), refused: one?.action === "block", status: one?.status ?? AGENTS.status, scored: one?.scored !== false }));
  return { has: Boolean(b), scheme: b?.scheme === "http" ? "http" : "https", skew: b?.skew ?? AGENTS.skew, age: b?.["max-age"] ?? AGENTS.age, forward: b?.forward ?? "", impostor: b?.impostor?.action === "block" ? "block" : "detect", status: b?.impostor?.status ?? AGENTS.status, agents };
}
export function agentsText(s) {
  const whole = (value) => Math.trunc(Number(value));
  const lines = [];
  if (s.scheme === "http") lines.push('    scheme "http"');
  if (s.skew.trim() !== AGENTS.skew) lines.push(`    skew ${quote(s.skew.trim())}`);
  if (s.age.trim() !== AGENTS.age) lines.push(`    max-age ${quote(s.age.trim())}`);
  if (s.forward.trim()) lines.push(`    forward ${quote(s.forward.trim().toLowerCase())}`);
  if (s.impostor === "block") lines.push(`    impostor "block" status=${whole(s.status)}`);
  for (const one of s.agents) {
    const body = [...linesOf(one.keys).map((key) => `        key ${quote(key)}`), ...linesOf(one.words).map((word) => `        user-agent ${quote(word)}`)];
    if (one.refused) body.push(`        action "block" status=${whole(one.status)}`);
    if (!one.scored) body.push("        scored #false");
    lines.push(`    agent ${quote(one.name.trim())} {\n${body.join("\n")}\n    }`);
  }
  return `agents {\n${lines.join("\n")}\n}`;
}
export const applyAgents = (text, state) => put(text, "agents", agentsText(state));
export function checkAgents(s) {
  const problems = {};
  const set = (key, message) => (problems[key] ??= message);
  const seconds = (text, least, most) => {
    const ms = millis(text);
    return ms !== null && ms % 1000 === 0 && ms >= least * 1000 && ms <= most * 1000;
  };
  const refusal = (status) => Number.isInteger(Number(status)) && Number(status) >= 400 && Number(status) <= 599;
  if (!seconds(s.skew, 1, 300)) set("agents-skew", "1s to 5m, in whole seconds.");
  if (!seconds(s.age, 60, 7 * 86400)) set("agents-age", "1m to 168h, in whole seconds.");
  const forward = s.forward.trim().toLowerCase();
  if (forward && !(HEADER.test(forward) && forward.startsWith("x-") && forward.length <= AGENTS.header)) set("agents-forward", "A header that starts with x-, such as x-verified-agent, of at most 64 characters.");
  else if (PROXY_HEADER.test(forward)) set("agents-forward", "Proxies write this header. Name one that only this is for.");
  if (s.impostor === "block" && !refusal(s.status)) set("agents-status", "400 to 599.");
  if (!s.agents.length) set("agents-list", "Add an agent. A block without one does nothing.");
  if (s.agents.length > AGENTS.agents) set("agents-list", `At most ${AGENTS.agents} agents.`);
  const [names, keys, words] = [new Set(), new Set(), []];
  s.agents.forEach((one, index) => {
    const at = (part) => `agent-${index}-${part}`;
    const name = one.name.trim();
    if (!AGENT_NAME.test(name)) set(at("name"), "1 to 32 small letters, digits and -, starting with a letter or a digit.");
    else if (names.has(name)) set(at("name"), "Another agent has this name.");
    names.add(name);
    const own = linesOf(one.keys);
    if (!own.length) set(at("keys"), "An agent needs a key. Without one nothing says that a request is from it.");
    else if (own.length > AGENTS.keys) set(at("keys"), `At most ${AGENTS.keys} keys.`);
    for (const key of own) {
      if (!AGENT_KEY.test(key)) set(at("keys"), "Each line is the x of an Ed25519 public JWK: 43 characters of base64url without padding.");
      else if (keys.has(key)) set(at("keys"), "A key is named more than once in the block.");
      keys.add(key);
    }
    const said = linesOf(one.words);
    if (said.length > AGENTS.words) set(at("words"), `At most ${AGENTS.words} words.`);
    for (const word of said) {
      const small = word.toLowerCase();
      if (word.length < AGENTS.word[0] || word.length > AGENTS.word[1] || !AGENT_WORD.test(word)) set(at("words"), "Each line has 4 to 64 printable ASCII characters.");
      else if (words.some((known) => known.includes(small) || small.includes(known))) set(at("words"), "A word is, or is a part of, a word that is named already.");
      words.push(small);
    }
    if (one.refused && !refusal(one.status)) set(at("status"), "400 to 599.");
  });
  if (s.impostor === "block" && !words.length) set("agents-impostor", "No agent has a User-Agent word, so no request says that it is one. Give an agent a word first.");
  return problems;
}
