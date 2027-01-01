// The part of the Sequence flows page that needs no page: the text of a
// `flow` block, the checks that the compiler also makes, where the cards go
// and how the wires bend. Nothing here touches the document or the network,
// so tools/ui-test/flow-test.mjs runs it in Node as it is.

export const LIMITS = { flows: 16, steps: 32, lines: 4, required: 8, success: 8, id: 48, least: 10, most: 86400, at: 10000, pin: 3, values: 2, strikes: 16, gapLeast: 1, gapMinMost: 3600, gapMost: 86400, valueBytes: 256, header: 128, pointer: 256, budget: 65535, tries: 255, triesSteps: 4, guards: 4, open: 8, prefix: 256 };
/** Whether the replicas of the proxy share a journey, and what one does while the store is away. */
export const SCOPES = ["local", "global"];
export const STORE_ERRORS = ["local", "refuse"];
/** The kinds of part that tie a journey to a client. */
export const PINS = ["client-ip", "client-prefix", "header"];
/** The size of a card and the grid that positions snap to, in units of the canvas. */
export const CARD = { w: 180, h: 72, grid: 20, dx: 260, dy: 120, left: 40, top: 40 };
const ID = /^[a-z][a-z0-9-]{0,47}$/;
const MODES = ["shadow", "enforce"];
const BINDS = ["ticket", "subject"];
const CARRIERS = ["cookie", "header"];
/** A flow with more steps than this is left to the text. The compiler allows 32. */
const DRAWN = 128;
/** What keeps a route from being a step, by its key in the model. */
const HOLDS = ["cache-response", "aggregate-response", "ws-message"];

// The text.

/** The same rules as the rule form in builder.js. */
export const quote = (text) => `"${String(text).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t")}"`;

function skipString(text, at) {
  if (text.startsWith('"""', at)) {
    const end = text.indexOf('"""', at + 3);
    return end < 0 ? text.length : end + 3;
  }
  for (let i = at + 1; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 92) i += 1;
    else if (c === 34) return i + 1;
  }
  return text.length;
}
/** The end of a raw string that starts with hashes at `at`, or -1 when it is none. */
function skipRaw(text, at) {
  let hashes = 0;
  while (text.charCodeAt(at + hashes) === 35) hashes += 1;
  if (text.charCodeAt(at + hashes) !== 34) return -1;
  const close = `"${"#".repeat(hashes)}`;
  const end = text.indexOf(close, at + hashes + 1);
  return end < 0 ? text.length : end + close.length;
}
function skipComment(text, at) {
  let depth = 1;
  for (let i = at + 2; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 47 && text.charCodeAt(i + 1) === 42) (depth += 1), (i += 1);
    else if (c === 42 && text.charCodeAt(i + 1) === 47) {
      i += 1;
      if ((depth -= 1) === 0) return i + 1;
    }
  }
  return text.length;
}
const wordEnd = (c) => c === 32 || c === 9 || c === 13 || c === 10 || c === 59 || c === 123 || c === 125 || c === 61 || c === 34 || c === 40 || c === 41 || c === 92;

/**
 * The nodes at the top of a policy text with the place of each: `start` is
 * the first character of the node and `end` the one after its last. Strings
 * and comments are skipped, so a brace inside them does not count.
 */
export function topNodes(text) {
  const nodes = [];
  const size = text.length;
  let at = 0;
  let depth = 0;
  let start = -1;
  const close = (end) => {
    if (start >= 0) nodes.push({ start, end });
    start = -1;
  };
  while (at < size) {
    const c = text.charCodeAt(at);
    if (c === 32 || c === 9 || c === 13) {
      at += 1;
    } else if (c === 10 || c === 59) {
      if (depth === 0) close(at);
      at += 1;
    } else if (c === 47 && text.charCodeAt(at + 1) === 47) {
      const end = text.indexOf("\n", at);
      at = end < 0 ? size : end;
    } else if (c === 47 && text.charCodeAt(at + 1) === 42) {
      at = skipComment(text, at);
    } else if (c === 92) {
      // A backslash at the end of a line joins it with the next one.
      let next = at + 1;
      while (text.charCodeAt(next) === 32 || text.charCodeAt(next) === 9 || text.charCodeAt(next) === 13) next += 1;
      at = text.charCodeAt(next) === 10 ? next + 1 : at + 1;
    } else {
      if (start < 0 && depth === 0) start = at;
      if (c === 34) {
        at = skipString(text, at);
      } else if (c === 123) {
        depth += 1;
        at += 1;
      } else if (c === 125) {
        depth = Math.max(0, depth - 1);
        at += 1;
        if (depth === 0) close(at);
      } else if (c === 35) {
        const end = skipRaw(text, at);
        at = end < 0 ? at + 1 : end;
      } else {
        // A word. `r"..."` and `r#"..."#` are raw strings of the older syntax.
        if (c === 114) {
          const end = skipRaw(text, at + 1);
          if (end >= 0) {
            at = end;
            continue;
          }
        }
        at += 1;
        while (at < size && !wordEnd(text.charCodeAt(at)) && !(text.charCodeAt(at) === 47 && (text.charCodeAt(at + 1) === 47 || text.charCodeAt(at + 1) === 42))) at += 1;
      }
    }
  }
  close(size);
  return nodes;
}

class Unreadable extends Error {}

/** Reads one node with everything in it, or throws `Unreadable`. */
function reader(text, from, end) {
  let at = from;
  let comments = false;
  let deep = 0;
  const fail = (what) => {
    throw new Unreadable(what);
  };
  const code = () => (at < end ? text.charCodeAt(at) : -1);
  const blank = () => {
    for (;;) {
      const c = code();
      if (c === 32 || c === 9 || c === 13) {
        at += 1;
      } else if (c === 47 && text.charCodeAt(at + 1) === 47) {
        comments = true;
        const stop = text.indexOf("\n", at);
        at = stop < 0 || stop > end ? end : stop;
      } else if (c === 47 && text.charCodeAt(at + 1) === 42) {
        comments = true;
        at = Math.min(end, skipComment(text, at));
      } else if (c === 47 && text.charCodeAt(at + 1) === 45) {
        fail("a part that is switched off with /-");
      } else if (c === 92) {
        let next = at + 1;
        while (next < end && (text.charCodeAt(next) === 32 || text.charCodeAt(next) === 9 || text.charCodeAt(next) === 13)) next += 1;
        if (text.charCodeAt(next) !== 10) fail("a backslash that joins no lines");
        at = next + 1;
      } else {
        return;
      }
    }
  };
  const string = () => {
    if (text.startsWith('"""', at)) fail("a text over several lines");
    let out = "";
    at += 1;
    for (;;) {
      if (at >= end) fail("a text that does not end");
      const c = text[at];
      if (c === '"') {
        at += 1;
        return out;
      }
      if (c !== "\\") {
        out += c;
        at += 1;
        continue;
      }
      const next = text[at + 1];
      const plain = { n: "\n", r: "\r", t: "\t", "\\": "\\", '"': '"', b: "\b", f: "\f", s: " ", "/": "/" }[next];
      if (plain !== undefined) {
        out += plain;
        at += 2;
      } else if (next === "u") {
        const found = /^\{([0-9a-fA-F]{1,6})\}/.exec(text.slice(at + 2, at + 12));
        const point = found ? parseInt(found[1], 16) : -1;
        if (point < 0 || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) fail("a character code that is not valid");
        out += String.fromCodePoint(point);
        at += 2 + found[0].length;
      } else if (next === " " || next === "\t" || next === "\n" || next === "\r") {
        at += 1;
        while (at < end && /\s/.test(text[at])) at += 1;
      } else {
        fail("a text with an escape that is not known");
      }
    }
  };
  const raw = (hashAt) => {
    const stop = skipRaw(text, hashAt);
    if (stop < 0) return null;
    let hashes = 0;
    while (text.charCodeAt(hashAt + hashes) === 35) hashes += 1;
    if (stop > end || !text.endsWith(`"${"#".repeat(hashes)}`, stop)) fail("a text that does not end");
    const value = text.slice(hashAt + hashes + 1, stop - hashes - 1);
    at = stop;
    return value;
  };
  /** One value: a text, a whole number, or a word. */
  const value = () => {
    const c = code();
    if (c === 34) return { kind: "text", value: string() };
    if (c === 40) fail("a type in brackets");
    if (c === 35) {
      const found = raw(at);
      if (found !== null) return { kind: "text", value: found };
    }
    if (c === 114) {
      const found = raw(at + 1);
      if (found !== null) return { kind: "text", value: found };
    }
    const begin = at;
    while (at < end && !wordEnd(text.charCodeAt(at))) at += 1;
    const word = text.slice(begin, at);
    if (!word) fail(`the sign ${text[at] ?? "at its end"} where a value belongs`);
    if (/^[+-]?[0-9][0-9_]*$/.test(word)) return { kind: "number", value: Number(word.replace(/_/g, "")) };
    if (/^[+-]?\.?[0-9]/.test(word) || word.startsWith("#")) fail(`the value ${word}`);
    return { kind: "word", value: word };
  };
  const node = () => {
    const name = value();
    if (name.kind === "number") fail("a node that is named by a number");
    const made = { name: name.value, args: [], props: [], children: null };
    for (;;) {
      blank();
      const c = code();
      if (c === -1 || c === 125) break;
      if (c === 10 || c === 59) {
        at += 1;
        break;
      }
      if (c === 123) {
        // A flow is three blocks deep. More is not one, and would only use the stack.
        if ((deep += 1) > 4) fail("blocks inside blocks, deeper than a flow goes");
        at += 1;
        made.children = nodes();
        if (code() !== 125) fail("a brace that does not close");
        at += 1;
        deep -= 1;
        break;
      }
      if (c === 61) fail("an equals sign without a name");
      const one = value();
      if (code() === 61) {
        if (one.kind === "number") fail("a property that is named by a number");
        at += 1;
        made.props.push([one.value, value()]);
      } else {
        made.args.push(one);
      }
    }
    return made;
  };
  const nodes = () => {
    const list = [];
    for (;;) {
      blank();
      const c = code();
      if (c === -1 || c === 125) return list;
      if (c === 10 || c === 59) at += 1;
      else list.push(node());
    }
  };
  const first = node();
  blank();
  if (at < end) fail("text after its closing brace");
  return { node: first, comments };
}

function readFlow({ name, args, props, children }, comments) {
  const fail = (what) => {
    throw new Unreadable(what);
  };
  const text = (one, what) => (one && one.kind !== "number" ? one.value : fail(`${what} that is not a text`));
  const whole = (one, what) => (one && one.kind === "number" ? one.value : fail(`${what} that is not a whole number`));
  const only = (node, count) => {
    if (node.args.length !== count) fail(`a line ${node.name} with ${node.args.length} values in place of ${count}`);
    if (node.props.length) fail(`a line ${node.name} with the property ${node.props[0][0]}`);
    if (node.children) fail(`a line ${node.name} with a block`);
  };
  /** The properties of a node by name, each at most once, and only the ones allowed. */
  const named = (node, allowed) => {
    const out = {};
    for (const [key, value] of node.props) {
      if (!allowed.includes(key) || key in out) fail(`a line ${node.name} with the property ${key}`);
      out[key] = value;
    }
    if (node.children) fail(`a line ${node.name} with a block`);
    return out;
  };
  if (name !== "flow" || args.length !== 1 || props.length) fail("a first line that is not a name alone");
  if (!children) fail("no block");
  const flow = { id: text(args[0], "a name"), steps: [] };
  if (comments) flow.comments = true;
  const once = (key) => (key in flow ? fail(`two lines ${key}`) : key);
  for (const child of children) {
    if (["mode", "bind", "carrier", "expires", "decoy", "scope"].includes(child.name)) {
      only(child, 1);
      flow[once(child.name)] = text(child.args[0], `a ${child.name}`);
    } else if (child.name === "on-store-error") {
      only(child, 1);
      flow[once("onStoreError")] = text(child.args[0], "an on-store-error");
    } else if (child.name === "strikes") {
      only(child, 1);
      flow[once("strikes")] = whole(child.args[0], "a number of strikes");
    } else if (child.name === "budget") {
      only(child, 1);
      flow[once("budget")] = whole(child.args[0], "a budget");
    } else if (child.name === "guard") {
      if (child.args.length) fail("a guard with values");
      const own = {};
      for (const [key, value] of child.props) {
        if (!["path-prefix", "host"].includes(key) || key in own) fail(`a guard with the property ${key}`);
        own[key] = text(value, `a ${key}`);
      }
      if (!("path-prefix" in own)) fail("a guard without path-prefix");
      const guard = { prefix: own["path-prefix"], open: [] };
      if ("host" in own) guard.host = own.host;
      const parts = child.children ?? [];
      if (parts.some((part) => part.name !== "open" || part.props.length || part.children)) fail("a guard with a line that is not open");
      guard.open = parts.flatMap((part) => part.args.map((one) => text(one, "a route")));
      if (guard.open.length > 64) fail("a guard with more open routes than the editor draws");
      (flow.guards ??= []).push(guard);
      if (flow.guards.length > 16) fail("more guards than the editor draws");
    } else if (child.name === "pin") {
      const kind = text(child.args[0], "a kind of pin");
      if (!PINS.includes(kind)) fail(`a pin of the kind ${kind}`);
      const part = { kind };
      if (kind === "header") {
        if (child.args.length !== 2) fail("a pin header without one name");
        part.name = text(child.args[1], "a header name");
        named(child, []);
      } else if (kind === "client-prefix") {
        if (child.args.length !== 1) fail("a pin client-prefix with more than its kind");
        const lengths = named(child, ["v4", "v6"]);
        part.v4 = whole(lengths.v4, "a v4 length");
        part.v6 = whole(lengths.v6, "a v6 length");
      } else {
        if (child.args.length !== 1) fail("a pin client-ip with more than its kind");
        named(child, []);
      }
      (flow.pin ??= []).push(part);
      if (flow.pin.length > 8) fail("more pins than the editor draws");
    } else if (child.name === "reject") {
      if (child.args.length || child.children || child.props.length !== 1 || child.props[0][0] !== "status") fail("a line reject that is not status alone");
      flow[once("reject")] = { status: whole(child.props[0][1], "a status") };
    } else if (child.name === "step") {
      if (child.args.length !== 1) fail("a step without one name");
      const step = { id: text(child.args[0], "a step name"), route: "", after: [], once: false, end: false, success: [] };
      for (const [key, value] of child.props) {
        if (key !== "route" || step.route) fail(`a step with the property ${key}`);
        step.route = text(value, "a route");
      }
      const seen = new Set();
      for (const part of child.children ?? []) {
        if (part.name !== "after" && part.name !== "value" && seen.has(part.name)) fail(`a step with two lines ${part.name}`);
        seen.add(part.name);
        if (part.name === "gap") {
          if (part.args.length) fail("a line gap with values");
          const own = named(part, ["min", "max"]);
          step.gap = {};
          for (const key of ["min", "max"]) if (key in own) step.gap[key] = text(own[key], `a ${key}`);
          continue;
        }
        if (part.name === "value") {
          if (part.args.length !== 1) fail("a line value without one name");
          const own = named(part, ["header", "json"]);
          const keys = Object.keys(own);
          if (keys.length !== 1) fail("a line value without exactly one source");
          (step.values ??= []).push({ name: text(part.args[0], "a value name"), from: keys[0], source: text(own[keys[0]], "a source") });
          if (step.values.length > 8) fail("more values than the editor draws");
          continue;
        }
        if (part.props.length || part.children) fail(`a line ${part.name} with more than values`);
        if (part.name === "after") step.after.push(part.args.map((one) => text(one, "a requirement")));
        else if (part.name === "once" || part.name === "end") (only(part, 0), (step[part.name] = true));
        else if (part.name === "tries") (only(part, 1), (step.tries = whole(part.args[0], "a number of tries")));
        else if (part.name === "success") step.success = part.args.map((one) => whole(one, "a status"));
        else if (part.name === "at") (only(part, 2), (step.at = part.args.map((one) => whole(one, "a position"))));
        else fail(`a step with the line ${part.name}`);
      }
      if (step.after.length > 16 || step.after.some((line) => line.length > 64) || step.success.length > 64) fail(`a step with more requirements or statuses than the editor draws`);
      if (flow.steps.push(step) > DRAWN) fail(`more than ${DRAWN} steps`);
    } else {
      fail(`the line ${child.name}`);
    }
  }
  return flow;
}

const NAME = /(?:flow|"flow")(?=[\s"{;\\#]|$)/y;
const FIRST = /(?:flow|"flow")[ \t]+"((?:[^"\\\n]|\\.)*)"/y;

/**
 * The `flow` blocks of a policy text. Each has its place, its name and
 * either the flow or the reason why the editor cannot read it. A block that
 * cannot be read is never rewritten.
 */
export function flowBlocks(text) {
  const found = [];
  for (const { start, end } of topNodes(text)) {
    NAME.lastIndex = start;
    if (!NAME.test(text)) continue;
    const line = text.lastIndexOf("\n", start - 1) + 1;
    const before = text.slice(line, start);
    const block = { id: "", start, end, pad: /^[ \t]*$/.test(before) ? before : "", flow: null, error: null };
    FIRST.lastIndex = start;
    const named = FIRST.exec(text);
    if (named) {
      try {
        block.id = JSON.parse(`"${named[1]}"`);
      } catch {
        block.id = named[1];
      }
    }
    try {
      const { node, comments } = reader(text, start, end);
      block.flow = readFlow(node, comments);
      block.id = block.flow.id;
    } catch (error) {
      if (!(error instanceof Unreadable)) throw error;
      block.error = `This block has ${error.message}. The editor leaves it as it is. Change it in the text on the Policy page.`;
    }
    found.push(block);
  }
  return found;
}

const whole = (value) => (Number.isFinite(Number(value)) ? Math.trunc(Number(value)) : 0);

/** One `pin` line. */
export function pinText(part) {
  if (part.kind === "header") return `pin "header" ${quote(part.name ?? "")}`;
  if (part.kind === "client-prefix") return `pin "client-prefix" v4=${whole(part.v4)} v6=${whole(part.v6)}`;
  return `pin "client-ip"`;
}

/** The line of a guard: the prefix it closes, its host and the routes under it that stay open. */
export function guardText(guard) {
  const host = guard.host !== undefined && guard.host !== null && guard.host !== "" ? ` host=${quote(guard.host)}` : "";
  const open = (guard.open ?? []).length ? ` { open ${guard.open.map(quote).join(" ")} }` : "";
  return `guard path-prefix=${quote(guard.prefix ?? "")}${host}${open}`;
}

/** The text of a flow: 4 spaces, one line per step, the order of the reference. */
export function flowText(flow, pad = "") {
  const inside = `${pad}    `;
  const lines = [`${pad}flow ${quote(flow.id)} {`];
  for (const key of ["mode", "bind", "carrier", "expires"]) if (flow[key] !== undefined && flow[key] !== null) lines.push(`${inside}${key} ${quote(flow[key])}`);
  for (const part of flow.pin ?? []) lines.push(`${inside}${pinText(part)}`);
  if (flow.strikes !== undefined && flow.strikes !== null) lines.push(`${inside}strikes ${whole(flow.strikes)}`);
  if (flow.decoy !== undefined && flow.decoy !== null) lines.push(`${inside}decoy ${quote(flow.decoy)}`);
  if (flow.reject) lines.push(`${inside}reject status=${whole(flow.reject.status)}`);
  if (flow.scope !== undefined && flow.scope !== null && flow.scope !== "local") lines.push(`${inside}scope ${quote(flow.scope)}`);
  if (flow.onStoreError !== undefined && flow.onStoreError !== null) lines.push(`${inside}on-store-error ${quote(flow.onStoreError)}`);
  if (flow.budget !== undefined && flow.budget !== null) lines.push(`${inside}budget ${whole(flow.budget)}`);
  for (const guard of flow.guards ?? []) lines.push(`${inside}${guardText(guard)}`);
  for (const step of flow.steps) {
    const parts = [
      ...(step.after ?? []).map((line) => ["after", ...line.map(quote)].join(" ")),
      step.gap ? ["gap", ...["min", "max"].filter((key) => step.gap[key] !== undefined && step.gap[key] !== null).map((key) => `${key}=${quote(step.gap[key])}`)].join(" ") : "",
      ...(step.values ?? []).map((one) => `value ${quote(one.name)} ${one.from === "header" ? "header" : "json"}=${quote(one.source)}`),
      step.once ? "once" : "",
      step.end ? "end" : "",
      step.tries !== undefined && step.tries !== null ? `tries ${whole(step.tries)}` : "",
      step.success?.length ? `success ${step.success.map(whole).join(" ")}` : "",
      step.at ? `at ${whole(step.at[0])} ${whole(step.at[1])}` : "",
    ].filter(Boolean);
    lines.push(`${inside}step ${quote(step.id)} route=${quote(step.route)}${parts.length ? ` { ${parts.join("; ")} }` : ""}`);
  }
  lines.push(`${pad}}`);
  return lines.join("\n");
}

/**
 * Puts a flow into a policy text: in place of the block with the name
 * `replaces`, or after everything else. No other byte of the text changes.
 */
export function placeFlow(text, flow, replaces = flow.id) {
  const old = flowBlocks(text).find((one) => one.id === replaces);
  if (old) return text.slice(0, old.start) + flowText(flow, old.pad).slice(old.pad.length) + text.slice(old.end);
  const gap = text === "" || text.endsWith("\n\n") ? "" : text.endsWith("\n") ? "\n" : "\n\n";
  return `${text}${gap}${flowText(flow)}\n`;
}

/** Takes the block of a flow out of a policy text, with the line that it stood on. */
export function removeFlow(text, id) {
  const old = flowBlocks(text).find((one) => one.id === id);
  if (!old) return text;
  let before = text.slice(0, old.start - old.pad.length);
  let rest = text.slice(old.end);
  // Only when the block stood alone on its lines does the line go with it.
  if (old.pad.length || before === "" || before.endsWith("\n")) rest = rest.replace(/^[ \t]*\r?\n/, "");
  if (before.endsWith("\n\n") && (rest === "" || rest.startsWith("\n"))) before = before.slice(0, -1);
  return before + rest;
}

/**
 * The text without its flows. Each block leaves its line breaks, so a line
 * number of the rest stays what it is in the whole text.
 */
export function withoutFlows(text) {
  let out = "";
  let at = 0;
  for (const block of flowBlocks(text)) {
    out += text.slice(at, block.start) + text.slice(block.start, block.end).replace(/[^\n]/g, "");
    at = block.end;
  }
  return out + text.slice(at);
}

/** A key part of the model, as a pin of the editor. The model writes a part without a value as a bare word. */
function pinFromModel(part) {
  if (part === "client-ip" || part?.["client-ip"] !== undefined) return { kind: "client-ip" };
  if (part?.kind === "client-prefix" || part?.["client-prefix"]) {
    const own = part["client-prefix"] ?? part;
    return { kind: "client-prefix", v4: own.v4, v6: own.v6 };
  }
  if (part?.header !== undefined || part?.kind === "header") return { kind: "header", name: String(part.header ?? part.name ?? "") };
  return null;
}

/** A flow as the admin server returns it in the model of a policy. */
export function fromModel(flow) {
  const made = { id: String(flow.id ?? ""), mode: flow.mode, bind: flow.bind, carrier: flow.carrier, expires: flow.expires, steps: [] };
  if (flow.reject) made.reject = { status: flow.reject.status };
  if (Array.isArray(flow.pin) && flow.pin.length) made.pin = flow.pin.map(pinFromModel).filter(Boolean);
  if (flow.strikes !== undefined && flow.strikes !== null) made.strikes = flow.strikes;
  if (flow.decoy) made.decoy = String(flow.decoy);
  if (flow.scope && flow.scope !== "local") made.scope = String(flow.scope);
  if (flow["on-store-error"]) made.onStoreError = String(flow["on-store-error"]);
  if (flow.budget !== undefined && flow.budget !== null) made.budget = flow.budget;
  if (Array.isArray(flow.guards) && flow.guards.length) made.guards = flow.guards.map((guard) => ({ prefix: String(guard["path-prefix"] ?? ""), ...(guard.host ? { host: String(guard.host) } : {}), open: (guard.open ?? []).map(String) }));
  for (const step of flow.steps ?? []) {
    const one = { id: String(step.id ?? ""), route: String(step.route ?? ""), after: (step.after ?? []).map((line) => line.map(String)), once: Boolean(step.once), end: Boolean(step.end), success: [...(step.success ?? [])] };
    if (Array.isArray(step.at) && step.at.length === 2) one.at = [step.at[0], step.at[1]];
    if (step.tries !== undefined && step.tries !== null) one.tries = step.tries;
    if (step.gap && (step.gap.min || step.gap.max)) one.gap = { ...(step.gap.min ? { min: String(step.gap.min) } : {}), ...(step.gap.max ? { max: String(step.gap.max) } : {}) };
    const values = (step.values ?? []).map((value) => (value.header !== undefined ? { name: String(value.name), from: "header", source: String(value.header) } : value.json !== undefined ? { name: String(value.name), from: "json", source: String(value.json) } : null)).filter(Boolean);
    if (values.length) one.values = values;
    made.steps.push(one);
  }
  return made;
}

// The checks. They mirror the compiler, so a card is marked before the
// admin server is asked. The admin server still decides.

/** Whether a text can be the name of a flow or of a step. */
export const isName = (text) => ID.test(String(text ?? ""));

/** Seconds of a duration such as 15m, or the reason why it is none. */
export function seconds(text) {
  const found = /^([0-9]{1,12})(ms|s|m|h)$/.exec(String(text ?? ""));
  if (!found) return { reason: "A duration is a whole number and s, m or h, such as 15m." };
  const ms = Number(found[1]) * { ms: 1, s: 1000, m: 60_000, h: 3_600_000 }[found[2]];
  if (ms % 1000) return { reason: "A journey lasts whole seconds." };
  if (ms < LIMITS.least * 1000 || ms > LIMITS.most * 1000) return { reason: "A journey lasts 10 seconds to 24 hours." };
  return { seconds: ms / 1000 };
}

/** What the editor says of a route without a method. The compiler refuses a step on such a route. */
export const EVERY_METHOD = "This route matches every method. A step needs a route that names its method.";

/** Why a route cannot be a step, or null. `route` is a route of the model. */
export function held(route) {
  const key = HOLDS.find((one) => route?.[one]);
  if (key) return `It has ${key}, so it cannot be a step.`;
  // A route without a method takes every method. A GET or a HEAD that the application answers would then complete the step.
  return route?.match?.methods?.length ? null : EVERY_METHOD;
}

/** For each step the lines of its requirements as indices. A name without a step is -1. */
function needs(flow) {
  const index = new Map();
  flow.steps.forEach((step, at) => index.has(step.id) || index.set(step.id, at));
  return flow.steps.map((step) => (step.after ?? []).map((line) => line.map((name) => index.get(name) ?? -1)));
}

/** Which steps a journey can ever reach. */
function reachable(lines) {
  const can = lines.map((own) => own.length === 0);
  for (let changed = true; changed; ) {
    changed = false;
    lines.forEach((own, at) => {
      if (!can[at] && own.some((line) => line.length > 0 && line.every((need) => need >= 0 && need !== at && can[need]))) changed = can[at] = true;
    });
  }
  return can;
}

/** Whether step `from` waits for step `to`, directly or through other steps. */
export function waitsFor(flow, from, to) {
  const lines = needs(flow);
  const seen = new Set();
  const walk = (at) => {
    if (at === to) return true;
    if (at < 0 || seen.has(at)) return false;
    seen.add(at);
    return lines[at].some((line) => line.some(walk));
  };
  return lines[from]?.some((line) => line.some(walk)) ?? false;
}

/**
 * Why step `to` cannot require step `from`, in a few words, or null.
 * `line` is the alternative that gets it, or "new" for one more.
 */
export function refusal(flow, from, to, line) {
  if (from === to) return "A step cannot require itself";
  const [source, target] = [flow.steps[from], flow.steps[to]];
  if (!source || !target) return "No such step";
  if (waitsFor(flow, from, to)) return `Would make a cycle: ${source.id} already waits for ${target.id}`;
  if (line === "new") {
    if (!target.after.length) return null;
    if (target.after.length >= LIMITS.lines) return `A step has at most ${LIMITS.lines} alternatives`;
    if (target.after.some((one) => one.length === 1 && one[0] === source.id)) return "Already an alternative";
    return null;
  }
  const own = target.after[line] ?? [];
  if (own.includes(source.id)) return "Already required";
  if (own.length >= LIMITS.required) return `An alternative names at most ${LIMITS.required} steps`;
  return null;
}

/** Seconds of a duration for a gap: whole seconds, with the bounds given, or the reason why not. */
export function gapSeconds(text, least, most) {
  const found = /^([0-9]{1,12})(s|m|h)$/.exec(String(text ?? ""));
  if (!found) return { reason: "A time is a whole number and s, m or h, such as 90s or 10m." };
  const value = Number(found[1]) * { s: 1, m: 60, h: 3600 }[found[2]];
  if (value < least || value > most) return { reason: `This time is ${least}s to ${most}s here.` };
  return { seconds: value };
}

const HEADER = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;

/** The checks of what a flow says about the client: pin, strikes, decoy. They mirror the compiler. */
function checkSettings(flow, say) {
  const pin = flow.pin ?? [];
  if (pin.length > LIMITS.pin) say(null, "pin", `A flow has at most ${LIMITS.pin} pin parts.`);
  pin.forEach((part) => {
    if (!PINS.includes(part.kind)) say(null, "pin", "A pin part is the client address, the client prefix or a header.");
    else if (part.kind === "header" && !HEADER.test(part.name ?? "")) say(null, "pin", "A header name has 1 to 128 letters, digits or the signs of a header name.");
    else if (part.kind === "client-prefix" && !(Number.isInteger(part.v4) && part.v4 >= 1 && part.v4 <= 32 && Number.isInteger(part.v6) && part.v6 >= 1 && part.v6 <= 128)) say(null, "pin", "A prefix is 1 to 32 bits for an IPv4 address and 1 to 128 for an IPv6 address.");
  });
  if (pin.some((part, at) => pin.findIndex((other) => pinText(other) === pinText(part)) !== at)) say(null, "pin", "Two pin parts are the same.");
  if (flow.strikes !== undefined && flow.strikes !== null && !(Number.isInteger(flow.strikes) && flow.strikes >= 1 && flow.strikes <= LIMITS.strikes)) say(null, "strikes", `Strikes are 1 to ${LIMITS.strikes}.`);
  if (flow.decoy !== undefined && flow.decoy !== null) {
    if (!ID.test(flow.decoy)) say(null, "decoy", "The decoy is the name of an upstream: small letters, digits and dashes.");
    if (flow.reject) say(null, "decoy", "A flow has a decoy or a status of refusal, not both.");
  }
  const names = new Set((flow.steps ?? []).flatMap((step) => (step.values ?? []).map((one) => one.name)));
  if (names.size > LIMITS.values) say(null, "values", `A flow has at most ${LIMITS.values} value names.`);
  checkShared(flow, say);
}

/** Whether a text has a control character, which no path and no host has. */
const hasControl = (text) => [...text].some((sign) => sign.codePointAt(0) < 32 || sign.codePointAt(0) === 127);
/** A host as the compiler takes it for a guard: 1 to 253 bytes, no slash, space, at sign or control character. */
const isHost = (text) => text.length >= 1 && new TextEncoder().encode(text).length <= 253 && !/[/ @]/.test(text) && !hasControl(text);

/** The checks of the scope, the budget, the tries and the guards of a flow. They mirror the compiler. */
function checkShared(flow, say) {
  const set = (value) => value !== undefined && value !== null;
  if (set(flow.scope) && !SCOPES.includes(flow.scope)) say(null, "scope", "A flow is kept by each proxy alone or shared by all of them.");
  if (set(flow.onStoreError)) {
    if (!STORE_ERRORS.includes(flow.onStoreError)) say(null, "scope", "While the store is away a proxy decides alone or refuses.");
    else if (flow.scope !== "global") say(null, "scope", "Only a flow that the proxies share says what happens while the store is away.");
  }
  if (set(flow.budget) && !(Number.isInteger(flow.budget) && flow.budget >= 1 && flow.budget <= LIMITS.budget)) say(null, "budget", `A budget is 1 to ${LIMITS.budget} requests.`);
  const counted = (flow.steps ?? []).filter((step) => set(step.tries));
  if (counted.length > LIMITS.triesSteps) say(null, "tries", `At most ${LIMITS.triesSteps} steps of a flow count their tries.`);
  const guards = flow.guards ?? [];
  if (guards.length > LIMITS.guards) say(null, "guards", `A flow has at most ${LIMITS.guards} guards.`);
  guards.forEach((guard, at) => {
    const prefix = String(guard.prefix ?? "");
    const where = `Guard ${at + 1}`;
    if (!prefix.startsWith("/")) say(null, "guards", `${where}: the path starts with a slash, such as /checkout.`);
    else if (new TextEncoder().encode(prefix).length > LIMITS.prefix || hasControl(prefix)) say(null, "guards", `${where}: the path has at most ${LIMITS.prefix} bytes and no control character.`);
    if (set(guard.host) && !isHost(String(guard.host))) say(null, "guards", `${where}: the host is a name such as shop.example.com, without a scheme or a path.`);
    const open = guard.open ?? [];
    if (open.length > LIMITS.open) say(null, "guards", `${where}: at most ${LIMITS.open} routes stay open.`);
    if (open.some((route, i) => open.indexOf(route) !== i)) say(null, "guards", `${where}: a route is listed twice.`);
  });
}

/** The checks of the gap and the values of one step. */
function checkStep(flow, step, at, say) {
  if (step.gap) {
    const { min, max } = step.gap;
    const hasMin = min !== undefined && min !== "";
    const hasMax = max !== undefined && max !== "";
    const expires = seconds(flow.expires).seconds;
    if (!(step.after ?? []).length) say(at, "gap", "An entry step has no gap: there is no step before it to measure from.");
    if (!hasMin && !hasMax) say(at, "gap", "A gap needs a least time, a most time or both.");
    const low = hasMin ? gapSeconds(min, LIMITS.gapLeast, LIMITS.gapMinMost) : null;
    const high = hasMax ? gapSeconds(max, LIMITS.gapLeast, Math.min(LIMITS.gapMost, expires ?? LIMITS.gapMost)) : null;
    if (low?.reason) say(at, "gap", `The least time: ${low.reason}`);
    if (high?.reason) say(at, "gap", `The most time: ${high.reason}${expires ? ` It cannot be more than the ${flow.expires} of the journey.` : ""}`);
    if (low?.seconds !== undefined && high?.seconds !== undefined && low.seconds >= high.seconds) say(at, "gap", "The least time is below the most time.");
  }
  if (step.tries !== undefined && step.tries !== null) {
    if (!(Number.isInteger(step.tries) && step.tries >= 1 && step.tries <= LIMITS.tries)) say(at, "tries", `Tries are 1 to ${LIMITS.tries} requests.`);
    if (!(step.after ?? []).length) say(at, "tries", "An entry step counts no tries: every request on it may start a journey.");
  }
  const values = step.values ?? [];
  if (values.length > LIMITS.values) say(at, "values", `A step has at most ${LIMITS.values} values.`);
  values.forEach((one) => {
    if (!ID.test(one.name ?? "")) say(at, "values", "A value name has small letters, digits and dashes. It starts with a letter.");
    else if (values.filter((other) => other.name === one.name).length > 1) say(at, "values", `The value ${one.name} is read twice in one step.`);
    if (one.from === "header" && !HEADER.test(one.source ?? "")) say(at, "values", "A header name has 1 to 128 letters, digits or the signs of a header name.");
    if (one.from === "json" && !(String(one.source ?? "").startsWith("/") && one.source.length <= LIMITS.pointer)) say(at, "values", "A JSON pointer starts with a slash, such as /cart_id.");
    if (one.from !== "header" && one.from !== "json") say(at, "values", "A value is read from a header or from the JSON body.");
  });
}

/**
 * The problems of a flow. `step` is the index of the step that a problem
 * belongs to, or null for the flow. `wires` are requirements to mark, each
 * as [step that requires, line, step that is required].
 *
 * `routes` are the routes of the policy from its model, or null when they
 * are not known. `others` are the other flows of the same text.
 */
export function validate(flow, { routes = null, others = [] } = {}) {
  const problems = [];
  const say = (step, field, message, wires) => problems.push({ step, field, message, ...(wires ? { wires } : {}) });
  if (!flow.id) say(null, "id", "Give the flow a name.");
  else if (!ID.test(flow.id)) say(null, "id", "A name has 1 to 48 characters: small letters, digits and dashes. It starts with a letter.");
  else if (others.some((one) => one.id === flow.id)) say(null, "id", `Another flow is called ${flow.id}.`);
  if (others.length + 1 > LIMITS.flows) say(null, "id", `A policy has at most ${LIMITS.flows} flows.`);
  if (!MODES.includes(flow.mode)) say(null, "mode", "Choose a mode: shadow or enforce.");
  if (flow.bind !== undefined && !BINDS.includes(flow.bind)) say(null, "bind", "A journey is bound to the ticket or to the subject.");
  if (flow.carrier !== undefined && !CARRIERS.includes(flow.carrier)) say(null, "carrier", "The ticket travels in a cookie or in a header.");
  if (flow.expires === undefined || flow.expires === "") say(null, "expires", "Say when a journey expires, such as 15m.");
  else if (seconds(flow.expires).reason) say(null, "expires", seconds(flow.expires).reason);
  if (flow.reject && !(Number.isInteger(flow.reject.status) && flow.reject.status >= 400 && flow.reject.status <= 499)) say(null, "reject", "The status of a refusal is 400 to 499.");
  checkSettings(flow, say);
  if (!flow.steps.length) say(null, "steps", "A flow needs at least one step.");
  if (flow.steps.length > LIMITS.steps) say(null, "steps", `A flow has at most ${LIMITS.steps} steps.`);

  const known = routes && new Map(routes.map((route) => [route.id, route]));
  const elsewhere = new Map(others.flatMap((other) => (other.steps ?? []).map((step) => [step.route, other.id])));
  const names = new Map();
  const taken = new Map();
  const lines = needs(flow);
  const broken = new Set();
  flow.steps.forEach((step, at) => {
    if (!step.id) say(at, "id", "Give the step a name.");
    else if (!ID.test(step.id)) say(at, "id", "A name has 1 to 48 characters: small letters, digits and dashes. It starts with a letter.");
    else if (names.has(step.id)) say(at, "id", `Another step is called ${step.id}.`);
    names.set(step.id, names.get(step.id) ?? at);
    if (!step.route) say(at, "route", "Choose a route for this step.");
    else if (taken.has(step.route)) say(at, "route", `Route ${step.route} is also the step ${flow.steps[taken.get(step.route)].id}. A route is a step once.`);
    else if (elsewhere.has(step.route)) say(at, "route", `Route ${step.route} is a step of the flow ${elsewhere.get(step.route)}. A route belongs to one flow.`);
    else if (known && !known.has(step.route)) say(at, "route", `The policy has no route ${step.route}.`);
    else if (known && held(known.get(step.route)) === EVERY_METHOD) say(at, "route", `Route ${step.route} matches every method. A step needs a route that names its method.`);
    else if (known && held(known.get(step.route))) say(at, "route", `Route ${step.route} cannot be a step. ${held(known.get(step.route))}`);
    if (step.route && !taken.has(step.route)) taken.set(step.route, at);
    const after = step.after ?? [];
    if (after.length > LIMITS.lines) say(at, "after", `A step has at most ${LIMITS.lines} alternatives.`);
    after.forEach((line, row) => {
      if (!line.length) (say(at, "after", "An alternative names at least one step."), broken.add(at));
      if (line.length > LIMITS.required) say(at, "after", `An alternative names at most ${LIMITS.required} steps.`);
      line.forEach((name, column) => {
        const need = lines[at][row][column];
        if (line.indexOf(name) < column) return say(at, "after", `An alternative names ${name || "a step without a name"} twice.`);
        if (need === at) (say(at, "after", "A step cannot require itself.", [[at, row, at]]), broken.add(at));
        else if (need < 0) (say(at, "after", `It requires ${name || "a step without a name"}, and there is no such step.`), broken.add(at));
      });
    });
    const success = step.success ?? [];
    if (success.length > LIMITS.success) say(at, "success", `A step has at most ${LIMITS.success} success statuses.`);
    if (success.some((status) => !Number.isInteger(status) || status < 100 || status > 599)) say(at, "success", "A success status is 100 to 599.");
    checkStep(flow, step, at, say);
    if (step.at && !step.at.every((value) => Number.isInteger(value) && value >= 0 && value <= LIMITS.at)) say(at, "at", `A position is 0 to ${LIMITS.at}.`);
  });

  if (known) (flow.guards ?? []).forEach((guard, at) => [...new Set(guard.open ?? [])].forEach((route) => !known.has(route) && say(null, "guards", `Guard ${at + 1}: the policy has no route ${route}.`)));
  if (flow.steps.length && !lines.some((own) => own.length === 0)) say(null, "steps", "No step can start a journey. One step has to be without a requirement.");
  const can = reachable(lines);
  // Without a step to start from nothing can run, and one message says so.
  const stuck = can.some(Boolean) ? flow.steps.map((_, at) => at).filter((at) => !can[at] && !broken.has(at)) : [];
  // A step that waits for itself through others names the circle. Another
  // one names the step that it waits for in vain.
  for (const at of stuck) {
    const circle = waitsFor(flow, at, at);
    const waits = lines[at].flat().filter((need) => need >= 0 && !can[need]);
    const wires = lines[at].flatMap((line, row) => line.filter((need) => need >= 0 && !can[need]).map((need) => [at, row, need]));
    const named = [...new Set(waits)].map((need) => flow.steps[need].id).join(", ");
    if (circle) say(at, "after", `It can never run: it waits for ${named}, which waits for it in a circle.`, wires);
    else say(at, "after", `It can never run: it waits for ${named}, which can never run.`, wires);
  }
  return problems;
}

/**
 * What is allowed and has no effect, per step. The compiler only warns
 * about these, and the admin server does not pass its warnings on.
 */
export function hints(flow) {
  const out = flow.steps.flatMap((step, at) => (step.once && !(step.after ?? []).length ? [{ step: at, message: "Once has no effect on a step without a requirement: such a step always passes." }] : []));
  if (flow.decoy && flow.mode !== "enforce") out.push({ step: null, message: "A decoy answers a refused request only in enforce mode. In shadow mode nothing is refused." });
  if (flow.strikes && flow.mode !== "enforce") out.push({ step: null, message: "In shadow mode strikes are counted and nothing is refused or locked." });
  if (Number.isInteger(flow.budget) && flow.steps.length && flow.budget < honest(flow).length - 1) out.push({ step: null, message: `The budget of ${flow.budget} is used up before a client that does every step in order is done.` });
  if ((flow.guards ?? []).length && flow.mode !== "enforce") out.push({ step: null, message: "In shadow mode a guard records a request beside the steps and refuses nothing." });
  return out;
}

/** The requirements of a step in words: "after start and confirm, or after cancel". */
export function inWords(step) {
  const lines = (step.after ?? []).filter((line) => line.length);
  if (!lines.length) return "at any time";
  const list = (names) => (names.length > 2 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names.join(" and "));
  return lines.map((line) => `after ${list(line)}`).join(", or ");
}

/** A name for a new step of a route, free in the flow. */
export function stepName(route, flow) {
  let base = String(route).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  // A route of the flow often starts with its name: checkout-start is start.
  if (flow.id && base.startsWith(`${flow.id}-`) && base.length > flow.id.length + 1) base = base.slice(flow.id.length + 1);
  if (!/^[a-z]/.test(base)) base = `step-${base}`.replace(/-$/, "");
  return freeName(base.slice(0, 40), flow.steps.map((step) => step.id));
}
export function freeName(base, taken) {
  if (!taken.includes(base)) return base;
  for (let n = 2; ; n += 1) if (!taken.includes(`${base}-${n}`)) return `${base}-${n}`;
}

// Where the cards go.

export const snap = (value) => Math.min(LIMITS.at, Math.max(0, Math.round(value / CARD.grid) * CARD.grid));
const overlaps = (a, b) => Math.abs(a[0] - b[0]) < CARD.w + CARD.grid && Math.abs(a[1] - b[1]) < CARD.h + CARD.grid;

/**
 * A place for every step: the layer of a step is the longest way to it from
 * a step without requirement, layers go from left to right, and the cards of
 * a layer are ordered by the mean place of what they connect to, so that
 * few wires cross. The same flow always gets the same places.
 */
export function layout(flow) {
  const count = flow.steps.length;
  const lines = needs(flow);
  // The steps before a step, without the ways that close a circle.
  const before = lines.map(() => []);
  const state = new Array(count).fill(0);
  const visit = (at) => {
    state[at] = 1;
    for (const need of new Set(lines[at].flat())) {
      if (need < 0 || need === at || state[need] === 1) continue;
      before[at].push(need);
      if (state[need] === 0) visit(need);
    }
    state[at] = 2;
  };
  for (let at = 0; at < count; at += 1) if (state[at] === 0) visit(at);
  const layer = new Array(count).fill(-1);
  const depth = (at) => (layer[at] >= 0 ? layer[at] : (layer[at] = before[at].length ? 1 + Math.max(...before[at].map(depth)) : 0));
  for (let at = 0; at < count; at += 1) depth(at);
  const after = before.map(() => []);
  before.forEach((list, at) => list.forEach((need) => after[need].push(at)));
  const layers = [];
  layer.forEach((own, at) => (layers[own] ??= []).push(at));
  const place = new Array(count).fill(0);
  const number = (list) => list.forEach((at, row) => (place[at] = row));
  layers.forEach(number);
  const mean = (near) => (at) => (near[at].length ? near[at].reduce((sum, other) => sum + place[other], 0) / near[at].length : place[at]);
  const order = (list, near) => {
    const weight = new Map(list.map((at) => [at, mean(near)(at)]));
    list.sort((a, b) => weight.get(a) - weight.get(b) || place[a] - place[b] || a - b);
    number(list);
  };
  for (let round = 0; round < 4; round += 1) {
    for (let at = 1; at < layers.length; at += 1) order(layers[at], before);
    for (let at = layers.length - 2; at >= 0; at -= 1) order(layers[at], after);
  }
  const tallest = Math.max(1, ...layers.map((list) => list.length));
  const out = new Array(count);
  layers.forEach((list, column) => {
    const top = CARD.top + ((tallest - list.length) * CARD.dy) / 2;
    list.forEach((at, row) => (out[at] = [snap(CARD.left + column * CARD.dx), snap(top + row * CARD.dy)]));
  });
  return out;
}

/** The nearest free place at or under `near`, for a new card. */
export function freePlace(taken, near) {
  const spot = [snap(near[0]), snap(near[1])];
  for (let tries = 0; tries < 400 && taken.some((one) => overlaps(one, spot)); tries += 1) {
    spot[1] += CARD.dy;
    if (spot[1] > LIMITS.at - CARD.h) spot.splice(0, 2, snap(spot[0] + CARD.dx), CARD.top);
  }
  return spot;
}

/**
 * Where each card is drawn: where the text says, and by `layout` for a
 * flow whose text says nothing. A step without a place in a flow that has
 * some gets the nearest free one.
 */
export function positions(flow) {
  const fits = (at) => Array.isArray(at) && at.length === 2 && at.every((value) => Number.isFinite(value));
  const drawn = layout(flow);
  if (!flow.steps.some((step) => fits(step.at))) return drawn;
  const out = flow.steps.map((step) => (fits(step.at) ? [snap(step.at[0]), snap(step.at[1])] : null));
  out.forEach((spot, at) => {
    if (!spot) out[at] = freePlace(out.filter(Boolean), drawn[at]);
  });
  return out;
}

// The wires.

/** The height at which each alternative of a step enters its card. */
export const ports = (step) => {
  const count = Math.max(1, (step.after ?? []).length);
  return Array.from({ length: count }, (_, line) => Math.round((CARD.h * (line + 1)) / (count + 1)));
};

/** The ports of one step by alternative, for the lines of `needs`. */
function portsFor(step, lines, places, to) {
  const slots = ports(step);
  const mean = lines.map((line) => {
    const tops = line.filter((need) => need >= 0 && need !== to).map((need) => places[need][1]);
    return tops.length ? tops.reduce((sum, top) => sum + top, 0) / tops.length : Infinity;
  });
  const order = lines.map((_, line) => line).sort((a, b) => mean[a] - mean[b] || a - b);
  const out = [...slots];
  order.forEach((line, slot) => (out[line] = slots[slot]));
  return out;
}
/**
 * The height of the port of each alternative of step `to`. The alternative
 * whose steps lie higher on the canvas gets the higher port, so that the
 * wires into a card do not cross each other.
 */
export const portsOf = (flow, places, to) => portsFor(flow.steps[to], needs(flow)[to], places, to);

const cubic = (p, t) => {
  const u = 1 - t;
  return [u * u * u * p[0][0] + 3 * u * u * t * p[1][0] + 3 * u * t * t * p[2][0] + t * t * t * p[3][0], u * u * u * p[0][1] + 3 * u * u * t * p[1][1] + 3 * u * t * t * p[2][1] + t * t * t * p[3][1]];
};
const SAMPLES = 20;
/** Points along a list of curves. A curve is four points. */
const along = (curves) => curves.flatMap((curve) => Array.from({ length: SAMPLES + 1 }, (_, at) => cubic(curve, at / SAMPLES)));
const inside = (point, card, room) => point[0] > card[0] - room && point[0] < card[0] + CARD.w + room && point[1] > card[1] - room && point[1] < card[1] + CARD.h + room;
const fixed = (value) => String(Math.round(value * 10) / 10);
const pathText = (curves) => curves.map((c, at) => `${at ? "" : `M${fixed(c[0][0])} ${fixed(c[0][1])}`}C${c.slice(1).map((p) => `${fixed(p[0])} ${fixed(p[1])}`).join(" ")}`).join("");

/**
 * The arrowhead of a wire, in the direction of the journey. Every wire comes
 * into its port from the left, so the head points right. `tip` and `base`
 * are how far left of the port they are, `half` is half its height.
 */
export const ARROW = { tip: 7, base: 15, half: 4 };

/**
 * A path in two parts for a line with little room. The last part of a path
 * tells the steps of a journey apart, so the first part is the one to cut.
 * A `*` or `/` at the end stays with the last part.
 */
export function splitPath(path) {
  const text = String(path ?? "");
  const end = /\/?\*?$/.exec(text)[0].length;
  const slash = text.lastIndexOf("/", text.length - end - 1);
  return slash > 0 ? [text.slice(0, slash), text.slice(slash)] : ["", text];
}

/**
 * The way of one wire from the right edge of the card at `from` to the
 * point `port`: one curve, or three around the cards in `others` that the
 * one curve would go through. `head` is its arrowhead before the port.
 */
export function wire(from, port, others = []) {
  // The line ends in the base of its arrowhead, and the tip stops before the port.
  const to = [port[0] - ARROW.base + 1, port[1]];
  const head = `M${port[0] - ARROW.tip} ${port[1]}L${port[0] - ARROW.base} ${port[1] - ARROW.half}L${port[0] - ARROW.base} ${port[1] + ARROW.half}Z`;
  const start = [from[0] + CARD.w, from[1] + CARD.h / 2];
  const reach = to[0] - start[0];
  const pull = reach >= 0 ? Math.min(140, Math.max(40, reach / 2)) : Math.min(260, 90 + -reach / 4);
  const one = [[start, [start[0] + pull, start[1]], [to[0] - pull, to[1]], to]];
  const hit = (curves) => others.filter((card) => along(curves).some((point) => inside(point, card, 6)));
  let blocked = reach > 0 ? hit(one) : [];
  if (!blocked.length) return { d: pathText(one), head, curves: one, clear: true };
  // Over or under what is in the way, whichever is the shorter way round.
  let best = null;
  for (let tries = 0; tries < 3 && blocked.length; tries += 1) {
    const top = Math.min(...blocked.map((card) => card[1])) - 26;
    const bottom = Math.max(...blocked.map((card) => card[1] + CARD.h)) + 26;
    const left = Math.min(...blocked.map((card) => card[0]));
    const right = Math.max(...blocked.map((card) => card[0] + CARD.w));
    const made = [top, bottom].map((level) => {
      // Up or down before the first card in the way, straight past, and back.
      const a = [Math.max(left - 24, start[0] + 24), level];
      const b = [Math.min(right + 24, to[0] - 24), level];
      const [rise, fall] = [(a[0] - start[0]) / 2, (to[0] - b[0]) / 2];
      const third = (b[0] - a[0]) / 3;
      const curves = [
        [start, [start[0] + rise, start[1]], [a[0] - rise, level], a],
        [a, [a[0] + third, level], [b[0] - third, level], b],
        [b, [b[0] + fall, level], [to[0] - fall, to[1]], to],
      ];
      return { curves, blocked: hit(curves), length: Math.abs(level - start[1]) + Math.abs(level - to[1]) };
    });
    made.sort((a, b) => a.blocked.length - b.blocked.length || a.length - b.length);
    best = made[0];
    blocked = best.blocked.length ? [...new Set([...blocked, ...best.blocked])] : [];
  }
  return { d: pathText(best.curves), head, curves: best.curves, clear: !best.blocked.length };
}

/** The point halfway along a wire, for a note on it. `curves` are the curves of `wire`. */
export function midpoint(curves) {
  const curve = curves[Math.floor(curves.length / 2)];
  return cubic(curve, 0.5);
}

/** A gap in few words: "2s to 10m", "at least 2s", "at most 10m". */
export function gapWords(gap) {
  if (!gap) return "";
  const [min, max] = [gap.min, gap.max];
  if (min && max) return `${min} to ${max}`;
  if (min) return `at least ${min}`;
  return max ? `at most ${max}` : "";
}

/**
 * Every wire of a flow. One per requirement: `to` requires `from` in its
 * alternative `line`. The wires of one alternative meet in one port, and
 * each alternative has a port of its own.
 */
export function wires(flow, places) {
  const lines = needs(flow);
  const out = [];
  flow.steps.forEach((step, to) => {
    const heights = portsFor(step, lines[to], places, to);
    lines[to].forEach((line, row) => {
      for (const from of new Set(line)) {
        if (from < 0 || from === to) continue;
        const others = places.filter((_, at) => at !== from && at !== to);
        const end = [places[to][0], places[to][1] + heights[row]];
        out.push({ from, to, line: row, ...wire(places[from], end, others) });
      }
    });
  });
  return out;
}

/** The box that holds every card, for the Fit button. */
export function extent(places) {
  if (!places.length) return { x: 0, y: 0, w: CARD.w * 2, h: CARD.h * 2 };
  const xs = places.map((spot) => spot[0]);
  const ys = places.map((spot) => spot[1]);
  const [x, y] = [Math.min(...xs), Math.min(...ys)];
  return { x, y, w: Math.max(...xs) + CARD.w - x, h: Math.max(...ys) + CARD.h - y };
}

// Starting points. The operator picks the routes.

/**
 * Each shape is a set of steps with rules that fit the journey. `ask` says
 * which route the step wants. Values read from `/cart_id` and the like are
 * guesses at a name: the operator changes the source to the one of the
 * application.
 */
const shapes = {
  checkout: {
    id: "checkout",
    title: "Checkout",
    text: "A cart, an address, a confirmation and one payment. The cart cannot change on the way.",
    flow: { expires: "30m", strikes: 3, pin: [{ kind: "client-prefix", v4: 24, v6: 56 }] },
    steps: [
      { id: "cart", ask: "The route that creates or opens the cart.", values: [{ name: "cart", from: "json", source: "/cart_id" }] },
      { id: "address", after: ["cart"], ask: "The route that takes the delivery address.", values: [{ name: "cart", from: "json", source: "/cart_id" }] },
      { id: "confirm", after: ["address"], gap: { min: "2s" }, ask: "The route that shows the total and asks to confirm.", values: [{ name: "cart", from: "json", source: "/cart_id" }] },
      { id: "pay", after: ["confirm"], once: true, end: true, gap: { min: "2s", max: "20m" }, ask: "The route that takes the payment.", values: [{ name: "cart", from: "json", source: "/cart_id" }] },
    ],
  },
  "sign-in": {
    id: "sign-in",
    title: "Sign-in with a second factor",
    text: "A password, then a code, then the session. A person needs a moment between the two.",
    flow: { expires: "10m", strikes: 5, pin: [{ kind: "client-prefix", v4: 24, v6: 56 }] },
    steps: [
      { id: "password", ask: "The route that checks the password.", values: [{ name: "account", from: "json", source: "/username" }] },
      { id: "second-factor", after: ["password"], once: true, gap: { min: "1s", max: "5m" }, ask: "The route that checks the code.", values: [{ name: "account", from: "json", source: "/username" }] },
      { id: "session", after: ["second-factor"], once: true, end: true, ask: "The route that opens the session." },
    ],
  },
  "password-reset": {
    id: "password-reset",
    title: "Password reset",
    text: "A request, the link from the mail, and a new password once. The account cannot change on the way.",
    flow: { expires: "1h", strikes: 3 },
    steps: [
      { id: "request", ask: "The route that asks for a reset mail.", values: [{ name: "account", from: "json", source: "/email" }] },
      { id: "open-link", after: ["request"], gap: { min: "5s" }, ask: "The route that the link of the mail opens." },
      { id: "new-password", after: ["open-link"], once: true, end: true, gap: { min: "2s" }, ask: "The route that sets the new password.", values: [{ name: "account", from: "json", source: "/email" }] },
    ],
  },
  payout: {
    id: "payout",
    title: "Payout with approval",
    text: "A payout is created, approved by somebody and released once. It can also be rejected. The approver is another person, so there is no pin.",
    flow: { expires: "24h", strikes: 3 },
    steps: [
      { id: "create", ask: "The route that creates the payout.", values: [{ name: "payout", from: "json", source: "/payout_id" }] },
      { id: "approve", after: ["create"], once: true, gap: { min: "10s" }, ask: "The route that approves the payout.", values: [{ name: "payout", from: "json", source: "/payout_id" }] },
      { id: "release", after: ["approve"], once: true, end: true, gap: { min: "2s" }, ask: "The route that releases the money.", values: [{ name: "payout", from: "json", source: "/payout_id" }] },
      { id: "reject", after: ["create"], once: true, end: true, ask: "The route that rejects the payout." },
    ],
  },
  "sign-up": {
    id: "sign-up",
    title: "Sign-up with verification",
    text: "A sign-up, the check of the address, a profile and the activation. The mail may be opened on another device, so there is no pin.",
    flow: { expires: "1h", strikes: 5 },
    steps: [
      { id: "sign-up", ask: "The route that creates the account.", values: [{ name: "account", from: "json", source: "/email" }] },
      { id: "verify", after: ["sign-up"], once: true, gap: { min: "5s" }, ask: "The route that checks the code of the mail." },
      { id: "profile", after: ["verify"], ask: "The route that saves the profile." },
      { id: "activate", after: ["profile"], once: true, end: true, ask: "The route that activates the account." },
    ],
  },
};
export const TEMPLATES = Object.values(shapes).map(({ id, title, text }) => ({ id, title, text }));

/** A new flow, empty or from a template, with a name that `taken` does not hold. */
export function fresh(template, taken = []) {
  const shape = shapes[template];
  const flow = { id: freeName(shape?.id ?? "flow", taken), mode: "shadow", bind: "ticket", carrier: "cookie", expires: shape?.flow.expires ?? "15m", steps: [] };
  if (shape?.flow.strikes) flow.strikes = shape.flow.strikes;
  if (shape?.flow.pin) flow.pin = shape.flow.pin.map((part) => ({ ...part }));
  for (const one of shape?.steps ?? []) {
    const step = { id: one.id, route: "", after: (one.after ?? []).map((name) => [name]), once: Boolean(one.once), end: Boolean(one.end), success: [], ask: one.ask };
    if (one.gap) step.gap = { ...one.gap };
    if (one.values) step.values = one.values.map((value) => ({ ...value }));
    flow.steps.push(step);
  }
  layout(flow).forEach((spot, at) => (flow.steps[at].at = spot));
  return flow;
}

/** A flow that one page hands to the editor of the next: pasted text, or a proposal from traffic. */
export const handoff = { flow: null };

/** The first flow of a pasted text, or the reason why there is none. Nothing is written. */
export function readPasted(text) {
  const raw = String(text ?? "");
  if (raw.length > 65536) return { reason: "The text is longer than a flow block can be." };
  const blocks = flowBlocks(raw);
  if (!blocks.length) return { reason: "The text has no flow block. A block starts with flow and a name in quotes." };
  if (blocks.length > 1) return { reason: "The text has more than one flow block. Paste one." };
  if (!blocks[0].flow) return { reason: blocks[0].error };
  return { flow: blocks[0].flow };
}

// The simulator and the numbers.

export const CAUSES = {
  "no-journey": "The request came without a ticket of a journey.",
  forged: "The ticket was not made by this proxy, or it was changed.",
  shape: "The ticket belongs to an older shape of this flow.",
  expired: "The journey took longer than the flow allows.",
  actor: "The ticket belongs to another subject than the one of the token.",
  ended: "The journey had ended.",
  repeated: "The step ran before in this journey and runs once.",
  "out-of-sequence": "A step that has to come first is not complete.",
  "too-early": "The client came faster than a person does: less time passed since the step before than the gap allows.",
  "too-late": "The client came back after the longest time that the gap allows.",
  mismatch: "The request carries another value than the one that the journey started with, or none.",
  locked: "The journey collected its strikes, so every step after the first is refused.",
  exhausted: "The journey used up the tries of this step or the budget of the flow.",
  outside: "The path is closed by a guard of the flow and is none of its steps.",
  store: "The shared store did not answer, and the flow refuses a counted step without it.",
};
/** What the client did wrong, as one sentence for the operator. */
export const DID = {
  "no-journey": "The client sent no ticket, or the ticket of a journey that is gone.",
  forged: "The client sent a ticket that this proxy did not make, or changed one.",
  shape: "The client sent a ticket of an older shape of this flow.",
  expired: "The client took longer than the flow allows.",
  actor: "A request of a journey came from another client than the one that started it.",
  ended: "The client went on after the journey had ended.",
  repeated: "The client called a once step a second time.",
  "out-of-sequence": "The client skipped a step.",
  "too-early": "The client was faster than the least time of the gap, as a script is.",
  "too-late": "The client waited longer than the most time of the gap.",
  mismatch: "The client changed a value that the journey had fixed, such as the cart or the account.",
  locked: "The client kept breaking the order until the journey was locked.",
  exhausted: "The client sent more requests than one journey may, as a script that guesses does.",
  outside: "The client called a path beside the steps of the flow.",
  store: "The client did nothing wrong: the shared store was away.",
};
export const didText = (cause) => DID[cause] ?? causeText(cause);
/** A cause in words, also one that this page does not know yet. */
export const causeText = (cause) => CAUSES[cause] ?? `The cause is ${cause}.`;

/**
 * The script of the simulator as the admin server takes it. A row is a step
 * with a status, a wait or the loss of the ticket. A wait and a loss count
 * for the step that follows them. `left` says how many rows follow no step.
 * A step row may carry `values` (name to text) and a `client` from 0 to 3.
 */
export function script(rows) {
  const events = [];
  let wait = 0;
  let lost = false;
  for (const row of rows) {
    if (row.kind === "wait") wait = Math.min(86400, wait + Math.max(0, Math.trunc(Number(row.seconds) || 0)));
    else if (row.kind === "lose") lost = true;
    else {
      const status = Math.trunc(Number(row.status) || 0);
      const event = { step: row.step, status: status >= 100 && status <= 599 ? status : 200, wait_s: wait, fresh: lost };
      const values = Object.entries(row.values ?? {}).filter(([name, text]) => name && String(text) !== "").slice(0, LIMITS.values);
      if (values.length) event.values = Object.fromEntries(values.map(([name, text]) => [name, String(text).slice(0, LIMITS.valueBytes)]));
      const client = Math.trunc(Number(row.client) || 0);
      if (client > 0) event.client = Math.min(3, client);
      events.push(event);
      wait = 0;
      lost = false;
    }
  }
  return { events, left: wait > 0 || lost };
}

/** The value names of a flow, in the order of its steps. */
export const valueNames = (flow) => [...new Set(flow.steps.flatMap((step) => (step.values ?? []).map((one) => one.name)))].filter(Boolean);

/** The steps of an honest client, in an order that the flow allows, without the ones after an end. */
/**
 * Whether the step `at`, at the place `index` of the honest path, can be sent
 * until the budget of the flow is used up: it runs more than once, it does
 * not end the journey, and its own tries last longer than the budget does.
 */
function loops(flow, at, index) {
  const step = flow.steps[at];
  return !step.once && !step.end && (!Number.isInteger(step.tries) || step.tries > flow.budget - (index - 1));
}

/** The rows of a script that the simulator takes. */
const ROWS = 64;

function honest(flow) {
  const lines = needs(flow);
  const done = new Set();
  const path = [];
  for (let again = true; again && path.length < flow.steps.length; ) {
    again = false;
    for (let at = 0; at < flow.steps.length && !again; at += 1) {
      if (done.has(at)) continue;
      const open = !lines[at].length || lines[at].some((line) => line.length && line.every((need) => need >= 0 && done.has(need)));
      if (!open) continue;
      done.add(at);
      path.push(at);
      again = true;
      if (flow.steps[at].end) return path;
    }
  }
  return path;
}

/**
 * Scripts that are ready to run: the honest path and seven clients that do
 * something wrong. A script that the flow gives no ground for has a `reason`
 * and no rows.
 */
export function readyScripts(flow) {
  const path = honest(flow);
  const names = valueNames(flow);
  const sample = Object.fromEntries(names.map((name) => [name, `${name}-1001`]));
  const gapOf = (step) => {
    const min = gapSeconds(step.gap?.min, 1, 3600).seconds ?? 0;
    return Math.min(86400, min + (min ? 1 : 0));
  };
  const take = (at, extra = {}) => {
    const step = flow.steps[at];
    const values = Object.fromEntries((step.values ?? []).map((one) => [one.name, sample[one.name]]));
    return { kind: "step", step: step.id, status: 200, ...(Object.keys(values).length ? { values } : {}), ...extra };
  };
  const walk = (index, extra) => (index === path[0] ? [take(index, extra)] : [{ kind: "wait", seconds: gapOf(flow.steps[index]) }, take(index, extra)].filter((row) => row.kind !== "wait" || row.seconds > 0));
  const honestRows = path.flatMap((at) => walk(at, {}));
  const out = [];
  const add = (id, title, about, rows, reason) => out.push({ id, title, about, rows: reason ? [] : rows, reason: reason ?? null });
  const few = path.length < 2 ? "The flow needs two steps that can run one after the other." : null;
  add("honest", "The honest path", "A client that does every step in order and waits as long as each gap asks. Nothing is refused.", honestRows, path.length ? null : "The flow has no step that can start a journey.");
  add("skip", "A skipped step", "A client that leaves out the second step and goes straight to the one after it.", path.length < 3 ? [] : [...walk(path[0], {}), ...walk(path[2], {})], path.length < 3 ? "The honest path has fewer than three steps, so nothing can be skipped." : null);
  const onceAt = path.findIndex((at) => flow.steps[at].once);
  add("replay", "A replay of a once step", "A client that sends a once step again after it completed.", onceAt < 0 ? [] : [...path.slice(0, onceAt + 1).flatMap((at) => walk(at, {})), ...walk(path[onceAt], {})], onceAt < 0 ? "No step on the honest path is marked once." : null);
  const fastable = path.some((at) => flow.steps[at].gap?.min);
  add("fast", "A bot that is too fast", "A client that sends every step at once, with no wait at all.", path.map((at) => take(at, {})), fastable ? null : "No step has a least time in its gap.");
  add("stolen", "A stolen ticket", "Another client continues a journey that the first one started, with the ticket of the first.", path.length < 2 ? [] : [take(path[0], {}), ...walk(path[1], { client: 1 })], !(flow.pin ?? []).length ? "The flow has no pin, so a ticket belongs to whoever holds it." : few);
  const swapAt = path.findLastIndex((at) => (flow.steps[at].values ?? []).length);
  const first = path.findIndex((at) => (flow.steps[at].values ?? []).length);
  add(
    "swapped",
    "A swapped value",
    "A client that starts with one value and changes it in a later step.",
    swapAt < 0 || swapAt === first ? [] : [...path.slice(0, swapAt).flatMap((at) => walk(at, {})), ...walk(path[swapAt], { values: Object.fromEntries((flow.steps[path[swapAt]].values ?? []).map((one) => [one.name, `${one.name}-9999`])) })],
    !names.length ? "No step reads a value." : swapAt === first ? "Only one step on the honest path reads a value." : null,
  );
  // A request that the application refuses, such as a wrong code, still counts.
  const again = (at, count) => (count > 0 ? [...walk(at, { status: 401 }), ...Array.from({ length: count - 1 }, () => take(at, { status: 401 }))] : []);
  const long = "The count is higher than a script has rows.";
  const triedAt = path.findIndex((at, index) => index > 0 && Number.isInteger(flow.steps[at].tries));
  const tried = triedAt < 0 ? [] : [...path.slice(0, triedAt).flatMap((at) => walk(at, {})), ...again(path[triedAt], flow.steps[path[triedAt]].tries + 1)];
  add("guess", "A client that guesses", "A client that sends one step again and again, as a script does with a code or a password.", tried, triedAt < 0 ? "No step on the honest path counts its tries." : tried.length > ROWS ? long : null);
  const loopAt = path.findIndex((at, index) => index > 0 && loops(flow, at, index));
  const left = Number.isInteger(flow.budget) && loopAt > 0 ? flow.budget - (loopAt - 1) : 0;
  const loop = left > 0 ? [...path.slice(0, loopAt).flatMap((at) => walk(at, {})), ...again(path[loopAt], left + 1)] : [];
  add(
    "endless",
    "A journey without an end",
    "A client that keeps one journey open and sends requests in it until the budget is used up.",
    loop,
    !Number.isInteger(flow.budget) ? "The flow has no budget." : loopAt < 0 ? "No step on the honest path can be sent again often enough." : left <= 0 ? "The budget is used up before the step that the script would repeat." : loop.length > ROWS ? long : null,
  );
  return out;
}

// A case for the test kit.

/** A JSON body that has `text` at a JSON Pointer. A pointer that names no member gives null. */
function bodyAt(body, pointer, text) {
  const names = String(pointer ?? "").split("/").slice(1).map((name) => name.replace(/~1/g, "/").replace(/~0/g, "~"));
  if (!names.length || names.some((name) => name === "__proto__")) return null;
  let at = body;
  names.forEach((name, index) => {
    if (index === names.length - 1) at[name] = text;
    else at = at[name] = at[name] && typeof at[name] === "object" ? at[name] : {};
  });
  return body;
}

/**
 * The flow as a case file of testkit/test.py: the honest path, and requests
 * out of order that the flow has to refuse. `routes` are the routes of the
 * model of the same policy. The kit sends the case to a proxy that runs the
 * policy, so it shows what the proxy does and not what the text says.
 *
 * `problems` names what the case cannot know, such as the token of a flow
 * that is bound to a subject. A flow without a path that can start gives no
 * steps.
 */
export function kitCase(flow, routes = [], version = null) {
  const path = honest(flow);
  const lines = needs(flow);
  const header = flow.carrier === "header";
  const cookie = `__Host-arkgate-flow-${flow.id}`;
  const carried = header ? { headers: { "arkgate-flow": "${ticket}" } } : { cookies: { [cookie]: "${ticket}" } };
  const keeps = { ticket: header ? { header: "arkgate-flow" } : { cookie } };
  const noTicket = [header ? "arkgate-flow" : "set-cookie"];
  const status = flow.reject?.status ?? 403;
  const enforced = flow.mode === "enforce";
  const problems = [];
  const said = (text) => problems.includes(text) || problems.push(text);
  const sample = (name) => `${name}-1001`;

  const request = (at, ticket) => {
    const step = flow.steps[at];
    const route = routes.find((one) => one.id === step.route);
    const match = route?.match ?? {};
    if (!route) said(`The route ${step.route} of step ${step.id} is not in the policy.`);
    const out = { method: match.methods?.[0] ?? "POST", path: match.path ?? match["path-prefix"] ?? "/" };
    const headers = {};
    if (match.host) headers.Host = String(match.host).replace(/\*/g, "www");
    if (flow.bind === "subject") headers.Authorization = "Bearer PUT-A-TOKEN-HERE";
    let body = null;
    for (const one of step.values ?? []) {
      if (one.from === "header") headers[one.source] = sample(one.name);
      else if (!(body = bodyAt(body ?? {}, one.source, sample(one.name)))) said(`The value ${one.name} of step ${step.id} has a pointer that this case cannot fill.`);
    }
    if (ticket && header) headers["arkgate-flow"] = carried.headers["arkgate-flow"];
    if (Object.keys(headers).length) out.headers = headers;
    if (ticket && !header) out.cookies = carried.cookies;
    if (body) out.json = body;
    return out;
  };
  const wait = (at) => {
    const least = gapSeconds(flow.steps[at].gap?.min, 1, 3600).seconds ?? 0;
    return least ? { wait: least + 1 } : {};
  };
  const passes = (at, first, what) => ({ name: `${what}: step ${flow.steps[at].id} passes${first ? " and starts a journey" : ""}`, ...(first ? {} : wait(at)), request: request(at, !first), save: keeps, expect: { "status-not": [status] } });
  const refused = (at, ticket, what) => ({ name: `${what}: step ${flow.steps[at].id} is refused`, request: request(at, ticket), expect: flow.decoy ? { no_header: noTicket } : { status, no_header: noTicket } });
  const walk = (count, what) => path.slice(0, count).map((at, index) => passes(at, index === 0, what));

  /** Requests that use up the tries of a step and the budget of the flow, each in a journey of its own. */
  const counted = () => {
    const out = [];
    const most = 20;
    const repeatable = (at) => !flow.steps[at].once && !flow.steps[at].end;
    const tried = path.findIndex((at, index) => index > 0 && Number.isInteger(flow.steps[at].tries) && repeatable(at));
    if (tried > 0) {
      const at = path[tried];
      const tries = flow.steps[at].tries;
      const what = `${tries} tries`;
      if (tries > most) said(`Step ${flow.steps[at].id} allows ${tries} tries. The case sends no more than ${most} requests to use a count up.`);
      else out.push(...walk(tried, what), ...Array.from({ length: tries }, () => passes(at, false, what)), refused(at, true, "one try more than the step allows"));
    }
    if (Number.isInteger(flow.budget)) {
      const loop = path.findIndex((at, index) => index > 0 && loops(flow, at, index));
      // The request that starts a journey is not one of its budget.
      const left = flow.budget - (loop - 1);
      const what = `a budget of ${flow.budget}`;
      if (loop < 0) said("No step of the flow can be sent again often enough, so the case does not use the budget up.");
      else if (left <= 0) said("The budget is used up before a client that does every step in order is done.");
      else if (left > most) said(`The budget is ${flow.budget} requests. The case sends no more than ${most} requests to use a count up.`);
      else out.push(...walk(loop, what), ...Array.from({ length: left }, () => passes(path[loop], false, what)), refused(path[loop], true, "one request more than the budget"));
    }
    return out;
  };
  /** Whether a route takes a path, as far as its match of a path says. */
  const takes = (route, at) => (route.match?.path !== undefined ? route.match.path === at : at.startsWith(route.match?.["path-prefix"] ?? "/"));
  /** A request on a path under a guard that is no step and not open. */
  const beside = (guard) => {
    const prefix = String(guard.prefix ?? "/");
    const at = `${prefix}${prefix.endsWith("/") ? "" : "/"}arkgate-testkit-outside`;
    const inside = new Set([...flow.steps.map((step) => step.route), ...(guard.open ?? [])]);
    const found = routes.filter((route) => takes(route, at));
    const route = found.find((one) => !inside.has(one.id));
    const out = { method: route?.match?.methods?.[0] ?? "GET", path: at };
    const host = guard.host ?? route?.match?.host;
    if (host) out.headers = { Host: String(host).replace(/\*/g, "www") };
    // Which route the proxy chooses for the path is its decision. Where the
    // case cannot tell, it checks only that the request got no success.
    const sure = route && !found.some((one) => inside.has(one.id)) && !flow.decoy;
    if (!sure && !flow.decoy) said(`The case cannot tell which route takes ${at}, so it checks only that the request is not answered with a success.`);
    return { name: `beside the steps: ${at} is refused`, request: out, expect: sure ? { status, no_header: noTicket } : flow.decoy ? { no_header: noTicket } : { "status-not": [200, 201, 202, 204], no_header: noTicket } };
  };

  const steps = [];
  if (path.length) {
    steps.push(...walk(path.length, "in order"));
    if (enforced) {
      const last = path[path.length - 1];
      if (flow.steps[last].end || flow.steps[last].once) steps.push(refused(last, true, flow.steps[last].end ? "again after the journey is over" : "a second time"));
      const later = path.find((at) => lines[at].length);
      if (later !== undefined) steps.push(refused(later, false, "without a ticket"));
      // A step that the first step alone does not open, sent right after the first.
      const done = new Set([path[0]]);
      const closed = path.slice(2).find((at) => !lines[at].some((line) => line.length && line.every((need) => done.has(need))) && lines[at].length);
      if (closed !== undefined) steps.push(...walk(1, "a step left out"), refused(closed, true, "a step left out"));
      steps.push(...counted());
    }
  } else said("The flow has no step that can start a journey.");
  if (enforced) steps.push(...(flow.guards ?? []).map(beside));
  if (flow.bind === "subject") said("The flow is bound to a subject. Put a valid token of one user in place of PUT-A-TOKEN-HERE.");
  if (flow.decoy && enforced) said("A refused request goes to the decoy, so the case checks only that it gets no ticket.");
  if (!enforced) said("The flow is in shadow mode and refuses nothing, so the case has the honest path only.");
  const about = `Flow ${flow.id}${version ? ` of policy version ${version}` : ""}: every step in order, then requests out of order. A step passes when the application answers it with a success.`;
  return { case: { about, ...(flow.bind === "subject" ? { first: "Put a valid token of one user in place of PUT-A-TOKEN-HERE in this file." } : {}), steps }, problems };
}

const sentence = (text) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`;

/**
 * Puts each problem that the admin server found in a policy text where it
 * belongs: `steps` by the index of a step of `flow`, `flow` for the flow
 * itself, `elsewhere` for the rest of the policy. A problem names its place
 * as `flow "<id>" step "<id>"`, or only has a line, which is then counted
 * inside the block as `flowText` wrote it.
 */
export function sortProblems(problems, whole, flow) {
  const out = { ok: false, steps: new Map(), flow: [], elsewhere: [] };
  const block = flowBlocks(whole).find((one) => one.id === flow.id);
  const first = block ? whole.slice(0, block.start).split("\n").length : -1;
  const lines = block ? whole.slice(block.start, block.end).split("\n").length : 0;
  const settings = ["mode", "bind", "carrier", "expires", "strikes", "decoy", "reject"].filter((key) => flow[key] !== undefined && flow[key] !== null).length + (flow.pin ?? []).length;
  const toStep = (index, message) => {
    // The compiler talks about a route without a name. The page says what to do.
    const said = !flow.steps[index].route && /^route "" /.test(message) ? "Choose a route for this step." : sentence(message);
    out.steps.set(index, [...(out.steps.get(index) ?? []), said]);
  };
  const unquote = (text) => {
    try {
      return JSON.parse(`"${text}"`);
    } catch {
      return text;
    }
  };
  for (const one of problems ?? []) {
    const message = String(one.message ?? "");
    const found = /^flow "((?:[^"\\]|\\.)*)"(?: step "((?:[^"\\]|\\.)*)")?$/.exec(String(one.location ?? ""));
    const mine = found && unquote(found[1]) === flow.id;
    // Steps that share a name share what is said about it: the location cannot tell them apart.
    const named = mine && found[2] !== undefined ? flow.steps.map((step, index) => (step.id === unquote(found[2]) ? index : -1)).filter((index) => index >= 0) : [];
    const line = Number(one.line) || 0;
    const inside = block && line >= first && line < first + lines ? line - first - 1 - settings : null;
    if (named.length) named.forEach((index) => toStep(index, message));
    else if (mine) out.flow.push(sentence(message));
    else if (inside !== null && inside >= 0 && inside < flow.steps.length) toStep(inside, message);
    else if (inside !== null) out.flow.push(sentence(message));
    else out.elsewhere.push({ location: one.location, line: one.line, message: sentence(message) });
  }
  return out;
}

/** The address of the Events page for the requests of a flow, or of one step of it. */
export function eventsAddress(flow, step, last = 86400) {
  const parts = new URLSearchParams();
  parts.set("last", String(last));
  parts.append("f", JSON.stringify(["flow", "is", flow]));
  if (step !== undefined && step !== null) parts.append("f", JSON.stringify(["flow_step", "is", step]));
  return `#/events?${parts}`;
}
