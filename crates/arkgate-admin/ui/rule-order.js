// The rules of a policy text, as places in the text, and the operations that
// move, switch off, copy and remove one rule. No import: the Rules page and
// the tests in Node use the same file.
//
// The text stays what is proposed and approved. Every operation changes the
// bytes of the rule that it names and of no other, and checks that before it
// returns. A rule that is switched off is written as line comments: each of
// its lines gets the marker `//- ` after the indentation. The parser of the
// policy skips a comment at no cost, where a slashdash makes it read the
// block twice and caps how many there can be. A rule that someone wrote behind
// the slashdash (`/-`) is shown as off too, and switching it on removes the
// slashdash.

export class Refused extends Error {}

const SPACES = new Set([9, 32, 0xa0, 0x1680, 0x202f, 0x205f, 0x3000, 0xfeff]);
for (let code = 0x2000; code <= 0x200a; code += 1) SPACES.add(code);
const NEWLINE = (code) => code === 10 || code === 13;
const SLASH = 47;
const STAR = 42;

/** The text cannot be read as a policy document. */
export class ScanError extends Error {
  constructor(message, at) {
    super(message);
    this.at = at;
  }
}

// A reader of KDL (version 2) that finds nodes, their words and their places.
// It reads only as much as the rules need: names, arguments, properties and
// children, with comments, slashdashes, raw and multi line strings.

function unescape(body, at) {
  let out = "";
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i];
    if (c !== "\\") {
      out += c;
      continue;
    }
    i += 1;
    const e = body[i];
    if (e === "n") out += "\n";
    else if (e === "r") out += "\r";
    else if (e === "t") out += "\t";
    else if (e === "b") out += "\b";
    else if (e === "f") out += "\f";
    else if (e === "s") out += " ";
    else if (e === '"' || e === "\\") out += e;
    else if (e === "u") {
      const end = body.indexOf("}", i);
      const hex = body.slice(i + 2, end);
      if (body[i + 1] !== "{" || end < 0 || !/^[0-9a-fA-F]{1,6}$/.test(hex)) throw new ScanError("a bad escape in a string", at);
      const code = parseInt(hex, 16);
      if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) throw new ScanError("a bad escape in a string", at);
      out += String.fromCodePoint(code);
      i = end;
    } else if (e === " " || e === "\t" || e === "\n" || e === "\r") {
      while (i + 1 < body.length && /[ \t\r\n]/.test(body[i + 1])) i += 1;
    } else throw new ScanError("a bad escape in a string", at);
  }
  return out;
}

function reader(text) {
  const n = text.length;
  const at = (i) => text.charCodeAt(i);
  const fail = (message, i) => {
    throw new ScanError(message, i);
  };
  const newline = (i) => (at(i) === 13 && at(i + 1) === 10 ? i + 2 : i + 1);
  const lineEnd = (i) => {
    while (i < n && !NEWLINE(at(i))) i += 1;
    return i;
  };
  const block = (i) => {
    let depth = 0;
    const from = i;
    while (i < n) {
      if (at(i) === SLASH && at(i + 1) === STAR) (depth += 1), (i += 2);
      else if (at(i) === STAR && at(i + 1) === SLASH) {
        depth -= 1;
        i += 2;
        if (!depth) return i;
      } else i += 1;
    }
    return fail("a comment that is not closed", from);
  };
  /** Spaces, comments with `/* *\/` and line continuations: the space inside a node. */
  const spaces = (i) => {
    for (;;) {
      const c = at(i);
      if (SPACES.has(c)) i += 1;
      else if (c === SLASH && at(i + 1) === STAR) i = block(i);
      else if (c === 92) {
        let j = i + 1;
        for (;;) {
          if (SPACES.has(at(j))) j += 1;
          else if (at(j) === SLASH && at(j + 1) === STAR) j = block(j);
          else break;
        }
        if (at(j) === SLASH && at(j + 1) === SLASH) j = lineEnd(j);
        if (!NEWLINE(at(j))) fail("a backslash that does not end the line", i);
        i = newline(j);
      } else return i;
    }
  };
  /** Space, line breaks, comments and stray semicolons: the space between nodes. */
  const lines = (i) => {
    for (;;) {
      i = spaces(i);
      const c = at(i);
      if (NEWLINE(c)) i = newline(i);
      else if (c === 59) i += 1;
      else if (c === SLASH && at(i + 1) === SLASH) i = lineEnd(i);
      else return i;
    }
  };
  const string = (i) => {
    let hashes = 0;
    let j = i;
    while (at(j) === 35) (hashes += 1), (j += 1);
    if (at(j) !== 34) return null;
    const multi = text.startsWith('"""', j);
    const quotes = multi ? 3 : 1;
    let k = j + quotes;
    let close;
    if (hashes) {
      close = '"'.repeat(quotes) + "#".repeat(hashes);
      k = text.indexOf(close, k);
      if (k < 0) fail("a string that is not closed", i);
    } else {
      for (;;) {
        if (k >= n) fail("a string that is not closed", i);
        if (at(k) === 92) k += 2;
        else if (multi ? text.startsWith('"""', k) : at(k) === 34) break;
        else if (!multi && NEWLINE(at(k))) fail("a line break in a string", k);
        else k += 1;
      }
      close = '"'.repeat(quotes);
    }
    let body = text.slice(j + quotes, k);
    if (multi) {
      const parts = body.split(/\r\n|\n|\r/);
      const indent = /^[ \t]*$/.test(parts.at(-1)) ? parts.at(-1) : null;
      if (parts.length < 2 || parts[0].trim() !== "" || indent === null) fail("a multi line string with a bad layout", i);
      body = parts.slice(1, -1).map((one) => (one.startsWith(indent) ? one.slice(indent.length) : one.trim() === "" ? "" : one)).join("\n");
    }
    return { start: i, end: k + close.length, value: hashes ? body : unescape(body, i), kind: "string" };
  };
  const BARE_STOP = new Set([40, 41, 123, 125, 91, 93, 61, 59, 34, 92, SLASH]);
  const bare = (i) => {
    let j = i;
    if (at(j) === 35) j += 1;
    while (j < n && !SPACES.has(at(j)) && !NEWLINE(at(j)) && !BARE_STOP.has(at(j))) j += 1;
    if (j === i) fail("a character that cannot start a word", i);
    return { start: i, end: j, value: text.slice(i, j), kind: "word" };
  };
  const annotation = (i) => {
    if (at(i) !== 40) return i;
    const close = text.indexOf(")", i);
    if (close < 0 || /[\n\r]/.test(text.slice(i, close))) fail("a type that is not closed", i);
    return spaces(close + 1);
  };
  const word = (i) => {
    const typed = annotation(i);
    const one = string(typed) ?? bare(typed);
    return { ...one, start: i, typed: typed !== i };
  };
  const terminator = (i, inBlock) => {
    const j = spaces(i);
    const c = at(j);
    if (j >= n || NEWLINE(c) || c === 59 || (c === SLASH && at(j + 1) === SLASH)) return j;
    if (c === 125 && inBlock) return j;
    return fail("something after the end of a node", j);
  };
  const node = (i, depth) => {
    if (depth > 100) fail("nodes inside nodes more than 100 deep", i);
    const start = i;
    const found = { slash: false, slashAt: -1, comments: false, hidden: false, typed: false, args: [], props: [], children: null, open: -1, close: -1 };
    if (at(i) === SLASH && at(i + 1) === 45) {
      found.slash = true;
      found.slashAt = i;
      i = lines(i + 2);
    }
    found.nameAt = i;
    const name = word(i);
    found.name = name.value;
    found.typed = name.typed;
    let last = name.end;
    i = name.end;
    for (;;) {
      const here = spaces(i);
      const c = at(here);
      if (here >= n || NEWLINE(c) || c === 59 || c === 125 || (c === SLASH && at(here + 1) === SLASH)) break;
      i = here;
      if (c === SLASH && at(i + 1) === 45) {
        found.hidden = true;
        i = spaces(i + 2);
        if (at(i) === 123) {
          i = children(i, depth + 1).close + 1;
        } else {
          const first = word(i);
          let after = spaces(first.end);
          if (at(after) === 61) after = word(spaces(after + 1)).end;
          else after = first.end;
          i = after;
        }
        last = i;
        continue;
      }
      if (c === 123) {
        if (found.children) fail("two blocks in one node", i);
        const kids = children(i, depth + 1);
        found.children = kids.list;
        found.open = i;
        found.close = kids.close;
        i = kids.close + 1;
        last = i;
        continue;
      }
      if (found.children) fail("a word after the block of a node", i);
      const first = word(i);
      let after = spaces(first.end);
      if (at(after) === 61) {
        const value = word(spaces(after + 1));
        found.props.push({ key: first.value, value: value.value, kind: value.kind, start: first.start, end: value.end });
        i = last = value.end;
      } else {
        found.args.push(first);
        i = last = first.end;
      }
    }
    return { ...found, start, end: last };
  };
  const children = (i, depth) => {
    const list = [];
    i += 1;
    for (;;) {
      i = lines(i);
      if (i >= n) fail("a block that is not closed", i);
      if (at(i) === 125) return { list, close: i };
      const one = node(i, depth);
      list.push(one);
      i = terminator(one.end, true);
    }
  };
  const root = () => {
    const list = [];
    let i = 0;
    for (;;) {
      i = lines(i);
      if (i >= n) return list;
      if (at(i) === 125) fail("a closing brace without an opening one", i);
      const one = node(i, 0);
      list.push(one);
      i = terminator(one.end, false);
    }
  };
  return { root, at, lineEnd };
}

/** The first argument of a node when it is a string, which is where a rule, a route and an exception keep their name. */
const firstString = (node) => {
  const one = node.args[0];
  if (!one) return null;
  return one.kind === "string" || (!one.value.startsWith("#") && !/^[-+.]?\d/.test(one.value)) ? one.value : null;
};

/** Whether a node of the text has a comment inside it. */
function hasComment(text, node) {
  let i = node.start;
  const end = node.end;
  while (i < end) {
    const c = text[i];
    if (c === '"') {
      // Skips a string of any kind, the simple way: raw strings are rare here.
      const quotes = text.startsWith('"""', i) ? '"""' : '"';
      let j = i + quotes.length;
      while (j < end && !(text.startsWith(quotes, j))) j += text[j] === "\\" ? 2 : 1;
      i = j + quotes.length;
    } else if (c === "#" && /^#+"/.test(text.slice(i, i + 12))) {
      const hashes = /^#+/.exec(text.slice(i, i + 12))[0];
      const quotes = text.startsWith('"""', i + hashes.length) ? '"""' : '"';
      const close = quotes + hashes;
      const j = text.indexOf(close, i + hashes.length + quotes.length);
      i = (j < 0 ? end : j) + close.length;
    } else if (c === "/" && (text[i + 1] === "/" || text[i + 1] === "*")) return true;
    else i += 1;
  }
  return false;
}

// Rules that are switched off.

/** The marker of a line of a switched-off node, and the indentation before it. */
const DASH = /^([ \t]*)\/\/-(?: |(?=\r?$))/;
const UNDASH = /^([ \t]*)\/\/-(?: |(?=\r?$))/;
const OFFABLE = new Set(["rule", "exception", "rate-limit"]);
// The reader of the policy (`misleading` in crates/arkgate-config/src/kdl.rs)
// refuses these anywhere, comments included, so a line of a policy ends at \n
// or \r\n and nowhere else. The marker on every line relies on that: a break
// that the reader of KDL sees and this code does not would leave live text
// behind. The page refuses to switch off a rule that has one, too.
const ODD_BREAK = /[\u000b\u000c\u0085\u2028\u2029]|\r(?!\n)/;

/**
 * The runs of lines that start with the marker and, without it, are rules or
 * exceptions and nothing else. Any other run of `//-` lines is a comment.
 */
function offBlocks(text) {
  if (!text.includes("//-")) return [];
  const blocks = [];
  let cur = null;
  const finish = (to) => {
    if (!cur) return;
    cur.to = to;
    const stripped = cur.lines.map((l) => text.slice(l.pos, l.at) + text.slice(l.at + l.len, l.end)).join("\n");
    try {
      const nodes = reader(stripped).root();
      if (nodes.length && nodes.every((one) => OFFABLE.has(one.name) && !one.slash)) blocks.push(cur);
    } catch {
      // A run of comments that is not a node stays a comment.
    }
    cur = null;
  };
  let pos = 0;
  for (;;) {
    const lf = text.indexOf("\n", pos);
    const end = lf < 0 ? text.length : lf;
    const m = DASH.exec(text.slice(pos, end));
    if (m) (cur ??= { from: pos, to: 0, lines: [] }).lines.push({ pos, at: pos + m[1].length, len: m[0].length - m[1].length, end });
    else finish(pos);
    if (lf < 0) break;
    pos = lf + 1;
  }
  finish(text.length);
  return blocks;
}

/** The text with the first three characters of the marker of each line of a block as spaces, so that the nodes are there and every place stays. */
function mask(text, blocks) {
  let out = "";
  let at = 0;
  for (const block of blocks) {
    for (const l of block.lines) {
      out += `${text.slice(at, l.at)}   `;
      at = l.at + 3;
    }
  }
  return out + text.slice(at);
}

/** The text of a rule as the form and the tests compare it: without the slashdash or the markers. */
export function ruleBody(sc, rule) {
  const raw = sc.text.slice(rule.start, rule.end);
  return rule.dashed ? raw.replace(/\n([ \t]*)\/\/-(?: |(?=\r?(?:\n|$)))/g, "\n$1") : raw.replace(/^\/-\s*/, "");
}

function readAll(view) {
  try {
    return reader(view).root();
  } catch (error) {
    if (error instanceof RangeError) throw new ScanError("nodes inside nodes are too deep", 0);
    throw error;
  }
}

/**
 * Reads a policy text. Gives the global rules and the rules of each route in
 * the order of the text, the exceptions, and the rate limits of each route.
 * A rule, exception or rate limit that is switched off has `off` and, when
 * it is written with the marker, `dashed`.
 * Throws a `ScanError` when the text is not a document.
 */
export function scan(text) {
  let blocks = offBlocks(text);
  let view = mask(text, blocks);
  let list;
  try {
    list = readAll(view);
  } catch (error) {
    if (!blocks.length) throw error;
    // The marked lines stand where a node cannot: they are comments.
    blocks = [];
    view = text;
    list = readAll(view);
  }
  const rules = [];
  const routes = [];
  const exceptions = [];
  const limits = [];
  const place = (node) => {
    const start = node.start;
    const ls = view.lastIndexOf("\n", start - 1) + 1;
    const lf = view.indexOf("\n", node.end);
    const lineEnd = lf < 0 ? view.length : lf;
    const before = view.slice(ls, start);
    const after = view.slice(node.end, lineEnd);
    const owns = /^[ \t]*$/.test(before) && /^[ \t\r]*(;[ \t\r]*)?(\/\/.*)?$/.test(after);
    const dashed = blocks.some((block) => start >= block.from && start < block.to);
    let indent = owns ? before : "";
    if (dashed && owns) indent = DASH.exec(text.slice(ls, text.indexOf("\n", ls) < 0 ? text.length : text.indexOf("\n", ls)))?.[1] ?? "";
    return { off: node.slash || dashed, dashed, slashed: node.slash, node, start, end: node.end, lineStart: ls, nextLine: lf < 0 ? text.length : lf + 1, indent, owns };
  };
  const record = (node, scope) => {
    const mode = node.props.find((one) => one.key === "mode")?.value;
    const act = node.children?.find((one) => one.name === "action" && !one.slash);
    return {
      name: firstString(node),
      scope,
      ...place(node),
      multiline: text.slice(node.start, node.end).includes('"""'),
      mode: mode === "shadow" ? "shadow" : "enforce",
      kind: act ? firstString(act) : null,
    };
  };
  for (const node of list) {
    if (node.name === "route") {
      const name = firstString(node);
      const ls = view.lastIndexOf("\n", node.start - 1) + 1;
      const before = view.slice(ls, node.start);
      routes.push({ name, off: node.slash, node, start: node.start, indent: /^[ \t]*$/.test(before) ? before : "" });
      if (!node.slash && node.children) {
        for (const child of node.children) {
          if (child.name === "rule") rules.push(record(child, name));
          else if (child.name === "rate-limit") limits.push(record(child, name));
        }
      }
    } else if (node.name === "rule") rules.push(record(node, null));
    else if (node.name === "exception") {
      const named = node.children?.find((one) => one.name === "rule" && !one.slash);
      exceptions.push({ name: firstString(node), rule: named ? firstString(named) : null, ...place(node) });
    }
  }
  return { rules, routes, exceptions, limits, top: list, text, view };
}

// Text of a rule.

/** A string of the policy language, with the characters that need it written as escapes. */
export const quote = (text) => `"${String(text).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t")}"`;

const OPS_TEXT = { exact: "is", prefix: "starts with", suffix: "ends with", contains: "contains", regex: "matches", gt: "is more than", lt: "is less than" };
const short = (value) => (typeof value === "string" && value.length > 60 ? `${value.slice(0, 57)}...` : value);
const list = (values) => values.map((one) => (typeof one === "string" ? short(one) : String(one))).join(", ");

/** One condition of a rule in words, for the list of rules. */
export function conditionText(condition, nested = false) {
  const [kind, value] = Object.entries(condition ?? {})[0] ?? ["", null];
  if (kind === "all" || kind === "any") {
    const parts = value.map((one) => conditionText(one, true));
    const joined = parts.join(kind === "all" ? " and " : " or ");
    return nested && parts.length > 1 ? `(${joined})` : joined;
  }
  if (kind === "not") return `not ${conditionText(value, true)}`;
  const matcher = (what, m) => (typeof m === "string" ? (m === "absent" ? `${what} is missing` : `${what} is there`) : `${what} ${Object.entries(m).map(([op, v]) => (op === "in" ? `is one of ${list(v)}` : `${OPS_TEXT[op] ?? op} ${short(v)}`)).join(" ")}`);
  switch (kind) {
    case "path":
    case "host":
      return `${kind} ${Object.entries(value).map(([op, v]) => `${OPS_TEXT[op] ?? op} ${short(v)}`).join(" ")}`;
    case "header":
    case "query":
      return matcher(`${kind} ${value.name}`, value.matcher);
    case "json":
      return matcher(`JSON ${value.pointer}`, value.matcher);
    case "method":
      return `method is ${list(value)}`;
    case "ip":
      return `client address in ${list(value)}`;
    case "country":
      return `country is ${list(value)}`;
    case "asn":
      return `network is ${list(value)}`;
    case "json-key-anywhere":
      return `JSON has the key ${list(value)}`;
    case "address-list":
      return `client address in the list ${value}`;
    case "bot":
      return `bot signal ${value}`;
    case "ssrf-target":
      return `internal place in the ${Object.keys(value)[0]} ${short(Object.values(value)[0])}`;
    default:
      return kind;
  }
}

// From the words of a node to the model of a rule, which the form reads.

const STRING_OPS = ["exact", "prefix", "suffix", "contains", "regex"];
const bad = (what) => {
  throw new Refused(what);
};
const onlyProps = (node, allowed, what) => {
  for (const p of node.props) if (!allowed.includes(p.key)) bad(`${what} has the property ${p.key}, which the form does not know`);
};
const stringOf = (one, what) => (one.kind === "string" || (one.kind === "word" && !one.value.startsWith("#") && !/^[-+.]?\d/.test(one.value)) ? one.value : bad(`${what} needs a string`));
const numberOf = (one, what) => (one.kind === "word" && /^-?\d+(\.\d+)?$/.test(one.value) ? Number(one.value) : bad(`${what} needs a plain number`));
const flag = (prop) => (prop.kind === "word" && prop.value === "#true" ? true : prop.kind === "word" && prop.value === "#false" ? false : bad("a flag has to be #true or #false"));
const scalarOf = (one) => (one.kind === "word" && one.value === "#true" ? true : one.kind === "word" && one.value === "#false" ? false : one.kind === "word" && /^-?\d+(\.\d+)?$/.test(one.value) ? Number(one.value) : stringOf(one, "a value"));

function conditionOf(node, loose = false) {
  if (!loose && (node.slash || node.hidden || node.typed)) bad(`the condition ${node.name} has a slashdash or a type, which the form does not show`);
  const kids = () => (node.children ?? []).filter((one) => !(loose && one.slash)).map((one) => conditionOf(one, loose));
  const args = () => node.args.map((one) => stringOf(one, node.name));
  const words = (only) => {
    if (!only && !node.args.length) bad(`${node.name} needs at least one value`);
    return args();
  };
  switch (node.name) {
    case "all":
    case "any": {
      if (node.args.length || node.props.length) bad(`${node.name} takes no values`);
      return { [node.name]: kids() };
    }
    case "not": {
      if (node.args.length || node.props.length) bad("not takes no values");
      const inner = kids();
      return inner.length === 1 ? { not: inner[0] } : bad("not takes exactly one condition");
    }
    case "ip":
    case "country":
    case "method":
    case "json-key-anywhere":
      onlyProps(node, [], node.name);
      return { [node.name]: words() };
    case "asn":
      onlyProps(node, [], node.name);
      if (!node.args.length) bad("asn needs at least one number");
      return { asn: node.args.map((one) => numberOf(one, "asn")) };
    case "path":
    case "host": {
      if (node.args.length || node.props.length !== 1 || !STRING_OPS.includes(node.props[0].key)) bad(`${node.name} takes one operator`);
      return { [node.name]: { [node.props[0].key]: stringOf(node.props[0], node.name) } };
    }
    case "header":
    case "query": {
      if (node.args.length !== 1) bad(`${node.name} takes a name`);
      const name = stringOf(node.args[0], node.name);
      if (node.props.length !== 1 || node.children) bad(`${node.name} takes one operator`);
      const [p] = node.props;
      if (p.key === "absent" || p.key === "present") return flag(p) ? { [node.name]: { name, matcher: p.key } } : bad("a flag has to be #true");
      return STRING_OPS.includes(p.key) ? { [node.name]: { name, matcher: { [p.key]: stringOf(p, node.name) } } } : bad(`${node.name} has the operator ${p.key}`);
    }
    case "json": {
      if (node.args.length !== 1) bad("json takes a pointer");
      const pointer = stringOf(node.args[0], "json");
      if (node.children) {
        if (node.props.length || node.children.length !== 1 || node.children[0].name !== "in" || node.children[0].slash || node.children[0].props.length || node.children[0].children) bad("json takes one operator");
        return { json: { pointer, matcher: { in: node.children[0].args.map(scalarOf) } } };
      }
      if (node.props.length !== 1) bad("json takes one operator");
      const [p] = node.props;
      if (p.key === "absent" || p.key === "present") return flag(p) ? { json: { pointer, matcher: p.key } } : bad("a flag has to be #true");
      if (p.key === "gt" || p.key === "lt") return { json: { pointer, matcher: { [p.key]: numberOf(p, "json") } } };
      return STRING_OPS.includes(p.key) ? { json: { pointer, matcher: { [p.key]: stringOf(p, "json") } } } : bad(`json has the operator ${p.key}`);
    }
    case "address": {
      if (node.args.length || node.props.length !== 1 || node.props[0].key !== "in-list") bad("address takes in-list");
      return { "address-list": stringOf(node.props[0], "address") };
    }
    case "bot":
      onlyProps(node, [], "bot");
      return node.args.length === 1 ? { bot: stringOf(node.args[0], "bot") } : bad("bot takes one signal");
    case "ssrf-target": {
      if (node.args.length || node.props.length !== 1 || !["query", "json", "form"].includes(node.props[0].key)) bad("ssrf-target takes query, json or form");
      return { "ssrf-target": { [node.props[0].key]: stringOf(node.props[0], "ssrf-target") } };
    }
    default:
      return bad(`the form does not know the condition ${node.name}`);
  }
}

/** The model of an `action` node, of a rule or of a rate limit. */
function actionOf(child) {
  if (child.children || child.args.length !== 1) bad("action takes one kind");
  const kind = stringOf(child.args[0], "action");
  if (!["block", "respond", "divert"].includes(kind)) bad(`The action ${kind} is not known to the form`);
  const made = { kind };
  for (const p of child.props) {
    if (p.key === "status" && kind !== "divert") made.status = numberOf(p, "status");
    else if (p.key === "body" && kind === "respond") made.body = stringOf(p, "body");
    else if (p.key === "to" && kind === "divert") made.to = stringOf(p, "to");
    else if (p.key === "strip-credentials" && kind === "divert") made["strip-credentials"] = flag(p);
    else if (p.key === "reason") made.reason = stringOf(p, "reason");
    else bad(`The action has the property ${p.key}, which the form does not know`);
  }
  return made;
}

/** The condition of a `when` node. */
function whenOf(child, loose) {
  if (child.args.length || child.props.length) bad("when takes no values");
  const inner = (child.children ?? []).filter((one) => !(loose && one.slash)).map((one) => conditionOf(one, loose));
  if (!inner.length) bad("when needs at least one condition");
  return inner.length === 1 ? inner[0] : { all: inner };
}

/**
 * The model of a rule from the node of its text, the same shape that the admin
 * role returns. Throws a `Refused` that says what the form cannot show.
 */
export function ruleFromNode(text, node, { loose = false } = {}) {
  if (node.name !== "rule") bad("The text is not a rule");
  if (!loose && (node.hidden || node.typed)) bad("The rule has a slashdash or a type inside, which the form does not show");
  if (!loose && hasComment(text, node)) bad("The rule has a comment, which the form does not show");
  const id = node.args.length === 1 ? stringOf(node.args[0], "the rule") : bad("A rule has one name");
  onlyProps(node, ["mode"], "the rule");
  const mode = node.props.find((one) => one.key === "mode");
  if (mode && !["enforce", "shadow"].includes(stringOf(mode, "mode"))) bad("mode is enforce or shadow");
  let when = null;
  let action = null;
  for (const child of node.children ?? []) {
    if (loose && child.slash) continue;
    if (!loose && (child.slash || child.hidden || child.typed)) bad("The rule has a slashdash or a type inside, which the form does not show");
    if (child.name === "when") {
      if (when || child.args.length || child.props.length) bad("The rule has more than one when, or values on it");
      const inner = (child.children ?? []).filter((one) => !(loose && one.slash)).map((one) => conditionOf(one, loose));
      if (!inner.length) bad("when needs at least one condition");
      when = inner.length === 1 ? inner[0] : { all: inner };
    } else if (child.name === "action") {
      if (action) bad("The rule has more than one action");
      action = actionOf(child);
    } else bad(`The rule has the node ${child.name}, which the form does not know`);
  }
  if (!when || !action || action.reason === undefined) bad("A rule has a when, an action and a reason");
  return { id, mode: mode ? stringOf(mode, "mode") : "enforce", when, action };
}

/** The text of one rule from its own text, as the model that the form reads. */
export function ruleFromText(text) {
  const nodes = reader(text).root();
  if (nodes.length !== 1 || nodes[0].name !== "rule" || nodes[0].slash) bad("The text has to be one rule and nothing else");
  // Text around the node can only be space or a comment, and the form does not keep a comment.
  if (text.slice(0, nodes[0].start).trim() !== "" || text.slice(nodes[0].end).replace(/^[;\s]+/, "") !== "") bad("The text has a comment next to the rule, which the form does not show");
  return ruleFromNode(text, nodes[0]);
}

/** The scan of a text that is one rule and nothing else, or a `Refused` that says what it is instead. */
export function soleRule(text) {
  const sc = scan(text);
  const [one] = sc.top;
  if (sc.top.length !== 1 || one.name !== "rule" || one.slash || sc.rules.length !== 1 || sc.rules[0].off) throw new Refused("The text has to be one rule and nothing else.");
  if (sc.rules[0].name === null || sc.rules[0].name === "") throw new Refused("The rule needs a name.");
  return sc.rules[0];
}

// Operations.

const mine = (rule) => rule.scope ?? null;
const lone = (found, name) => {
  const same = found.filter((one) => one.name === name);
  if (!same.length) throw new Refused(`There is no rule named ${name} in the text.`);
  if (same.length > 1) throw new Refused(`The name ${name} is used more than once in the text. Fix that in the text first.`);
  return same[0];
};
/** The rule of a scan by its name, or by the place `at` when the name is used twice. */
function find(sc, name, at) {
  if (at !== undefined) {
    const one = sc.rules.find((rule) => rule.start === at && rule.name === name);
    if (one) return one;
  }
  return lone(sc.rules, name);
}
const own = (rule) => {
  if (!rule.owns) throw new Refused(`The rule ${rule.name} shares its lines with other text. Put it on lines of its own in the text first.`);
};
const wholeLines = (text, rule) => {
  const piece = text.slice(rule.lineStart, rule.nextLine);
  return piece.endsWith("\n") ? piece : `${piece}\n`;
};
const shift = (piece, from, to) => {
  if (from === to) return piece;
  return piece.split("\n").map((line) => (line === "" ? line : line.startsWith(from) ? to + line.slice(from.length) : line)).join("\n");
};

/** Where a rule goes: an offset, with the indentation of its neighbours. */
function slot(text, sc, scope, before) {
  if (before) {
    const next = sc.rules.find((rule) => rule.name === before);
    if (!next) throw new Refused(`There is no rule named ${before}.`);
    if (mine(next) !== (scope ?? null)) throw new Refused(`The rule ${before} is not in that group.`);
    own(next);
    // A comment on the lines right above a rule belongs to it, so a rule goes above the comment.
    let at = next.lineStart;
    while (at > 0) {
      const before_ = text.lastIndexOf("\n", at - 2) + 1;
      if (!/^[ \t]*\/\/(?!-(?: |$)).*$/.test(text.slice(before_, at - 1).replace(/\r$/, ""))) break;
      at = before_;
    }
    return { at, indent: next.indent };
  }
  const there = sc.rules.filter((rule) => mine(rule) === (scope ?? null));
  if (there.length) {
    const last = there.at(-1);
    own(last);
    return { at: last.nextLine, indent: last.indent };
  }
  if (!scope) return { at: text.length, indent: "", end: true };
  const route = sc.routes.find((one) => one.name === scope && !one.off);
  if (!route) throw new Refused(`There is no route named ${scope}.`);
  const close = route.node.close;
  const ls = text.lastIndexOf("\n", close - 1) + 1;
  const inner = `${route.indent}    `;
  if (ls > route.node.open && /^[ \t]*$/.test(text.slice(ls, close))) return { at: ls, indent: inner };
  return { at: close, indent: inner, inline: route };
}

function put(text, where, piece) {
  if (where.inline) return `${text.slice(0, where.at).trimEnd()}\n${piece}${where.inline.indent}${text.slice(where.at)}`;
  let made = piece;
  if (where.end && text.length) made = `${text.endsWith("\n") ? (text.endsWith("\n\n") ? "" : "\n") : "\n"}${made}`;
  else if (where.at > 0 && text[where.at - 1] !== "\n") made = `\n${made}`;
  return text.slice(0, where.at) + made + text.slice(where.at);
}

/** The rules of a scan in the order of their text: group, name, state and text without the slashdash. */
const shape = (sc, except = []) =>
  sc.rules
    .filter((rule) => !except.includes(rule.name))
    .map((rule) => `${mine(rule) ?? ""}\u0000${rule.name}\u0000${rule.off}\u0000${ruleBody(sc, rule)}`);
/** The text without the lines of some rules. */
function without(text, names) {
  const sc = scan(text);
  let made = text;
  for (const rule of sc.rules.filter((one) => names.includes(one.name)).sort((a, b) => b.start - a.start)) {
    made = rule.owns ? made.slice(0, rule.lineStart) + made.slice(rule.nextLine) : made.slice(0, rule.start) + made.slice(rule.end);
  }
  return made;
}
const trim = (text) => text.replace(/\n+$/, "");
function sure(condition, what) {
  if (!condition) throw new Refused(`The change was not made, because it would also have changed text that it does not name (${what}).`);
}
/** Checks that a change touched the named rules and nothing else. */
function verify(before, after, names, { inline = false } = {}) {
  const was = scan(before);
  const now = scan(after);
  sure(JSON.stringify(shape(was, names)) === JSON.stringify(shape(now, names)), "the other rules");
  sure(now.routes.length === was.routes.length && now.exceptions.length === was.exceptions.length, "the routes and exceptions");
  sure(inline || trim(without(before, names)) === trim(without(after, names)), "the text around them");
}

/** Puts the text of a rule into a group, last or before the rule `before`. Returns the new text. */
export function insertRule(text, piece, { scope = null, before = null } = {}) {
  const sc = scan(text);
  const parsed = soleRule(piece);
  const { name, multiline } = parsed;
  if (sc.rules.some((one) => one.name === name)) throw new Refused(`A rule named ${name} exists. Choose another name.`);
  const where = slot(text, sc, scope, before);
  const made = put(text, where, multiline ? piece : shift(piece, "", where.indent));
  verify(made, made, [name]);
  sure(scan(made).rules.filter((one) => one.name === name).length === 1, "the new rule");
  verify(text, made, [name], { inline: Boolean(where.inline) });
  return made;
}

/**
 * Moves rules into a group, last or before the rule `before`. `items` are
 * `{ name, at }`, in the order that they get there. Returns the new text.
 */
export function moveMany(text, items, { scope = null, before = null } = {}) {
  const sc = scan(text);
  const names = items.map((one) => one.name);
  if (before && names.includes(before)) {
    if (names.length === 1) return text;
    throw new Refused(`The rule ${before} is one of the rules that move.`);
  }
  const recs = items.map((one) => find(sc, one.name, one.at));
  for (const rec of recs) own(rec);
  const cut = [...recs].sort((a, b) => b.lineStart - a.lineStart).reduce((made, rec) => made.slice(0, rec.lineStart) + made.slice(rec.nextLine), text);
  const where = slot(cut, scan(cut), scope, before);
  const piece = recs.map((rec) => (rec.multiline ? wholeLines(text, rec) : shift(wholeLines(text, rec), rec.indent, where.indent))).join("");
  const made = put(cut, where, piece);
  if (made === text) return text;
  verify(text, made, names, { inline: Boolean(where.inline) });
  sure(names.every((name) => scan(made).rules.filter((one) => one.name === name).length === 1), "the moved rules");
  return made;
}
export const moveRule = (text, name, to) => moveMany(text, [{ name, at: to?.at }], to);

/** Every line of the piece with the marker after the indentation of the node. */
const dashLines = (piece, indent) =>
  piece
    .split("\n")
    .map((line, i, all) => (i === all.length - 1 && line === "" ? line : line.startsWith(indent) ? `${indent}//- ${line.slice(indent.length)}` : `//- ${line}`))
    .join("\n");
/** The lines of a piece without the marker. */
const undashLines = (piece) => piece.split("\n").map((line) => line.replace(UNDASH, "$1")).join("\n");
/** The text without the whole lines of some places. */
const cutLines = (text, recs) => [...recs].sort((a, b) => b.lineStart - a.lineStart).reduce((made, rec) => made.slice(0, rec.lineStart) + made.slice(rec.nextLine), text);

/**
 * Switches rules, or exceptions with `kind`, off or on. Off writes the marker
 * `//- ` on each line of the node, and on takes exactly that away. A node
 * that someone put behind a slashdash is switched on by taking the slashdash
 * away. Returns the new text.
 */
export function setOffMany(text, items, off, kind = "rule") {
  const sc = scan(text);
  const pool = kind === "rule" ? sc.rules : sc.exceptions;
  const edits = [];
  for (const one of items) {
    let rec;
    if (kind === "rule") rec = find(sc, one.name, one.at);
    else {
      const found = pool.filter((node) => node.name === one.name);
      if (found.length !== 1) throw new Refused(`There is no single ${kind} named ${one.name}.`);
      [rec] = found;
    }
    if (rec.off !== off && !edits.includes(rec)) edits.push(rec);
  }
  let made = text;
  for (const rec of [...edits].sort((a, b) => b.start - a.start)) {
    if (rec.slashed) {
      if (!/^\/-[ \t]*$/.test(text.slice(rec.node.slashAt, rec.node.nameAt))) throw new Refused(`The slashdash of ${rec.name} has a comment or a line break behind it. Switch it on in the text.`);
      made = made.slice(0, rec.node.slashAt) + made.slice(rec.node.nameAt);
      continue;
    }
    if (!rec.owns) throw new Refused(`The ${kind} ${rec.name} shares its lines with other text. Put it on lines of its own in the text first.`);
    const piece = text.slice(rec.lineStart, rec.nextLine);
    if (off) {
      if (ODD_BREAK.test(piece)) throw new Refused(`The ${kind} ${rec.name} has a line break that only some readers see, so it cannot be switched off. Remove that character in the text first.`);
      made = made.slice(0, rec.lineStart) + dashLines(piece, rec.indent) + made.slice(rec.nextLine);
    } else made = made.slice(0, rec.lineStart) + undashLines(piece) + made.slice(rec.nextLine);
  }
  if (made === text) return text;
  const now = scan(made);
  const nowPool = kind === "rule" ? now.rules : now.exceptions;
  sure(nowPool.length === pool.length && now.rules.length === (kind === "rule" ? sc.rules.length : now.rules.length), "the number of nodes");
  const index = edits.map((rec) => pool.indexOf(rec));
  const mates = index.map((at) => nowPool[at]);
  for (const [i, at] of index.entries()) {
    sure(mates[i].name === pool[at].name && mates[i].off === off, "the node itself");
    if (kind === "rule") sure(ruleBody(now, mates[i]) === ruleBody(sc, pool[at]), "the rule itself");
  }
  if (kind === "rule") sure(JSON.stringify(shape(sc, edits.map((rec) => rec.name))) === JSON.stringify(shape(now, edits.map((rec) => rec.name))), "the other rules");
  else {
    sure(JSON.stringify(shape(sc)) === JSON.stringify(shape(now)), "the rules");
    const others = (list, set) => list.filter((one) => !set.includes(one)).map((one) => `${one.name}\u0000${one.rule}\u0000${one.off}`);
    sure(JSON.stringify(others(sc.exceptions, edits)) === JSON.stringify(others(now.exceptions, mates)), "the other exceptions");
  }
  sure(trim(cutLines(text, edits)) === trim(cutLines(made, mates)), "the text around them");
  return made;
}
export const setOff = (text, name, off, { at, kind = "rule" } = {}) => setOffMany(text, [{ name, at }], off, kind);

/** Makes a rule that only records act on requests: takes `mode="shadow"` out of it. Returns the new text. */
export function setEnforce(text, name, { at } = {}) {
  const sc = scan(text);
  const rule = find(sc, name, at);
  const prop = rule.node.props.find((one) => one.key === "mode");
  if (!prop || prop.value !== "shadow") return text;
  if (rule.off) throw new Refused(`The rule ${name} is switched off. Switch it on first.`);
  const made = text.slice(0, prop.start).replace(/[ \t]+$/, "") + text.slice(prop.end);
  const now = scan(made);
  const mate = now.rules[sc.rules.indexOf(rule)];
  sure(mate?.name === name && mate.mode === "enforce" && now.rules.length === sc.rules.length, "the rule itself");
  sure(JSON.stringify(shape(sc, [name])) === JSON.stringify(shape(now, [name])), "the other rules");
  sure(trim(without(text, [name])) === trim(without(made, [name])), "the text around it");
  return made;
}

/** A name for a copy, free in the text. */
export function freeName(sc, base) {
  const taken = new Set(sc.rules.map((one) => one.name));
  const stem = base.slice(0, 48);
  let name = `${stem}-copy`;
  for (let n = 2; taken.has(name); n += 1) name = `${stem}-copy-${n}`;
  return name;
}

/** Copies a rule right under itself with a new name. Returns the new text. */
export function duplicateRule(text, name, copy, { at } = {}) {
  const sc = scan(text);
  const rule = find(sc, name, at);
  if (sc.rules.some((one) => one.name === copy)) throw new Refused(`A rule named ${copy} exists. Choose another name.`);
  own(rule);
  const arg = rule.node.args[0];
  if (!arg) throw new Refused("The rule has no name in the text.");
  const piece = wholeLines(text, rule);
  const made = piece.slice(0, arg.start - rule.lineStart) + quote(copy) + piece.slice(arg.end - rule.lineStart);
  const next = text.slice(0, rule.nextLine) + (rule.nextLine === text.length && !text.endsWith("\n") ? "\n" : "") + made + text.slice(rule.nextLine);
  verify(text, next, [copy]);
  sure(scan(next).rules.filter((one) => one.name === copy).length === 1, "the copy");
  return next;
}

/** Removes rules, or other nodes by `kind`. Returns the new text. */
export function removeMany(text, items, kind = "rule") {
  const sc = scan(text);
  const cuts = [];
  if (kind === "rule") {
    for (const one of items) {
      const rule = find(sc, one.name, one.at);
      if (rule.owns) cuts.push([rule.lineStart, rule.nextLine]);
      else {
        let to = rule.end;
        while (/[ \t;]/.test(text[to] ?? "")) to += 1;
        cuts.push([rule.start, to]);
      }
    }
  } else {
    const nodes = reader(text).root();
    for (const one of items) {
      const found = nodes.filter((node) => node.name === kind && firstString(node) === one.name);
      if (found.length !== 1) throw new Refused(`There is no single ${kind} named ${one.name}.`);
      const [node] = found;
      const ls = text.lastIndexOf("\n", node.start - 1) + 1;
      const lf = text.indexOf("\n", node.end);
      const alone = /^[ \t]*$/.test(text.slice(ls, node.start)) && /^[ \t\r]*(\/\/.*)?$/.test(text.slice(node.end, lf < 0 ? text.length : lf));
      cuts.push(alone ? [ls, lf < 0 ? text.length : lf + 1] : [node.start, node.end]);
    }
  }
  let made = text;
  for (const [from, to] of cuts.sort((a, b) => b[0] - a[0])) made = made.slice(0, from) + made.slice(to);
  if (kind === "rule") {
    const names = items.map((one) => one.name);
    const now = scan(made);
    sure(JSON.stringify(shape(sc, names)) === JSON.stringify(shape(now)), "the other rules");
  }
  return made;
}
export const removeRule = (text, name, { at, kind = "rule" } = {}) => removeMany(text, [{ name, at }], kind);

/** Writes new text for a rule in place of the old one, in the lines that it had. */
export function replaceRule(text, name, piece, { at } = {}) {
  const sc = scan(text);
  const rule = find(sc, name, at);
  if (rule.off) throw new Refused(`The rule ${name} is switched off. Switch it on to change it.`);
  const parsed = soleRule(piece);
  const fresh = parsed.name;
  if (fresh !== name && sc.rules.some((one) => one.name === fresh)) throw new Refused(`A rule named ${fresh} exists. Choose another name.`);
  if (fresh !== name && sc.exceptions.some((one) => one.rule === name)) throw new Refused(`An exception names the rule ${name}, so it cannot get another name here.`);
  const made = rule.owns
    ? text.slice(0, rule.lineStart) + (parsed.multiline ? piece : shift(piece, "", rule.indent)) + (rule.nextLine === text.length && !text.endsWith("\n") ? "" : "") + text.slice(rule.nextLine)
    : text.slice(0, rule.start) + piece.trim() + text.slice(rule.end);
  const names = [name, fresh];
  verify(text, made, names);
  return made;
}

/** The longest run of a list that keeps its order. */
function keptRun(list) {
  const tails = [];
  for (const value of list) {
    let low = 0;
    let high = tails.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (tails[mid] < value) low = mid + 1;
      else high = mid;
    }
    tails[low] = value;
  }
  return tails.length;
}

/**
 * What a draft changed in the rules, for the count in the bar: rules added,
 * removed, switched, written again and moved, and whether the text changed
 * somewhere else.
 */
export function changesBetween(before, after) {
  const was = scan(before);
  const now = scan(after);
  const old = new Map(was.rules.map((rule) => [rule.name, rule]));
  const fresh = new Map(now.rules.map((rule) => [rule.name, rule]));
  const body = ruleBody;
  const parts = { added: 0, removed: 0, switched: 0, edited: 0, moved: 0, limits: 0, packs: 0, traps: 0, other: 0 };
  for (const [name, rule] of fresh) {
    const was_ = old.get(name);
    if (!was_) parts.added += 1;
    else {
      if (was_.off !== rule.off) parts.switched += 1;
      if (body(was, was_).replace(/\s+/g, " ") !== body(now, rule).replace(/\s+/g, " ")) parts.edited += 1;
      if (mine(was_) !== mine(rule)) parts.moved += 1;
    }
  }
  for (const name of old.keys()) if (!fresh.has(name)) parts.removed += 1;
  const groupsNow = new Set(now.rules.map(mine));
  for (const scope of groupsNow) {
    const common = now.rules.filter((rule) => mine(rule) === scope && old.get(rule.name) && mine(old.get(rule.name)) === scope);
    const order = was.rules.filter((rule) => mine(rule) === scope).map((rule) => rule.name);
    const run = common.map((rule) => order.indexOf(rule.name));
    parts.moved += common.length - keptRun(run);
  }
  const names = [...new Set([...old.keys(), ...fresh.keys()])];
  // Rate limits and the blocks for packs, traps and the face of refusals
  // are counted by themselves, so their lines are not "elsewhere", and
  // neither is an empty line beside them.
  const bare = (text) => {
    const rest = without(text, names);
    const sc = scan(rest);
    const cut = sc.limits.filter((one) => one.owns);
    for (const block of [packsOf(sc).node, sole(sc, "traps").node, sole(sc, "answers").node]) {
      if (!block) continue;
      const lf = rest.indexOf("\n", block.end);
      cut.push({ lineStart: rest.lastIndexOf("\n", block.start - 1) + 1, nextLine: lf < 0 ? rest.length : lf + 1 });
    }
    return trim(cutLines(rest, cut)).replace(/\n[ \t\r]*(?=\n)/g, "");
  };
  parts.limits = limitChanges(before, after).count;
  parts.packs = packChanges(before, after);
  parts.traps = trapChanges(before, after);
  if (bare(before) !== bare(after)) parts.other = 1;
  return { count: Object.values(parts).reduce((sum, one) => sum + one, 0), parts };
}

/** What a change to a rule does to exceptions, for the words that the page says before it. */
export function exceptionsOf(sc, name) {
  return sc.exceptions.filter((one) => one.rule === name);
}

/**
 * The rules that a text has, in the order of the engine: first the rules for
 * every request, then each route that is in the text, with the routes in the
 * order of the text.
 */
export function groups(sc) {
  const out = [{ scope: null, name: "Every request", rules: [] }];
  for (const route of sc.routes) if (!route.off && route.name !== null) out.push({ scope: route.name, name: route.name, rules: [] });
  for (const rule of sc.rules) (out.find((one) => one.scope === (rule.scope ?? null)) ?? out[0]).rules.push(rule);
  return out;
}

/** A name for a new rule from its first condition, free in the text. */
export function proposeName(condition, taken) {
  const [kind, value] = Object.entries(condition ?? {})[0] ?? ["rule", ""];
  const slug = (text) => String(text).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32);
  let word = kind;
  let thing = "";
  if (kind === "all" || kind === "any" || kind === "not") return proposeName(Array.isArray(value) ? value[0] : value, taken);
  if (kind === "path" || kind === "host") thing = Object.values(value)[0];
  else if (kind === "header" || kind === "query") thing = `${value.name}-${typeof value.matcher === "string" ? value.matcher : Object.values(value.matcher)[0]}`;
  else if (kind === "json") thing = value.pointer;
  else if (Array.isArray(value)) thing = value.join("-");
  else if (value && typeof value === "object") thing = Object.values(value)[0];
  else thing = value;
  word = slug(`${word}-${thing}`) || "rule";
  let name = word;
  for (let n = 2; taken.has(name); n += 1) name = `${word.slice(0, 58)}-${n}`;
  return name;
}

// Rate limits. Each one belongs to a route and counts by itself, so there is
// no order to keep. The same promise holds as for rules: an operation
// changes the bytes of the rate limit that it names and of no other.

const KEY_KINDS = ["client-ip", "client-prefix", "host", "method", "jwt-subject", "header", "json"];
const whole = (one, what, most) => {
  const value = numberOf(one, what);
  return Number.isInteger(value) && value >= 0 && value <= most ? value : bad(`${what} is a whole number from 0 to ${most}`);
};

/** One `key` node of a rate limit as the form reads it. */
function keyOf(node) {
  if (node.children) bad("a key takes no block");
  const kind = node.args.length ? stringOf(node.args[0], "key") : bad("a key needs a kind");
  if (!KEY_KINDS.includes(kind)) bad(`the form does not know the key ${kind}`);
  const prop = (name) => node.props.find((one) => one.key === name);
  const second = kind === "header" || kind === "json";
  if (node.args.length !== (second ? 2 : 1)) bad(`key ${kind} takes ${second ? "one value" : "no value"}`);
  if (kind === "client-prefix") {
    onlyProps(node, ["v4", "v6"], "key client-prefix");
    if (!prop("v4") || !prop("v6")) bad("key client-prefix needs v4 and v6");
    return { kind, v4: whole(prop("v4"), "v4", 32), v6: whole(prop("v6"), "v6", 128) };
  }
  if (kind === "header") {
    onlyProps(node, [], "key header");
    return { kind, name: stringOf(node.args[1], "key header") };
  }
  if (kind === "json") {
    onlyProps(node, ["lowercase", "hash"], "key json");
    return { kind, pointer: stringOf(node.args[1], "key json"), lowercase: prop("lowercase") ? flag(prop("lowercase")) : false, hash: prop("hash") ? flag(prop("hash")) : false };
  }
  onlyProps(node, [], `key ${kind}`);
  return { kind };
}

/**
 * The model of a rate limit from the node of its text. Throws a `Refused`
 * that says what the form cannot show. With `loose` a part behind a slashdash
 * is skipped, as the policy does.
 */
export function limitFromNode(text, node, { loose = false } = {}) {
  if (node.name !== "rate-limit") bad("The text is not a rate limit");
  if (!loose && (node.hidden || node.typed)) bad("The rate limit has a slashdash or a type inside, which the form does not show");
  if (!loose && hasComment(text, node)) bad("The rate limit has a comment, which the form does not show");
  const id = node.args.length === 1 ? stringOf(node.args[0], "the rate limit") : bad("A rate limit has one name");
  onlyProps(node, ["mode"], "the rate limit");
  const mode = node.props.find((one) => one.key === "mode");
  if (mode && !["enforce", "shadow"].includes(stringOf(mode, "mode"))) bad("mode is enforce or shadow");
  const made = { id, mode: mode ? stringOf(mode, "mode") : "enforce", when: null, keys: [] };
  const once = (name) => (made[name] === undefined ? null : bad(`The rate limit has more than one ${name}`));
  for (const child of node.children ?? []) {
    if (loose && child.slash) continue;
    if (child.slash || child.hidden || child.typed) bad("The rate limit has a slashdash or a type inside, which the form does not show");
    if (child.name === "when") {
      if (made.when) bad("The rate limit has more than one when");
      made.when = whenOf(child, loose);
    } else if (child.name === "key") made.keys.push(keyOf(child));
    else if (child.name === "limit") {
      once("limit");
      if (child.children || child.args.length !== 1) bad("limit takes one number");
      onlyProps(child, ["per", "burst"], "limit");
      const per = child.props.find((one) => one.key === "per");
      const burst = child.props.find((one) => one.key === "burst");
      made.limit = whole(child.args[0], "limit", 4294967295);
      made.per = per ? stringOf(per, "per") : bad("limit needs per");
      made.burst = burst ? whole(burst, "burst", 4294967295) : 0;
    } else if (child.name === "scope" || child.name === "on-store-error") {
      once(child.name);
      if (child.children || child.args.length !== 1 || child.props.length) bad(`${child.name} takes one word`);
      const word = stringOf(child.args[0], child.name);
      if (!(child.name === "scope" ? ["local", "global"] : ["local", "local-full"]).includes(word)) bad(`the form does not know ${child.name} ${word}`);
      made[child.name] = word;
    } else if (child.name === "action") {
      once("action");
      made.action = actionOf(child);
    } else bad(`The rate limit has the node ${child.name}, which the form does not know`);
  }
  if (!made.keys.length || made.limit === undefined || !made.scope || !made["on-store-error"] || !made.action || made.action.reason === undefined) bad("A rate limit has a key, a limit, a scope, on-store-error, an action and a reason");
  return made;
}

/** The scan of a text that is one rate limit and nothing else: its node and its name. */
export function soleLimit(text) {
  let nodes;
  try {
    nodes = readAll(text);
  } catch (error) {
    if (error instanceof ScanError) throw new Refused(`The text cannot be read: ${error.message}.`);
    throw error;
  }
  const [node] = nodes;
  if (nodes.length !== 1 || node.name !== "rate-limit" || node.slash) throw new Refused("The text has to be one rate limit and nothing else.");
  const name = firstString(node);
  if (name === null || name === "") throw new Refused("The rate limit needs a name.");
  return { name, node, multiline: text.includes('"""') };
}

/** The model of one rate limit from its own text. */
export function limitFromText(text) {
  const { node } = soleLimit(text);
  if (text.slice(0, node.start).trim() !== "" || text.slice(node.end).replace(/^[;\s]+/, "") !== "") bad("The text has a comment next to the rate limit, which the form does not show");
  return limitFromNode(text, node);
}

const limitShape = (sc, except = []) => sc.limits.filter((one) => !except.includes(one.name)).map((one) => `${one.scope}\u0000${one.name}\u0000${one.off}\u0000${ruleBody(sc, one)}`);
/** The rate limit of a scan by its name, or by the place `at` when the name is used twice. */
function findLimit(sc, name, at) {
  if (at !== undefined) {
    const one = sc.limits.find((limit) => limit.start === at && limit.name === name);
    if (one) return one;
  }
  const same = sc.limits.filter((one) => one.name === name);
  if (!same.length) throw new Refused(`There is no rate limit named ${name} in the text.`);
  if (same.length > 1) throw new Refused(`The name ${name} is used more than once in the text. Fix that in the text first.`);
  return same[0];
}
const ownLimit = (one) => {
  if (!one.owns) throw new Refused(`The rate limit ${one.name} shares its lines with other text. Put it on lines of its own in the text first.`);
};
/** Checks that a change touched the named rate limits and nothing else. Returns the scan of the new text. */
function verifyLimits(before, after, names) {
  const was = scan(before);
  const now = scan(after);
  sure(JSON.stringify(shape(was)) === JSON.stringify(shape(now)), "the rules");
  sure(JSON.stringify(limitShape(was, names)) === JSON.stringify(limitShape(now, names)), "the other rate limits");
  sure(now.routes.length === was.routes.length && now.exceptions.length === was.exceptions.length, "the routes and exceptions");
  // The lines of the named rate limits aside, the two texts are the same.
  const named = [...was.limits, ...now.limits].filter((one) => names.includes(one.name));
  if (named.every((one) => one.owns)) {
    const rest = (sc, text) => trim(cutLines(text, sc.limits.filter((one) => names.includes(one.name))));
    sure(rest(was, before) === rest(now, after), "the text around them");
  }
  return now;
}

/** Puts the text of a rate limit into a route, after its other rate limits. Returns the new text. */
export function insertLimit(text, piece, { scope } = {}) {
  const sc = scan(text);
  const { name, multiline } = soleLimit(piece);
  if (sc.limits.some((one) => one.name === name)) throw new Refused(`A rate limit named ${name} exists. Choose another name.`);
  const route = sc.routes.find((one) => one.name === scope && !one.off);
  if (!route || !route.node.children) throw new Refused(scope ? `There is no route named ${scope}.` : "A rate limit belongs to a route. Choose one.");
  const there = sc.limits.filter((one) => one.scope === scope);
  let where;
  if (there.length) {
    const last = there.at(-1);
    ownLimit(last);
    where = { at: last.nextLine, indent: last.indent };
  } else {
    const close = route.node.close;
    const ls = text.lastIndexOf("\n", close - 1) + 1;
    const inner = `${route.indent}    `;
    where = ls > route.node.open && /^[ \t]*$/.test(text.slice(ls, close)) ? { at: ls, indent: inner } : { at: close, indent: inner, inline: route };
  }
  const body = `${piece.replace(/\s+$/, "")}\n`;
  const made = put(text, where, multiline ? body : shift(body, "", where.indent));
  const now = scan(made);
  sure(now.limits.filter((one) => one.name === name && one.scope === scope && !one.off).length === 1, "the new rate limit");
  sure(JSON.stringify(shape(sc)) === JSON.stringify(shape(now)), "the rules");
  sure(JSON.stringify(limitShape(sc)) === JSON.stringify(limitShape(now, [name])), "the other rate limits");
  sure(now.routes.length === sc.routes.length && now.exceptions.length === sc.exceptions.length, "the routes and exceptions");
  return made;
}

/** Writes new text for a rate limit in place of the old one, in the lines that it had. Returns the new text. */
export function replaceLimit(text, name, piece, { at } = {}) {
  const sc = scan(text);
  const old = findLimit(sc, name, at);
  if (old.off) throw new Refused(`The rate limit ${name} is switched off. Switch it on to change it.`);
  const parsed = soleLimit(piece);
  if (parsed.name !== name && sc.limits.some((one) => one.name === parsed.name)) throw new Refused(`A rate limit named ${parsed.name} exists. Choose another name.`);
  const body = `${piece.replace(/\s+$/, "")}\n`;
  const made = old.owns
    ? text.slice(0, old.lineStart) + (parsed.multiline ? body : shift(body, "", old.indent)) + text.slice(old.nextLine)
    : text.slice(0, old.start) + piece.trim() + text.slice(old.end);
  const now = verifyLimits(text, made, [name, parsed.name]);
  sure(now.limits.length === sc.limits.length && now.limits.filter((one) => one.name === parsed.name).length === 1, "the rate limit itself");
  return made;
}

/** Switches rate limits off or on, the way rules are. `items` are `{ name, at }`. Returns the new text. */
export function setLimitsOff(text, items, off) {
  const sc = scan(text);
  const edits = [];
  for (const one of items) {
    const rec = findLimit(sc, one.name, one.at);
    if (rec.off !== off && !edits.includes(rec)) edits.push(rec);
  }
  let made = text;
  for (const rec of [...edits].sort((a, b) => b.start - a.start)) {
    if (rec.slashed) {
      if (!/^\/-[ \t]*$/.test(text.slice(rec.node.slashAt, rec.node.nameAt))) throw new Refused(`The slashdash of ${rec.name} has a comment or a line break behind it. Switch it on in the text.`);
      made = made.slice(0, rec.node.slashAt) + made.slice(rec.node.nameAt);
      continue;
    }
    ownLimit(rec);
    const piece = text.slice(rec.lineStart, rec.nextLine);
    if (off) {
      if (ODD_BREAK.test(piece)) throw new Refused(`The rate limit ${rec.name} has a line break that only some readers see, so it cannot be switched off. Remove that character in the text first.`);
      made = made.slice(0, rec.lineStart) + dashLines(piece, rec.indent) + made.slice(rec.nextLine);
    } else {
      if (sc.limits.some((other) => other !== rec && other.name === rec.name && !other.off)) throw new Refused(`Another rate limit is named ${rec.name}, so this one cannot be switched on.`);
      made = made.slice(0, rec.lineStart) + undashLines(piece) + made.slice(rec.nextLine);
    }
  }
  if (made === text) return text;
  const now = scan(made);
  sure(now.limits.length === sc.limits.length, "the number of rate limits");
  for (const rec of edits) {
    const mate = now.limits[sc.limits.indexOf(rec)];
    sure(mate.name === rec.name && mate.off === off && ruleBody(now, mate) === ruleBody(sc, rec), "the rate limit itself");
  }
  const names = edits.map((rec) => rec.name);
  sure(JSON.stringify(shape(sc)) === JSON.stringify(shape(now)), "the rules");
  sure(JSON.stringify(limitShape(sc, names)) === JSON.stringify(limitShape(now, names)), "the other rate limits");
  sure(now.routes.length === sc.routes.length && now.exceptions.length === sc.exceptions.length, "the routes and exceptions");
  sure(trim(cutLines(text, edits)) === trim(cutLines(made, edits.map((rec) => now.limits[sc.limits.indexOf(rec)]))), "the text around them");
  return made;
}

/** Removes rate limits. `items` are `{ name, at }`. Returns the new text. */
export function removeLimits(text, items) {
  const sc = scan(text);
  const recs = [];
  for (const one of items) {
    const rec = findLimit(sc, one.name, one.at);
    if (!recs.includes(rec)) recs.push(rec);
  }
  let made = text;
  for (const rec of [...recs].sort((a, b) => b.start - a.start)) {
    if (rec.owns) made = made.slice(0, rec.lineStart) + made.slice(rec.nextLine);
    else {
      let to = rec.end;
      while (/[ \t;]/.test(text[to] ?? "")) to += 1;
      made = made.slice(0, rec.start) + made.slice(to);
    }
  }
  const now = scan(made);
  const gone = new Set(recs);
  sure(now.limits.length === sc.limits.length - recs.length, "the number of rate limits");
  const left = (scn, skip) => scn.limits.filter((one) => !skip.has(one)).map((one) => `${one.scope}\u0000${one.name}\u0000${one.off}\u0000${ruleBody(scn, one)}`);
  sure(JSON.stringify(left(sc, gone)) === JSON.stringify(left(now, new Set())), "the other rate limits");
  sure(JSON.stringify(shape(sc)) === JSON.stringify(shape(now)), "the rules");
  sure(now.routes.length === sc.routes.length && now.exceptions.length === sc.exceptions.length, "the routes and exceptions");
  return made;
}

/** A name for a copy of a rate limit, free in the text. */
export function freeLimitName(sc, base) {
  const taken = new Set(sc.limits.map((one) => one.name));
  const stem = base.slice(0, 48);
  let name = `${stem}-copy`;
  for (let n = 2; taken.has(name); n += 1) name = `${stem}-copy-${n}`;
  return name;
}

/** Copies a rate limit right under itself with a new name. Returns the new text. */
export function duplicateLimit(text, name, copy, { at } = {}) {
  const sc = scan(text);
  const old = findLimit(sc, name, at);
  if (sc.limits.some((one) => one.name === copy)) throw new Refused(`A rate limit named ${copy} exists. Choose another name.`);
  ownLimit(old);
  if (old.off) throw new Refused(`The rate limit ${name} is switched off. Switch it on to copy it.`);
  const arg = old.node.args[0];
  if (!arg) throw new Refused("The rate limit has no name in the text.");
  const piece = wholeLines(text, old);
  const made = piece.slice(0, arg.start - old.lineStart) + quote(copy) + piece.slice(arg.end - old.lineStart);
  const next = text.slice(0, old.nextLine) + (old.nextLine === text.length && !text.endsWith("\n") ? "\n" : "") + made + text.slice(old.nextLine);
  const now = scan(next);
  sure(now.limits.filter((one) => one.name === copy && one.scope === old.scope).length === 1 && now.limits.length === sc.limits.length + 1, "the copy");
  sure(JSON.stringify(shape(sc)) === JSON.stringify(shape(now)), "the rules");
  sure(JSON.stringify(limitShape(sc)) === JSON.stringify(limitShape(now, [copy])), "the other rate limits");
  return next;
}

/** The rate limits of a text by route, in the order of the text. A route without one is there too. */
export function limitGroups(sc) {
  const out = [];
  for (const route of sc.routes) if (!route.off && route.name !== null) out.push({ scope: route.name, limits: [] });
  for (const limit of sc.limits) out.find((one) => one.scope === limit.scope)?.limits.push(limit);
  return out;
}

/** What a draft changed in the rate limits: how many were added, removed, switched or written again. */
export function limitChanges(before, after) {
  const was = scan(before);
  const now = scan(after);
  const old = new Map(was.limits.map((one) => [one.name, one]));
  const fresh = new Map(now.limits.map((one) => [one.name, one]));
  const parts = { added: 0, removed: 0, switched: 0, edited: 0 };
  for (const [name, one] of fresh) {
    const mate = old.get(name);
    if (!mate) parts.added += 1;
    else {
      if (mate.off !== one.off) parts.switched += 1;
      if (ruleBody(was, mate).replace(/\s+/g, " ") !== ruleBody(now, one).replace(/\s+/g, " ") || mate.scope !== one.scope) parts.edited += 1;
    }
  }
  for (const name of old.keys()) if (!fresh.has(name)) parts.removed += 1;
  return { count: Object.values(parts).reduce((sum, one) => sum + one, 0), parts };
}

/** A sentence for the key of a rate limit, for the list. */
export function keyText(keys) {
  const one = (key) => {
    switch (key.kind) {
      case "client-ip":
        return "client address";
      case "client-prefix":
        return `client network /${key.v4} or /${key.v6}`;
      case "host":
        return "host";
      case "method":
        return "method";
      case "jwt-subject":
        return "signed-in user";
      case "header":
        return `header ${key.name}`;
      case "json":
        return `JSON ${key.pointer}`;
      default:
        return key.kind;
    }
  };
  return keys.map(one).join(" + ");
}

// The `packs` block: the rule packs that a policy runs.

/**
 * The `packs` block of a scanned policy text: the packs that it names, in
 * the order of the text, and the rules that it switches off. `node` is the
 * block, or null when the text has none.
 */
export function packsOf(sc) {
  const blocks = sc.top.filter((one) => one.name === "packs" && !one.slash);
  const node = blocks[0] ?? null;
  const uses = [];
  const off = [];
  for (const child of node?.children ?? []) {
    if (child.slash) continue;
    if (child.name === "use") uses.push({ name: firstString(child) ?? "", shadow: child.props.some((one) => one.key === "mode" && one.value === "shadow") });
    else if (child.name === "off") for (const arg of child.args) off.push(arg.value);
  }
  return { node, uses, off, many: blocks.length > 1 };
}

const packsText = ({ uses, off }) => {
  const lines = uses.map((one) => `    use ${quote(one.name)}${one.shadow ? ' mode="shadow"' : ""}`);
  for (const name of off) lines.push(`    off ${quote(name)}`);
  return lines.length ? `packs {\n${lines.join("\n")}\n}` : "";
};

/**
 * Writes the `packs` block as `uses` (`{ name, shadow }`, in order) and `off`
 * (names of rules, each `<pack>.<rule>`). With neither, the block goes. A
 * new block goes after the last rule of the policy itself, where the rules
 * of the packs run. Returns the new text.
 */
export function setPacks(text, want) {
  const sc = scan(text);
  const found = packsOf(sc);
  if (found.many) throw new Refused("The text has more than one packs block. Put them together in the text first.");
  const block = packsText(want);
  let made;
  if (found.node) {
    const node = found.node;
    if (hasComment(sc.view, node)) throw new Refused("The packs block has a comment inside it. Change the block in the text, so that the comment stays.");
    const ls = text.lastIndexOf("\n", node.start - 1) + 1;
    const lf = text.indexOf("\n", node.end);
    const lineEnd = lf < 0 ? text.length : lf;
    if (!/^[ \t]*$/.test(text.slice(ls, node.start)) || !/^[ \t\r]*$/.test(text.slice(node.end, lineEnd))) throw new Refused("The packs block shares its lines with other text. Put it on lines of its own in the text first.");
    if (block) made = text.slice(0, node.start) + block + text.slice(node.end);
    else {
      // The block goes with one empty line before it.
      let from = ls;
      const above = from > 0 ? text.lastIndexOf("\n", from - 2) + 1 : 0;
      if (from > 0 && /^[ \t\r]*$/.test(text.slice(above, from - 1))) from = above;
      made = text.slice(0, from) + text.slice(lf < 0 ? text.length : lf + 1);
    }
  } else {
    if (!block) return text;
    const last = sc.rules.filter((rule) => !rule.scope && rule.owns).at(-1);
    if (last && last.nextLine <= text.length) {
      const head = text.slice(0, last.nextLine);
      const tail = text.slice(last.nextLine);
      made = `${head}${head.endsWith("\n") ? "" : "\n"}\n${block}\n${tail && !/^[ \t\r]*\n/.test(tail) ? "\n" : ""}${tail}`;
    } else made = `${text}${!text || text.endsWith("\n") ? "" : "\n"}${text ? "\n" : ""}${block}\n`;
  }
  const now = scan(made);
  sure(JSON.stringify(shape(sc)) === JSON.stringify(shape(now)), "the rules");
  sure(now.routes.length === sc.routes.length && now.exceptions.length === sc.exceptions.length && now.limits.length === sc.limits.length, "the routes, exceptions and rate limits");
  sure(now.top.length === sc.top.length + (found.node ? (block ? 0 : -1) : 1), "the other parts of the policy");
  const got = packsOf(now);
  const asked = [want.uses.map((one) => ({ name: one.name, shadow: Boolean(one.shadow) })), [...want.off]];
  sure(JSON.stringify([got.uses, got.off]) === JSON.stringify(asked), "the packs block");
  return made;
}

/** How many packs and rules of packs two texts run differently. */
export function packChanges(before, after) {
  const read = (text) => {
    const found = packsOf(scan(text));
    return new Map([...found.uses.map((one) => [`use ${one.name}`, one.shadow]), ...found.off.map((name) => [`off ${name}`, true])]);
  };
  const was = read(before);
  const now = read(after);
  let count = 0;
  for (const [key, value] of now) if (was.get(key) !== value) count += 1;
  for (const key of was.keys()) if (!now.has(key)) count += 1;
  return count;
}

// The traps block and the answers block.

/** The kinds of trap that are a list of names, in the order of the block. */
export const TRAP_LISTS = ["path", "prefix", "parameter", "header", "cookie", "credential"];
const propOf = (node, key) => node.props.find((one) => one.key === key)?.value ?? null;
const numberIn = (value) => (value === null || value === undefined || !/^\d+$/.test(String(value)) ? null : Number(value));
const sole = (sc, name) => {
  const blocks = sc.top.filter((one) => one.name === name && !one.slash);
  return { node: blocks[0] ?? null, many: blocks.length > 1 };
};

/**
 * The `traps` block of a text: `shadow`, `status`, a list of names for each
 * kind of `TRAP_LISTS`, `decoys` and `lures`. `odd` says that the block holds
 * something that this code would not write again, such as a part that is
 * switched off.
 */
export function trapsOf(sc) {
  const { node, many } = sole(sc, "traps");
  const found = { node, many, shadow: false, status: null, decoys: [], lures: [], odd: false };
  for (const key of TRAP_LISTS) found[key] = [];
  if (!node) return found;
  found.shadow = propOf(node, "mode") === "shadow";
  found.status = numberIn(propOf(node, "status"));
  if (node.hidden || node.args.length || node.props.some((one) => one.key !== "mode" && one.key !== "status")) found.odd = true;
  for (const child of node.children ?? []) {
    if (child.slash || child.hidden || child.children) found.odd = true;
    else if (TRAP_LISTS.includes(child.name) && !child.props.length) for (const arg of child.args) found[child.name].push(arg.value);
    else if (child.name === "decoy") found.decoys.push({ path: firstString(child) ?? "", status: numberIn(propOf(child, "status")), type: propOf(child, "content-type"), body: propOf(child, "body") ?? "" });
    else if (child.name === "lure") found.lures.push({ kind: firstString(child) ?? "", path: propOf(child, "path") ?? "", name: propOf(child, "name"), text: propOf(child, "text") });
    else found.odd = true;
  }
  return found;
}

const plainTraps = (one) => ({
  shadow: Boolean(one.shadow),
  status: one.status ?? null,
  ...Object.fromEntries(TRAP_LISTS.map((key) => [key, [...one[key]]])),
  decoys: one.decoys.map((decoy) => ({ path: decoy.path, status: decoy.status ?? null, type: decoy.type || null, body: decoy.body })),
  lures: one.lures.map((lure) => ({ kind: lure.kind, path: lure.path, name: lure.name || null, text: lure.text || null })),
});
/** How many traps of every kind a block has. */
export const trapCount = (one) => TRAP_LISTS.reduce((sum, key) => sum + one[key].length, 0) + one.decoys.length + one.lures.length;

const trapsText = (want) => {
  const lines = [];
  for (const key of TRAP_LISTS) for (const value of want[key]) lines.push(`    ${key} ${quote(value)}`);
  for (const one of want.decoys) lines.push(`    decoy ${quote(one.path)}${one.status ? ` status=${one.status}` : ""}${one.type ? ` content-type=${quote(one.type)}` : ""} body=${quote(one.body)}`);
  for (const one of want.lures) lines.push(`    lure ${quote(one.kind)}${one.name ? ` name=${quote(one.name)}` : ""} path=${quote(one.path)}${one.text ? ` text=${quote(one.text)}` : ""}`);
  if (!lines.length) return "";
  return `traps${want.shadow ? ' mode="shadow"' : ""}${want.status ? ` status=${want.status}` : ""} {\n${lines.join("\n")}\n}`;
};

/**
 * Writes one block of the top level that a policy has once. An empty `block`
 * takes it away. A new block goes to the end of the text. `same(now)` says
 * whether the text that was made reads as what was asked for.
 */
function setTop(text, name, block, same) {
  const sc = scan(text);
  const { node, many } = sole(sc, name);
  if (many) throw new Refused(`The text has more than one ${name} block. Put them together in the text first.`);
  let made;
  if (node) {
    if (hasComment(sc.view, node)) throw new Refused(`The ${name} block has a comment inside it. Change the block in the text, so that the comment stays.`);
    const ls = text.lastIndexOf("\n", node.start - 1) + 1;
    const lf = text.indexOf("\n", node.end);
    const lineEnd = lf < 0 ? text.length : lf;
    if (!/^[ \t]*$/.test(text.slice(ls, node.start)) || !/^[ \t\r]*$/.test(text.slice(node.end, lineEnd))) throw new Refused(`The ${name} block shares its lines with other text. Put it on lines of its own in the text first.`);
    if (block) made = text.slice(0, node.start) + block + text.slice(node.end);
    else {
      // The block goes with one empty line before it.
      let from = ls;
      const above = from > 0 ? text.lastIndexOf("\n", from - 2) + 1 : 0;
      if (from > 0 && /^[ \t\r]*$/.test(text.slice(above, from - 1))) from = above;
      made = text.slice(0, from) + text.slice(lf < 0 ? text.length : lf + 1);
    }
  } else {
    if (!block) return text;
    made = `${text}${!text || text.endsWith("\n") ? "" : "\n"}${text ? "\n" : ""}${block}\n`;
  }
  const now = scan(made);
  sure(JSON.stringify(shape(sc)) === JSON.stringify(shape(now)), "the rules");
  sure(now.routes.length === sc.routes.length && now.exceptions.length === sc.exceptions.length && now.limits.length === sc.limits.length, "the routes, exceptions and rate limits");
  sure(now.top.length === sc.top.length + (node ? (block ? 0 : -1) : 1), "the other parts of the policy");
  sure(same(now), `the ${name} block`);
  return made;
}

const ODD_BLOCK = (name) => `The ${name} block has a part that this page does not write, such as a line that is switched off. Change the block in the text.`;

/** Writes the `traps` block as `want`, which has the form of `trapsOf`. Without a trap the block goes. Returns the new text. */
export function setTraps(text, want) {
  if (trapsOf(scan(text)).odd) throw new Refused(ODD_BLOCK("traps"));
  const block = trapsText(want);
  const asked = JSON.stringify(plainTraps(block ? want : trapsOf({ top: [] })));
  return setTop(text, "traps", block, (now) => !trapsOf(now).odd && JSON.stringify(plainTraps(trapsOf(now))) === asked);
}

/**
 * The `answers` block of a text: `status`, `keep` (numbers), `body` with its
 * `type`, `headers` (pairs of name and value), `delay` and `jitter` as the
 * text writes them.
 */
export function answersOf(sc) {
  const { node, many } = sole(sc, "answers");
  const found = { node, many, status: null, keep: [], body: null, type: null, headers: [], delay: null, jitter: null, odd: false };
  if (!node) return found;
  if (node.hidden || node.args.length || node.props.length) found.odd = true;
  const seen = new Set();
  for (const child of node.children ?? []) {
    const once = child.name !== "header" && seen.has(child.name);
    seen.add(child.name);
    if (child.slash || child.hidden || child.children || once) found.odd = true;
    else if (child.name === "status" && child.args.length === 1 && !child.props.length) found.status = numberIn(child.args[0].value);
    else if (child.name === "keep" && !child.props.length) found.keep = child.args.map((arg) => numberIn(arg.value));
    else if (child.name === "body" && child.args.length === 1) [found.body, found.type] = [child.args[0].value, propOf(child, "content-type")];
    else if (child.name === "header" && child.args.length === 2 && !child.props.length) found.headers.push([child.args[0].value, child.args[1].value]);
    else if (child.name === "delay" && child.args.length === 1) [found.delay, found.jitter] = [child.args[0].value, propOf(child, "jitter")];
    else found.odd = true;
  }
  return found;
}

const plainAnswers = (one) => ({
  status: one.status ?? null,
  keep: [...one.keep],
  body: one.body || null,
  type: one.body ? one.type || null : null,
  headers: one.headers.map(([name, value]) => [name, value]),
  delay: one.delay || (one.jitter ? "0ms" : null),
  jitter: one.jitter || null,
});
/** Whether a face sets anything. */
export const answersSet = (one) => JSON.stringify(plainAnswers(one)) !== JSON.stringify(plainAnswers(answersOf({ top: [] })));

const answersText = (want) => {
  const one = plainAnswers(want);
  const lines = [];
  if (one.status) lines.push(`    status ${one.status}`);
  if (one.keep.length) lines.push(`    keep ${one.keep.join(" ")}`);
  if (one.body) lines.push(`    body ${quote(one.body)}${one.type ? ` content-type=${quote(one.type)}` : ""}`);
  for (const [name, value] of one.headers) lines.push(`    header ${quote(name)} ${quote(value)}`);
  if (one.delay) lines.push(`    delay ${quote(one.delay)}${one.jitter ? ` jitter=${quote(one.jitter)}` : ""}`);
  return lines.length ? `answers {\n${lines.join("\n")}\n}` : "";
};

/** Writes the `answers` block as `want`, which has the form of `answersOf`. A face that sets nothing takes the block away. Returns the new text. */
export function setAnswers(text, want) {
  if (answersOf(scan(text)).odd) throw new Refused(ODD_BLOCK("answers"));
  const block = answersText(want);
  const asked = JSON.stringify(plainAnswers(block ? want : answersOf({ top: [] })));
  return setTop(text, "answers", block, (now) => !answersOf(now).odd && JSON.stringify(plainAnswers(answersOf(now))) === asked);
}

/** How many traps, and parts of the face of refusals, two texts have differently. */
export function trapChanges(before, after) {
  const read = (text) => {
    const sc = scan(text);
    const traps = trapsOf(sc);
    const face = plainAnswers(answersOf(sc));
    const all = new Map();
    if (trapCount(traps)) all.set("traps", `${traps.shadow} ${traps.status}`);
    for (const key of TRAP_LISTS) for (const value of traps[key]) all.set(`${key} ${value}`, "");
    for (const one of traps.decoys) all.set(`decoy ${one.path}`, JSON.stringify(one));
    for (const one of traps.lures) all.set(`lure ${one.path}`, JSON.stringify(one));
    for (const [key, value] of Object.entries(face)) if (value !== null && !(Array.isArray(value) && !value.length)) all.set(`answers ${key}`, JSON.stringify(value));
    return all;
  };
  const was = read(before);
  const now = read(after);
  let count = 0;
  for (const [key, value] of now) if (was.get(key) !== value) count += 1;
  for (const key of was.keys()) if (!now.has(key)) count += 1;
  return count;
}
