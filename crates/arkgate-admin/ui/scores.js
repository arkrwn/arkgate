// Combined scoring of a client: the page of the clients with the
// highest scores, and the part of an event that says what its client scored.
// Every value from the server reaches the page as text, never as markup.
import { api, el, every } from "/app.js";
import { empty, facts, failure, head, listControls, loading, moment, mono, plural, row, state, table } from "/parts.js";

const asText = (value, limit = 64) => (typeof value === "string" ? value.slice(0, limit) : "");
const asNumber = (value) => (typeof value === "number" && Number.isFinite(value) ? value : null);
const KINDS = { detect: "warn", slow: "warn", challenge: "warn", respond: "decoy", block: "bad", divert: "decoy" };
const VERBS = { block: "Refuses", divert: "Diverts", slow: "Slows", challenge: "Asks for work", respond: "Answers itself" };
// What became of the work that a stage asked of a request.
const WORKED = {
  passed: "The request had the work that the stage asks for, and went on",
  asked: "The stage asked for work. The request had none, and was answered with what to work on",
  weak: "The work of the request was less than the stage asks for now. It was answered with what to work on",
  expired: "The work of the request was too old. It was answered with what to work on",
  invalid: "What the request sent as its work was not made for this client by this proxy. It was answered with what to work on",
};

/** What a stage does, in a few words. */
function actionText(action, mode) {
  const name = asText(action, 16);
  if (!name) return "None";
  if (name === "detect") return "Records";
  const verb = Object.hasOwn(VERBS, name) ? VERBS[name] : name;
  return mode === "enforce" ? verb : `${verb} (shadow)`;
}

// Whose stage held a request, when it was not the one of the address.
const HELD_BY = { network: "by its network", subject: "by its subject" };

function stageBadge(client) {
  const stage = asNumber(client.stage) ?? 0;
  if (!stage) return el("span", { class: "soft" }, "None");
  const action = asText(client.action, 16);
  const by = Object.hasOwn(HELD_BY, client.by) ? HELD_BY[client.by] : null;
  return state(KINDS[action] ?? "", `Stage ${stage}${action ? `, ${action}` : ""}${by ? `, ${by}` : ""}`);
}

/** The score of the network of an address, with its stage when it is in one. */
function networkCell(client) {
  const part = client.network && typeof client.network === "object" && !Array.isArray(client.network) ? client.network : null;
  const score = part ? asNumber(part.score) : null;
  if (score === null) return el("td", { class: "num soft" }, "");
  const stage = asNumber(part.stage) ?? 0;
  return el("td", { class: "num" }, stage ? `${score}, stage ${stage}` : String(score));
}

const SORTS = { client: (c) => asText(c.client), score: (c) => asNumber(c.score) ?? -1, stage: (c) => asNumber(c.stage) ?? 0, seen: (c) => asNumber(c.seen) ?? 0 };

/** The page: the clients that score highest in the latest events. The
 * search, filter and sort live in the hash, so a reload keeps them. */
export async function scores(_, question) {
  const given = new URLSearchParams(question ?? "");
  const holder = el("div");
  let list = [];
  let failed = null;
  let loaded = false;
  const controls = listControls({
    path: "scores", question, label: "clients", placeholder: "Search address",
    filters: [{ key: "stage", label: "Stage", options: [["", "All stages"], ["held", "In a stage"], ["free", "No stage"]] }],
    sort: "score", sorts: Object.keys(SORTS), change: () => (pin(), draw()),
  });
  // The first order is the highest score on top. The address says so when it is the other way round.
  if (!given.has("sort") && !given.has("dir")) controls.state.dir = "desc";
  const pin = () => {
    if (controls.state.sort !== "score" || controls.state.dir !== "asc") return;
    const [path, text = ""] = location.hash.slice(1).split("?");
    const next = new URLSearchParams(text);
    next.set("sort", "score");
    history.replaceState(null, "", `#${path}?${next}`);
  };
  const line = el("span", {});
  const draw = () => {
    const held = list.filter((c) => (asNumber(c.stage) ?? 0) > 0).length;
    line.textContent = !loaded ? "" : list.length ? `${plural(list.length, "scored client")}, ${held} held in a stage.` : "No client is scored yet.";
    if (failed) return holder.replaceChildren(failure(failed, () => load(false)));
    if (!loaded) return holder.replaceChildren(loading());
    controls.count(0, list.length);
    if (!list.length) return holder.replaceChildren(empty("No scored client", "A scoring block in the policy turns this on."));
    const word = controls.state.q.toLowerCase();
    const matched = list.filter((c) => (!word || asText(c.client).toLowerCase().includes(word)) && (!controls.state.stage || ((asNumber(c.stage) ?? 0) > 0) === (controls.state.stage === "held")));
    const shown = controls.sorted(matched, (c, key) => (SORTS[key] ?? SORTS.score)(c));
    controls.count(shown.length, list.length);
    if (!shown.length) return holder.replaceChildren(controls.none(list.length));
    // The column of the network is there only for a policy that scores networks.
    const networks = list.some((client) => client.network && typeof client.network === "object");
    const rows = shown.map((client) =>
      row(
        mono(asText(client.client) || "Unknown"),
        el("td", { class: "num" }, client.score === null || client.score === undefined ? "Held" : String(asNumber(client.score) ?? "")),
        ...(networks ? [networkCell(client)] : []),
        stageBadge(client),
        (Array.isArray(client.inputs) ? client.inputs : []).slice(0, 9).map((name) => asText(name)).join(", "),
        actionText(client.action, asText(client.mode, 16)),
        asNumber(client.seen) ? moment(client.seen) : "",
        asText(client.replica),
      ),
    );
    holder.replaceChildren(table([{ key: "client", label: "Client" }, { key: "score", label: "Score", num: true }, ...(networks ? [{ label: "Network", num: true }] : []), { key: "stage", label: "Stage" }, "Inputs", "Action", { key: "seen", label: "Last seen" }, "Proxy"], rows, "Clients by score", controls));
  };
  const load = async (background) => {
    try {
      const data = await api("GET", "scores", undefined, background);
      list = Array.isArray(data?.clients) ? data.clients.slice(0, 50) : [];
      failed = null;
    } catch (error) {
      if (error.status === 401) return;
      failed = error;
    }
    loaded = true;
    draw();
  };
  draw();
  await load(false);
  every(() => load(true), 5, holder);
  return [head("Client scores", line), controls.bar, holder];
}

/** The scoring record of an event, when it has one. */
export function scoringDetails(e, cell) {
  const s = e.scoring;
  if (!s || typeof s !== "object" || Array.isArray(s)) return null;
  const none = (text) => el("span", { class: "soft" }, text);
  const list = (names) => (Array.isArray(names) ? names.slice(0, 9).map((name) => asText(name)).filter(Boolean) : []);
  const inputs = list(s.inputs);
  const fed = list(s.fed);
  const reason = asText(s.reason, 128);
  const stage = asNumber(s.stage) ?? 0;
  const label = stage ? `Stage ${stage}, ${actionText(s.action, asText(s.mode, 16)).toLowerCase()}` : "No stage";
  // The score of the subject of the token and of the network of the address, when the policy scores them.
  const other = (part) => {
    if (!part || typeof part !== "object" || Array.isArray(part) || asNumber(part.score) === null) return null;
    const level = asNumber(part.stage) ?? 0;
    const why = asText(part.reason, 128);
    const fired = list(part.inputs);
    const text = `${asNumber(part.score)}${level ? `, stage ${level}, ${actionText(part.action, asText(s.mode, 16)).toLowerCase()}` : ""}${fired.length ? `, fired ${fired.join(", ")}` : ""}`;
    return why ? el("span", {}, `${text} `, cell("reason", why, mono(why))) : text;
  };
  // What the clients with the signature of this request looked like, when they were a campaign.
  const c = s.campaign && typeof s.campaign === "object" && !Array.isArray(s.campaign) ? s.campaign : null;
  const [clients, samples, share] = c ? [asNumber(c.clients), asNumber(c.samples), asNumber(c.share)] : [null, null, null];
  const campaign = clients === null || samples === null || share === null ? null : `About ${clients} addresses sent as one program. ${samples} of its requests had an input, ${share}% of all that it sent.`;
  // How the client of this request sent its requests, when it had the rhythm of one that thinks between them.
  const r = s.rhythm && typeof s.rhythm === "object" && !Array.isArray(s.rhythm) ? s.rhythm : null;
  const [run, varied, pause] = r ? [asNumber(r.run), asNumber(r.varied), asNumber(r.pause_ms)] : [null, null, null];
  const rhythm = run === null || varied === null || pause === null ? null : `${run} requests in a row came one at a time, each a while after the answer before it. ${varied} of the pauses differed from the one before. This request came ${pause} ms after the last answer.`;
  const REFUSED = { network: "Yes, by the stage of the network of its address", subject: "Yes, by the stage of the subject of its token" };
  const slowed = asNumber(s.slowed_ms);
  return el(
    "div",
    { class: "behavior" },
    el("h3", {}, "Client score"),
    facts([
      ["Score", asNumber(s.score) === null ? none("Held") : String(asNumber(s.score))],
      ["Stage", reason ? el("span", {}, `${label} `, cell("reason", reason, mono(reason))) : label],
      ["Inputs", inputs.length ? mono(inputs.join(", ")) : none("None")],
      ["Fed the score", fed.length ? mono(fed.join(", ")) : none("None")],
      ["Subject", other(s.subject)],
      ["Network", other(s.network)],
      ["Campaign", campaign],
      ["Rhythm", rhythm],
      ["Slowed", slowed === null ? null : `Held for ${slowed} ms by the stage, and then sent on`],
      ["Work", Object.hasOwn(WORKED, s.worked) ? WORKED[s.worked] : null],
      ["Refused", s.enforced === true && s.action !== "respond" && s.action !== "challenge" ? (s.action === "slow" ? "Yes, because as many requests of the client as may wait were waiting" : Object.hasOwn(REFUSED, s.by) ? REFUSED[s.by] : "Yes") : null],
      ["Answered", s.enforced === true && s.action === "respond" ? "By the stage, with the body that the policy wrote. The request did not reach the upstream." : null],
      ["Spared", s.spared === true ? "The address is held by a stage. The request went on because no stage holds the subject of its token." : null],
    ]),
  );
}

// What the proxy made of a request that said it was an agent.
const AGENT_VERDICTS = {
  verified: ["good", "Verified", "The request has a signature of a key that the policy lists for this agent. It was good at that time and made for this host."],
  refused: ["bad", "Refused", "The signature is good, and the policy refuses this agent."],
  impostor: ["bad", "Impostor", "Its User-Agent names this agent, and it has no good signature of the agent."],
  invalid: ["warn", "Invalid", "It names a key of this agent, and its signature is not good."],
  unknown: ["", "Unknown", "It is signed with a key that the policy does not list. Nothing is held against it."],
};
const AGENT_WHY = {
  unsigned: "It has no signature",
  signature: "The signature does not fit the request, or is missing beside its description",
  expired: "The signature has ended",
  early: "The signature starts later than now",
  lifetime: "The signature says it is good for longer than the policy lets one be",
  times: "The signature does not say when it starts and when it ends",
  components: "The signature does not cover the host, or covers a part that the request does not have",
  algorithm: "The signature names an algorithm other than Ed25519",
  key: "The key is not in the policy",
  malformed: "The signature headers could not be read",
};

// A request for an object that its client was not given.
const GIVEN_VERDICTS = {
  foreign: ["bad", "Foreign", "An answer of the application gave this object to another client, and none gave it to this one."],
  ungiven: ["warn", "Ungiven", "No answer gave this object to anybody, and this client was listed the objects of the kind."],
};

/** The record of a given object of an event, when it has one. */
export function givenDetails(e, cell) {
  const g = e.given;
  if (!g || typeof g !== "object" || Array.isArray(g) || !Object.hasOwn(GIVEN_VERDICTS, g.verdict)) return null;
  const [kind, label, text] = GIVEN_VERDICTS[g.verdict];
  const name = asText(g.kind, 32);
  // The application let the client have an object that it never gave to it: that is the finding.
  const answered = g.answered === true ? el("span", {}, state("bad", "Answered"), " The application answered with a status below 400. Check that it lets only the owner of the object have it.") : el("span", {}, state("", "Not answered"), " The application refused the request, or it never got there.");
  return el(
    "div",
    { class: "behavior" },
    el("h3", {}, "Given objects"),
    facts([
      ["Verdict", el("span", {}, cell("given", g.verdict, state(kind, label)), ` ${text}`)],
      ["Kind", name ? cell("given_kind", name, mono(name)) : null],
      ["Application", answered],
      ["Counted", g.again === true ? "No. This client asked for this object before, and one question counts once." : "Yes, when the Client score has the input on."],
    ]),
  );
}

// What was found in the prompt of a request and in its answer.
const PROMPT_SIGNS = {
  hidden: ["bad", "Hidden text", "The prompt carries text that no reader sees: characters without a width, a change of the direction of the writing, or letters of the block of tags."],
  turn: ["bad", "Turn marks", "The prompt carries the marks with which a model separates the turns of a conversation. A person does not write them."],
  varied: ["warn", "Varied", "The client sent one prompt again and again with a part of it changed."],
  over: ["warn", "Over budget", "The client was over a budget of prompts of the policy."],
  leaked: ["bad", "Leaked", "The answer carried a mark that the policy says stands only in the instructions of the model."],
};

/** What the proxy made of the prompt of an event and of its answer, when the event has one. No text of either is in the record. */
export function promptDetails(e, cell) {
  const p = e.prompt;
  if (!p || typeof p !== "object" || Array.isArray(p)) return null;
  const count = (value) => (Number.isInteger(value) && value >= 0 ? value : null);
  const [bytes, texts, tries, answered] = [count(p.bytes), count(p.texts), count(p.tries), count(p.answered)];
  const signs = (Array.isArray(p.signs) ? p.signs : []).filter((sign) => Object.hasOwn(PROMPT_SIGNS, sign)).slice(0, 5);
  const sign = (name) => {
    const [kind, label, text] = PROMPT_SIGNS[name];
    return el("p", {}, cell("prompt_sign", name, state(kind, label)), ` ${text}`);
  };
  return el(
    "div",
    { class: "behavior" },
    el("h3", {}, "Prompt"),
    facts([
      ["Asked", bytes === null ? null : `${plural(bytes, "byte")} in ${plural(texts ?? 0, "text")}`],
      ["Tries", tries ? `${tries} in a row, each near the one before` : null],
      ["Answered", answered ? plural(answered, "byte") : null],
      ["Found", signs.length ? el("div", {}, signs.map(sign)) : "Nothing. The proxy counted the prompt and kept no text of it."],
    ]),
  );
}

// What the shape of a connection said of a request.
const SHAPE_SIGNS = {
  listed: ["bad", "Listed", "The policy lists this shape."],
  http1: ["warn", "HTTP/1", "It names a browser and spoke HTTP/1 on a connection that was offered HTTP/2."],
  rare: ["warn", "Rare", "Few of the clients that name this browser open TLS like this, and many open it in another way."],
  "rare-h2": ["warn", "Rare HTTP/2", "Few of the clients that name this browser open HTTP/2 like this, and many open it in another way."],
  moved: ["warn", "Moved", "Its session began with another shape of the same program."],
  carried: ["bad", "Carried", "Its session began in another program."],
};
const ENGINES = { chromium: "Chromium", gecko: "Gecko (Firefox)", webkit: "WebKit (Safari)" };
const shapeText = (value) => (typeof value === "string" && /^[0-9a-f]{16}$/.test(value) ? value : "");

/** The shape of the connection of an event, when it has one. */
export function shapeDetails(e, cell) {
  const s = e.shape;
  if (!s || typeof s !== "object" || Array.isArray(s)) return null;
  const [tls, h2] = [shapeText(s.tls), shapeText(s.h2)];
  const says = Object.hasOwn(ENGINES, s.says) ? s.says : "";
  const signs = (Array.isArray(s.signs) ? s.signs : []).filter((sign) => Object.hasOwn(SHAPE_SIGNS, sign)).slice(0, 6);
  if (!tls && !h2 && !signs.length) return null;
  const sign = (name) => {
    const [kind, label, text] = SHAPE_SIGNS[name];
    return el("p", {}, cell("shape_sign", name, state(kind, label)), ` ${text}`);
  };
  return el(
    "div",
    { class: "behavior" },
    el("h3", {}, "Shape"),
    facts([
      ["Connection", tls ? cell("shape", tls, mono(tls)) : null],
      ["HTTP/2", h2 ? cell("shape_h2", h2, mono(h2)) : null],
      ["Names", says ? cell("shape_says", says, ENGINES[says]) : null],
      ["Says", signs.length ? el("div", {}, signs.map(sign)) : "Nothing. This is how its program looks, and a shape names software and no person."],
    ]),
  );
}

/** The agent record of an event, when it has one. */
export function agentDetails(e, cell) {
  const a = e.agent;
  if (!a || typeof a !== "object" || Array.isArray(a) || !Object.hasOwn(AGENT_VERDICTS, a.verdict)) return null;
  const [kind, label, text] = AGENT_VERDICTS[a.verdict];
  const [name, keyid, from] = [asText(a.name, 32), asText(a.keyid, 64), asText(a.from, 128)];
  return el(
    "div",
    { class: "behavior" },
    el("h3", {}, "Signed agent"),
    facts([
      ["Verdict", el("span", {}, cell("agent_verdict", a.verdict, state(kind, label)), ` ${text}`)],
      ["Agent", name ? cell("agent", name, mono(name)) : null],
      ["Why", Object.hasOwn(AGENT_WHY, a.why) ? AGENT_WHY[a.why] : null],
      ["Key", keyid ? mono(keyid) : null],
      ["Says its keys are at", from ? el("span", {}, mono(from), el("span", { class: "soft" }, " The request wrote this. Nothing vouches for it.")) : null],
    ]),
  );
}

/** A small score next to the address of a client in a list of events. */
export function scoreBadge(e) {
  const s = e.scoring;
  const score = s && typeof s === "object" ? asNumber(s.score) : null;
  if (score === null) return s?.enforced === true ? el("small", { class: "soft" }, " held") : null;
  return el("small", { class: "soft" }, ` score ${score}`);
}

let loaded = { at: 0, pending: null };
/** The judgments of the last minutes, asked for at most every 10 seconds. */
function judgments() {
  if (loaded.pending && Date.now() - loaded.at < 10_000) return loaded.pending;
  loaded.at = Date.now();
  loaded.pending = api("GET", "judgments", undefined, true)
    .then((data) => {
      const map = new Map();
      for (const one of Array.isArray(data?.judgments) ? data.judgments.slice(0, 500) : []) if (typeof one?.key === "string") map.set(one.key.slice(0, 64), one);
      return { enabled: data?.enabled === true, leader: data?.leader !== false, map };
    })
    .catch(() => ({ enabled: false, leader: true, map: new Map() }));
  return loaded.pending;
}

/** What a model said about the event, with its name. It shows only when
 * there is a judgment, and it never changes what happened to the request.
 * The note is text from a model and is shown as text. */
export function judgmentDetails(e) {
  const box = el("div", { class: "behavior", hidden: true });
  if (typeof e.timestamp !== "number" || typeof e.request_id !== "number") return box;
  judgments().then(({ enabled, leader, map }) => {
    // A process that does not lead has no judgments of its own: the leading admin process holds them.
    if (enabled && !leader) {
      box.replaceChildren(el("h3", {}, "Model judgment"), el("p", { class: "soft" }, "The leading admin process holds the judgments."));
      box.hidden = false;
      return;
    }
    const found = enabled ? map.get(`${e.timestamp}:${e.request_id}`) : null;
    if (!found) return;
    const score = asNumber(found.score);
    box.replaceChildren(
      el("h3", {}, "Model judgment"),
      facts([
        ["Label", asText(found.label, 32)],
        ["Score", score === null ? null : `${score}/100`],
        ["Note", asText(found.note, 200)],
        ["Model", mono(asText(found.model, 128))],
      ]),
    );
    box.hidden = false;
  });
  return box;
}
