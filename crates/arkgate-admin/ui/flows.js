// Sequence flows: the list, the editor with its canvas and simulator, and
// the live view. A flow is written as text into the draft of the policy. It
// is proposed and approved on the Policy page like every other change, and
// nothing reaches a proxy from here.
import { forgetters } from "/forget.js";
import { api, el, every, go, may, problem, resting } from "/app.js";
import { calm, confirmDialog, empty, failure, field, guardLeave, head, icon, iconButton, info, listControls, loading, modal, mono, notice, numbers, panel, plural, row, segments, shape, state, table, tabBar, tag, toast, validateForm, when } from "/parts.js";
import { ask } from "/query.js";
import { sharedDraft, writeDraft } from "/views.js";
import { flowCanvas, routeLine } from "/flow-canvas.js";
import { JOURNEY_FILTERS, LISTED, funnelPanel, journeysOf, journeysTable, timelinePanel } from "/flow-live.js";
import { suggest } from "/flow-suggest.js";
forgetters.push(() => (handoff.flow = null));
import { CARD, EVERY_METHOD, LIMITS, PINS, TEMPLATES, causeText, didText, handoff, kitCase, readPasted, readyScripts, valueNames, eventsAddress, extent, flowBlocks, flowText, freeName, freePlace, fresh, gapSeconds, held, hints, inWords, isName, layout, placeFlow, positions, refusal, removeFlow, script, seconds, snap, sortProblems, stepName, validate, waitsFor, wires, withoutFlows } from "/flow-model.js";

/** A flow as it is written: without the keys of the cards and the note about comments. */
const clean = (flow) => JSON.parse(JSON.stringify(flow, (key, value) => (key === "key" || key === "comments" ? undefined : value)));
let serial = 0;
/** Every step gets a key that stays when its name changes. */
function keyed(flow) {
  for (const step of flow.steps) step.key ??= `k${(serial += 1)}`;
  return flow;
}
const sentence = (text) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`;
/** The messages of a check as one notice, or nothing. */
const wrong = (messages) => (messages.length ? notice("warn", messages.map((message) => el("p", {}, message))) : null);
/** A link that looks like an icon button. */
const linkIcon = (name, label, href, id) => el("a", { class: "button quiet", href, id, "aria-label": label, title: label }, icon(name));
/** Sets attributes on a node that a shared part made. */
const withAttrs = (node, attributes) => {
  for (const [name, value] of Object.entries(attributes)) if (value !== undefined && value !== null && value !== false) node.setAttribute(name, value === true ? "" : value);
  return node;
};
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const isWhole = (text, low, high) => /^\d{1,6}$/.test(String(text).trim()) && Number(text) >= low && Number(text) <= high;
const pick = (id, options, value, change, more = {}) => el("select", { id, onchange: (event) => change(event.target.value), ...more }, options.map(([key, text, off]) => el("option", { value: key, selected: key === value, disabled: off }, text)));

/** What a route matches in words: the method and the path first, then the host when `host` asks for it. */
function matchText(route, host = true) {
  const match = route?.match ?? {};
  const path = match.path ?? (match["path-prefix"] ? `${match["path-prefix"]}*` : "every path");
  return [(match.methods ?? []).join(" "), path, host && match.host ? `on ${match.host}` : ""].filter(Boolean).join(" ");
}
/** The same for `routeLine`: the parts apart, and the whole of it as the title. */
function describe(route, host = true) {
  const match = route?.match ?? {};
  return { method: (match.methods ?? []).join(" "), path: match.path ?? (match["path-prefix"] ? `${match["path-prefix"]}*` : "every path"), host: host ? (match.host ?? "") : "", title: `${matchText(route)}, to ${route?.upstream ?? ""}` };
}
/** Whether these routes are on more than one host. Only then a line that lists them names the host. */
const hosts = (routes) => new Set((routes ?? []).filter(Boolean).map((one) => one.match?.host ?? "")).size > 1;

/**
 * Builds a part of the page again and leaves the focus, the caret and what
 * is being typed where they were. Everything that takes the focus in such a
 * part has an id.
 */
function keep(container, build) {
  const active = document.activeElement;
  const inside = container.contains(active);
  const id = inside ? active.id : "";
  const typing = id && active.tagName === "INPUT" && ["text", "search", "number"].includes(active.type);
  const typed = typing ? active.value : null;
  const caret = typing && active.type !== "number" ? [active.selectionStart, active.selectionEnd] : null;
  container.replaceChildren(...[build()].flat(3).filter(Boolean));
  if (!inside) return;
  const again = id ? document.getElementById(id) : null;
  if (!again || !container.contains(again) || again.disabled) return container.focus({ preventScroll: true });
  again.focus({ preventScroll: true });
  if (typed !== null && again.value !== typed) again.value = typed;
  if (caret) again.setSelectionRange(caret[0], caret[1]);
}

/**
 * Saves a flow of the running policy as a case file of the test kit. The
 * kit sends its requests to a proxy, so the answer says what the proxy does
 * with the flow. The file is made in the browser and holds no secret.
 */
function saveKitCase(flow, model, version) {
  const { case: kit, problems } = kitCase(clean(flow), model?.routes ?? [], version);
  if (!kit.steps.length) return toast(problems[0] ?? "This flow gives no case.");
  const name = `case-flow-${flow.id}.json`;
  const address = URL.createObjectURL(new Blob([`${JSON.stringify(kit, null, 2)}\n`], { type: "application/json" }));
  const link = el("a", { href: address, download: name, hidden: true });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(address), 10_000);
  return toast(`Saved ${name}. ${problems[0] ?? `Run it with: python3 testkit/test.py -case ${name}`}`);
}
const kitLabel = (name) => `Test kit case of flow ${name}`;

/** The active policy and the draft, with the flows of the text that counts. */
async function source() {
  const { version: active, model } = await api("GET", "policy");
  const draft = may("propose") ? sharedDraft() : null;
  const text = draft?.text ?? active.text;
  const read = (from) => flowBlocks(from).map((block) => ({ ...block, raw: from.slice(block.start, block.end) }));
  return { active, model, draft, text, blocks: read(text), running: draft ? read(active.text) : null };
}

export async function flows(parts, question) {
  if (!parts[0]) return list(question);
  if (parts[0] === "suggest") return suggest(question);
  if (parts[1] === "live") return live(parts[0], question);
  return editor(parts[0], question);
}

// The shortcuts of the editor that is on the page, if there is one.
let open = null;
document.addEventListener("keydown", (event) => open?.keys(event));
// The release of the leave guard of the editor that is on the page.
let release = null;

// The gallery of starting points on #/flows/new.

async function gallery(back) {
  const can = may("propose");
  if (!can) return [back, head("New flow"), empty("Not allowed", "Your account needs the editor role.")];
  const area = el("textarea", { class: "flow-paste", rows: 8, maxlength: 65536, spellcheck: "false", autocomplete: "off", placeholder: 'flow "checkout" {\n    mode "shadow"\n    step "start" route="checkout-start"\n}' });
  const pasted = field("flow-paste", "Paste a flow block", area, {
    bound: "Up to 64 KiB",
    info: "The text of a flow block from the policy. It opens in the editor as a new flow.",
    check: (value) => (value.trim() ? readPasted(value).reason : "Paste the text of a flow block"),
  });
  const box = el("form", { class: "narrow-form", novalidate: true, onsubmit: (event) => (event.preventDefault(), read()) }, pasted, el("div", { class: "row" }, el("button", { type: "submit", id: "flow-paste-read" }, "Read block")));
  const read = () => {
    if (!validateForm(box)) return;
    const found = readPasted(area.value);
    handoff.flow = found.flow;
    location.hash = "#/flows/new?paste=1";
  };
  const shapes = TEMPLATES.map((one) => {
    const flow = fresh(one.id);
    const rules = [flow.pin?.length && "pin", flow.strikes && `${flow.strikes} strikes`, flow.steps.some((step) => step.gap) && "gaps", valueNames(flow).length && "values", (flow.budget || flow.steps.some((step) => step.tries)) && "counts", flow.guards?.length && plural(flow.guards.length, "guard"), flow.scope === "global" && "shared"].filter(Boolean);
    return el(
      "a",
      { class: "flow-shape", href: `#/flows/new?template=${one.id}`, "data-template": one.id },
      sketch(flow),
      el("strong", {}, one.title),
      el("span", { class: "soft" }, one.text),
      rules.length ? el("small", { class: "soft" }, rules.join(", ")) : null,
    );
  });
  const blank = el("a", { class: "flow-shape", href: "#/flows/new?template=empty", "data-template": "empty" }, el("strong", {}, "An empty flow"));
  return [back, head("New flow"), panel("Starting points", {}, el("div", { class: "flow-shapes" }, shapes, blank)), panel("From text", {}, box)];
}

// The list.

/** A small drawing of a shape: its cards and wires, nothing to read. */
function sketch(flow) {
  const places = positions(flow);
  const box = extent(places);
  const drawing = shape("svg", { class: "flow-sketch", viewBox: `${box.x - 10} ${box.y - 10} ${box.w + 20} ${box.h + 20}`, "aria-hidden": "true" });
  for (const one of wires(flow, places)) drawing.append(shape("path", { d: one.d }));
  for (const [x, y] of places) drawing.append(shape("rect", { x, y, width: CARD.w, height: CARD.h, rx: 14 }));
  return drawing;
}

/** Refusals and the last request per flow for the last 24 hours, or why there are none. */
async function day() {
  const reject = { field: "flow_verdict", op: "is", values: ["reject"] };
  try {
    const [refused, would, seen] = await Promise.all([
      ask({ last: 86400, group: "flow", filters: [reject, { field: "decision", op: "is", values: ["block"] }] }),
      ask({ last: 86400, group: "flow", filters: [reject, { field: "decision", op: "is_not", values: ["block"] }] }),
      ask({ last: 86400, group: "flow", filters: [{ field: "flow", op: "is_not", values: [""] }] }),
    ]);
    const sums = (data) => new Map((data.groups ?? []).filter((one) => one.name).map((one) => [one.name, one.total]));
    const last = (seen.groups ?? []).filter((one) => one.name).map((one) => [one.name, (one.values ?? []).findLastIndex((value) => value > 0)]);
    return { refused: sums(refused), would: sums(would), last: new Map(last.filter(([, at]) => at >= 0).map(([name, at]) => [name, seen.first + at * seen.step])) };
  } catch (error) {
    if (error.status === 401) throw error;
    return { note: error.message };
  }
}

async function list(question) {
  const [{ active, model, blocks, running }, counts] = await Promise.all([source(), day()]);
  const can = may("propose");
  const live = new Map((running ?? blocks).map((one) => [one.id, one]));
  const names = [...new Set([...blocks.map((one) => one.id), ...live.keys()])];
  const tools = [info("sequence flows", "The order in which a client may call the routes of a journey."), can && linkIcon("statistics", "Suggest a flow from traffic", "#/flows/suggest"), can && el("a", { class: "button main", href: "#/flows/new" }, "New flow")];
  const line = el("span", {}, names.length ? "" : "No flow yet.");
  const title = head("Sequence flows", line, ...tools);
  if (!names.length) return [title, empty("No flow yet", can ? "New flow starts one." : "An editor adds the first one.")];
  const number = (map, name, label) => {
    const heading = label === "refused requests" ? "Refused" : "Would refuse";
    if (!map) return el("td", { class: "num soft", "data-label": heading }, "-");
    const value = map.get(name) ?? 0;
    return el("td", { class: "num", "data-label": heading }, value ? el("a", { href: eventsAddress(name), "aria-label": `${numbers.format(value)} ${label} of ${name}` }, numbers.format(value)) : "0");
  };
  const drop = (name) =>
    confirmDialog({
      title: `Delete flow ${name}`,
      text: `The flow ${name} leaves your draft of the policy.`,
      effects: ["The proxies keep it until the draft is proposed and somebody else approves it."],
      label: "Delete flow",
      kind: "danger",
      work: async () => {
        writeDraft(active, removeFlow(sharedDraft()?.text ?? active.text, name));
        toast(`The flow ${name} is out of your draft.`);
        go(location.hash.replace(/^#\//, ""));
      },
    });
  const entries = names
    .map((name) => {
      const mine = blocks.find((one) => one.id === name);
      const theirs = live.get(name);
      const shown = (mine ?? theirs).flow;
      const changed = Boolean(running) && (!mine || !theirs || (mine.flow && theirs.flow ? flowText(clean(mine.flow)) !== flowText(clean(theirs.flow)) : mine.raw !== theirs.raw));
      const kind = !shown ? "unreadable" : changed ? "draft" : shown.mode === "enforce" ? "enforce" : "shadow";
      return { name, mine, theirs, shown, changed, kind, refused: counts.refused?.get(name) ?? 0, would: counts.would?.get(name) ?? 0, last: counts.last?.get(name) ?? 0 };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
  const shadowed = entries.filter((one) => one.kind === "shadow").length;
  const drafted = entries.filter((one) => one.changed).length;
  line.textContent = `${plural(entries.length, "flow")}${shadowed ? `, ${shadowed} in shadow` : ""}${drafted ? `, ${drafted} changed in your draft` : ""}.`;
  const SORTS = { name: (one) => one.name, state: (one) => one.kind, refused: (one) => one.refused, would: (one) => one.would, last: (one) => one.last };
  const controls = listControls({
    path: "flows", question, label: "flows", sort: "name", sorts: Object.keys(SORTS), change: () => drawList(),
    filters: [{ key: "state", label: "State", options: [["", "All states"], ["shadow", "Shadow"], ["enforce", "Enforced"], ["draft", "Draft"]] }],
  });
  controls.bar.querySelector("input[type=search]").id = "flows-search";
  const holder = el("div", { class: "view" });
  function rowOf(one) {
    const { name, mine, theirs, shown, changed } = one;
    const mode = !shown ? "Not readable" : shown.mode === "enforce" ? "Enforced" : "Shadow";
    const what = changed ? [state("warn", "Draft"), el("small", { class: "soft block" }, !mine ? "Removed in your draft" : theirs ? "Changed in your draft" : "Only in your draft")] : !shown ? state("", mode) : state(shown.mode === "enforce" ? "good" : "shadow", mode);
    const link = isName(name);
    const routes = shown ? shown.steps.map((step) => step.route).filter(Boolean) : [];
    const buttons = [
      link && mine && linkIcon(can ? "edit" : "search", `${can ? "Edit" : "Open"} flow ${name}`, `#/flows/${name}`),
      link && theirs?.flow && linkIcon("live", `Live view of flow ${name}`, `#/flows/${name}/live`),
      link && theirs?.flow && iconButton("download", kitLabel(name), () => saveKitCase(theirs.flow, model, active.sequence)),
      can && link && mine?.flow && linkIcon("copy", `Duplicate flow ${name}`, `#/flows/new?from=${name}`),
      can && mine && iconButton("trash", `Delete flow ${name}`, () => drop(name), "danger"),
    ];
    return row(
      el("span", { class: "named" }, link && mine ? el("a", { href: `#/flows/${name}` }, el("strong", {}, name)) : el("strong", {}, name || "No name"), el("small", { class: "clamp" }, shown ? `${plural(shown.steps.length, "step")}${routes.length ? `: ${routes.join(", ")}` : ""}` : "Change it in the text on the Policy page")),
      what,
      number(counts.refused, name, "refused requests"),
      number(counts.would, name, "requests that would be refused"),
      el("td", { "data-label": "Last request" }, !counts.last ? el("span", { class: "soft" }, "-") : counts.last.has(name) ? when(counts.last.get(name)) : el("span", { class: "soft" }, "No request")),
      el("td", { class: "actions" }, el("span", { class: "icon-row" }, buttons)),
    );
  }
  function drawList() {
    const wanted = controls.state.q.toLowerCase();
    const matching = entries.filter((one) => (!wanted || `${one.name} ${(one.shown?.steps ?? []).map((step) => step.route).join(" ")}`.toLowerCase().includes(wanted)) && (!controls.state.state || one.kind === controls.state.state));
    const shown = controls.sorted(matching, (one, key) => (SORTS[key] ?? SORTS.name)(one));
    controls.count(shown.length, entries.length);
    const columns = [{ key: "name", label: "Flow" }, { key: "state", label: "State" }, { key: "refused", label: "Refused", num: true }, { key: "would", label: "Would refuse", num: true }, { key: "last", label: "Last request" }, { label: "Actions", sr: true }];
    holder.replaceChildren(shown.length ? table(columns, shown.map(rowOf), "Sequence flows", controls) : controls.none(entries.length, null));
  }
  drawList();
  const edited = running && names.some((name) => blocks.find((one) => one.id === name)?.raw !== live.get(name)?.raw);
  return [
    title,
    edited ? notice("info", "Your draft changes the flows. ", el("a", { href: "#/policy/edit" }, "Open the draft")) : null,
    controls.bar,
    holder,
    counts.note ? notice("warn", `The numbers are not there: ${counts.note}`) : null,
  ].filter(Boolean);
}

// The editor.

async function editor(id, question) {
  const can = may("propose");
  const { active, model, draft, text: policy, blocks, running } = await source();
  const asked = new URLSearchParams(question ?? "");
  const back = el("a", { href: "#/flows" }, "All flows");
  let original = null;
  let flow;
  let comments = false;
  if (id === "new") {
    if (!can) return [back, head("New flow"), empty("Not allowed", "Your account needs the editor role.")];
    const taken = blocks.map((one) => one.id);
    if (!asked.get("template") && !asked.get("from") && !(asked.get("paste") && handoff.flow)) return gallery(back);
    const from = asked.get("paste") ? handoff.flow : blocks.find((one) => one.id === asked.get("from"))?.flow;
    if (asked.get("paste")) handoff.flow = null;
    // A copy keeps the shape. Its routes are free again, because a route is a step of one flow.
    flow = from ? { ...clean(from), id: taken.includes(from.id) ? freeName(`${from.id.slice(0, 40)}-copy`, taken) : from.id, steps: clean(from).steps.map((step) => ({ ...step, route: asked.get("paste") ? step.route : "" })) } : fresh(asked.get("template"), taken);
  } else {
    const block = blocks.find((one) => one.id === id);
    if (!block) return [back, head(`Flow ${id}`), empty("No such flow", draft ? "Neither the active version nor your draft has it." : "The active version does not have it.")];
    if (!block.flow) return [back, head(`Flow ${id}`), notice("bad", block.error), panel("The block as it is", {}, el("pre", { class: "rule-text" }, block.raw))];
    flow = clean(block.flow);
    comments = Boolean(block.flow.comments);
    original = block.id;
  }
  keyed(flow);
  // The routes of the draft without its flows, so that a flow that is not
  // finished cannot hide them.
  let routes = model?.routes ?? null;
  let outside = null;
  if (draft) {
    try {
      routes = (await api("POST", "policy/check", { text: withoutFlows(policy) })).model.routes ?? [];
    } catch (error) {
      if (error.status === 401) throw error;
      outside = error;
    }
  }
  const others = blocks.filter((one) => one.id !== original).map((one) => ({ id: one.id, steps: one.flow?.steps ?? [] }));
  const routeOf = (name) => (routes ?? []).find((one) => one.id === name);
  const inActive = Boolean(original) && (running ?? blocks).some((one) => one.id === original && one.flow);

  let saved = flowText(clean(flow));
  const past = [];
  const future = [];
  let lastTag = null;
  let lastTime = 0;
  let selection = null;
  // The keys of the steps that a rectangle or shift and click selected, when there are several.
  let multi = new Set();
  let served = null;
  let places = [];
  let problems = [];
  const narrow = matchMedia("(max-width: 900px)");
  let mode = "canvas";
  const sim = { rows: [], ready: "", outcomes: null, error: null, wait: false, at: -1, picking: false, busy: false, playing: 0 };

  const indexOfKey = (key) => flow.steps.findIndex((step) => step.key === key);
  const chosen = () => (selection?.step ? indexOfKey(selection.step) : -1);
  const dirty = () => can && flowText(clean(flow)) !== saved;
  const base = () => sharedDraft()?.text ?? active.text;

  // Changes. Each one can be taken back.

  function settle() {
    if (selection?.step && indexOfKey(selection.step) < 0) selection = null;
    multi = new Set([...multi].filter((key) => indexOfKey(key) >= 0));
    if (multi.size < 2) multi.clear();
    if (selection?.wire && (indexOfKey(selection.wire.to) < 0 || indexOfKey(selection.wire.from) < 0)) selection = null;
    const names = new Set(flow.steps.map((step) => step.id));
    sim.rows = sim.rows.filter((one) => one.kind !== "step" || names.has(one.step));
    served = null;
    sim.outcomes = null;
    sim.error = null;
    sim.playing += 1;
    canvas.travel(null);
    refresh();
    check();
    rerun(900);
  }
  /** `tag` joins changes of one kind that follow each other quickly, such as the letters of a name. */
  function change(work, tag = null) {
    if (!can) return;
    const now = Date.now();
    if (!(tag && tag === lastTag && now - lastTime < 1500)) {
      past.push(JSON.stringify(flow));
      if (past.length > 100) past.shift();
    }
    lastTag = tag;
    lastTime = now;
    future.length = 0;
    work(flow);
    keyed(flow);
    settle();
  }
  const turnBack = (from, to) => () => {
    if (!from.length) return;
    to.push(JSON.stringify(flow));
    flow = JSON.parse(from.pop());
    lastTag = null;
    settle();
  };
  const undo = turnBack(past, future);
  const redo = turnBack(future, past);
  /** Writes the place of every card into the flow, so that a new card moves no other. */
  const pin = (target) => positions(target).forEach((spot, at) => (target.steps[at].at = spot));

  function addStep(route, at, after) {
    if (flow.steps.length >= LIMITS.steps) return toast(`A flow has at most ${LIMITS.steps} steps.`);
    change((target) => {
      pin(target);
      const taken = target.steps.map((one) => one.at);
      const beside = after ?? chosen();
      const near = at ?? (beside >= 0 ? [taken[beside][0] + CARD.dx, taken[beside][1]] : [CARD.left, CARD.top]);
      const made = { id: stepName(route || "step", target), route, after: after === undefined ? [] : [[target.steps[after].id]], once: false, end: false, success: [], at: freePlace(taken, near) };
      target.steps.push(made);
      keyed(target);
      selection = { step: made.key };
    });
    const last = flow.steps.length - 1;
    if (mode === "canvas" && !narrow.matches) requestAnimationFrame(() => canvas.focus(last));
  }
  function removeStep(index) {
    const gone = flow.steps[index];
    if (!gone) return;
    change((target) => {
      target.steps.splice(index, 1);
      for (const one of target.steps) one.after = one.after.map((line) => line.filter((name) => name !== gone.id)).filter((line) => line.length);
    });
    toast(`The step ${gone.id || "without a name"} is removed. Undo brings it back.`);
  }
  function removeSteps(indexes) {
    const gone = new Set(indexes.map((at) => flow.steps[at]?.id));
    change((target) => {
      target.steps = target.steps.filter((_, at) => !indexes.includes(at));
      for (const one of target.steps) one.after = one.after.map((line) => line.filter((name) => !gone.has(name))).filter((line) => line.length);
    });
    toast(`${plural(indexes.length, "step")} removed. Undo brings them back.`);
  }
  function rename(index, name) {
    change((target) => {
      const old = target.steps[index].id;
      const alone = old && target.steps.filter((one) => one.id === old).length === 1;
      target.steps[index].id = name;
      if (!alone) return;
      for (const one of target.steps) one.after = one.after.map((line) => line.map((need) => (need === old ? name : need)));
      for (const one of sim.rows) if (one.step === old) one.step = name;
    }, `name ${flow.steps[index].key}`);
  }
  /** Makes step `to` require step `from`. Answers why not, or null. */
  function connect(from, to, line) {
    const why = refusal(flow, from, to, line);
    if (why) return why;
    change((target) => {
      const [source, goal] = [target.steps[from], target.steps[to]];
      if (line === "new" || !goal.after.length) goal.after.push([source.id]);
      else goal.after[line].push(source.id);
      selection = { wire: { to: goal.key, from: source.key, line: line === "new" ? goal.after.length - 1 : line } };
    });
    return null;
  }
  function disconnect(to, line, from) {
    change((target) => {
      const goal = target.steps[to];
      const name = target.steps[from]?.id;
      goal.after[line] = (goal.after[line] ?? []).filter((need) => need !== name);
      goal.after = goal.after.filter((one) => one.length);
      if (selection?.wire) selection = { step: goal.key };
    });
  }
  const setStep = (index, work, tag) => change((target) => work(target.steps[index]), tag);

  // What the admin server says about the draft with this flow in it.

  let timer;
  let turn = 0;
  function check(wait = 700) {
    clearTimeout(timer);
    // A name that is not valid, or that another flow has, cannot say which
    // block to write. A flow without a step has nothing to check yet.
    if (!can || !flow.steps.length || problems.some((one) => one.step === null && one.field === "id")) return;
    timer = setTimeout(async () => {
      if (!node.isConnected) return;
      const mine = (turn += 1);
      const written = clean(flow);
      const whole = placeFlow(base(), written, original ?? flow.id);
      let answer = { ok: true, steps: new Map(), flow: [], elsewhere: [] };
      try {
        await api("POST", "policy/check", { text: whole }, true);
      } catch (error) {
        if (error.status === 401) return;
        // The admin server takes a limited number of checks per minute.
        if (error.status === 429) return mine === turn && check(6000);
        answer = sortProblems(error.problems, whole, written);
        if (!error.problems?.length) answer.elsewhere.push({ message: error.message });
      }
      if (mine !== turn || !node.isConnected || flowText(clean(flow)) !== flowText(written)) return;
      served = answer;
      refresh();
    }, wait);
  }
  /** The problems to show for a step, or for the flow with null. What the admin server said comes in place of what the page found. */
  function shown(index) {
    if (served?.ok) return [];
    const theirs = index === null ? served?.flow : served?.steps.get(index);
    return theirs?.length ? theirs : problems.filter((one) => one.step === index).map((one) => one.message);
  }
  const count = () => shown(null).length + flow.steps.reduce((sum, _, at) => sum + shown(at).length, 0);

  // The canvas.

  const unused = () => {
    const used = new Set([...flow.steps.map((one) => one.route), ...others.flatMap((other) => other.steps.map((one) => one.route))]);
    return (routes ?? []).filter((one) => !used.has(one.id));
  };
  const freeRoutes = () => unused().filter((one) => !held(one));
  // The routes that no step has and that can be none, such as a route without a method. A list shows them as not usable.
  const heldRoutes = () => unused().filter(held);
  /** Options of a select for the routes that cannot be a step: shown, and not to choose. */
  const heldOptions = (but) => heldRoutes().filter((one) => one.id !== but).map((one) => [one.id, `${one.id}  ${matchText(one, hosts(routes))} (${held(one) === EVERY_METHOD ? "matches every method" : "cannot be a step"})`, true]);
  const picker = el("div", { class: "flow-picker sheet", role: "dialog", "aria-label": "Route of the next step", hidden: true });
  const closePicker = () => ((picker.hidden = true), picker.replaceChildren());
  function openPicker(index, box) {
    const find = el("input", { type: "search", id: "flow-picker-find", placeholder: "Find a route", "aria-label": "Find a route", autocomplete: "off", spellcheck: "false", oninput: () => fill() });
    const options = el("ul", { class: "flow-picks" });
    const take = (route) => (closePicker(), addStep(route, undefined, index));
    const fill = () => {
      const wanted = find.value.trim().toLowerCase();
      const free = freeRoutes().filter((one) => !wanted || `${one.id} ${matchText(one)}`.toLowerCase().includes(wanted));
      const shut = heldRoutes().filter((one) => !wanted || `${one.id} ${matchText(one)}`.toLowerCase().includes(wanted));
      options.replaceChildren(
        ...free.slice(0, 40).map((one) => el("li", {}, el("button", { type: "button", onclick: () => take(one.id) }, el("strong", {}, one.id), routeLine(describe(one, hosts(routes)), "soft")))),
        ...shut.slice(0, Math.max(0, 40 - free.length)).map((one) => el("li", { class: "is-held", "data-route": one.id }, el("strong", {}, one.id), routeLine(describe(one, hosts(routes)), "soft"), el("span", { class: "flow-op-note" }, held(one)))),
        el("li", {}, el("button", { type: "button", onclick: () => take("") }, el("strong", {}, "A step without a route"), el("span", { class: "soft" }, "Choose the route later"))),
      );
    };
    fill();
    picker.replaceChildren(el("p", { class: "legend-text" }, `Next step after ${flow.steps[index].id || "this step"}`), find, options);
    picker.hidden = false;
    const frame = node.getBoundingClientRect();
    // Beside the card, inside the canvas and inside the window.
    const field = canvas.node.getBoundingClientRect();
    const [wide, high] = [picker.offsetWidth, picker.offsetHeight];
    const left = box.right + 8 + wide <= field.right - 8 ? box.right + 8 : Math.max(field.left + 8, box.left - 8 - wide);
    const top = Math.max(field.top + 8, Math.min(box.top - 8, window.innerHeight - 8 - high));
    picker.style.left = `${left - frame.left}px`;
    picker.style.top = `${top - frame.top}px`;
    find.focus();
  }

  const canvas = flowCanvas({
    editable: can,
    label: "The steps of the flow and what each one requires",
    on: {
      select: (next) => {
        multi.clear();
        selection = !next ? null : next.step !== undefined ? { step: flow.steps[next.step].key } : { wire: { to: flow.steps[next.wire.to].key, from: flow.steps[next.wire.from].key, line: next.wire.line } };
        closePicker();
        refresh();
      },
      open: (index) => {
        selection = { step: flow.steps[index].key };
        refresh();
        (inspector.querySelector("input:not(:disabled), select:not(:disabled)") ?? inspector).focus();
      },
      // A card that is let go on another one lands under it.
      move: (index, spot) => change((target) => (pin(target), (target.steps[index].at = freePlace(target.steps.filter((_, at) => at !== index).map((one) => one.at), spot)))),
      connect: (from, to, line) => {
        const why = connect(from, to, line);
        if (why) toast(`${why}.`);
      },
      removeStep,
      removeMany: (indexes) => removeSteps(indexes),
      marquee: (indexes, additive) => {
        const keys = new Set([...(additive ? multi : []), ...indexes.map((at) => flow.steps[at].key)]);
        multi = keys.size > 1 ? keys : new Set();
        selection = keys.size === 1 ? { step: [...keys][0] } : null;
        closePicker();
        refresh();
        if (keys.size > 1) toast(`${keys.size} steps are selected.`);
      },
      toggle: (index) => {
        const key = flow.steps[index].key;
        const keys = new Set(multi.size ? multi : selection?.step ? [selection.step] : []);
        if (keys.has(key)) keys.delete(key);
        else keys.add(key);
        multi = keys.size > 1 ? keys : new Set();
        selection = keys.size === 1 ? { step: [...keys][0] } : null;
        refresh();
      },
      selectAll: () => {
        multi = flow.steps.length > 1 ? new Set(flow.steps.map((one) => one.key)) : new Set();
        selection = null;
        refresh();
        toast(`${plural(flow.steps.length, "step")} selected.`);
      },
      moveMany: (indexes, delta) =>
        change((target) => {
          pin(target);
          for (const at of indexes) target.steps[at].at = [snap(target.steps[at].at[0] + delta[0]), snap(target.steps[at].at[1] + delta[1])];
        }),
      removeWire: (one) => disconnect(one.to, one.line, one.from),
      next: openPicker,
      pick: (index) => addRow({ kind: "step", step: flow.steps[index].id, status: 200 }),
      undo,
      redo,
      arrange: () => (change((target) => layout(target).forEach((spot, at) => (target.steps[at].at = spot))), canvas.fit()),
    },
  });

  function drawCanvas() {
    const wire = selection?.wire && { to: indexOfKey(selection.wire.to), from: indexOfKey(selection.wire.from), line: selection.wire.line };
    const outcome = sim.outcomes?.[sim.at];
    const done = new Set(outcome?.done ?? []);
    const index = (name) => flow.steps.findIndex((one) => one.id === name);
    const status = flow.steps.map((one) => {
      if (!outcome) return null;
      if (outcome.step === one.id && outcome.verdict === "reject") return { kind: "refused", icon: "close", label: flow.mode === "enforce" ? "Refused" : "Would refuse" };
      if (done.has(one.id)) return outcome.ended && outcome.step === one.id ? { kind: "ended", icon: "check", label: "Complete, ended" } : { kind: "done", icon: "check", label: "Complete" };
      return null;
    });
    const walked = new Set(flow.steps.flatMap((one, to) => (done.has(one.id) ? one.after.flatMap((line, at) => (line.every((name) => done.has(name)) ? line.map((name) => `${to}|${at}|${index(name)}`) : [])) : [])));
    const bad = new Set(served ? [] : problems.flatMap((one) => (one.wires ?? []).map(([to, line, from]) => `${to}|${line}|${from}`)));
    canvas.node.dataset.checked = served ? "yes" : "no";
    canvas.draw({
      flow,
      places,
      selection: chosen() >= 0 ? { step: chosen() } : wire ? { wire } : null,
      multi: new Set([...multi].map(indexOfKey).filter((at) => at >= 0)),
      problems: flow.steps.map((_, at) => shown(at)),
      bad,
      walked,
      status,
      // A card names the host only when the steps of this flow are on more than one.
      describe: (one) => (routeOf(one.route) ? describe(routeOf(one.route), hosts(flow.steps.map((step) => routeOf(step.route)))) : null),
      picking: sim.picking,
      history: { undo: past.length > 0, redo: future.length > 0 },
      blank: can ? "Drag a route here, or press the plus on a route." : "This flow has no step.",
    });
  }

  // The routes of the policy, to drag onto the canvas.

  const routeList = listControls({
    path: `flows/${id}`, question, label: "routes", sort: "free", placeholder: "Find a route",
    keep: { template: asked.get("template"), from: asked.get("from"), paste: asked.get("paste") },
    filters: [{ key: "use", label: "Use", options: [["", "All routes"], ["free", "Free"], ["taken", "Taken"]] }],
    change: () => drawRoutes(),
  });
  routeList.bar.querySelector("input[type=search]").id = "flow-find";
  const SORT_TEXT = { free: "free ones first", asc: "by name, A to Z", desc: "by name, Z to A" };
  const sortRoutes = iconButton("sort", "Sort routes", () => routeList.order(routeList.state.sort === "free" || routeList.state.dir === "asc" ? "name" : "free"));
  routeList.bar.insertBefore(sortRoutes, routeList.bar.lastChild);
  const ops = el("ul", { class: "flow-ops" });
  function drawRoutes() {
    const wanted = routeList.state.q.toLowerCase();
    const mine = new Map(flow.steps.map((one) => [one.route, one.id]));
    const theirs = new Map(others.flatMap((other) => other.steps.map((one) => [one.route, other.id])));
    const reason = (route) => (mine.has(route.id) ? `Step ${mine.get(route.id) || "without a name"} of this flow` : theirs.has(route.id) ? `A step of the flow ${theirs.get(route.id)}` : held(route));
    const total = routes?.length ?? 0;
    const found = (routes ?? []).filter((one) => (!wanted || `${one.id} ${matchText(one)} ${one.upstream}`.toLowerCase().includes(wanted)) && (!routeList.state.use || (routeList.state.use === "free") === !reason(one)));
    const all = routeList.sorted(found, (route, key) => (key === "name" ? route.id : `${reason(route) ? 1 : 0}${route.id}`));
    routeList.count(all.length, total);
    const how = routeList.state.sort === "free" ? SORT_TEXT.free : SORT_TEXT[routeList.state.dir];
    withAttrs(sortRoutes, { "aria-label": `Sort routes, now ${how}`, title: `Sort routes, now ${how}` });
    const cards = all.map((route) => {
      const why = reason(route);
      const card = el(
        "li",
        { class: `flow-op${why ? " is-held" : ""}${!why && can ? " is-free" : ""}`, "data-route": route.id },
        !why && can && el("span", { class: "flow-grip", "aria-hidden": "true" }, icon("grip")),
        el("strong", {}, route.id),
        routeLine(describe(route, hosts(routes)), "flow-op-where"),
        el("span", { class: "soft flow-op-to" }, `to ${route.upstream}`),
        why ? el("span", { class: "flow-op-note" }, why) : can && withAttrs(iconButton("plus", `Add ${route.id} as a step`, () => addStep(route.id)), { id: `flow-add-${route.id}` }),
      );
      if (!why && can) card.addEventListener("pointerdown", (event) => dragRoute(route, card, event));
      return card;
    });
    const nothing = empty("No route", routes === null ? "The policy does not compile here." : "The policy has none.");
    keep(ops, () => (cards.length ? cards : el("li", { class: "flow-none" }, routeList.none(total, nothing))));
  }
  /** A route follows the pointer as a ghost of its card. Let go over the canvas, it becomes a step there. */
  function dragRoute(route, card, event) {
    if (event.button > 0 || event.target.closest("button") || narrow.matches || mode !== "canvas") return;
    // A finger on the card scrolls the list. The grip is what it drags.
    if (event.pointerType === "touch" && !event.target.closest(".flow-grip")) return;
    const start = [event.clientX, event.clientY];
    let ghost = null;
    const spot = (now) => {
      const [x, y] = canvas.toWorld(now.clientX, now.clientY);
      return [snap(x - CARD.w / 2), snap(y - CARD.h / 2)];
    };
    const move = (now) => {
      if (now.pointerId !== event.pointerId) return;
      if (!ghost) {
        if (Math.hypot(now.clientX - start[0], now.clientY - start[1]) < 4) return;
        ghost = el("div", { class: "flow-ghost" }, el("strong", {}, stepName(route.id, flow)), el("span", {}, matchText(route, hosts(routes))));
        document.body.append(ghost);
      }
      ghost.style.translate = `${now.clientX - CARD.w / 2}px ${now.clientY - CARD.h / 2}px`;
      const over = canvas.holds(now.clientX, now.clientY);
      ghost.classList.toggle("is-over", over);
      canvas.landing(over ? spot(now) : null);
    };
    const end = (now) => {
      if (now.pointerId !== event.pointerId) return;
      removeEventListener("pointermove", move, true);
      removeEventListener("pointerup", end, true);
      removeEventListener("pointercancel", end, true);
      removeEventListener("blur", leave);
      canvas.landing(null);
      if (!ghost) return;
      ghost.remove();
      if (now.type === "pointerup" && canvas.holds(now.clientX, now.clientY)) addStep(route.id, spot(now));
    };
    const leave = () => end({ type: "pointercancel", pointerId: event.pointerId });
    event.preventDefault();
    card.setPointerCapture(event.pointerId);
    // The list of routes is drawn again when the flow changes or its check comes back, and the card that was
    // pressed goes with it. The window hears the pointer wherever it is, so the drag also ends then.
    addEventListener("pointermove", move, true);
    addEventListener("pointerup", end, true);
    addEventListener("pointercancel", end, true);
    addEventListener("blur", leave);
  }

  // The inspector: the flow, or the step or wire that is selected.

  const inspector = el("div", { class: "panel-body", tabindex: -1 });
  const inspectorTitle = el("h2", {}, "Flow");
  // The fields that were left once. After the settings are drawn again they show what is wrong with them.
  const blurred = new Set();
  const form = (id, label, input, options = {}) => {
    const node = field(id, label, input, options);
    input.addEventListener("blur", () => blurred.add(id));
    return node;
  };
  const text = (id, value, set, more = {}) => el("input", { id, type: "text", value: value ?? "", autocomplete: "off", autocapitalize: "none", spellcheck: "false", disabled: !can, oninput: (event) => set(event.target.value), ...more });
  const tick = (id, label, hint, value, set) => el("span", { class: "flow-tick" }, el("input", { type: "checkbox", id, checked: value, disabled: !can, onchange: (event) => set(event.target.checked) }), el("label", { for: id }, label), info(label, hint));
  const local = (name) => (served?.ok ? [] : problems.filter((one) => one.step === null && one.field === name).map((one) => one.message));
  const ownProblem = (index, name) => () => (served?.ok ? "" : (problems.find((one) => one.step === index && one.field === name)?.message ?? ""));
  const flowProblem = (name) => () => local(name)[0] ?? "";
  const routeChoice = (id, value, set, label) => {
    const free = new Set(freeRoutes().map((one) => one.id));
    const options = [["", "Choose a route"], ...(routes ?? []).filter((one) => free.has(one.id) || one.id === value).map((one) => [one.id, `${one.id}  ${matchText(one, hosts(routes))}`]), ...heldOptions(value)];
    if (value && !routeOf(value)) options.push([value, `${value} (not in the policy)`]);
    return pick(id, options, value, set, { disabled: !can, "aria-label": label });
  };
  const toFlow = () => el("button", { type: "button", id: "flow-back", class: "plain flow-back", onclick: () => ((selection = null), multi.clear(), refresh()) }, icon("back"), "Flow settings");
  const removeButton = (id, label, work) => el("button", { type: "button", id, class: "danger flow-remove", onclick: work }, icon("trash"), label);
  const PIN_LABELS = { "client-ip": "Client address", "client-prefix": "Client prefix", header: "Header" };

  /** The parts that tie a journey to the client that started it. */
  function pinSettings(messages) {
    const parts = flow.pin ?? [];
    const setPart = (at, work, tag) => change((target) => work(target.pin[at]), tag && `${tag}${at}`);
    const bits = (at, name, label, high, kind) => form(`pin-${at}-${name}`, label, el("input", { type: "number", inputmode: "numeric", min: 1, max: high, step: 1, value: parts[at][name] ?? "", disabled: !can, oninput: (event) => setPart(at, (one) => (one[name] = Number(event.target.value)), `${name}-`) }), { bound: `1 to ${high}`, check: (value) => (isWhole(value, 1, high) ? "" : `Use 1 to ${high}`) });
    const rows = parts.map((part, at) => {
      const box = [];
      if (part.kind === "client-prefix") box.push(bits(at, "v4", "IPv4 bits", 32), bits(at, "v6", "IPv6 bits", 128));
      else if (part.kind === "header") box.push(form(`pin-${at}-name`, "Header name", text(`pin-${at}-name`, part.name, (value) => setPart(at, (one) => (one.name = value), "name-"), { maxlength: LIMITS.header }), { bound: `1 to ${LIMITS.header} characters`, check: (value) => (HEADER_NAME.test(value) ? "" : "Use letters, digits or the signs of a header name") }));
      const label = PIN_LABELS[part.kind] ?? part.kind;
      return el("li", { class: "flow-pin", "data-pin": part.kind }, el("b", {}, label), ...box, can && withAttrs(iconButton("close", `Take the pin ${label} out`, () => change((target) => (target.pin.splice(at, 1), target.pin.length || delete target.pin))), { id: `pin-${at}-remove` }));
    });
    const kind = pick("pin-new-kind", PINS.map((one) => [one, PIN_LABELS[one]]), "client-prefix", () => {}, { "aria-label": "What to pin the journey to" });
    const add = () =>
      change((target) => {
        const made = kind.value === "client-prefix" ? { kind: "client-prefix", v4: 24, v6: 56 } : kind.value === "header" ? { kind: "header", name: "user-agent" } : { kind: "client-ip" };
        (target.pin ??= []).push(made);
      });
    return el(
      "div",
      { class: "field", "data-field": "pin" },
      el("div", { class: "label-line" }, el("span", { class: "label" }, "Pin to the client"), info("the pin", `A ticket then works only for the client that started the journey: the same address, the same prefix or the same header. Without a pin anybody who holds the ticket can go on. At most ${LIMITS.pin} parts. A prefix keeps a client on the same network, such as a phone that changes address inside it. A pin on a header that clients send alike, such as user-agent, ties little.`)),
      parts.length ? el("ul", { class: "flow-pins" }, rows) : null,
      can && parts.length < LIMITS.pin ? el("div", { class: "flow-connect" }, kind, el("button", { type: "button", id: "pin-add", onclick: add }, "Pin")) : null,
      wrong(messages),
    );
  }

  /** A path that the steps of the flow share, for a new guard: the folders that all of them are under. */
  function sharedPath() {
    const paths = flow.steps.map((step) => routeOf(step.route)?.match).map((match) => match?.path ?? match?.["path-prefix"]).filter((path) => typeof path === "string" && path.startsWith("/"));
    if (!paths.length) return "/";
    const parts = paths.map((path) => path.split("/").slice(1, -1));
    const same = [];
    for (let at = 0; parts.every((own) => own.length > at && own[at] === parts[0][at]); at += 1) same.push(parts[0][at]);
    return `/${same.join("/")}`;
  }

  /** The paths around the steps that the flow closes. */
  function guardSettings(messages) {
    const guards = flow.guards ?? [];
    const setGuard = (at, work, tag) => change((target) => work(target.guards[at]), tag && `${tag}${at}`);
    const steps = new Set(flow.steps.map((step) => step.route));
    const rows = guards.map((guard, at) => {
      const open = guard.open ?? [];
      const free = (routes ?? []).filter((one) => !steps.has(one.id) && !open.includes(one.id));
      const chips = open.map((id, n) => el("span", { class: "flow-chip" }, id, can && withAttrs(iconButton("close", `Route ${id} no longer stays open`, () => setGuard(at, (one) => one.open.splice(n, 1))), { id: `guard-${at}-open-${n}` })));
      const add = pick(`guard-${at}-add`, [["", "Keep a route open"], ...free.map((one) => [one.id, `${one.id}  ${matchText(one, hosts(routes))}`])], "", (value) => value && setGuard(at, (one) => (one.open ??= []).push(value)), { disabled: !can, "aria-label": `A route under ${guard.prefix || "the path"} that stays open` });
      return el(
        "li",
        { class: "flow-guard", "data-guard": at },
        form(`guard-${at}-prefix`, "Path", text(`guard-${at}-prefix`, guard.prefix, (value) => setGuard(at, (one) => (one.prefix = value), "prefix-"), { maxlength: LIMITS.prefix, placeholder: "/checkout" }), { bound: "Starts with /", check: (value) => (value.startsWith("/") ? "" : "Start the path with /") }),
        form(`guard-${at}-host`, "Host", text(`guard-${at}-host`, guard.host, (value) => setGuard(at, (one) => (value === "" ? delete one.host : (one.host = value)), "host-"), { maxlength: 253, placeholder: "Every host" }), { bound: "Empty for every host" }),
        can && withAttrs(iconButton("close", `Take the guard on ${guard.prefix || "the path"} out`, () => change((target) => (target.guards.splice(at, 1), target.guards.length || delete target.guards))), { id: `guard-${at}-remove` }),
        open.length || (can && free.length) ? el("div", { class: "flow-open" }, chips, can && free.length && open.length < LIMITS.open ? add : null) : null,
      );
    });
    const add = () => change((target) => (target.guards ??= []).push({ prefix: sharedPath(), open: [] }));
    return el(
      "div",
      { class: "field", "data-field": "guards" },
      el("div", { class: "label-line" }, el("span", { class: "label" }, "Closed paths"), info("closed paths", `A request under such a path that is no step of the flow is refused, so nothing beside the steps answers a client. A route that has to stay reachable, such as a page of help, is kept open by name. At most ${LIMITS.guards} paths, each with up to ${LIMITS.open} open routes.`)),
      guards.length ? el("ul", { class: "flow-guards" }, rows) : null,
      can && guards.length < LIMITS.guards ? el("div", { class: "flow-connect" }, el("button", { type: "button", id: "guard-add", onclick: add }, "Close a path")) : null,
      wrong(messages),
    );
  }

  function flowSettings() {
    inspectorTitle.textContent = "Flow";
    const top = served && !served.ok ? served.flow : [];
    const modes = [["shadow", "Shadow", "records each request that is out of order and forwards it. Nothing is refused."], ["enforce", "Enforce", "refuses a request that is out of order, before it reaches the upstream."]];
    const binds = { ticket: "A journey belongs to whoever holds its ticket.", subject: "A journey also belongs to the subject of the signed token. Every route of the flow then needs a jwt in the file of the proxy." };
    const carriers = { cookie: "A browser keeps the ticket and sends it back by itself.", header: "The client reads the header arkgate-flow from the answer and sends it with the next request." };
    const set = (key, tag) => (value) => change((target) => (target[key] = value), tag);
    const mode = segments("Mode", modes.map(([key, name]) => [key, name]), flow.mode, (value) => can && value !== flow.mode && set("mode")(value));
    mode.querySelectorAll("button").forEach((one, at) => ((one.id = `flow-mode-${modes[at][0]}`), (one.disabled = !can)));
    const status = el("input", { id: "flow-reject", type: "number", inputmode: "numeric", min: 400, max: 499, step: 1, placeholder: "403", disabled: !can || flow.decoy !== undefined, value: flow.reject?.status ?? "", oninput: (event) => change((target) => (event.target.value === "" ? delete target.reject : (target.reject = { status: Number(event.target.value) })), "reject") });
    const refusal = flow.decoy !== undefined ? "decoy" : "status";
    const refuse = pick("flow-refusal", [["status", "Answer with a status"], ["decoy", "Forward to a decoy upstream"]], refusal, (value) => change((target) => (value === "decoy" ? (delete target.reject, (target.decoy = target.decoy ?? "decoy")) : delete target.decoy)), { disabled: !can });
    const decoy = el("input", { id: "flow-decoy", type: "text", list: "flow-upstreams", value: flow.decoy ?? "", autocomplete: "off", autocapitalize: "none", spellcheck: "false", maxlength: 48, disabled: !can, oninput: (event) => change((target) => (target.decoy = event.target.value), "decoy") });
    const upstreams = el("datalist", { id: "flow-upstreams" }, [...new Set((routes ?? []).map((one) => one.upstream).filter(Boolean))].map((one) => el("option", { value: one })));
    const strikes = el("input", { id: "flow-strikes", type: "number", inputmode: "numeric", min: 1, max: LIMITS.strikes, step: 1, placeholder: "Off", disabled: !can, value: flow.strikes ?? "", oninput: (event) => change((target) => (event.target.value === "" ? delete target.strikes : (target.strikes = Number(event.target.value))), "strikes") });
    const budget = el("input", { id: "flow-budget", type: "number", inputmode: "numeric", min: 1, max: LIMITS.budget, step: 1, placeholder: "Off", disabled: !can, value: flow.budget ?? "", oninput: (event) => change((target) => (event.target.value === "" ? delete target.budget : (target.budget = Number(event.target.value))), "budget") });
    const shared = flow.scope === "global";
    const scope = pick("flow-scope", [["local", "Each proxy alone"], ["global", "All proxies together"]], shared ? "global" : "local", (value) => change((target) => (value === "global" ? (target.scope = "global") : (delete target.scope, delete target.onStoreError))), { disabled: !can });
    const away = pick("flow-store-error", [["local", "The proxy decides alone"], ["refuse", "Refuse the step with 503"]], flow.onStoreError ?? "local", (value) => change((target) => (value === "refuse" ? (target.onStoreError = "refuse") : delete target.onStoreError)), { disabled: !can });
    const any = flow.reject || flow.decoy !== undefined || flow.strikes !== undefined || (flow.pin ?? []).length || flow.budget !== undefined || shared || (flow.guards ?? []).length || ["reject", "decoy", "strikes", "pin", "budget", "scope", "guards", "tries"].some((name) => local(name).length);
    const advanced = el(
      "details",
      { class: "more", id: "flow-advanced", open: advancedOpen || Boolean(any) },
      el("summary", {}, "Advanced"),
      pinSettings(local("pin")),
      form("flow-strikes", "Strikes before a lock", strikes, { bound: `1 to ${LIMITS.strikes}, empty for no lock`, check: flowProblem("strikes"), info: "Each time a journey breaks the order, comes too early or too late, or changes a value, it gets a strike. At this many strikes only a first step is let through. Strikes live in one proxy and are gone after a restart. In shadow mode they are counted and nothing is locked." }),
      form("flow-budget", "Requests in one journey", budget, { bound: `1 to ${LIMITS.budget}, empty for no limit`, check: flowProblem("budget"), info: "The requests that one journey may send on the steps after its first, whether the application accepts them or not. A journey that has used them up is refused, and its client has to start again at a first step. It stops a script that keeps one ticket and sends requests without end." }),
      guardSettings(local("guards")),
      form("flow-scope", "A journey is known to", scope, { check: flowProblem("scope"), info: shared ? "Every proxy with the same store and the same flow key knows which steps ran once, which journeys ended or were locked, and counts the tries and the budget together. The process file needs a store and a flow-key file." : "Each proxy keeps what a journey did beyond its ticket. Behind a balancer that sends a client to another proxy, a once step can then run once in each. Choose all proxies together to close that." }),
      shared ? form("flow-store-error", "While the store is away", away, { info: flow.onStoreError === "refuse" ? "A step that runs once, a step with tries and a flow with a budget are refused with 503 until the store answers. Nothing runs twice, and an outage of the store stops those steps." : "The proxy goes on with what it knows itself. Nothing stops, and for as long as the store is away a once step can run once in each proxy." }) : null,
      wrong(local("tries")),
      form("flow-refusal", "A refused request", refuse),
      upstreams,
      refusal === "decoy"
        ? form("flow-decoy", "Decoy upstream", decoy, { bound: "Name of an upstream, up to 48 characters", check: flowProblem("decoy"), info: "The name of an upstream that the process file declares with honeypot=#true. A refused request goes there and the client sees an answer that looks normal. The decoy never starts or completes a step. Only in enforce mode." })
        : form("flow-reject", "Status of a refusal", status, { bound: "400 to 499, empty for 403", check: flowProblem("reject"), info: "What the client of a refused request gets. The body is empty and never says why." }),
    );
    advanced.addEventListener("toggle", () => (advancedOpen = advanced.open));
    return [
      wrong(top),
      hints(flow).filter((one) => one.step === null).map((one) => notice("info", one.message)),
      form("flow-id", "Name", text("flow-id", flow.id, (value) => change((target) => (target.id = value), "id"), { maxlength: 48 }), { bound: "1 to 48 characters: a to z, 0 to 9, dash", check: flowProblem("id"), info: "Small letters, digits and dashes. It becomes part of the name of the cookie." }),
      el("div", { class: "field" }, el("div", { class: "label-line" }, el("span", { class: "label" }, "Mode"), info("mode", modes.map(([, name, what]) => el("p", {}, el("b", {}, name), ` ${what}`)))), mode, wrong(local("mode"))),
      form("flow-expires", "A journey expires after", text("flow-expires", flow.expires, set("expires", "expires"), { maxlength: 12, placeholder: "15m" }), { bound: "10s to 24h, such as 90s, 15m or 2h", check: flowProblem("expires"), info: "Counted from its first step." }),
      form("flow-bind", "A journey belongs to", pick("flow-bind", [["ticket", "The ticket"], ["subject", "The ticket and the subject"]], flow.bind ?? "ticket", set("bind"), { disabled: !can }), { check: flowProblem("bind"), info: binds[flow.bind ?? "ticket"] }),
      form("flow-carrier", "The ticket travels in", pick("flow-carrier", [["cookie", "A cookie"], ["header", "A header"]], flow.carrier ?? "cookie", set("carrier"), { disabled: !can }), { check: flowProblem("carrier"), info: carriers[flow.carrier ?? "cookie"] }),
      advanced,
      wrong(local("steps")),
      wrong(local("values")),
    ];
  }
  let advancedOpen = false;

  /** The requirements of a step as chips to take away, and what adds one. */
  function requirements(index, prefix) {
    const one = flow.steps[index];
    const lines = one.after.map((line, at) => {
      const chips = line.map((name, n) => {
        const from = flow.steps.findIndex((each) => each.id === name);
        return el("span", { class: "flow-chip" }, name || "No name", can && withAttrs(iconButton("close", `${one.id} no longer requires ${name}`, () => disconnect(index, at, from)), { id: `${prefix}-chip-${at}-${n}` }));
      });
      return [at ? el("b", { class: "flow-or-word" }, "or") : null, el("span", { class: "flow-line" }, chips)];
    });
    if (!can) return el("div", { class: "flow-after" }, lines.length ? lines.flat() : el("span", { class: "soft" }, "Nothing"));
    const steps = flow.steps.map((each, from) => ({ from, name: each.id || "No name", off: waitsFor(flow, from, index) })).filter((each) => each.from !== index);
    const choices = (line, taken) => steps.map((each) => el("option", { value: `${line}:${each.from}`, disabled: each.off || taken.includes(flow.steps[each.from].id) }, each.name));
    const groups = one.after.length ? [...one.after.map((line, at) => el("optgroup", { label: `Also required, with ${line.join(" and ")}` }, choices(at, line))), one.after.length < LIMITS.lines ? el("optgroup", { label: "Or, as another way" }, choices("new", [])) : null] : choices("new", []);
    const who = el("select", { id: `${prefix}-who`, "aria-label": `A step that ${one.id || "this step"} requires` }, el("option", { value: "" }, "A step that comes first"), groups);
    const result = el("p", { class: "flow-wrong", role: "alert", hidden: true });
    const add = el(
      "button",
      {
        type: "button",
        id: `${prefix}-add`,
        onclick: () => {
          if (who.value === "") return who.focus();
          const [line, from] = who.value.split(":");
          const why = connect(Number(from), index, line === "new" ? "new" : Number(line));
          if (!why) return;
          result.hidden = false;
          result.textContent = `${why}.`;
        },
      },
      "Require",
    );
    return el("div", { class: "flow-after" }, lines.flat(), steps.length ? el("div", { class: "flow-connect" }, who, add) : null, result);
  }

  /** The least and the most time between the step before and this one. */
  function gapSettings(index) {
    const one = flow.steps[index];
    const entry = !one.after.length;
    const setGap = (key) => (event) =>
      setStep(
        index,
        (target) => {
          const value = event.target.value.trim();
          target.gap = { ...target.gap };
          if (value === "") delete target.gap[key];
          else target.gap[key] = value;
          if (!Object.keys(target.gap).length) delete target.gap;
        },
        `gap-${key} ${one.key}`,
      );
    const expires = seconds(flow.expires).seconds;
    const least = (value) => gapSeconds(value, LIMITS.gapLeast, LIMITS.gapMinMost);
    const most = (value) => gapSeconds(value, LIMITS.gapLeast, Math.min(LIMITS.gapMost, expires ?? LIMITS.gapMost));
    const checks = {
      min: (value) => (value.trim() ? (least(value.trim()).reason ?? "") : ""),
      max: (value) => {
        if (!value.trim()) return "";
        const high = most(value.trim());
        const low = one.gap?.min ? least(one.gap.min) : null;
        return high.reason ?? (low?.seconds !== undefined && low.seconds >= high.seconds ? "Must be above the least time" : "");
      },
    };
    const time = (key, label, placeholder, bound) => form(`step-gap-${key}`, label, el("input", { type: "text", value: one.gap?.[key] ?? "", placeholder, autocomplete: "off", autocapitalize: "none", spellcheck: "false", maxlength: 12, disabled: !can || entry, oninput: setGap(key) }), { bound, check: checks[key] });
    return el(
      "div",
      { class: "field", "data-field": "gap" },
      el("div", { class: "label-line" }, el("span", { class: "label" }, "Time since the step before"), info("the gap", entry ? "A step that starts a journey has no step before it, so it has no gap. Give it a requirement first." : `A person needs time to read and type, a script does not. A request that comes sooner than the least time, or later than the most time, is refused. Whole seconds. The most is not above the ${flow.expires || "expiry"} of the journey. Empty means no limit.`)),
      el("div", { class: "flow-connect" }, time("min", "At least", "2s", "1s to 1h"), time("max", "At most", "10m", "1s to 24h")),
    );
  }

  /** What a step reads from a request and keeps for the rest of the journey. */
  function valueSettings(index) {
    const one = flow.steps[index];
    const values = one.values ?? [];
    const setValue = (at, work, tag) => setStep(index, (target) => work(target.values[at]), `${tag}${at} ${one.key}`);
    const rows = values.map((value, at) =>
      el(
        "li",
        { class: "flow-value", "data-value": value.name },
        form(`step-value-${at}-name`, "Name", text(`step-value-${at}-name`, value.name, (next) => setValue(at, (each) => (each.name = next), "vn"), { maxlength: 48 }), {
          bound: "1 to 48 characters",
          check: (next) => (!isName(next) ? "Use small letters, digits and dashes, starting with a letter" : values.filter((other) => other.name === next).length > 1 ? "Another value of this step has this name" : ""),
        }),
        form(`step-value-${at}-from`, "Read from", pick(`step-value-${at}-from`, [["json", "JSON body"], ["header", "Header"]], value.from, (next) => setValue(at, (each) => (each.from = next), "vf"), { disabled: !can })),
        form(`step-value-${at}-source`, value.from === "header" ? "Header name" : "JSON pointer", text(`step-value-${at}-source`, value.source, (next) => setValue(at, (each) => (each.source = next), "vs"), { placeholder: value.from === "header" ? "x-cart" : "/cart_id", maxlength: LIMITS.pointer }), {
          bound: value.from === "header" ? `1 to ${LIMITS.header} characters` : `Starts with a slash, up to ${LIMITS.pointer} characters`,
          check: (next) => (value.from === "header" ? (HEADER_NAME.test(next) ? "" : "Use letters, digits or the signs of a header name") : next.startsWith("/") && next.length <= LIMITS.pointer ? "" : "A JSON pointer starts with a slash, such as /cart_id"),
        }),
        can && withAttrs(iconButton("close", `Take the value ${value.name} out`, () => setStep(index, (target) => (target.values.splice(at, 1), target.values.length || delete target.values))), { id: `step-value-${at}-remove` }),
      ),
    );
    const add = () =>
      setStep(index, (target) => {
        const taken = (target.values ?? []).map((each) => each.name);
        const known = valueNames(flow).find((name) => !taken.includes(name));
        (target.values ??= []).push({ name: known ?? freeName("value", taken), from: "json", source: "/id" });
      });
    return el(
      "div",
      { class: "field", "data-field": "values" },
      el("div", { class: "label-line" }, el("span", { class: "label" }, "Values the journey keeps"), info("values", `The first completed step that has a value of a name fixes it for the journey, kept as a tag and never as text. A later step with the same name is refused when its request has another value or none. A value is 1 to ${LIMITS.valueBytes} bytes, a string or a whole number. At most ${LIMITS.values} values in a step and ${LIMITS.values} names in a flow. A step that starts a journey is never refused for a value.`)),
      values.length ? el("ul", { class: "flow-values" }, rows) : null,
      can && values.length < LIMITS.values ? el("button", { type: "button", id: "step-value-add", onclick: add }, "Add value") : null,
    );
  }

  function stepSettings(index) {
    const one = flow.steps[index];
    inspectorTitle.textContent = "Step";
    const set = (work, tag) => setStep(index, work, tag && `${tag} ${one.key}`);
    const statuses = (value) => value.split(/[\s,]+/).filter(Boolean).map((part) => (/^\d{1,4}$/.test(part) ? Number(part) : 0));
    const next = pick("step-next-route", [["", "A step without a route"], ...freeRoutes().map((route) => [route.id, route.id]), ...heldOptions()], "", () => {}, { "aria-label": "Route of the next step" });
    const noted = hints(flow).filter((hint) => hint.step === index).map((hint) => hint.message);
    const targets = flow.steps.map((each, to) => [String(to), each.id || "No name", waitsFor(flow, index, to)]).filter(([key]) => key !== String(index));
    const to = pick("step-to", [["", "Choose a step"], ...targets], "", () => {}, { "aria-label": `A step that comes after ${one.id || "this step"}` });
    const toHow = pick("step-to-how", [["and", "It is also required"], ["or", "It is another way to reach it"]], "and", () => {}, { "aria-label": "How it is required" });
    const toResult = el("p", { class: "flow-wrong", role: "alert", hidden: true });
    const join = () => {
      if (to.value === "") return to.focus();
      const goal = flow.steps[Number(to.value)];
      const why = connect(index, Number(to.value), toHow.value === "or" || !goal.after.length ? "new" : 0);
      if (!why) return;
      toResult.hidden = false;
      toResult.textContent = `${why}.`;
    };
    const route = routeOf(one.route);
    const where = route ? `${matchText(route)}, to ${route.upstream}` : one.ask ? `Pick: ${one.ask}` : "";
    return [
      toFlow(),
      wrong(shown(index)),
      form("step-id", "Name", text("step-id", one.id, (value) => rename(index, value), { maxlength: 48 }), { bound: "1 to 48 characters: a to z, 0 to 9, dash", check: ownProblem(index, "id") }),
      form("step-route", "Route", routeChoice("step-route", one.route, (value) => set((target) => (target.route = value))), { check: ownProblem(index, "route"), info: where }),
      el("div", { class: "field" }, el("div", { class: "label-line" }, el("span", { class: "label" }, "Runs"), info("the requirement", "A step without a requirement starts a journey.")), el("p", { class: "flow-words" }, sentence(inWords(one))), requirements(index, "step")),
      el("div", { class: "flow-ticks" }, tick("step-once", "Once", "It completes at most once in a journey.", one.once, (value) => set((target) => (target.once = value))), tick("step-end", "End", "Completing it ends the journey.", one.end, (value) => set((target) => (target.end = value))), noted.map((message) => notice("info", message))),
      form("step-success", "Success statuses", text("step-success", one.success.join(" "), (value) => set((target) => (target.success = statuses(value)), "success"), { placeholder: "200 to 299", inputmode: "numeric" }), {
        bound: "100 to 599, up to 8, empty for 200 to 299",
        check: (value) => (statuses(value).length > LIMITS.success ? `At most ${LIMITS.success} statuses` : statuses(value).some((status) => status < 100 || status > 599) ? "A status is 100 to 599" : ""),
        info: "The statuses of the upstream that complete the step, such as 200 201. Another answer changes nothing.",
      }),
      one.after.length || one.tries !== undefined
        ? form("step-tries", "Tries in one journey", el("input", { id: "step-tries", type: "number", inputmode: "numeric", min: 1, max: LIMITS.tries, step: 1, placeholder: "Off", disabled: !can, value: one.tries ?? "", oninput: (event) => set((target) => (event.target.value === "" ? delete target.tries : (target.tries = Number(event.target.value))), "tries") }), {
            bound: `1 to ${LIMITS.tries}, empty for no limit`,
            check: ownProblem(index, "tries"),
            info: `The requests that one journey may send on this step, whether the application accepts them or not. Use it where a client guesses: a code, a password, a coupon. After that many the step is refused for the rest of the journey. At most ${LIMITS.triesSteps} steps of a flow count their tries.`,
          })
        : null,
      gapSettings(index),
      valueSettings(index),
      can && targets.length ? el("div", { class: "field" }, el("div", { class: "label-line" }, el("label", { for: "step-to" }, "Connect to"), info("connecting", `The step you choose then runs after ${one.id || "this step"}.`)), el("div", { class: "flow-connect" }, to, toHow, el("button", { type: "button", id: "step-to-add", onclick: join }, "Connect")), toResult) : null,
      can && el("div", { class: "field" }, el("label", { for: "step-next-route" }, "Next step"), el("div", { class: "flow-connect" }, next, el("button", { type: "button", id: "step-next-add", onclick: () => addStep(next.value, undefined, index) }, "Add"))),
      can && removeButton("step-remove", "Remove step", () => removeStep(index)),
    ];
  }

  function multiSettings() {
    inspectorTitle.textContent = "Steps";
    const names = flow.steps.filter((one) => multi.has(one.key)).map((one) => one.id || "No name");
    return [
      toFlow(),
      el("div", { class: "label-line" }, el("p", { class: "flow-words" }, `${plural(names.length, "step")} selected: ${names.join(", ")}`), info("selecting steps", "Drag one of them to move all. Shift and an arrow key moves them by one grid step. Shift and click adds a step or takes it out. Delete removes them.")),
      can && removeButton("multi-remove", "Remove steps", () => removeSteps([...multi].map(indexOfKey))),
    ];
  }

  function wireSettings() {
    const [to, from] = [indexOfKey(selection.wire.to), indexOfKey(selection.wire.from)];
    inspectorTitle.textContent = "Requirement";
    const [goal, source] = [flow.steps[to], flow.steps[from]];
    const together = (goal.after[selection.wire.line] ?? []).filter((name) => name !== source.id);
    return [
      toFlow(),
      el("div", { class: "label-line" }, el("p", { class: "flow-words" }, `${goal.id} runs after ${source.id}${together.length ? `, together with ${together.join(" and ")}` : ""}`), goal.after.length > 1 ? info("alternatives", `This is one of ${goal.after.length} ways to reach ${goal.id}. One of them is enough.`) : null),
      el("div", { class: "row" }, can && removeButton("wire-remove", "Remove requirement", () => disconnect(to, selection.wire.line, from)), el("button", { type: "button", id: "wire-open", onclick: () => ((selection = { step: goal.key }), refresh()) }, `Open ${goal.id}`)),
    ];
  }

  // The list: the same flow as a table, for a keyboard and a small screen.

  const listBody = el("div", { class: "flow-steps", tabindex: -1 });
  function drawList() {
    const swap = (index, by) => change((target) => target.steps.splice(index + by, 0, ...target.steps.splice(index, 1)));
    const cell = (label, ...content) => el("td", { "data-label": label }, content);
    const rows = flow.steps.map((one, index) => {
      const key = one.key;
      const set = (work, tag) => setStep(index, work, tag && `${tag} ${key}`);
      const order = can && [withAttrs(iconButton("up", `Move step ${one.id} up`, () => swap(index, -1)), { id: `list-${key}-up`, disabled: index === 0 }), withAttrs(iconButton("down", `Move step ${one.id} down`, () => swap(index, 1)), { id: `list-${key}-down`, disabled: index === flow.steps.length - 1 })];
      const named = can ? field(`list-${key}-id`, `Name of step ${index + 1}`, text(`list-${key}-id`, one.id, (value) => rename(index, value), { maxlength: 48 }), { bound: "1 to 48 characters", check: ownProblem(index, "id") }) : mono(one.id);
      named.querySelector?.(".label-line")?.classList.add("visually-hidden");
      named.querySelector?.("input")?.addEventListener("blur", () => blurred.add(`list-${key}-id`));
      return el(
        "tr",
        { "data-step": one.id },
        cell("Order", el("div", { class: "flow-order" }, el("span", {}, String(index + 1)), order)),
        cell("Step", named, shown(index).length && !can ? wrong(shown(index)) : null),
        cell("Route", can ? routeChoice(`list-${key}-route`, one.route, (value) => set((target) => (target.route = value)), `Route of ${one.id || `step ${index + 1}`}`) : mono(one.route || "None")),
        cell("After", requirements(index, `list-${key}`)),
        cell("Once", el("label", { class: "flow-check" }, el("input", { type: "checkbox", id: `list-${key}-once`, "aria-label": `${one.id} completes once`, checked: one.once, disabled: !can, onchange: (event) => set((target) => (target.once = event.target.checked)) }))),
        cell("End", el("label", { class: "flow-check" }, el("input", { type: "checkbox", id: `list-${key}-end`, "aria-label": `${one.id} ends the journey`, checked: one.end, disabled: !can, onchange: (event) => set((target) => (target.end = event.target.checked)) }))),
        el("td", { class: "actions" }, can && withAttrs(iconButton("trash", `Remove step ${one.id}`, () => removeStep(index), "danger"), { id: `list-${key}-remove` })),
      );
    });
    const route = pick("list-new-route", [["", "A step without a route"], ...freeRoutes().map((one) => [one.id, `${one.id}  ${matchText(one, hosts(routes))}`]), ...heldOptions()], "", () => {}, { "aria-label": "Route of a new step" });
    const add = can && el("div", { class: "flow-connect flow-new" }, route, el("button", { type: "button", id: "list-new-add", onclick: () => addStep(route.value) }, "Add step"));
    return [rows.length ? table(["#", "Step", "Route", "After", "Once", "End", { label: "Actions", sr: true }], rows, "The steps of the flow") : null, add];
  }

  // The simulator: a script of synthetic requests against the flow as it is drawn.

  const simBody = el("div", { class: "flow-sim", tabindex: -1 });
  const simPanel = panel("Simulator", {}, simBody);
  let runTimer;
  function rerun(wait = 450) {
    clearTimeout(runTimer);
    if (!can || !script(sim.rows).events.length) return;
    runTimer = setTimeout(run, wait);
  }
  /** The script changed: what the last run said no longer holds. */
  function rescript(wait) {
    sim.outcomes = null;
    sim.error = null;
    sim.playing += 1;
    canvas.travel(null);
    drawSim();
    drawCanvas();
    rerun(wait);
  }
  function addRow(one) {
    if (script([...sim.rows, one]).events.length > 64) return toast("A script has at most 64 requests.");
    sim.rows.push(one);
    rescript();
  }
  async function run() {
    const { events } = script(sim.rows);
    if (!node.isConnected || !events.length) return;
    if (problems.length) {
      sim.outcomes = null;
      sim.error = new Error("The simulator runs when the flow has no problem.");
      return drawSim();
    }
    const written = clean(flow);
    const mine = (sim.playing += 1);
    sim.busy = true;
    sim.wait = false;
    drawSim();
    try {
      const answer = await api("POST", "flows/simulate", { text: placeFlow(base(), written, original ?? flow.id), flow: flow.id, script: events }, true);
      if (mine !== sim.playing) return;
      sim.outcomes = answer.outcomes ?? [];
      sim.error = null;
    } catch (error) {
      if (error.status === 401 || mine !== sim.playing) return;
      sim.outcomes = null;
      // The admin server takes a limited number of runs per minute. That is a wait and no failure.
      if (error.status === 429) {
        sim.wait = true;
        sim.error = null;
        rerun(6000);
      } else {
        sim.error = error.status === 404 ? new Error("This server does not offer the simulator.") : error;
      }
    } finally {
      if (mine === sim.playing) sim.busy = false;
    }
    sim.at = (sim.outcomes?.length ?? 0) - 1;
    drawSim();
    drawCanvas();
    play(mine);
  }
  /** Walks the canvas through the outcomes, one request at a time. Without motion it shows the end at once. */
  function play(mine) {
    const total = sim.outcomes?.length ?? 0;
    if (!total || calm()) return canvas.travel(null);
    const wait = Math.max(260, Math.min(620, 5000 / total));
    const show = (at) => {
      if (mine !== sim.playing || !node.isConnected) return;
      sim.at = at;
      point();
      drawCanvas();
      travel(at);
      if (at + 1 < total) setTimeout(() => show(at + 1), wait);
    };
    show(0);
  }
  /** Marks the line of the script that the canvas shows. */
  const point = () => simBody.querySelectorAll("[data-request]").forEach((line) => line.classList.toggle("is-current", Number(line.dataset.request) === sim.at));
  /** The marker goes along the wire that request `at` came by, or up to a step that needs none. */
  function travel(at) {
    const outcome = sim.outcomes[at];
    const to = flow.steps.findIndex((one) => one.id === outcome.step);
    if (to < 0) return canvas.travel(null);
    const before = new Set(at ? sim.outcomes[at - 1].done : []);
    const from = flow.steps.findIndex((one) => before.has(one.id) && flow.steps[to].after.some((line) => line.includes(one.id)));
    const [x, y] = [places[to][0], places[to][1] + CARD.h / 2];
    canvas.travel((from >= 0 && canvas.path(from, to)) || `M${x - 44} ${y}L${x} ${y}`);
  }
  function showRequest(at) {
    sim.playing += 1;
    sim.at = at;
    point();
    drawCanvas();
    if (calm()) canvas.travel(null);
    else travel(at);
  }
  /** The client and the values of a request of the script. Only what the flow can use. */
  function rowExtras(one, at) {
    const step = flow.steps.find((each) => each.id === one.step);
    const names = (step?.values ?? []).map((value) => value.name).filter(Boolean);
    if (!names.length && !(flow.pin ?? []).length) return null;
    const parts = [];
    if ((flow.pin ?? []).length) parts.push(el("label", { class: "flow-mini", for: `sim-${at}-client` }, "Client", pick(`sim-${at}-client`, [0, 1, 2, 3].map((n) => [String(n), `Client ${n + 1}`]), String(one.client ?? 0), (value) => ((one.client = Number(value)), rescript()), { "aria-label": `Client of the request ${at + 1}` })));
    for (const [n, name] of names.entries()) parts.push(el("label", { class: "flow-mini grow", for: `sim-${at}-value-${n}` }, `Value ${name}`, el("input", { id: `sim-${at}-value-${n}`, type: "text", maxlength: LIMITS.valueBytes, autocomplete: "off", spellcheck: "false", value: one.values?.[name] ?? "", placeholder: "Not sent", oninput: (event) => ((one.values = { ...one.values, [name]: event.target.value }), rescript(800)) })));
    return el("span", { class: "flow-event-extra" }, parts);
  }
  function drawSim() {
    if (!can) return;
    simPanel.hidden = !flow.steps.length;
    keep(simBody, () => {
      const { events, left } = script(sim.rows);
      let request = -1;
      const lines = sim.rows.map((one, at) => {
        const remove = withAttrs(iconButton("close", `Take line ${at + 1} out of the script`, () => (sim.rows.splice(at, 1), rescript())), { id: `sim-${at}-remove` });
        if (one.kind === "wait") {
          const past = Math.min(86400, (seconds(flow.expires).seconds ?? 900) + 1);
          const waits = [[1, "1 second"], [5, "5 seconds"], [30, "30 seconds"], [60, "1 minute"], [600, "10 minutes"], [3600, "1 hour"], [past, "until the journey has expired"]];
          if (!waits.some(([value]) => value === one.seconds)) waits.push([one.seconds, `${one.seconds} seconds`]);
          const exact = el("input", { type: "number", id: `sim-${at}-seconds`, min: 0, max: 86400, step: 1, value: one.seconds, "aria-label": "Seconds that the client waits", title: "0 to 86400 seconds", oninput: (event) => ((one.seconds = Math.min(86400, Math.max(0, Number(event.target.value) || 0))), rescript(800)) });
          return el("li", { class: "flow-event is-pause" }, el("span", { class: "flow-event-what" }, icon("clock"), "Waits"), el("span", { class: "flow-event-answer" }, pick(`sim-${at}-wait`, waits.sort((a, b) => a[0] - b[0]).map(([value, label]) => [String(value), label]), String(one.seconds), (value) => ((one.seconds = Number(value)), rescript()), { "aria-label": "How long the client waits" }), exact, el("span", { class: "soft" }, "s")), el("span", { class: "flow-event-result" }), remove);
        }
        if (one.kind === "lose") return el("li", { class: "flow-event is-pause" }, el("span", { class: "flow-event-what" }, icon("unlock"), "Loses the ticket"), el("span", { class: "flow-event-answer" }), el("span", { class: "flow-event-result" }), remove);
        request += 1;
        const mine = request;
        const outcome = sim.outcomes?.[mine];
        const usual = [200, 401, 500].includes(one.status);
        const status = pick(`sim-${at}-status`, [["200", "200"], ["401", "401"], ["500", "500"], ["other", "Other"]], usual ? String(one.status) : "other", (value) => ((one.status = value === "other" ? 302 : Number(value)), rescript()), { "aria-label": `Answer of the upstream to request ${mine + 1}` });
        const other = !usual && el("input", { type: "number", id: `sim-${at}-other`, min: 100, max: 599, step: 1, value: one.status, "aria-label": "Another status", title: "100 to 599", oninput: (event) => ((one.status = Math.min(599, Math.max(100, Number(event.target.value) || 100))), rescript(800)) });
        return el(
          "li",
          { class: `flow-event${sim.at === mine && outcome ? " is-current" : ""}`, "data-request": mine, "data-verdict": outcome ? outcome.verdict : null },
          el("span", { class: "flow-event-what" }, el("i", {}, String(mine + 1)), el("strong", {}, one.step || "No name")),
          el("span", { class: "flow-event-answer" }, el("span", { class: "soft" }, "answers"), status, other),
          rowExtras(one, at),
          outcome ? el("button", { type: "button", id: `sim-${at}-show`, class: "flow-event-result", "aria-label": `Request ${mine + 1}: show it on the canvas`, onclick: () => showRequest(mine) }, verdict(outcome, one)) : el("span", { class: "soft flow-event-result" }, sim.busy ? "Running" : ""),
          remove,
        );
      });
      const buttons = flow.steps.map((one) => el("button", { type: "button", id: `sim-add-${one.key}`, onclick: () => addRow({ kind: "step", step: one.id, status: 200, ...((one.values ?? []).length ? { values: Object.fromEntries(one.values.map((value) => [value.name, `${value.name}-1001`])) } : {}) }) }, one.id || "No name"));
      const ready = readyScripts(flow);
      const chosen = ready.find((one) => one.id === sim.ready);
      const scripts = el(
        "div",
        { class: "flow-ready", "data-ready": "scripts" },
        el("span", { class: "label" }, "Ready scripts"),
        el("div", { class: "flow-sim-steps" }, ready.map((one) => el("button", { type: "button", id: `sim-ready-${one.id}`, disabled: Boolean(one.reason), title: one.reason ?? one.about, "aria-pressed": String(sim.ready === one.id), onclick: () => ((sim.rows = JSON.parse(JSON.stringify(one.rows))), (sim.ready = one.id), rescript(100)) }, one.title)), chosen ? info(chosen.title, chosen.about) : null),
      );
      const waits = sim.rows.some((one) => one.kind === "wait");
      const tools = el(
        "div",
        { class: "row" },
        withAttrs(iconButton("clock", "Add a wait to the script", () => addRow({ kind: "wait", seconds: 60 })), { id: "sim-wait" }),
        withAttrs(iconButton("unlock", "Make the client lose its ticket", () => addRow({ kind: "lose" })), { id: "sim-lose" }),
        narrow.matches || mode !== "canvas" ? null : withAttrs(iconButton("grip", "Pick steps on the canvas", () => ((sim.picking = !sim.picking), drawSim(), drawCanvas())), { id: "sim-pick", "aria-pressed": String(sim.picking) }),
        sim.rows.length ? withAttrs(iconButton("trash", "Clear the script", () => ((sim.rows = []), (sim.ready = ""), rescript()), "danger"), { id: "sim-clear" }) : null,
        waits ? info("an expired journey", "After a journey has expired the simulated client still sends its old ticket, so the cause is that the journey expired. A browser has dropped the cookie by then, and the proxy sees a request without a journey.") : null,
      );
      return [
        scripts,
        el("div", { class: "flow-sim-add" }, el("span", { class: "label" }, "Add a request to"), el("div", { class: "flow-sim-steps" }, buttons)),
        tools,
        lines.length ? el("ol", { class: "flow-script" }, lines) : null,
        left ? notice("warn", "A wait or a lost ticket needs a request after it.") : null,
        sim.wait ? notice("info", "Too many runs this minute. It runs again in a few seconds.") : null,
        sim.error ? (sim.error.problems?.length ? problem(sim.error) : notice("bad", sim.error.message)) : null,
        sim.outcomes && events.length ? summary() : null,
      ];
    });
  }
  /** What happened to one request of the script, with a shape and in words. */
  function verdict(outcome, one) {
    const strikes = Number(outcome.strikes) || 0;
    const marks = [strikes ? state("warn", flow.strikes ? `Strike ${strikes} of ${flow.strikes}` : `Strike ${strikes}`) : null, outcome.locked ? state("bad", "Locked") : null, outcome.expired ? tag("Expired") : null];
    if (outcome.verdict === "reject") {
      const mark = flow.mode === "enforce" ? state("bad", "Refused") : state("shadow", "Would refuse");
      return [mark, ...marks, el("span", { class: "flow-did" }, didText(outcome.cause), info(`the cause ${outcome.cause}`, causeText(outcome.cause)))];
    }
    const extra = [outcome.verdict === "start" ? tag("Journey starts") : null, outcome.ended ? tag("Journey ends") : null];
    if (!outcome.completed) return [state("warn", "Passed, not complete"), ...marks, tag(`Answer ${one.status}`), ...extra];
    return [state("good", "Passed"), ...marks, tag(`${one.step} complete`), ...extra];
  }
  function summary() {
    const last = sim.outcomes.at(-1);
    const refused = sim.outcomes.filter((one) => one.verdict === "reject").length;
    const causes = [...new Set(sim.outcomes.filter((one) => one.verdict === "reject").map((one) => one.cause))];
    const strikes = Math.max(0, ...sim.outcomes.map((one) => Number(one.strikes) || 0));
    const locked = sim.outcomes.some((one) => one.locked);
    return el(
      "div",
      { class: "flow-sim-end", role: "status" },
      el(
        "div",
        { class: "row" },
        tag(plural(sim.outcomes.length, "request")),
        refused ? state(flow.mode === "enforce" ? "bad" : "shadow", `${refused} ${flow.mode === "enforce" ? "refused" : "would be refused"}`) : state("good", "None refused"),
        last?.done?.length ? tag(`Complete: ${last.done.join(", ")}`) : tag("Nothing complete"),
        last?.ended ? tag("Journey ended") : null,
        flow.strikes || strikes ? el("span", { "data-sim": "strikes" }, state(locked ? "bad" : strikes ? "warn" : "good", `Strikes ${strikes}${flow.strikes ? ` of ${flow.strikes}` : ""}${locked ? ", locked" : ""}`)) : null,
      ),
      causes.length ? el("ul", { class: "flow-causes", "data-sim": "causes" }, causes.map((cause) => el("li", {}, el("b", {}, cause), ` ${didText(cause)}`))) : null,
    );
  }

  // The page.

  const strip = el("div", { class: "flow-strip", "aria-live": "polite", tabindex: -1 });
  function drawStrip() {
    const items = [];
    for (const message of shown(null)) items.push(el("li", {}, el("button", { type: "button", id: `strip-${items.length}`, class: "plain", onclick: () => ((selection = null), refresh(), document.getElementById("flow-id")?.focus()) }, "Flow"), message));
    flow.steps.forEach((one, at) => {
      for (const message of shown(at)) items.push(el("li", {}, el("button", { type: "button", id: `strip-${items.length}`, class: "plain", onclick: () => ((selection = { step: one.key }), refresh(), mode === "canvas" && !narrow.matches && canvas.focus(at)) }, one.id || `Step ${at + 1}`), message));
    });
    const rest = served?.elsewhere ?? [];
    const lines = rest.map((one) => el("li", {}, one.line ? `Line ${one.line}: ` : one.location ? `${one.location}: ` : "", one.message));
    keep(strip, () => [
      items.length ? notice("warn", el("strong", {}, plural(items.length, "problem")), el("ul", {}, items.slice(0, 6), items.length > 6 ? el("li", { class: "soft" }, `And ${items.length - 6} more.`) : null)) : null,
      lines.length ? notice("warn", el("strong", {}, "Problems outside of this flow"), el("ul", {}, lines.slice(0, 4)), info("the problems", "Solve them in the text on the Policy page.")) : null,
      !items.length && !lines.length && served?.ok ? el("p", { class: "flow-fine" }, state("good", "No problem")) : null,
    ]);
  }

  /** The text of the flow block, as it is written into the policy. */
  async function copyText() {
    const written = flowText(clean(flow));
    try {
      await navigator.clipboard.writeText(written);
      return toast("The text of the flow is copied.");
    } catch {
      // No clipboard here: the text is shown to copy by hand.
    }
    const area = el("textarea", { class: "flow-paste", readonly: true, rows: 12, "aria-label": "The text of the flow", spellcheck: "false" }, written);
    modal({ title: "Copy the text" }, area);
    area.select();
  }

  const title = el("h1", {}, "");
  const unsavedMark = state("warn", "Unsaved");
  unsavedMark.hidden = true;
  const result = el("div", { "aria-live": "polite" });
  const saveButton = el("button", { type: "button", id: "flow-save", class: "main", onclick: () => save() }, "Save draft");
  function drawHead() {
    title.textContent = original ? `Flow ${flow.id || original}` : "New flow";
    saveButton.disabled = Boolean(original) && !dirty();
    unsavedMark.hidden = !dirty();
  }
  function save() {
    const named = problems.find((one) => one.step === null && one.field === "id");
    if (named) {
      result.replaceChildren(notice("bad", `${named.message} A flow is saved under its name.`));
      selection = null;
      refresh();
      const name = document.getElementById("flow-id");
      name?.closest(".field")?.validate?.();
      return name?.focus();
    }
    const written = clean(flow);
    writeDraft(active, placeFlow(base(), written, original ?? flow.id));
    original = flow.id;
    saved = flowText(written);
    release?.();
    release = guardLeave(`#/flows/${flow.id}`, unsaved);
    history.replaceState(null, "", `#/flows/${flow.id}`);
    const left = count();
    result.replaceChildren(notice(left ? "warn" : "info", left ? `Saved to your draft with ${plural(left, "problem")}. Solve ${left === 1 ? "it" : "them"} before the draft is proposed. ` : "Saved to your draft. Propose it on the Policy page. ", el("a", { href: "#/policy/edit" }, "Open the draft")));
    toast("The flow is in your draft.");
    drawHead();
    for (const node of inspector.querySelectorAll(".field")) node.validate?.();
  }

  const bar = el("div", { class: "flow-bar" });
  function drawBar() {
    const toggle = tabBar("View", [{ key: "canvas", label: "Canvas" }, { key: "list", label: "List" }], mode, (next) => {
      mode = next;
      if (mode === "list") sim.picking = false;
      refresh();
      document.getElementById(`flow-view-${mode}`)?.focus();
    });
    toggle.querySelectorAll("[role=tab]").forEach((one) => (one.id = `flow-view-${one.dataset.tab}`));
    const help = narrow.matches ? "The drawing shows the flow. Change it in the list under it." : mode === "list" ? "The same flow as a table. Every change shows on the canvas." : can ? "Drag a route in. Drag from the right edge of a card to the step that comes after it. Shift and drag selects several steps." : "You can look at this flow. An editor changes it.";
    keep(bar, () => [narrow.matches ? null : toggle, info("the editor", help)]);
  }
  const listPanel = el("div", { class: "flow-list-panel" }, listBody);
  let inspected = "";
  function refresh() {
    places = positions(flow);
    problems = validate(flow, { routes, others });
    const list = mode === "list" || narrow.matches;
    node.classList.toggle("is-list", list);
    node.classList.toggle("is-narrow", narrow.matches);
    canvas.node.inert = narrow.matches;
    if (list) sim.picking = false;
    drawBar();
    drawCanvas();
    drawRoutes();
    drawStrip();
    drawHead();
    keep(inspector, () => (multi.size > 1 ? multiSettings() : selection?.wire ? wireSettings() : chosen() >= 0 ? stepSettings(chosen()) : flowSettings()));
    keep(listBody, () => (list ? drawList() : []));
    listPanel.hidden = !list;
    // A field that was left shows what is wrong with it, also after the settings were drawn again.
    const place = JSON.stringify([selection, [...multi]]);
    if (place !== inspected) blurred.clear();
    inspected = place;
    for (const part of [inspector, listBody]) for (const one of part.querySelectorAll(".field")) if (one.input && blurred.has(one.input.id) && one.input !== document.activeElement) one.validate();
    drawSim();
  }
  narrow.addEventListener("change", () => node.isConnected && refresh());

  const node = el(
    "div",
    { class: `flow-editor${can ? "" : " is-readonly"}` },
    el("aside", { class: "panel flow-routes", "aria-label": "Routes of the policy" }, el("div", { class: "panel-head" }, el("h2", {}, "Routes")), el("div", { class: "panel-body" }, routeList.bar, ops)),
    el("div", { class: "flow-middle" }, bar, strip, canvas.node, listPanel),
    el("div", { class: "flow-under" }, can ? simPanel : null),
    el("aside", { class: "panel flow-inspector", "aria-label": "Settings" }, el("div", { class: "panel-head" }, inspectorTitle), inspector),
    picker,
  );
  node.addEventListener("pointerdown", (event) => !picker.hidden && !event.target.closest(".flow-picker, .flow-next") && closePicker());
  node.addEventListener("keydown", (event) => event.key === "Escape" && !picker.hidden && (closePicker(), event.stopPropagation()));

  const unsaved = () => node.isConnected && dirty();
  release?.();
  release = guardLeave(id === "new" ? location.hash : `#/flows/${id}`, unsaved);
  open = {
    keys(event) {
      if (!node.isConnected || !can || document.querySelector("dialog[open]")) return;
      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.target.closest?.("input, textarea, select")) return;
      const key = event.key.toLowerCase();
      if (key !== "z" && key !== "y") return;
      event.preventDefault();
      if (key === "y" || event.shiftKey) redo();
      else undo();
    },
  };

  refresh();
  check();
  const stale = draft && draft.base !== active.sequence;
  const about = can ? "Saving puts this flow into your draft of the policy. No proxy gets it from this page." : "The order in which a client may call these routes. Your account can look at it and cannot change it.";
  return [
    back,
    el(
      "div",
      { class: "head" },
      el("div", { class: "row" }, title, unsavedMark, info("this flow", about)),
      el("div", { class: "row" }, inActive && linkIcon("live", `Live view of flow ${original}`, `#/flows/${original}/live`), original && can && linkIcon("copy", `Duplicate flow ${original}`, `#/flows/new?from=${original}`, "flow-duplicate"), withAttrs(iconButton("events", "Copy the text of the flow", copyText), { id: "flow-copy" }), can && saveButton),
    ),
    stale ? notice("warn", `Version ${active.sequence} became active after your draft started. Continue the draft on the Policy page before you propose it.`) : null,
    outside ? notice("warn", "The draft has problems outside of its flows, so the routes shown here are the ones of the active version.", problem(outside)) : null,
    comments ? notice("warn", "This block has comments in the text. Saving from here writes it again without them.") : null,
    node,
    result,
  ].filter(Boolean);
}

// The live view: the flow of the active version with what the proxies recorded.

const PERIODS = [[3600, "Last hour"], [86400, "Last 24 hours"], [604800, "Last 7 days"]];
const TABS = [{ key: "funnel", label: "Funnel" }, { key: "steps", label: "Steps" }, { key: "causes", label: "Causes" }, { key: "journeys", label: "Journeys" }];
// What each tab that lists rows searches, filters and sorts by. A tab that starts with the biggest first says so.
const SETUP = {
  steps: { label: "steps", sort: "order" },
  causes: { label: "causes", sort: "total", desc: true },
  journeys: { label: "journeys", sort: "last", desc: true, filters: JOURNEY_FILTERS },
};
let period = 86400;

async function live(id, question) {
  const back = el("a", { href: "#/flows" }, "All flows");
  const { version: active, model } = await api("GET", "policy");
  const block = flowBlocks(active.text).find((one) => one.id === id);
  if (!block?.flow) return [back, head(`Flow ${id}`), empty("No such flow", "The active policy has no flow with this name. A flow of a draft has numbers after it is approved.")];
  const flow = keyed(clean(block.flow));
  const places = positions(flow);
  const routeOf = (name) => (model?.routes ?? []).find((one) => one.id === name);
  const asked = new URLSearchParams(question ?? "");
  let tab = TABS.some((one) => one.key === asked.get("tab")) ? asked.get("tab") : "funnel";
  const kept = { tab };
  let selection = null;
  let counts = null;
  let data = null;
  let failed = null;
  let openId = "";
  let openData = null;
  let controls = null;
  const lead = el("div", { class: "view" });
  const tabsBox = el("div", {});
  const barBox = el("div", {});
  const holder = el("div", { class: "view" });
  const canvas = flowCanvas({ label: `The flow ${id} with the requests of each step`, on: { select: (next) => ((selection = next?.step === undefined ? null : next), draw()), open: (index) => (location.hash = eventsAddress(id, flow.steps[index].id, period)) } });
  canvas.node.classList.add("is-live");
  const draw = () => canvas.draw({ flow, places, selection, counts: counts && flow.steps.map((one) => counts.get(one.id) ?? { pass: 0, refused: 0, would: 0 }), describe: (one) => (routeOf(one.route) ? describe(routeOf(one.route)) : null), blank: "This flow has no step." });

  const number = (step, value, label) => (value ? el("a", { href: eventsAddress(id, step, period), "aria-label": `${numbers.format(value)} ${label} at ${step}` }, numbers.format(value)) : "0");
  const stepsView = () => {
    const wanted = controls.state.q.toLowerCase();
    const own = flow.steps.map((one, order) => ({ one, order, ...(counts.get(one.id) ?? { pass: 0, refused: 0, would: 0 }) })).filter((one) => !wanted || `${one.one.id} ${one.one.route}`.toLowerCase().includes(wanted));
    const sorted = controls.sorted(own, (one, key) => (key === "route" ? one.one.route : key === "order" ? one.order : one[key]));
    controls.count(sorted.length, flow.steps.length);
    if (!sorted.length) return controls.none(flow.steps.length, null);
    const rows = sorted.map(({ one, pass, refused, would }) => {
      const cell = (value, label, heading) => el("td", { class: "num", "data-label": heading }, number(one.id, value, label));
      return row(el("span", { class: "named" }, el("strong", {}, one.id), el("small", {}, sentence(inWords(one)))), el("td", { "data-label": "Route" }, mono(one.route)), cell(pass, "passed", "Passed"), cell(refused, "refused", "Refused"), cell(would, "would be refused", "Would refuse"), el("td", { class: "actions" }, linkIcon("events", `Events of step ${one.id}`, eventsAddress(id, one.id, period))));
    });
    const columns = [{ key: "order", label: "Step" }, { key: "route", label: "Route" }, { key: "pass", label: "Passed", num: true }, { key: "refused", label: "Refused", num: true }, { key: "would", label: "Would refuse", num: true }, { label: "Events", sr: true }];
    return table(columns, rows, "Requests per step", controls);
  };
  const causesView = () => {
    const wanted = controls.state.q.toLowerCase();
    const all = data.causes;
    const found = all.filter((one) => !wanted || `${one.name} ${didText(one.name)}`.toLowerCase().includes(wanted));
    const sorted = controls.sorted(found, (one, key) => (key === "cause" ? one.name : one.total));
    controls.count(sorted.length, all.length);
    if (!sorted.length) return controls.none(all.length, empty("No request out of order", "None in this period."));
    const rows = sorted.map((one) => row(el("span", { class: "named" }, el("strong", {}, one.name), el("small", {}, didText(one.name))), el("td", { class: "num" }, numbers.format(one.total))));
    return table([{ key: "cause", label: "Cause" }, { key: "total", label: "Requests", num: true }], rows, "Causes of refusals", controls);
  };
  const unavailable = (what) => notice("warn", `The ${what} is not there: ${data.journeyData?.failed?.message ?? "the stored requests could not be read"}.`);
  const sections = () => {
    if (tab === "funnel") return data.journeys ? funnelPanel(flow, data.journeys, { sampled: data.sampled, requests: data.requests }) : unavailable("funnel");
    if (tab === "steps") return panel("Steps", { tools: info("passed requests", "Passed counts the requests that the flow let through. A step is complete only when the upstream answered such a request with a success.") }, stepsView());
    if (tab === "causes") return panel("Why requests were out of order", { tools: info("the causes", "A request out of order is not by itself an attack. A journey that is not finished is a client that stopped, went away or took too long.") }, causesView());
    if (!data.journeys) return unavailable("list of journeys");
    const openJourney = (name) => ((openId = name), (openData = null), fetchOpen().then(render));
    return [
      panel("Recent journeys", { tools: info("the journeys", `Each line is a journey: its first and last request, the steps it reached and what the flow decided. The newest ${LISTED} that match are listed.`) }, journeysTable(flow, data.journeys, { open: openJourney, current: openId, list: controls })),
      openId && openData ? timelinePanel(flow, openData, () => ((openId = ""), (openData = null), render())) : openId ? notice("info", `The journey ${openId} has no request in this period.`) : null,
    ];
  };
  function render() {
    lead.replaceChildren(...[failed ? failure(failed, () => load(false)) : data && !data.total ? empty("No request in this period", "Choose a longer period.") : null].filter(Boolean));
    holder.replaceChildren(...[data ? sections() : failed ? null : loading("Loading")].flat(3).filter(Boolean));
  }
  function build(fresh) {
    kept.tab = tab;
    tabsBox.replaceChildren(tabBar("Live view", TABS, tab, (next) => ((tab = next), build(false), render(), tabsBox.querySelector('[aria-selected="true"]')?.focus())));
    const setup = SETUP[tab];
    if (!setup) {
      controls = null;
      barBox.replaceChildren();
      return location.hash.split("?")[0] === `#/flows/${id}/live` ? history.replaceState(null, "", `#/flows/${id}/live?tab=${tab}`) : undefined;
    }
    const own = fresh ? question : "";
    controls = listControls({ path: `flows/${id}/live`, question: own, label: setup.label, sort: setup.sort, filters: setup.filters ?? [], keep: kept, change: render });
    if (setup.desc && !/(^|&)(sort|dir)=/.test(own ?? "")) controls.state.dir = "desc";
    controls.remember();
    barBox.replaceChildren(controls.bar);
  }
  const fetchOpen = async () => {
    if (!openId || openData) return;
    try {
      const own = await ask({ last: period, rows: 200, filters: [{ field: "flow", op: "is", values: [id] }, { field: "flow_journey", op: "is", values: [openId] }] }, true);
      openData = journeysOf(own.rows, id)[0] ?? null;
    } catch (error) {
      if (error.status === 401) throw error;
      openData = null;
    }
  };
  const load = async (background) => {
    const here = { field: "flow", op: "is", values: [id] };
    const reject = { field: "flow_verdict", op: "is", values: ["reject"] };
    const by = (filters, group = "flow_step") => ask({ last: period, group, filters: [here, ...filters] }, background);
    let answers;
    // The list of journeys is one question more. When it fails the rest of the page still shows.
    const stored = ask({ last: period, rows: 1000, filters: [here, { field: "flow_journey", op: "is_not", values: [""] }] }, background).catch((error) => (error.status === 401 ? Promise.reject(error) : { failed: error }));
    try {
      answers = await Promise.all([by([{ field: "flow_verdict", op: "is", values: ["start", "pass"] }]), by([reject, { field: "decision", op: "is", values: ["block"] }]), by([reject, { field: "decision", op: "is_not", values: ["block"] }]), by([reject], "flow_cause")]);
    } catch (error) {
      if (error.status === 401) throw error;
      // A refresh that fails leaves the last numbers on the page.
      if (background) return;
      counts = null;
      data = null;
      failed = error;
      draw();
      return render();
    }
    failed = null;
    const [pass, refused, would, causes] = answers;
    const journeyData = await stored;
    counts = new Map();
    const add = (group, key) => (group.groups ?? []).filter((one) => one.name).forEach((one) => (counts.set(one.name, { pass: 0, refused: 0, would: 0, ...counts.get(one.name) }), (counts.get(one.name)[key] = one.total)));
    add(pass, "pass");
    add(refused, "refused");
    add(would, "would");
    draw();
    data = {
      total: pass.total + refused.total + would.total,
      causes: (causes.groups ?? []).filter((one) => one.name),
      journeyData,
      journeys: journeyData?.failed ? null : journeysOf(journeyData?.rows, id),
      sampled: !journeyData?.failed && (journeyData?.rows?.length ?? 0) < (journeyData?.stored ?? 0),
      requests: journeyData?.rows?.length ?? 0,
    };
    await fetchOpen();
    render();
  };
  const tools = el("div", {});
  const periods = () => tools.replaceChildren(segments("Period", PERIODS, period, (next) => ((period = next), (openData = null), periods(), load(false))));
  periods();
  draw();
  build(true);
  render();
  await load(false);
  every(() => {
    // Not while somebody reads or moves the diagram.
    if (!resting()) return;
    return load(true).catch(() => {});
  }, 10, holder);
  const legend = el("p", { class: "flow-legend", "aria-hidden": "true" }, "On each step: ", el("span", { "data-count": "pass" }, "passed"), el("span", { "data-count": "refused" }, "refused"), el("span", { "data-count": "would" }, "would refuse, in shadow mode"));
  const enforced = flow.mode === "enforce";
  return [
    back,
    head(`Flow ${id}, live`, null, state(enforced ? "good" : "shadow", enforced ? "Enforced" : "Shadow"), tag(`Version ${active.sequence}`), tools, iconButton("download", kitLabel(id), () => saveKitCase(flow, model, active.sequence)), may("propose") && linkIcon("edit", `Edit flow ${id}`, `#/flows/${id}`)),
    legend,
    canvas.node,
    lead,
    tabsBox,
    barBox,
    holder,
  ];
}
