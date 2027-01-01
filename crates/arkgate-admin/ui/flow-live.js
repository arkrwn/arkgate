// The numbers of the live view of a flow that come from the stored requests
// of single journeys: the funnel, the list of recent journeys and the
// timeline of one journey. The page asks for the requests. Everything here
// only counts what it is given, so a number is a real count of those
// requests and never an estimate.
import { el } from "/app.js";
import { empty, iconButton, info, mono, numbers, panel, plural, row, state, table, tag, when } from "/parts.js";
import { didText } from "/flow-model.js";

const PASSES = new Set(["start", "pass"]);
/** The most journeys that the list shows. */
export const LISTED = 40;

/** The requests of a flow that belong to a journey, grouped by journey, newest journey first. */
export function journeysOf(rows, id) {
  const found = new Map();
  for (const one of rows ?? []) {
    const flow = one?.flow;
    if (!flow || flow.id !== id || !flow.journey) continue;
    const time = Number(one.timestamp) || 0;
    let own = found.get(flow.journey);
    if (!own) found.set(flow.journey, (own = { id: flow.journey, first: time, last: time, events: [] }));
    own.first = Math.min(own.first, time);
    own.last = Math.max(own.last, time);
    own.events.push({ time, step: flow.step ?? "", verdict: flow.verdict ?? "", cause: flow.cause ?? "", completed: Boolean(flow.completed), status: one.status, decision: one.decision, mode: flow.mode });
  }
  for (const own of found.values()) own.events.sort((a, b) => a.time - b.time);
  return [...found.values()].sort((a, b) => b.last - a.last || a.id.localeCompare(b.id));
}

/**
 * Per step of the flow: the journeys that reached it, the journeys that
 * passed it, the refused requests, and the share of the journeys that passed
 * it and then reached a step that requires it. A step that no step requires
 * has no next step, so it has no share.
 */
export function funnel(flow, journeys) {
  return flow.steps.map((step) => {
    const next = new Set(flow.steps.filter((other) => (other.after ?? []).some((line) => line.includes(step.id))).map((other) => other.id));
    let reached = 0;
    let passed = 0;
    let refused = 0;
    let went = 0;
    for (const journey of journeys) {
      const mine = journey.events.filter((one) => one.step === step.id);
      if (!mine.length) continue;
      reached += 1;
      refused += mine.filter((one) => one.verdict === "reject").length;
      if (mine.some((one) => PASSES.has(one.verdict))) {
        passed += 1;
        if (journey.events.some((one) => next.has(one.step) && PASSES.has(one.verdict))) went += 1;
      }
    }
    return { id: step.id, reached, passed, refused, went, next: next.size };
  });
}

const percent = (part, whole) => (whole ? `${Math.round((part * 100) / whole)}%` : "-");

/** The funnel as bars and numbers. `sampled` says that the requests are the newest of more. */
export function funnelPanel(flow, journeys, { sampled, requests }) {
  const steps = funnel(flow, journeys);
  const widest = Math.max(1, ...steps.map((one) => one.reached));
  const about = info("the funnel", `Counted from the newest ${numbers.format(requests)} requests that belong to a journey${sampled ? ", out of more that are stored" : ""}. A request that came without a ticket has no journey and is counted in the causes.`);
  if (!journeys.length) return panel("Funnel", { tools: about }, empty("No journey in this period", "A journey starts at the first step. Choose a longer period."));
  const rows = steps.map((one) => {
    const bar = el("span", { class: "flow-bar-fill", "data-funnel": one.id });
    bar.style.width = `${Math.max(2, Math.round((one.reached * 100) / widest))}%`;
    return row(
      el("span", { class: "named" }, el("strong", {}, one.id), el("span", { class: "flow-bar-track", "aria-hidden": "true" }, bar)),
      el("td", { class: "num", "data-label": "Reached" }, numbers.format(one.reached)),
      el("td", { class: "num", "data-label": "Passed" }, numbers.format(one.passed)),
      el("td", { class: "num", "data-label": "Refused" }, numbers.format(one.refused)),
      el("td", { class: "num", "data-label": "Went on" }, one.next ? el("span", { title: `${numbers.format(one.went)} of ${numbers.format(one.passed)} journeys that passed ${one.id} reached the next step` }, percent(one.went, one.passed)) : el("span", { class: "soft", title: "No step comes after this one" }, "last")),
    );
  });
  return panel("Funnel", { tools: about }, table(["Step", "#Reached", "#Passed", "#Refused", "#Went on"], rows, "Journeys per step"));
}

/** The steps that a journey reached, in the order of the flow. A complete one is green. */
function reachedSteps(flow, journey) {
  const done = new Set(journey.events.filter((one) => PASSES.has(one.verdict) && one.completed).map((one) => one.step));
  const seen = new Set(journey.events.map((one) => one.step));
  return el(
    "span",
    { class: "flow-reached" },
    flow.steps.filter((step) => seen.has(step.id)).map((step) => (done.has(step.id) ? withTitle(state("good", step.id), `${step.id}: complete`) : withTitle(tag(step.id), `${step.id}: reached, not complete`))),
  );
}
const withTitle = (node, text) => (node.setAttribute("title", text), node);

function verdictsOf(journey) {
  const count = (test) => journey.events.filter(test).length;
  const parts = [
    [count((one) => PASSES.has(one.verdict)), "passed", "good"],
    [count((one) => one.verdict === "reject" && one.decision === "block"), "refused", "bad"],
    [count((one) => one.verdict === "reject" && one.decision !== "block"), "would be refused", "shadow"],
  ].filter(([n]) => n);
  return el("span", { class: "flow-verdicts" }, parts.length ? parts.map(([n, text, kind]) => state(kind, `${numbers.format(n)} ${text}`)) : el("span", { class: "soft" }, "No verdict"));
}

/** The filter of the list of journeys. */
export const JOURNEY_FILTERS = [{ key: "verdict", label: "Verdict", options: [["", "All verdicts"], ["pass", "Passed"], ["refused", "Refused"], ["would", "Would be refused"]] }];
const KINDS = {
  pass: (one) => PASSES.has(one.verdict),
  refused: (one) => one.verdict === "reject" && one.decision === "block",
  would: (one) => one.verdict === "reject" && one.decision !== "block",
};

/** The table of recent journeys, by the search, the filter and the sort of `list`. `open` is called with the id of one. */
export function journeysTable(flow, journeys, { open, current, list }) {
  const wanted = list.state.q.toLowerCase();
  const kind = KINDS[list.state.verdict];
  const found = journeys.filter((one) => (!wanted || `${one.id} ${one.events.map((each) => each.step).join(" ")}`.toLowerCase().includes(wanted)) && (!kind || one.events.some(kind)));
  const sorted = list.sorted(found, (one, key) => (key === "journey" ? one.id : key === "first" ? one.first : one.last));
  list.count(sorted.length, journeys.length);
  if (!sorted.length) return list.none(journeys.length, empty("No journey in this period", "Choose a longer period."));
  const rows = sorted.slice(0, LISTED).map((one) => {
    const button = iconButton("events", `Open the timeline of journey ${one.id}`, () => open(one.id));
    button.id = `journey-${one.id}`;
    button.setAttribute("aria-pressed", String(current === one.id));
    return row(
      el("td", { "data-label": "Journey" }, mono(one.id)),
      el("td", { "data-label": "First request" }, when(one.first)),
      el("td", { "data-label": "Last request" }, when(one.last)),
      el("td", { "data-label": "Steps reached" }, reachedSteps(flow, one)),
      el("td", { "data-label": "Verdicts" }, verdictsOf(one)),
      el("td", { class: "actions" }, button),
    );
  });
  const columns = [{ key: "journey", label: "Journey" }, { key: "first", label: "First request" }, { key: "last", label: "Last request" }, "Steps reached", "Verdicts", { label: "Actions", sr: true }];
  return table(columns, rows, "Recent journeys", list);
}

/** The timeline of one journey: each request in time, with what the flow decided and why. */
export function timelinePanel(flow, journey, close) {
  const first = journey.events[0]?.time ?? 0;
  const items = journey.events.map((one) => {
    const refused = one.verdict === "reject";
    const mark = refused ? (one.decision === "block" ? state("bad", "Refused") : state("shadow", "Would refuse")) : one.completed ? state("good", "Complete") : state("warn", "Passed, not complete");
    const after = one.time - first;
    return el(
      "li",
      { class: "flow-moment", "data-verdict": one.verdict },
      el("span", { class: "flow-moment-time" }, when(one.time), el("small", { class: "soft" }, after ? `+${numbers.format(after)} s` : "first")),
      el("strong", { class: "mono" }, one.step || "no step"),
      mark,
      el("span", { class: "soft" }, refused ? didText(one.cause) : `The upstream answered ${one.status ?? "?"}.${one.verdict === "start" ? " A journey started." : ""}`),
    );
  });
  const closer = iconButton("close", `Close the timeline of journey ${journey.id}`, close);
  closer.id = "journey-close";
  return panel(`Journey ${journey.id}`, { tools: [tag(plural(journey.events.length, "request")), closer] }, el("ol", { class: "flow-moments" }, items));
}
