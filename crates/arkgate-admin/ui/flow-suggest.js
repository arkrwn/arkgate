// The page "Suggest from traffic": it asks the admin server which routes the
// same clients called one after the other, draws the proposal with the canvas
// of the editor and hands it to the editor as a draft in shadow mode. The
// answer holds no client address, and this page keeps nothing.
import { api, el, go, may } from "/app.js";
import { empty, failure, head, info, listControls, loading, mono, numbers, panel, plural, row, segments, table, tabBar, tag } from "/parts.js";
import { flowCanvas } from "/flow-canvas.js";
import { handoff, positions, readPasted } from "/flow-model.js";

const PERIODS = [[60, "Last hour"], [360, "Last 6 hours"], [1440, "Last 24 hours"]];
const TABS = [{ key: "hops", label: "Hops" }, { key: "routes", label: "Routes seen" }];
// The least number of clients that a hop or a route has to have.
const CLIENTS = { label: "Clients", key: "clients", options: [["", "Any clients"], ["2", "2 or more"], ["5", "5 or more"], ["10", "10 or more"]] };
const SETUP = { hops: { label: "hops", sort: "from" }, routes: { label: "routes", sort: "route" } };
let minutes = 1440;

export async function suggest(question) {
  const back = el("a", { href: "#/flows" }, "All flows");
  if (!may("propose")) return [back, head("Suggest from traffic"), empty("Not allowed", "Your account needs the editor role.")];
  const asked = new URLSearchParams(question ?? "");
  let tab = TABS.some((one) => one.key === asked.get("tab")) ? asked.get("tab") : "hops";
  const kept = { tab };
  let answer = null;
  let controls = null;
  const summary = el("div", { class: "view" });
  const tabsBox = el("div", {});
  const barBox = el("div", {});
  const holder = el("div", { class: "view" });
  const body = el("div", { class: "view" });

  function build(fresh) {
    kept.tab = tab;
    tabsBox.replaceChildren(tabBar("Suggestion", TABS, tab, (next) => ((tab = next), build(false), render(), tabsBox.querySelector('[aria-selected="true"]')?.focus())));
    controls = listControls({ path: "flows/suggest", question: fresh ? question : "", label: SETUP[tab].label, sort: SETUP[tab].sort, filters: [CLIENTS], keep: kept, change: render });
    controls.remember();
    barBox.replaceChildren(controls.bar);
  }
  /** The rows of the open tab: searched, filtered by the clients and sorted. */
  function render() {
    if (!answer) return;
    const wanted = controls.state.q.toLowerCase();
    const least = Number(controls.state.clients) || 0;
    const enough = (one) => (one.clients ?? 0) >= least;
    if (tab === "hops") {
      const all = answer.hops ?? [];
      const found = all.filter((one) => enough(one) && (!wanted || `${one.from} ${one.to}`.toLowerCase().includes(wanted)));
      const sorted = controls.sorted(found, (one, key) => (key === "from" ? one.from : key === "to" ? one.to : key === "clients" ? one.clients : key === "requests" ? one.requests : (one.median_gap_s ?? -1)));
      controls.count(sorted.length, all.length);
      const rows = sorted.map((one) => row(mono(one.from), mono(one.to), el("td", { class: "num", "data-label": "Clients" }, numbers.format(one.clients)), el("td", { class: "num", "data-label": "Requests" }, numbers.format(one.requests)), el("td", { class: "num", "data-label": "Median gap" }, one.median_gap_s === undefined || one.median_gap_s === null ? "-" : `${numbers.format(one.median_gap_s)} s`)));
      const columns = [{ key: "from", label: "From" }, { key: "to", label: "To" }, { key: "clients", label: "Clients", num: true }, { key: "requests", label: "Requests", num: true }, { key: "gap", label: "Median gap", num: true }];
      return holder.replaceChildren(sorted.length ? table(columns, rows, "Hops between routes", controls) : controls.none(all.length, empty("No hop", "No client called two routes one after the other.")));
    }
    const all = answer.routes ?? [];
    const found = all.filter((one) => enough(one) && (!wanted || one.id.toLowerCase().includes(wanted)));
    const sorted = controls.sorted(found, (one, key) => (key === "route" ? one.id : key === "requests" ? one.requests : one.clients));
    controls.count(sorted.length, all.length);
    const rows = sorted.map((one) => row(mono(one.id), el("td", { class: "num", "data-label": "Requests" }, numbers.format(one.requests)), el("td", { class: "num", "data-label": "Clients" }, numbers.format(one.clients))));
    holder.replaceChildren(sorted.length ? table([{ key: "route", label: "Route" }, { key: "requests", label: "Requests", num: true }, { key: "clients", label: "Clients", num: true }], rows, "Routes seen in the period", controls) : controls.none(all.length, empty("No route", "No request in this period.")));
  }

  const load = async () => {
    body.replaceChildren(loading("Reading the stored requests"));
    summary.replaceChildren();
    answer = null;
    tabsBox.hidden = barBox.hidden = true;
    holder.replaceChildren();
    try {
      answer = await api("POST", "flows/suggest", { last: minutes });
    } catch (error) {
      if (error.status === 401) throw error;
      const text = error.status === 404 ? "This server does not offer suggestions." : error.status === 429 ? "Too many questions this minute. Try again in a moment." : error.message;
      return body.replaceChildren(failure(new Error(text), load));
    }
    body.replaceChildren(...proposal(answer));
    summary.replaceChildren(
      el("div", { class: "row", "data-suggest": "counts" }, tag(plural(answer.events ?? 0, "request")), tag(plural(answer.clients ?? 0, "client")), tag(plural((answer.routes ?? []).length, "route"))),
    );
    tabsBox.hidden = barBox.hidden = false;
    render();
  };
  const tools = el("div", {});
  const periods = () => tools.replaceChildren(segments("Period", PERIODS, minutes, (next) => ((minutes = next), periods(), load())));
  periods();
  build(true);
  await load();
  return [back, head("Suggest from traffic", null, info("suggestions", "It reads the stored requests and finds the routes that the same clients called one after the other. The proposal is a flow in shadow mode."), tools), summary, body, tabsBox, barBox, holder];
}

/** The proposal as a drawing and its text, with the one way to go on. */
function proposal(answer) {
  const found = readPasted(answer.proposal ?? "");
  if (!(answer.hops ?? []).length || !found.flow) return [empty("No journey found", "Choose a longer period.")];
  const flow = found.flow;
  let serial = 0;
  for (const step of flow.steps) step.key = `s${(serial += 1)}`;
  const places = positions(flow);
  const canvas = flowCanvas({ label: "The routes that clients called in order", on: {} });
  canvas.draw({ flow, places, selection: null, describe: () => null, blank: "No hop is shared by enough clients." });
  const use = el(
    "button",
    {
      type: "button",
      class: "main",
      id: "suggest-open",
      onclick: () => {
        const read = readPasted(answer.proposal);
        if (!read.flow) return;
        handoff.flow = read.flow;
        go("flows/new?paste=1");
      },
    },
    "Open draft",
  );
  return [
    panel(
      "Proposal",
      { tools: [tag(plural(flow.steps.length, "step")), info("the proposal", "It is in shadow mode. Check which steps run once.")] },
      el("div", { class: "flow-suggest-graph" }, canvas.node),
      el("textarea", { class: "flow-suggest-text", readonly: true, rows: 12, spellcheck: "false", "aria-label": "The text of the proposed flow" }, answer.proposal),
      el("div", { class: "row" }, use),
    ),
  ];
}
