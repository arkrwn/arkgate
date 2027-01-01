// The Audit log page: filters that the server applies, kept in the address,
// and an export of what the filters show as CSV or JSON lines.
import { api, el } from "/app.js";
import { debounce, empty, failure, head, info, listControls, mono, overflow, plural, row, table, when } from "/parts.js";
import { ACTIONS } from "/views.js";

const RANGES = [["", "Any time"], ["3600", "Last hour"], ["86400", "Last day"], ["604800", "Last 7 days"], ["2592000", "Last 30 days"]];
const LIMITS = [["", "Latest 200"], ["1000", "Latest 1,000"], ["10000", "Latest 10,000"]];
const label = (name) => ACTIONS[name] ?? name;

/** The query of the server for the filters of the list. */
function ask(state, format) {
  const query = new URLSearchParams();
  if (state.q) query.set("q", state.q);
  if (state.who) query.set("actor", state.who);
  if (state.action) query.set("action", state.action);
  if (state.range) query.set("from", String(Math.floor(Date.now() / 1000) - Number(state.range)));
  query.set("limit", state.limit || "200");
  if (format) query.set("format", format);
  return query.toString();
}

/** Starts the download of the same filters in another form. The server names the file. */
function download(state, format) {
  const link = el("a", { href: `/api/v1/audit?${ask(state, format)}`, download: "" });
  document.body.append(link);
  link.click();
  link.remove();
}

export async function audit(_, question) {
  const first = await api("GET", "audit?limit=200");
  const whom = [...new Set(first.entries.map((e) => e.who))].sort().slice(0, 100);
  let entries = first.entries;
  let truncated = first.truncated;
  let wait = 0;
  const holder = el("div");
  const subject = (e) => {
    const linked = ["propose", "approve", "reject", "withdraw", "publish-failed"].includes(e.action);
    const named = /^(account|webhook|member|group|destination|alert)-/.test(e.action) && e.target;
    if (named) return el("span", {}, mono(e.target), e.detail ? `, ${e.detail}` : "");
    return el("span", {}, linked ? el("a", { href: `#/changes/${e.target}` }, `Change ${e.target}`) : null, linked && e.detail ? ", " : "", e.detail ?? "");
  };
  const actions = Object.entries(ACTIONS).map(([key, text]) => [key, text]).sort((a, b) => a[1].localeCompare(b[1]));
  const list = listControls({
    path: "audit", question, label: "the audit log", sort: "time", placeholder: "Search the audit log",
    filters: [
      { key: "action", label: "Action", options: [["", "Any action"], ...actions] },
      { key: "who", label: "Who", options: [["", "Anyone"], ...whom.map((name) => [name, name])] },
      { key: "range", label: "When", options: RANGES },
      { key: "limit", label: "How many", options: LIMITS },
    ],
    change: () => load(),
  });
  if (!new URLSearchParams(question ?? "").has("dir") && !new URLSearchParams(question ?? "").has("sort")) list.state.dir = "desc";
  const exporter = overflow("Export what is shown", [
    { label: "CSV", icon: "download", run: () => download(list.state, "csv") },
    { label: "JSON lines", icon: "download", run: () => download(list.state, "ndjson") },
  ], "download");
  const draw = () => {
    list.count(entries.length, entries.length);
    holder.replaceChildren(
      ...[entries.length
        ? table(
            [{ key: "time", label: "Time" }, { key: "who", label: "Who" }, { key: "action", label: "Action" }, "Subject", "From"],
            list.sorted(entries, (e, key) => ({ time: e.time, who: e.who, action: label(e.action) })[key]).map((e) => row(when(e.time), e.who, label(e.action), subject(e), mono(e.peer ?? "host"))),
            "Audit log",
            list,
          )
        : list.none(list.active() ? 1 : 0, empty("Nothing was logged yet", "Every sign-in and every change is recorded here.")),
      truncated ? el("p", { class: "soft" }, "The search stopped before the start of the log. Narrow the time or the words to see more.") : null].filter(Boolean),
    );
  };
  const load = debounce(async () => {
    const mine = ++wait;
    try {
      const answer = await api("GET", `audit?${ask(list.state)}`);
      if (mine !== wait) return;
      entries = answer.entries;
      truncated = answer.truncated;
      draw();
    } catch (error) {
      if (error.status !== 401 && mine === wait) holder.replaceChildren(failure(error, load.now));
    }
  }, 150);
  // The first draw uses the filters of the address, when there are any.
  if (list.active() || list.state.limit) load.now();
  else draw();
  const line = first.entries.length ? [`${plural(first.entries.length, "recorded action")} by ${plural(new Set(first.entries.map((e) => e.who)).size, "account")}, the latest `, when(Math.max(...first.entries.map((e) => e.time))), "."] : "Nothing was logged yet.";
  const tools = [exporter, info("the audit log", "Filters are applied by the server, so a search covers the whole log. Export gives what the filters show as CSV or JSON lines. The full log is the file audit.jsonl in the state directory. To send it on as it happens, see Integrations.")];
  return [head("Audit log", line, ...tools), list.bar, holder];
}
