// Overview, policy, changes and the audit log. Each returns the nodes of a page.
import { DRAFT_KEY, account, action, api, look, clearDraft, el, every, forgetDraft, go, may, me, problem, resting, say, waiting } from "/app.js";
import { spark } from "/charts.js";
import { CHOICES, chosen, choice, empty, facts, head, mono, numbers, panel, plural, row, state, table, when } from "/parts.js";
import { blocks, handedOver, openBuilder, place } from "/builder.js";
import { ask, filterText, keptForAlert } from "/query.js";
import { activity, decisionSeries, eventTable, figures, openEvents } from "/traffic.js";

export { reference } from "/api.js";
export { events, statistics } from "/traffic.js";

// Overview: is the fleet healthy, does a change wait, what gets blocked.

export async function overview() {
  const view = el("div", { class: "view" });
  const load = (background) => Promise.all([api("GET", "overview", undefined, background), ask({ last: 3600 }, background), ask({ last: 86400, filters: [{ field: "decision", op: "is_not", values: ["allow"] }], rows: 6 }, background)]);
  const draw = ([data, hour, { rows }]) => {
    waiting(data.waiting.length);
    view.replaceChildren(...overviewParts(data, hour, rows));
  };
  draw(await load(false));
  every(async () => {
    // Do not pull the page away from somebody who is reading it.
    if (!resting() || view.querySelector("details[open], tr.more")) return;
    try {
      draw(await load(true));
    } catch (error) {
      if (error.status !== 401 && !view.querySelector(".error")) view.prepend(problem(error));
    }
  });
  return view;
}

function fleetSentence(replicas, active) {
  if (!replicas.length) return "No proxy is listed in the admin process file, so this page cannot show their status.";
  const down = replicas.filter((r) => !r.up);
  const behind = replicas.filter((r) => r.up && r.sequence !== active);
  if (down.length) return `${down.map((r) => r.name).join(", ")} ${down.length === 1 ? "does" : "do"} not answer on the metrics address.`;
  if (behind.length) return `${behind.map((r) => r.name).join(", ")} ${behind.length === 1 ? "has" : "have"} not loaded version ${active} yet.`;
  return replicas.length === 1 ? `The proxy runs version ${active}.` : `${replicas.length === 2 ? "Both" : `All ${replicas.length}`} proxies run version ${active}.`;
}

function replicaState(replica, active) {
  if (!replica.up) return state("bad", replica.seen ? "No answer" : "Never answered");
  if (replica.reload_failing) return state("bad", "Refused the new policy");
  if (replica.sequence !== active) return state("warn", replica.sequence ? "Behind" : "Not managed");
  if (replica.recovered) return state("warn", "Started from its cache");
  return state("good", "Up to date");
}

function overviewParts(data, hour, acted) {
  const active = data.active.sequence;
  const parts = [head(fleetSentence(data.replicas, active), [`Version ${active}, "${data.active.summary}", active since `, when(data.active.published), "."])];
  if (data.waiting.length) {
    const links = data.waiting.map((p) => el("a", { href: `#/changes/${p.id}` }, el("strong", {}, p.summary), el("span", { class: "soft" }, `by ${p.author}, `, when(p.created))));
    parts.push(panel(`${plural(data.waiting.length, "change")} waiting for approval`, {}, el("div", { class: "waiting" }, links)));
  }
  parts.push(figures(hour, "overview"));
  parts.push(panel("Requests in the last hour", { tools: el("a", { href: "#/statistics" }, "Open analytics") }, data.replicas.some((r) => r.seen) ? activity(hour, decisionSeries(hour)) : empty("No proxy has answered yet.", "Check the proxy lines in the admin process file, and the metrics address of each proxy.")));
  parts.push(
    panel(
      "Latest requests that a rule acted on",
      { tools: acted.length ? el("button", { type: "button", class: "plain", onclick: () => openEvents() }, "Show all events") : null },
      acted.length ? eventTable(acted, new Set()) : empty("Nothing was blocked yet.", "Requests that a rule blocks, or would block in shadow mode, appear here within a few seconds."),
    ),
  );
  if (data.replicas.length) {
    const rows = data.replicas.map((r) => row(r.name, replicaState(r, active), r.sequence ? `Version ${r.sequence}` : "Unknown", r.seen ? when(r.seen) : "Never"));
    parts.push(panel("Proxies", {}, table(["Proxy", "State", "Policy", "Last answer"], rows, "Proxies")));
  }
  return parts;
}

// Policy: what runs now, older versions, and the editor.

// Kept outside the page and in sessionStorage, so reload or another page does not lose it.
let draft = null;
function saveDraft() {
  try {
    if (draft?.changed) sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ ...draft, author: me() }));
    else forgetDraft();
  } catch {
    // Ignore storage errors when sessionStorage is unavailable or full.
  }
}
function loadDraft() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(DRAFT_KEY) ?? "null");
    if (saved?.changed && saved.author === me()) return saved;
  } catch {
    clearDraft();
  }
  return null;
}
export function resetDraft() {
  draft = null;
}
function currentDraft() {
  if (!draft) draft = loadDraft();
  if (draft && draft.author !== me()) {
    draft = null;
    clearDraft();
  }
  return draft;
}
window.addEventListener("beforeunload", (event) => {
  if (currentDraft()?.changed) event.preventDefault();
});

export async function policy(parts) {
  if (parts[0] === "edit") return editor();
  if (parts[0] === "version") return version(Number(parts[1]));
  const [{ version: active, model }, { versions }, day] = await Promise.all([api("GET", "policy"), api("GET", "versions"), ask({ last: 86400, group: "cause", filters: [{ field: "decision", op: "is_not", values: ["allow"] }] })]);
  const edit = may("propose") && el("a", { class: "button main", href: "#/policy/edit" }, currentDraft()?.changed ? "Continue your draft" : "Change the policy");
  const rows = versions.map((v) => row(String(v.sequence), el("a", { href: `#/policy/version/${v.sequence}` }, v.summary), v.author, v.approver ?? "Not needed", when(v.published)));
  return [
    head(`Version ${active.sequence} is active`, [`"${active.summary}", by ${active.author}${active.approver ? `, approved by ${active.approver}` : ""}, `, when(active.published), "."], ...(edit ? [edit] : [])),
    ...(model ? [routes(model), rules(model, day)] : []),
    model ? null : problem(new Error("The active policy no longer compiles here. Check the files that it refers to.")),
    upstreamList(active),
    panel("Policy text", {}, code(active.text)),
    panel("Versions", { note: "Open a version to see what it changed, or to propose it again." }, table(["Version", "Change", "Author", "Approved by", "Active since"], rows, "Versions")),
  ].filter(Boolean);
}

/** A condition in one line, for people. */
function condition(c) {
  const [[kind, value]] = Object.entries(c ?? {});
  if (kind === "all") return value.map(condition).join(" and ");
  if (kind === "any") return value.map(condition).join(" or ");
  if (kind === "not") return `not (${condition(value)})`;
  const plain = (v) => (Array.isArray(v) ? v.map(plain).join(", ") : v && typeof v === "object" ? Object.entries(v).map(([name, inner]) => `${name} ${plain(inner)}`).join(" ") : String(v));
  return `${kind} ${plain(value)}`;
}

function rules(model, day) {
  const length = (day.last - day.first) / day.step + 1;
  const course = (reason, route) => {
    const values = new Array(length).fill(0);
    for (const g of day.groups) {
      const [where, why] = (g.name ?? "").split("\n");
      if (why === reason && (!route || where === route)) g.values.forEach((value, at) => (values[at] += value));
    }
    return values;
  };
  const kinds = { block: ["bad", "Block"], respond: ["warn", "Answer"], divert: ["decoy", "Decoy"] };
  const one = (rule, route, text) => {
    const values = course(rule.action.reason, route);
    const total = values.reduce((sum, value) => sum + value, 0);
    return row(
      el("span", { class: "named" }, el("strong", {}, rule.id), el("small", {}, route ?? "All routes")),
      el("span", { class: "mono clamp" }, text),
      rule.mode === "shadow" ? state("shadow", "Shadow") : state(...(kinds[rule.action.kind] ?? ["", rule.action.kind])),
      mono(rule.action.reason),
      el("span", { class: "course block" }, spark(values), el("button", { type: "button", class: "plain", "aria-label": `Events with the reason ${rule.action.reason}`, onclick: () => openEvents("reason", rule.action.reason) }, numbers.format(total))),
    );
  };
  const rows = [
    ...(model.rules ?? []).map((rule) => one(rule, null, condition(rule.when))),
    ...model.routes.flatMap((r) => [
      ...(r["rate-limits"] ?? []).map((limit) => one(limit, r.id, `more than ${limit.limit} per ${limit.per}`)),
      ...(r.rules ?? []).map((rule) => one(rule, r.id, condition(rule.when))),
    ]),
  ];
  if (!rows.length) return null;
  return panel("Rules and rate limits", { note: "With the number of requests that each one acted on in the last 24 hours. Rules with the same reason share a number." }, table(["Rule", "Acts on", "Action", "Reason", "Last 24 hours"], rows, "Rules"));
}

function routes(model) {
  const rows = model.routes.map((r) => {
    const match = r.match ?? {};
    const where = [match.methods?.join(" "), match.host, match.path ?? (match["path-prefix"] && `${match["path-prefix"]}*`)].filter(Boolean).join(" ");
    const shadow = (r.rules ?? []).filter((x) => x.mode === "shadow").length;
    const enforced = (r.rules ?? []).length - shadow;
    const crs = r["crs-off"] ? null : (r.crs ?? model["crs-default"]);
    const rules = [enforced && `${enforced} enforced`, shadow && `${shadow} in shadow`].filter(Boolean).join(", ");
    const limits = (r["rate-limits"] ?? []).map((l) => `${l.limit} per ${l.per}${l.mode === "shadow" ? " (shadow)" : ""}`).join(", ");
    return row(r.id, mono(where || "everything"), r.upstream, crs ? (crs.mode === "shadow" ? state("shadow", "Shadow") : state("good", "Enforced")) : state("", "Off"), rules || "None", limits || "None", r["on-engine-error"] === "fail-open" ? "Let through" : "Block");
  });
  const shared = model.rules?.length ?? 0;
  const exceptions = model.exceptions?.length ?? 0;
  return panel(
    "Routes",
    { note: `${plural(shared, "rule")} for all routes, ${plural(exceptions, "exception")} and ${plural(model.tests?.length ?? 0, "test")}.` },
    table(["Route", "Matches", "Upstream", "CRS", "Own rules", "Rate limits", "If inspection fails"], rows, "Routes"),
  );
}

/** The upstreams that a version sends to the proxies, as a panel. */
function upstreamList(holder) {
  const list = upstreamsOf(holder);
  if (!list.length) return null;
  const rows = list.map((one) => row(mono(upstreamName(one)), mono(one.address)));
  return panel("Upstreams of the proxies", { note: "These addresses come with this version and go before the file of a proxy. A proxy uses them only inside the networks that its own file allows." }, table(["Upstream", "Address"], rows, "Upstreams of the proxies"));
}

/** Why an upstream cannot be proposed, as far as the page can tell. */
function refuseUpstream(name, address) {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) return "A name has 1 to 64 letters, digits, underscores or hyphens.";
  const found = /^(?:\[([0-9A-Fa-f:.]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})$/.exec(address);
  const port = Number(found?.[3]);
  if (!found || port < 1 || port > 65535) return "An address is an IP address and a port, such as 10.0.0.5:8080 or [fd00::5]:8080. Names are not looked up.";
  if (found[2] && found[2].split(".").some((part) => Number(part) > 255)) return "This is not an IP address.";
  return null;
}

/**
 * The upstreams of a draft, to write. Without a network in the file of the
 * admin role nothing can be written, and the panel says how to open it.
 */
function upstreamForm(active, networks, changed) {
  const title = "Upstreams of the proxies";
  if (!networks.length) {
    if (!upstreamsOf(active).length && !draft.settings) return null;
    return panel(title, {}, el("p", { class: "soft" }, "This admin role allows no network for upstreams, so they come from the file of each proxy. A line such as upstream-network \"10.0.0.0/8\" in the file of the admin role opens this."));
  }
  const body = el("div");
  const result = el("div", { role: "alert" });
  const name = el("input", { id: "upstream-name", maxlength: 64, autocomplete: "off", spellcheck: "false", placeholder: "app" });
  const address = el("input", { id: "upstream-address", maxlength: 64, autocomplete: "off", spellcheck: "false", placeholder: "10.0.0.5:8080" });
  const trap = el("input", { id: "upstream-honeypot", type: "checkbox" });
  const list = () => upstreamsOf(draft.settings ? draft : active);
  const same = (one, other) => one.name === other.name && Boolean(one.honeypot) === Boolean(other.honeypot);
  const write = (next) => {
    // A list like the active one is no change, and the draft keeps quiet about it.
    if (sameUpstreams({ settings: { upstreams: next } }, active)) delete draft.settings;
    else draft.settings = { upstreams: next };
    draft.changed = true;
    saveDraft();
    show();
    changed();
  };
  const show = () => {
    const rows = list().map((one) =>
      row(
        mono(upstreamName(one)),
        mono(one.address),
        el(
          "div",
          { class: "row tight" },
          el("button", { type: "button", "aria-label": `Edit ${upstreamName(one)}`, onclick: () => ((name.value = one.name), (address.value = one.address), (trap.checked = Boolean(one.honeypot)), address.focus()) }, "Edit"),
          el("button", { type: "button", "aria-label": `Remove ${upstreamName(one)}`, onclick: () => write(list().filter((other) => !same(one, other))) }, "Remove"),
        ),
      ),
    );
    body.replaceChildren(rows.length ? table(["Upstream", "Address", ""], rows, title) : el("p", { class: "soft" }, "No upstream comes with the policy. The file of each proxy decides."));
  };
  const form = el(
    "form",
    {
      class: "row",
      onsubmit: (event) => {
        event.preventDefault();
        const one = { name: name.value.trim(), address: address.value.trim(), honeypot: trap.checked };
        const reason = refuseUpstream(one.name, one.address);
        result.replaceChildren(...(reason ? [problem(new Error(reason))] : []));
        if (reason) return;
        write([...list().filter((other) => !same(one, other)), one]);
        form.reset();
      },
    },
    el("div", { class: "field" }, el("label", { for: "upstream-name" }, "Name"), name),
    el("div", { class: "field" }, el("label", { for: "upstream-address" }, "IP address and port"), address),
    el("div", { class: "checks one" }, el("label", { for: "upstream-honeypot" }, trap, el("span", {}, "Honeypot", el("small", {}, "For a divert action")))),
    el("button", {}, "Set upstream"),
  );
  show();
  return panel(title, { note: `An upstream here goes before the one with the same name in the file of a proxy, once the change is approved. Allowed networks: ${networks.join(", ")}. A proxy also checks the networks of its own file.` }, body, el("div", { class: "builder" }, form), result);
}

/** The upstreams of the proxies that a version or a proposal carries. */
const upstreamsOf = (holder) => holder?.settings?.upstreams ?? [];
const sameUpstreams = (a, b) => JSON.stringify(upstreamsOf(a)) === JSON.stringify(upstreamsOf(b));
const upstreamName = (one) => (one.honeypot ? `${one.name} (honeypot)` : one.name);

/**
 * What changes in the upstreams between two holders, as a panel. Nothing
 * when neither has upstreams, so that an installation without them sees no
 * difference.
 */
function upstreamChanges(title, before, after, warning) {
  const [old, next] = [upstreamsOf(before), upstreamsOf(after)];
  if (!old.length && !next.length) return null;
  const key = (one) => `${one.honeypot ? "h" : "a"}:${one.name}`;
  const was = new Map(old.map((one) => [key(one), one]));
  const rows = [];
  for (const one of next) {
    const found = was.get(key(one));
    was.delete(key(one));
    if (!found) rows.push(row(mono(upstreamName(one)), "From the file of each proxy", mono(one.address)));
    else if (found.address !== one.address) rows.push(row(mono(upstreamName(one)), mono(found.address), mono(one.address)));
  }
  for (const one of was.values()) rows.push(row(mono(upstreamName(one)), mono(one.address), "From the file of each proxy"));
  if (!rows.length) return panel(title, {}, el("p", { class: "soft" }, `The ${plural(next.length, "upstream")} of the proxies stay as they are.`));
  return panel(title, { note: warning }, table(["Upstream", "Was", "Becomes"], rows, title));
}

async function version(number) {
  const { version: shown } = await api("GET", `versions/${number}`);
  const [before, { version: active }] = await Promise.all([number > 1 ? api("GET", `versions/${number - 1}`) : null, api("GET", "policy")]);
  const old = shown.sequence !== active.sequence;
  const again =
    old &&
    may("propose") &&
    el(
      "button",
      {
        type: "button",
        onclick: ({ currentTarget: button }) => {
          if (currentDraft()?.changed && !button.dataset.sure) {
            button.dataset.sure = "yes";
            button.textContent = "Replace your unfinished draft with this version";
            return;
          }
          draft = { author: me(), base: active.sequence, from: active.text, text: shown.text, summary: `Return to version ${shown.sequence}`, changed: true };
          // A version is the policy and its upstreams. Going back brings both.
          if (!sameUpstreams(shown, active)) draft.settings = { upstreams: upstreamsOf(shown) };
          saveDraft();
          go("policy/edit");
        },
      },
      "Propose this version again",
    );
  return [
    el("a", { href: "#/policy" }, "All versions"),
    head(`Version ${shown.sequence}: ${shown.summary}`, [`By ${shown.author}${shown.approver ? `, approved by ${shown.approver}` : ""}, `, when(shown.published), old ? "." : ". This version is active."], ...(again ? [again] : [])),
    before ? panel(`Changes since version ${number - 1}`, {}, difference(before.version.text, shown.text)) : null,
    before ? upstreamChanges(`Upstreams since version ${number - 1}`, before.version, shown) : null,
    upstreamList(shown),
    panel("Full text", {}, code(shown.text)),
  ].filter(Boolean);
}

async function editor() {
  if (!may("propose")) return [head("Change the policy"), empty("Your account cannot propose changes.", "An administrator of the host can give it the editor role.")];
  const { version: active, upstream_networks: networks = [] } = await api("GET", "policy");
  if (!currentDraft()?.changed) draft = { author: me(), base: active.sequence, from: active.text, text: active.text, summary: "", changed: false };
  const moved = el("div");
  const showMoved = () => moved.replaceChildren(...[draft.settings && upstreamChanges("What changes in the upstreams", active, draft, "Approving this draft moves the traffic of the proxies to these addresses. Discard the draft to leave them as they are.")].filter(Boolean));
  showMoved();
  const gutter = el("pre", { "aria-hidden": "true" });
  const area = el("textarea", { id: "policy-text", spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", "aria-label": "Policy text", value: draft.text });
  const summary = el("input", { id: "summary", maxlength: 200, placeholder: "Put the login limit in shadow mode", value: draft.summary, oninput: () => ((draft.summary = summary.value), saveDraft()) });
  const result = el("div", { "aria-live": "polite" });
  const changes = el("div");
  const count = () => {
    const lines = area.value.split("\n").length;
    if (gutter.dataset.lines !== String(lines)) {
      gutter.dataset.lines = lines;
      gutter.textContent = `${Array.from({ length: lines }, (_, at) => at + 1).join("\n")}\n\n\n`;
    }
    gutter.scrollTop = area.scrollTop;
  };
  let timer;
  const compare = () => draft && changes.replaceChildren(draft.text === draft.from ? el("p", { class: "soft" }, "Nothing changed yet.") : difference(draft.from, draft.text));
  area.addEventListener("input", () => {
    draft.text = area.value;
    draft.changed = draft.text !== draft.from;
    saveDraft();
    count();
    clearTimeout(timer);
    timer = setTimeout(compare, 300);
  });
  area.addEventListener("scroll", () => (gutter.scrollTop = area.scrollTop));
  const jump = (p) => {
    const lines = area.value.split("\n");
    const start = lines.slice(0, p.line - 1).join("\n").length + (p.line > 1 ? 1 : 0);
    area.focus();
    area.setSelectionRange(start, start + (lines[p.line - 1]?.length ?? 0));
    area.scrollTop = Math.max(0, (p.line - 6) * 20);
  };
  const failed = (error) => {
    if (error.status === 401) return;
    const box = problem(error);
    error.problems?.forEach((p, at) => {
      if (p.line) box.querySelectorAll("li")[at].append(" ", el("button", { type: "button", class: "plain", onclick: () => jump(p) }, "Go to line"));
    });
    result.replaceChildren(box);
  };
  const run = (work) => async () => {
    result.replaceChildren(el("p", { class: "soft" }, "Compiling the policy and running its tests"));
    try {
      await work();
    } catch (error) {
      failed(error);
    }
  };
  // The form for one rule. It works on the text, which stays what is proposed.
  const rules = el("div");
  const build = (model, rule, route, start) =>
    openBuilder({ model, rule, route, start, done: (made, home, replaces) => {
      area.value = place(area.value, made, home, replaces);
      area.dispatchEvent(new Event("input"));
      check.click();
    } });
  const listRules = (model) => {
    // The answer can come after the draft was discarded.
    if (!draft) return;
    const all = [...(model.rules ?? []).map((rule) => [rule, ""]), ...(model.routes ?? []).flatMap((route) => (route.rules ?? []).map((rule) => [rule, route.id]))];
    // A rule that comes from somewhere else than this text has no place in it.
    const here = new Set(blocks(draft.text).filter((one) => one.node === "rule").map((one) => one.name));
    const rows = all.filter(([rule]) => here.has(rule.id)).map(([rule, route]) =>
      row(mono(rule.id), route ? `Route ${route}` : "Every request", rule.mode === "shadow" ? state("shadow", "Records only") : state("bad", "Acts"), el("button", { type: "button", onclick: () => build(model, rule, route) }, "Change")));
    rules.replaceChildren(rows.length ? table(["Rule", "Applies to", "Mode", ""], rows, "Rules of this draft") : el("p", { class: "soft" }, "This draft has no rule yet."));
  };
  const checked = async () => (await api("POST", "policy/check", { text: draft.text })).model;
  const check = action("Check", run(async () => {
    const model = await checked();
    listRules(model);
    result.replaceChildren(el("p", { class: "hint" }, state("good", `The policy compiles and ${plural(model.tests?.length ?? 0, "test")} passed.`)));
  }));
  // The form needs the routes and rules of the draft, so the draft has to compile.
  const fresh = (start) => run(async () => {
    const model = await checked();
    result.replaceChildren();
    listRules(model);
    build(model, null, "", start);
  })();
  const newRule = el("button", { type: "button", class: "main", onclick: () => fresh() }, "New rule");
  checked().then(listRules, () => rules.replaceChildren(el("p", { class: "soft" }, "The rules appear here when the draft compiles.")));
  const start = handedOver();
  if (start) {
    setTimeout(() => fresh(start.when), 0);
    if (start.left.length) say(`Left out: ${start.left.join(", ")}. A rule cannot ask for them.`);
  }
  const propose = action("Propose change", run(async () => {
    if (!draft.summary.trim()) {
      result.replaceChildren(problem(new Error("Say in one line what the change does, so the approver knows what to look for.")));
      summary.focus();
      return;
    }
    const { base, summary: title, text, settings } = draft;
    // Without settings the upstreams of the active version stay.
    const { proposal } = await api("POST", "proposals", { base, summary: title.trim(), text, ...(settings ? { settings } : {}) });
    if (draft && (draft.text !== text || draft.summary !== title)) {
      result.replaceChildren(el("p", { class: "hint" }, "The change is waiting for approval. What you typed after that is still here as a draft."));
      return;
    }
    clearDraft();
    say("The change is waiting for approval.");
    go(`changes/${proposal.id}`);
  }), { kind: "main" });
  const discard = el("button", { type: "button", onclick: () => (clearDraft(), go("policy")) }, "Discard draft");
  const stale = draft.base !== active.sequence;
  compare();
  requestAnimationFrame(count);
  return [
    el("a", { href: "#/policy" }, "Back to the policy"),
    head("Change the policy", `Based on version ${draft.base}. Nothing reaches a proxy before somebody else approves it.`),
    stale
      ? el(
          "div",
          { class: "error" },
          el("p", {}, `Version ${active.sequence} became active after you started. Your draft can continue on top of it. The comparison below then shows what it would change.`),
          el("button", { type: "button", class: "plain", onclick: () => (Object.assign(draft, { base: active.sequence, from: active.text, changed: true }), saveDraft(), go("policy/edit")) }, `Continue on version ${active.sequence}`),
        )
      : null,
    panel("Rules", { note: "Write a rule with a form in place of text. The form changes the text below, and the text is what gets proposed.", tools: newRule }, rules),
    el("div", { class: "editor" }, gutter, area),
    el("div", {}, el("label", { for: "summary" }, "What does this change do?"), summary),
    result,
    el("div", { class: "row" }, propose, check, discard),
    panel(`Compared with version ${draft.base}`, {}, changes),
    upstreamForm(active, networks, showMoved),
    moved,
  ].filter(Boolean);
}

// Changes: proposals and the decision on one of them.

const STATES = { pending: ["warn", "Waiting"], approved: ["good", "Approved"], rejected: ["bad", "Rejected"], withdrawn: ["", "Withdrawn"] };

export async function changes(parts) {
  if (parts[0]) return change(Number(parts[0]));
  const { proposals } = await api("GET", "proposals");
  waiting(proposals.filter((p) => p.state === "pending").length);
  const rows = proposals.map((p) => row(state(...STATES[p.state]), el("a", { href: `#/changes/${p.id}` }, p.summary), p.author, when(p.created), p.decided_by ?? ""));
  return [
    head("Changes", "A change becomes active when somebody other than its author approves it.", ...(may("propose") ? [el("a", { class: "button", href: "#/policy/edit" }, currentDraft()?.changed ? "Continue your draft" : "Change the policy")] : [])),
    rows.length ? table(["State", "Change", "Author", "Proposed", "Decided by"], rows, "Changes") : empty("No change was proposed yet.", "An editor proposes one from the Policy page. It then waits here for an approver."),
  ];
}

async function change(id) {
  const [{ proposal: p, base }, { version: active }] = await Promise.all([api("GET", `proposals/${id}`), api("GET", "policy")]);
  const stale = p.state === "pending" && p.base !== active.sequence;
  const result = el("div", { "aria-live": "polite" });
  const parts = [
    el("a", { href: "#/changes" }, "All changes"),
    head(p.summary, [`Proposed by ${p.author}, `, when(p.created), `, for version ${p.base}.`]),
    facts([
      ["State", state(...STATES[p.state])],
      ["Decided by", p.decided_by && el("span", {}, `${p.decided_by}, `, when(p.decided))],
      ["Note", p.note],
    ]),
    panel("What changes", {}, difference(base.text, p.text)),
    upstreamChanges("Upstreams of the proxies", base, p, "Approving this change moves the traffic of the proxies to these addresses."),
  ].filter(Boolean);
  if (p.state !== "pending") return parts;
  if (stale) parts.push(el("p", { class: "hint" }, `Version ${active.sequence} became active after this was written, so it cannot be approved. Its author has to propose it again.`));
  const done = (text) => {
    say(text);
    go(`changes/${id}`);
  };
  const buttons = [];
  if (p.author === me()) {
    if (!stale) parts.push(el("p", { class: "hint" }, "Somebody else has to approve your own change."));
    buttons.push(action("Withdraw", async () => (await api("POST", `proposals/${id}/withdraw`), done("The change is withdrawn.")), { target: result }));
  } else if (may("approve")) {
    const note = el("input", { id: "note", maxlength: 1000 });
    parts.push(el("div", {}, el("label", { for: "note" }, "Note (optional, visible to everybody)"), note));
    if (!stale) {
      buttons.push(action(`Approve and activate version ${active.sequence + 1}`, async () => {
        const { sequence } = await api("POST", `proposals/${id}/approve`, { note: note.value });
        done(`Version ${sequence} is published. The proxies load it within seconds.`);
      }, { kind: "main", target: result }));
    }
    buttons.push(action("Reject", async () => (await api("POST", `proposals/${id}/reject`, { note: note.value }), done("The change is rejected.")), { target: result }));
  } else {
    parts.push(el("p", { class: "hint" }, "An approver decides on this change. Your account does not have that role."));
  }
  parts.push(result, el("div", { class: "row" }, buttons));
  return parts;
}

// Audit log.

const ACTIONS = {
  "sign-in": "Signed in",
  "sign-in-failed": "Sign-in failed",
  "sign-out": "Signed out",
  propose: "Proposed a change",
  approve: "Approved a change",
  reject: "Rejected a change",
  withdraw: "Withdrew a change",
  publish: "Published the first version",
  "account-create": "Created an account",
  "account-roles": "Changed the roles of an account",
  "account-password": "Set the password of an account",
  "account-remove": "Removed an account",
  "account-change-failed": "Gave a wrong password for a change of an account",
  "webhook-create": "Created a webhook",
  "webhook-change": "Changed a webhook",
  "webhook-secret": "Replaced the secret of a webhook",
  "webhook-remove": "Removed a webhook",
  "webhook-test": "Sent a test message to a webhook",
  "webhook-change-failed": "Gave a wrong password for a change of a webhook",
  "session-end": "Ended a session",
  "password-change": "Changed the password",
  "password-change-failed": "Gave a wrong password for a change",
  "publish-failed": "Publication failed",
};

export async function audit() {
  const { entries } = await api("GET", "audit");
  const rows = entries.map((e) => {
    const linked = ["propose", "approve", "reject", "withdraw", "publish-failed"].includes(e.action);
    const named = (e.action.startsWith("account-") || e.action.startsWith("webhook-")) && e.target;
    if (named) return row(when(e.time), e.who, ACTIONS[e.action] ?? e.action, el("span", {}, mono(e.target), e.detail ? `, ${e.detail}` : ""), mono(e.peer ?? "host"));
    return row(when(e.time), e.who, ACTIONS[e.action] ?? e.action, el("span", {}, linked ? el("a", { href: `#/changes/${e.target}` }, `Change ${e.target}`) : null, linked && e.detail ? ", " : "", e.detail ?? ""), mono(e.peer ?? "host"));
  });
  return [head("Audit log", "The latest 200 actions in these pages and the API. The full log is the file audit.jsonl in the state directory."), table(["Time", "Who", "Action", "Subject", "From"], rows, "Audit log")];
}

// Profile: what a person can change about their own account.

export async function profile() {
  const who = account();
  const sessions = el("div");
  const list = async () => {
    const { sessions: open } = await api("GET", "sessions");
    const rows = open.map((s) =>
      row(
        when(s.created),
        when(s.seen),
        mono(s.peer ?? "Unknown"),
        s.current ? el("span", { class: "soft" }, "This browser") : action("End", async () => (await api("DELETE", `sessions/${s.id}`), say("The session is ended."), list())),
      ),
    );
    sessions.replaceChildren(table(["Signed in", "Last used", "From", ""], rows, "Your sessions"));
  };
  await list();
  const field = (id, label, complete) => {
    const input = el("input", { id, type: "password", autocomplete: complete, required: true, minlength: complete === "new-password" ? 12 : null, maxlength: 256 });
    return [input, el("div", { class: "field" }, el("label", { for: id }, label), input)];
  };
  const [current, currentField] = field("current", "Current password", "current-password");
  const [next, nextField] = field("new", "New password", "new-password");
  const [again, againField] = field("again", "New password again", "new-password");
  const result = el("div", { role: "alert" });
  const password = el(
    "form",
    {
      class: "narrow-form",
      onsubmit: async (event) => {
        event.preventDefault();
        result.replaceChildren();
        if (next.value !== again.value) return result.replaceChildren(problem(new Error("The two new passwords are not the same.")));
        const button = password.querySelector("button");
        button.disabled = true;
        try {
          await api("POST", "password", { current: current.value, new: next.value });
          password.reset();
          say("The password is changed. Your other sessions are ended.");
          await list();
        } catch (error) {
          if (error.status !== 401) result.replaceChildren(problem(error));
        } finally {
          button.disabled = false;
        }
      },
    },
    // Password managers look for the name next to a new password.
    el("input", { type: "text", autocomplete: "username", value: who.name, hidden: true, readonly: true }),
    currentField,
    nextField,
    againField,
    el("p", { class: "soft" }, "At least 12 characters. A changed password ends your sessions in other browsers."),
    result,
    el("button", { class: "main" }, "Change password"),
  );
  const keep = (key, after) => (value) => {
    try {
      if (value) localStorage.setItem(CHOICES[key], value);
      else localStorage.removeItem(CHOICES[key]);
    } catch {
      return say("This browser does not keep the choice.");
    }
    after(value);
  };
  const roles = who.roles.length ? who.roles.join(", ") : "viewer";
  return [
    head("Profile", "Your own account. An administrator changes roles on the host with the arkgate account command."),
    panel("Account", {}, facts([["Name", who.name], ["Roles", roles], ["Signs in with", who.local ? "A password" : "The sign-in provider"]])),
    who.local ? panel("Password", {}, password) : null,
    panel("Sessions", { note: "A session ends after 30 minutes without use, and after 12 hours in any case." }, sessions),
    panel(
      "This browser",
      { note: "These choices stay in this browser." },
      el(
        "div",
        { class: "row" },
        choice("theme", "Look", [["", "As the system"], ["light", "Light"], ["dark", "Dark"]], chosen("theme"), keep("theme", look)),
        choice("zone", "Times", [["", "Time zone of this browser"], ["utc", "UTC"]], chosen("zone"), keep("zone", () => location.reload())),
      ),
    ),
  ];
}

// Settings: accounts. Only an admin gets here.

const ROLES = [
  ["editor", "Editor", "Proposes changes of the policy"],
  ["approver", "Approver", "Approves or rejects the changes of somebody else"],
  ["admin", "Admin", "Manages accounts on this page"],
];

/**
 * A form over the page. Every change of an account asks for the password of
 * the person who makes it. `work` gets the values by the id of their field.
 */
function confirmed(title, text, fields, label, work, kind = "main") {
  const own = el("input", { id: "own-password", type: "password", autocomplete: "current-password", required: true, maxlength: 256 });
  const result = el("div", { role: "alert" });
  const close = () => (box.close(), box.remove());
  const form = el(
    "form",
    {
      class: "narrow-form",
      onsubmit: async (event) => {
        event.preventDefault();
        const send = form.querySelector("button");
        send.disabled = true;
        result.replaceChildren();
        const values = { password: own.value };
        for (const input of form.querySelectorAll("[data-value]")) values[input.dataset.value] = input.type === "number" ? Number(input.value) : input.value;
        values.roles = [...form.querySelectorAll("[data-role]")].filter((one) => one.checked).map((one) => one.dataset.role);
        values.groups = [...form.querySelectorAll("[data-group]")].filter((one) => one.checked).map((one) => one.dataset.group);
        values.permissions = [...form.querySelectorAll("[data-permission]")].filter((one) => one.checked).map((one) => one.dataset.permission);
        values.events = [...form.querySelectorAll("[data-event]")].filter((one) => one.checked).map((one) => one.dataset.event);
        values.enabled = form.querySelector("[data-enabled]")?.checked;
        try {
          await work(values);
          close();
        } catch (error) {
          if (error.status === 401) return close();
          result.replaceChildren(problem(error));
          send.disabled = false;
        }
      },
    },
    el("h2", { id: "confirm-title" }, title),
    // Password managers look for the name that the password belongs to.
    el("input", { type: "text", autocomplete: "username", value: me(), hidden: true, readonly: true }),
    text && el("p", { class: "soft" }, text),
    fields,
    el("div", { class: "field" }, el("label", { for: "own-password" }, "Your password"), own, el("p", { class: "soft" }, "A change here takes your password, so that a session alone is not enough for it.")),
    result,
    el("div", { class: "row" }, el("button", { class: kind }, label), el("button", { type: "button", onclick: close }, "Cancel")),
  );
  const box = el("dialog", { class: "confirm", "aria-labelledby": "confirm-title" }, form);
  box.addEventListener("cancel", () => box.remove());
  document.body.append(box);
  box.showModal();
}

const roleBoxes = (held = []) =>
  el(
    "fieldset",
    { class: "checks" },
    el("legend", {}, "Roles"),
    ROLES.map(([role, label, text]) => {
      const box = el("input", { type: "checkbox", id: `role-${role}`, "data-role": role, checked: held.includes(role) });
      return el("label", { for: `role-${role}` }, box, el("span", {}, label, el("small", {}, text)));
    }),
    el("p", { class: "soft" }, "Every account can read. Without a role it does nothing else."),
  );
const PERMISSIONS = [
  ["propose", "Propose", "Proposes changes of the policy"],
  ["approve", "Approve", "Approves or rejects the changes of somebody else"],
  ["notify", "Notify", "Manages webhooks and alerts"],
  ["settings", "Settings", "Reads the settings of the process"],
];
const boxes = (legend, kind, list, held, note) =>
  el(
    "fieldset",
    { class: "checks" },
    el("legend", {}, legend),
    list.map(([value, label, text]) => {
      const box = el("input", { type: "checkbox", id: `${kind}-${value}`, [`data-${kind}`]: value, checked: held.includes(value) });
      return el("label", { for: `${kind}-${value}` }, box, el("span", {}, label, text && el("small", {}, text)));
    }),
    note && el("p", { class: "soft" }, note),
  );
const newPassword = (label) => {
  const input = el("input", { id: "set-password", "data-value": "new_password", type: "password", autocomplete: "new-password", required: true, minlength: 12, maxlength: 256 });
  return el("div", { class: "field" }, el("label", { for: "set-password" }, label), input, el("p", { class: "soft" }, "At least 12 characters. Give it to the person on a safe way. They change it in their profile."));
};

export async function settings() {
  const parts = [head("Settings", "Accounts and groups of the web UI and the API, the webhooks that tell other systems what happens, the alerts on traffic, and what the process file says.")];
  if (may("accounts")) parts.push(...(await accountsAndGroups()));
  if (may("notify")) parts.push(await webhooks(), await alerts());
  if (may("settings")) parts.push(await processSettings());
  return parts;
}

async function accountsAndGroups() {
  const body = el("div");
  const groupBody = el("div");
  let own = [];
  const groupBoxes = (held = []) => own.length > 0 && boxes("Groups", "group", own.map((group) => [group.name, group.name, group.permissions.join(", ")]), held, "A group adds its permissions to those of the roles.");
  const list = async () => {
    const [{ accounts }, { groups, built_in }] = await Promise.all([api("GET", "accounts"), api("GET", "groups")]);
    own = groups;
    const change = (name, action, text) => async (values) => {
      const { password, roles, groups, new_password } = values;
      const fields = { roles: { roles, groups }, password: { new_password }, remove: {} }[action];
      await api("POST", `accounts/${name}/${action}`, { password, ...fields });
      say(text);
      await list();
    };
    const rows = accounts.map((a) => {
      const self = a.name === me();
      const tools = self
        ? el("span", { class: "soft" }, "Your account")
        : el(
            "div",
            { class: "row tight" },
            el("button", { type: "button", onclick: () => confirmed(`Roles of ${a.name}`, "New roles or groups end the sessions of the account.", [roleBoxes(a.roles), groupBoxes(a.groups)], "Change roles", change(a.name, "roles", `The roles of ${a.name} are changed.`)) }, "Roles"),
            el("button", { type: "button", onclick: () => confirmed(`Password of ${a.name}`, "A new password ends the sessions of the account.", newPassword("New password"), "Set password", change(a.name, "password", `The password of ${a.name} is set.`)) }, "Password"),
            el("button", { type: "button", onclick: () => confirmed(`Remove ${a.name}`, "The account cannot sign in any more, and its sessions end. Its entries in the audit log stay.", null, "Remove account", change(a.name, "remove", `The account ${a.name} is removed.`), "danger") }, "Remove"),
          );
      return row(mono(a.name), a.roles.length ? a.roles.join(", ") : "viewer", a.groups.join(", "), when(a.changed), tools);
    });
    body.replaceChildren(table(["Name", "Roles", "Groups", "Changed", ""], rows, "Accounts"));

    const send = (name, action, text) => async ({ password, permissions }) => {
      await api("POST", `groups/${name}/${action}`, action === "remove" ? { password } : { password, permissions });
      say(text);
      await list();
    };
    const mine = (name) => accounts.find((a) => a.name === me())?.groups.includes(name);
    const groupRows = [
      ...groups.map((group) => {
        const used = accounts.filter((a) => a.groups.includes(group.name)).length;
        const tools = mine(group.name)
          ? el("span", { class: "soft" }, "You are in this group")
          : el(
              "div",
              { class: "row tight" },
              el("button", { type: "button", onclick: () => confirmed(`Permissions of ${group.name}`, "New permissions end the sessions of the accounts in the group.", boxes("Permissions", "permission", PERMISSIONS, group.permissions), "Change permissions", send(group.name, "change", `The permissions of ${group.name} are changed.`)) }, "Permissions"),
              el("button", { type: "button", disabled: used > 0, title: used > 0 ? "Take the accounts out of the group first" : null, onclick: () => confirmed(`Remove ${group.name}`, "The group is removed. Its entries in the audit log stay.", null, "Remove group", send(group.name, "remove", `The group ${group.name} is removed.`), "danger") }, "Remove"),
            );
        return row(mono(group.name), group.permissions.join(", "), plural(used, "account"), tools);
      }),
      ...built_in.map((group) => row(mono(group.name), group.permissions.join(", "), plural(accounts.filter((a) => a.roles.includes(group.name)).length, "account"), el("span", { class: "soft" }, "Built in"))),
    ];
    groupBody.replaceChildren(table(["Name", "Permissions", "Accounts", ""], groupRows, "Groups"));
  };
  await list();
  const field = (id, value, label, hint) => {
    const input = el("input", { id, "data-value": value, required: true, maxlength: 64, autocapitalize: "none", autocomplete: "off", spellcheck: "false" });
    return el("div", { class: "field" }, el("label", { for: id }, label), input, el("p", { class: "soft" }, hint));
  };
  const create = () => {
    const fields = [field("new-name", "name", "Name", "Small letters, digits, dot, dash and underscore."), newPassword("First password"), roleBoxes(), groupBoxes()];
    confirmed("New account", null, fields, "Create account", async ({ password, name, roles, groups, new_password }) => {
      await api("POST", "accounts", { password, name, roles, groups, new_password });
      say(`The account ${name} is created.`);
      await list();
    });
  };
  const createGroup = () => {
    const fields = [field("group-name", "name", "Name", "Small letters, digits, dash and underscore."), boxes("Permissions", "permission", PERMISSIONS, [])];
    confirmed("New group", null, fields, "Create group", async ({ password, name, permissions }) => {
      await api("POST", "groups", { password, name, permissions });
      say(`The group ${name} is created.`);
      await list();
    });
  };
  return [
    panel("Accounts", { note: "Nobody changes their own account here, so one admin always stays. The first admin comes from the host, with the arkgate account command.", tools: el("button", { type: "button", class: "main", onclick: create }, "New account") }, body),
    panel("Groups", { note: "A group adds permissions to the accounts in it. The power over accounts stays with the role admin, and nobody changes a group that they are in.", tools: el("button", { type: "button", class: "main", onclick: createGroup }, "New group") }, groupBody),
  ];
}

async function processSettings() {
  const { settings } = await api("GET", "settings");
  // Only the days of history change here, see ADR 0044.
  const set = (text) => async ({ password, days }) => {
    await api("POST", "settings/history-days", days === undefined ? { password } : { password, days });
    say(text);
    go("settings");
  };
  const tools = (one) => {
    if (one.days === undefined) return "";
    const days = el("input", { id: "history-days", "data-value": "days", type: "number", inputmode: "numeric", required: true, min: 1, max: 366, step: 1, value: one.days });
    const field = el("div", { class: "field" }, el("label", { for: "history-days" }, "Days, 1 to 366"), days);
    const change = el("button", { type: "button", onclick: () => confirmed("Days of history", "Requests older than this are removed for good and no longer show in Analytics and Events. More days bring nothing back.", field, "Change days", set("The days of history are changed.")) }, "Change");
    const back = one.changed && el("button", { type: "button", onclick: () => confirmed("Days of history from the file", "The process file decides again. If it says fewer days, the older requests are removed for good.", null, "Use the file", set("The process file decides the days of history again.")) }, "Use the file");
    return el("div", { class: "row tight" }, change, back);
  };
  const rows = settings.map((one) => row(mono(one.name), one.value, tools(one)));
  return panel("Process", { note: "What the admin role needs to start comes from its file on the host and is read at start. Change it there and start the process again. A file with a secret shows its path only. The days of history can change here." },
    table(["Setting", "Value", ""], rows, "Settings of the process"));
}

const KINDS = [
  ["change", "Changes", "A change is proposed, approved, rejected or withdrawn, and a version is active on every proxy"],
  ["proxy", "Proxies", "A proxy does not answer, answers again, or refused a new policy"],
  ["account", "Accounts", "An account, a webhook or an alert changes, and wrong passwords repeat"],
  ["alert", "Alerts", "The requests that an alert counts reach its limit, and fall under it again"],
];

/** Shows a secret once. Nothing gives it out a second time. */
function once(secret) {
  const field = el("input", { id: "secret", class: "mono", readonly: true, value: secret });
  const close = () => (box.close(), box.remove());
  const copy = action("Copy", async () => (await navigator.clipboard.writeText(secret), say("The secret is copied.")));
  const box = el(
    "dialog",
    { class: "confirm", "aria-labelledby": "secret-title" },
    el(
      "div",
      { class: "narrow-form" },
      el("h2", { id: "secret-title" }, "The secret of the webhook"),
      el("p", { class: "soft" }, "Give it to the receiver now. It is not shown again. The receiver checks with it that a message is from here."),
      el("div", { class: "field" }, el("label", { for: "secret" }, "Secret"), field),
      el("div", { class: "row" }, copy, el("button", { type: "button", class: "main", onclick: close }, "Done")),
    ),
  );
  box.addEventListener("cancel", () => box.remove());
  document.body.append(box);
  box.showModal();
  field.select();
}

async function webhooks() {
  const body = el("div");
  const fields = (hook) => {
    const text = (id, value, label, hint, more = {}) => {
      const input = el("input", { id, "data-value": id.slice(5), required: true, value: value ?? "", autocomplete: "off", spellcheck: "false", ...more });
      return el("div", { class: "field" }, el("label", { for: id }, label), input, hint && el("p", { class: "soft" }, hint));
    };
    const kinds = el(
      "fieldset",
      { class: "checks" },
      el("legend", {}, "Tell about"),
      KINDS.map(([kind, label, hint]) => {
        const box = el("input", { type: "checkbox", id: `kind-${kind}`, "data-event": kind, checked: hook ? hook.events.includes(kind) : kind === "change" });
        return el("label", { for: `kind-${kind}` }, box, el("span", {}, label, el("small", {}, hint)));
      }),
    );
    const on = hook && el("label", { class: "checks one", for: "hook-on" }, el("input", { type: "checkbox", id: "hook-on", "data-enabled": true, checked: hook.enabled }), el("span", {}, "Switched on", el("small", {}, "A webhook that is off gets nothing, and what waited for it is dropped")));
    return [text("hook-name", hook?.name, "Name", null, { maxlength: 64 }), text("hook-url", hook?.url, "Address of the receiver", "Starts with https://. The answer has to be a success, a redirect is not followed.", { type: "url", maxlength: 2048, placeholder: "https://example.com/hooks/arkgate" }), kinds, on];
  };
  const list = async () => {
    const { webhooks: hooks } = await api("GET", "webhooks");
    if (!hooks.length) return body.replaceChildren(empty("No webhook yet.", " A webhook sends a signed message to a chat, a SIEM or an on-call service when something happens here."));
    const send = (hook, action, text, after) => async (values) => {
      const { password, name, url, events, enabled } = values;
      const more = action === "change" ? { name, url, events, enabled } : {};
      const answer = await api("POST", `webhooks/${hook.id}/${action}`, { password, ...more });
      say(text);
      await list();
      after?.(answer);
    };
    const last = (hook) => {
      const sent = hook.deliveries?.[0];
      if (!hook.enabled) return state("", "Off");
      if (!sent) return el("span", { class: "soft" }, "Nothing sent yet");
      if (!sent.error) return state("good", `Delivered, ${sent.status}`);
      if (sent.waits) return state("warn", "Failed, sends again");
      return state("bad", sent.event === "webhook.test" ? "Test failed" : "Given up");
    };
    const rows = hooks.map((hook) => {
      const host = (() => {
        try {
          return new URL(hook.url).host;
        } catch {
          return hook.url;
        }
      })();
      const tools = el(
        "div",
        { class: "row tight" },
        action("Test", async () => (await api("POST", `webhooks/${hook.id}/test`, {}), say("A test message is on its way."), setTimeout(() => list().catch(() => {}), 4000))),
        el("button", { type: "button", onclick: () => confirmed(`Change ${hook.name}`, null, fields(hook), "Change webhook", send(hook, "change", `The webhook ${hook.name} is changed.`)) }, "Change"),
        el("button", { type: "button", onclick: () => confirmed(`New secret for ${hook.name}`, "The receiver refuses messages until it has the new secret.", null, "Replace secret", send(hook, "secret", "The secret is replaced.", ({ secret }) => once(secret))) }, "Secret"),
        el("button", { type: "button", onclick: () => confirmed(`Remove ${hook.name}`, "Messages that wait for it are dropped.", null, "Remove webhook", send(hook, "remove", `The webhook ${hook.name} is removed.`), "danger") }, "Remove"),
      );
      const kinds = KINDS.filter(([kind]) => hook.events.includes(kind)).map(([, label]) => label).join(", ");
      return row(el("span", {}, hook.name, el("small", { class: "soft block mono" }, host)), kinds, last(hook), hook.waiting ? numbers.format(hook.waiting) : "", tools);
    });
    const sent = hooks
      .filter((hook) => hook.deliveries?.length)
      .map((hook) =>
        el(
          "details",
          { class: "more" },
          el("summary", {}, `Last messages to ${hook.name}`),
          table(
            ["Time", "Event", "Answer", "#Tries"],
            hook.deliveries.map((d) => row(when(d.time), mono(d.event), d.error ? `${d.status ? `${d.status}. ` : ""}${d.error}` : String(d.status), el("td", { class: "num" }, numbers.format(d.tries)))),
            `Last messages to ${hook.name}`,
          ),
        ),
      );
    body.replaceChildren(table(["Name", "Tells about", "Last message", "Waiting", ""], rows, "Webhooks"), ...sent);
  };
  await list();
  const create = () =>
    confirmed("New webhook", null, fields(null), "Create webhook", async ({ password, name, url, events }) => {
      const { secret } = await api("POST", "webhooks", { password, name, url, events });
      say(`The webhook ${name} is created.`);
      await list();
      once(secret);
    });
  return panel("Webhooks", { note: "Each message is signed with the secret of its webhook. A message that fails is sent again for a day.", tools: el("button", { type: "button", class: "main", onclick: create }, "New webhook") }, body);
}

/** Alerts count the requests that match filters and tell the webhooks. */
async function alerts() {
  const body = el("div");
  const watched = (filters) => (filters.length ? el("ul", { class: "watches" }, filters.map((f) => el("li", {}, filterText(f)))) : "All requests");
  const fields = (alert, filters) => {
    const number = (id, value, label, hint, more) => {
      const input = el("input", { id, "data-value": id.slice(6), type: "number", inputmode: "numeric", required: true, min: 1, step: 1, value, ...more });
      return el("div", { class: "field" }, el("label", { for: id }, label), input, el("p", { class: "soft" }, hint));
    };
    const name = el("input", { id: "alert-name", "data-value": "name", required: true, maxlength: 64, value: alert?.name ?? "", autocomplete: "off" });
    const on = alert && el("label", { class: "checks one", for: "alert-on" }, el("input", { type: "checkbox", id: "alert-on", "data-enabled": true, checked: alert.enabled }), el("span", {}, "On", el("small", {}, "An alert that is off counts nothing and tells nothing.")));
    return [
      el("div", { class: "field" }, el("label", { for: "alert-name" }, "Name"), name),
      el("div", { class: "field" }, el("span", { class: "label" }, "Counts"), watched(filters), !alert && el("p", { class: "soft" }, "To count other requests, set filters in Analytics and choose Alert on these filters.")),
      el("div", { class: "pair" }, number("alert-limit", alert?.limit ?? 100, "Requests", "The alert starts at this many."), number("alert-minutes", alert?.minutes ?? 5, "In minutes", "1 to 60.", { max: 60 })),
      on,
    ];
  };
  const list = async () => {
    const { alerts: all, webhooks: hooks } = await api("GET", "webhooks");
    if (!all.length) return body.replaceChildren(empty("No alert yet.", " An alert tells the webhooks when many requests match, for example blocked requests on one path."));
    const send = (alert, action, text) => async ({ password, name, limit, minutes, enabled }) => {
      await api("POST", `alerts/${alert.id}/${action}`, { password, ...(action === "change" ? { name, limit, minutes, enabled } : {}) });
      say(text);
      await list();
    };
    const now = (alert) => {
      if (!alert.enabled) return state("", "Off");
      if (alert.count == null) return el("span", { class: "soft" }, "Not counted yet");
      return state(alert.firing ? "bad" : "good", `${alert.firing ? "Over the limit" : "Under the limit"}, ${numbers.format(alert.count)}`);
    };
    const rows = all.map((alert) => {
      const tools = el(
        "div",
        { class: "row tight" },
        el("button", { type: "button", onclick: () => confirmed(`Change ${alert.name}`, null, fields(alert, alert.filters), "Change alert", send(alert, "change", `The alert ${alert.name} is changed.`)) }, "Change"),
        el("button", { type: "button", onclick: () => confirmed(`Remove ${alert.name}`, "It tells nothing any more.", null, "Remove alert", send(alert, "remove", `The alert ${alert.name} is removed.`), "danger") }, "Remove"),
      );
      return row(alert.name, watched(alert.filters), `${numbers.format(alert.limit)} in ${plural(alert.minutes, "minute")}`, now(alert), tools);
    });
    const deaf = !hooks.some((hook) => hook.enabled && hook.events.includes("alert"));
    body.replaceChildren(table(["Name", "Counts", "Limit", "Now", ""], rows, "Alerts"), deaf && el("p", { class: "soft after-table" }, "No webhook tells about alerts yet. Turn on Alerts in a webhook above."));
  };
  await list();
  const create = (filters) =>
    confirmed("New alert", null, fields(null, filters), "Create alert", async ({ password, name, limit, minutes }) => {
      await api("POST", "alerts", { password, name, filters, limit, minutes });
      say(`The alert ${name} is created.`);
      await list();
    });
  const kept = keptForAlert();
  // After the page is drawn, so that the dialog lies over it.
  if (kept) setTimeout(() => create(kept));
  return panel("Alerts", { note: "The requests of the last minutes are counted twice a minute. A message goes out when the count reaches the limit, and one when it is under it again.", tools: el("button", { type: "button", class: "main", onclick: () => create([]) }, "New alert") }, body);
}

// Policy text and differences.

// A character that hides a line break or reorders text is drawn as its
// number. New policies cannot hold one, a version from before that rule can.
const MISLEADING = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;
const plain = (text) => text.replace(MISLEADING, (sign) => `<U+${sign.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}>`);
const line = (number, sign, text, kind) => el("div", { class: kind }, el("i", {}, number), el("span", {}, sign), el("span", {}, plain(text)));

function code(text) {
  return el("pre", { class: "code", tabindex: 0 }, text.replace(/\n$/, "").split("\n").map((part, at) => line(String(at + 1), "", part)));
}

/** Line operations from a to b: the longest common subsequence of the part that differs. */
export function compareLines(a, b) {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start += 1;
  let [endA, endB] = [a.length, b.length];
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) [endA, endB] = [endA - 1, endB - 1];
  const out = a.slice(0, start).map((text) => [" ", text]);
  const [n, m] = [endA - start, endB - start];
  if (n * m > 4_000_000) {
    // Too large to align. Show the old part and then the new one.
    out.push(...a.slice(start, endA).map((text) => ["-", text]), ...b.slice(start, endB).map((text) => ["+", text]));
  } else {
    const size = m + 1;
    const common = new Uint16Array((n + 1) * size);
    for (let i = n - 1; i >= 0; i -= 1)
      for (let j = m - 1; j >= 0; j -= 1)
        common[i * size + j] = a[start + i] === b[start + j] ? common[(i + 1) * size + j + 1] + 1 : Math.max(common[(i + 1) * size + j], common[i * size + j + 1]);
    let [i, j] = [0, 0];
    while (i < n || j < m) {
      if (i < n && j < m && a[start + i] === b[start + j]) out.push([" ", a[start + i]]), (i += 1), (j += 1);
      else if (i < n && (j === m || common[(i + 1) * size + j] >= common[i * size + j + 1])) out.push(["-", a[start + i]]), (i += 1);
      else out.push(["+", b[start + j]]), (j += 1);
    }
  }
  out.push(...a.slice(endA).map((text) => [" ", text]));
  return out;
}

function difference(before, after) {
  const changes = compareLines(before.split("\n"), after.split("\n"));
  const near = new Set();
  changes.forEach(([sign], at) => {
    if (sign !== " ") for (let k = at - 3; k <= at + 3; k += 1) near.add(k);
  });
  if (!near.size) return el("p", { class: "soft" }, "The text is the same.");
  const rows = [];
  let [a, b, hidden] = [0, 0, 0];
  const flush = () => {
    if (hidden) rows.push(line("", "", plural(hidden, "unchanged line"), "skip-lines"));
    hidden = 0;
  };
  changes.forEach(([sign, text], at) => {
    if (sign !== "+") a += 1;
    if (sign !== "-") b += 1;
    if (!near.has(at)) {
      hidden += 1;
      return;
    }
    flush();
    rows.push(line(String(sign === "-" ? a : b), sign, text, { "+": "add", "-": "del" }[sign]));
  });
  flush();
  return el("pre", { class: "code", tabindex: 0 }, rows);
}

// A secret exists only in the creation response and this page's output.
export async function tokens() {
  const title = head("Access tokens", "Give a program access to the admin API. A token can never approve a change.");
  if (me().startsWith("oidc:")) return [title, el("p", {}, "Sign in with a local account to manage tokens.")];
  const name = el("input", { id: "token-name", maxlength: 64, autocomplete: "off" });
  const days = el("input", { id: "token-days", type: "number", min: 1, max: 365, value: 30 });
  const scope = el("select", { id: "token-scope" }, el("option", { value: "read" }, "Read"), may("propose") && el("option", { value: "write" }, "Write (propose changes)"));
  const secret = el("div", { role: "status" });
  const list = el("div");
  const refresh = async () => {
    const { tokens } = await api("GET", "tokens");
    const rows = tokens.map((token) => {
      const revoke = action("Revoke", async () => {
        await api("DELETE", "tokens/" + token.id);
        secret.replaceChildren();
        await refresh();
      });
      return el("tr", {}, [token.name, token.scope, when(token.expires), token.used ? when(token.used) : "Not since startup", revoke].map((v) => el("td", {}, v)));
    });
    list.replaceChildren(rows.length ? table(["Name", "Scope", "Expires", "Last used", "Action"], rows, "Access tokens") : el("p", {}, "No active tokens."));
  };
  const create = action("Create token", async () => {
    if (!name.value.trim()) return name.focus();
    if (!days.value || !days.reportValidity()) return days.focus();
    const expires = Math.floor(Date.now() / 1000) + Number(days.value) * 86400;
    const result = await api("POST", "tokens", { name: name.value.trim(), scope: scope.value, expires });
    secret.replaceChildren(el("p", {}, "Copy this token now. It will not be shown again."), el("input", { id: "token-secret", "aria-label": "New token", readonly: true, autocomplete: "off", value: result.token }), action("Hide", () => secret.replaceChildren()));
    name.value = "";
    await refresh();
  });
  const field = (label, input) => el("div", { class: "field" }, el("label", { for: input.id }, label), input);
  await refresh();
  return [title, panel("New token", {}, field("Name", name), field("Expires in days", days), field("Scope", scope), create, secret), list];
}
