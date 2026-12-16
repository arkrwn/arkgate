// One function per page. Each returns the nodes of the page.
import { DRAFT_KEY, action, api, can, clearDraft, el, every, forgetDraft, go, me, problem, say, waiting } from "/app.js";

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const clock = new Intl.DateTimeFormat(undefined, { timeStyle: "medium" });
const minute = new Intl.DateTimeFormat(undefined, { timeStyle: "short" });
const numbers = new Intl.NumberFormat();
const when = (seconds) => el("time", { class: "nowrap", datetime: new Date(seconds * 1000).toISOString() }, dateTime.format(seconds * 1000));
const plural = (count, one, many = `${one}s`) => `${numbers.format(count)} ${count === 1 ? one : many}`;
const state = (kind, text) => el("span", { class: `state ${kind}` }, text);
const mono = (text) => el("span", { class: "mono" }, text);

function table(columns, rows, caption) {
  const heads = columns.map((name) => {
    const number = name.startsWith("#");
    return el("th", { scope: "col", class: number && "num" }, number ? name.slice(1) : name);
  });
  return el(
    "div",
    { class: "scroll", tabindex: 0, role: "region", "aria-label": caption },
    el("table", {}, el("thead", {}, el("tr", {}, heads)), el("tbody", {}, rows)),
  );
}
const row = (...cells) => el("tr", {}, cells.map((cell) => (cell?.tagName === "TD" ? cell : el("td", {}, cell))));
const count = (value) => el("td", { class: "num" }, numbers.format(value));
const empty = (title, text) => el("p", { class: "empty" }, el("strong", {}, title), text);

function head(title, text, ...buttons) {
  return el("div", { class: "head" }, el("div", {}, el("h1", {}, title), text && el("p", {}, text)), buttons.length ? el("div", { class: "row" }, buttons) : null);
}

// Overview: is the fleet healthy, does a change wait, what gets blocked.

export async function overview() {
  const view = el("div", { class: "view" });
  const draw = (data) => {
    waiting(data.waiting.length);
    view.replaceChildren(...overviewParts(data));
  };
  draw(await api("GET", "overview"));
  every(async () => {
    // Do not pull the page away from somebody who is reading the chart.
    if (view.querySelector(".chart:hover, :focus-visible, details[open]")) return;
    try {
      draw(await api("GET", "overview", undefined, true));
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

function overviewParts(data) {
  const active = data.active.sequence;
  const parts = [head(fleetSentence(data.replicas, active), [`Version ${active}, "${data.active.summary}", active since `, when(data.active.published), "."])];
  if (data.waiting.length) {
    const links = data.waiting.map((p) => el("a", { href: `#/changes/${p.id}` }, el("strong", {}, p.summary), el("span", { class: "soft" }, `by ${p.author}, `, when(p.created))));
    parts.push(el("section", {}, el("h2", {}, `${plural(data.waiting.length, "change")} waiting for approval`), el("div", { class: "waiting" }, links)));
  }
  const total = data.points.reduce((sum, p) => sum + p.total, 0);
  const seen = data.replicas.some((r) => r.seen);
  const speed = data.inspection_ms === null ? "" : ` 99% of inspections took at most ${numbers.format(data.inspection_ms)} ms.`;
  parts.push(
    el(
      "section",
      {},
      el("h2", {}, "How many requests were blocked in the last hour?"),
      el("p", { class: "lead" }, seen ? `${plural(total, "request")} since this process started watching, at most one hour.${speed}` : "No proxy has answered yet, so there is nothing to draw."),
      seen ? chart(data.points) : null,
    ),
  );
  const reasons = data.reasons.slice(0, 10).map((r) => row(decision(r.decision), mono(r.reason), r.route, count(r.count)));
  parts.push(
    el(
      "section",
      {},
      el("h2", {}, "Why were they blocked?"),
      reasons.length
        ? table(["Decision", "Reason", "Route", "#Requests"], reasons, "Reasons")
        : empty("Nothing was blocked in this period.", "Requests that a rule blocks, or would block in shadow mode, appear here within a few seconds."),
    ),
  );
  if (data.replicas.length) {
    const rows = data.replicas.map((r) => row(r.name, replicaState(r, active), r.sequence ? `Version ${r.sequence}` : "Unknown", r.seen ? when(r.seen) : "Never"));
    parts.push(el("section", {}, el("h2", {}, "Proxies"), table(["Proxy", "State", "Policy", "Last answer"], rows, "Proxies")));
  }
  return parts;
}

function decision(name) {
  const known = { block: ["bad", "Blocked"], shadow: ["shadow", "Would block"], allow: ["good", "Allowed"] };
  return state(...(known[name] ?? ["", name]));
}

// Columns per minute: blocked at the bottom, shadow on top.

const SVG = "http://www.w3.org/2000/svg";
function shape(tag, attributes, text) {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

function steps(top) {
  const raw = Math.max(top, 4) / 4;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].find((n) => n * power >= raw) * power);
  return [0, 1, 2, 3, 4].map((n) => n * step).filter((value, at, all) => at === 0 || all[at - 1] < top);
}

function chart(points) {
  const box = el("div", { class: "chart" });
  const tip = el("div", { class: "tip", hidden: true });
  const frame = el("div");
  const byMinute = new Map(points.map((p) => [p.start, p]));
  const last = Math.floor(Date.now() / 60000) * 60;
  const slots = Array.from({ length: 60 }, (_, at) => last - (59 - at) * 60);
  const high = Math.max(0, ...points.map((p) => p.blocked + p.shadow));
  const sum = (key) => points.reduce((all, p) => all + p[key], 0);

  const draw = (width) => {
    const height = 220;
    const ticks = steps(Math.max(high, 1));
    const top = ticks.at(-1);
    const left = 14 + numbers.format(top).length * 7;
    const [floor, ceiling] = [height - 24, 8];
    const y = (value) => floor - (value / top) * (floor - ceiling);
    const slot = (width - left) / 60;
    const bar = Math.min(24, Math.max(2, slot - 2));
    const svg = shape("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `Per minute in the last hour: ${sum("blocked")} requests blocked, ${sum("shadow")} would have been blocked. The table below has every value.` });
    for (const tick of ticks) {
      svg.append(shape("line", { class: "grid", x1: left, x2: width, y1: y(tick), y2: y(tick) }));
      svg.append(shape("text", { x: left - 8, y: y(tick) + 4, "text-anchor": "end" }, numbers.format(tick)));
    }
    const apart = width < 520 ? 20 : 10;
    slots.forEach((start, at) => {
      const x = left + at * slot;
      if (at % apart === 0) svg.append(shape("text", { x, y: height - 5 }, minute.format(start * 1000)));
      const point = byMinute.get(start);
      const hit = shape("rect", { class: "hit", x, y: ceiling, width: slot, height: floor - ceiling });
      hit.addEventListener("pointerenter", () => {
        hit.classList.add("on");
        const lines = point
          ? [`${numbers.format(point.blocked)} blocked`, `${numbers.format(point.shadow)} would have been blocked`, `${numbers.format(point.total)} requests in total`]
          : ["No data for this minute"];
        tip.replaceChildren(el("strong", {}, minute.format(start * 1000)), lines.map((line) => el("div", {}, line)).reduce((all, line) => (all.append(line), all), document.createDocumentFragment()));
        tip.hidden = false;
        const center = x + slot / 2 + 16;
        const room = width + 32 - tip.offsetWidth;
        tip.style.left = `${Math.max(0, center > room ? center - tip.offsetWidth - slot : center + slot)}px`;
      });
      hit.addEventListener("pointerleave", () => {
        hit.classList.remove("on");
        tip.hidden = true;
      });
      svg.append(hit);
      if (!point) return;
      const inset = x + (slot - bar) / 2;
      let base = floor;
      for (const key of ["blocked", "shadow"]) {
        if (!point[key]) continue;
        const gap = base < floor ? 2 : 0;
        const tall = Math.max(2, floor - y(point[key]) - gap);
        svg.append(shape("rect", { class: key, x: inset, y: base - gap - tall, width: bar, height: tall, rx: Math.min(2, bar / 2), "pointer-events": "none" }));
        base -= gap + tall;
      }
    });
    frame.replaceChildren(svg);
  };
  let drawn = 0;
  new ResizeObserver(() => {
    const width = frame.clientWidth;
    if (width && width !== drawn) draw((drawn = width));
  }).observe(frame);

  const rows = points.filter((p) => p.total).reverse().map((p) => row(minute.format(p.start * 1000), count(p.blocked), count(p.shadow), count(p.total)));
  box.append(
    el("div", { class: "legend" }, el("span", { class: "key" }, "Blocked"), el("span", { class: "key shadow" }, "Would have been blocked (shadow mode)")),
    frame,
    tip,
    el("details", {}, el("summary", {}, "Show the numbers"), rows.length ? table(["Minute", "#Blocked", "#Shadow", "#All requests"], rows, "Requests per minute") : el("p", { class: "soft" }, "No requests in this period.")),
  );
  return box;
}

// Events.

const filter = { text: "", decision: "" };

export async function events() {
  let list = (await api("GET", "events")).events;
  const open = new Set();
  const body = el("div");
  const key = (e) => `${e.replica} ${e.timestamp} ${e.request_id}`;
  const draw = () => {
    const words = filter.text.toLowerCase().split(/\s+/).filter(Boolean);
    const kept = list.filter((e) => {
      const text = [e.route, e.client, e.replica, e.status, ...(e.reasons ?? []), ...(e.shadow_reasons ?? []), ...(e.matched ?? [])].join(" ").toLowerCase();
      return (!filter.decision || e.decision === filter.decision) && words.every((word) => text.includes(word));
    });
    if (!list.length) {
      body.replaceChildren(empty("No events yet.", "Every request that a proxy blocks, or would block in shadow mode, appears here. Each proxy keeps its latest 500."));
      return;
    }
    if (!kept.length) {
      body.replaceChildren(empty("No event matches the filter.", `${plural(list.length, "event")} without it.`));
      return;
    }
    const rows = kept.slice(0, 200).flatMap((e) => {
      const id = key(e);
      const more = el("tr", { class: "more", hidden: !open.has(id) }, el("td", { colspan: 7 }, eventFacts(e)));
      const button = el("button", { type: "button", class: "plain", "aria-expanded": String(open.has(id)) }, "Details");
      button.addEventListener("click", () => {
        more.hidden = !more.hidden;
        button.setAttribute("aria-expanded", String(!more.hidden));
        more.hidden ? open.delete(id) : open.add(id);
      });
      const reasons = e.decision === "block" ? e.reasons : e.shadow_reasons;
      return [row(el("span", { class: "nowrap" }, clock.format(e.timestamp * 1000)), decision(e.decision), mono((reasons?.length ? reasons : e.reasons ?? []).join(", ")), e.route ?? "none", mono(e.client ?? "unknown"), e.replica, button), more];
    });
    body.replaceChildren(
      el("p", { class: "soft" }, kept.length > 200 ? `The latest 200 of ${numbers.format(kept.length)} events.` : plural(kept.length, "event")),
      table(["Time", "Decision", "Reason", "Route", "Client", "Proxy", ""], rows, "Events"),
    );
  };
  const text = el("input", { id: "text", type: "search", value: filter.text, placeholder: "Route, reason, rule or address", oninput: () => ((filter.text = text.value), draw()) });
  const select = el(
    "select",
    { id: "decision", onchange: () => ((filter.decision = select.value), draw()) },
    [["", "All"], ["block", "Blocked"], ["shadow", "Would block"]].map(([value, label]) => el("option", { value, selected: filter.decision === value }, label)),
  );
  draw();
  every(async () => {
    if (body.contains(document.activeElement)) return;
    try {
      list = (await api("GET", "events", undefined, true)).events;
      draw();
    } catch {
      // The list on the page stays. The next round tries again.
    }
  });
  return [
    head("Events", "Requests that were blocked, or would have been blocked by a rule in shadow mode. Events hold no request body, header value or query."),
    el("div", { class: "filters" }, el("div", {}, el("label", { for: "text" }, "Search"), text), el("div", {}, el("label", { for: "decision" }, "Decision"), select)),
    body,
  ];
}

function facts(pairs) {
  return el("dl", { class: "facts" }, pairs.filter(([, value]) => value !== undefined && value !== null && value !== "").flatMap(([name, value]) => [el("dt", {}, name), el("dd", {}, value)]));
}

function eventFacts(e) {
  return facts([
    ["Request", String(e.request_id)],
    ["Status sent", e.status && String(e.status)],
    ["Rules that matched", (e.matched ?? []).join(", ")],
    ["Shadow reasons", (e.shadow_reasons ?? []).join(", ")],
    ["CRS score", e.score ? String(e.score) : null],
    ["Connected from", e.peer],
    ["Ingress", e.ingress],
    ["Policy", e.policy],
    ["Time", `${numbers.format((e.engine_us ?? 0) / 1000)} ms of inspection, ${numbers.format((e.total_us ?? 0) / 1000)} ms in total`],
  ]);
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
  const [{ version: active, model }, { versions }] = await Promise.all([api("GET", "policy"), api("GET", "versions")]);
  const edit = can("editor") && el("a", { class: "button main", href: "#/policy/edit" }, currentDraft()?.changed ? "Continue your draft" : "Change the policy");
  const rows = versions.map((v) => row(String(v.sequence), el("a", { href: `#/policy/version/${v.sequence}` }, v.summary), v.author, v.approver ?? "Not needed", when(v.published)));
  return [
    head(`Version ${active.sequence} is active`, [`"${active.summary}", by ${active.author}${active.approver ? `, approved by ${active.approver}` : ""}, `, when(active.published), "."], ...(edit ? [edit] : [])),
    model ? routes(model) : problem(new Error("The active policy no longer compiles here. Check the files that it refers to.")),
    el("section", {}, el("h2", {}, "Policy text"), code(active.text)),
    el("section", {}, el("h2", {}, "Versions"), el("p", { class: "lead" }, "Open a version to see what it changed, or to propose it again."), table(["Version", "Change", "Author", "Approved by", "Active since"], rows, "Versions")),
  ];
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
  return el(
    "section",
    {},
    el("h2", {}, "What protects each route?"),
    el("p", { class: "lead" }, `${plural(shared, "rule")} for all routes, ${plural(exceptions, "exception")} and ${plural(model.tests?.length ?? 0, "test")}.`),
    table(["Route", "Matches", "Upstream", "CRS", "Own rules", "Rate limits", "If inspection fails"], rows, "Routes"),
  );
}

async function version(number) {
  const { version: shown } = await api("GET", `versions/${number}`);
  const [before, { version: active }] = await Promise.all([number > 1 ? api("GET", `versions/${number - 1}`) : null, api("GET", "policy")]);
  const old = shown.sequence !== active.sequence;
  const again =
    old &&
    can("editor") &&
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
          saveDraft();
          go("policy/edit");
        },
      },
      "Propose this version again",
    );
  return [
    el("a", { href: "#/policy" }, "All versions"),
    head(`Version ${shown.sequence}: ${shown.summary}`, [`By ${shown.author}${shown.approver ? `, approved by ${shown.approver}` : ""}, `, when(shown.published), old ? "." : ". This version is active."], ...(again ? [again] : [])),
    before ? el("section", {}, el("h2", {}, `Changes since version ${number - 1}`), difference(before.version.text, shown.text)) : null,
    el("section", {}, el("h2", {}, "Full text"), code(shown.text)),
  ].filter(Boolean);
}

async function editor() {
  if (!can("editor")) return [head("Change the policy"), empty("Your account cannot propose changes.", "An administrator of the host can give it the editor role.")];
  const { version: active } = await api("GET", "policy");
  if (!currentDraft()?.changed) draft = { author: me(), base: active.sequence, from: active.text, text: active.text, summary: "", changed: false };
  const gutter = el("pre", { "aria-hidden": "true" });
  const area = el("textarea", { id: "policy-text", spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", "aria-label": "Policy text", value: draft.text });
  const summary = el("input", { id: "summary", maxlength: 200, placeholder: "Put the login limit in shadow mode", value: draft.summary, oninput: () => ((draft.summary = summary.value), saveDraft()) });
  const result = el("div", { "aria-live": "polite" });
  const changes = el("div");
  const count = () => {
    const lines = draft.text.split("\n").length;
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
  const check = action("Check", run(async () => {
    const { model } = await api("POST", "policy/check", { text: draft.text });
    result.replaceChildren(el("p", { class: "hint" }, state("good", `The policy compiles and ${plural(model.tests?.length ?? 0, "test")} passed.`)));
  }));
  const propose = action("Propose change", run(async () => {
    if (!draft.summary.trim()) {
      result.replaceChildren(problem(new Error("Say in one line what the change does, so the approver knows what to look for.")));
      summary.focus();
      return;
    }
    const { base, summary: title, text } = draft;
    const { proposal } = await api("POST", "proposals", { base, summary: title.trim(), text });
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
    el("div", { class: "editor" }, gutter, area),
    el("div", {}, el("label", { for: "summary" }, "What does this change do?"), summary),
    result,
    el("div", { class: "row" }, propose, check, discard),
    el("section", {}, el("h2", {}, `Compared with version ${draft.base}`), changes),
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
    head("Changes", "A change becomes active when somebody other than its author approves it.", ...(can("editor") ? [el("a", { class: "button", href: "#/policy/edit" }, currentDraft()?.changed ? "Continue your draft" : "Change the policy")] : [])),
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
    el("section", {}, el("h2", {}, "What changes"), difference(base.text, p.text)),
  ];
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
  } else if (can("approver")) {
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
  "publish-failed": "Publication failed",
};

export async function audit() {
  const { entries } = await api("GET", "audit");
  const rows = entries.map((e) => {
    const linked = ["propose", "approve", "reject", "withdraw", "publish-failed"].includes(e.action);
    return row(when(e.time), e.who, ACTIONS[e.action] ?? e.action, el("span", {}, linked ? el("a", { href: `#/changes/${e.target}` }, `Change ${e.target}`) : null, linked && e.detail ? ", " : "", e.detail ?? ""), mono(e.peer ?? "host"));
  });
  return [head("Audit log", "The latest 200 actions in these pages and the API. The full log is the file audit.jsonl in the state directory."), table(["Time", "Who", "Action", "Subject", "From"], rows, "Audit log")];
}

// Policy text and differences.

const line = (number, sign, text, kind) => el("div", { class: kind }, el("i", {}, number), el("span", {}, sign), el("span", {}, text));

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
