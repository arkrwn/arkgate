// The Rules page: the rules of the policy as one ordered list. The order in
// the text is the priority, so the list is the text. Every change writes the
// draft, and nothing reaches a proxy before it is proposed and approved.
import { api, el, may } from "/app.js";
import { spark } from "/charts.js";
import { openBuilder } from "/builder.js";
import { calm, confirmDialog, empty, field, head, icon, iconButton, listControls, notice, numbers, plural, state, tabBar } from "/parts.js";
import { draftWork } from "/draft-work.js";
import { limits } from "/limits.js";
import { packs } from "/packs.js";
import { traps } from "/traps.js";
import { ask } from "/query.js";
import { openEvents } from "/traffic.js";
import {
  Refused, conditionText, duplicateRule, exceptionsOf, freeName, groups, insertRule, moveMany, proposeName, removeMany,
  replaceRule, ruleBody, ruleFromNode, ruleFromText, scan, setEnforce, setOffMany, soleRule,
} from "/rule-order.js";

const KINDS = { block: ["bad", "Block"], respond: ["warn", "Respond"], divert: ["decoy", "Divert"] };
const HELP = "Rules run from top to bottom, the ones for every request first, and the first one that acts ends the request.";

const helpers = {
  parse: (text) => ruleFromText(text),
  sole: (text) => ({ name: soleRule(text).name }),
  propose: proposeName,
};

/** The requests that rules acted on in the last day, by group and reason. */
const course = () => ask({ last: 86400, group: "cause", filters: [{ field: "decision", op: "is_not", values: ["allow"] }] }, true);

const collapse = (text) => text.replace(/\s+/g, " ").trim();

/** The requests of the last day with a reason, in a route or anywhere, as the values of a course. */
const courseIn = (day) => {
  const length = day ? Math.round((day.last - day.first) / day.step) + 1 : 0;
  return (reason, route) => {
    const values = new Array(length).fill(0);
    for (const g of day?.groups ?? []) {
      const [where, why] = (g.name ?? "").split("\n");
      if (why === reason && (!route || where === route)) g.values.forEach((value, at) => (values[at] += value));
    }
    return values;
  };
};

export async function rules(_parts, question) {
  const policy = await api("GET", "policy");
  const day = await course().catch(() => null);
  const editor = may("propose");
  const active = policy.version;
  const asked = new URLSearchParams(question ?? "").get("tab");
  const tab = asked === "limits" || asked === "packs" || asked === "traps" ? asked : "rules";
  const tabs = tabBar("Rules, rate limits, packs and traps", [{ key: "rules", label: "Rules", href: "#/rules" }, { key: "limits", label: "Rate limits", href: "#/rules?tab=limits" }, { key: "packs", label: "Packs", href: "#/rules?tab=packs" }, { key: "traps", label: "Traps", href: "#/rules?tab=traps" }], tab);
  const courseOf = courseIn(day);
  if (tab === "limits") return limits({ policy, editor, question, day, courseOf, tabs });
  if (tab === "packs") return packs({ policy, editor, question, day, courseOf, tabs });
  if (tab === "traps") return traps({ policy, editor, day, courseOf, tabs });
  const selected = new Set();
  const work = draftWork({ active, editor, paint: () => paint(), reset: () => selected.clear(), settled: () => paintHead() });
  const { here, live, warnings, barHolder, notify, change, failed, attempt } = work;
  const paintBar = () => work.paintBar();
  here.info = new WeakMap();

  // What a rule is, in words, read from its own text.
  const describe = (rec) => {
    const known = here.info.get(rec);
    if (known) return known;
    let made;
    try {
      const rule = ruleFromNode(here.sc.view, rec.node, { loose: true });
      made = { rule, summary: conditionText(rule.when), kind: rule.action.kind, reason: rule.action.reason, mode: rule.mode };
    } catch {
      made = { rule: null, summary: "The text of this rule has parts that the list does not read. Open it as text.", kind: rec.kind, reason: "", mode: rec.mode };
    }
    here.info.set(rec, made);
    return made;
  };
  // The list, as a flat order of rows in groups.
  const holder = el("div", { class: "rule-groups" });
  const noteHolder = el("div");
  const bulkHolder = el("div");
  const headHolder = el("div");
  const panel = el("section", { class: "panel rules-panel" });
  let list = null;
  let drag = null;

  const rowsOf = () => (here.sc ? groups(here.sc) : []);
  const everything = () => rowsOf().flatMap((g) => g.rules.map((rec, at) => ({ rec, at, scope: g.scope })));
  const counts = () => {
    const all = everything();
    const off = all.filter(({ rec }) => rec.off).length;
    const shadow = all.filter(({ rec }) => !rec.off && describe(rec).mode === "shadow").length;
    return { all: all.length, global: all.filter(({ scope }) => scope === null).length, off, shadow };
  };

  const positionText = (name) => {
    for (const g of rowsOf()) {
      const at = g.rules.findIndex((rec) => rec.name === name);
      if (at >= 0) return `position ${at + 1} of ${g.rules.length} in ${g.scope === null ? "Every request" : `route ${g.scope}`}`;
    }
    return "";
  };
  const land = (name) => {
    requestAnimationFrame(() => {
      const row = holder.querySelector(`li[data-rule="${CSS.escape(name)}"]`);
      if (!row) return;
      row.scrollIntoView({ block: "nearest" });
      if (!calm()) {
        row.classList.add("landed");
        setTimeout(() => row.classList.remove("landed"), 1400);
      }
    });
  };

  // One rule.
  const recOf = (name, at) => here.sc.rules.find((rec) => rec.name === name && (at === undefined || rec.start === at)) ?? here.sc.rules.find((rec) => rec.name === name);
  const toggle = (rec, on) => {
    const names = [{ name: rec.name, at: rec.start }];
    if (!on) {
      const hits = exceptionsOf(here.sc, rec.name).filter((one) => !one.off);
      if (hits.length) return askExceptions("Switch off", [rec.name], hits, "off", () => attempt(change((text) => setOffMany(setOffMany(text, hits.map((one) => ({ name: one.name })), true, "exception"), names, true))));
    }
    if (on && here.sc.rules.some((one) => one !== rec && one.name === rec.name)) return failed(new Refused(`Another rule is named ${rec.name}, so this one cannot be switched on.`));
    return attempt(change((text) => setOffMany(text, names, !on)).then(() => notify(`Rule ${rec.name} is ${on ? "on" : "off"}.`)));
  };
  const askExceptions = (label, names, hits, mode, go_) => {
    confirmDialog({
      title: mode === "remove" ? "Remove with its exceptions" : "Switch off with its exceptions",
      text: `${plural(hits.length, "exception")} name${hits.length === 1 ? "s" : ""} ${names.length === 1 ? "this rule" : "these rules"}. A policy where the rule is gone and the exception stays does not compile, so the exception ${mode === "remove" ? "is removed" : "is switched off"} with it.`,
      effects: hits.map((one) => `The exception ${one.name} for the rule ${one.rule}.`),
      label,
      kind: mode === "remove" ? "danger" : "main",
      work: async () => {
        await go_();
      },
    });
  };
  const copy = (rec) => {
    let made = "";
    return attempt(change((text, sc) => duplicateRule(text, rec.name, (made = freeName(sc, rec.name)), { at: rec.start })).then(() => {
      notify(`Rule ${rec.name} was copied as ${made}, ${positionText(made)}.`);
      land(made);
    }));
  };
  const remove = (recs) => {
    const hits = recs.flatMap((rec) => exceptionsOf(here.sc, rec.name).filter((one) => !one.off));
    const names = recs.map((rec) => rec.name);
    confirmDialog({
      title: recs.length === 1 ? `Remove rule ${recs[0].name}` : `Remove ${recs.length} rules`,
      text: `${recs.length === 1 ? "The rule is" : "The rules are"} taken out of your draft. The policy that runs does not change until the draft is approved.`,
      effects: [...(recs.length === 1 ? [] : names.slice(0, 5).map((name) => `The rule ${name}.`)), ...(recs.length > 5 ? [`And ${recs.length - 5} more.`] : []), ...hits.map((one) => `The exception ${one.name} names a rule that goes, so it is removed too.`)],
      label: recs.length === 1 ? "Remove rule" : `Remove ${recs.length} rules`,
      kind: "danger",
      work: async () => {
        await change((text) => removeMany(removeMany(text, hits.map((one) => ({ name: one.name })), "exception"), recs.map((rec) => ({ name: rec.name, at: rec.start }))));
        for (const rec of recs) selected.delete(rec.name);
        paint();
        notify(`${plural(recs.length, "rule")} removed.`);
      },
    });
  };
  const scopesFor = () => groups(here.sc).map((g) => ({ route: g.scope ?? "", label: g.scope === null ? "Every request" : `Route ${g.scope}`, rules: g.rules.map((rec) => rec.name) }));
  const edit = (rec) => {
    const found = describe(rec);
    openBuilder({
      model: null,
      rule: found.rule ?? { id: rec.name, mode: rec.mode, when: { path: { prefix: "/" } }, action: { kind: "block", status: 403, reason: "REASON" } },
      route: rec.scope ?? "",
      scopes: scopesFor(),
      helpers,
      raw: ruleBody(here.sc, rec),
      done: async (_made, _route, replaces, extra) => {
        await change((text) => replaceRule(text, replaces ?? rec.name, extra.text, { at: rec.start }));
        const name = soleRule(extra.text).name;
        notify(`Rule ${name} was changed.`);
        land(name);
      },
    });
  };
  const add = (scope = "") => {
    openBuilder({
      model: null,
      route: scope ?? "",
      scopes: scopesFor(),
      helpers,
      done: async (made, route, _replaces, extra) => {
        const name = made?.id ?? soleRule(extra.text).name;
        await change((text) => insertRule(text, extra.text, { scope: route || null, before: extra.before }));
        notify(`Rule ${name} added at ${positionText(name)}.`);
        here.note = soleRule(extra.text).mode === "shadow" ? name : null;
        paintNote();
        land(name);
      },
    });
  };

  // Where a rule or a set of rules goes: a group and a place in it.
  const moveTo = (recs, scope, before) =>
    change((text) => moveMany(text, recs.map((rec) => ({ name: rec.name, at: rec.start })), { scope, before })).then(() => {
      notify(`${recs.length === 1 ? `Rule ${recs[0].name}` : plural(recs.length, "rule")} moved to ${positionText(recs[0].name)}.`);
      land(recs[0].name);
    });
  const moveDialog = (recs) => {
    const there = scopesFor();
    const scope = el("select", { id: "move-scope" }, there.map((one) => el("option", { value: one.route }, one.label)));
    scope.value = recs.length === 1 ? (recs[0].scope ?? "") : "";
    const place = el("select", { id: "move-place" });
    const names = new Set(recs.map((rec) => rec.name));
    const draw = () => {
      const rules_ = there.find((one) => one.route === scope.value)?.rules.filter((name) => !names.has(name)) ?? [];
      place.replaceChildren(...[["last", "Last"], ["first", "First"], ...rules_.map((name) => [`before:${name}`, `Before ${name}`])].map(([key, label]) => el("option", { value: key }, label)));
      if (recs.length === 1 && scope.value === (recs[0].scope ?? "")) place.value = "last";
    };
    scope.addEventListener("change", draw);
    draw();
    confirmDialog({
      title: recs.length === 1 ? `Move rule ${recs[0].name}` : `Move ${recs.length} rules`,
      text: "A rule moved into a route keeps working only if its conditions are allowed there. The admin role checks it.",
      fields: el("div", { class: "row" }, field("move-scope", "Group", scope), field("move-place", "Position", place)),
      label: "Move",
      work: async () => {
        const rules_ = there.find((one) => one.route === scope.value)?.rules.filter((name) => !names.has(name)) ?? [];
        const key = place.value;
        const before = key === "first" ? (rules_[0] ?? null) : key.startsWith("before:") ? key.slice(7) : null;
        await moveTo(recs, scope.value || null, before);
      },
    });
  };

  // The rows.
  const matches = (rec, scope) => {
    const s = list.state;
    const found = describe(rec);
    if (s.scope && (s.scope === "~every" ? scope !== null : scope !== s.scope)) return false;
    if (s.action && found.kind !== s.action) return false;
    if (s.state === "off" && !rec.off) return false;
    if (s.state === "on" && rec.off) return false;
    if (s.state === "shadow" && (rec.off || found.mode !== "shadow")) return false;
    const q = s.q.toLowerCase();
    return !q || [rec.name, scope, found.summary, found.reason].filter(Boolean).join(" ").toLowerCase().includes(q);
  };

  const rowNode = (rec, at, total, scope, found) => {
    const label = rec.name;
    const sw = editor
      ? el("button", {
          type: "button", class: "rule-switch", role: "switch", "aria-checked": String(!rec.off), "aria-label": `Rule ${label} is ${rec.off ? "off" : "on"}`, title: rec.off ? "Switch on" : "Switch off",
          onclick: () => toggle(rec, rec.off),
        })
      : state(rec.off ? "" : "good", rec.off ? "Off" : "On");
    const kind = found.mode === "shadow" ? state("shadow", "Records only") : state(...(KINDS[found.kind] ?? ["", found.kind ?? "Rule"]));
    if (found.mode === "shadow") kind.title = `Would ${found.kind ?? "act"}`;
    const values = courseOf(found.reason, scope);
    const total_ = values.reduce((sum, value) => sum + value, 0);
    const picked = el("input", { type: "checkbox", "aria-label": `Select rule ${label}`, checked: selected.has(rec.name), onchange: (event) => (event.target.checked ? selected.add(rec.name) : selected.delete(rec.name), paintBulk()) });
    const handle = el("button", {
      type: "button", class: "rule-handle", "aria-label": `Move rule ${label}, now ${at + 1} of ${total}`, "aria-describedby": "rules-help-drag", title: "Drag, or press Space and use the arrow keys",
      "data-handle": rec.name,
    }, icon("grip"));
    return el(
      "li",
      { class: `rule-row${rec.off ? " off" : ""}`, "data-rule": rec.name, "data-state": rec.off ? "off" : found.mode === "shadow" ? "shadow" : "on" },
      editor ? el("span", { class: "rule-pick" }, picked) : null,
      editor ? handle : null,
      el("span", { class: "rule-pos", "aria-label": `Position ${at + 1}` }, String(at + 1)),
      el("span", { class: "rule-sw" }, sw),
      el("span", { class: "rule-body" }, el("strong", { class: "rule-name" }, rec.name), el("span", { class: "rule-when mono" }, found.summary)),
      el("span", { class: "rule-kind" }, kind),
      el("span", { class: "course rule-course", "data-mark": found.mode === "shadow" ? "shadow" : "block" }, day && total_ ? spark(values) : el("span", { class: "no-course", "aria-hidden": "true" }), el("button", { type: "button", class: "plain", "aria-label": `${numbers.format(total_)} requests of the last 24 hours with the reason ${found.reason}. Show them`, onclick: () => openEvents("reason", found.reason), disabled: !found.reason }, day ? numbers.format(total_) : "-")),
      editor
        ? el(
            "span",
            { class: "rule-actions" },
            Object.assign(iconButton("edit", rec.off ? `Switch rule ${label} on to change it` : `Change rule ${label}`, () => edit(rec)), { disabled: rec.off }),
            iconButton("copy", `Copy rule ${label}`, () => copy(rec)),
            iconButton("reorder", `Move rule ${label} to another place`, () => moveDialog([rec])),
            iconButton("trash", `Remove rule ${label}`, () => remove([rec]), "danger"),
          )
        : null,
    );
  };

  const paint = () => {
    if (!here.sc) return;
    const all = rowsOf();
    const total = everything().length;
    let shown = 0;
    const out = [];
    for (const g of all) {
      const visible = g.rules.map((rec, at) => ({ rec, at })).filter(({ rec }) => matches(rec, g.scope));
      shown += visible.length;
      // A group without a rule stays when nothing hides it, so there is a place to drop a rule.
      if (!visible.length && (list.active() || !editor)) continue;
      const nodes = visible.map(({ rec, at }) => rowNode(rec, at, g.rules.length, g.scope, describe(rec)));
      const title = g.scope === null ? "Every request" : g.scope;
      out.push(
        el(
          "section",
          { class: `rule-group${g.rules.length ? "" : " bare"}`, "data-scope": g.scope ?? "" },
          el(
            "div",
            { class: "rule-group-head" },
            el("h2", {}, title),
            el("span", { class: "soft" }, g.scope === null ? "runs first" : "route", " · ", plural(g.rules.length, "rule")),
            editor ? iconButton("plus", g.scope === null ? "Add a rule for every request" : `Add a rule to route ${g.scope}`, () => add(g.scope ?? "")) : null,
          ),
          el("ul", { class: "rule-list", "aria-label": `Rules of ${title}` }, nodes),
        ),
      );
    }
    list.count(shown, total);
    holder.replaceChildren(...(shown || !total ? out : [list.none(total, null)]));
    if (!total) holder.replaceChildren(empty("No rule yet", "A rule says what to look for in a request and what to do about it.", editor ? el("button", { type: "button", class: "main", onclick: () => add("") }, icon("plus"), "New rule") : null));
    paintBulk();
    paintHead();
    paintNote();
    paintBar();
  };

  const sentence = () => {
    const n = counts();
    if (!n.all) return "No rule yet.";
    const parts = [`${n.global || "none"} for every request`, `${n.all - n.global || "none"} in routes`];
    const marks = [n.shadow ? `${n.shadow} only ${n.shadow === 1 ? "records" : "record"}` : "", n.off ? `${n.off} switched off` : ""].filter(Boolean);
    return `${plural(n.all, "rule")}: ${parts.join(", ")}${marks.length ? `. ${marks.join(", ")}` : ""}.`;
  };
  const paintHead = () => {
    headHolder.replaceChildren(head("Rules", sentence(), editor ? el("button", { type: "button", class: "main", onclick: () => add("") }, icon("plus"), "New rule") : null));
  };

  // After a save: a rule that only records says so, with the one action that makes it act.
  const paintNote = () => {
    const rec = here.note ? here.sc?.rules.find((one) => one.name === here.note) : null;
    if (!rec || rec.off || rec.mode !== "shadow") {
      here.note = null;
      return noteHolder.replaceChildren();
    }
    const name = rec.name;
    noteHolder.replaceChildren(
      el(
        "div",
        { class: "notice warn rule-note", role: "status", id: "rule-note" },
        icon("warn"),
        el("div", {}, el("strong", {}, `Rule ${name} only records.`), " It writes down what it would do and does not stop any request."),
        el(
          "span",
          { class: "row" },
          el("button", { type: "button", class: "main", onclick: () => attempt(change((text) => setEnforce(text, name)).then(() => notify(`Rule ${name} now acts on requests.`))) }, "Make it act"),
          iconButton("close", "Dismiss", () => ((here.note = null), paintNote())),
        ),
      ),
    );
  };

  // Several rules at once.
  const paintBulk = () => {
    if (!editor) return;
    const names = [...selected].filter((name) => here.sc?.rules.some((rec) => rec.name === name));
    const recs = names.map((name) => recOf(name)).filter(Boolean).sort((a, b) => a.start - b.start);
    const visible = [...holder.querySelectorAll(".rule-pick input")];
    const master = document.getElementById("rules-all");
    if (master) {
      master.checked = visible.length > 0 && visible.every((box) => box.checked);
      master.indeterminate = !master.checked && visible.some((box) => box.checked);
    }
    if (!recs.length) return bulkHolder.replaceChildren();
    const on = recs.filter((rec) => rec.off);
    const offs = recs.filter((rec) => !rec.off);
    bulkHolder.replaceChildren(
      el(
        "div",
        { class: "bulk-bar", role: "region", "aria-label": "Selected rules" },
        el("strong", {}, `${recs.length} selected`),
        el("span", { class: "row" },
          el("button", { type: "button", disabled: !on.length, onclick: () => attempt(change((text) => setOffMany(text, on.map((rec) => ({ name: rec.name, at: rec.start })), false)).then(() => notify(`${plural(on.length, "rule")} on.`))) }, "Switch on"),
          el("button", { type: "button", disabled: !offs.length, onclick: () => {
            const hits = offs.flatMap((rec) => exceptionsOf(here.sc, rec.name).filter((one) => !one.off));
            const go_ = () => attempt(change((text) => setOffMany(setOffMany(text, hits.map((one) => ({ name: one.name })), true, "exception"), offs.map((rec) => ({ name: rec.name, at: rec.start })), true)).then(() => notify(`${plural(offs.length, "rule")} off.`)));
            if (hits.length) askExceptions("Switch off", offs.map((rec) => rec.name), hits, "off", go_);
            else go_();
          } }, "Switch off"),
          el("button", { type: "button", onclick: () => moveDialog(recs) }, icon("reorder"), "Move to"),
          el("button", { type: "button", class: "danger", onclick: () => remove(recs) }, icon("trash"), "Remove"),
          iconButton("close", "Clear the selection", () => (selected.clear(), paint())),
        ),
      ),
    );
  };

  // Drag by a handle, with a pointer or with the keyboard. Both end in one move.
  const gapsOf = (moving) => {
    const out = [];
    for (const group of holder.querySelectorAll(".rule-group")) {
      const ul = group.querySelector("ul");
      const scope = group.dataset.scope || null;
      const rows = [...ul.querySelectorAll("li.rule-row")];
      for (const row of rows) if (row !== moving) out.push({ scope, before: row.dataset.rule, row, ul });
      out.push({ scope, before: null, row: null, ul });
    }
    return out;
  };
  const edge = (gap, scroll) => {
    const box = (gap.row ?? gap.ul).getBoundingClientRect();
    return (gap.row ? box.top : box.bottom) + scroll;
  };
  const line = el("div", { class: "rule-drop", hidden: true });
  const showLine = (gap) => {
    const scroll = scrollY;
    const wrap = panel.getBoundingClientRect();
    const ul = gap.ul.getBoundingClientRect();
    line.hidden = false;
    line.style.top = `${edge(gap, scroll) - scroll - wrap.top}px`;
    line.style.left = `${ul.left - wrap.left}px`;
    line.style.width = `${ul.width}px`;
  };
  const spot = (gap, moving) => {
    const group = rowsOf().find((g) => g.scope === gap.scope);
    const others = group.rules.filter((rec) => rec.name !== moving);
    const at = gap.before ? others.findIndex((rec) => rec.name === gap.before) : others.length;
    return { at: at + 1, of: others.length + 1, title: gap.scope === null ? "Every request" : `route ${gap.scope}` };
  };
  const finish = (gap, name) => {
    line.hidden = true;
    const rec = recOf(name);
    const row = holder.querySelector(`li[data-rule="${CSS.escape(name)}"]`);
    // The place it has now: before the row that follows it, in its own group.
    const next = row?.nextElementSibling?.dataset?.rule ?? null;
    const scope = row?.closest(".rule-group")?.dataset.scope || null;
    if (rec && gap.scope === scope && gap.before === next) return;
    attempt(moveTo([rec], gap.scope, gap.before)).then(() => holder.querySelector(`[data-handle="${CSS.escape(name)}"]`)?.focus());
  };

  const startPointer = (event, handle) => {
    if (event.button !== 0 || drag) return;
    const row = handle.closest("li");
    const name = row.dataset.rule;
    const gaps = gapsOf(row);
    const start = { y: event.clientY + scrollY, x: event.clientX };
    let target = null;
    let moved = false;
    let frame = 0;
    let last = event;
    handle.setPointerCapture(event.pointerId);
    // The edges of the gaps are read once, in the page's own coordinates, so that moving costs no layout.
    const edges = gaps.map((gap) => edge(gap, scrollY));
    const update = () => {
      frame = 0;
      const y = last.clientY + scrollY;
      if (!moved && Math.abs(y - start.y) < 4 && Math.abs(last.clientX - start.x) < 4) return;
      if (!moved) {
        moved = true;
        row.classList.add("lifted");
        document.body.classList.add("dragging");
        drag = { name };
      }
      row.style.transform = `translateY(${y - start.y}px)`;
      let best = 0;
      for (let i = 1; i < edges.length; i += 1) if (Math.abs(edges[i] - y) < Math.abs(edges[best] - y)) best = i;
      if (gaps[best] !== target) {
        target = gaps[best];
        showLine(target);
      }
      const room = 72;
      if (last.clientY < room) scrollBy(0, -Math.ceil((room - last.clientY) / 4));
      else if (last.clientY > innerHeight - room) scrollBy(0, Math.ceil((last.clientY - innerHeight + room) / 4));
      if (last.clientY < room || last.clientY > innerHeight - room) frame = requestAnimationFrame(update);
    };
    const move = (e) => {
      if (e.pointerId !== event.pointerId) return;
      last = e;
      if (!frame) frame = requestAnimationFrame(update);
    };
    const end = (e, drop) => {
      removeEventListener("pointermove", move, true);
      removeEventListener("pointerup", up, true);
      removeEventListener("pointercancel", cancel, true);
      removeEventListener("blur", cancel);
      document.removeEventListener("keydown", escape, true);
      cancelAnimationFrame(frame);
      if (handle.hasPointerCapture?.(e.pointerId)) handle.releasePointerCapture(e.pointerId);
      row.classList.remove("lifted");
      row.style.transform = "";
      document.body.classList.remove("dragging");
      line.hidden = true;
      drag = null;
      // A list that was drawn again while the row was held has other rows and gaps: nothing is moved then.
      if (drop && moved && target && row.isConnected) finish(target, name);
    };
    const mine = (e) => e.pointerId === undefined || e.pointerId === event.pointerId;
    const up = (e) => mine(e) && end(e, true);
    const cancel = (e) => mine(e) && end(e, false);
    const escape = (e) => e.key === "Escape" && end(e, false);
    // The list is drawn again when an answer of the server comes, and the handle goes with it. The window hears
    // the pointer wherever it is, so a row never stays lifted and the next drag is not refused.
    addEventListener("pointermove", move, true);
    addEventListener("pointerup", up, true);
    addEventListener("pointercancel", cancel, true);
    addEventListener("blur", cancel);
    document.addEventListener("keydown", escape, true);
  };

  const startKeys = (handle) => {
    if (drag) return;
    const row = handle.closest("li");
    const name = row.dataset.rule;
    const stops = gapsOf(row);
    // The place where the rule is now is one stop: before the row that follows it.
    const next = row.nextElementSibling?.dataset?.rule ?? null;
    const scope = row.closest(".rule-group")?.dataset.scope || null;
    let at = Math.max(0, stops.findIndex((gap) => gap.scope === scope && gap.before === next));
    const home = at;
    drag = { name, keys: true };
    row.classList.add("lifted", "lifted-keys");
    const say_ = () => {
      const where = spot(stops[at], name);
      notify(at === home ? `Rule ${name} is at position ${where.at} of ${where.of} in ${where.title}. Arrow keys move it, Space drops it, Escape cancels.` : `Position ${where.at} of ${where.of} in ${where.title}. Space drops it, Escape cancels.`);
    };
    const place = () => {
      showLine(stops[at]);
      say_();
    };
    const stop = () => {
      handle.removeEventListener("keydown", keys);
      handle.removeEventListener("blur", cancel);
      row.classList.remove("lifted", "lifted-keys");
      line.hidden = true;
      drag = null;
    };
    const cancel = () => {
      stop();
      notify(`Moving rule ${name} was cancelled.`);
    };
    const keys = (event) => {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        at = Math.min(stops.length - 1, Math.max(0, at + (event.key === "ArrowDown" ? 1 : -1)));
        place();
      } else if (event.key === "Home" || event.key === "End") {
        event.preventDefault();
        at = event.key === "Home" ? 0 : stops.length - 1;
        place();
      } else if (event.key === " " || event.key === "Enter") {
        event.preventDefault();
        const gap = stops[at];
        stop();
        if (at === home) return notify(`Rule ${name} stays where it is.`);
        finish(gap, name);
      } else if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        cancel();
      } else if (event.key === "Tab") cancel();
    };
    handle.addEventListener("keydown", keys);
    handle.addEventListener("blur", cancel);
    place();
  };

  holder.addEventListener("pointerdown", (event) => {
    const handle = event.target.closest?.(".rule-handle");
    if (handle) startPointer(event, handle);
  });
  holder.addEventListener("keydown", (event) => {
    const handle = event.target.closest?.(".rule-handle");
    if (handle && (event.key === " " || event.key === "Enter") && !drag) {
      event.preventDefault();
      startKeys(handle);
    }
  });

  // The controls above the list.
  const scopeOptions = [["", "Any group"], ["~every", "Every request"], ...(here.sc?.routes ?? []).filter((route) => route.name && !route.off).map((route) => [route.name, `Route ${route.name}`])];
  list = listControls({
    path: "rules", question, label: "rules",
    filters: [
      { key: "scope", label: "Group", options: scopeOptions },
      { key: "action", label: "Action", options: [["", "Any action"], ["block", "Block"], ["respond", "Respond"], ["divert", "Divert"]] },
      { key: "state", label: "State", options: [["", "Any state"], ["on", "On"], ["off", "Off"], ["shadow", "Records only"]] },
    ],
    placeholder: "Search rules",
    change: () => paint(),
  });
  const master = editor
    ? el("label", { class: "rules-all" }, el("input", { type: "checkbox", id: "rules-all", "aria-label": "Select all shown rules", onchange: (event) => {
        for (const row of holder.querySelectorAll("li.rule-row")) (event.target.checked ? selected.add(row.dataset.rule) : selected.delete(row.dataset.rule));
        for (const box of holder.querySelectorAll(".rule-pick input")) box.checked = event.target.checked;
        paintBulk();
      } }))
    : null;

  if (here.broken) {
    paintHead();
    return [headHolder, tabs, notice("bad", `The text of the policy cannot be read as a list of rules: ${here.broken}. Open the text to repair it.`), el("a", { class: "button", href: editor ? "#/policy/edit" : "#/policy?tab=text" }, "Open the text")];
  }
  // `append` writes a null as the word, so what a viewer does not get is left out here.
  const parts = [
    el("div", { class: "rules-top" }, master, list.bar),
    bulkHolder,
    el("p", { class: "rules-help soft", id: "rules-help" }, icon("info"), HELP),
    editor ? el("p", { class: "visually-hidden", id: "rules-help-drag" }, "Press Space to lift this rule, the arrow keys to move it, Space to drop it and Escape to cancel.") : null,
    holder,
    line,
  ];
  panel.append(...parts.filter(Boolean));
  paint();
  return [headHolder, tabs, noteHolder, barHolder, warnings, panel, live];
}
