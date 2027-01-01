// The Rate limits tab of the Rules page: every rate limit of the policy by
// its route. A change writes the draft, and nothing reaches a proxy before it
// is proposed and approved.
import { el } from "/app.js";
import { spark } from "/charts.js";
import { draftWork } from "/draft-work.js";
import { openLimitForm } from "/limit-form.js";
import { confirmDialog, empty, head, icon, iconButton, listControls, notice, numbers, plural, state } from "/parts.js";
import { openEvents } from "/traffic.js";
import {
  conditionText, duplicateLimit, freeLimitName, insertLimit, keyText, limitFromNode, limitFromText, limitGroups, removeLimits, replaceLimit, ruleBody, setLimitsOff, soleLimit,
} from "/rule-order.js";

const KINDS = { block: ["bad", "Block"], respond: ["warn", "Respond"], divert: ["decoy", "Divert"] };
const HELP = "A rate limit counts the requests of its route and acts on the ones over the limit. Every limit of a route counts by itself.";
const UNIT = { ms: "ms", s: "s", m: "min", h: "h" };
/** `"1m"` as `1 min`, for the eye. */
const span = (per) => {
  const found = /^(\d+)(ms|s|m|h)$/.exec(per ?? "");
  return found ? `${numbers.format(Number(found[1]))} ${UNIT[found[2]]}` : (per ?? "");
};

/**
 * `policy` is the active policy, `courseOf(reason, route)` the requests of the
 * last day with a reason, `day` whether there is such a course, `tabs` the bar
 * that leads back to the rules.
 */
export function limits({ policy, editor, question, day, courseOf, tabs }) {
  const active = policy.version;
  const work = draftWork({ active, editor, paint: () => paint(), settled: () => paintHead() });
  const { here, live, warnings, barHolder, notify, change, attempt } = work;
  const info = new WeakMap();
  const holder = el("div", { class: "rule-groups" });
  const headHolder = el("div");
  const panel = el("section", { class: `panel rules-panel limits-panel${editor ? "" : " viewing"}` });
  let list = null;

  // What a rate limit is, in words, read from its own text.
  const describe = (rec) => {
    const known = info.get(rec);
    if (known) return known;
    let made;
    try {
      const limit = limitFromNode(here.sc.view, rec.node, { loose: true });
      const by = `by ${keyText(limit.keys)}`;
      const only = limit.when ? `only when ${conditionText(limit.when)}` : "every request";
      made = { limit, summary: `${only}, ${by}`, kind: limit.action.kind, reason: limit.action.reason, mode: limit.mode, rate: `${numbers.format(limit.limit)} in ${span(limit.per)}`, burst: limit.burst, scope: limit.scope };
    } catch {
      made = { limit: null, summary: "The text of this rate limit has parts that the list does not read. Open it as text.", kind: rec.kind, reason: "", mode: rec.mode, rate: "", burst: 0, scope: "" };
    }
    info.set(rec, made);
    return made;
  };
  const groupsNow = () => (here.sc ? limitGroups(here.sc) : []);
  const everything = () => groupsNow().flatMap((g) => g.limits.map((rec) => ({ rec, scope: g.scope })));
  const routeNames = () => groupsNow().map((g) => g.scope);
  const takenNames = () => new Set(here.sc.limits.map((one) => one.name));
  const land = (name) => {
    requestAnimationFrame(() => holder.querySelector(`li[data-limit="${CSS.escape(name)}"]`)?.scrollIntoView({ block: "nearest" }));
  };

  // One rate limit.
  const helpers = { parse: (text) => limitFromText(text), sole: (text) => soleLimit(text) };
  const add = (scope) => {
    openLimitForm({
      limit: null, route: scope ?? routeNames()[0], routes: routeNames(), taken: takenNames(), ...helpers,
      done: async (route, text, name) => {
        await change((before) => insertLimit(before, text, { scope: route }));
        notify(`Rate limit ${name} added to route ${route}.`);
        land(name);
      },
    });
  };
  const edit = (rec) => {
    const found = describe(rec);
    openLimitForm({
      limit: found.limit ?? { id: rec.name, mode: rec.mode, when: null, keys: [{ kind: "client-ip" }], limit: 60, per: "1m", burst: 0, scope: "local", "on-store-error": "local", action: { kind: "block", status: 429, reason: "" } },
      route: rec.scope, routes: routeNames(), taken: takenNames(), raw: ruleBody(here.sc, rec), ...helpers,
      done: async (_route, text, name) => {
        await change((before) => replaceLimit(before, rec.name, text, { at: rec.start }));
        notify(`Rate limit ${name} was changed.`);
        land(name);
      },
    });
  };
  const toggle = (rec, on) => attempt(change((text) => setLimitsOff(text, [{ name: rec.name, at: rec.start }], !on)).then(() => notify(`Rate limit ${rec.name} is ${on ? "on" : "off"}.`)));
  const copy = (rec) => {
    let made = "";
    return attempt(change((text, sc) => duplicateLimit(text, rec.name, (made = freeLimitName(sc, rec.name)), { at: rec.start })).then(() => {
      notify(`Rate limit ${rec.name} was copied as ${made}.`);
      land(made);
    }));
  };
  const remove = (rec) => {
    confirmDialog({
      title: `Remove rate limit ${rec.name}`,
      text: "The rate limit is taken out of your draft. The policy that runs does not change until the draft is approved.",
      label: "Remove rate limit",
      kind: "danger",
      work: async () => {
        await change((text) => removeLimits(text, [{ name: rec.name, at: rec.start }]));
        notify(`Rate limit ${rec.name} removed.`);
      },
    });
  };

  // The rows.
  const matches = (rec, scope) => {
    const s = list.state;
    const found = describe(rec);
    if (s.scope && scope !== s.scope) return false;
    if (s.state === "off" && !rec.off) return false;
    if (s.state === "on" && rec.off) return false;
    if (s.state === "shadow" && (rec.off || found.mode !== "shadow")) return false;
    const q = s.q.toLowerCase();
    return !q || [rec.name, scope, found.summary, found.reason, found.rate].filter(Boolean).join(" ").toLowerCase().includes(q);
  };
  const rowNode = (rec, scope, found) => {
    const label = rec.name;
    const sw = editor
      ? el("button", {
          type: "button", class: "rule-switch", role: "switch", "aria-checked": String(!rec.off), "aria-label": `Rate limit ${label} is ${rec.off ? "off" : "on"}`, title: rec.off ? "Switch on" : "Switch off",
          onclick: () => toggle(rec, rec.off),
        })
      : state(rec.off ? "" : "good", rec.off ? "Off" : "On");
    const kind = found.mode === "shadow" ? state("shadow", "Records only") : state(...(KINDS[found.kind] ?? ["", found.kind ?? "Limit"]));
    if (found.mode === "shadow") kind.title = `Would ${found.kind ?? "act"}`;
    const values = courseOf(found.reason, scope);
    const total = values.reduce((sum, value) => sum + value, 0);
    return el(
      "li",
      { class: `rule-row limit-row${rec.off ? " off" : ""}`, "data-limit": rec.name, "data-state": rec.off ? "off" : found.mode === "shadow" ? "shadow" : "on" },
      el("span", { class: "rule-sw" }, sw),
      el("span", { class: "rule-body" }, el("strong", { class: "rule-name" }, rec.name), el("span", { class: "rule-when" }, found.summary)),
      el(
        "span",
        { class: "limit-rate" },
        el("strong", { class: "mono" }, found.rate || "-"),
        el("span", { class: "soft" }, [found.burst ? `burst ${numbers.format(found.burst)}` : "", found.scope === "global" ? "all proxies together" : found.scope === "local" ? "each proxy" : ""].filter(Boolean).join(" · ")),
      ),
      el("span", { class: "rule-kind" }, kind),
      el("span", { class: "course rule-course", "data-mark": found.mode === "shadow" ? "shadow" : "block" }, day && total ? spark(values) : el("span", { class: "no-course", "aria-hidden": "true" }), el("button", { type: "button", class: "plain", "aria-label": `${numbers.format(total)} requests of the last 24 hours with the reason ${found.reason}. Show them`, onclick: () => openEvents("reason", found.reason), disabled: !found.reason }, day ? numbers.format(total) : "-")),
      editor
        ? el(
            "span",
            { class: "rule-actions" },
            Object.assign(iconButton("edit", rec.off ? `Switch rate limit ${label} on to change it` : `Change rate limit ${label}`, () => edit(rec)), { disabled: rec.off }),
            Object.assign(iconButton("copy", rec.off ? `Switch rate limit ${label} on to copy it` : `Copy rate limit ${label}`, () => copy(rec)), { disabled: rec.off }),
            iconButton("trash", `Remove rate limit ${label}`, () => remove(rec), "danger"),
          )
        : null,
    );
  };

  const sentence = () => {
    const all = everything();
    if (!all.length) return "No rate limit yet.";
    const off = all.filter(({ rec }) => rec.off).length;
    const shadow = all.filter(({ rec }) => !rec.off && describe(rec).mode === "shadow").length;
    const routes = new Set(all.map(({ scope }) => scope)).size;
    const marks = [shadow ? `${shadow} only ${shadow === 1 ? "records" : "record"}` : "", off ? `${off} switched off` : ""].filter(Boolean);
    return `${plural(all.length, "rate limit")} in ${plural(routes, "route")}${marks.length ? `. ${marks.join(", ")}` : ""}.`;
  };
  const canAdd = () => editor && routeNames().length > 0;
  const paintHead = () => {
    headHolder.replaceChildren(head("Rules", sentence(), canAdd() ? el("button", { type: "button", class: "main", onclick: () => add() }, icon("plus"), "New rate limit") : null));
  };
  const paint = () => {
    if (!here.sc) return;
    const all = groupsNow();
    const total = everything().length;
    let shown = 0;
    const out = [];
    for (const g of all) {
      const visible = g.limits.filter((rec) => matches(rec, g.scope));
      shown += visible.length;
      // A route without a rate limit stays when nothing hides it, so there is a place to add one.
      if (!visible.length && (list.active() || !editor)) continue;
      out.push(
        el(
          "section",
          { class: `rule-group${g.limits.length ? "" : " bare"}`, "data-scope": g.scope },
          el(
            "div",
            { class: "rule-group-head" },
            el("h2", {}, g.scope),
            el("span", { class: "soft" }, "route", " · ", plural(g.limits.length, "rate limit")),
            editor ? iconButton("plus", `Add a rate limit to route ${g.scope}`, () => add(g.scope)) : null,
          ),
          el("ul", { class: "rule-list", "aria-label": `Rate limits of ${g.scope}` }, visible.map((rec) => rowNode(rec, g.scope, describe(rec)))),
        ),
      );
    }
    list.count(shown, total);
    holder.replaceChildren(...(shown || !total ? out : [list.none(total, null)]));
    if (!total && !(editor && all.length)) {
      holder.replaceChildren(
        all.length
          ? empty("No rate limit yet", "A rate limit says how many requests a client may send to a route in a time, and what happens to the ones over it.")
          : empty("No route yet", "A rate limit belongs to a route, and the policy has none.", el("a", { class: "button", href: "#/domains" }, "Open Domains")),
      );
    }
    paintHead();
    work.paintBar();
  };

  const scopeOptions = [["", "Any route"], ...routeNames().map((name) => [name, `Route ${name}`])];
  list = listControls({
    path: "rules", question, label: "rate limits", keep: { tab: "limits" },
    filters: [
      { key: "scope", label: "Route", options: scopeOptions },
      { key: "state", label: "State", options: [["", "Any state"], ["on", "On"], ["off", "Off"], ["shadow", "Records only"]] },
    ],
    placeholder: "Search rate limits",
    change: () => paint(),
  });

  if (here.broken) {
    paintHead();
    return [headHolder, tabs, notice("bad", `The text of the policy cannot be read as a list: ${here.broken}. Open the text to repair it.`), el("a", { class: "button", href: editor ? "#/policy/edit" : "#/policy?tab=text" }, "Open the text")];
  }
  panel.append(el("div", { class: "rules-top" }, list.bar), el("p", { class: "rules-help soft" }, icon("info"), HELP), holder);
  paint();
  return [headHolder, tabs, barHolder, warnings, panel, live];
}
