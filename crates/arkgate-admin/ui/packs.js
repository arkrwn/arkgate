// The Packs tab of the Rules page: the rule packs that ship with this build,
// and which of them the policy runs. A pack is a file of the folder `rules`
// of the project. A change writes the `packs` block of the draft, and nothing
// reaches a proxy before the draft is proposed and approved.
import { api, el } from "/app.js";
import { spark } from "/charts.js";
import { draftWork } from "/draft-work.js";
import { empty, head, icon, iconButton, listControls, notice, numbers, plural, segments, state, tag } from "/parts.js";
import { openEvents } from "/traffic.js";
import { insertRule, packsOf, setPacks } from "/rule-order.js";

const FOLDERS = [
  ["default", "Default", "Rules that fit almost every site. The maintainers of Arkgate keep them."],
  ["community", "Community", "Rules for one product or one kind of site, shared by people who run Arkgate."],
];
const KINDS = { block: ["bad", "Block"], respond: ["warn", "Respond"] };
const HELP = "A pack is a set of rules that ships with Arkgate. Its rules run after your own rules and before the rules of a route.";

/**
 * `policy` is the active policy, `courseOf(reason)` the requests of the last
 * day with a reason, `day` whether there is such a course, `tabs` the bar that
 * leads back to the rules.
 */
export async function packs({ policy, editor, question, day, courseOf, tabs }) {
  const active = policy.version;
  const catalog = (await api("GET", "packs")).packs;
  const byName = new Map(catalog.map((pack) => [pack.name, pack]));
  const work = draftWork({ active, editor, paint: () => paint(), settled: () => paintHead() });
  const { here, live, warnings, barHolder, notify, change, attempt } = work;
  const holder = el("div", { class: "rule-groups pack-groups" });
  const headHolder = el("div");
  const panel = el("section", { class: `panel rules-panel packs-panel${editor ? "" : " viewing"}` });
  const open = new Set();
  let list = null;

  // What the text of the draft runs: each pack by its name, with whether the
  // policy makes it record, and the rules that the policy switches off.
  const read = () => {
    const found = packsOf(here.sc);
    const used = new Map();
    const strange = [];
    for (const use of found.uses) {
      const folder = FOLDERS.some(([key]) => key === use.name);
      const names = folder ? catalog.filter((pack) => pack.folder === use.name).map((pack) => pack.name) : [use.name];
      if (!folder && !byName.has(use.name)) strange.push(use);
      for (const name of names) if (byName.has(name) && !used.has(name)) used.set(name, { shadow: use.shadow });
    }
    return { used, off: new Set(found.off), strange };
  };
  // The block for a set of packs. All packs of the default folder in one
  // mode are written as the folder, so a pack of a later build joins them.
  const blockFor = ({ used, off, strange }) => {
    const defaults = catalog.filter((pack) => pack.folder === "default");
    const whole = defaults.length > 0 && defaults.every((pack) => used.has(pack.name)) && new Set(defaults.map((pack) => used.get(pack.name).shadow)).size === 1;
    const uses = whole ? [{ name: "default", shadow: used.get(defaults[0].name).shadow }] : [];
    for (const pack of catalog) if (used.has(pack.name) && !(whole && pack.folder === "default")) uses.push({ name: pack.name, shadow: used.get(pack.name).shadow });
    uses.push(...strange);
    const kept = [];
    for (const pack of catalog) if (used.has(pack.name)) for (const rule of pack.rules) if (off.has(rule.name)) kept.push(rule.name);
    return { uses, off: kept };
  };
  const write = (edit) => (text) => {
    const now = read();
    edit(now);
    return setPacks(text, blockFor(now));
  };
  const land = (name) => {
    requestAnimationFrame(() => holder.querySelector(`[data-pack="${CSS.escape(name)}"]`)?.scrollIntoView({ block: "nearest" }));
  };

  // The changes.
  const togglePack = (pack, on) =>
    attempt(change(write((now) => (on ? now.used.set(pack.name, { shadow: false }) : now.used.delete(pack.name)))).then(() => {
      if (on) open.add(pack.name);
      notify(`Pack ${pack.name} is ${on ? "on" : "off"} in your draft.`);
      paint();
      if (on) land(pack.name);
    }));
  const toggleFolder = (folder, on) =>
    attempt(change(write((now) => {
      for (const pack of catalog.filter((one) => one.folder === folder)) {
        if (!on) now.used.delete(pack.name);
        else if (!now.used.has(pack.name)) now.used.set(pack.name, { shadow: false });
      }
    })).then(() => notify(`Every ${folder} pack is ${on ? "on" : "off"} in your draft.`)));
  const setShadow = (pack, shadow) =>
    attempt(change(write((now) => now.used.set(pack.name, { shadow }))).then(() => notify(shadow ? `Pack ${pack.name} only records.` : `Pack ${pack.name} runs as it is written.`)));
  const toggleRule = (rule, on) =>
    attempt(change(write((now) => (on ? now.off.delete(rule.name) : now.off.add(rule.name)))).then(() => notify(`Rule ${rule.name} is ${on ? "on" : "off"} in your draft.`)));
  // A rule of a pack as a rule of the policy itself, where it can be changed
  // and where it acts. The rule of the pack goes off, so the request is not
  // answered twice.
  const take = (pack, rule) => {
    const own = `${pack.name}-${rule.id}`;
    return attempt(change((text) => {
      const now = read();
      now.off.add(rule.name);
      return setPacks(insertRule(text, rule.text.replace(/\n+$/, "\n")), blockFor(now));
    }).then(() => notify(`Rule ${rule.name} is copied into your rules as ${own}, and the rule of the pack is off.`)));
  };

  // The rows.
  const stateOf = (pack, rule, now) => {
    const used = now.used.get(pack.name);
    if (!used) return "idle";
    if (now.off.has(rule.name)) return "off";
    return used.shadow || rule.mode === "shadow" ? "shadow" : "on";
  };
  const matches = (pack, rule, now) => {
    const s = list.state;
    const is = stateOf(pack, rule, now);
    if (s.folder && pack.folder !== s.folder) return false;
    if (s.state === "on" && (is === "idle" || is === "off")) return false;
    if (s.state === "off" && is !== "idle" && is !== "off") return false;
    if (s.state === "shadow" && is !== "shadow") return false;
    const q = s.q.toLowerCase();
    return !q || [pack.name, pack.title, rule.id, rule.about, rule.reason, ...rule.tags].join(" ").toLowerCase().includes(q);
  };
  const ruleRow = (pack, rule, now) => {
    const is = stateOf(pack, rule, now);
    const running = is === "on" || is === "shadow";
    const sw = editor
      ? el("button", {
          type: "button", class: "rule-switch", role: "switch", "aria-checked": String(running), disabled: is === "idle",
          "aria-label": `Rule ${rule.name} is ${running ? "on" : "off"}`, title: is === "idle" ? "Switch the pack on first" : running ? "Switch off" : "Switch on",
          onclick: () => toggleRule(rule, !running),
        })
      : state(running ? "good" : "", running ? "On" : "Off");
    const records = rule.mode === "shadow" || now.used.get(pack.name)?.shadow;
    const acts = KINDS[rule.kind] ?? ["", rule.kind];
    const kind = records ? state("shadow", "Records only") : state(acts[0], `${acts[1]} ${rule.status ?? ""}`.trim());
    kind.title = rule.mode === "shadow" ? "The pack wrote this rule to record. Copy it into your rules to make it act." : records ? `The policy makes this pack record. The rule would ${acts[1].toLowerCase()}.` : "";
    const values = courseOf(rule.reason);
    const total = values.reduce((sum, value) => sum + value, 0);
    return el(
      "li",
      { class: `rule-row pack-row${running ? "" : " idle"}`, "data-rule": rule.name, "data-state": is },
      el("span", { class: "rule-sw" }, sw),
      el(
        "span",
        { class: "rule-body" },
        el("strong", { class: "rule-name mono" }, rule.id),
        el("span", { class: "rule-when" }, rule.about),
        el("span", { class: "pack-tags soft" }, el("span", { class: "mono" }, rule.reason), rule.tags.map((one) => el("span", {}, one))),
      ),
      el("span", { class: "rule-kind" }, kind),
      el(
        "span",
        { class: "course rule-course", "data-mark": records ? "shadow" : "block" },
        day && total ? spark(values) : el("span", { class: "no-course", "aria-hidden": "true" }),
        el("button", { type: "button", class: "plain", "aria-label": `${numbers.format(total)} requests of the last 24 hours with the reason ${rule.reason}. Show them`, onclick: () => openEvents("reason", rule.reason), disabled: !total }, numbers.format(total)),
      ),
      editor ? el("span", { class: "rule-actions" }, Object.assign(iconButton("copy", `Copy rule ${rule.name} into your rules, where it acts and can be changed`, () => take(pack, rule)), { disabled: here.sc.rules.some((one) => one.name === `${pack.name}-${rule.id}`) })) : null,
    );
  };
  const packNode = (pack, now, visible) => {
    const used = now.used.get(pack.name);
    const on = Boolean(used);
    const shown = open.has(pack.name) || list.active();
    const off = pack.rules.filter((rule) => now.off.has(rule.name)).length;
    const recording = pack.rules.filter((rule) => stateOf(pack, rule, now) === "shadow").length;
    const sw = editor
      ? el("button", { type: "button", class: "rule-switch", role: "switch", "aria-checked": String(on), "aria-label": `Pack ${pack.name} is ${on ? "on" : "off"}`, title: on ? "Switch off" : "Switch on", onclick: () => togglePack(pack, !on) })
      : state(on ? "good" : "", on ? "On" : "Off");
    const facts = [plural(pack.rules.length, "rule"), on && recording ? `${recording} only ${recording === 1 ? "records" : "record"}` : "", on && off ? `${off} off` : ""].filter(Boolean).join(" · ");
    const id = `pack-${pack.name}`;
    const more = el("button", { type: "button", class: "quiet pack-more", "aria-expanded": String(shown), "aria-controls": id, "aria-label": `${shown ? "Hide" : "Show"} the rules of pack ${pack.name}`, title: shown ? "Hide the rules" : "Show the rules", onclick: () => ((open.has(pack.name) ? open.delete(pack.name) : open.add(pack.name)), paint()) }, icon("chevron"));
    return el(
      "section",
      { class: `rule-group pack${on ? "" : " idle"}`, "data-pack": pack.name, "data-state": on ? (used.shadow ? "shadow" : "on") : "off" },
      el(
        "div",
        { class: "pack-head" },
        el("span", { class: "rule-sw" }, sw),
        el("div", { class: "pack-title" }, el("h2", {}, el("span", { class: "mono" }, pack.name), tag(pack.version)), el("p", {}, pack.title), el("p", { class: "soft pack-facts" }, facts, " · by ", pack.author)),
        on && editor ? segments(`How pack ${pack.name} runs`, [["written", "As written"], ["shadow", "Record only"]], used.shadow ? "shadow" : "written", (value) => setShadow(pack, value === "shadow")) : on && used.shadow ? state("shadow", "Records only") : null,
        more,
      ),
      shown
        ? el("div", { id, class: "pack-rules" }, el("p", { class: "pack-about soft" }, pack.description), el("ul", { class: "rule-list", "aria-label": `Rules of pack ${pack.name}` }, visible.map((rule) => ruleRow(pack, rule, now))))
        : null,
    );
  };

  const sentence = () => {
    if (!here.sc) return "";
    const now = read();
    const running = catalog.filter((pack) => now.used.has(pack.name));
    if (!running.length) return `No pack runs. This build has ${plural(catalog.length, "pack")}.`;
    const rules = running.flatMap((pack) => pack.rules.map((rule) => stateOf(pack, rule, now)));
    const on = rules.filter((one) => one === "on" || one === "shadow").length;
    const shadow = rules.filter((one) => one === "shadow").length;
    return `${numbers.format(running.length)} of ${plural(catalog.length, "pack")} run, with ${plural(on, "rule")}${shadow ? `. ${shadow} only ${shadow === 1 ? "records" : "record"}` : ""}.`;
  };
  const paintHead = () => headHolder.replaceChildren(head("Rules", sentence()));
  const paint = () => {
    if (!here.sc) return;
    const now = read();
    const total = catalog.reduce((sum, pack) => sum + pack.rules.length, 0);
    let shown = 0;
    const out = [];
    if (now.strange.length) out.push(notice("warn", `The policy names ${now.strange.length === 1 ? "a pack" : "packs"} that this build does not have: ${now.strange.map((one) => one.name).join(", ")}.`));
    for (const [key, label, about] of FOLDERS) {
      const mine = catalog.filter((pack) => pack.folder === key);
      const groups = [];
      for (const pack of mine) {
        const visible = pack.rules.filter((rule) => matches(pack, rule, now));
        shown += visible.length;
        if (visible.length) groups.push(packNode(pack, now, visible));
      }
      if (!groups.length) continue;
      const running = mine.filter((pack) => now.used.has(pack.name)).length;
      const all = running === mine.length;
      out.push(
        el(
          "div",
          { class: "pack-folder", "data-folder": key },
          el(
            "div",
            { class: "rule-group-head pack-folder-head" },
            el("h2", {}, label),
            el("span", { class: "soft" }, about, " ", `${numbers.format(running)} of ${numbers.format(mine.length)} on.`),
            editor && key === "default" ? el("button", { type: "button", class: "plain pack-all", onclick: () => toggleFolder(key, !all) }, all ? "Switch all off" : "Switch all on") : null,
          ),
          groups,
        ),
      );
    }
    list.count(shown, total);
    holder.replaceChildren(...(shown || !total ? out : [list.none(total, null)]));
    if (!total) holder.replaceChildren(empty("No pack in this build", "A build carries the packs of the folder rules of the project, and this one has none."));
    paintHead();
    work.paintBar();
  };

  list = listControls({
    path: "rules", question, label: "rules of packs", keep: { tab: "packs" },
    filters: [
      { key: "folder", label: "Folder", options: [["", "Any folder"], ...FOLDERS.map(([key, label]) => [key, label])] },
      { key: "state", label: "State", options: [["", "Any state"], ["on", "On"], ["off", "Off"], ["shadow", "Records only"]] },
    ],
    placeholder: "Search packs and rules",
    change: () => paint(),
  });

  if (here.broken) {
    paintHead();
    return [headHolder, tabs, notice("bad", `The text of the policy cannot be read as a list: ${here.broken}. Open the text to repair it.`), el("a", { class: "button", href: editor ? "#/policy/edit" : "#/policy?tab=text" }, "Open the text")];
  }
  // A pack that runs shows its rules at once, and the others stay folded.
  for (const name of read().used.keys()) open.add(name);
  panel.append(el("div", { class: "rules-top" }, list.bar), el("p", { class: "rules-help soft" }, icon("info"), HELP), holder);
  paint();
  return [headHolder, tabs, barHolder, warnings, panel, live];
}
