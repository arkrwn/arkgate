// A form for one rule of the policy. It writes the same text that a person
// would type, and reads a rule back from the model that the admin server
// returns for a policy. The text stays what is proposed and approved.
import { api, el, keepInTab, problem } from "/app.js";
import { field as formField, icon, iconButton, info, modal, notice, numbers, toast, validateForm } from "/parts.js";
import { FIELDS, SIGNALS, SPECIAL, field, fromModel, lone, ruleText, shown, toFilters, toModel, words } from "/rule-model.js";
export { blocks, fromFilters, fromModel, place, ruleText, toFilters, toModel } from "/rule-model.js";


// The form.

const KEEP = "arkgate:rule";
/** Keeps the start of a rule for the editor, which opens the form with it. */
export function handOver(start) {
  keepInTab(KEEP, JSON.stringify(start));
}
export function handedOver() {
  try {
    const kept = sessionStorage.getItem(KEEP);
    sessionStorage.removeItem(KEEP);
    return kept && JSON.parse(kept);
  } catch {
    return null;
  }
}

const EMPTY_ROW = () => ({ field: "path", not: false, name: "", op: "prefix", value: "" });
const select = (options, value, more = {}) => el("select", more, options.map(([key, label]) => el("option", { value: key, selected: key === value }, label)));
const fresh = (item) => ({ ...item, name: "", value: "" });

const SSRF = { query: ["Parameter name", "url"], json: ["JSON pointer", "/callback/url"], form: ["Form field", "url"] };

/** The label, the bound and the check of the value of one row. */
function valueRules(row, hint) {
  const [, label] = field(row.field);
  if (row.field === "address-list") return { label: "List name", bound: "1 to 64 characters of a-z, 0-9, . _ and -", check: (text) => (/^[a-z0-9._-]{1,64}$/.test(text.trim()) ? "" : "Use 1 to 64 characters of a-z, 0-9, . _ and -") };
  if (row.field === "ssrf-target") return { label: SSRF[row.op]?.[0] ?? label, bound: "1 to 256 characters", check: (text) => (text.trim().length <= 256 ? "" : "Use at most 256 characters") };
  if (row.field === "asn") return { label: "Numbers", bound: "0 to 4294967295", check: (text) => (words(text).every((one) => /^\d{1,10}$/.test(one) && Number(one) <= 4294967295) ? "" : "Use whole numbers from 0 to 4294967295") };
  if (row.field === "country") return { label: "Countries", bound: "two letters each", check: (text) => (words(text).every((one) => /^[A-Za-z]{2}$/.test(one)) ? "" : "Use two letters, such as ID") };
  if (row.field === "json" && (row.op === "gt" || row.op === "lt")) return { label: "Number", bound: "a number", check: (text) => (text.trim() !== "" && Number.isFinite(Number(text)) ? "" : "Use a number") };
  return { label: "Value", bound: "1 to 1024 characters", hint, check: (text) => (text.length <= 1024 ? "" : "Use at most 1024 characters") };
}

/**
 * The rows of conditions of a form. `top()` gives the group that is shown and
 * `changed()` runs after every edit. Returns the node and `redraw`, which
 * draws the rows again from the group.
 */
export function conditionsEditor(top, changed) {
  let serial = 0;
  const show = () => changed();
  const rowNode = (row, list, redraw) => {
    const id = `c${(serial += 1)}`;
    const [, , ops, named, hint, about] = field(row.field);
    if (!ops.some(([op]) => op === row.op)) row.op = ops[0][0];
    if (row.field === "bot" && !SIGNALS.some(([key]) => key === row.value)) row.value = SIGNALS[0][0];
    const kind = select(FIELDS.map(([key, label]) => [key, label]), row.field, {
      "aria-label": "Field",
      onchange: (event) => {
        const was = row.field;
        row.field = event.target.value;
        if (SPECIAL.has(was) || SPECIAL.has(row.field)) Object.assign(row, fresh(row));
        redraw();
      },
    });
    const name = named && formField(`${id}-name`, named, el("input", { maxlength: 256, required: true, value: row.name, oninput: (event) => ((row.name = event.target.value), show()) }), { bound: "1 to 256 characters" });
    const op = select(ops, row.op, { "aria-label": "Comparison", onchange: (event) => ((row.op = event.target.value), redraw()) });
    let value = null;
    if (row.field === "bot") {
      value = formField(`${id}-value`, "Signal", select(SIGNALS, row.value, { onchange: (event) => ((row.value = event.target.value), show()) }), { info: about });
    } else if (!lone(row.op)) {
      const rules = valueRules(row, row.field === "ssrf-target" ? SSRF[row.op]?.[1] : hint);
      const input = el("input", { class: "wide", required: true, maxlength: 1024, placeholder: rules.hint, value: row.value, autocomplete: "off", oninput: (event) => ((row.value = event.target.value), show()) });
      value = formField(`${id}-value`, rules.label, input, { bound: rules.bound, check: rules.check, info: about });
    }
    const not = el("input", { type: "checkbox", id, checked: row.not, onchange: (event) => ((row.not = event.target.checked), show()) });
    const remove = iconButton("trash", `Remove condition ${list.indexOf(row) + 1}`, () => (list.splice(list.indexOf(row), 1), redraw()), "danger");
    return el("div", { class: "condition" }, el("label", { class: "not", for: id }, not, "Not"), kind, name, op, value, remove);
  };
  const groupNode = (group, list, redraw) => {
    const id = `c${(serial += 1)}`;
    const kind = select([["all", "All of these are true"], ["any", "One of these is true"]], group.group, { "aria-label": "How the conditions join", onchange: (event) => ((group.group = event.target.value), show()) });
    const not = list && el("label", { class: "not", for: id }, el("input", { type: "checkbox", id, checked: group.not, onchange: (event) => ((group.not = event.target.checked), show()) }), "Not");
    const remove = list && iconButton("trash", "Remove group", () => (list.splice(list.indexOf(group), 1), redraw()), "danger");
    const add = (item) => () => (group.items.push(item()), redraw());
    return el(
      "fieldset",
      { class: "conditions" },
      el("legend", { class: "visually-hidden" }, "Conditions"),
      el("div", { class: "condition" }, not, kind, remove),
      group.items.map((item) => (item.group ? groupNode(item, group.items, redraw) : rowNode(item, group.items, redraw))),
      el("div", { class: "row tight" }, el("button", { type: "button", onclick: add(EMPTY_ROW) }, icon("plus"), "Condition"), el("button", { type: "button", onclick: add(() => ({ group: "any", not: false, items: [EMPTY_ROW()] })) }, icon("plus"), "Group")),
    );
  };
  const node = el("div");
  const redraw = () => {
    node.replaceChildren(groupNode(top(), null, redraw));
    show();
  };
  return { node, redraw };
}

// A name that the policy takes back out exactly as it was typed, and that no
// reader of the text can mistake for something else.
const NAME_BAD = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/;

/**
 * Opens the form. `model` is the checked policy, `rule` an existing rule of
 * it or null, `start` conditions to begin with. `done` gets the rule, the
 * route it belongs to, the name of the rule that it replaces, and
 * `{ text, before }`: the text of the rule as it should be written and the
 * name of the rule that it goes before (none: last of its group). It may
 * return a promise: a failure of it is shown in the form and keeps it open.
 *
 * The Rules page also passes `scopes` (the groups of rules of the text, each
 * `{ route, label, rules }` with the names in order, switched off ones
 * included), which adds the choice of position and takes every name in the
 * text as taken, `helpers` (`parse` of a rule text to its model, `sole` that
 * checks that a text is one rule and says its name, `propose` a name from the
 * conditions), which adds the switch between the form and the text, and `raw`,
 * the text of the rule that is edited, which opens in the text when the form
 * cannot show all of it.
 */
export function openBuilder({ model, rule, route, start, done, scopes, helpers, raw }) {
  const routes = (model?.routes ?? []).map((one) => one.id);
  const top = rule ? fromModel(rule.when) : (start ?? { group: "all", not: false, items: [EMPTY_ROW()] });
  const state = {
    id: rule?.id ?? "",
    route: route ?? "",
    mode: rule?.mode ?? "shadow",
    when: top.group && !top.not ? top : { group: "all", not: false, items: [top] },
    action: { kind: "block", status: 403, reason: "", body: "", to: "", ...(rule?.action ?? {}) },
  };
  const preview = el("pre", { class: "rule-text", "aria-label": "The rule as text" });
  const counted = el("p", { class: "soft", "aria-live": "polite" });
  const result = el("div", { role: "alert" });
  const names = new Set([...(model?.rules ?? []), ...(model?.routes ?? []).flatMap((one) => one.rules ?? [])].map((one) => one.id));
  for (const one of scopes ?? []) for (const name of one.rules) names.add(name);
  const taken = (name) => name !== rule?.id && names.has(name);
  const built = () => ({
    id: state.id.trim(),
    mode: state.mode,
    when: toModel(state.when.items.length === 1 && !state.when.items[0].group ? state.when.items[0] : state.when),
    action: {
      kind: state.action.kind,
      ...(state.action.kind === "divert" ? { to: state.action.to.trim(), "strip-credentials": state.action["strip-credentials"] } : { status: Number(state.action.status) }),
      ...(state.action.kind === "respond" ? { body: state.action.body.trim() } : {}),
      reason: state.action.reason.trim(),
    },
  });
  // A new rule is named from its conditions until a person types a name.
  let named = Boolean(rule);
  let nameField = null;
  const show = () => {
    const made = built();
    if (helpers && !named && nameField) {
      state.id = helpers.propose(made.when, names);
      nameField.input.value = state.id;
      made.id = state.id;
    }
    preview.textContent = ruleText(made);
    counted.replaceChildren();
  };

  const editor = conditionsEditor(() => state.when, () => show());
  const conditions = editor.node;
  const redraw = editor.redraw;

  const text = (id, label, key, target, more = {}, options = {}) => {
    const input = el("input", { value: target[key] ?? "", oninput: () => ((target[key] = input.value), show()), ...more });
    return formField(id, label, input, options);
  };
  const actionFields = el("div", { class: "row" });
  const drawAction = () => {
    const a = state.action;
    const fields = [
      a.kind === "divert"
        ? text("rule-to", "Decoy upstream", "to", a, { placeholder: "honeypot", required: true, maxlength: 256 }, { bound: "1 to 256 characters", info: "The upstream that gets the request instead of the real one." })
        : text("rule-status", "Status", "status", a, { type: "number", min: 200, max: 599, step: 1, required: true }, { bound: "200 to 599", check: (value) => (Number.isInteger(Number(value)) && Number(value) >= 200 && Number(value) <= 599 ? "" : "Use a whole number from 200 to 599") }),
      a.kind === "respond" ? text("rule-body", "Prepared body", "body", a, { required: true, maxlength: 256 }, { bound: "1 to 256 characters", info: "The name of a prepared answer of the policy." }) : null,
      a.kind === "divert" ? el("label", { class: "checks one", for: "rule-strip" }, el("input", { type: "checkbox", id: "rule-strip", checked: a["strip-credentials"] !== false, onchange: (event) => ((a["strip-credentials"] = event.target.checked), show()) }), el("span", {}, "Strip credentials")) : null,
      text("rule-reason", "Reason code", "reason", a, { placeholder: "ADMIN_FROM_ABROAD", required: true, maxlength: 64 }, { bound: "1 to 64 characters" }),
    ];
    actionFields.replaceChildren(...fields.filter(Boolean));
    show();
  };
  const actionKind = formField("rule-action", "Action", select([["block", "Block"], ["respond", "Answer with a prepared body"], ["divert", "Send to a decoy"]], state.action.kind, { onchange: (event) => ((state.action.kind = event.target.value), drawAction()) }));
  // Where the rule goes: a group, and a place in it. A rule that is edited stays where it is.
  const groupsOf = scopes ?? [{ route: "", label: "Every request", rules: [] }, ...routes.map((one) => ({ route: one, label: `Route ${one}`, rules: [] }))];
  const placeBefore = formField("rule-position", "Position", select([["last", "Last"]], "last"));
  const drawPlaces = () => {
    const there = groupsOf.find((one) => one.route === state.route)?.rules ?? [];
    placeBefore.input.replaceChildren(...[["last", "Last in this group"], ...(there.length ? [["first", "First in this group"]] : []), ...there.map((one) => [`before:${one}`, `Before ${one}`])].map(([key, label]) => el("option", { value: key }, label)));
  };
  const beforeName = () => {
    const there = groupsOf.find((one) => one.route === state.route)?.rules ?? [];
    const at = placeBefore.input.value;
    return at === "first" ? (there[0] ?? null) : at.startsWith("before:") ? at.slice(7) : null;
  };
  const where = formField("rule-route", "Applies to", select(groupsOf.map((one) => [one.route, one.label]), state.route, { disabled: Boolean(rule), onchange: (event) => ((state.route = event.target.value), drawPlaces()) }));
  drawPlaces();
  // The mode is a choice of two with a line each, so that nobody saves a rule that does not act without seeing that.
  const MODES = [
    ["shadow", "Records only", "Writes what the rule would do. No request is changed."],
    ["enforce", "Acts on requests", "A request that matches gets the action of the rule."],
  ];
  const radios = MODES.map(([key]) => el("input", { type: "radio", name: "rule-mode", id: `rule-mode-${key}`, value: key, checked: key === state.mode, onchange: () => ((state.mode = key), show()) }));
  const mode = el(
    "fieldset",
    { class: "mode-choice", id: "rule-mode" },
    el("legend", {}, "Mode"),
    el("div", { class: "mode-options" }, MODES.map(([key, label, line], at) => el("label", { class: "mode-option", for: `rule-mode-${key}` }, radios[at], el("span", {}, el("strong", {}, label), el("span", { class: "fine" }, line))))),
  );
  mode.input = {
    get value() {
      return radios.find((one) => one.checked)?.value;
    },
    set value(next) {
      for (const one of radios) one.checked = one.value === next;
    },
    set disabled(next) {
      for (const one of radios) one.disabled = next;
    },
  };
  const name = text("rule-id", "Name", "id", state, {
    required: true, maxlength: 64, autocomplete: "off", spellcheck: "false",
    oninput: (event) => {
      // A name that a person typed is not proposed over again.
      named = true;
      state.id = event.target.value;
      show();
      // The clash is said while the name is typed, before the save.
      if (taken(state.id.trim()) || NAME_BAD.test(state.id)) name.validate();
    },
  }, {
    bound: "1 to 64 characters, and the name is the same everywhere in the policy",
    check: (value) => (NAME_BAD.test(value) ? "Use letters, digits and punctuation, no control or direction characters." : taken(value.trim()) ? `A rule named ${value.trim()} exists. Choose another name.` : ""),
  });
  nameField = name;

  const count = async () => {
    const answer = toFilters(state.when);
    if (answer.reason) return counted.replaceChildren(`${answer.reason} A test in the policy is the way to try this rule.`);
    counted.replaceChildren("Counting");
    try {
      const [some, all] = await Promise.all([api("POST", "analytics", { last: 86400, filters: answer.filters, rows: 1 }), api("POST", "analytics", { last: 86400, rows: 1 })]);
      const note = answer.headers ? " Only headers that the proxies record can be counted." : "";
      counted.replaceChildren(`About ${numbers.format(Math.round(some.total))} of ${numbers.format(Math.round(all.total))} requests of the last 24 hours match these conditions.${note}`);
    } catch (error) {
      if (error.status !== 401) counted.replaceChildren(error.message);
    }
  };
  const submit = el("button", { type: "submit", class: "main" }, rule ? "Update rule" : "Add rule");

  // The form and the text of the rule are two ways to write the same node.
  // The text is saved as it is written, so a comment stays.
  let view = "form";
  const source = el("textarea", { class: "rule-source", id: "rule-source", spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", maxlength: 20000, "aria-label": "The rule as text", "aria-describedby": "rule-source-note" });
  const sourceNote = el("p", { class: "fine", id: "rule-source-note" }, "The text is saved as you write it. Comments inside the rule are kept. A rule is one node named rule.");
  const sourceWrong = el("p", { class: "wrong", role: "alert", hidden: true });
  const formPart = el(
    "div",
    { class: "rule-form" },
    el("h3", {}, "When"),
    conditions,
    el("div", { class: "row tight" }, el("button", { type: "button", onclick: count }, icon("statistics"), "Count matches"), counted),
    el("h3", {}, "Then"),
    el("div", { class: "row" }, actionKind, actionFields),
    el("h3", {}, "As text"),
    preview,
  );
  const textPart = el("div", { class: "rule-text-edit", hidden: true }, source, sourceNote, sourceWrong);
  const mirror = () => {
    try {
      const one = helpers.sole(source.value);
      sourceWrong.hidden = true;
      sourceWrong.textContent = "";
      name.input.value = one.name;
      state.id = one.name;
      if (taken(one.name)) {
        sourceWrong.textContent = `A rule named ${one.name} exists. Choose another name.`;
        sourceWrong.hidden = false;
      }
    } catch (error) {
      sourceWrong.textContent = error.message;
      sourceWrong.hidden = false;
    }
  };
  const formButton = el("button", { type: "button", "aria-pressed": "true", onclick: () => setView("form") }, "Form");
  const textButton = el("button", { type: "button", "aria-pressed": "false", onclick: () => setView("text") }, "Text");
  const setView = (next) => {
    if (next === view) return;
    if (next === "text") {
      source.value = ruleText(built());
      view = "text";
      mirror();
    } else {
      try {
        const parsed = helpers.parse(source.value);
        state.id = parsed.id;
        state.mode = parsed.mode;
        const wrapped = fromModel(parsed.when);
        state.when = wrapped.group && !wrapped.not ? wrapped : { group: "all", not: false, items: [wrapped] };
        state.action = { kind: "block", status: 403, reason: "", body: "", to: "", ...parsed.action };
        name.input.value = parsed.id;
        mode.input.value = parsed.mode;
        named = true;
        view = "form";
        sourceWrong.hidden = true;
        redraw();
        drawAction();
      } catch (error) {
        sourceWrong.textContent = `The form cannot show this text, so it stays text. ${error.message}.`;
        sourceWrong.hidden = false;
        return;
      }
    }
    const text = view === "text";
    formPart.hidden = text;
    textPart.hidden = !text;
    name.input.disabled = text;
    mode.input.disabled = text;
    formButton.setAttribute("aria-pressed", String(!text));
    textButton.setAttribute("aria-pressed", String(text));
    (text ? source : name.input).focus();
  };
  source.addEventListener("input", mirror);
  const switcher = helpers && el("div", { class: "segments", role: "group", "aria-label": "How to write the rule" }, formButton, textButton);

  const form = el(
    "form",
    {
      class: "builder",
      novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault();
        result.replaceChildren();
        let made = null;
        let written;
        if (view === "text") {
          try {
            const one = helpers.sole(source.value);
            if (taken(one.name)) return result.replaceChildren(notice("bad", `A rule named ${one.name} exists. Choose another name.`));
            written = `${source.value.replace(/\s+$/, "")}\n`;
            made = (() => {
              try {
                return helpers.parse(source.value);
              } catch {
                return null;
              }
            })();
          } catch (error) {
            return result.replaceChildren(notice("bad", error.message));
          }
        } else {
          const none = (item) => (item.group ? !item.items.length || item.items.some(none) : false);
          if (none(state.when)) return result.replaceChildren(notice("bad", "A rule needs at least one condition, and so does every group."));
          if (!validateForm(form)) return;
          made = built();
          written = ruleText(made);
        }
        submit.disabled = true;
        submit.textContent = "Working";
        try {
          await done(made, state.route, rule?.id, { text: written, before: scopes && !rule ? beforeName() : null });
          dialog.close();
          if (!helpers) toast("The rule is in the policy text. Check the policy next.");
        } catch (error) {
          if (error.status === 401) return dialog.close();
          result.replaceChildren(error.problems ? problem(error) : notice("bad", error.message));
          submit.disabled = false;
          submit.textContent = rule ? "Update rule" : "Add rule";
        }
      },
    },
    el("div", { class: "row" }, name, where, scopes && !rule ? placeBefore : null),
    mode,
    switcher,
    formPart,
    textPart,
    result,
    el("div", { class: "dialog-foot" }, submit, el("button", { type: "button", onclick: () => dialog.close() }, "Cancel")),
  );
  const dialog = modal({ title: rule ? `Rule ${rule.id}` : "New rule", wide: true }, form);
  redraw();
  drawAction();
  // A rule that has more in its text than the form shows opens as text.
  if (helpers && raw !== undefined) {
    try {
      helpers.parse(raw);
    } catch (error) {
      source.value = raw;
      view = "text";
      formPart.hidden = true;
      textPart.hidden = false;
      name.input.disabled = true;
      mode.input.disabled = true;
      formButton.setAttribute("aria-pressed", "false");
      textButton.setAttribute("aria-pressed", "true");
      sourceWrong.textContent = `The form cannot show this rule, so it is text. ${error.message}.`;
      sourceWrong.hidden = false;
      source.focus();
    }
  }
}
