// The form for one rate limit of a route. It writes the same text that a
// person would type, and the text stays what is proposed and approved.
import { el } from "/app.js";
import { conditionsEditor } from "/builder.js";
import { field as formField, icon, iconButton, info, modal, notice, validateForm } from "/parts.js";
import { fromModel, limitText, toModel } from "/rule-model.js";

const KEYS = [
  ["client-ip", "Client address", "One count for each address."],
  ["client-prefix", "Client network", "One count for each network of this size, so a client cannot spread over neighbouring addresses."],
  ["jwt-subject", "Signed-in user", "One count for each user of a token that the route verified. A request without one is counted by its address."],
  ["header", "Header value", "One count for each value of a header. The client chooses it, so each address also gets a count of its own."],
  ["json", "Value in the JSON body", "One count for each value at a JSON pointer, such as the user name of a sign-in. The route needs a body block."],
  ["host", "Host", "One count for each host name of the request."],
  ["method", "Method", "One count for each method of the request."],
];
const UNITS = [["s", "seconds"], ["m", "minutes"], ["h", "hours"]];
const SCOPES = [
  ["local", "Each proxy counts by itself"],
  ["global", "All proxies count together"],
];
const STORE = [
  ["local", "Each proxy takes its share of the limit"],
  ["local-full", "Each proxy takes the whole limit"],
];
const MODES = [
  ["shadow", "Records only", "Writes what the limit would do. No request is changed."],
  ["enforce", "Acts on requests", "A request over the limit gets the action."],
];
const NAME_BAD = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/;
const select = (options, value, more = {}) => el("select", more, options.map(([key, label]) => el("option", { value: key, selected: key === value }, label)));
const wholeIn = (low, high) => (value) => (/^\d+$/.test(String(value).trim()) && Number(value) >= low && Number(value) <= high ? "" : `Use a whole number from ${low} to ${high}`);
const emptyRow = () => ({ field: "path", not: false, name: "", op: "prefix", value: "" });
const reasonOf = (id) => `RL_${id.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`.slice(0, 64).replace(/_+$/, "");

/** `"90s"` as `[90, "s"]`. A duration in milliseconds stays text that the form cannot change. */
const parts = (per) => {
  const found = /^(\d+)(s|m|h)$/.exec(per ?? "");
  return found ? [Number(found[1]), found[2]] : null;
};

/**
 * Opens the form. `limit` is the rate limit to change or null, `route` the
 * route it is in or the one to start with, `routes` the names of the routes,
 * `taken` the names that rate limits have. `raw` is the text of the limit
 * that is changed, which opens as text when the form cannot show all of it,
 * and `parse` reads a text back into the model or throws what is wrong.
 * `sole` says the name of a text that is one rate limit.
 * `done(route, text, name)` writes it and may fail with a message.
 */
export function openLimitForm({ limit, route, routes, taken, raw, parse, sole, done }) {
  const start = limit?.when ? fromModel(limit.when) : null;
  const per = parts(limit?.per) ?? [1, "m"];
  const state = {
    id: limit?.id ?? "",
    route: route ?? routes[0] ?? "",
    mode: limit?.mode ?? "shadow",
    some: Boolean(limit?.when),
    when: start ? (start.group && !start.not ? start : { group: "all", not: false, items: [start] }) : { group: "all", not: false, items: [emptyRow()] },
    keys: (limit?.keys ?? [{ kind: "client-ip" }]).map((key) => ({ v4: 24, v6: 64, name: "", pointer: "", lowercase: false, hash: false, ...key })),
    limit: limit?.limit ?? 60,
    count: per[0],
    unit: per[1],
    burst: limit?.burst ?? 0,
    scope: limit?.scope ?? "local",
    store: limit?.["on-store-error"] ?? "local",
    action: { kind: "block", status: 429, reason: "", body: "", to: "", ...(limit?.action ?? {}) },
  };
  let reasoned = Boolean(limit);
  const preview = el("pre", { class: "rule-text", "aria-label": "The rate limit as text" });
  const result = el("div", { role: "alert" });
  const used = (name) => name !== limit?.id && taken.has(name);

  const built = () => ({
    id: state.id.trim(),
    mode: state.mode,
    when: state.some ? toModel(state.when.items.length === 1 && !state.when.items[0].group ? state.when.items[0] : state.when) : null,
    keys: state.keys.map((key) =>
      key.kind === "client-prefix" ? { kind: key.kind, v4: Number(key.v4), v6: Number(key.v6) } : key.kind === "header" ? { kind: key.kind, name: key.name.trim() } : key.kind === "json" ? { kind: key.kind, pointer: key.pointer.trim(), lowercase: key.lowercase, hash: key.hash } : { kind: key.kind },
    ),
    limit: Number(state.limit),
    per: `${Number(state.count)}${state.unit}`,
    burst: Number(state.burst) || 0,
    scope: state.scope,
    "on-store-error": state.store,
    action: {
      kind: state.action.kind,
      ...(state.action.kind === "divert" ? { to: state.action.to.trim(), "strip-credentials": state.action["strip-credentials"] } : { status: Number(state.action.status) }),
      ...(state.action.kind === "respond" ? { body: state.action.body.trim() } : {}),
      reason: state.action.reason.trim(),
    },
  });
  let reasonField = null;
  const show = () => {
    // The reason follows the name until a person types one.
    if (!reasoned && reasonField) {
      state.action.reason = state.id.trim() ? reasonOf(state.id.trim()) : "";
      reasonField.input.value = state.action.reason;
    }
    preview.textContent = limitText(built());
  };

  const text = (id, label, key, target, more = {}, options = {}) => {
    const input = el("input", { value: target[key] ?? "", oninput: () => ((target[key] = input.value), show()), ...more });
    return formField(id, label, input, options);
  };

  // Which requests count.
  const editor = conditionsEditor(() => state.when, () => show());
  const conditions = el("div", { hidden: !state.some }, editor.node);
  const which = el(
    "div",
    { class: "segments", role: "group", "aria-label": "Which requests count" },
    [[false, "Every request of the route"], [true, "Only requests that match"]].map(([some, label]) =>
      el("button", { type: "button", "aria-pressed": String(state.some === some), "data-some": String(some), onclick: () => {
        state.some = some;
        for (const button of which.children) button.setAttribute("aria-pressed", String(button.dataset.some === String(some)));
        conditions.hidden = !some;
        show();
      } }, label),
    ),
  );

  // What it counts by.
  const keysBox = el("div", { class: "limit-keys" });
  let serial = 0;
  const drawKeys = () => {
    keysBox.replaceChildren(
      ...state.keys.map((key, at) => {
        const id = `lk${(serial += 1)}`;
        const about = KEYS.find(([kind]) => kind === key.kind)?.[2];
        const kind = formField(`${id}-kind`, at ? "And by" : "Count by", select(KEYS.map(([k, label]) => [k, label]), key.kind, { onchange: (event) => ((key.kind = event.target.value), drawKeys()) }), { info: about });
        const more = [];
        if (key.kind === "client-prefix") {
          more.push(text(`${id}-v4`, "IPv4 prefix", "v4", key, { type: "number", min: 0, max: 32, step: 1, required: true }, { bound: "0 to 32", check: wholeIn(0, 32) }));
          more.push(text(`${id}-v6`, "IPv6 prefix", "v6", key, { type: "number", min: 0, max: 128, step: 1, required: true }, { bound: "0 to 128", check: wholeIn(0, 128) }));
        } else if (key.kind === "header") {
          more.push(text(`${id}-name`, "Header name", "name", key, { required: true, maxlength: 256, placeholder: "x-api-key", autocomplete: "off", spellcheck: "false" }, { bound: "1 to 256 characters" }));
        } else if (key.kind === "json") {
          more.push(text(`${id}-pointer`, "JSON pointer", "pointer", key, { required: true, maxlength: 256, placeholder: "/username", autocomplete: "off", spellcheck: "false" }, { bound: "starts with /", check: (value) => (value.trim().startsWith("/") ? "" : "A pointer starts with /, such as /username") }));
          const flag = (name, label) => el("label", { class: "checks one", for: `${id}-${name}` }, el("input", { type: "checkbox", id: `${id}-${name}`, checked: key[name], onchange: (event) => ((key[name] = event.target.checked), show()) }), el("span", {}, label));
          more.push(flag("lowercase", "Ignore case"), flag("hash", "Keep only a hash"));
        }
        const remove = state.keys.length > 1 ? iconButton("trash", `Remove key ${at + 1}`, () => (state.keys.splice(at, 1), drawKeys()), "danger") : null;
        return el("div", { class: "limit-key" }, kind, ...more, remove);
      }),
    );
    show();
  };
  const addKey = el("button", { type: "button", onclick: () => (state.keys.push({ kind: "header", v4: 24, v6: 64, name: "", pointer: "", lowercase: false, hash: false }), drawKeys()) }, icon("plus"), "Key");

  // How much.
  const amount = text("limit-count", "Requests", "limit", state, { type: "number", min: 1, max: 4294967295, step: 1, required: true }, { bound: "1 to 4294967295", check: wholeIn(1, 4294967295) });
  const every = text("limit-per", "In", "count", state, { type: "number", min: 1, max: 86400, step: 1, required: true }, { bound: "1 to 86400", check: wholeIn(1, 86400) });
  const unit = formField("limit-unit", "Unit", select(UNITS, state.unit, { onchange: (event) => ((state.unit = event.target.value), show()) }));
  const burst = text("limit-burst", "Burst", "burst", state, { type: "number", min: 0, max: 4294967295, step: 1, required: true }, { bound: "0 to 4294967295", check: wholeIn(0, 4294967295), info: "Requests that may come at once on top of the steady rate. With 0 the requests have to be spread over the time." });
  const storeField = formField("limit-store", "When the shared store is away", select(STORE, state.store, { onchange: (event) => ((state.store = event.target.value), show()) }), { info: "A share is the limit divided by the number of proxies that was last known. No choice blocks every request." });
  const scope = formField("limit-scope", "Counted", select(SCOPES, state.scope, { onchange: (event) => ((state.scope = event.target.value), (storeField.hidden = state.scope !== "global"), show()) }), { info: "Counting together needs the shared store of the process file. It can let a few requests too many through, because proxies exchange their counts several times a second." });
  storeField.hidden = state.scope !== "global";

  // What happens over the limit.
  const actionFields = el("div", { class: "row" });
  const drawAction = () => {
    const a = state.action;
    reasonField = text("limit-reason", "Reason code", "reason", a, { placeholder: "RL_LOGIN", required: true, maxlength: 64, oninput: (event) => ((reasoned = true), (a.reason = event.target.value), show()) }, { bound: "1 to 64 characters" });
    const fields = [
      a.kind === "divert"
        ? text("limit-to", "Decoy upstream", "to", a, { placeholder: "honeypot", required: true, maxlength: 256 }, { bound: "1 to 256 characters", info: "The upstream that gets the request instead of the real one." })
        : text("limit-status", "Status", "status", a, { type: "number", min: 200, max: 599, step: 1, required: true }, { bound: "200 to 599", check: wholeIn(200, 599) }),
      a.kind === "respond" ? text("limit-body", "Prepared body", "body", a, { required: true, maxlength: 256 }, { bound: "1 to 256 characters", info: "The name of a prepared answer of the policy." }) : null,
      a.kind === "divert" ? el("label", { class: "checks one", for: "limit-strip" }, el("input", { type: "checkbox", id: "limit-strip", checked: a["strip-credentials"] !== false, onchange: (event) => ((a["strip-credentials"] = event.target.checked), show()) }), el("span", {}, "Strip credentials")) : null,
      reasonField,
    ];
    actionFields.replaceChildren(...fields.filter(Boolean));
    show();
  };
  const actionKind = formField("limit-action", "Over the limit", select([["block", "Block"], ["respond", "Answer with a prepared body"], ["divert", "Send to a decoy"]], state.action.kind, { onchange: (event) => ((state.action.kind = event.target.value), drawAction()) }), { info: "A blocked request gets a Retry-After header with the seconds until the next one is let through." });

  const name = text("limit-id", "Name", "id", state, { required: true, maxlength: 64, autocomplete: "off", spellcheck: "false" }, {
    bound: "1 to 64 characters, and the name is the same everywhere in the policy",
    check: (value) => (NAME_BAD.test(value) ? "Use letters, digits and punctuation, no control or direction characters." : used(value.trim()) ? `A rate limit named ${value.trim()} exists. Choose another name.` : ""),
  });
  const where = formField("limit-route", "Route", select(routes.map((one) => [one, one]), state.route, { disabled: Boolean(limit), onchange: (event) => (state.route = event.target.value) }));
  const radios = MODES.map(([key]) => el("input", { type: "radio", name: "limit-mode", id: `limit-mode-${key}`, value: key, checked: key === state.mode, onchange: () => ((state.mode = key), show()) }));
  const mode = el(
    "fieldset",
    { class: "mode-choice", id: "limit-mode" },
    el("legend", {}, "Mode"),
    el("div", { class: "mode-options" }, MODES.map(([key, label, line], at) => el("label", { class: "mode-option", for: `limit-mode-${key}` }, radios[at], el("span", {}, el("strong", {}, label), el("span", { class: "fine" }, line))))),
  );

  // The form and the text are two ways to write the same node.
  let view = "form";
  const source = el("textarea", { class: "rule-source", id: "limit-source", spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", maxlength: 20000, "aria-label": "The rate limit as text", "aria-describedby": "limit-source-note" });
  const sourceNote = el("p", { class: "fine", id: "limit-source-note" }, "The text is saved as you write it. Comments inside are kept. A rate limit is one node named rate-limit.");
  const sourceWrong = el("p", { class: "wrong", role: "alert", hidden: true });
  const submit = el("button", { type: "submit", class: "main" }, limit ? "Update rate limit" : "Add rate limit");
  const formPart = el(
    "div",
    { class: "rule-form" },
    el("h3", {}, "Count"),
    which,
    conditions,
    keysBox,
    el("div", { class: "row tight" }, addKey, info("Keys", "Every different combination of the values gets a count of its own.")),
    el("h3", {}, "Limit"),
    el("div", { class: "row" }, amount, every, unit, burst),
    el("div", { class: "row" }, scope, storeField),
    el("h3", {}, "Then"),
    el("div", { class: "row" }, actionKind, actionFields),
    el("h3", {}, "As text"),
    preview,
  );
  const textPart = el("div", { class: "rule-text-edit", hidden: true }, source, sourceNote, sourceWrong);
  const say = (message) => {
    sourceWrong.textContent = message;
    sourceWrong.hidden = !message;
  };
  const mirror = () => {
    try {
      const one = sole(source.value);
      say(used(one.name) ? `A rate limit named ${one.name} exists. Choose another name.` : "");
    } catch (error) {
      say(error.message);
    }
  };
  source.addEventListener("input", mirror);
  const formButton = el("button", { type: "button", "aria-pressed": "true", onclick: () => setView("form") }, "Form");
  const textButton = el("button", { type: "button", "aria-pressed": "false", onclick: () => setView("text") }, "Text");
  const lock = (text_) => {
    formPart.hidden = text_;
    textPart.hidden = !text_;
    name.input.disabled = text_;
    for (const one of radios) one.disabled = text_;
    formButton.setAttribute("aria-pressed", String(!text_));
    textButton.setAttribute("aria-pressed", String(text_));
  };
  const take = (parsed) => {
    const wrapped = parsed.when ? fromModel(parsed.when) : null;
    const time = parts(parsed.per);
    if (!time) throw new Error(`The form counts in seconds, minutes or hours, and this limit has per=${parsed.per}`);
    Object.assign(state, {
      id: parsed.id, mode: parsed.mode, some: Boolean(wrapped),
      when: wrapped ? (wrapped.group && !wrapped.not ? wrapped : { group: "all", not: false, items: [wrapped] }) : { group: "all", not: false, items: [emptyRow()] },
      keys: parsed.keys.map((key) => ({ v4: 24, v6: 64, name: "", pointer: "", lowercase: false, hash: false, ...key })),
      limit: parsed.limit, count: time[0], unit: time[1], burst: parsed.burst, scope: parsed.scope, store: parsed["on-store-error"],
      action: { kind: "block", status: 429, reason: "", body: "", to: "", ...parsed.action },
    });
  };
  const setView = (next) => {
    if (next === view) return;
    if (next === "text") {
      source.value = limitText(built());
      view = "text";
      mirror();
    } else {
      try {
        take(parse(source.value));
      } catch (error) {
        return say(`The form cannot show this text, so it stays text. ${error.message}.`);
      }
      reasoned = true;
      view = "form";
      say("");
      name.input.value = state.id;
      for (const one of radios) one.checked = one.value === state.mode;
      for (const button of which.children) button.setAttribute("aria-pressed", String(button.dataset.some === String(state.some)));
      conditions.hidden = !state.some;
      amount.input.value = state.limit;
      every.input.value = state.count;
      unit.input.value = state.unit;
      burst.input.value = state.burst;
      scope.input.value = state.scope;
      storeField.input.value = state.store;
      storeField.hidden = state.scope !== "global";
      actionKind.input.value = state.action.kind;
      editor.redraw();
      drawKeys();
      drawAction();
    }
    lock(view === "text");
    (view === "text" ? source : name.input).focus();
  };

  const form = el(
    "form",
    {
      class: "builder limit-form",
      novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault();
        result.replaceChildren();
        let written;
        let id;
        if (view === "text") {
          try {
            id = sole(source.value).name;
            if (used(id)) return result.replaceChildren(notice("bad", `A rate limit named ${id} exists. Choose another name.`));
            written = `${source.value.replace(/\s+$/, "")}\n`;
          } catch (error) {
            return result.replaceChildren(notice("bad", error.message));
          }
        } else {
          const none = (item) => (item.group ? !item.items.length || item.items.some(none) : false);
          if (state.some && none(state.when)) return result.replaceChildren(notice("bad", "Say which requests count with at least one condition, and one in every group."));
          if (!state.route) return result.replaceChildren(notice("bad", "A rate limit belongs to a route, and the policy has none yet."));
          if (!validateForm(form)) return;
          const made = built();
          id = made.id;
          written = limitText(made);
        }
        submit.disabled = true;
        submit.textContent = "Working";
        try {
          await done(state.route, written, id);
          dialog.close();
        } catch (error) {
          if (error.status === 401) return dialog.close();
          result.replaceChildren(notice("bad", error.message));
          submit.disabled = false;
          submit.textContent = limit ? "Update rate limit" : "Add rate limit";
        }
      },
    },
    el("div", { class: "row" }, name, where),
    mode,
    el("div", { class: "segments", role: "group", "aria-label": "How to write the rate limit" }, formButton, textButton),
    formPart,
    textPart,
    result,
    el("div", { class: "dialog-foot" }, submit, el("button", { type: "button", onclick: () => dialog.close() }, "Cancel")),
  );
  const dialog = modal({ title: limit ? `Rate limit ${limit.id}` : "New rate limit", wide: true }, form);
  editor.redraw();
  drawKeys();
  drawAction();
  // A rate limit that has more in its text than the form shows opens as text.
  if (raw !== undefined) {
    let problem = "";
    try {
      const parsed = parse(raw);
      if (!parts(parsed.per)) problem = `The form counts in seconds, minutes or hours, and this limit has per=${parsed.per}`;
    } catch (error) {
      problem = error.message;
    }
    if (problem) {
      source.value = raw;
      view = "text";
      lock(true);
      say(`The form cannot show this rate limit, so it is text. ${problem}.`);
      source.focus();
    }
  }
  return dialog;
}
