// Pieces that several pages share: text formats, tables, panels and icons.
import { el, hold, me, problem, say } from "/app.js";

// What a person chose for this browser. Nothing of it reaches the server.
export const CHOICES = { theme: "arkgate:theme", zone: "arkgate:zone" };
export function chosen(key) {
  try {
    return localStorage.getItem(CHOICES[key]) ?? "";
  } catch {
    return "";
  }
}
export const UTC = chosen("zone") === "utc";
/** A format for times in the zone that the person chose. */
export const times = (options) => new Intl.DateTimeFormat(undefined, { ...options, ...(UTC ? { timeZone: "UTC" } : {}) });

const dateTime = times({ dateStyle: "medium", timeStyle: "short" });
const exact = times({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const zone = times({ timeZoneName: "short" }).formatToParts(0).find((part) => part.type === "timeZoneName")?.value ?? "";
export const numbers = new Intl.NumberFormat();
const brief = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 2 });
/** 13.7M for a large number, 1,234 for a small one. */
export const compact = (value) => (value < 10_000 ? numbers.format(value) : brief.format(value));
export const percent = (part, whole) => (whole ? `${numbers.format(Math.round((part / whole) * 10_000) / 100)}%` : "0%");
export const when = (seconds) => el("time", { class: "nowrap", datetime: new Date(seconds * 1000).toISOString() }, dateTime.format(seconds * 1000));
export const moment = (seconds) => el("time", { class: "nowrap mono", datetime: new Date(seconds * 1000).toISOString() }, exact.format(seconds * 1000), " ", el("span", { class: "soft" }, zone));
export const plural = (count, one, many = `${one}s`) => `${numbers.format(count)} ${count === 1 ? one : many}`;
export const state = (kind, text) => el("span", { class: `state ${kind}` }, text);
export const mono = (text) => el("span", { class: "mono" }, text);
export const calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

export const SVG = "http://www.w3.org/2000/svg";
export function shape(tag, attributes, ...children) {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

const ICONS = {
  overview: "M3 11.5 12 4l9 7.5M5.5 10v9.5h13V10M10 19.5v-5h4v5",
  statistics: "M4 4v16h16M8 15l3.5-4 3 2.5L20 7",
  events: "M4 6h16M4 12h16M4 18h10",
  map: "M3 6h4v4H3zM3 14h4v4H3zM17 4h4v4h-4zM17 11h4v4h-4zM17 18h4v3h-4zM7 8c5 0 5-2.500 10-2.500M7 8c5 0 5 5 10 5M7 16c5 0 5-3 10-3M7 16c5 0 5 3.500 10 3.500",
  policy: "M12 3.5 19 6v5.5c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6zM9 12l2.2 2.2L15.2 10",
  changes: "M7 7.5v9M7 7.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM7 20.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM17 9.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM17 9.5c0 4-4 4.5-10 7",
  reference: "M8 6l-6 6 6 6M16 6l6 6-6 6M14 3l-4 18",
  tokens: "M13 10a5 5 0 1 0-3 3l8 8h3v-4h-3v-3h-2zM7 7h.1",
  audit: "M6 3.5h9L19 7.5v13H6zM9 11h7M9 15h7",
  menu: "M4 7h16M4 12h16M4 17h16",
  side: "M4 5h16v14H4zM9.5 5v14",
  chevron: "M9 6l6 6-6 6",
  clock: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17zM12 7.5V12l3 2",
  filter: "M4 6h16l-6.2 7.2V19l-3.6 1.5v-7.3z",
  refresh: "M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 3.5v4h-4",
  close: "M7 7l10 10M17 7 7 17",
  only: "M12 5v14M5 12h14",
  without: "M5 12h14",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5",
  members: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM2.5 20a6.5 6.5 0 0 1 13 0M16.5 4.5a3.5 3.5 0 0 1 0 6.5M18 14a6.5 6.5 0 0 1 3.5 6",
  groups: "M12 4.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM5.5 14.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM18.5 14.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM12 9.5v2.5M12 12l-6 2.5M12 12l6 2.5",
  roles: "M12 3.5 19 6v5.5c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6zM12 8v8M8.5 12h7",
  profile: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4.5 20a7.5 7.5 0 0 1 15 0",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM16 16l4.5 4.5",
  flows: "M3 9.5h6v5H3zM15 3.5h6v5h-6zM15 15.5h6v5h-6zM9 12h3M12 12V6h3M12 12v6h3",
  undo: "M9 7 4.5 11.5 9 16M4.5 11.5H15a4.5 4.5 0 0 1 0 9h-3",
  redo: "M15 7l4.5 4.5L15 16M19.5 11.5H9a4.5 4.5 0 0 0 0 9h3",
  grip: "M9 6h.01M15 6h.01M9 12h.01M15 12h.01M9 18h.01M15 18h.01",
  warn: "M12 4.5 21 19.5H3zM12 10v4.5M12 17h.01",
  check: "M5 12.5l4.5 4.5L19 7.5",
  up: "M6 15l6-6 6 6",
  down: "M6 9l6 6 6-6",
  scores: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  edit: "M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4",
  domains: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17zM3.5 12h17M12 3.5c2.4 2.4 3.5 5.2 3.5 8.5s-1.100 6.100-3.500 8.500c-2.400-2.400-3.500-5.200-3.500-8.500s1.100-6.100 3.500-8.500z",
  copy: "M8 8h11v12H8zM5 16V4h11",
  trash: "M4.5 7h15M9 7V4.5h6V7M6.5 7l1 13h9l1-13M10 11v5M14 11v5",
  live: "M4 19V9M10 19V5M16 19v-7M21 19H3",
  info: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17zM12 11v5.5M12 7.5h.01",
  ban: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17zM6 6l12 12",
  enable: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17zM8.5 12.5l2.5 2.5 4.5-5",
  signout: "M10 4.5H5v15h5M14 8l4 4-4 4M18 12H9",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  unlock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 6.5-1.8",
  download: "M12 4v11M7.5 10.5 12 15l4.5-4.5M5 19.5h14",
  send: "M4 12 20 4l-4.5 16-3.5-6.5zM12 13.5 20 4",
  plus: "M12 5v14M5 12h14",
  more: "M12 6h.01M12 12h.01M12 18h.01",
  sort: "M8 9l4-4 4 4M8 15l4 4 4-4",
  back: "M15 6l-6 6 6 6",
  link: "M10 14a4 4 0 0 0 5.700 0l3-3a4 4 0 0 0-5.700-5.700l-1 1M14 10a4 4 0 0 0-5.700 0l-3 3a4 4 0 0 0 5.700 5.700l1-1",
  reorder: "M12 4v16M8 8l4-4 4 4M8 16l4 4 4-4",
  pause: "M8 5v14M16 5v14",
  play: "M7 5l12 7-12 7z",
  expand: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  shrink: "M9 4v5H4M15 4v5h5M9 20v-5H4M15 20v-5h5",
  table: "M4 5h16v14H4zM4 10h16M10 10v9",
  rotate: "M20 12a8 8 0 1 1-2.6-5.9M20 4v5h-5",
};
export const icon = (name) => shape("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true" }, shape("path", { d: ICONS[name] }));

/**
 * A table. A column is a name ("#Count" aligns right) or `{ key, label, num }`.
 * With `sort` (a list from `listControls`) the heads of columns that have a
 * `key` are buttons that order the rows, and `aria-sort` says which one is on.
 * On a narrow screen each row stacks, every cell under the name of its column.
 */
export function table(columns, rows, caption, sort = null) {
  const spec = columns.map((column) => {
    if (typeof column !== "string") return column;
    const number = column.startsWith("#");
    return { label: number ? column.slice(1) : column, num: number };
  });
  const heads = spec.map((column) => {
    const on = sort && column.key && sort.state.sort === column.key;
    const label = column.sr ? el("span", { class: "visually-hidden" }, column.label) : column.label;
    if (!sort || !column.key) return el("th", { scope: "col", class: column.num && "num" }, label);
    const button = el("button", { type: "button", class: "sort", onclick: () => sort.order(column.key) }, label, icon(on ? (sort.state.dir === "desc" ? "down" : "up") : "sort"));
    return el("th", { scope: "col", class: column.num && "num", "aria-sort": on ? (sort.state.dir === "desc" ? "descending" : "ascending") : "none" }, button);
  });
  for (const tr of rows) {
    if (!tr?.children || tr.classList.contains("more")) continue;
    [...tr.children].forEach((cell, at) => {
      if (cell.tagName === "TD" && !cell.dataset.label && spec[at] && !spec[at].sr) cell.dataset.label = spec[at].label;
    });
  }
  return el(
    "div",
    { class: "scroll", tabindex: 0, role: "region", "aria-label": caption },
    el("table", { class: "stack" }, el("thead", {}, el("tr", {}, heads)), el("tbody", {}, rows)),
  );
}
export const row = (...cells) => el("tr", {}, cells.map((cell) => (cell?.tagName === "TD" ? cell : el("td", {}, cell))));
export const count = (value) => el("td", { class: "num" }, numbers.format(value));

/** An empty list. The one next step is an `action`, a button or a link. */
export const empty = (title, text, action = null) => el("div", { class: "empty" }, el("strong", {}, title), text, action && el("div", { class: "empty-action" }, action));
/** A list that failed to load: the cause as text and one way to go on. */
export const failure = (error, retry) => el("div", { class: "empty", role: "alert" }, el("strong", {}, "Could not load"), error?.message ?? String(error), retry && el("div", { class: "empty-action" }, el("button", { type: "button", onclick: retry }, "Try again")));
/** A list that is loading: rows of the real shape as a skeleton, and the word for a screen reader. */
export const loading = (text = "Loading") => el("div", { class: "skeleton-list", role: "status" }, el("span", { class: "visually-hidden" }, text), [0, 1, 2, 3].map(() => el("span", { class: "skeleton row-line", "aria-hidden": "true" })));

export function head(title, text, ...buttons) {
  return el("div", { class: "head" }, el("div", {}, el("h1", {}, title), text && el("p", {}, text)), buttons.length ? el("div", { class: "row" }, buttons) : null);
}

/** A titled surface. `tools` sit on the right of the title. */
export function panel(title, { note, tools, ink = false } = {}, ...content) {
  return el("section", { class: ink ? "panel ink" : "panel" }, el("div", { class: "panel-head" }, el("h2", {}, title), tools), el("div", { class: "panel-body" }, note && el("p", { class: "lead" }, note), content));
}

export function facts(pairs) {
  return el("dl", { class: "facts" }, pairs.filter(([, value]) => value !== undefined && value !== null && value !== "").flatMap(([name, value]) => [el("dt", {}, name), el("dd", {}, value)]));
}

export function choice(id, label, options, value, change) {
  const select = el("select", { id, onchange: () => change(select.value) }, options.map(([option, text]) => el("option", { value: option, selected: option === value }, text)));
  return el("div", { class: "choice" }, el("label", { for: id }, label), select);
}

/** Buttons of which one is on. */
export function segments(label, options, value, change) {
  return el("div", { class: "segments", role: "group", "aria-label": label }, options.map(([option, text]) => el("button", { type: "button", "aria-pressed": String(option === value), onclick: () => change(option) }, text)));
}

/** A button with an icon and no text. `label` names the action and its object. */
export function iconButton(name, label, onclick, kind = "") {
  return el("button", { type: "button", class: `quiet ${kind}`.trim(), "aria-label": label, title: label, onclick }, icon(name));
}

// Shared parts of forms, lists and dialogs. Every page uses these and no page
// has a copy of its own.
let serial = 0;
const uid = (name) => `${name}-${(serial += 1)}`;
export const debounce = (work, wait = 200) => {
  let timer;
  const call = (...args) => (clearTimeout(timer), (timer = setTimeout(() => work(...args), wait)));
  call.now = (...args) => (clearTimeout(timer), work(...args));
  return call;
};
/** A short message at the foot of the page. */
export const toast = (text) => say(text);

/** A small neutral label, for a role, a group or a count of things. */
export const tag = (text, ...more) => el("span", { class: "tag" }, text, ...more);

/** A message in the page. `kind` is info, warn or bad. */
export function notice(kind, ...content) {
  return el("div", { class: `notice ${kind}`, role: kind === "bad" ? "alert" : "status" }, icon(kind === "info" ? "info" : "warn"), el("div", {}, content));
}

/** The bar of tabs of a page. `items` are `{ key, label, href }`, or without `href` a button that calls `change(key)`. */
export function tabBar(label, items, current, change) {
  const tabs = items.map((item) => {
    const on = item.key === current;
    const attributes = { role: "tab", class: "tab", "aria-selected": String(on), tabindex: on ? 0 : -1, "data-tab": item.key };
    if (item.href) return el("a", { ...attributes, href: item.href, "aria-current": on ? "page" : null }, item.label);
    return el("button", { ...attributes, type: "button", onclick: () => change(item.key) }, item.label);
  });
  return el("div", {
    class: "tabs", role: "tablist", "aria-label": label,
    onkeydown: (event) => {
      const at = tabs.indexOf(document.activeElement);
      if (at < 0 || !["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      const next = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : (at + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
      tabs[next].focus();
    },
  }, tabs);
}

// One popover open at a time: it ends on Escape, on a press outside, and when focus leaves it.
let shown = null;
function hide() {
  if (!shown) return;
  shown.panel.hidden = true;
  shown.button.setAttribute("aria-expanded", "false");
  shown = null;
}
document.addEventListener("pointerdown", (event) => shown && !shown.root.contains(event.target) && hide());
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape" || !shown) return;
  const { button } = shown;
  event.preventDefault();
  event.stopPropagation();
  hide();
  button.focus();
}, true);
function attach(button, panel, root) {
  button.addEventListener("click", () => {
    if (shown?.panel === panel) return hide();
    hide();
    panel.hidden = false;
    button.setAttribute("aria-expanded", "true");
    shown = { root, panel, button };
    const edge = root.getBoundingClientRect();
    panel.classList.toggle("end", edge.left > innerWidth / 2);
  });
  root.addEventListener("focusout", (event) => shown?.root === root && !root.contains(event.relatedTarget) && hide());
}

/** An info icon that opens a short explanation. The page keeps no paragraph for it. */
export function info(label, ...text) {
  const id = uid("info");
  const panel = el("div", { class: "pop", role: "note", id, hidden: true }, text);
  const button = el("button", { type: "button", class: "quiet info", "aria-label": `About ${label}`, title: `About ${label}`, "aria-expanded": "false", "aria-controls": id }, icon("info"));
  const root = el("span", { class: "pop-wrap" }, button, panel);
  attach(button, panel, root);
  return root;
}

/** One menu of the secondary actions of a row or a page. `items` are `{ label, icon, run, kind }`. */
export function overflow(label, items, symbol = "more") {
  const id = uid("menu");
  const panel = el("div", { class: "pop menu", role: "menu", id, hidden: true }, items.map((item) => el("button", {
    type: "button", role: "menuitem", class: `quiet ${item.kind ?? ""}`.trim(),
    onclick: () => (hide(), item.run()),
  }, icon(item.icon), item.label)));
  const button = el("button", { type: "button", class: "quiet", "aria-label": label, title: label, "aria-haspopup": "menu", "aria-expanded": "false", "aria-controls": id }, icon(symbol));
  const root = el("span", { class: "pop-wrap" }, button, panel);
  attach(button, panel, root);
  panel.addEventListener("keydown", (event) => {
    const buttons = [...panel.querySelectorAll("button")];
    const at = buttons.indexOf(document.activeElement);
    if (event.key === "ArrowDown") (event.preventDefault(), buttons[(at + 1) % buttons.length].focus());
    if (event.key === "ArrowUp") (event.preventDefault(), buttons[(at - 1 + buttons.length) % buttons.length].focus());
  });
  button.addEventListener("click", () => !panel.hidden && panel.querySelector("button")?.focus());
  return root;
}

/**
 * A form field: label, the input, an info icon, one short line (`hint`, and
 * `bound` which states the limits), and the error. The error shows on blur,
 * and on submit through `validate()` of the node. `check(value)` returns the
 * error text or nothing.
 */
export function field(id, label, input, { hint, bound, info: help, check } = {}) {
  input.id = id;
  const wrong = el("p", { class: "wrong", id: `${id}-wrong`, hidden: true });
  const line = [hint, bound].filter(Boolean).join(". ");
  const fine = line && el("p", { class: "fine", id: `${id}-fine` }, line);
  input.setAttribute("aria-describedby", [fine && `${id}-fine`, `${id}-wrong`].filter(Boolean).join(" "));
  const node = el("div", { class: "field" }, el("div", { class: "label-line" }, el("label", { for: id }, label), help && info(label, help)), input, fine, wrong);
  node.validate = () => {
    const value = input.type === "checkbox" ? input.checked : input.value;
    let message = "";
    if (input.required && (input.type === "checkbox" ? !value : !String(value).trim())) message = "Required";
    else if (check) message = check(value) || "";
    if (!message && input.checkValidity && !input.checkValidity()) message = input.validationMessage;
    wrong.textContent = message;
    wrong.hidden = !message;
    if (message) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
    return !message;
  };
  input.addEventListener("blur", () => node.validate());
  input.addEventListener("input", () => input.getAttribute("aria-invalid") && node.validate());
  node.input = input;
  return node;
}
/**
 * Checks every field of a form that is shown. The first wrong one gets the
 * focus. A field in a part that is hidden is not asked: its message could not
 * be seen, and the form does not write what it hides.
 */
export function validateForm(root) {
  let first = null;
  for (const node of root.querySelectorAll(".field")) if (node.validate && !node.closest("[hidden]") && !node.validate() && !first) first = node.input;
  first?.focus();
  return !first;
}

/**
 * The control that gets the focus when a dialog closes: the one that opened
 * it, or, when the page was drawn again under the dialog and that node is
 * gone, the control that now has its id or its name.
 */
function back(opener) {
  if (!opener || opener.isConnected) return opener;
  if (opener.id) return document.getElementById(opener.id);
  const name = opener.getAttribute?.("aria-label");
  if (!name) return null;
  return [...document.querySelectorAll("main [aria-label]")].find((node) => node.getAttribute("aria-label") === name) ?? null;
}

/**
 * A dialog over the page: a title, a close icon, Escape, and the focus back
 * on the control that opened it. Returns `{ box, close, body }`.
 */
export function modal({ title, wide = false, onclose }, ...content) {
  const opener = document.activeElement;
  const id = uid("dialog");
  const box = el("dialog", { class: `confirm${wide ? " wide" : ""}`, "aria-labelledby": `${id}-title` });
  const close = () => {
    if (!box.isConnected) return;
    box.close();
    box.remove();
    back(opener)?.focus();
    onclose?.();
  };
  box.addEventListener("cancel", (event) => (event.preventDefault(), close()));
  const body = el("div", { class: "dialog-body" }, content);
  box.append(el("div", { class: "dialog-head" }, el("h2", { id: `${id}-title` }, title), iconButton("close", "Close", close)), body);
  document.body.append(box);
  box.showModal();
  const first = box.querySelector("[autofocus]") ?? box.querySelector(".dialog-body :is(input, select, textarea):not([type=hidden]):not([hidden]):not([readonly])") ?? box.querySelector(".dialog-foot button");
  first?.focus();
  return { box, close, body };
}

/**
 * Asks once, or takes a form. `fields` and `preview` are nodes, `effects` a
 * list of short lines of what happens. `work(form, password)` does the change,
 * the dialog stays open with the server's message when it fails. A
 * `danger` kind leaves the focus on Cancel. Without `label` it only informs.
 */
export function confirmDialog({ title, text, effects = [], fields, preview, label, kind = "main", work, password = false, wide = false }) {
  const result = el("div", { role: "alert" });
  const own = password && field("confirm-password", "Your password", el("input", { type: "password", autocomplete: "current-password", required: true, maxlength: 256 }));
  const submit = label && el("button", { type: "submit", class: kind }, label);
  const cancel = el("button", { type: "button", autofocus: kind === "danger" || !label, onclick: () => dialog.close() }, label ? "Cancel" : "Close");
  const form = el(
    "form",
    {
      class: "narrow-form", novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault();
        if (!work || !validateForm(form)) return;
        submit.disabled = true;
        submit.textContent = "Working";
        result.replaceChildren();
        try {
          await work(form, own ? own.input.value : undefined);
          dialog.close();
        } catch (error) {
          if (error.status === 401) return dialog.close();
          result.replaceChildren(problem(error));
          submit.disabled = false;
          submit.textContent = label;
        }
      },
    },
    own && el("input", { type: "text", autocomplete: "username", value: me() ?? "", hidden: true, readonly: true }),
    text && el("p", { class: "soft" }, text),
    effects.length ? el("ul", { class: "effects" }, effects.map((one) => el("li", {}, one))) : null,
    fields,
    preview,
    own,
    result,
    el("div", { class: "dialog-foot" }, submit, cancel),
  );
  const dialog = modal({ title, wide }, form);
  return dialog;
}

/** The state of a list in the address: search, filters and sort. The bar redraws nothing but itself. */
export function listControls({ path, question, label, filters = [], sort, sortParam = "sort", sorts, keep = {}, change, placeholder = "Search" }) {
  const query = new URLSearchParams(question ?? "");
  // A sort key from the address is only taken when it is a plain name, is not
  // one that every object has (such as __proto__) and, when the list declares
  // its columns in `sorts`, is one of them. Else the default order stands.
  const given = query.get(sortParam);
  const known = given && /^[A-Za-z][\w-]*$/.test(given) && !(given in Object.prototype) && (!sorts || sorts.includes(given));
  const state = { q: query.get("q") ?? "", sort: known ? given : sort, dir: query.get("dir") === "desc" ? "desc" : "asc" };
  for (const filter of filters) state[filter.key] = filter.options.some(([value]) => value === query.get(filter.key)) ? query.get(filter.key) : "";
  // The page that made these controls may be left while a late answer still reaches them. It must not write its address over the page that is open now.
  const remember = () => {
    if (location.hash.split("?")[0] !== `#/${path}`) return;
    const next = new URLSearchParams(Object.entries(keep).filter(([, value]) => value));
    if (state.q) next.set("q", state.q);
    for (const filter of filters) if (state[filter.key]) next.set(filter.key, state[filter.key]);
    if (sort && state.sort !== sort) next.set(sortParam, state.sort);
    if (state.dir === "desc") next.set("dir", "desc");
    const text = next.toString();
    history.replaceState(null, "", `#/${path}${text ? `?${text}` : ""}`);
  };
  const id = uid("find");
  const find = el("input", { id, type: "search", "aria-label": `Search ${label}`, placeholder, autocomplete: "off", spellcheck: "false", maxlength: 80, value: state.q });
  const run = () => (remember(), update(), change());
  // A search waits a moment for the next key. When its page was left in that moment, as for the other tab of the
  // same address, the search is dropped: it would write the address of a list that is no longer there.
  const typed = debounce(() => find.isConnected && ((state.q = find.value.trim()), run()));
  find.addEventListener("input", typed);
  find.addEventListener("keydown", (event) => event.key === "Enter" && (event.preventDefault(), typed.now()));
  const selects = filters.map((filter) => {
    const select = el("select", { "aria-label": filter.label, onchange: () => ((state[filter.key] = select.value), run()) }, filter.options.map(([value, text]) => el("option", { value, selected: value === state[filter.key] }, text)));
    return [filter, select];
  });
  const total = el("span", { class: "soft count-line", role: "status" });
  const clearButton = iconButton("close", "Clear search and filters", () => clear());
  const active = () => Boolean(state.q) || filters.some((filter) => state[filter.key]);
  const update = () => (clearButton.hidden = !active());
  function clear() {
    state.q = "";
    find.value = "";
    for (const [filter, select] of selects) (state[filter.key] = ""), (select.value = "");
    run();
    find.focus();
  }
  update();
  const bar = el("div", { class: "list-bar" }, el("div", { class: "find" }, icon("search"), find), selects.map(([, select]) => el("div", { class: "pick" }, select)), clearButton, total);
  return {
    bar, state, clear, remember, active,
    /** Order by a column, and the same column again turns the order. */
    order(key) {
      state.dir = state.sort === key && state.dir === "asc" ? "desc" : "asc";
      state.sort = key;
      run();
    },
    count(shownRows, all) {
      total.textContent = shownRows === all ? `${numbers.format(all)}` : `${numbers.format(shownRows)} of ${numbers.format(all)}`;
    },
    /** What to show when no row is left: nothing exists, or the filter hides everything. */
    none(all, nothing) {
      if (!all) return nothing;
      return empty("Nothing matches", "No row fits the search and the filters.", el("button", { type: "button", onclick: clear }, "Clear"));
    },
    /** Rows by the sort of the list. `by` gives the value of a column for a row. */
    sorted(rows, by) {
      const sign = state.dir === "desc" ? -1 : 1;
      return [...rows].sort((a, b) => {
        const [x, y] = [by(a, state.sort), by(b, state.sort)];
        return (typeof x === "number" && typeof y === "number" ? x - y : String(x ?? "").localeCompare(String(y ?? ""))) * sign;
      });
    },
  };
}

/** Leaving a page with work that is not saved asks once. `unsaved()` says whether there is such work. */
export function guardLeave(at, unsaved) {
  const before = (event) => unsaved() && (event.preventDefault(), (event.returnValue = ""));
  window.addEventListener("beforeunload", before);
  hold({
    at, unsaved,
    ask: (go) => confirmDialog({ title: "Leave this page", text: "Changes that are not saved are lost.", label: "Leave", kind: "danger", work: async () => go() }),
  });
  return () => (window.removeEventListener("beforeunload", before), hold(null));
}
