// Pieces that several pages share: text formats, tables, panels and icons.
import { el } from "/app.js";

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
  profile: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4.5 20a7.5 7.5 0 0 1 15 0",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM16 16l4.5 4.5",
};
export const icon = (name) => shape("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true" }, shape("path", { d: ICONS[name] }));

export function table(columns, rows, caption) {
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
export const row = (...cells) => el("tr", {}, cells.map((cell) => (cell?.tagName === "TD" ? cell : el("td", {}, cell))));
export const count = (value) => el("td", { class: "num" }, numbers.format(value));
export const empty = (title, text) => el("p", { class: "empty" }, el("strong", {}, title), text);

export function head(title, text, ...buttons) {
  return el("div", { class: "head" }, el("div", {}, el("h1", {}, title), text && el("p", {}, text)), buttons.length ? el("div", { class: "row" }, buttons) : null);
}

/** A titled surface. `tools` sit on the right of the title. */
export function panel(title, { note, tools } = {}, ...content) {
  return el("section", { class: "panel" }, el("div", { class: "panel-head" }, el("h2", {}, title), tools), el("div", { class: "panel-body" }, note && el("p", { class: "lead" }, note), content));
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
