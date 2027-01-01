// The session, the API client and the routes. Text from the server only ever
// reaches the page as text nodes.
import { forgetAccount } from "/forget.js";
import { CHOICES, chosen, icon, plural, times } from "/parts.js";
import * as views from "/views.js";

export function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "value") node.value = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.error ?? "The admin server sent an answer that this page cannot read.");
    this.status = status;
    this.problems = body?.problems ?? [];
  }
}

// The look that a person chose wins over the one of the system.
export function look(theme = chosen("theme")) {
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}
look();

const app = document.getElementById("app");
const notice = document.getElementById("notice");
let session = null;
let leave = null;
let visit = 0;

// What the account may do, from its roles and its groups.
export const may = (permission) => session?.permissions?.includes(permission) ?? false;
export const me = () => session?.name;
export const account = () => session;
export const DRAFT_KEY = "arkgate:draft";
export function clearDraft() {
  views.resetDraft?.();
  forgetDraft();
}
// Removes the saved copy and leaves an open editor as it is.
export function forgetDraft() {
  try {
    sessionStorage.removeItem(DRAFT_KEY);
  } catch {
    // Ignore storage errors when sessionStorage is unavailable.
  }
}

/** Keeps a value in the tab. Says so when the browser refuses, and tells the caller. */
export function keepInTab(key, value) {
  try {
    sessionStorage.setItem(key, value);
    return true;
  } catch {
    say("The browser did not keep that. Continue here without leaving the page.");
    return false;
  }
}
export async function api(method, path, body, background = false) {
  const headers = {};
  if (method !== "GET") {
    headers["content-type"] = "application/json";
    headers["x-arkgate-token"] = session?.csrf ?? "";
  }
  if (background) headers["x-arkgate-background"] = "1";
  let response;
  try {
    response = await fetch(`/api/v1/${path}`, {
      method,
      headers,
      body: method === "GET" ? undefined : JSON.stringify(body ?? {}),
    });
  } catch {
    throw new ApiError(0, { error: "The admin server does not answer. The proxies keep running with their current policy." });
  }
  const answer = await response.json().catch(() => null);
  if (response.ok && answer) {
    if (method === "GET" || path === "analytics" || path === "map") fresh();
    return answer;
  }
  const error = new ApiError(response.status, answer);
  if (response.status === 401 && path !== "session") {
    session = null;
    clearDraft();
    forgetAccount();
    signIn("Your session has ended. Sign in to continue.");
  }
  throw error;
}

let noticeTimer;
/** The toast: one short line at the foot of the page that says what changed. */
export function say(text) {
  notice.textContent = text;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => (notice.textContent = ""), 5000);
}

export function go(path) {
  if (location.hash === `#/${path}`) route();
  else location.hash = `#/${path}`;
}

let touched = 0;
for (const kind of ["pointermove", "pointerdown", "keydown", "wheel"]) document.addEventListener(kind, () => (touched = Date.now()), { passive: true });
/** Nobody moved the pointer or typed just now, so the page may change. */
export const resting = () => Date.now() - touched > 1500;

/**
 * Calls `work` every few seconds while the page is in front. A page that
 * loaded slowly may call this after somebody went on, so the timer ends
 * itself when `node` of that page is not shown, or no longer.
 */
const timers = new Set();
export function every(work, seconds = 5, node = null) {
  let shown = false;
  let waited = 0;
  const end = () => (clearInterval(timer), timers.delete(timer));
  const timer = setInterval(() => {
    if (node && !node.isConnected) return shown || (waited += seconds) > 30 ? end() : null;
    shown = true;
    if (!document.hidden) work();
  }, seconds * 1000);
  timers.add(timer);
  leave = () => {
    for (const one of timers) clearInterval(one);
    timers.clear();
  };
}

export function problem(error) {
  const box = el("div", { class: "error", role: "alert" }, error.message);
  if (error.problems?.length) {
    const lines = error.problems.map((p) => {
      const place = p.line ? `Line ${p.line}: ` : p.location ? `${p.location}: ` : "";
      return el("li", {}, place, p.message);
    });
    box.append(el("ul", {}, lines));
  }
  return box;
}

/** A button that cannot be pressed twice and shows what went wrong. */
export function action(label, work, { kind = "", target } = {}) {
  const button = el("button", { type: "button", class: kind }, label);
  button.addEventListener("click", async () => {
    button.disabled = true;
    target?.replaceChildren();
    try {
      await work();
    } catch (error) {
      if (error.status !== 401) target ? target.replaceChildren(problem(error)) : say(error.message);
    } finally {
      button.disabled = false;
    }
  });
  return button;
}

function signIn(message) {
  leave?.();
  leave = null;
  // A dialog lies over the page and may show a secret or wait for a
  // password. Without a session it has no business on the screen.
  for (const box of document.querySelectorAll("dialog")) {
    box.close();
    box.remove();
  }
  visit += 1;
  document.title = "Sign in - Arkgate";
  const name = el("input", { id: "name", name: "name", autocomplete: "username", autocapitalize: "none", spellcheck: "false", required: true, maxlength: 64 });
  const password = el("input", { id: "password", name: "password", type: "password", autocomplete: "current-password", required: true });
  const button = el("button", { class: "main" }, "Sign in");
  const result = el("div", { class: "field" }, message ? el("p", { class: "hint" }, message) : null);
  const form = el(
    "form",
    {
      onsubmit: async (event) => {
        event.preventDefault();
        button.disabled = true;
        button.textContent = "Checking";
        try {
          session = await api("POST", "session", { name: name.value.trim(), password: password.value });
          shell();
          route();
        } catch (error) {
          result.replaceChildren(problem(error));
          password.value = "";
          password.focus();
        } finally {
          button.disabled = false;
          button.textContent = "Sign in";
        }
      },
    },
    result,
    el("div", { class: "field" }, el("label", { for: "name" }, "Name"), name),
    el("div", { class: "field" }, el("label", { for: "password" }, "Password"), password),
    button,
  );
  app.replaceChildren(
    el(
      "main",
      { class: "sign-in", id: "main" },
      el("img", { src: "/mark.svg", width: 52, height: 62, alt: "" }),
      el("h1", {}, "Arkgate admin"),
      el("p", {}, "Accounts are created on the host with ", el("code", {}, "arkgate account"), "."),
      form,
      document.body.hasAttribute("data-oidc") && el("button", {
        type: "button", onclick: () => location.assign("/oidc/start"),
      }, "Sign in with OpenID Connect"),
    ),
  );
  name.focus();
}

// The order follows the work of an operator: watch, protect, give access, run.
const PAGES = [
  ["overview", "Overview", "Monitor"],
  ["events", "Events", "Monitor"],
  ["statistics", "Analytics", "Monitor"],
  ["map", "Traffic map", "Monitor"],
  ["scores", "Client scores", "Monitor"],
  ["domains", "Domains", "Protect"],
  ["policy", "Policy", "Protect"],
  ["rules", "Rules", "Protect"],
  ["flows", "Sequence flows", "Protect"],
  ["changes", "Changes", "Protect"],
  ["members", "Members", "Access", ["accounts"]],
  ["groups", "Groups", "Access", ["accounts"]],
  ["roles", "Roles", "Access"],
  ["integrations", "Integrations", "System", ["notify"]],
  ["settings", "Settings", "System", ["accounts", "settings"]],
  ["tokens", "Access tokens", "System"],
  ["audit", "Audit log", "System"],
  ["reference", "API", "System"],
  // Opens from the name at the top.
  ["profile", "Profile", null],
];
const open = (page) => !page[3] || page[3].some(may);

export function waiting(count) {
  const badge = document.getElementById("waiting");
  if (!badge) return;
  badge.hidden = count === 0;
  badge.textContent = count;
  badge.setAttribute("aria-label", `${count} waiting`);
}

// The four groups of the rail. Each opens the page of its group that was open last.
const GROUPS = [["Monitor", "overview"], ["Protect", "policy"], ["Access", "members"], ["System", "settings"]];
const lastOf = {};

/** One short line of the state of the proxies, from the overview of the admin server. */
function fleetLine(data) {
  const active = data.active?.sequence;
  const list = data.replicas ?? [];
  if (!list.length) return ["warn", "No proxy is listed", "0/0"];
  const down = list.filter((r) => !r.up).length;
  const count = `${list.length - down}/${list.length}`;
  if (down) return ["bad", `${down} of ${plural(list.length, "proxy", "proxies")} not answering`, count];
  const behind = list.filter((r) => r.sequence !== active).length;
  if (behind) return ["warn", `${plural(behind, "proxy", "proxies")} behind`, count];
  return ["good", `${plural(list.length, "proxy", "proxies")} up to date`, count];
}
async function watchFleet() {
  const mark = document.getElementById("fleet");
  if (!mark) return;
  try {
    const response = await fetch("/api/v1/overview", { headers: { "x-arkgate-background": "1" } });
    if (!response.ok) return;
    const data = await response.json();
    const [kind, text, count] = fleetLine(data);
    mark.className = `fleet ${kind}`;
    mark.lastChild.textContent = count;
    mark.setAttribute("aria-label", text);
    mark.title = text;
    waiting(data.waiting?.length ?? 0);
  } catch {
    // The mark keeps what it showed.
  }
}
setInterval(() => !document.hidden && session && watchFleet(), 30000);

/** A menu that opens from a button, ends on Escape and on a press outside, and gives the focus back. */
function menuOf(button, menu) {
  const close = (focus = false) => {
    if (menu.hidden) return;
    menu.hidden = true;
    button.setAttribute("aria-expanded", "false");
    if (focus) button.focus();
  };
  button.addEventListener("click", () => {
    const open = menu.hidden;
    if (open) {
      menu.hidden = false;
      button.setAttribute("aria-expanded", "true");
      menu.querySelector("a, button")?.focus();
    } else close(true);
  });
  document.addEventListener("pointerdown", (event) => !menu.hidden && !menu.parentElement.contains(event.target) && close());
  menu.addEventListener("keydown", (event) => event.key === "Escape" && (event.stopPropagation(), close(true)));
  menu.addEventListener("focusout", (event) => !menu.contains(event.relatedTarget) && event.relatedTarget && close());
  menu.addEventListener("click", (event) => event.target.closest("a") && close());
  return close;
}

function shell() {
  const link = ([path, label, group]) =>
    el("a", { href: `#/${path}`, "data-page": path, "data-group": group ?? "", title: label }, el("span", {}, label), path === "changes" && el("span", { id: "waiting", class: "count", hidden: true }));
  const open_ = PAGES.filter(open);
  const groups = GROUPS.filter(([name]) => open_.some((page) => page[2] === name));
  const rail = groups.map(([name, icon_]) => {
    const first = open_.find((page) => page[2] === name)[0];
    return el("a", { href: `#/${first}`, "data-group-link": name, "aria-label": name }, el("span", { class: "dot" }, icon(icon_)), name);
  });
  const roles = [...session.roles, ...(session.groups ?? [])].join(", ") || "viewer";
  const looks = [["", "System"], ["light", "Light"], ["dark", "Dark"]];
  const choose = (value) => {
    try {
      if (value) localStorage.setItem(CHOICES.theme, value);
      else localStorage.removeItem(CHOICES.theme);
    } catch {
      return say("This browser does not keep the choice.");
    }
    look(value);
    for (const one of segment.children) one.setAttribute("aria-pressed", String(one.dataset.value === value));
  };
  const segment = el("div", { class: "segments", role: "group", "aria-label": "Look" }, looks.map(([value, text]) => el("button", { type: "button", "data-value": value, "aria-pressed": String(value === chosen("theme")), onclick: () => choose(value) }, text)));
  const menu = el(
    "div",
    { class: "menu-pop", id: "account-menu", role: "group", "aria-label": "Account", hidden: true },
    el("div", { class: "who-line" }, el("b", {}, session.name), el("small", {}, roles)),
    el("hr"),
    el("a", { href: "#/profile", class: "item me" }, icon("profile"), "Sessions and password"),
    el("div", { class: "look" }, el("small", {}, "Look"), segment),
    el("hr"),
    action("Sign out", async () => {
      // The cookie is cleared even when the server answers with a failure, so the page leaves the session in both cases.
      let failure;
      try {
        await api("DELETE", "session");
      } catch (error) {
        failure = error;
      }
      session = null;
      clearDraft();
      forgetAccount();
      signIn(failure ? `Signed out here. The server said: ${failure.message}` : undefined);
    }, { kind: "item" }),
  );
  menu.querySelector("button.item")?.prepend(icon("signout"));
  const avatar = el("button", { type: "button", class: "avatar", "aria-label": `Account of ${session.name}`, title: session.name, "aria-haspopup": "true", "aria-expanded": "false", "aria-controls": "account-menu" }, [...session.name][0] ?? "?");
  menuOf(avatar, menu);
  app.replaceChildren(
    el(
      "aside",
      { class: "side-bar" },
      el("a", { class: "brand", href: "#/overview", "aria-label": "Arkgate, overview" }, el("img", { src: "/mark.svg", width: 25, height: 30, alt: "" }), el("span", {}, "Arkgate")),
      el("nav", { "aria-label": "Groups" }, rail),
      el("div", { class: "rail-foot" }, el("span", { id: "fleet", class: "fleet", role: "img", "aria-label": "Proxies" }, el("span", { class: "state-dot" }), el("span", {}, "")), el("div", { class: "who" }, avatar, menu)),
    ),
    el(
      "div",
      { class: "stage" },
      el(
        "header",
        {},
        el("span", { id: "where" }),
        el("nav", { class: "pills", "aria-label": "Pages" }, el("span", { class: "group-name", id: "group-name" }), PAGES.filter(open).map(link)),
        el("span", { id: "fresh", class: "soft" }),
      ),
      el("main", { id: "main", tabindex: -1 }),
    ),
  );
  watchFleet();
}

const clock = times({ timeStyle: "medium" });
let arrived = 0;
const ago = (seconds) => (seconds < 5 ? "just now" : seconds < 60 ? `${seconds} s ago` : seconds < 3600 ? `${Math.floor(seconds / 60)} min ago` : `${Math.floor(seconds / 3600)} h ago`);
/** Says when the numbers on the page arrived, as a relative time with the exact one in the title. */
function paintFresh() {
  const node = document.getElementById("fresh");
  if (!node || !arrived) return;
  node.textContent = `Updated ${ago(Math.round((Date.now() - arrived) / 1000))}`;
  node.title = clock.format(arrived);
}
function fresh() {
  arrived = Date.now();
  paintFresh();
}
setInterval(paintFresh, 5000);

/**
 * A page with work that is not saved asks before somebody leaves it. `at` is
 * its address, `unsaved` says whether there is such work, and `ask` gets what
 * to call when the answer is to leave.
 */
let held = null;
export const hold = (guard) => (held = guard);

async function route() {
  if (!session) return;
  if (held && location.hash !== held.at) {
    const guard = held;
    const wanted = location.hash;
    if (guard.unsaved()) {
      history.replaceState(null, "", guard.at);
      return guard.ask(() => {
        held = null;
        location.hash = wanted;
      });
    }
    held = null;
  }
  leave?.();
  leave = null;
  const current = (visit += 1);
  const [where, question] = location.hash.replace(/^#\/?/, "").split(/\?(.*)/s);
  const parts = where.split("/");
  // An account that has to choose a new password sees only that page.
  const forced = session.must_change ? PAGES.find((page) => page[0] === "profile") : null;
  const page = forced ?? PAGES.find((page) => page[0] === parts[0] && open(page)) ?? PAGES[0];
  const group = page[2] ?? "";
  if (group) lastOf[group] = page[0];
  for (const link of document.querySelectorAll("nav.pills a")) {
    link.hidden = link.dataset.group !== group;
    if (link.dataset.page === page[0]) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  for (const link of document.querySelectorAll("nav a[data-group-link]")) {
    const on = link.dataset.groupLink === group;
    if (on) link.setAttribute("aria-current", "true");
    else link.removeAttribute("aria-current");
    const last = lastOf[link.dataset.groupLink];
    if (last) link.setAttribute("href", `#/${last}`);
  }
  const groupName = document.getElementById("group-name");
  if (groupName) groupName.textContent = group || "Account";
  document.querySelector("nav.pills a[aria-current]")?.scrollIntoView({ block: "nearest", inline: "center" });
  document.title = `${page[1]} - Arkgate`;
  document.getElementById("where").textContent = page[1];
  const main = document.getElementById("main");
  // Until the new page is there, the one of before can be read and not used: a press on it would act on a
  // page that is about to go, and what it changed would not show on the page that comes.
  main.inert = true;
  main.setAttribute("aria-busy", "true");
  const settle = () => {
    main.inert = false;
    main.removeAttribute("aria-busy");
  };
  // The page of a later visit can be there before this one has waited its quarter of a second. Then it stays.
  const wait = setTimeout(() => current === visit && main.replaceChildren(el("div", { class: "head" }, el("div", {}, el("span", { class: "skeleton title" }), el("span", { class: "skeleton line" }))), el("span", { class: "visually-hidden", role: "status" }, `Loading ${page[1].toLowerCase()}`)), 250);
  let content;
  try {
    content = await views[page[0]](forced ? [] : parts.slice(1), question);
  } catch (error) {
    if (error.status === 401) return settle();
    if (!(error instanceof ApiError)) console.error(error);
    const again = el("button", { type: "button", onclick: route }, "Try again");
    content = [el("h1", {}, page[1]), problem(error), again];
  } finally {
    clearTimeout(wait);
  }
  // Somebody went to another page while this one was loading.
  if (current !== visit) {
    return;
  }
  main.replaceChildren(...[content].flat().filter((node) => node !== null && node !== undefined && node !== false));
  settle();
  // Only a new page moves in. The refresh of a page does not.
  main.classList.add("enter");
  setTimeout(() => main.classList.remove("enter"), 800);
  window.scrollTo(0, 0);
  if (current > 2) main.focus({ preventScroll: true });
}

window.addEventListener("hashchange", route);
document.querySelector(".skip").addEventListener("click", (event) => {
  event.preventDefault();
  document.getElementById("main")?.focus();
});

try {
  session = await api("GET", "session");
  shell();
  route();
} catch (error) {
  if (error.status === 401) (clearDraft(), forgetAccount());
  signIn(error.status === 401 ? undefined : error.message);
}
