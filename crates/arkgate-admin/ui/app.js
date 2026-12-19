// The session, the API client and the routes. Text from the server only ever
// reaches the page as text nodes.
import { chosen, icon, times } from "/parts.js";
import * as views from "/views.js";

export function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "value") node.value = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.error ?? "The admin role sent an answer that this page cannot read.");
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
    throw new ApiError(0, { error: "The admin role does not answer. The proxies keep running with their current policy." });
  }
  const answer = await response.json().catch(() => null);
  if (response.ok && answer) {
    if (method === "GET" || path === "analytics") fresh();
    return answer;
  }
  const error = new ApiError(response.status, answer);
  if (response.status === 401 && path !== "session") {
    session = null;
    clearDraft();
    signIn("Your session has ended. Sign in to continue.");
  }
  throw error;
}

let noticeTimer;
export function say(text) {
  notice.textContent = text;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => (notice.textContent = ""), 6000);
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

const PAGES = [
  ["overview", "Overview", "Monitor"],
  ["statistics", "Analytics", "Monitor"],
  ["events", "Events", "Monitor"],
  ["policy", "Policy", "Protect"],
  ["changes", "Changes", "Protect"],
  ["reference", "API", "Protect"],
  ["tokens", "Access tokens", "Protect"],
  ["audit", "Audit log", "Protect"],
  ["settings", "Settings", "Manage", ["accounts", "notify", "settings"]],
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

const NARROW = "arkgate:narrow";
function remembered() {
  try {
    return localStorage.getItem(NARROW) === "yes";
  } catch {
    return false;
  }
}

// On a small screen the navigation is a drawer over the page.
function drawer(open) {
  if (document.body.classList.contains("drawer") === open) return;
  document.body.classList.toggle("drawer", open);
  const button = document.getElementById("menu");
  button?.setAttribute("aria-expanded", String(open));
  if (open) document.querySelector("nav a")?.focus();
  else if (button?.offsetParent) button.focus();
}
document.addEventListener("keydown", (event) => event.key === "Escape" && drawer(false));

function shell() {
  const link = ([path, label]) =>
    el("a", { href: `#/${path}`, "data-page": path, title: label, onclick: () => drawer(false) }, icon(path), el("span", {}, label), path === "changes" && el("span", { id: "waiting", class: "count", hidden: true }));
  const groups = [...new Set(PAGES.map((page) => page[2]).filter(Boolean))].map((group) => [group, PAGES.filter((page) => page[2] === group && open(page))]).filter(([, pages]) => pages.length).map(([group, pages]) => el("div", { class: "group" }, el("p", {}, group), pages.map(link)));
  const roles = [...session.roles, ...(session.groups ?? [])].join(", ") || "viewer";
  const narrow = el("button", {
    type: "button", class: "quiet", "aria-label": "Narrow navigation", "aria-pressed": String(remembered()),
    onclick: () => {
      const on = document.body.classList.toggle("narrow");
      narrow.setAttribute("aria-pressed", String(on));
      try {
        localStorage.setItem(NARROW, on ? "yes" : "no");
      } catch {
        // The choice then lasts until the page is loaded again.
      }
    },
  }, icon("side"));
  document.body.classList.toggle("narrow", remembered());
  app.replaceChildren(
    el(
      "aside",
      { class: "side-bar" },
      el("a", { class: "brand", href: "#/overview" }, el("img", { src: "/mark.svg", width: 25, height: 30, alt: "" }), el("span", {}, "Arkgate")),
      el("nav", { "aria-label": "Pages" }, el("span", { class: "marker", "aria-hidden": "true" }), groups),
      el("div", { class: "side-foot" }, narrow),
    ),
    el("div", { class: "veil", onclick: () => drawer(false) }),
    el(
      "div",
      { class: "stage" },
      el(
        "header",
        {},
        el("button", { type: "button", id: "menu", class: "quiet", "aria-label": "Pages", "aria-expanded": "false", onclick: () => drawer(true) }, icon("menu")),
        el("span", { id: "where" }),
        el("span", { id: "fresh", class: "soft" }),
        el(
          "div",
          { class: "who" },
          el("a", { href: "#/profile", class: "me", title: "Profile and password" }, session.name, el("small", {}, roles)),
          action("Sign out", async () => {
            await api("DELETE", "session");
            session = null;
            clearDraft();
            signIn();
          }),
        ),
      ),
      el("main", { id: "main", tabindex: -1 }),
    ),
  );
}

// The mark slides to the page that is open.
function mark() {
  const link = document.querySelector("nav a[aria-current]");
  const marker = document.querySelector(".marker");
  if (!marker) return;
  marker.hidden = !link;
  if (!link) return;
  marker.style.transform = `translateY(${link.offsetTop}px)`;
  marker.style.height = `${link.offsetHeight}px`;
}
window.addEventListener("resize", mark);

const clock = times({ timeStyle: "medium" });
/** Says when the numbers on the page arrived. */
function fresh() {
  const node = document.getElementById("fresh");
  if (!node) return;
  node.replaceChildren(el("span", { class: "beat" }), `Updated ${clock.format(Date.now())}`);
}

async function route() {
  if (!session) return;
  leave?.();
  leave = null;
  const current = (visit += 1);
  const [where, question] = location.hash.replace(/^#\/?/, "").split(/\?(.*)/s);
  const parts = where.split("/");
  const page = PAGES.find((page) => page[0] === parts[0] && open(page)) ?? PAGES[0];
  for (const link of document.querySelectorAll("nav a")) {
    if (link.dataset.page === page[0]) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  mark();
  document.title = `${page[1]} - Arkgate`;
  document.getElementById("where").textContent = page[1];
  const main = document.getElementById("main");
  const wait = setTimeout(() => main.replaceChildren(el("p", { class: "soft" }, `Loading ${page[1].toLowerCase()}`)), 250);
  let content;
  try {
    content = await views[page[0]](parts.slice(1), question);
  } catch (error) {
    if (error.status === 401) return;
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
  main.replaceChildren(...[content].flat());
  // Only a new page moves in. The refresh of a page does not.
  main.classList.add("enter");
  setTimeout(() => main.classList.remove("enter"), 900);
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
  if (error.status === 401) clearDraft();
  signIn(error.status === 401 ? undefined : error.message);
}
