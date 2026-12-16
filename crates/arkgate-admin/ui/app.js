// The session, the API client and the routes. Text from the server only ever
// reaches the page as text nodes.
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

const app = document.getElementById("app");
const notice = document.getElementById("notice");
let session = null;
let leave = null;
let visit = 0;

export const can = (role) => session?.roles.includes(role) ?? false;
export const me = () => session?.name;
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
  if (response.ok && answer) return answer;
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

/** Calls `work` every five seconds while the page is in front. */
export function every(work) {
  const timer = setInterval(() => document.hidden || work(), 5000);
  leave = () => clearInterval(timer);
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
  ["overview", "Overview"],
  ["events", "Events"],
  ["policy", "Policy"],
  ["changes", "Changes"],
  ["audit", "Audit log"],
];

export function waiting(count) {
  const badge = document.getElementById("waiting");
  if (!badge) return;
  badge.hidden = count === 0;
  badge.textContent = count;
  badge.setAttribute("aria-label", `${count} waiting`);
}

function shell() {
  const links = PAGES.map(([path, label]) =>
    el("a", { href: `#/${path}`, "data-page": path }, label, path === "changes" && el("span", { id: "waiting", class: "count", hidden: true })),
  );
  const roles = session.roles.length ? session.roles.join(", ") : "viewer";
  app.replaceChildren(
    el(
      "header",
      {},
      el("a", { class: "brand", href: "#/overview" }, el("img", { src: "/mark.svg", width: 25, height: 30, alt: "" }), "Arkgate"),
      el("nav", { "aria-label": "Pages" }, links),
      el(
        "div",
        { class: "who" },
        el("span", {}, session.name, el("small", {}, roles)),
        action("Sign out", async () => {
          await api("DELETE", "session");
          session = null;
          clearDraft();
          signIn();
        }),
      ),
    ),
    el("main", { id: "main", tabindex: -1 }),
  );
}

async function route() {
  if (!session) return;
  leave?.();
  leave = null;
  const current = (visit += 1);
  const parts = location.hash.replace(/^#\/?/, "").split("/");
  const page = PAGES.find(([path]) => path === parts[0]) ?? PAGES[0];
  for (const link of document.querySelectorAll("nav a")) {
    if (link.dataset.page === page[0]) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  document.title = `${page[1]} - Arkgate`;
  const main = document.getElementById("main");
  const wait = setTimeout(() => main.replaceChildren(el("p", { class: "soft" }, `Loading ${page[1].toLowerCase()}`)), 250);
  let content;
  try {
    content = await views[page[0]](parts.slice(1));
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
