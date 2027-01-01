// Domains: the list of the hosts that the policy protects, a page for each of
// them, and a guided form for a new one. A domain is the set of routes with
// the same host. Nothing is stored for it: the routes come from the policy
// text, the numbers from the history. Every change is written as text into
// the draft of the policy, as the flows page does. It takes effect after it
// is proposed and approved on the Policy page, and nothing is sent to a
// proxy from here.
import { api, el, go, may } from "/app.js";
import { spark, tile } from "/charts.js";
import { confirmDialog, empty, facts, field, guardLeave, head, icon, iconButton, info, listControls, moment, mono, notice, numbers, panel, plural, row, segments, state, table, tabBar, tag, toast, validateForm } from "/parts.js";
import { sharedDraft, writeDraft } from "/views.js";
import { flowBlocks } from "/flow-model.js";
import { ANY, COMPRESS, LIMITS, METHODS, PRESETS, Refused, UNITS, PROMPT_BODY, WATCH, givenProblem, kindProblem, pointerProblem, readsPrompts, remembersGiven, textsProblem, watchProblem, watchText, addRoute, changeRoute, changedLines, compressText, domainLink, domainsOf, draftChanges, eventsLink, hostProblem, isRouteId, moveRoute, normal, pathProblem, presetRoute, presetWords, readRoutes, removeDomain, removeLimit, removeRoute, renameHost, setCrs, setLimit, shadowedBy, usedIds } from "/domain-model.js";

const STATUS = {
  enforcing: ["good", "Enforcing"],
  observing: ["shadow", "Observing only"],
  none: ["warn", "No rule"],
  draft: ["", "New in your draft"],
};
const WHY = {
  enforcing: "At least one rule, rate limit, CRS setting or flow of this domain refuses requests.",
  observing: "Everything that applies to this domain is in shadow. It records what it would block and refuses nothing.",
  none: "No rule, rate limit, CRS setting or flow applies to this domain, and no rule of the whole policy does either.",
};
const LATER = "It takes effect after it is proposed and approved on the Policy page. Nothing is sent to a proxy from here.";
const TABS = [["overview", "Overview"], ["routes", "Routes"], ["protection", "Protection"], ["flows", "Flows"]];
const CHANGE_WORDS = { added: "New in your draft", removed: "Removed in your draft", changed: "Changed in your draft" };

/** An icon button that can be switched off. */
const act = (name, label, run, kind = "", disabled = false) => {
  const button = iconButton(name, label, run, kind);
  button.disabled = disabled;
  return button;
};
/** The cell of the actions of a row. */
const actions = (...buttons) => el("td", { class: "actions" }, el("span", { class: "icon-row" }, buttons.filter(Boolean)));
const shownName = (host) => host ?? "Any host";
const pick = (options, value, change) => el("select", { onchange: (event) => change?.(event.target.value) }, options.map(([key, text]) => el("option", { value: key, selected: key === value }, text)));
const matchWords = (route) => {
  const where = route.path ?? (route.prefix ? `${route.prefix}*` : "every path");
  return [route.methods?.length ? route.methods.join(" ") : "any method", where].join(" ");
};
const here = () => go(location.hash.replace(/^#\//, ""));
const wholeIn = (value, low, high) => String(value).trim() !== "" && Number.isInteger(Number(value)) && Number(value) >= low && Number(value) <= high;
const range = (low, high) => `${numbers.format(low)} to ${numbers.format(high)}`;
/** Why the page offers no change: the account lacks the role, whatever else it may do. */
const readOnly = (what) => notice("info", `Read only. Changing ${what} takes the role editor, and your account does not have it. An admin gives a role on the Members page.`);
const stack = (props, ...content) => el("div", { class: "dm-stack", ...props }, content.flat(Infinity));

/** The active policy, the draft, the text that counts and the answer of the admin server. */
async function load(path, host) {
  const { version: active } = await api("GET", "policy");
  // A host that only the draft has is not asked for: the answer would be a 404 that the browser logs as an error.
  const inPolicy = host === undefined || host === null || domainsOf(readRoutes(active.text)).has(host);
  const listing = inPolicy
    ? await api("GET", path).catch((error) => {
        if (path !== "domains" && error.status === 404) return null;
        throw error;
      })
    : null;
  const draft = may("propose") ? sharedDraft() : null;
  return { active, draft, text: draft?.text ?? active.text, listing };
}

/** The lines that a change takes out and puts in, as the Policy page shows a difference. */
function preview(before, after) {
  const { removed, added, at } = changedLines(before, after);
  if (!removed.length && !added.length) return el("p", { class: "soft" }, "The text does not change.");
  const line = (number, sign, text, kind) => el("div", { class: kind }, el("i", {}, String(number)), el("span", {}, sign), el("span", {}, text));
  return el("div", { class: "dm-preview" }, el("p", { class: "soft" }, "The change to the text of your draft, from line ", String(at), ":"), el("pre", { class: "code", tabindex: 0 }, [...removed.map((text, n) => line(at + n, "-", text, "del")), ...added.map((text, n) => line(at + n, "+", text, "add"))]));
}

/** Shows the result of a build: the change, what the model refused, or a short wait. */
function showBuild(holder, built, ctx) {
  if (built.next) holder.replaceChildren(preview(ctx.text, built.next));
  else if (built.refused) holder.replaceChildren(notice("bad", built.refused));
  else holder.replaceChildren(el("p", { class: "soft" }, "The change shows here when the fields are valid."));
}

/** Writes new text into the draft. Throws a `Refused` that the caller shows. */
function commit(ctx, make, done) {
  const next = make(ctx.text);
  if (next === ctx.text) throw new Refused("That changes nothing.");
  writeDraft(ctx.active, next);
  toast(`${done} It is in your draft.`);
}

/** Runs a change that writes into the draft, shows what went wrong, and draws the page again. */
function apply(ctx, work) {
  try {
    work();
    here();
  } catch (error) {
    if (error instanceof Refused) toast(error.message);
    else throw error;
  }
}

/** The note about a draft. */
function draftNote(ctx, what) {
  if (!ctx.draft) return null;
  const stale = ctx.draft.base !== ctx.active.sequence;
  return notice("info", what, " ", LATER, stale ? ` Your draft starts from version ${ctx.draft.base}, and version ${ctx.active.sequence} is active now.` : "", " ", el("a", { href: "#/policy/edit" }, "Open the draft"));
}

export async function domains(parts, question) {
  if (!parts[0]) return list(question);
  if (parts[0] === "new") return add();
  return one(decodeURIComponent(parts[0]), new URLSearchParams(question ?? ""));
}

// The list.

const COLUMNS = [
  { key: "name", label: "Domain" },
  { key: "status", label: "Status" },
  { key: "requests", label: "Requests, 24 h", num: true },
  { key: "blocked", label: "Blocked", num: true },
  { key: "would", label: "Would block", num: true },
  { key: "routes", label: "Routes", num: true },
  { key: "upstreams", label: "Upstreams", num: true },
  { key: "flows", label: "Flows", num: true },
];
const ORDER = { enforcing: 0, observing: 1, none: 2, draft: 3 };
const VALUE = {
  name: (e) => shownName(e.name).toLowerCase(),
  status: (e) => ORDER[e.status],
  requests: (e) => (e.last?.counted ? e.last.requests : -1),
  blocked: (e) => (e.last?.counted ? e.last.blocked : -1),
  would: (e) => (e.last?.counted ? e.last.would_block : -1),
  routes: (e) => e.routes,
  upstreams: (e) => e.upstreams,
  flows: (e) => e.flows,
};
const NOT_REACHED = "No request with this host name was recorded in the last 24 hours. Requests arrive when the DNS record of the name points at your proxy, or at the load balancer in front of it, and the certificate of the listener covers the name. Arkgate does not look up the record. A proxy with log_details #false records no host name.";
const UNCOUNTED = "This host is not among the busiest hosts of the last 24 hours, so it is not counted.";

async function list(question) {
  const ctx = await load("domains");
  const { domains: found, stats, global } = ctx.listing;
  const changes = ctx.draft ? draftChanges(ctx.active.text, ctx.draft.text) : new Map();
  const inText = domainsOf(readRoutes(ctx.text));
  const entries = found.map((one) => ({ key: one.key, name: one.name, status: one.status, last: one.last_day, routes: one.route_count, upstreams: one.upstreams.length, flows: one.flows.length, change: changes.get(one.name) ?? null }));
  for (const [host, change] of changes) {
    if (change !== "added") continue;
    const routes = inText.get(host) ?? [];
    entries.push({ key: host === null ? ANY : host, name: host, status: "draft", last: null, routes: routes.length, upstreams: new Set(routes.map((r) => r.upstream)).size, flows: 0, change });
  }

  const holder = el("div");
  const controls = listControls({
    path: "domains", question, label: "domains", placeholder: "Search domains", sort: "name", sortParam: "by", sorts: Object.keys(VALUE),
    filters: [{ key: "status", label: "Status", options: [["", "All statuses"], ["enforcing", "Enforcing"], ["observing", "Observing only"], ["none", "No rule"], ["draft", "New in your draft"]] }],
    change: () => draw(),
  });
  const number = (value, mark, values) => {
    if (value === null || value === undefined) return el("td", { class: "num" }, el("span", { class: "dm-dash", title: UNCOUNTED }, "Not counted"));
    return el("td", { class: "num" }, el("span", { class: `dm-number${mark ? ` is-${mark}` : ""}` }, values?.length > 1 ? spark(values) : null, numbers.format(value)));
  };
  const cells = (entry) => {
    const [kind, words] = STATUS[entry.status];
    const last = entry.last?.counted ? entry.last : null;
    return row(
      el("span", { class: "dm-name" }, el("a", { href: domainLink(entry.name) }, shownName(entry.name)), entry.name === null ? el("small", {}, "Routes without a host") : null, entry.change ? tag(CHANGE_WORDS[entry.change]) : null),
      state(kind, words),
      number(last?.requests, "", last?.trend),
      number(last?.blocked, "block", last?.blocked_trend),
      number(last?.would_block, "", null),
      el("td", { class: "num" }, numbers.format(entry.routes)),
      el("td", { class: "num" }, numbers.format(entry.upstreams)),
      el("td", { class: "num" }, numbers.format(entry.flows)),
    );
  };
  function draw() {
    const { q, status } = controls.state;
    const needle = q.toLowerCase();
    const shown = entries.filter((one) => (!status || one.status === status) && (!needle || shownName(one.name).toLowerCase().includes(needle)));
    controls.count(shown.length, entries.length);
    const sorting = holder.contains(document.activeElement) ? document.activeElement.closest("th")?.cellIndex : undefined;
    if (!shown.length) {
      const add = may("propose") ? el("a", { class: "button main", href: "#/domains/new" }, "Add domain") : null;
      holder.replaceChildren(controls.none(entries.length, empty("No domain yet", "A domain appears here when a route of the policy names a host.", add)));
      return;
    }
    const rows = controls.sorted(shown, (entry, key) => (VALUE[key] ?? VALUE.name)(entry)).map(cells);
    holder.replaceChildren(table(COLUMNS, rows, "Domains of the policy", controls));
    if (sorting !== undefined) holder.querySelectorAll("th")[sorting]?.querySelector("button")?.focus();
  }
  draw();

  const add = may("propose") ? el("a", { class: "button main", href: "#/domains/new" }, "Add domain") : null;
  const again = iconButton("refresh", "Refresh the numbers", here);
  const tally = (status) => entries.filter((one) => one.status === status).length;
  const line = entries.length
    ? `${plural(entries.length, "domain")}${[["enforcing", "enforcing"], ["observing", "observing only"], ["none", "without a rule"]].map(([status, words]) => (tally(status) ? `, ${numbers.format(tally(status))} ${words}` : "")).join("")}.`
    : "No domain yet. A route of the policy that names a host adds one.";
  const aside = global.rules ? info("whole policy rules", `${plural(global.rules, "rule")} of the whole policy count for every domain. The numbers are for the last 24 hours.`) : info("the numbers", "The numbers are for the last 24 hours.");
  return [
    head("Domains", line, aside, again, add),
    changes.size ? draftNote(ctx, `Your draft changes ${plural(changes.size, "domain")}.`) : null,
    ctx.listing.cut ? notice("warn", "The policy has more domains than this page lists. The first 500 are shown.") : null,
    stats.available ? null : notice("warn", stats.note ?? "The numbers of the last 24 hours are not available."),
    stats.note && stats.available ? notice("info", stats.note) : null,
    controls.bar,
    holder,
  ].filter(Boolean);
}

// A domain.

/** The routes of a domain in the text that counts, with the numbers of the active policy where they exist. */
function context(ctx, host) {
  const all = readRoutes(ctx.text);
  const group = domainsOf(all).get(host) ?? [];
  const server = ctx.listing?.domain ?? null;
  return { ...ctx, host, all, routes: group, server, global: ctx.listing?.global ?? {}, known: (ctx.listing?.known_upstreams ?? []).filter((u) => !u.honeypot).map((u) => u.name) };
}

async function one(name, query) {
  const host = name === ANY ? null : name === `${ANY}-host` ? ANY : normal(name);
  const ctx = context(await load(`domains/${encodeURIComponent(name)}`, host), host);
  if (host !== null && hostProblem(host) && !ctx.server && !ctx.routes.length) {
    return [head("Domains", ""), empty("That is not a host name", "Check the address. A host name is written like api.example.com.", el("a", { href: "#/domains" }, "All domains"))];
  }
  if (!ctx.server && !ctx.routes.length) {
    return [
      head("Domains", ""),
      empty(`No route has the host ${shownName(host)}`, "It is not in the active policy and not in your draft. Check the name, or add the domain.", el("div", { class: "row" }, el("a", { href: "#/domains" }, "All domains"), may("propose") ? el("a", { class: "button main", href: "#/domains/new" }, "Add domain") : null)),
    ];
  }
  const tab = TABS.some(([key]) => key === query.get("tab")) ? query.get("tab") : "overview";
  const status = ctx.server ? STATUS[ctx.server.status] : STATUS.draft;
  const change = ctx.draft ? (draftChanges(ctx.active.text, ctx.draft.text).get(host) ?? null) : null;
  const editor = may("propose");
  const tools = [
    editor && host !== null ? act("edit", `Rename ${host}`, () => renaming(ctx)) : null,
    editor ? act("trash", `Remove ${shownName(host)}`, () => removing(ctx), "danger") : null,
  ].filter(Boolean);
  const pages = { overview, routes, protection, flows };
  const why = ctx.server ? WHY[ctx.server.status] : null;
  return [
    head(shownName(host), [state(status[0], status[1]), why ? info("this status", why) : null, ctx.server ? ` ${plural(ctx.server.route_count, "route")} in the active policy.` : " It exists only in your draft."], ...tools),
    change ? draftNote(ctx, `${CHANGE_WORDS[change]}.`) : null,
    tabBar("Sections of this domain", TABS.map(([key, label]) => ({ key, label, href: domainLink(host, key) })), tab),
    stack({}, pages[tab](ctx)),
  ].filter(Boolean);
}

function overview(ctx) {
  const { server, host } = ctx;
  if (!server) return [empty("No traffic yet", "This domain is new in your draft. It has no requests until the draft is proposed and approved.")];
  const day = server.last_day;
  const stats = ctx.listing.stats;
  const routeNames = ctx.routes.map((r) => r.id);
  const link = (options) => eventsLink({ host, routes: routeNames }, options);
  const show = (label, options) => iconButton("events", label, () => (location.hash = link(options)));
  const parts = [];
  if (!stats.available || !day) {
    parts.push(notice("warn", stats.note ?? "The numbers of the last 24 hours are not available."));
  } else {
    parts.push(
      el("div", { class: "tiles" },
        tile({ id: `domain ${host} requests`, label: "Requests, 24 hours", value: day.requests, values: day.trend ?? [], color: "total" }),
        tile({ id: `domain ${host} blocked`, label: "Blocked", value: day.blocked, values: day.blocked_trend, color: "block" }),
        tile({ id: `domain ${host} would`, label: "Would block, in shadow", value: day.would_block, color: "shadow" }),
      ),
    );
    const reasons = day.reasons ?? [];
    parts.push(
      panel("Top reasons", {},
        reasons.length
          ? table(["Reason", "#Requests", { label: "Show requests", sr: true }], reasons.map((one) => row(mono(one.name), el("td", { class: "num" }, numbers.format(one.count)), actions(show(`Show requests with reason ${one.name}`, { reason: one.name })))), "Top reasons")
          : empty("No reason in the last 24 hours", "No request of this domain was blocked or recorded by a rule in this time."),
      ),
    );
    const recent = day.recent ?? [];
    parts.push(
      panel("Latest blocked requests", { tools: show(`Open the events of ${shownName(host)}`, { decisions: ["block", "respond", "divert"] }) },
        recent.length
          ? table(["Time", "Request", "#Status", "Why", "Route"], recent.map((event) => row(moment(event.timestamp), mono(`${event.method ?? ""} ${event.path ?? ""}`), el("td", { class: "num" }, event.status ? String(event.status) : ""), (event.reasons ?? []).join(", ") || event.decision, event.route ?? "")), "Latest blocked requests")
          : empty("Nothing was blocked", "No request of this domain was refused in the last 24 hours."),
      ),
    );
  }
  const guard = server.protection;
  parts.unshift(
    panel("How it is protected", {},
      facts([
        ["Enforcing", plural(guard.enforce, "thing")],
        ["In shadow", plural(guard.shadow, "thing")],
        ["Routes", String(server.route_count)],
        ["Upstreams", server.upstreams.join(", ")],
        ["Flows", server.flows.map((f) => f.id).join(", ") || "None"],
        ["Rules of the whole policy", ctx.global.rules ? `${plural(ctx.global.rules, "rule")} apply to this domain too` : "None"],
        ["Listeners", "Not known here. A gateway listener runs no rules."],
      ]),
    ),
  );
  // A host in the policy only matches requests that reach a proxy, so nothing proves ownership of the name and nothing has to.
  // What an operator needs after adding one is to know that no request came yet, and the two things that bring one.
  if (host !== null && stats.available && day && !day.requests) parts.unshift(notice("info", NOT_REACHED));
  return parts;
}

// The routes.

function routes(ctx) {
  const editor = may("propose");
  const rows = ctx.routes.map((route, at) => {
    const early = shadowedBy(ctx.all, ctx.all.indexOf(route));
    const mark = route.why ? notice("warn", `Read only: ${route.why}. Change it in the text.`) : early ? notice("warn", `Never reached: the route ${early.id} above it matches first. Move it up.`) : null;
    const buttons = editor && !route.why
      ? actions(
        act("up", `Move route ${route.id} up`, () => apply(ctx, () => commit(ctx, (text) => moveRoute(text, route.id, -1), "The route moved up.")), "", at === 0),
        act("down", `Move route ${route.id} down`, () => apply(ctx, () => commit(ctx, (text) => moveRoute(text, route.id, 1), "The route moved down.")), "", at === ctx.routes.length - 1),
        act("edit", `Edit route ${route.id}`, () => routeDialog(ctx, route), "", !route.matchOk),
        act("trash", `Remove route ${route.id}`, () => removingRoute(ctx, route), "danger"),
      )
      : el("td", { class: "actions" });
    return row(
      el("span", { class: "dm-name" }, el("strong", {}, route.id), route.compress ? tag("Compressed") : null, route.behavior?.role === "login" ? tag("Login") : route.behavior?.role === "object" ? tag("Object IDs") : null, mark),
      mono(matchWords(route)),
      route.upstream,
      route.onError === "fail-open" ? "Let through" : route.onError === "fail-closed" ? "Refuse" : route.onError,
      buttons,
    );
  });
  const tools = [info("route changes", `The first match from the top wins. ${LATER}`), editor ? el("button", { type: "button", class: "main", onclick: () => routeDialog(ctx, null) }, "Add route") : null];
  return [
    panel("Routes of this domain", { tools },
      ctx.routes.length ? table(["Route", "Matches", "Upstream", "If inspection fails", { label: "Actions", sr: true }], rows, "Routes of this domain") : empty("No route in the text", "This domain has no route in your draft. Add one, or remove the domain."),
    ),
    editor ? null : readOnly("routes"),
  ].filter(Boolean);
}

/** A choice of upstreams with a way to write another name. */
function upstreamField(id, names, current) {
  const other = "\u0000other";
  const known = names.includes(current) || !current;
  const select = el("select", { onchange: () => sync() }, [...names.map((one) => el("option", { value: one, selected: one === current }, one)), el("option", { value: other, selected: !known || !names.length }, names.length ? "Another name" : "Write a name")]);
  const text = el("input", { maxlength: 64, autocomplete: "off", spellcheck: "false", "aria-label": "Name of the upstream", value: known ? "" : current, placeholder: "app" });
  const read = () => (select.value === other ? text.value.trim() : select.value);
  const sync = () => (text.hidden = select.value !== other);
  const node = field(id, "Upstream", select, { info: "The name of an upstream that the proxies know.", check: () => (read() ? "" : "Choose an upstream or write its name") });
  select.after(text);
  text.addEventListener("blur", () => node.validate());
  sync();
  return { node, read };
}

/** A name for a new route from the host and the path that is typed. */
function suggest(ctx, path) {
  const taken = usedIds(ctx.text);
  const slug = (text) => String(text ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  let base = [slug(ctx.host ?? "any"), slug(path) || "all"].join("-").slice(0, 40).replace(/-+$/, "");
  if (!/^[a-z]/.test(base)) base = `d-${base}`;
  let found = base;
  for (let n = 2; taken.has(found); n += 1) found = `${base}-${n}`;
  return found;
}

/** The dialog of one route, for a new one (`route` is null) and for a change. */
function routeDialog(ctx, route) {
  const fresh = !route;
  const taken = usedIds(ctx.text);
  const kind = pick([["prefix", "Everything that starts with"], ["path", "Exactly"]], route && route.path !== null ? "path" : "prefix");
  const value = el("input", { value: route ? (route.path ?? route.prefix ?? "/") : "/", maxlength: LIMITS.path, autocomplete: "off", spellcheck: "false", required: true });
  const methods = el("fieldset", { class: "checks dm-methods" }, el("legend", {}, "Methods ", info("methods", "None checked means every method.")), METHODS.map((method) => el("label", {}, el("input", { type: "checkbox", name: "method", value: method, checked: route?.methods.includes(method) ?? false }), method)));
  const extra = (route?.methods ?? []).filter((m) => !METHODS.includes(m));
  const upstreams = [...new Set([...ctx.known, ...(route ? [route.upstream] : []), ...ctx.routes.map((r) => r.upstream)])];
  const upstream = upstreamField("dm-upstream", upstreams, route?.upstream ?? upstreams[0] ?? "");
  const error = pick([["fail-closed", "Refuse the request"], ["fail-open", "Let it through"]], route?.onError ?? "fail-closed");
  const name = el("input", { value: "", maxlength: LIMITS.id, autocomplete: "off", spellcheck: "false", required: true });

  const current = route?.compress ?? null;
  const unreadable = Boolean(current && !current.simple);
  const on = el("input", { type: "checkbox", checked: Boolean(current) });
  const level = el("input", { type: "number", step: 1, inputmode: "numeric", value: String(current?.level ?? COMPRESS.defaultLevel) });
  const smallest = el("input", { type: "number", step: 1, inputmode: "numeric", value: current?.minBytes === null || current?.minBytes === undefined ? "" : String(current.minBytes), placeholder: String(COMPRESS.defaultMinBytes) });
  const levelField = field("dm-compress-level", "Level", level, { bound: range(...COMPRESS.level), check: (v) => (on.checked && !wholeIn(v, ...COMPRESS.level) ? `Use a whole number from ${range(...COMPRESS.level)}` : "") });
  const smallestField = field("dm-compress-min", "Smallest answer, bytes", smallest, { bound: `${range(...COMPRESS.minBytes)}. Blank is ${numbers.format(COMPRESS.defaultMinBytes)}`, check: (v) => (on.checked && String(v).trim() !== "" && !wholeIn(v, ...COMPRESS.minBytes) ? `Use a whole number from ${range(...COMPRESS.minBytes)}` : "") });
  const options = el("div", { class: "dm-pair" }, levelField, smallestField);
  const compression = unreadable
    ? notice("info", "The compress-response block of this route has lines or a form that this page does not edit. It stays as it is. Change it in the text on the Policy page.")
    : stack({}, el("div", { class: "dm-methods" }, el("label", {}, on, "Compress responses"), info("compression", "Answers are compressed with br, zstd or gzip when the client accepts one. Experimental, and it works on gateway and waf+gateway listeners. Level 1 is fastest and 9 is smallest. Answers below the smallest size are sent as they are.")), options);

  // How behavior analysis watches the route. A login route keeps its account
  // and failure statuses, which the text edits, while it stays a login route.
  const watched = route?.behavior ?? null;
  const fixed = Boolean(watched && !watched.simple);
  const role = pick(WATCH.roles, watched?.role ?? "");
  const place = pick(WATCH.places, watched?.place ?? "segment");
  const where = el("input", { value: watched?.value ?? "", maxlength: WATCH.query, autocomplete: "off", spellcheck: "false" });
  const whereField = field("dm-watch-where", "Where the ID is", where, { bound: `A segment from ${range(...WATCH.segment)}, or the name of the parameter`, check: (v) => (role.value === "object" ? watchProblem({ place: place.value, value: v }) : "") });
  // Given objects: the kind of the object that the ID names, and where the answers of the route name objects.
  const sort = el("input", { value: watched?.kind ?? "", maxlength: WATCH.kind, placeholder: "order", autocomplete: "off", spellcheck: "false" });
  const sortField = field("dm-watch-kind", "Kind of the object", sort, { bound: "Optional. The name that an answer gives its objects under", check: (v) => (role.value === "object" && v.trim() ? kindProblem(v.trim()) : ""), info: "With a kind, the proxy looks up whether an answer gave this object to the client that asks for it. A client that asks for an object that another client was given is recorded as foreign. That needs Given objects in the behavior block in Settings, and a route that gives objects of this kind." });
  const places = el("div", { class: "dm-pair" }, field("dm-watch-place", "The ID is a", place), whereField, sortField);
  const given = (watched?.gives ?? []).map((one) => ({ ...one }));
  const givenBox = el("div", { class: "dm-paths" });
  const more = el("button", { type: "button", onclick: () => (given.push({ kind: sort.value.trim(), json: "" }), drawGiven(), draw()) }, icon("plus"), "Add a place");
  const drawGiven = () => {
    more.disabled = given.length >= WATCH.gives;
    givenBox.hidden = !given.length;
    givenBox.replaceChildren(...given.map((one, at) => el("div", { class: "dm-gives" },
      field(`dm-gives-${at}-kind`, `Kind, place ${at + 1}`, el("input", { value: one.kind, maxlength: WATCH.kind, placeholder: "order", autocomplete: "off", spellcheck: "false", "aria-label": `Kind of the objects, place ${at + 1}`, oninput: (event) => (one.kind = event.target.value) }), { check: (v) => kindProblem(v.trim()) }),
      field(`dm-gives-${at}-json`, `Where an ID stands, place ${at + 1}`, el("input", { value: one.json, maxlength: WATCH.pointer, placeholder: "/items/*/id", autocomplete: "off", spellcheck: "false", "aria-label": `Where an ID stands in the answer, place ${at + 1}`, oninput: (event) => (one.json = event.target.value) }), { check: (v) => pointerProblem(v.trim()) }),
      iconButton("close", `Remove place ${at + 1}`, () => (given.splice(at, 1), drawGiven(), draw())))));
  };
  drawGiven();
  const gives = el("fieldset", { class: "checks dm-given" }, el("legend", {}, "Objects in the answers ", info("objects in the answers", "Where the JSON answers of this route name objects, such as the list of the orders of the client that asked. The proxy notes that the client was given them. Write the path to an ID with slashes, and * for every element of a list: /items/*/id reads the id of each element of items. Only an answer with a status of 200 to 299 and a JSON content type is read, and the upstream of the route is asked for no encoding. Do not name a place that repeats what the request sent.")), givenBox, more);
  // A kind or a place needs the `given` node of the behavior block, which the Settings page writes. The form says so before the compiler does.
  const forgets = notice("warn", "Nothing remembers what an answer gave yet, so a draft with this does not compile. Turn on Given objects: ", el("a", { href: "#/settings?tab=policy" }, "Settings, Policy, Behavior analysis"));
  const remembers = remembersGiven(ctx.text);
  // Prompts: where a request of the route carries text for a model, and where a stream of its answers carries the text of one.
  const [asked, answered] = [[...(watched?.prompt ?? [])], [...(watched?.answer ?? [])]];
  const textRows = (list, key, label, placeholder) => {
    const box = el("div", { class: "dm-paths" });
    const add = el("button", { type: "button", onclick: () => (list.push(""), rows(), draw()) }, icon("plus"), "Add a place");
    const rows = () => {
      add.disabled = list.length >= WATCH.texts;
      box.hidden = !list.length;
      box.replaceChildren(...list.map((one, at) => el("div", { class: "dm-texts" },
        field(`dm-${key}-${at}`, `${label}, place ${at + 1}`, el("input", { value: one, maxlength: WATCH.pointer, placeholder, autocomplete: "off", spellcheck: "false", "aria-label": `${label}, place ${at + 1}`, oninput: (event) => (list[at] = event.target.value) }), { check: (v) => pointerProblem(v.trim()) }),
        iconButton("close", `Remove place ${at + 1}`, () => (list.splice(at, 1), rows(), draw())))));
    };
    rows();
    return [box, add];
  };
  const asks = el("fieldset", { class: "checks dm-given" }, el("legend", {}, "Prompt in the requests ", info("the prompt in the requests", "For a route whose application hands a part of the request to a language model. Say where the JSON body carries the text that the model reads: /messages/*/content reads the content of every message. The proxy keeps no text. It records text that no reader sees and the marks that separate the turns of a conversation inside a model, follows a client that sends one prompt again and again with a part of it changed, and counts the bytes for the budget of the client. That needs Prompts in the behavior block in Settings.")), ...textRows(asked, "prompt", "Where the prompt stands", "/messages/*/content"));
  const answers = el("fieldset", { class: "checks dm-given" }, el("legend", {}, "Text in a streamed answer ", info("the text in a streamed answer", "Only for answers that come as a stream of events or of JSON lines, each with a piece of the text: /choices/*/delta/content. The proxy puts the pieces together before it looks for the marks of Settings, so a mark that two events share is found. An answer that is one document needs no place here: it is searched as it is.")), ...textRows(answered, "answer", "Where a piece of the answer stands", "/choices/*/delta/content"));
  // A place needs the `prompts` node of the behavior block, which the Settings page writes, and a body to read.
  const unread = notice("warn", "Nothing reads a prompt yet, so a draft with this does not compile. Turn on Prompts: ", el("a", { href: "#/settings?tab=policy" }, "Settings, Policy, Behavior analysis"));
  const reads = readsPrompts(ctx.text);
  const bodiless = notice("info", "A prompt is read from the body, and this route reads none yet. Saving adds a body section for JSON of at most 1 MiB. A request with a larger body is then refused with 413, and one whose body is no JSON with 400.");
  const watching = fixed
    ? notice("info", "The behavior node of this route has lines or a form that this page does not edit. It stays as it is. Change it in the text on the Policy page.")
    : stack({ class: "dm-stack dm-watch" }, field("dm-watch", "Behavior analysis", role, { info: "What behavior analysis counts on this route. Login counts failed sign-ins. Object by ID counts requests that walk over the IDs of objects, such as /orders/1 and then /orders/2, or that are refused for many of them. An ID is only counted: the proxy holds a keyed hash of it and the number of the last one in its memory, and writes neither to a log or a file. Nothing is counted without the behavior block in Settings." }), places, gives, forgets, asks, answers, unread, bodiless);

  const read = () => {
    const picked = [...methods.querySelectorAll("input:checked")].map((box) => box.value);
    const compress = unreadable ? undefined : on.checked ? { level: Number(level.value), minBytes: smallest.value.trim() === "" ? null : Number(smallest.value) } : null;
    const watch = fixed ? undefined : role.value === "" ? null : { role: role.value, place: place.value, value: where.value.trim(), kind: sort.value, gives: given.map((one) => ({ ...one })), prompt: [...asked], answer: [...answered] };
    return { path: kind.value === "path" ? value.value : null, prefix: kind.value === "prefix" ? value.value : null, methods: [...picked, ...extra], upstream: upstream.read(), onError: error.value, compress, watch };
  };
  const build = () => {
    const input = read();
    const wrong = pathProblem(input.path ?? input.prefix) || !input.upstream || (fresh && (!isRouteId(name.value) || taken.has(name.value))) || (input.compress && (!wholeIn(input.compress.level, ...COMPRESS.level) || (input.compress.minBytes !== null && !wholeIn(input.compress.minBytes, ...COMPRESS.minBytes)))) || (input.watch?.role === "object" && watchProblem(input.watch)) || (input.watch && (givenProblem(input.watch) || textsProblem(input.watch)));
    if (wrong) return {};
    try {
      const { compress, watch, ...match } = input;
      const blocks = [...(compress ? [compressText(compress)] : []), ...(watch?.prompt.length && watch.role !== "login" ? [PROMPT_BODY] : []), ...(watch ? [watchText(watch)] : [])];
      const next = fresh ? addRoute(ctx.text, { id: name.value, host: ctx.host, ...match }, blocks) : changeRoute(ctx.text, route.id, input);
      return { next };
    } catch (refusal) {
      if (refusal instanceof Refused) return { refused: refusal.message };
      throw refusal;
    }
  };
  const view = el("div", { "aria-live": "polite" });
  const draw = () => {
    if (fresh && !name.dataset.typed) name.value = suggest(ctx, value.value);
    options.hidden = !on.checked;
    places.hidden = role.value !== "object";
    gives.hidden = role.value === "" || role.value === "login";
    forgets.hidden = remembers || gives.hidden || !((role.value === "object" && sort.value.trim()) || given.length);
    asks.hidden = role.value === "" || role.value === "login";
    answers.hidden = asks.hidden || !(asked.length || answered.length);
    unread.hidden = reads || asks.hidden || !(asked.length || answered.length);
    bodiless.hidden = asks.hidden || !asked.length || Boolean(route?.nodes?.body);
    where.placeholder = place.value === "segment" ? "3" : "id";
    where.inputMode = place.value === "segment" ? "numeric" : "text";
    showBuild(view, build(), ctx);
  };
  name.addEventListener("input", () => (name.dataset.typed = "yes"));
  const fields = stack(
    { oninput: draw, onchange: draw },
    el("div", { class: "dm-pair" }, field("dm-kind", "Which paths", kind), field("dm-path", "Path", value, { bound: `Starts with a slash, up to ${LIMITS.path} characters`, check: pathProblem })),
    methods,
    el("div", { class: "dm-pair" }, upstream.node, field("dm-error", "If inspection fails", error, { info: "Whether a request goes through or is refused when the rule engine cannot decide." })),
    fresh ? field("dm-id", "Name of the route", name, { bound: `1 to ${LIMITS.id}: a to z, 0 to 9 and hyphens, starting with a letter`, check: (v) => (!isRouteId(v) ? "Use lower case letters, digits and hyphens, starting with a letter" : taken.has(v) ? "That name is used already in the policy" : "") }) : null,
    compression,
    watching,
  );
  draw();
  return confirmDialog({
    title: fresh ? `Add a route to ${shownName(ctx.host)}` : `Edit route ${route.id}`,
    fields, preview: view, label: fresh ? "Add route" : "Save route", wide: true,
    work: async () => {
      const built = build();
      if (built.refused) throw new Refused(built.refused);
      if (!built.next) throw new Refused("Check the fields.");
      commit(ctx, () => built.next, fresh ? "The route is added." : "The route is saved.");
      here();
    },
  });
}

function removingRoute(ctx, route) {
  let after = null;
  let why = null;
  try {
    after = removeRoute(ctx.text, route.id);
  } catch (refusal) {
    if (!(refusal instanceof Refused)) throw refusal;
    why = refusal.message;
  }
  confirmDialog({
    title: `Remove route ${route.id}`, wide: true, kind: "danger", label: why ? undefined : "Remove route",
    text: why ? null : `Route ${route.id} goes out of your draft. Requests that it matched are then handled by the routes below it, or by no route.`,
    effects: why ? [] : [LATER],
    preview: why ? notice("bad", why) : preview(ctx.text, after),
    work: async () => {
      commit(ctx, () => after, "The route is removed.");
      here();
    },
  });
}

// Protection.

function protection(ctx) {
  const editor = may("propose");
  if (!ctx.routes.length) return [empty("No route in the text", "Add a route first. Protection belongs to routes.")];
  const reportOn = hasReport(ctx);
  const out = [];
  const defaults = ctx.global.crs_default;
  if (ctx.global.rules) out.push(notice("info", `${plural(ctx.global.rules, "rule")} of the whole policy apply to every route below.`));
  if (!editor) out.push(readOnly("protection"));
  for (const route of ctx.routes) {
    const server = ctx.server?.routes.find((r) => r.id === route.id);
    const crsState = route.crs ?? "inherit";
    const crsNow = route.crs === "off" ? "Off for this route" : route.crs ? (route.crs === "shadow" ? "Shadow: records and lets through" : "Enforcing") : defaults ? `The policy default: ${defaults === "shadow" ? "shadow" : "enforcing"}` : "Not set";
    const crsControl = reportOn
      ? (editor && !route.why ? segments("CRS of this route", [["inherit", "Policy default"], ["off", "Off"], ["shadow", "Shadow"], ["enforce", "Enforce"]], crsState, (choice) => apply(ctx, () => commit(ctx, (text) => setCrs(text, route.id, choice), "The CRS setting is changed."))) : el("span", {}, crsNow))
      : el("span", { class: "soft" }, "No CRS report in the policy. ", info("the CRS report", "Import a report with arkgate import-crs and name it at the top of the policy."));
    const limits = route.limits.map((limit) => row(mono(limit.id), limit.mode === "shadow" ? state("shadow", "Shadow") : state("good", "Enforced"), limit.limit === null ? "Unknown" : `${numbers.format(limit.limit)} per ${limit.per}${limit.burst ? `, burst ${limit.burst}` : ""}`, limit.scope, editor && !route.why ? actions(act("edit", `Edit rate limit ${limit.id}`, () => limitDialog(ctx, route, limit), "", !limit.simple), act("trash", `Remove rate limit ${limit.id}`, () => removingLimit(ctx, route, limit), "danger")) : el("td", { class: "actions" })));
    const rules = route.rules.map((rule) => row(mono(rule.id), rule.mode === "shadow" ? state("shadow", "Shadow") : state("good", "Enforced")));
    out.push(
      panel(route.id, { note: matchWords(route), tools: server ? state(STATUS[server.status]?.[0] ?? "", STATUS[server.status]?.[1] ?? "") : state("", "New in your draft") },
        stack({},
          el("div", { class: "field" }, el("span", { class: "label" }, "CRS rules"), crsControl, reportOn ? el("p", { class: "soft" }, `Now: ${crsNow}.`) : null),
          el("div", {}, el("div", { class: "row" }, el("h3", {}, "Rate limits"), editor && !route.why ? iconButton("plus", `Add a rate limit to route ${route.id}`, () => limitDialog(ctx, route, null)) : null), rows(limits, ["Name", "Mode", "Limit", "Scope", { label: "Actions", sr: true }], "Rate limits of the route", "This route has no rate limit.")),
          el("div", {}, el("div", { class: "row" }, el("h3", {}, "Own rules"), info("own rules", "Rules are written with conditions. Use the builder on the ", el("a", { href: "#/policy/edit" }, "Policy page"), " to add or change them.")), rows(rules, ["Rule", "Mode"], "Own rules of the route", "This route has no rule of its own.")),
        ),
      ),
    );
  }
  return out;
}

/** Whether the text of the policy names a CRS report at its top. */
const hasReport = (ctx) => /^crs[ \t]+"/m.test(ctx.text);

const rows = (list, columns, caption, none) => (list.length ? table(columns, list, caption) : el("p", { class: "soft" }, none));

/** The dialog of one rate limit, for a new one (`limit` is null) and for a change. */
function limitDialog(ctx, route, limit) {
  const fresh = !limit;
  const taken = usedIds(ctx.text);
  const id = el("input", { value: freeLimit(route, taken), maxlength: LIMITS.id, autocomplete: "off", spellcheck: "false", required: true });
  const amount = el("input", { type: "number", step: 1, inputmode: "numeric", value: String(limit?.limit ?? 600), required: true });
  const per = pick(UNITS.map(([unit, word]) => [`1${unit}`, `per ${word}`]), limit?.per && UNITS.some(([unit]) => `1${unit}` === limit.per) ? limit.per : "1m");
  const burst = el("input", { type: "number", step: 1, inputmode: "numeric", value: String(limit?.burst ?? 0), required: true });
  const mode = pick([["enforce", "Enforce: answer 429"], ["shadow", "Shadow: only record"]], limit?.mode ?? "shadow");
  const scope = pick([["local", "Each proxy counts alone"], ["global", "The proxies count together"]], limit?.scope ?? "local");
  const build = () => {
    if (!wholeIn(amount.value, 1, LIMITS.rate) || !wholeIn(burst.value, 0, LIMITS.burst) || (fresh && (!isRouteId(id.value) || taken.has(id.value)))) return {};
    try {
      return { next: setLimit(ctx.text, route.id, { id: limit?.id ?? id.value, mode: mode.value, limit: Number(amount.value), per: per.value, burst: Number(burst.value), scope: scope.value }, limit?.id ?? null) };
    } catch (refusal) {
      if (refusal instanceof Refused) return { refused: refusal.message };
      throw refusal;
    }
  };
  const view = el("div", { "aria-live": "polite" });
  const draw = () => showBuild(view, build(), ctx);
  const count = (low, high) => (v) => (wholeIn(v, low, high) ? "" : `Use a whole number from ${range(low, high)}`);
  const fields = stack(
    { oninput: draw, onchange: draw },
    fresh ? field("dm-limit-id", "Name", id, { bound: `1 to ${LIMITS.id}: a to z, 0 to 9 and hyphens`, check: (v) => (!isRouteId(v) ? "Use lower case letters, digits and hyphens, starting with a letter" : taken.has(v) ? "That name is used already in the policy" : "") }) : null,
    el("div", { class: "dm-pair" }, field("dm-limit-amount", "Requests", amount, { bound: range(1, LIMITS.rate), check: count(1, LIMITS.rate) }), field("dm-limit-per", "Time", per)),
    el("div", { class: "dm-pair" }, field("dm-limit-burst", "Burst", burst, { bound: range(0, LIMITS.burst), info: "Extra requests that are allowed at once.", check: count(0, LIMITS.burst) }), field("dm-limit-mode", "Mode", mode)),
    field("dm-limit-scope", "Counting", scope),
  );
  draw();
  return confirmDialog({
    title: fresh ? `Add a rate limit to ${route.id}` : `Edit rate limit ${limit.id}`,
    fields, preview: view, label: fresh ? "Add limit" : "Save limit", wide: true,
    work: async () => {
      const built = build();
      if (built.refused) throw new Refused(built.refused);
      if (!built.next) throw new Refused("Check the fields.");
      commit(ctx, () => built.next, "The rate limit is saved.");
      here();
    },
  });
}

const freeLimit = (route, taken) => {
  let found = `${route.id}-rate`.slice(0, 44);
  for (let n = 2; taken.has(found); n += 1) found = `${route.id}-rate-${n}`.slice(0, 48);
  return found;
};

function removingLimit(ctx, route, limit) {
  let after;
  try {
    after = removeLimit(ctx.text, route.id, limit.id);
  } catch (refusal) {
    if (refusal instanceof Refused) return toast(refusal.message);
    throw refusal;
  }
  confirmDialog({
    title: `Remove rate limit ${limit.id}`, wide: true, kind: "danger", label: "Remove limit",
    text: `Rate limit ${limit.id} of route ${route.id} goes out of your draft. Clients are then no longer limited by it.`,
    effects: [LATER], preview: preview(ctx.text, after),
    work: async () => {
      commit(ctx, () => after, "The rate limit is removed.");
      here();
    },
  });
}

// Flows.

function flows(ctx) {
  const ids = new Set(ctx.routes.map((r) => r.id));
  const found = [];
  let unreadable = 0;
  for (const block of flowBlocks(ctx.text)) {
    if (block.error) {
      unreadable += 1;
      continue;
    }
    const steps = block.flow.steps.filter((step) => ids.has(step.route));
    if (steps.length) found.push({ flow: block.flow, steps });
  }
  const open = (flow) => iconButton("link", `Open flow ${flow.id} in the editor`, () => go(`flows/${encodeURIComponent(flow.id)}`));
  const rows = found.map(({ flow, steps }) => row(el("a", { href: `#/flows/${encodeURIComponent(flow.id)}` }, flow.id), flow.mode === "enforce" ? state("good", "Enforcing") : state("shadow", "Shadow"), steps.map((s) => `${s.id} on ${s.route}`).join(", "), actions(open(flow))));
  return [
    panel("Flows with a step on this domain", { tools: el("a", { class: "button", href: "#/flows" }, "Sequence flows") },
      found.length ? table(["Flow", "Mode", "Steps on this domain", { label: "Open", sr: true }], rows, "Flows") : empty("No flow has a step on this domain", "A flow protects an order of requests, such as a checkout. Make one on the Sequence flows page."),
    ),
    unreadable ? notice("warn", `${plural(unreadable, "flow")} in the text cannot be read by this page, so it may have a step on this domain that is not listed.`) : null,
  ].filter(Boolean);
}

// Rename and remove.

function renaming(ctx) {
  const input = el("input", { value: ctx.host, maxlength: LIMITS.host, autocomplete: "off", spellcheck: "false", required: true });
  const build = (wanted) => {
    const bad = hostProblem(wanted);
    if (bad) return { problem: bad };
    if (wanted === ctx.host) return { problem: "Enter another host name." };
    if (domainsOf(ctx.all).has(wanted)) return { problem: `${wanted} has routes already. Open it and add the routes there.` };
    try {
      return { next: renameHost(ctx.text, ctx.host, wanted) };
    } catch (refusal) {
      if (refusal instanceof Refused) return { problem: refusal.message };
      throw refusal;
    }
  };
  const view = el("div", { "aria-live": "polite" });
  const draw = () => {
    const built = build(input.value);
    view.replaceChildren(built.problem ? el("p", { class: "soft" }, "The change shows here when the name is valid.") : preview(ctx.text, built.next));
  };
  draw();
  return confirmDialog({
    title: `Rename ${ctx.host}`, wide: true, label: "Rename",
    text: "Every route of this domain gets the new host name.",
    effects: ["A rule whose condition names the old host is not changed.", "The history of the old name stays under the old name.", LATER],
    fields: stack({ oninput: draw }, field("dm-rename", "New host name", input, { bound: `Lower case, no port, up to ${LIMITS.host} characters`, check: (v) => build(v).problem ?? "" })),
    preview: view,
    work: async () => {
      const built = build(input.value);
      if (built.problem) throw new Refused(built.problem);
      commit(ctx, () => built.next, `${ctx.host} is renamed.`);
      go(`domains/${encodeURIComponent(input.value)}`);
    },
  });
}

function removing(ctx) {
  let after = null;
  let why = null;
  try {
    after = removeDomain(ctx.text, ctx.host);
  } catch (refusal) {
    if (!(refusal instanceof Refused)) throw refusal;
    why = refusal.message;
  }
  confirmDialog({
    title: `Remove ${shownName(ctx.host)}`, wide: true, kind: "danger", label: why ? undefined : "Remove domain",
    text: why ? null : `Every route of ${shownName(ctx.host)} goes out of your draft. Its requests are then handled by other routes, or by none.`,
    effects: why ? [] : [LATER],
    preview: why ? notice("bad", why) : preview(ctx.text, after),
    work: async () => {
      commit(ctx, () => after, `${shownName(ctx.host)} is removed.`);
      go("domains");
    },
  });
}

// Add a domain.

async function add() {
  if (!may("propose")) return [head("Add domain"), empty("Only an editor can add a domain", "Ask an editor, or sign in with an account that can propose changes.")];
  const ctx = context(await load("domains"), null);
  const crs = hasReport(ctx);
  const known = (ctx.listing?.known_upstreams ?? []).filter((u) => !u.honeypot).map((u) => u.name);
  const used = [...new Set(ctx.all.map((r) => r.upstream).filter(Boolean))];
  const names = [...new Set([...known, ...used])];
  let dirty = false;
  guardLeave(location.hash, () => dirty);

  const host = el("input", { maxlength: LIMITS.host, autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "api.example.com", required: true });
  const hostField = field("dm-host", "Host name", host, {
    bound: `Lower case, no port, up to ${LIMITS.host} characters`, info: "The name that clients put in the Host header.",
    check: (v) => hostProblem(v) || (domainsOf(ctx.all).has(v) ? `${v} has routes already. Open it and add routes there.` : ""),
  });
  const upstream = upstreamField("dm-new-upstream", names, names[0] ?? "");

  const pathRows = [];
  const pathBox = el("div", { class: "dm-paths" });
  let serial = 0;
  const addPath = (kind = "prefix", value = "/") => {
    const number = (serial += 1);
    const select = pick([["prefix", "Everything that starts with"], ["path", "Exactly"]], kind);
    select.setAttribute("aria-label", `Which paths, path ${number}`);
    const text = el("input", { value, maxlength: LIMITS.path, autocomplete: "off", spellcheck: "false", required: true, "aria-label": `Path ${number}` });
    const entry = { select, text };
    entry.field = field(`dm-path-${number}`, `Path ${number}`, text, {
      check: (v) => pathProblem(v) || (pathRows.some((other) => other !== entry && other.select.value === select.value && other.text.value === v) ? "This path is written twice" : ""),
    });
    entry.remove = iconButton("close", `Remove path ${number}`, () => {
      pathRows.splice(pathRows.indexOf(entry), 1);
      entry.node.remove();
      sync();
      dirty = true;
      draw();
    });
    entry.node = el("div", { class: "dm-path" }, select, entry.field, entry.remove);
    pathRows.push(entry);
    pathBox.append(entry.node);
    sync();
  };
  const more = el("button", { type: "button", onclick: () => (addPath("path", "/"), draw()) }, icon("plus"), "Add path");
  const sync = () => {
    for (const entry of pathRows) entry.remove.disabled = pathRows.length === 1;
    more.disabled = pathRows.length >= LIMITS.paths;
  };
  addPath();

  const preset = { value: "standard" };
  const choices = Object.entries(PRESETS);
  const presets = segments("Protection", choices.map(([key, one]) => [key, one.title]), preset.value, (key) => {
    preset.value = key;
    dirty = true;
    presets.querySelectorAll("button").forEach((button, at) => button.setAttribute("aria-pressed", String(choices[at][0] === key)));
    draw();
  });
  const words = el("ul", { class: "effects" });
  const view = el("div", { "aria-live": "polite" });
  const result = el("div", { role: "alert" });
  const submit = el("button", { type: "submit", class: "main" }, "Add domain");

  const build = () => {
    const name = host.value;
    const target = upstream.read();
    const places = pathRows.map((entry) => ({ kind: entry.select.value, value: entry.text.value }));
    const seen = new Set(places.map((place) => `${place.kind} ${place.value}`));
    if (hostProblem(name) || domainsOf(ctx.all).has(name) || !target || places.some((place) => pathProblem(place.value)) || seen.size !== places.length) return {};
    let text = ctx.text;
    const taken = usedIds(text);
    try {
      // The narrow paths first, then the wide ones, so the first match is the right one.
      const ordered = [...places].sort((a, b) => (a.kind === "prefix") - (b.kind === "prefix") || b.value.length - a.value.length);
      for (const place of ordered) {
        const made = presetRoute(preset.value, { host: name, upstream: target, path: place.kind === "path" ? place.value : null, prefix: place.kind === "prefix" ? place.value : null }, taken, crs);
        text = addRoute(text, made.route, made.blocks);
      }
    } catch (refusal) {
      if (refusal instanceof Refused) return { refused: refusal.message };
      throw refusal;
    }
    return { next: text, name };
  };
  const draw = () => {
    words.replaceChildren(...presetWords(preset.value, crs).map((line) => el("li", {}, line)));
    showBuild(view, build(), ctx);
  };
  const form = el(
    "form",
    {
      class: "dm-form", novalidate: true,
      oninput: () => ((dirty = true), draw()), onchange: draw,
      onsubmit: (event) => {
        event.preventDefault();
        if (!validateForm(form)) return;
        const { refused, next, name } = build();
        result.replaceChildren();
        if (refused || !next) return result.replaceChildren(notice("bad", refused ?? "Check the fields."));
        submit.disabled = true;
        submit.textContent = "Working";
        try {
          writeDraft(ctx.active, next);
          dirty = false;
          toast(`${name} is added to your draft.`);
          go(`domains/${encodeURIComponent(name)}`);
        } catch (failure) {
          result.replaceChildren(notice("bad", failure.message));
          submit.disabled = false;
          submit.textContent = "Add domain";
        }
      },
    },
    hostField,
    upstream.node,
    el("div", { class: "field" }, el("div", { class: "label-line" }, el("span", { class: "label" }, "Paths to protect"), info("paths", `Each path becomes one route. The first route that matches a request wins, so the exact paths are written before the wide ones. Up to ${LIMITS.paths} paths, each starting with a slash.`)), pathBox, more),
    el("div", { class: "field" }, el("div", { class: "label-line" }, el("span", { class: "label" }, "Protection")), presets, words),
    el("div", { class: "field" }, el("span", { class: "label" }, "The text that is added to your draft"), view),
    notice("info", LATER),
    result,
    el("div", { class: "row" }, submit, el("a", { class: "button", href: "#/domains" }, "Cancel")),
  );
  draw();
  return [head("Add domain", "Name the host and its first route. The change waits in your draft until it is proposed."), draftNote(ctx, "You have a draft."), form].filter(Boolean);
}
