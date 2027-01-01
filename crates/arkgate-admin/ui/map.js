// Traffic map: where requests come from and where they go. The admin server
// counts the paths source, listener, domain, route and upstream. This page
// draws them as bands, lists them as a table, and ranks the countries. Text
// from the server only ever reaches the page as text nodes.
import { api, el, every, resting } from "/app.js";
import { choice, compact, empty, failure, head, iconButton, info, listControls, numbers, percent, plural, row, segments, shape, table, tag } from "/parts.js";
import { address, query } from "/query.js";
import { live, mapView, viewSwitch } from "/livemap.js";

const LAYERS = ["source", "listener", "domain", "route", "upstream"];
const LAYER_NAMES = { source: "Source", listener: "Listener", domain: "Domain", route: "Route", upstream: "Upstream" };
const PERIODS = [[900, "Last 15 minutes"], [3600, "Last hour"], [21600, "Last 6 hours"], [86400, "Last 24 hours"], [604800, "Last 7 days"], [2592000, "Last 30 days"]];
const SIZE = { width: 1000, node: 12, top: 8, gap: 10, least: 16, bands: 380 };
const SHOWN_LINKS = 200;
const KEEP = "arkgate:refresh";

// What a person chose stays while the page is open.
const chosen = { last: 3600, sources: "country", blocked: false, view: "flow", search: "", through: null };

function refreshRate() {
  try {
    const kept = Number(localStorage.getItem(KEEP) ?? 10);
    return [0, 5, 10, 30, 60, 300].includes(kept) ? kept : 10;
  } catch {
    return 10;
  }
}

const share = (item) => (item.requests ? item.blocked / item.requests : 0);
/** How much of a node or band was blocked, in four steps. */
const level = (item) => (item.blocked === 0 ? 0 : share(item) < 0.1 ? 1 : share(item) < 0.5 ? 2 : 3);
const LEVELS = ["Nothing blocked", "Under 10% blocked", "10% to 50% blocked", "Over 50% blocked"];
const short = (text, most) => (text.length > most ? `${text.slice(0, most - 1)}...` : text);
const label = (node) => (node.other ? "Other (smaller ones together)" : node.label);
const regions = (() => {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" });
  } catch {
    return null;
  }
})();
function countryName(code) {
  try {
    return regions?.of(code) ?? code;
  } catch {
    return code;
  }
}
const sentence = (item) => `${plural(item.requests, "request")}, ${numbers.format(item.blocked)} blocked (${percent(item.blocked, item.requests)}), ${numbers.format(item.shadow)} would block, ${plural(item.errors, "error")}`;

/** The filters of the events page that describe one node, or none. */
function filtersOf(node) {
  if (node.other) return [];
  const value = node.label === "(unknown)" ? "" : node.label;
  const one = (field, text) => [{ field, op: "is", values: [text] }];
  switch (node.layer) {
    case "source":
      return one(chosen.sources === "network" ? "asn" : "country", value);
    case "listener":
      return one("mode", node.label.split(" / ")[0]);
    case "domain":
      return one("host", value);
    case "route":
      return one("route", value);
    default:
      return { "(decoy)": one("decision", "divert"), "(answered locally)": one("decision", "respond"), "(not sent)": one("decision", "block"), "(route upstream)": one("decision", "allow") }[node.label] ?? [];
  }
}

/** Opens the events page with what the two ends of a band have in common. */
function openEvents(...nodes) {
  openWith(nodes.flatMap(filtersOf));
}
function openWith(filters) {
  if (chosen.blocked) filters.push({ field: "decision", op: "is_not", values: ["allow"] });
  Object.assign(query, { last: chosen.last, from: null, to: null, filters });
  location.hash = `#/events?${address()}`;
}

// The picture.

/** Places every node and band. Heights follow requests, all with one scale. */
function layout(data) {
  const byLayer = LAYERS.map((layer) => data.nodes.filter((node) => node.layer === layer));
  const total = byLayer[0].reduce((sum, node) => sum + node.requests, 0) || 1;
  const scale = SIZE.bands / total;
  const places = new Map();
  let height = 0;
  byLayer.forEach((nodes, at) => {
    let y = SIZE.top;
    const x = 6 + at * ((SIZE.width - 12 - SIZE.node) / (LAYERS.length - 1));
    for (const node of nodes) {
      const h = Math.max(SIZE.least, node.requests * scale);
      places.set(node.id, { node, x, y, h, out: 0, into: 0 });
      y += h + SIZE.gap;
    }
    height = Math.max(height, y);
  });
  const at = (id) => places.get(id);
  // Bands leave a node in the order of the nodes that they go to.
  const outgoing = new Map();
  const incoming = new Map();
  for (const link of data.links) {
    if (!at(link.source) || !at(link.target)) continue;
    (outgoing.get(link.source) ?? outgoing.set(link.source, []).get(link.source)).push(link);
    (incoming.get(link.target) ?? incoming.set(link.target, []).get(link.target)).push(link);
  }
  const bands = [];
  for (const list of outgoing.values()) list.sort((a, b) => at(a.target).y - at(b.target).y);
  for (const list of incoming.values()) list.sort((a, b) => at(a.source).y - at(b.source).y);
  for (const [id, list] of outgoing) {
    for (const link of list) {
      const from = at(id);
      link.width = Math.max(1.5, link.requests * scale);
      link.y0 = from.y + from.out;
      from.out += link.width;
    }
  }
  for (const [id, list] of incoming) {
    for (const link of list) {
      const to = at(id);
      link.y1 = to.y + to.into;
      to.into += link.width;
      bands.push(link);
    }
  }
  return { places, bands, height: Math.max(height + 8, 160) };
}

function bandPath(link, from, to) {
  const x0 = from.x + SIZE.node;
  const x1 = to.x;
  const mid = (x0 + x1) / 2;
  const w = link.width;
  const f = (n) => Math.round(n * 10) / 10;
  return `M${f(x0)} ${f(link.y0)}C${f(mid)} ${f(link.y0)} ${f(mid)} ${f(link.y1)} ${f(x1)} ${f(link.y1)}L${f(x1)} ${f(link.y1 + w)}C${f(mid)} ${f(link.y1 + w)} ${f(mid)} ${f(link.y0 + w)} ${f(x0)} ${f(link.y0 + w)}Z`;
}

const hatch = (id, gap) => shape("pattern", { id, width: gap, height: gap, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, shape("path", { class: "map-hatch", d: `M0 0V${gap}` }));

function diagram(data, paint) {
  const { places, bands, height } = layout(data);
  const needle = chosen.search.trim().toLowerCase();
  const matches = (node) => !needle || label(node).toLowerCase().includes(needle);
  const root = shape("svg", { class: "map-svg", viewBox: `0 0 ${SIZE.width} ${height}`, role: "group", "aria-label": `Traffic map from sources to upstreams, ${plural(data.nodes.length, "node")} in five layers. The table view lists the same bands.` },
    shape("defs", {}, hatch("map-hatch-2", 7), hatch("map-hatch-3", 4)));
  const readout = paint.readout;
  const lit = (ids) => {
    root.classList.toggle("hovering", ids !== null);
    for (const part of root.querySelectorAll(".band, .node")) part.classList.toggle("hot", ids !== null && ids.has(part.dataset.id));
  };
  const say = (text) => (readout.textContent = text ?? paint.hint);
  const bandLayer = shape("g", { class: "bands" });
  const nodeLayer = shape("g", { class: "nodes" });
  const words = shape("g", { class: "words", "aria-hidden": "true" });
  const near = new Map();
  for (const link of bands) {
    const from = places.get(link.source);
    const to = places.get(link.target);
    const id = `${link.source}>${link.target}`;
    near.set(link.source, (near.get(link.source) ?? new Set()).add(id));
    near.set(link.target, (near.get(link.target) ?? new Set()).add(id));
    const dim = needle && !(matches(from.node) || matches(to.node));
    const text = `${label(from.node)} to ${label(to.node)}: ${sentence(link)}${link.reason ? `, mostly ${link.reason}` : ""}`;
    const band = shape("g", { class: `band k${level(link)}${dim ? " dim" : ""}`, "data-id": id }, shape("title", {}, `${text}. Click to open these events.`), shape("path", { class: "fill", d: bandPath(link, from, to) }));
    if (level(link) >= 2) band.append(shape("path", { class: "over", d: bandPath(link, from, to), fill: `url(#map-hatch-${level(link)})` }));
    band.addEventListener("pointerenter", () => (lit(new Set([id])), say(text)));
    band.addEventListener("pointerleave", () => (lit(null), say()));
    band.addEventListener("click", () => openEvents(from.node, to.node));
    bandLayer.append(band);
  }
  for (const { node, x, y, h } of places.values()) {
    const on = chosen.through?.id === node.id;
    const text = `${LAYER_NAMES[node.layer]} ${label(node)}: ${sentence(node)}`;
    const g = shape("g", { class: `node k${level(node)}${on ? " on" : ""}${!matches(node) ? " dim" : ""}${node.other ? " rest" : ""}`, "data-id": node.id, role: "button", tabindex: 0, "aria-pressed": String(on), "aria-label": node.other ? `${text}. Several smaller nodes.` : `${text}. Press to show only what passes through it.` },
      shape("title", {}, text), shape("rect", { x, y, width: SIZE.node, height: h, rx: 3 }));
    if (level(node) >= 2) g.append(shape("rect", { class: "over", x, y, width: SIZE.node, height: h, rx: 3, fill: `url(#map-hatch-${level(node)})` }));
    const reach = () => (lit(new Set([node.id, ...(near.get(node.id) ?? [])])), say(text));
    g.addEventListener("pointerenter", reach);
    g.addEventListener("focus", reach);
    g.addEventListener("pointerleave", () => (lit(null), say()));
    g.addEventListener("blur", () => (lit(null), say()));
    g.addEventListener("click", () => paint.through(node));
    g.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      paint.through(node);
    });
    nodeLayer.append(g);
    const last = node.layer === LAYERS[LAYERS.length - 1];
    const name = shape("text", { class: `name${node.special || node.other ? " special" : ""}${!matches(node) ? " dim" : ""}`, x: last ? x - 6 : x + SIZE.node + 6, y: y + Math.min(h, 24) / 2 + 4, "text-anchor": last ? "end" : "start" }, short(label(node), 24));
    words.append(name);
  }
  // Layer names above the first node would move everything down, so they sit in a row under the picture.
  root.append(bandLayer, nodeLayer, words);
  return root;
}

/** The same layers as lists, for a screen that is too narrow for the picture. */
function layers(data, paint) {
  const needle = chosen.search.trim().toLowerCase();
  const total = data.nodes.filter((node) => node.layer === "source").reduce((sum, node) => sum + node.requests, 0) || 1;
  return el("div", { class: "map-layers" }, LAYERS.map((layer) => {
    const nodes = data.nodes.filter((node) => node.layer === layer && (!needle || label(node).toLowerCase().includes(needle)));
    return el("section", { class: "map-layer", "aria-labelledby": `layer-${layer}` }, el("h3", { id: `layer-${layer}` }, LAYER_NAMES[layer]),
      nodes.length ? el("ul", {}, nodes.map((node) => {
        const on = chosen.through?.id === node.id;
        const bar = el("span", { class: `bar k${level(node)}` });
        bar.style.width = `${Math.max(2, (node.requests / total) * 100)}%`;
        return el("li", {}, el("button", { type: "button", class: `item${on ? " on" : ""}`, "data-id": node.id, "aria-pressed": String(on), onclick: () => paint.through(node) },
          bar, el("span", { class: node.special || node.other ? "name special" : "name" }, label(node)), el("small", {}, `${compact(node.requests)} requests, ${percent(node.blocked, node.requests)} blocked`)));
      })) : el("p", { class: "soft" }, needle ? "No match" : "Empty"));
  }));
}

function legend() {
  return el("ul", { class: "map-legend", "aria-label": "How to read the colors" }, LEVELS.map((text, at) => el("li", {}, shape("svg", { class: "swatch", viewBox: "0 0 24 14", "aria-hidden": "true" },
    shape("rect", { class: `k${at}`, width: 24, height: 14, rx: 3 }), at >= 2 ? shape("rect", { class: "over", width: 24, height: 14, rx: 3, fill: `url(#map-hatch-${at})` }) : ""), text)),
  el("li", { class: "soft" }, "Size follows requests"));
}

// The table.

function tableView(data, controls) {
  const nodes = new Map(data.nodes.map((node) => [node.id, node]));
  const needle = controls.state.q.trim().toLowerCase();
  const found = data.links.filter((link) => nodes.has(link.source) && nodes.has(link.target) && (!needle || [link.source, link.target].some((id) => label(nodes.get(id)).toLowerCase().includes(needle))));
  const at = new Map(data.links.map((link, index) => [link, index]));
  const by = (link, key) => (key === "from" ? label(nodes.get(link.source)) : key === "to" ? label(nodes.get(link.target)) : key === "share" ? share(link) : key === "order" ? at.get(link) : (link[key] ?? 0));
  const shown = controls.sorted(found, by).slice(0, SHOWN_LINKS);
  controls.count(found.length, data.links.length);
  if (!found.length) return controls.none(data.links.length, empty("No band", "No traffic path in this period."));
  const rows = shown.map((link) => {
    const [from, to] = [nodes.get(link.source), nodes.get(link.target)];
    const side = (node) => el("span", {}, el("small", { class: "soft" }, `${LAYER_NAMES[node.layer]} `), label(node));
    return row(side(from), side(to), el("td", { class: "num" }, numbers.format(link.requests)), el("td", { class: "num" }, numbers.format(link.blocked)), el("td", { class: "num" }, percent(link.blocked, link.requests)), el("td", { class: "num" }, numbers.format(link.shadow)), el("td", { class: "num" }, numbers.format(link.errors)), link.reason ?? "", el("td", { class: "actions" }, iconButton("events", `Open the events of ${label(from)} to ${label(to)}`, () => openEvents(from, to))));
  });
  const columns = [{ key: "from", label: "From" }, { key: "to", label: "To" }, { key: "requests", label: "Requests", num: true }, { key: "blocked", label: "Blocked", num: true }, { key: "share", label: "Share blocked", num: true }, { key: "shadow", label: "Would block", num: true }, { key: "errors", label: "Errors", num: true }, "Main reason", { label: "Open events", sr: true }];
  return [
    table(columns, rows, "Bands of the traffic map", controls),
    found.length > shown.length ? el("p", { class: "soft" }, `Showing ${SHOWN_LINKS} of ${numbers.format(found.length)}. Click a node or search to narrow.`) : null,
  ];
}

// The countries.

function world(data, paint, controls) {
  const unknown = data.unknown_country;
  if (!data.countries.length) {
    return empty("No country is known", unknown.requests ? "Name an MMDB file with the geo setting of the process file." : "Choose a longer period.");
  }
  const whole = data.countries.reduce((sum, one) => sum + one.requests, 0) + unknown.requests;
  const needle = controls.state.q.trim().toLowerCase();
  const found = data.countries.filter((one) => !needle || one.code.toLowerCase().includes(needle) || countryName(one.code).toLowerCase().includes(needle));
  const at = new Map(data.countries.map((one, index) => [one, index]));
  const by = (one, key) => (key === "country" ? countryName(one.code) : key === "share" ? one.requests / whole : key === "order" ? at.get(one) : (one[key] ?? 0));
  const shown = controls.sorted(found, by);
  controls.count(found.length, data.countries.length);
  if (!found.length) return controls.none(data.countries.length);
  const rows = shown.map((one) => {
    const name = countryName(one.code);
    return row(el("span", {}, name, " ", el("small", { class: "mono soft" }, one.code)), el("td", { class: "num" }, compact(one.requests)), el("td", { class: "num" }, percent(one.requests, whole)), el("td", { class: "num" }, `${compact(one.blocked)} (${percent(one.blocked, one.requests)})`),
      el("td", { class: "actions" }, el("span", { class: "icon-row" }, iconButton("flows", `Show the path of requests from ${name}`, () => paint.country(one.code)), iconButton("events", `Open the events from ${name}`, () => openWith([{ field: "country", op: "is", values: [one.code] }])))));
  });
  return [
    table([{ key: "country", label: "Country" }, { key: "requests", label: "Requests", num: true }, { key: "share", label: "Of all", num: true }, { key: "blocked", label: "Blocked", num: true }, { label: "Actions", sr: true }], rows, "Countries", controls),
    unknown.requests ? el("p", { class: "soft" }, `${plural(unknown.requests, "request")} without a country, ${percent(unknown.blocked, unknown.requests)} blocked.`) : null,
  ];
}

// The page.

async function paths(_parts, question) {
  const given = new URLSearchParams(question ?? "");
  if (PERIODS.some(([seconds]) => String(seconds) === given.get("last"))) chosen.last = Number(given.get("last"));
  if (["country", "network"].includes(given.get("sources"))) chosen.sources = given.get("sources");
  if (given.has("blocked")) chosen.blocked = given.get("blocked") === "1";
  if (["flow", "table", "world"].includes(given.get("view"))) chosen.view = given.get("view");
  const body = el("div", { class: "view" });
  const note = el("div", { class: "row", role: "status" });
  const chips = el("div", { class: "chips filters-on" });
  const readout = el("p", { class: "map-readout", "aria-hidden": "true" });
  const hint = "Hover for numbers. Click a node to filter, a band to open events.";
  const content = el("div", { class: "map-content" });
  const keep = {};
  let data = null;
  let signature = "";
  let loaded = 0;
  let running = false;

  const controls = listControls({ path: "map", question, label: "nodes", placeholder: "Host, route, country, upstream", sort: "order", keep, change: () => draw() });
  const remember = () => {
    Object.assign(keep, { last: chosen.last === 3600 ? "" : String(chosen.last), sources: chosen.sources === "country" ? "" : chosen.sources, blocked: chosen.blocked ? "1" : "", view: chosen.view === "flow" ? "" : chosen.view });
    controls.remember();
  };

  const paint = {
    readout,
    hint,
    through: (node) => {
      if (node.other) return;
      chosen.through = chosen.through?.id === node.id ? null : { id: node.id, layer: node.layer, label: node.label };
      sync();
      reload();
    },
    country: (code) => {
      Object.assign(chosen, { sources: "country", view: "flow", through: { id: `source:${code}`, layer: "source", label: code } });
      sync();
      reload();
    },
  };

  const views = [["flow", "Flow"], ["table", "Table"], ["world", "World"]];
  const modes = [["all", "All requests"], ["blocked", "Blocked only"]];
  const viewBar = segments("View", views, chosen.view, (value) => ((chosen.view = value), sync(), draw()));
  const modeBar = segments("Requests to show", modes, chosen.blocked ? "blocked" : "all", (value) => ((chosen.blocked = value === "blocked"), sync(), reload()));
  const press = (group, options, value) => [...group.querySelectorAll("button")].forEach((button, at) => button.setAttribute("aria-pressed", String(options[at][0] === value)));
  const sync = () => {
    press(viewBar, views, chosen.view);
    press(modeBar, modes, chosen.blocked ? "blocked" : "all");
    sourceChoice.querySelector("select").value = chosen.sources;
    chips.replaceChildren(chosen.through ? el("span", { class: "pill" }, el("span", {}, `Only through ${LAYER_NAMES[chosen.through.layer].toLowerCase()} `, el("strong", {}, chosen.through.label)), iconButton("close", "Show everything again", () => ((chosen.through = null), sync(), reload()))) : "");
    chips.hidden = !chosen.through;
    remember();
  };
  const sourceChoice = choice("map-sources", "Group sources by", [["country", "Country"], ["network", "Network (ASN)"]], chosen.sources, (value) => {
    if (chosen.sources !== value && chosen.through?.layer === "source") chosen.through = null;
    chosen.sources = value;
    sync();
    reload();
  });
  const bar = el("div", { class: "toolbar map-bar" },
    choice("map-period", "Time range", PERIODS.map(([seconds, text]) => [String(seconds), text]), String(chosen.last), (value) => ((chosen.last = Number(value)), remember(), reload())),
    sourceChoice,
    el("div", { class: "choice" }, el("span", { class: "legend-text" }, "Show"), modeBar),
    el("div", { class: "choice" }, el("span", { class: "legend-text" }, "View"), viewBar),
  );

  const ask = () => api("POST", "map", { last: chosen.last, sources: chosen.sources, only_blocked: chosen.blocked, ...(chosen.through ? { through: { layer: chosen.through.layer, label: chosen.through.label } } : {}) }, loaded > 0);

  /** What the numbers are: how many, and whether they are estimates. */
  const explain = () => {
    if (!data) return [];
    const parts = [tag(plural(data.total, "request"))];
    if (data.sampled) parts.push(tag("Sampled"), info("the sample", `About ${plural(data.total, "request")}, estimated from ${numbers.format(data.stored)} stored ones. Rare paths can be missing.`));
    if (data.capped) parts.push(tag("Lower bounds"), info("the lower bounds", "There were more different paths than the map keeps, so the rarest are counted under other."));
    const sources = data.nodes.filter((node) => node.layer === "source");
    if (sources.length === 1 && sources[0].label === "(unknown)" && data.total) parts.push(tag("No source data"), info("source data", `No ${data.sources} data is recorded for these requests. Name the MMDB files in the process file.`));
    return parts;
  };

  const line = el("span", {});
  function draw() {
    const blockedAll = data ? data.nodes.filter((node) => node.layer === "source").reduce((sum, node) => sum + node.blocked, 0) : 0;
    line.textContent = !data ? "" : data.stored ? `${plural(data.total, "request")} in this period, ${numbers.format(blockedAll)} blocked on the way.` : "No request in this period.";
    const focus = content.contains(document.activeElement) ? document.activeElement : null;
    const mark = focus?.dataset?.id;
    chosen.search = controls.state.q;
    note.replaceChildren(...explain());
    if (!data) return;
    if (!data.stored) {
      controls.count(0, 0);
      const why = chosen.through ? `Nothing passes through ${chosen.through.label}` : chosen.blocked ? "Nothing was blocked" : "No requests";
      const next = chosen.through ? "Show everything again or choose a longer range." : chosen.blocked ? "Choose a longer range, or show all requests." : "Send a request through a proxy. It shows within seconds.";
      content.replaceChildren(empty(why, next));
      return;
    }
    const wanted = chosen.view;
    if (wanted === "flow") controls.count(data.nodes.filter((node) => !chosen.search.trim() || label(node).toLowerCase().includes(chosen.search.trim().toLowerCase())).length, data.nodes.length);
    const shown =
      wanted === "world" ? world(data, paint, controls) :
      wanted === "table" ? tableView(data, controls) :
      [el("div", { class: "map-flow" }, diagram(data, paint)), layers(data, paint), legend(), readout];
    readout.textContent = hint;
    content.replaceChildren(...[shown].flat().filter(Boolean));
    if (mark) [...content.querySelectorAll("[data-id]")].find((one) => one.dataset.id === mark && one.matches("g, button"))?.focus({ preventScroll: true });
  }

  async function reload() {
    return load(false);
  }
  async function load(background) {
    if (running && background) return;
    running = true;
    bar.classList.add("loading");
    try {
      const fresh = await ask();
      loaded = Date.now();
      const next = JSON.stringify([fresh.nodes, fresh.links, fresh.countries, fresh.unknown_country, fresh.total, fresh.stored, fresh.sampled, fresh.capped, fresh.sources]);
      const same = next === signature;
      signature = next;
      data = fresh;
      // Nothing moves while the numbers stay the same.
      if (!same || !background) draw();
    } catch (error) {
      if (error.status === 401) return;
      // The numbers of an old question must not stand under a new one.
      if (!background || !data) {
        data = null;
        note.replaceChildren();
        content.replaceChildren(failure(error, reload));
      }
    } finally {
      running = false;
      bar.classList.remove("loading");
    }
  }

  sync();
  await load(false);
  const rate = refreshRate();
  every(() => {
    if (!rate || !resting() || Date.now() - loaded < rate * 1000) return;
    return load(true);
  }, 1, body);
  body.append(bar, controls.bar, chips, note, content);
  return [head("Traffic map", line, iconButton("refresh", "Refresh now", reload)), body];
}

/** The page has two views: the live map, which opens first, and the paths of requests. */
export async function map(parts, question) {
  const given = new URLSearchParams(question ?? "").get("mode");
  const mode = given === "live" || given === "paths" ? given : mapView();
  if (mode === "live") return live(parts, question);
  const shown = [await paths(parts, question)].flat();
  shown.splice(1, 0, el("div", { class: "row map-switch" }, viewSwitch("paths")));
  return shown;
}
