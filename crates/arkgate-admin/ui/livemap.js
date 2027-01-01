// The live map of the traffic map page: where requests come from
// and what was done about them. The admin role counts per country. The
// picture is drawn by livemap-view.js. Text from the server only ever reaches
// the page as text nodes, and no client address is ever in the answer.
import { api, el, every } from "/app.js";
import { forgetters } from "/forget.js";
import { createStage, PLACE } from "/livemap-view.js";
import { calm, choice, compact, empty, head, icon, iconButton, info, mono, numbers, panel, percent, plural, row, segments, state, table } from "/parts.js";
import { spark } from "/charts.js";
import { address, DECISION_NAMES, query } from "/query.js";

const WINDOWS = [[60, "Live"], [900, "15 minutes"], [3600, "1 hour"], [86400, "24 hours"]];
const EVERY = { 60: 2, 900: 5, 3600: 10, 86400: 30 };
const DECISIONS = [["", "All requests"], ["stopped", "Stopped"], ["block", "Blocked"], ["respond", "Answered by a rule"], ["divert", "Sent to the decoy"], ["shadow", "Would block"], ["allow", "Allowed"]];
const KEEP = "arkgate:livemap";
const VIEW = "arkgate:map-view";
const FEED = 10;
const RANKED = 12;
const KINDS = ["block", "respond", "divert", "shadow", "allow"];

// What a person chose, for this tab. It is cleared with the account.
const start = { projection: "globe", window: 60, decision: "", spin: null };
let prefs = { ...start };
try {
  const kept = JSON.parse(sessionStorage.getItem(KEEP) ?? "{}");
  if (["globe", "flat"].includes(kept.projection)) prefs.projection = kept.projection;
  if (WINDOWS.some(([seconds]) => seconds === kept.window)) prefs.window = kept.window;
  if (DECISIONS.some(([value]) => value === kept.decision)) prefs.decision = kept.decision;
  if (typeof kept.spin === "boolean") prefs.spin = kept.spin;
} catch {
  prefs = { ...start };
}
forgetters.push(() => (prefs = { ...start }));
const keep = () => {
  try {
    sessionStorage.setItem(KEEP, JSON.stringify(prefs));
  } catch {
    // The choice stays for this page only.
  }
};

/** Which view of the page was chosen last: "live" or "paths". */
export const mapView = () => {
  try {
    return sessionStorage.getItem(VIEW) === "paths" ? "paths" : "live";
  } catch {
    return "live";
  }
};
/** The switch between the two views of the page. */
export function viewSwitch(current) {
  return segments("Map view", [["live", "Live"], ["paths", "Paths"]], current, (value) => {
    try {
      sessionStorage.setItem(VIEW, value);
    } catch {
      // The page opens on the live view next time.
    }
    location.hash = value === "paths" ? "#/map?mode=paths" : "#/map?mode=live";
  });
}

const regions = (() => {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" });
  } catch {
    return null;
  }
})();
const nameOf = (code) => {
  try {
    return regions?.of(code) ?? PLACE.get(code)?.name ?? code;
  } catch {
    return PLACE.get(code)?.name ?? code;
  }
};
const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
/** Replaces the children of a node, leaving out what is empty. */
const put = (node, ...children) => node.replaceChildren(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false));
/** Shows a number that counts to its new value in about 300 ms. */
export function count(node, to, format) {
  const from = node._v ?? to;
  node._v = to;
  cancelAnimationFrame(node._raf);
  if (from === to || calm()) {
    node.textContent = format(to);
    return;
  }
  const t0 = performance.now();
  const run = (now) => {
    const t = Math.min(1, (now - t0) / 300);
    node.textContent = format(from + (to - from) * (1 - (1 - t) ** 3));
    if (t < 1) node._raf = requestAnimationFrame(run);
    else node.textContent = format(to);
  };
  node._raf = requestAnimationFrame(run);
}
/** Keeps the rows of a list as they are: a row that stays is updated, a new one is made and slides in. */
function keyed(list, rows, make, update, fresh) {
  const had = list._rows ?? new Map();
  const next = new Map();
  rows.forEach((row, at) => {
    let item = had.get(row.key);
    const isNew = !item;
    item ??= make(row);
    next.set(row.key, item);
    update(item, row);
    if (list.children[at] !== item) list.insertBefore(item, list.children[at] ?? null);
    if (isNew && fresh && !calm()) item.classList.add("enter");
  });
  for (const [key, item] of had) if (!next.has(key)) item.remove();
  list._rows = next;
}
const rate = (value) => (value >= 10 ? numbers.format(Math.round(value)) : numbers.format(Math.round(value * 10) / 10));

export async function live(_parts, _question) {
  const body = el("div", { class: "view lm-view" });
  let data = null;
  let selected = null;
  let paused = false;
  let wall = false;
  let showTable = false;
  let loaded = 0;
  let tried = 0;
  let failures = 0;
  let running = false;
  let cursor;
  let known = new Set();
  let leftBehind = false;
  // The address list that the page is narrowed to. It is not kept: the lists of the proxies change.
  let onList = "";

  const interval = () => (EVERY[prefs.window] ?? 5) * 1000;
  const ask = () => api("POST", "map/live", { window: prefs.window, ...(prefs.decision ? { decision: prefs.decision } : {}), ...(onList ? { list: onList } : {}), ...(cursor !== undefined && prefs.window === 60 ? { after: cursor } : {}) }, !!data);

  // The stage.
  const host = el("div", { class: "lm-host" });
  const card = el("div", { class: "lm-card", hidden: true, "aria-hidden": "true" });
  const veil = el("div", { class: "lm-veil", hidden: true });
  const wrap = el("section", { class: "lm-stage", "aria-label": "Live map" }, host, card, veil);
  const stage = createStage(host, {
    onSelect: (code) => pick(code),
    onHover: (code, x, y) => showCard(code, x, y),
  });
  stage.canvas.setAttribute("aria-label", "Live map, loading");
  stage.canvas.setAttribute("aria-describedby", "lm-keys");
  stage.projection(prefs.projection);
  wrap.classList.toggle("lm-flat", prefs.projection === "flat");

  function showCard(code, x, y) {
    const one = code && data?.countries.find((c) => c.code === code);
    if (!one) {
      card.hidden = true;
      return;
    }
    const where = x === undefined ? stage.where(code) : { x, y };
    put(card, 
      el("strong", {}, nameOf(code), " ", mono(code)),
      el("span", {}, `${plural(one.requests, "request")}, ${numbers.format(one.stopped)} stopped (${percent(one.stopped, one.requests)})`),
      one.listed ? el("span", {}, `${numbers.format(one.listed)} from addresses on a list`) : null,
      one.reason ? el("span", { class: "soft" }, `Mostly ${one.reason}`) : null,
    );
    card.hidden = false;
    const [w, h] = stage.size;
    const left = Math.min(Math.max(8, (where?.x ?? 0) + 14), Math.max(8, w - 250));
    const top = Math.min(Math.max(8, (where?.y ?? 0) - 12), Math.max(8, h - 90));
    card.style.left = `${left}px`;
    card.style.top = `${top}px`;
  }

  // Numbers. The three tiles are made once and their figures count to the new value.
  const tiles = el("div", { class: "lm-tiles" });
  const history = [];
  const tileOf = (label, mark) => {
    const figure = el("strong", { class: "figure" }, "0");
    const unit = el("span", { class: "soft" });
    return { figure, unit, node: el("div", { class: "tile lm-tile", "data-mark": mark }, el("span", { class: "label" }, label), el("span", { class: "reading" }, figure, unit), el("span", { class: "spark" })) };
  };
  const tileNow = tileOf("Requests now", "allow");
  const tileStopped = tileOf("Stopped now", "block");
  const tileCountries = tileOf("Countries active", "total");
  put(tiles, tileNow.node, tileStopped.node, tileCountries.node);
  const fill = (tile, value, format, unit, values) => {
    count(tile.figure, value, format);
    tile.unit.textContent = unit;
    tile.node.lastChild.replaceWith(values.length > 1 && values.some((v) => v) ? spark(values) : el("span", { class: "spark" }));
  };
  function paintTiles() {
    if (!data) return;
    const course = data.course;
    fill(tileNow, data.rate.requests, rate, "a second", course.requests);
    fill(tileStopped, data.rate.stopped, rate, "a second", course.stopped);
    const flat = history.length > 1 && Math.max(...history) > Math.min(...history);
    fill(tileCountries, data.countries.filter((c) => c.requests).length, (v) => numbers.format(Math.round(v)), prefs.window === 60 ? "in the last minute" : `in ${WINDOWS.find(([s]) => s === prefs.window)[1].toLowerCase()}`, flat ? history.map((v) => v - Math.min(...history) + 1) : [0]);
  }

  // The head.
  const line = el("span", {});
  function sentence() {
    if (!data) return "";
    const total = data.totals.requests;
    const span = WINDOWS.find(([s]) => s === prefs.window)[1].toLowerCase();
    if (!total) return `No request in ${prefs.window === 60 ? "the last minute" : `the last ${span}`}.`;
    const places = data.countries.filter((c) => c.requests).length;
    const where = data.unknown.requests === total ? "from sources of unknown country" : `from ${plural(places, "country", "countries")}`;
    const marked = data.listed?.requests ? `, ${numbers.format(data.listed.requests)} from addresses on a list` : "";
    return `${plural(total, "request")} ${where}${onList ? ` on the list ${onList}` : ""}, ${numbers.format(data.totals.stopped)} stopped by a rule${onList ? "" : marked}.`;
  }
  const chip = el("span", {});
  function paintHead() {
    put(line, sentence(), " ", chip);
    const late = loaded && Date.now() - loaded > interval() * 3 + 2000;
    put(chip, paused ? state("shadow", "Paused") : late || failures ? state("warn", "Stale") : prefs.window === 60 && data ? state("good", "Live") : "");
  }

  // The lists. Rows are kept between polls, so numbers count and bars grow instead of jumping.
  const rankList = el("ol", {});
  const rankNote = el("p", { class: "soft" });
  const rankEmpty = el("div", {});
  const unknownNote = el("p", { class: "soft lm-unknown" });
  const rank = el("div", { class: "lm-rank" }, rankEmpty, rankList, rankNote, unknownNote);
  const reasonList = el("ol", {});
  const reasonEmpty = el("div", {});
  const reasons = el("div", { class: "lm-rank" }, reasonEmpty, reasonList);
  const feed = el("ol", { class: "lm-feed", "aria-label": "Newest requests that a rule stopped" });
  const feedPanel = el("div", {});
  const reasonTitle = el("h2", {}, "Reasons");
  let listed = false;
  let reasonsListed = false;

  function openEvents(code) {
    Object.assign(query, { last: prefs.window, from: null, to: null, filters: [{ field: "country", op: "is", values: [code] }, ...(onList ? [{ field: "list", op: "is", values: [onList] }] : [])] });
    location.hash = `#/events?${address()}`;
  }
  function openListEvents(name) {
    Object.assign(query, { last: prefs.window, from: null, to: null, filters: [{ field: "list", op: "is", values: [name] }] });
    location.hash = `#/events?${address()}`;
  }

  // The address lists that report: how much of the traffic comes from an address on each, and a way to see only that.
  const sourceList = el("ol", {});
  const sourceEmpty = el("div", {});
  const sources = el("div", { class: "lm-rank lm-lists" }, sourceEmpty, sourceList);
  let sourcesListed = false;
  function narrow(name) {
    onList = onList === name ? "" : name;
    cursor = undefined;
    load(true);
  }
  const makeSource = ({ key }) => {
    const bar = el("span", { class: "bar" }, el("span", { class: "cut" }));
    const total = el("b", {});
    const share = el("small", { class: "soft" });
    const button = el("button", { type: "button", "aria-label": `Show only requests from addresses on the list ${key}`, onclick: () => narrow(key) },
      el("span", { class: "name mono" }, key),
      el("span", { class: "figures" }, total, share),
      el("span", { class: "track" }, bar));
    const item = el("li", {}, button, iconButton("events", `Open the events from addresses on the list ${key}`, () => openListEvents(key)));
    Object.assign(item, { button, bar, total, share });
    return item;
  };
  const updateSource = (item, { one, top }) => {
    count(item.total, one.requests, (v) => compact(Math.round(v)));
    item.share.textContent = `${percent(one.stopped, one.requests)} stopped`;
    item.bar.style.width = `${Math.max(2, (one.requests / top) * 100)}%`;
    item.bar.firstChild.style.width = `${Math.min(100, (one.stopped / Math.max(1, one.requests)) * 100)}%`;
    item.button.setAttribute("aria-pressed", String(one.name === onList));
  };
  function paintSources() {
    // The list that the page is narrowed to stays in view when it has no request in this window.
    const list = [...(data?.lists ?? [])];
    if (onList && !list.some((one) => one.name === onList)) list.push({ name: onList, requests: 0, stopped: 0 });
    sourceEmpty.hidden = list.length > 0;
    sourceList.hidden = !list.length;
    if (!list.length) {
      put(sourceEmpty, empty("No address on a list", "A list counts here when its line in the process file of the proxy has report.", el("code", { class: "mono" }, 'address-list name="feed" path="feed.txt" report=#true')));
      keyed(sourceList, [], makeSource, updateSource);
      return;
    }
    sourceEmpty.replaceChildren();
    const top = Math.max(1, ...list.map((one) => one.requests));
    keyed(sourceList, list.map((one) => ({ key: one.name, one, top })), makeSource, updateSource, sourcesListed);
    sourcesListed = true;
  }
  const makeRank = ({ key }) => {
    const bar = el("span", { class: "bar" }, el("span", { class: "cut" }));
    const total = el("b", {});
    const share = el("small", { class: "soft" });
    const button = el("button", { type: "button", "data-code": key, onclick: () => pick(selected === key ? null : key), onmouseenter: () => stage.highlight(key, ...Object.values(stage.where(key) ?? {}).slice(0, 2)), onmouseleave: () => stage.highlight(null), onfocus: () => stage.highlight(key, ...Object.values(stage.where(key) ?? {}).slice(0, 2)), onblur: () => stage.highlight(null) },
      el("span", { class: "name" }, nameOf(key), " ", el("small", { class: "mono soft" }, key)),
      el("span", { class: "figures" }, total, share),
      el("span", { class: "track" }, bar));
    const item = el("li", {}, button, iconButton("events", `Open the events from ${nameOf(key)}`, () => openEvents(key)));
    Object.assign(item, { button, bar, total, share });
    return item;
  };
  const updateRank = (item, { one, top }) => {
    count(item.total, one.requests, (v) => compact(Math.round(v)));
    item.share.textContent = `${percent(one.stopped, one.requests)} stopped`;
    item.bar.style.width = `${Math.max(2, (one.requests / top) * 100)}%`;
    item.bar.firstChild.style.width = `${Math.min(100, (one.stopped / Math.max(1, one.requests)) * 100)}%`;
    item.button.setAttribute("aria-pressed", String(one.code === selected));
  };
  function paintRank() {
    const list = data?.countries ?? [];
    rankEmpty.hidden = list.length > 0;
    rankList.hidden = rankNote.hidden = !list.length;
    if (!list.length) {
      put(rankEmpty, empty(data?.unknown.requests ? "Every source is unknown" : "No source yet", data?.unknown.requests ? "See the note on the map." : "Requests show here as they come."));
      keyed(rankList, [], makeRank, updateRank);
      return;
    }
    rankEmpty.replaceChildren();
    const top = Math.max(1, ...list.map((c) => c.requests));
    const rows = list.slice(0, RANKED).map((one) => ({ key: one.code, one, top }));
    keyed(rankList, rows, makeRank, updateRank, listed);
    listed = true;
    rankNote.textContent = list.length > RANKED ? `The ${RANKED} busiest of ${numbers.format(list.length)}. The table lists all.` : "";
    rankNote.hidden = list.length <= RANKED;
  }
  function paintUnknown() {
    const some = data?.unknown.requests > 0 && !!data?.countries.length;
    unknownNote.hidden = !some;
    unknownNote.textContent = some ? `Unknown source: ${compact(data.unknown.requests)} ${data.unknown.requests === 1 ? "request" : "requests"}` : "";
  }
  const makeReason = ({ key }) => {
    const bar = el("span", { class: "bar" });
    const total = el("b", {});
    const item = el("li", {}, el("span", { class: "row" }, el("span", { class: "mark" }), mono(key), total), el("span", { class: "track" }, bar));
    Object.assign(item, { bar, total });
    return item;
  };
  const updateReason = (item, { r, top }) => {
    item.dataset.mark = r.decision ?? "block";
    count(item.total, r.requests, (v) => compact(Math.round(v)));
    item.bar.style.width = `${Math.max(2, (r.requests / top) * 100)}%`;
  };
  function paintReasons() {
    const one = selected && data?.countries.find((c) => c.code === selected);
    const list = one ? one.reasons ?? [] : data?.reasons ?? [];
    reasonTitle.textContent = one ? `Reasons from ${nameOf(selected)}` : "Reasons";
    reasonEmpty.hidden = list.length > 0;
    reasonList.hidden = !list.length;
    if (!list.length) {
      put(reasonEmpty, empty("Nothing was stopped", "A reason shows when a rule acts."));
      keyed(reasonList, [], makeReason, updateReason);
      return;
    }
    reasonEmpty.replaceChildren();
    const top = Math.max(1, ...list.map((r) => r.requests));
    keyed(reasonList, list.slice(0, RANKED).map((r) => ({ key: r.reason, r, top })), makeReason, updateReason, reasonsListed);
    reasonsListed = true;
  }
  const keyOf = (item) => `${item.time}|${item.country}|${item.decision}|${item.reason}|${item.route}|${item.domain}|${(item.lists ?? []).join(",")}`;
  function paintFeed() {
    const all = (data?.latest ?? []).filter((item) => !selected || item.country === selected);
    const shown = all.slice(0, FEED);
    const fresh = new Set(known.size ? shown.filter((item) => !known.has(keyOf(item))).map(keyOf) : []);
    known = new Set(shown.map(keyOf));
    if (!shown.length) {
      put(feedPanel, empty("Nothing stopped", selected ? `No stopped request from ${nameOf(selected)} lately.` : "Requests that a rule stops show here."));
      return;
    }
    put(feedPanel, el("ol", { class: "lm-feed" }, shown.map((item) => {
      const kind = item.decision;
      return el("li", { class: fresh.has(keyOf(item)) && !calm() ? "enter" : null, "data-mark": kind },
        el("time", { class: "mono soft", datetime: new Date(item.time * 1000).toISOString() }, clock.format(item.time * 1000)),
        // No code is no text: a placeholder would look like a country.
        el("span", { class: "mono cc" }, item.country ?? el("span", { class: "visually-hidden" }, "Unknown country")),
        el("span", { class: "why" }, el("b", {}, item.reason), el("small", { class: "soft" }, [item.route || item.domain || "", ...(item.lists?.length ? [`on ${item.lists.join(", ")}`] : [])].filter(Boolean).join(" · "))),
        el("span", { class: "mark", title: DECISION_NAMES[kind] ?? kind }, el("span", { class: "visually-hidden" }, DECISION_NAMES[kind] ?? kind)));
    })));
  }

  // The table, for people who cannot use the picture.
  const tableHolder = el("div", { class: "lm-table", hidden: true });
  function paintTable() {
    if (!data) return;
    const rows = data.countries.map((one) => row(el("span", {}, nameOf(one.code), " ", el("small", { class: "mono soft" }, one.code)),
      el("td", { class: "num" }, numbers.format(one.requests)), el("td", { class: "num" }, numbers.format(one.stopped)), el("td", { class: "num" }, percent(one.stopped, one.requests)), el("td", { class: "num" }, numbers.format(one.listed ?? 0)), one.reason ?? "",
      el("td", { class: "actions" }, iconButton("events", `Open the events from ${nameOf(one.code)}`, () => openEvents(one.code)))));
    if (data.unknown.requests) rows.push(row("Unknown source", el("td", { class: "num" }, numbers.format(data.unknown.requests)), el("td", { class: "num" }, numbers.format(data.unknown.stopped)), el("td", { class: "num" }, percent(data.unknown.stopped, data.unknown.requests)), "", "", ""));
    put(tableHolder, rows.length ? table(["Country", "#Requests", "#Stopped", "#Share stopped", "#On a list", "Main reason", { label: "Actions", sr: true }], rows, "Requests per country") : empty("No request", "Requests show here as they come."));
  }

  // The notes on the stage.
  function paintVeil() {
    const total = data?.totals.requests ?? 0;
    veil.hidden = true;
    // The note on a missing lookup stands in a corner: the picture stays free.
    veil.classList.toggle("low", Boolean(data && total && !data.lookup));
    if (!data) return;
    if (total && !data.lookup) {
      put(veil, el("strong", {}, "Every source is Unknown"), el("p", {}, "The proxies have no country lookup. Add this line to the process file of each proxy and restart it:"), el("pre", { class: "mono" }, 'geo country="country.mmdb" max_age=2592000'), el("p", { class: "soft" }, "The file is a Country database in MMDB form, in the folder of the process file."));
      veil.hidden = false;
    } else if (!total) {
      put(veil, el("strong", {}, "The map is still"), el("p", {}, "No request came in this window. Send one through a proxy and it shows here within seconds."));
      veil.hidden = false;
    }
  }
  const legend = el("div", { class: "lm-legend" });
  function paintLegend() {
    const none = !data?.places.length;
    put(legend, 
      el("span", { class: "ringkey" }, el("i", { class: "o" }), "Requests"), el("span", { class: "ringkey" }, el("i", { class: "o in" }), "Stopped"),
      data?.listed?.requests ? el("span", { class: "ringkey" }, el("i", { class: "o on-list" }), "Addresses on a list") : null,
      ...KINDS.map((kind) => el("span", { class: "key", "data-mark": kind }, DECISION_NAMES[kind] ?? kind)),
      stage.stats.merged ? el("span", { class: "soft" }, `The ${numbers.format(80)} busiest arcs are drawn, ${numbers.format(stage.stats.merged)} smaller ones are merged.`) : null,
      none ? el("span", { class: "soft" }, "Arcs end at the protected sites.", info("the place of a proxy", "Arkgate cannot tell where a proxy stands. Name a place in the admin process file, for each proxy, and the arcs end there: ", el("code", {}, 'proxy-place name="proxy" latitude="1.29" longitude="103.85" label="Singapore"'))) : null,
      prefs.window !== 60 ? el("span", { class: "soft" }, "Longer windows show totals as sizes and draw no moving arcs.") : null);
  }

  // Selecting a country.
  function pick(code) {
    selected = code;
    stage.select(code);
    paintRank();
    paintReasons();
    paintFeed();
    for (const item of body.querySelectorAll("[data-code]")) item.setAttribute("aria-pressed", String(item.dataset.code === code));
  }

  // What the page says to a screen reader about the picture.
  function describe() {
    if (!data) return;
    const best = data.countries[0];
    stage.canvas.setAttribute("aria-label", `Live map. ${plural(data.totals.requests, "request")} in the last ${prefs.window === 60 ? "minute" : WINDOWS.find(([s]) => s === prefs.window)[1].toLowerCase()}, ${numbers.format(data.totals.stopped)} stopped, from ${plural(data.countries.length, "country", "countries")}${best ? `. The busiest is ${nameOf(best.code)} with ${numbers.format(best.requests)}` : ""}. The table view lists the same numbers.`);
  }

  // The data.
  function apply(fresh) {
    const first = !data;
    if (first) stage.stats.dataAt = performance.now();
    data = fresh;
    cursor = fresh.cursor;
    loaded = Date.now();
    failures = 0;
    history.push(fresh.countries.filter((c) => c.requests).length);
    if (history.length > 60) history.shift();
    stage.data(fresh.countries, fresh.places);
    if (prefs.window === 60 && !paused) {
      const items = [];
      for (const one of fresh.fresh) {
        if (!one.code) continue;
        for (const kind of KINDS) if (one[kind]) items.push({ code: one.code, proxy: one.proxy, decision: kind, count: one[kind] });
      }
      if (!first || items.length) stage.launch(items);
      // The admin role reads the proxies every 5 seconds, so requests come in rounds: the turn goes on between them.
      if (items.length) stage.pulse(true);
    } else stage.pulse(false);
    if (selected && !fresh.countries.some((c) => c.code === selected)) pick(null);
    paintTiles();
    paintHead();
    paintRank();
    paintUnknown();
    paintSources();
    paintReasons();
    paintFeed();
    paintTable();
    paintVeil();
    paintLegend();
    describe();
  }
  async function load(force) {
    if (running || (!force && paused)) return;
    running = true;
    tried = Date.now();
    try {
      apply(await ask());
    } catch (error) {
      if (error.status === 401) return;
      failures += 1;
      if (!data) throw error;
      paintHead();
    } finally {
      running = false;
    }
  }

  // Controls.
  const windows = segments("Window", WINDOWS.map(([s, t]) => [String(s), t]), String(prefs.window), (value) => {
    prefs.window = Number(value);
    keep();
    for (const b of windows.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.textContent === WINDOWS.find(([s]) => s === prefs.window)[1]));
    cursor = undefined;
    load(true);
  });
  const filter = choice("lm-decision", "Show", DECISIONS, prefs.decision, (value) => {
    prefs.decision = value;
    keep();
    cursor = undefined;
    load(true);
  });
  const shapes = segments("Projection", [["globe", "Globe"], ["flat", "Flat"]], prefs.projection, (value) => {
    prefs.projection = value;
    keep();
    stage.projection(value);
    wrap.classList.toggle("lm-flat", value === "flat");
    for (const b of shapes.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.textContent.toLowerCase() === value));
  });
  const pauseButton = iconButton("pause", "Pause the live view", () => {
    paused = !paused;
    pauseButton.replaceChildren(icon(paused ? "play" : "pause"));
    pauseButton.setAttribute("aria-label", paused ? "Resume the live view" : "Pause the live view");
    pauseButton.title = pauseButton.getAttribute("aria-label");
    pauseButton.setAttribute("aria-pressed", String(paused));
    paintHead();
    if (!paused) load(true);
  });
  const tableButton = iconButton("table", "Show the table instead of the map", () => {
    showTable = !showTable;
    tableButton.setAttribute("aria-pressed", String(showTable));
    tableButton.setAttribute("aria-label", showTable ? "Show the map" : "Show the table instead of the map");
    tableButton.title = tableButton.getAttribute("aria-label");
    wrap.hidden = showTable;
    tableHolder.hidden = !showTable;
    if (!showTable) stage.resize();
  });
  const spinning = () => prefs.spin ?? wall;
  const spinButton = iconButton("rotate", "Turn the globe slowly while requests arrive", () => {
    prefs.spin = !spinning();
    keep();
    applySpin();
  });
  function applySpin() {
    stage.spin(spinning());
    spinButton.setAttribute("aria-pressed", String(spinning()));
  }
  const wallButton = iconButton("expand", "Full screen for a wall display", () => setWall(!wall));
  function setWall(on) {
    wall = on;
    document.documentElement.classList.toggle("lm-wall", on);
    // The numbers sit over the top and the list over the right of the stage: the globe keeps to the rest.
    on ? stage.inset(0, 112, 430, 0) : stage.inset(0, 0, 0, 0);
    applySpin();
    wallButton.replaceChildren(icon(on ? "shrink" : "expand"));
    wallButton.setAttribute("aria-label", on ? "Leave full screen" : "Full screen for a wall display");
    wallButton.title = wallButton.getAttribute("aria-label");
    if (on && document.documentElement.requestFullscreen && !document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {});
    if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => {});
    setTimeout(() => stage.resize(), 60);
  }
  const onKey = (event) => event.key === "Escape" && wall && setWall(false);
  const onFull = () => wall && !document.fullscreenElement && setWall(false);
  document.addEventListener("keydown", onKey);
  document.addEventListener("fullscreenchange", onFull);
  const leave = () => {
    document.documentElement.classList.remove("lm-wall");
    document.removeEventListener("keydown", onKey);
    document.removeEventListener("fullscreenchange", onFull);
    window.removeEventListener("hashchange", leave);
    stage.destroy();
  };
  window.addEventListener("hashchange", leave);
  wrap.append(el("div", { class: "lm-tools" }, spinButton, pauseButton, tableButton, wallButton));
  applySpin();
  pauseButton.setAttribute("aria-pressed", "false");
  tableButton.setAttribute("aria-pressed", "false");

  const toolbar = el("div", { class: "toolbar lm-toolbar" }, el("div", { class: "choice" }, el("span", { class: "legend-text" }, "Window"), windows), filter, el("div", { class: "choice" }, el("span", { class: "legend-text" }, "Projection"), shapes));
  const keys = el("p", { class: "visually-hidden", id: "lm-keys" }, "Arrow keys turn the globe or move the map. Plus and minus zoom. Zero or Home centres it. The table button shows the same numbers as a table.");

  await load(true);
  every(() => {
    if (leftBehind || paused || running || document.hidden) return;
    const wait = Math.min(30000, interval() * 2 ** Math.min(failures, 4));
    if (Date.now() - tried < wait) return;
    return load(false);
  }, 1, body);
  every(() => paintHead(), 5, body);

  body.append(
    tiles,
    toolbar,
    el("div", { class: "lm" },
      el("div", { class: "lm-main" }, wrap, tableHolder, legend, keys, el("section", { class: "panel lm-latest" }, el("div", { class: "panel-head" }, el("h2", {}, "Newest stopped")), el("div", { class: "panel-body" }, feedPanel))),
      el("div", { class: "lm-side" }, panel("Source countries", {}, rank), panel("Address lists", {}, sources), el("section", { class: "panel lm-reasons" }, el("div", { class: "panel-head" }, reasonTitle), el("div", { class: "panel-body" }, reasons)))),
  );
  return [head("Traffic map", line, viewSwitch("live")), body];
}
