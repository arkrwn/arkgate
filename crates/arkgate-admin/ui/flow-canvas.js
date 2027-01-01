// The canvas of the Sequence flows page: a card for each step and a wire
// for each requirement. It draws the flow that the page gives it and tells
// the page what a person did. It never changes a flow itself. Places are set
// through the style object of a node, which the content security policy
// allows, and never through a style attribute.
import { el } from "/app.js";
import { calm, icon, numbers, shape } from "/parts.js";
import { CARD, extent, gapWords, inWords, midpoint, ports, portsOf, refusal, snap, splitPath, wire, wires } from "/flow-model.js";

const SMALLEST = 0.1;
const LARGEST = 2;
/** Pixels that a pointer moves before a press is a drag. */
const SLACK = 4;
const limit = (value, low, high) => Math.min(high, Math.max(low, value));
let serial = 0;

/**
 * The line that says what a route matches: the method, then the path, and
 * the host after it when `route.host` is given. With little room the first
 * part of the path gives way, then the host. The last part of the path
 * stays, because it tells the steps of a journey apart. `route.title` is
 * the whole of it, for the pointer.
 */
export function routeLine(route, name) {
  const [first, last] = splitPath(route.path);
  // The two spaces before the host are its distance from the path. They give way with it.
  const rest = [first && el("span", { class: "flow-path-first" }, first), el("span", { class: "flow-path-last" }, last), route.host && el("span", { class: "flow-path-host" }, `  ${route.host}`)];
  return el("span", { class: `${name} flow-path`, title: route.title }, ...[route.method && el("b", {}, route.method), el("span", { class: "flow-path-rest" }, rest.filter(Boolean))].filter(Boolean));
}

/**
 * `editable` allows moving cards and drawing wires. `on` holds what the page
 * wants to hear: select, open, move, connect, removeStep, removeWire, next,
 * pick, undo, redo and arrange.
 */
export function flowCanvas({ editable = false, label = "Flow", on = {} }) {
  const lines = shape("svg", { class: "flow-wires", "aria-hidden": "true" });
  const above = shape("svg", { class: "flow-wires above", "aria-hidden": "true" });
  const landing = el("div", { class: "flow-landing", hidden: true });
  const traveller = el("div", { class: "flow-traveller", hidden: true });
  const world = el("div", { class: "flow-world" }, lines, landing, above, traveller);
  const hint = el("p", { class: "flow-hint", hidden: true });
  const blank = el("p", { class: "flow-blank soft", hidden: true });
  const zones = el("span", { class: "flow-zones", "aria-hidden": "true" }, el("span", { class: "and" }, "also required"), el("span", { class: "or" }, "or, as another way"));
  const level = el("button", { type: "button", class: "flow-level", title: "Show at full size", onclick: () => zoomTo(1) }, "100%");
  const tool = (name, title, work, text) => el("button", { type: "button", class: text ? "" : "quiet", title, "aria-label": text ? null : title, onclick: work }, text ?? icon(name));
  const undo = tool("undo", "Undo", () => on.undo?.());
  const redo = tool("redo", "Redo", () => on.redo?.());
  let selecting = false;
  const choose = el("button", { type: "button", id: "flow-select-mode", title: "Draw a rectangle round the steps to select them. Shift and drag does the same.", "aria-pressed": "false", onclick: () => ((selecting = !selecting), choose.setAttribute("aria-pressed", String(selecting)), node.classList.toggle("is-selecting", selecting)) }, "Select");
  const tools = el(
    "div",
    { class: "flow-tools", role: "toolbar", "aria-label": "Canvas" },
    editable && el("span", {}, undo, redo, choose),
    el("span", {}, tool("without", "Zoom out", () => zoomBy(0.8)), level, tool("only", "Zoom in", () => zoomBy(1.25))),
    el("span", {}, tool(null, "Fit the whole flow into view", () => fit(), "Fit"), editable && tool(null, "Arrange the steps in layers from left to right", () => on.arrange?.(), "Arrange")),
  );
  const keys = el("p", { class: "visually-hidden", id: `flow-keys-${(serial += 1)}` }, editable ? "Arrow keys move between steps along the wires. Shift and an arrow key moves the selected steps by one grid step. Enter opens a step. Delete removes the selected steps. Control or Command and A selects all steps. Control or Command and Z undoes." : "Arrow keys move between steps along the wires.");
  const mapView = shape("rect", { class: "view" });
  const mapSvg = shape("svg", { "aria-hidden": "true", preserveAspectRatio: "xMidYMid meet" });
  const map = el("div", { class: "flow-map", hidden: true, title: "Map of the whole flow. Click or drag to move the view." }, mapSvg);
  const marquee = el("div", { class: "flow-marquee", hidden: true });
  const node = el("div", { class: `flow-canvas${editable ? " editable" : ""}`, tabindex: -1, role: "group", "aria-label": label, "aria-describedby": keys.id }, world, blank, hint, marquee, map, tools, keys);

  let view = null;
  let drawn = false;
  let fitted = false;
  let moved = false;
  let roving = null;
  let act = null;
  let waiting = null;
  let draws = 0;
  const cards = new Map();
  const paths = new Map();
  const pan = { x: 0, y: 0, k: 1 };
  const touches = new Map();

  const apply = () => {
    world.style.transform = `translate(${pan.x}px, ${pan.y}px) scale(${pan.k})`;
    // The handles of a card keep their size on the screen while the drawing is not much smaller.
    world.style.setProperty("--reach", String(Math.min(1.5, Math.max(1, 1 / pan.k))));
    const size = CARD.grid * pan.k * (pan.k < 0.5 ? 5 : 1);
    node.style.backgroundSize = `${size}px ${size}px`;
    node.style.backgroundPosition = `${pan.x}px ${pan.y}px`;
    level.textContent = `${Math.round(pan.k * 100)}%`;
    drawMap();
  };
  /** The map shows from nine steps on. A smaller flow fits in view. */
  let mapBox = null;
  function drawMap() {
    const big = Boolean(view) && view.flow.steps.length > 8;
    map.hidden = !big;
    if (!big) return;
    const box = extent(view.places);
    const [width, height] = [node.clientWidth || 1, node.clientHeight || 1];
    const seen = { x: -pan.x / pan.k, y: -pan.y / pan.k, w: width / pan.k, h: height / pan.k };
    const [left, top] = [Math.min(box.x, seen.x), Math.min(box.y, seen.y)];
    const [right, bottom] = [Math.max(box.x + box.w, seen.x + seen.w), Math.max(box.y + box.h, seen.y + seen.h)];
    mapBox = { x: left - 20, y: top - 20, w: right - left + 40, h: bottom - top + 40 };
    mapSvg.setAttribute("viewBox", `${mapBox.x} ${mapBox.y} ${mapBox.w} ${mapBox.h}`);
    mapSvg.replaceChildren(...view.places.map(([x, y], at) => shape("rect", { class: `card${view.multi?.has(at) || view.selection?.step === at ? " on" : ""}`, x, y, width: CARD.w, height: CARD.h, rx: 14 })), mapView);
    for (const [name, value] of Object.entries({ x: seen.x, y: seen.y, width: seen.w, height: seen.h })) mapView.setAttribute(name, String(value));
  }
  /** Puts the point of the map under the pointer into the middle of the canvas. */
  function centreOn(event) {
    if (!mapBox) return;
    const area = mapSvg.getBoundingClientRect();
    const scale = Math.min(area.width / mapBox.w, area.height / mapBox.h) || 1;
    const [ox, oy] = [(area.width - mapBox.w * scale) / 2, (area.height - mapBox.h * scale) / 2];
    const world = [mapBox.x + (event.clientX - area.left - ox) / scale, mapBox.y + (event.clientY - area.top - oy) / scale];
    pan.x = node.clientWidth / 2 - world[0] * pan.k;
    pan.y = node.clientHeight / 2 - world[1] * pan.k;
    moved = true;
    apply();
  }
  map.addEventListener("pointerdown", (event) => {
    event.stopPropagation();
    map.setPointerCapture(event.pointerId);
    centreOn(event);
  });
  map.addEventListener("pointermove", (event) => map.hasPointerCapture(event.pointerId) && centreOn(event));
  const toWorld = (x, y) => {
    const box = node.getBoundingClientRect();
    return [(x - box.left - pan.x) / pan.k, (y - box.top - pan.y) / pan.k];
  };
  const zoomAt = (k, x, y) => {
    const box = node.getBoundingClientRect();
    const next = limit(k, SMALLEST, LARGEST);
    const [px, py] = [x - box.left, y - box.top];
    pan.x = px - ((px - pan.x) / pan.k) * next;
    pan.y = py - ((py - pan.y) / pan.k) * next;
    pan.k = next;
    moved = true;
    apply();
  };
  const middle = () => {
    const box = node.getBoundingClientRect();
    return [box.left + box.width / 2, box.top + box.height / 2];
  };
  const zoomBy = (factor) => zoomAt(pan.k * factor, ...middle());
  const zoomTo = (k) => zoomAt(k, ...middle());
  function fit() {
    const { clientWidth: width, clientHeight: height } = node;
    if (!width || !height || !view) return;
    const box = extent(view.places);
    // In the middle of the canvas in both directions. The buttons lie over
    // its top, so a tall drawing keeps their height free above and below.
    const edge = Math.max(32, tools.offsetHeight ? tools.offsetHeight + 20 : 0);
    pan.k = limit(Math.min((width - 64) / box.w, (height - 2 * edge) / box.h, 1), SMALLEST, 1);
    pan.x = (width - box.w * pan.k) / 2 - box.x * pan.k;
    pan.y = (height - box.h * pan.k) / 2 - box.y * pan.k;
    fitted = true;
    moved = false;
    apply();
  }
  // The node has no size before it is on the page. After that the flow stays
  // in view until somebody moves it.
  new ResizeObserver(() => (!fitted || !moved) && fit()).observe(node);

  const indexOf = (card) => view.flow.steps.findIndex((step) => step.key === card.dataset.key);
  const cardOf = (index) => cards.get(view.flow.steps[index]?.key);
  const wireKey = (one) => `${view.flow.steps[one.from].key}>${view.flow.steps[one.to].key}#${one.line}`;

  function fill(card, step, index) {
    const [x, y] = view.places[index];
    const problems = view.problems?.[index] ?? [];
    const status = view.status?.[index];
    const counts = view.counts?.[index];
    const route = view.describe?.(step);
    const chosen = view.selection?.step === index;
    const entry = !(step.after ?? []).length;
    const many = view.multi?.has(index);
    card.className = ["flow-card", chosen && "is-selected", many && "is-multi", problems.length && "has-problem", status && `is-${status.kind}`, card.classList.contains("is-new") && "is-new", card.classList.contains("is-settling") && "is-settling"].filter(Boolean).join(" ");
    card.style.translate = `${x}px ${y}px`;
    card.tabIndex = step.key === roving || (roving === null && index === 0) ? 0 : -1;
    if (chosen) card.setAttribute("aria-current", "true");
    else card.removeAttribute("aria-current");
    const flags = [entry && "entry", step.once && "once", step.end && "end"].filter(Boolean);
    const gap = gapWords(step.gap);
    const names = (step.values ?? []).map((value) => value.name).filter(Boolean);
    const said = [`Step ${step.id || "without a name"}`, step.route ? `route ${step.route}` : "no route yet", `runs ${inWords(step)}`, ...flags.slice(entry ? 1 : 0), gap && `gap ${gap}`, names.length && `keeps ${names.join(" and ")}`, many && "selected", status?.label, counts && `${counts.pass} passed, ${counts.refused} refused, ${counts.would} would be refused`, problems.length && `${problems.length === 1 ? "1 problem" : `${problems.length} problems`}: ${problems.join(" ")}`];
    card.setAttribute("aria-label", said.filter(Boolean).join(", "));
    const heights = entry ? [] : ports(step);
    const ins = heights.flatMap((top, line) => {
      const port = el("i", { class: "flow-in" });
      port.style.top = `${top}px`;
      if (!line) return [port];
      const or = el("b", { class: "flow-or" }, "or");
      or.style.top = `${(top + heights[line - 1]) / 2}px`;
      return [or, port];
    });
    const second = counts
      ? el("span", { class: "flow-counts" }, el("span", { "data-count": "pass", title: "Passed" }, numbers.format(counts.pass)), el("span", { "data-count": "refused", title: "Refused" }, numbers.format(counts.refused)), el("span", { "data-count": "would", title: "Would be refused" }, numbers.format(counts.would)))
      : route
        ? routeLine(route, "flow-route")
        : el("span", { class: "flow-route" }, step.route || "No route yet");
    const parts = [
      ...ins,
      el("span", { class: "flow-name" }, el("strong", {}, step.id || "No name"), flags.length ? el("small", {}, flags.join(", ")) : null),
      second,
      problems.length ? el("span", { class: "flow-mark", title: problems.join("\n") }, icon("warn"), problems.length > 1 ? String(problems.length) : null) : null,
      status ? el("span", { class: "flow-status" }, icon(status.icon), status.label) : null,
      gap || names.length ? el("span", { class: "flow-tags", "data-tags": "yes" }, gap ? el("span", { class: "flow-tag", "data-tag": "gap", title: `Time since the step before: ${gap}` }, `gap ${gap.replace("at least ", ">").replace("at most ", "<").replace(" to ", "-")}`) : null, names.length ? el("span", { class: "flow-tag", "data-tag": "value", title: `The journey keeps ${names.join(" and ")} from this step` }, `value ${names.join(" ")}`) : null) : null,
      editable && !view.picking ? el("button", { type: "button", class: "flow-out", tabindex: -1, title: "Drag to the step that comes after this one", "aria-label": `Draw a wire from ${step.id}` }) : null,
      editable && !view.picking ? el("button", { type: "button", class: "flow-next", tabindex: -1, title: "Add a next step", "aria-label": `Add a step after ${step.id}`, onclick: (event) => on.next?.(index, event.currentTarget.getBoundingClientRect()) }, icon("only")) : null,
    ];
    card.replaceChildren(...parts.filter(Boolean));
    card.title = route ? `${step.route}: ${[route.method, route.where].filter(Boolean).join(" ")}` : "";
  }

  const notes = new Map();
  function drawWires(places) {
    const seen = new Set();
    const noted = new Set();
    for (const one of wires(view.flow, places)) {
      // A gap is a time since the newest step, so one note on the first wire into the step says it.
      const gap = gapWords(view.flow.steps[one.to]?.gap);
      if (gap && !noted.has(one.to)) {
        noted.add(one.to);
        const [x, y] = midpoint(one.curves);
        const key = view.flow.steps[one.to].key;
        let text = notes.get(key);
        if (!text) {
          text = shape("text", { class: "flow-wire-note", "text-anchor": "middle" });
          notes.set(key, text);
          lines.append(text);
        }
        text.textContent = gap;
        text.setAttribute("x", String(Math.round(x)));
        text.setAttribute("y", String(Math.round(y) - 6));
      }
      const key = wireKey(one);
      seen.add(key);
      let pair = paths.get(key);
      if (!pair) {
        const line = shape("path", { class: "flow-wire" });
        const head = shape("path", { class: "flow-arrow" });
        const hit = shape("path", { class: "flow-wire-hit" });
        hit.dataset.wire = key;
        pair = { line, head, hit };
        paths.set(key, pair);
        lines.append(line, head, hit);
        // A wire shows up once when it is made. Not when the page opens.
        if (drawn && !calm()) {
          for (const part of [line, head]) {
            part.classList.add("is-new");
            part.addEventListener("animationend", () => part.classList.remove("is-new"), { once: true });
          }
        }
      }
      pair.one = one;
      pair.line.setAttribute("d", one.d);
      pair.head.setAttribute("d", one.head);
      pair.hit.setAttribute("d", one.d);
      const chosen = view.selection?.wire;
      const name = `${one.to}|${one.line}|${one.from}`;
      // The arrowhead of a wire is in the state of its line.
      for (const part of [pair.line, pair.head]) {
        part.classList.toggle("is-selected", Boolean(chosen) && chosen.to === one.to && chosen.line === one.line && chosen.from === one.from);
        part.classList.toggle("is-bad", Boolean(view.bad?.has(name)));
        part.classList.toggle("is-walked", Boolean(view.walked?.has(name)));
      }
    }
    const stale = new Set(view.flow.steps.filter((step, at) => noted.has(at)).map((step) => step.key));
    for (const [key, text] of notes) {
      if (stale.has(key)) continue;
      text.remove();
      notes.delete(key);
    }
    for (const [key, pair] of paths) {
      if (seen.has(key)) continue;
      pair.line.remove();
      pair.head.remove();
      pair.hit.remove();
      paths.delete(key);
    }
  }

  /**
   * Draws a view: `flow` with a `key` on each step, `places`, and what the
   * page knows about them: `selection`, `problems` per step, `bad` and
   * `walked` wires, `status` and `counts` per step, `describe` for the route
   * of a step, `picking` and what `history` can do.
   */
  function draw(next) {
    // A card that is dragged and a wire that is drawn stay as they are. What
    // the page wants to show waits until the pointer lets go.
    if (act) return void (waiting = next);
    draws += 1;
    view = next;
    const seen = new Set();
    view.flow.steps.forEach((step, index) => {
      seen.add(step.key);
      let card = cards.get(step.key);
      if (!card) {
        card = el("div", { class: "flow-card", role: "group", "aria-roledescription": "step" });
        card.dataset.key = step.key;
        cards.set(step.key, card);
        world.insertBefore(card, above);
        if (drawn && !calm()) {
          card.classList.add("is-new");
          card.addEventListener("animationend", () => card.classList.remove("is-new"), { once: true });
        }
      }
      fill(card, step, index);
    });
    for (const [key, card] of cards) {
      if (seen.has(key)) continue;
      const held = card.contains(document.activeElement);
      card.remove();
      cards.delete(key);
      if (held) node.focus({ preventScroll: true });
    }
    if (roving !== null && !seen.has(roving)) roving = null;
    drawWires(view.places);
    node.classList.toggle("is-picking", Boolean(view.picking));
    blank.hidden = view.flow.steps.length > 0;
    blank.textContent = view.blank ?? "";
    undo.disabled = !view.history?.undo;
    redo.disabled = !view.history?.redo;
    if (!drawn) apply();
    drawn = true;
    if (fitted && !moved) fit();
  }

  /** Brings a card into view when it is outside of it. */
  function reveal(index) {
    const [x, y] = view.places[index];
    const { clientWidth: width, clientHeight: height } = node;
    const [left, top] = [x * pan.k + pan.x, y * pan.k + pan.y];
    const [right, bottom] = [left + CARD.w * pan.k, top + CARD.h * pan.k];
    const room = 24;
    if (left < room) pan.x += room - left;
    else if (right > width - room) pan.x -= right - (width - room);
    if (top < room + tools.offsetHeight) pan.y += room + tools.offsetHeight - top;
    else if (bottom > height - room) pan.y -= bottom - (height - room);
    apply();
  }
  function focus(index) {
    const card = cardOf(index);
    if (!card) return;
    roving = view.flow.steps[index].key;
    for (const [key, other] of cards) other.tabIndex = key === roving ? 0 : -1;
    reveal(index);
    card.focus({ preventScroll: true });
  }

  /** The step that an arrow key leads to: along a wire first, the nearest card in that direction after that. */
  function neighbour(index, key) {
    const steps = view.flow.steps;
    const here = view.places[index];
    const names = new Set((steps[index].after ?? []).flat());
    const along = key === "ArrowLeft" ? steps.map((step, at) => (names.has(step.id) ? at : -1)) : key === "ArrowRight" ? steps.map((step, at) => ((step.after ?? []).some((line) => line.includes(steps[index].id)) ? at : -1)) : [];
    const [dx, dy] = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[key];
    const far = (at) => {
      const [x, y] = [view.places[at][0] - here[0], view.places[at][1] - here[1]];
      // Straight ahead counts less than sideways.
      return dx ? Math.abs(x) + 2 * Math.abs(y) : Math.abs(y) + 2 * Math.abs(x);
    };
    const ahead = (at) => at !== index && (dx ? (view.places[at][0] - here[0]) * dx > 0 : (view.places[at][1] - here[1]) * dy > 0);
    const wired = along.filter((at) => at >= 0 && at !== index);
    const pool = wired.length ? wired : steps.map((_, at) => at).filter(ahead);
    return pool.sort((a, b) => far(a) - far(b) || a - b)[0] ?? -1;
  }

  const showLanding = (spot) => {
    landing.hidden = !spot;
    if (spot) landing.style.translate = `${spot[0]}px ${spot[1]}px`;
  };
  const showHint = (text, event) => {
    hint.hidden = !text;
    if (!text) return;
    hint.textContent = text;
    const box = node.getBoundingClientRect();
    hint.style.translate = `${limit(event.clientX - box.left + 14, 8, Math.max(8, box.width - 260))}px ${limit(event.clientY - box.top + 18, 8, Math.max(8, box.height - 40))}px`;
  };

  // What a press becomes. Each returns what to do when the pointer moves,
  // lets go or is taken away.

  function panning(event) {
    const start = [event.clientX, event.clientY, pan.x, pan.y];
    let dragged = false;
    return {
      move(now) {
        const [dx, dy] = [now.clientX - start[0], now.clientY - start[1]];
        if (!dragged && Math.hypot(dx, dy) < SLACK) return;
        dragged = moved = true;
        node.classList.add("is-panning");
        pan.x = start[2] + dx;
        pan.y = start[3] + dy;
        apply();
      },
      up() {
        node.classList.remove("is-panning");
        if (!dragged) on.select?.(null);
      },
      cancel: () => node.classList.remove("is-panning"),
    };
  }

  function pinching() {
    const points = () => [...touches.values()];
    const gap = ([a, b]) => Math.hypot(a[0] - b[0], a[1] - b[1]) || 1;
    const centre = ([a, b]) => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];
    let last = points();
    return {
      move() {
        const now = points();
        if (now.length < 2) return;
        const [was, is] = [centre(last), centre(now)];
        pan.x += is[0] - was[0];
        pan.y += is[1] - was[1];
        zoomAt(pan.k * (gap(now) / gap(last)), ...is);
        last = now;
      },
    };
  }

  function pressing(index, card, event) {
    const start = [event.clientX, event.clientY];
    const origin = view.places[index];
    // A card that belongs to a selection of several moves with all of them.
    const group = view.multi?.has(index) && view.multi.size > 1 ? [...view.multi] : [index];
    let spot = origin;
    let dragged = false;
    const still = () => {
      showLanding(null);
      for (const at of group) cardOf(at)?.classList.remove("is-dragged");
    };
    return {
      move(now) {
        if (!editable || view.picking) return;
        const [dx, dy] = [now.clientX - start[0], now.clientY - start[1]];
        if (!dragged && Math.hypot(dx, dy) < SLACK) return;
        dragged = true;
        const raw = [origin[0] + dx / pan.k, origin[1] + dy / pan.k];
        spot = [snap(raw[0]), snap(raw[1])];
        const shifted = view.places.map((place, at) => (group.includes(at) ? [place[0] + raw[0] - origin[0], place[1] + raw[1] - origin[1]] : place));
        for (const at of group) {
          const one = cardOf(at);
          one?.classList.add("is-dragged");
          if (one) one.style.translate = `${shifted[at][0]}px ${shifted[at][1]}px`;
        }
        if (group.length === 1) showLanding(spot);
        drawWires(shifted);
      },
      up(now) {
        still();
        roving = view.flow.steps[index].key;
        if (!dragged) {
          card.focus({ preventScroll: true });
          if (view.picking) on.pick?.(index);
          else if (editable && (now?.shiftKey || now?.metaKey || now?.ctrlKey)) on.toggle?.(index);
          else on.select?.({ step: index });
          return;
        }
        // The card eases from where it was let go to its place on the grid.
        card.classList.add("is-settling");
        setTimeout(() => card.classList.remove("is-settling"), 220);
        if (group.length > 1) on.moveMany?.(group, [spot[0] - origin[0], spot[1] - origin[1]]);
        else on.move?.(index, spot);
      },
      cancel() {
        still();
        draw(view);
      },
    };
  }

  /** A rectangle that is drawn over the canvas selects the cards that it touches. */
  function marqueeing(event, additive) {
    const box = node.getBoundingClientRect();
    const start = [event.clientX, event.clientY];
    let dragged = false;
    const hits = (now) => {
      const [x1, y1] = toWorld(Math.min(start[0], now.clientX), Math.min(start[1], now.clientY));
      const [x2, y2] = toWorld(Math.max(start[0], now.clientX), Math.max(start[1], now.clientY));
      return view.places.map((place, at) => (place[0] < x2 && place[0] + CARD.w > x1 && place[1] < y2 && place[1] + CARD.h > y1 ? at : -1)).filter((at) => at >= 0);
    };
    const hide = () => (marquee.hidden = true);
    return {
      move(now) {
        if (!dragged && Math.hypot(now.clientX - start[0], now.clientY - start[1]) < SLACK) return;
        dragged = true;
        marquee.hidden = false;
        marquee.style.translate = `${Math.min(start[0], now.clientX) - box.left}px ${Math.min(start[1], now.clientY) - box.top}px`;
        marquee.style.width = `${Math.abs(now.clientX - start[0])}px`;
        marquee.style.height = `${Math.abs(now.clientY - start[1])}px`;
        const live = new Set(hits(now));
        for (const [at, one] of view.flow.steps.entries()) cards.get(one.key)?.classList.toggle("is-multi", live.has(at) || (additive && view.multi?.has(at)));
      },
      up(now) {
        hide();
        if (!dragged) return on.select?.(null);
        on.marquee?.(hits(now), additive);
      },
      cancel() {
        hide();
        draw(view);
      },
    };
  }

  function wiring(from) {
    const source = view.places[from];
    const temp = shape("path", { class: "flow-wire is-temp" });
    const tip = shape("path", { class: "flow-arrow is-temp" });
    above.append(temp, tip);
    node.classList.add("is-wiring");
    view.flow.steps.forEach((_, to) => {
      const open = to !== from && (refusal(view.flow, from, to, 0) === null || refusal(view.flow, from, to, "new") === null);
      cardOf(to)?.classList.add(to === from ? "is-source" : open ? "can-take" : "cannot-take");
    });
    const clear = () => {
      zones.remove();
      for (const card of cards.values()) card.classList.remove("is-target", "is-denied");
      showHint(null);
    };
    /** Where a wire would end if it were let go here. */
    const aim = (event) => {
      clear();
      const card = document.elementFromPoint(event.clientX, event.clientY)?.closest?.(".flow-card");
      const to = card && node.contains(card) ? indexOf(card) : -1;
      if (to < 0 || to === from) {
        if (to === from) showHint("Same step", event);
        return null;
      }
      const step = view.flow.steps[to];
      const box = card.getBoundingClientRect();
      const part = (event.clientY - box.top) / box.height;
      const count = (step.after ?? []).length;
      const heights = portsOf(view.flow, view.places, to);
      const nearest = heights.reduce((best, top, line) => (Math.abs(top - part * CARD.h) < Math.abs(heights[best] - part * CARD.h) ? line : best), 0);
      const line = count && part > 0.6 ? "new" : nearest;
      const why = refusal(view.flow, from, to, line);
      if (why) {
        card.classList.add("is-denied");
        showHint(why, event);
        return null;
      }
      card.classList.add("is-target");
      if (count) {
        zones.dataset.drop = line === "new" ? "or" : "and";
        card.append(zones);
      }
      const tops = line === "new" ? ports({ after: [...step.after, []] }) : heights;
      return { to, line, point: [view.places[to][0], view.places[to][1] + tops[line === "new" ? tops.length - 1 : line]] };
    };
    const end = () => {
      clear();
      temp.remove();
      tip.remove();
      node.classList.remove("is-wiring");
      for (const card of cards.values()) card.classList.remove("is-source", "can-take", "cannot-take");
    };
    return {
      move(event) {
        const target = aim(event);
        const way = wire(source, target?.point ?? toWorld(event.clientX, event.clientY));
        temp.setAttribute("d", way.d);
        tip.setAttribute("d", way.head);
      },
      up(event) {
        const target = aim(event);
        end();
        if (target) on.connect?.(from, target.to, target.line);
      },
      cancel: end,
    };
  }

  /** Ends what the pointer was doing, then shows what waited for that, unless the end drew something newer. */
  function finish(end) {
    const done = act;
    act = null;
    const before = draws;
    end(done);
    const late = waiting;
    waiting = null;
    if (late && draws === before) draw(late);
  }

  node.addEventListener("pointerdown", (event) => {
    if (event.pointerType === "mouse" && event.button !== 0) return;
    const target = event.target;
    if (target.closest(".flow-tools, .flow-next, .flow-map")) return;
    if (event.pointerType === "touch") touches.set(event.pointerId, [event.clientX, event.clientY]);
    if (act) finish((done) => done.cancel?.());
    const card = target.closest(".flow-card");
    if (touches.size === 2) {
      act = pinching();
    } else if (card && target.closest(".flow-out")) {
      act = wiring(indexOf(card));
    } else if (card) {
      act = pressing(indexOf(card), card, event);
    } else if (target.dataset?.wire) {
      const one = paths.get(target.dataset.wire)?.one;
      node.focus({ preventScroll: true });
      if (one) on.select?.({ wire: { to: one.to, line: one.line, from: one.from } });
      return;
    } else if (editable && (selecting || event.shiftKey) && event.pointerType !== "touch") {
      act = marqueeing(event, event.shiftKey && selecting === false ? true : event.ctrlKey || event.metaKey);
    } else {
      act = panning(event);
    }
    node.setPointerCapture(event.pointerId);
  });
  node.addEventListener("pointermove", (event) => {
    if (touches.has(event.pointerId)) touches.set(event.pointerId, [event.clientX, event.clientY]);
    act?.move?.(event);
  });
  node.addEventListener("pointerup", (event) => {
    touches.delete(event.pointerId);
    finish((done) => done?.up?.(event));
  });
  node.addEventListener("pointercancel", (event) => {
    touches.delete(event.pointerId);
    finish((done) => done?.cancel?.());
  });
  node.addEventListener(
    "wheel",
    (event) => {
      // A plain wheel scrolls the page. With ctrl or cmd, and for a pinch on a touchpad, it zooms.
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      zoomAt(pan.k * Math.exp(-limit(event.deltaY, -20, 20) * 0.01), event.clientX, event.clientY);
    },
    { passive: false },
  );
  node.addEventListener("keydown", (event) => {
    if (event.target.closest(".flow-tools")) return;
    const card = event.target.closest(".flow-card");
    const index = card ? indexOf(card) : -1;
    const group = view.multi?.size ? [...view.multi] : index >= 0 ? [index] : [];
    if (editable && (event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === "a") {
      event.preventDefault();
      on.selectAll?.();
    } else if (editable && event.shiftKey && !event.ctrlKey && !event.metaKey && event.key.startsWith("Arrow") && group.length) {
      // Shift and an arrow move what is selected by one step of the grid.
      event.preventDefault();
      const [dx, dy] = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[event.key];
      on.moveMany?.(group, [dx * CARD.grid, dy * CARD.grid]);
    } else if (index >= 0 && event.key.startsWith("Arrow")) {
      event.preventDefault();
      const next = neighbour(index, event.key);
      if (next >= 0) focus(next);
    } else if (index >= 0 && (event.key === "Home" || event.key === "End")) {
      event.preventDefault();
      focus(event.key === "Home" ? 0 : view.flow.steps.length - 1);
    } else if (index >= 0 && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      if (view.picking) on.pick?.(index);
      else if (event.key === "Enter") on.open?.(index);
      else on.select?.({ step: index });
    } else if (editable && (event.key === "Delete" || event.key === "Backspace")) {
      if (view.multi?.size > 1) (event.preventDefault(), on.removeMany?.([...view.multi]));
      else if (view.selection?.wire) (event.preventDefault(), on.removeWire?.(view.selection.wire));
      else if (index >= 0) (event.preventDefault(), on.removeStep?.(index));
    } else if (event.key === "Escape" && (view.selection || view.multi?.size)) {
      on.select?.(null);
    }
  });

  /** Moves the small marker along a path once and takes it away at the end, so it never covers an arrowhead. */
  function travel(d) {
    traveller.classList.remove("is-moving");
    traveller.hidden = !d || calm();
    if (traveller.hidden) return;
    traveller.style.offsetPath = `path("${d}")`;
    // Reading the size starts the animation again for the next path.
    void traveller.offsetWidth;
    traveller.classList.add("is-moving");
  }
  traveller.addEventListener("animationend", () => ((traveller.hidden = true), traveller.classList.remove("is-moving")));

  return {
    node,
    draw,
    fit,
    focus,
    travel,
    toWorld,
    landing: showLanding,
    /** The way of the wire between two steps as it is drawn, for the marker. */
    path: (from, to) => [...paths.values()].find((pair) => pair.one.from === from && pair.one.to === to)?.one.d ?? null,
    /** Whether a point of the screen lies on the canvas and not on its buttons. */
    holds(x, y) {
      const box = node.getBoundingClientRect();
      const under = document.elementFromPoint(x, y);
      return x >= box.left && x <= box.right && y >= box.top && y <= box.bottom && !under?.closest?.(".flow-tools");
    },
  };
}
