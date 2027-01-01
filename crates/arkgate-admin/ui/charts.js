// Charts as plain SVG. Each has a table with the same numbers.
import { el } from "/app.js";
import { compact, times, count, numbers, percent, row, shape, table } from "/parts.js";

const formats = (options) => times({ ...options, hour12: false });
const clock = formats({ hour: "2-digit", minute: "2-digit" });
const second = formats({ hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dated = formats({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
const day = formats({ month: "short", day: "numeric" });

function steps(top) {
  const raw = Math.max(top, 4) / 4;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].find((n) => n * power >= raw) * power);
  return [0, 1, 2, 3, 4].map((n) => n * step).filter((value, at, all) => at === 0 || all[at - 1] < top);
}

/** One number with its course over time. */
export function tile({ label, value, format = compact, note, values, color = "allow" }) {
  return el(
    "div",
    { class: "tile", "data-mark": color },
    el("span", { class: "label" }, label),
    el("span", { class: "reading" }, el("strong", { class: "figure" }, typeof value === "number" ? format(value) : value), note && el("span", { class: "soft" }, note)),
    values ? spark(values) : null,
  );
}

export function spark(values) {
  const [width, height, high] = [200, 44, Math.max(1, ...values)];
  const at = (value, index) => `${((index / Math.max(1, values.length - 1)) * width).toFixed(1)} ${(height - 2 - (value / high) * (height - 6)).toFixed(1)}`;
  const path = `M${values.map(at).join("L")}`;
  return shape("svg", { class: "spark", viewBox: `0 0 ${width} ${height}`, preserveAspectRatio: "none", "aria-hidden": "true" }, shape("path", { class: "area", d: `${path}L${width} ${height}L0 ${height}Z` }), shape("path", { class: "line", d: path }));
}

/** `extra` makes the buttons behind a name, when there are any. */
const legend = (series, total, extra) =>
  el("div", { class: "legend" }, el("span", {}, "Total ", el("b", {}, compact(total))), series.map((s) => el("span", { class: "key", "data-mark": s.color }, `${s.label} `, el("b", {}, compact(s.total)), extra?.(s))));

/**
 * `series` is a list of { label, color, values }, one value per step of time.
 * `kind` is "lines" or "bars". Bars are stacked in the order of the list.
 * `zoom` gets the start and the end of a part that was marked with the pointer.
 */
export function chart({ name, first, step, series: all, kind, extra, zoom }) {
  const series = all.map((s) => ({ ...s, total: s.values.reduce((sum, v) => sum + v, 0) })).filter((s) => s.total || all.length === 1);
  const length = all[0].values.length;
  const sums = Array.from({ length }, (_, at) => series.reduce((sum, s) => sum + s.values[at], 0));
  const high = kind === "bars" ? Math.max(0, ...sums) : Math.max(0, ...series.flatMap((s) => s.values));
  const covers = length * step;
  const exactly = (time) => (step < 60 ? second : covers > 86400 ? dated : clock).format(time * 1000);
  const axis = (time) => (covers > 5 * 86400 ? day : covers > 86400 ? dated : clock).format(time * 1000);
  const box = el("div", { class: "chart" });
  const tip = el("div", { class: "tip", hidden: true });
  const frame = el("div", { class: "frame" });

  const draw = (width) => {
    const height = width < 520 ? 220 : 280;
    const ticks = steps(Math.max(high, 1));
    const top = ticks.at(-1);
    const left = 16 + Math.max(...ticks.map((tick) => compact(tick).length)) * 7;
    const [floor, ceiling] = [height - 26, 10];
    const y = (value) => floor - (value / top) * (floor - ceiling);
    const slot = (width - left) / length;
    const middle = (at) => left + (at + 0.5) * slot;
    const svg = shape("svg", { viewBox: `0 0 ${width} ${height}`, height, role: "img", "aria-label": `${name}: ${series.map((s) => `${s.label} ${numbers.format(s.total)}`).join(", ")}. The table below has every value.` });
    for (const tick of ticks) {
      svg.append(shape("line", { class: tick ? "grid" : "grid base", x1: left, x2: width, y1: y(tick), y2: y(tick) }));
      svg.append(shape("text", { x: left - 10, y: y(tick) + 4, "text-anchor": "end" }, compact(tick)));
    }
    const room = (covers > 86400 ? 130 : 90) / slot;
    const apart = [1, 2, 4, 8, 12, 16, 24, 32, 48].find((n) => n >= room) ?? 64;
    for (let at = 0; at < length && middle(at) < width - 40; at += apart) svg.append(shape("text", { x: middle(at), y: height - 5, "text-anchor": at ? "middle" : "start" }, axis(first + at * step)));
    const marks = shape("g", { class: kind });
    if (kind === "bars") {
      const bar = Math.min(26, Math.max(2, slot - 2));
      for (let at = 0; at < length; at += 1) {
        let base = floor;
        for (const s of series) {
          if (!s.values[at]) continue;
          const gap = base < floor ? 2 : 0;
          const tall = Math.max(2, floor - y(s.values[at]) - gap);
          marks.append(shape("rect", { "data-mark": s.color, x: middle(at) - bar / 2, y: base - gap - tall, width: bar, height: tall, rx: Math.min(3, bar / 2) }));
          base -= gap + tall;
        }
      }
    } else {
      for (const s of series) {
        const point = (value, at) => `${middle(at).toFixed(1)} ${y(value).toFixed(1)}`;
        const path = `M${s.values.map(point).join("L")}`;
        marks.append(shape("path", { class: "area", "data-mark": s.color, d: `${path}L${middle(length - 1)} ${floor}L${middle(0)} ${floor}Z` }));
        marks.append(shape("path", { class: "line", "data-mark": s.color, d: path }));
      }
    }
    const ruler = shape("line", { class: "ruler", y1: ceiling, y2: floor, visibility: "hidden" });
    const dots = kind === "bars" ? [] : series.map((s) => shape("circle", { class: "dot", "data-mark": s.color, r: 4, visibility: "hidden" }));
    const marked = shape("rect", { class: "marked", y: ceiling, height: floor - ceiling, visibility: "hidden" });
    svg.append(marks, marked, ruler, ...dots);
    const slotAt = (event) => Math.min(length - 1, Math.max(0, Math.floor((event.clientX - svg.getBoundingClientRect().left - left) / slot)));
    let start = null;
    if (zoom) {
      svg.classList.add("zooms");
      svg.addEventListener("pointerdown", (event) => {
        if (event.pointerType === "touch" || event.button) return;
        start = slotAt(event);
        svg.setPointerCapture(event.pointerId);
      });
      svg.addEventListener("pointerup", (event) => {
        const [from, to] = [start, slotAt(event)].sort((a, b) => a - b);
        const moved = start !== null && from !== to;
        start = null;
        marked.setAttribute("visibility", "hidden");
        if (moved) zoom(first + from * step, first + (to + 1) * step);
      });
      svg.addEventListener("pointercancel", () => ((start = null), marked.setAttribute("visibility", "hidden")));
    }
    const leave = () => {
      tip.hidden = true;
      for (const node of [ruler, ...dots]) node.setAttribute("visibility", "hidden");
    };
    svg.addEventListener("pointerleave", leave);
    svg.addEventListener("pointermove", (event) => {
      if (start !== null) {
        const [from, to] = [start, slotAt(event)].sort((a, b) => a - b);
        marked.setAttribute("x", left + from * slot);
        marked.setAttribute("width", (to - from + 1) * slot);
        marked.setAttribute("visibility", "visible");
      }
      const at = Math.floor((event.clientX - svg.getBoundingClientRect().left - left) / slot);
      if (at < 0 || at >= length) return leave();
      ruler.setAttribute("x1", middle(at));
      ruler.setAttribute("x2", middle(at));
      ruler.setAttribute("visibility", "visible");
      dots.forEach((dot, n) => {
        dot.setAttribute("cx", middle(at));
        dot.setAttribute("cy", y(series[n].values[at]));
        dot.setAttribute("visibility", "visible");
      });
      const from = first + at * step;
      tip.replaceChildren(
        el("strong", {}, `${exactly(from)} to ${exactly(from + step)}`),
        ...series.map((s) => el("div", { class: "key", "data-mark": s.color }, s.label, el("b", {}, numbers.format(s.values[at])))),
      );
      tip.hidden = false;
      const place = middle(at) + 14;
      tip.style.left = `${Math.max(0, place + tip.offsetWidth > width ? middle(at) - tip.offsetWidth - 14 : place)}px`;
    });
    frame.replaceChildren(svg, tip);
  };
  let drawn = 0;
  new ResizeObserver(() => {
    const width = frame.clientWidth;
    if (width && width !== drawn) draw((drawn = width));
  }).observe(frame);

  const rows = sums.map((sum, at) => sum && row(exactly(first + at * step), ...series.map((s) => count(s.values[at])))).filter(Boolean).reverse();
  box.append(legend(series, sums.reduce((a, b) => a + b, 0), extra), frame, el("details", {}, el("summary", {}, "Show the numbers"), table(["Time", ...series.map((s) => `#${s.label}`)], rows, name)));
  return box;
}

/** One bar that shows how a total splits up. */
export function split(name, parts, extra) {
  const total = parts.reduce((sum, p) => sum + p.total, 0);
  const bar = el("div", { class: "split", role: "img", "aria-label": `${name}: ${parts.map((p) => `${p.label} ${percent(p.total, total)}`).join(", ")}` });
  for (const part of parts) {
    const piece = el("span", { "data-mark": part.color, title: `${part.label}: ${percent(part.total, total)}` });
    piece.style.flexGrow = part.total;
    bar.append(piece);
  }
  return el("div", {}, legend(parts, total, extra), bar);
}

/**
 * A ring of the parts of a total, thin segments with a gap between them. The
 * total stands in the middle. With nothing to show it is an empty track.
 */
export function ring({ name, label, parts, total }) {
  const [size, stroke, gap] = [220, 10, 3];
  const radius = (size - stroke) / 2;
  const round = 2 * Math.PI * radius;
  const svg = shape("svg", { viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": `${name}: ${total ? parts.filter((p) => p.total).map((p) => `${p.label} ${percent(p.total, total)}`).join(", ") : "no requests"}` });
  svg.append(shape("circle", { class: "track", cx: size / 2, cy: size / 2, r: radius }));
  let start = 0;
  for (const part of parts.filter((p) => p.total > 0)) {
    const length = Math.max(2, (part.total / total) * round - (parts.filter((p) => p.total > 0).length > 1 ? gap : 0));
    svg.append(shape("circle", { class: "seg", "data-mark": part.color, cx: size / 2, cy: size / 2, r: radius, "stroke-dasharray": `${length.toFixed(2)} ${(round - length).toFixed(2)}`, "stroke-dashoffset": (-start).toFixed(2) }));
    start += (part.total / total) * round;
  }
  const centre = el("div", { class: "ring-centre" }, el("strong", { class: "figure" }, total ? compact(total) : "0"), el("span", { class: "label" }, total ? label : "No requests"));
  const legend = el("ul", { class: "ring-legend" }, parts.map((part) => el("li", {}, el("span", { class: "key", "data-mark": part.color }, part.label), el("b", {}, compact(part.total)), el("span", { class: "share" }, percent(part.total, total)))));
  return [el("div", { class: "ring" }, svg, centre), legend];
}

/** The most frequent values with bars. `extra` makes the buttons of a value. */
const opened = new Set();
export function ranked(title, entries, extra, whole = 0) {
  const high = Math.max(1, ...entries.map((e) => e[1]));
  const FIRST = 7;
  const items = entries.map(([value, amount, text, label], at) => {
    const bar = el("span", { class: "bar" });
    bar.style.transform = `scaleX(${(amount / high).toFixed(4)})`;
    const content = [bar, el("span", { class: "rank" }, String(at + 1)), el("span", { class: "value" }, label ?? value, text && el("small", {}, text)), extra?.(value), el("span", { class: "amount" }, compact(amount)), whole ? el("span", { class: "share" }, percent(amount, whole)) : null];
    return el("li", {}, el("div", {}, content));
  });
  const list = el("ol", {});
  const more = el("button", { type: "button", class: "plain show-all" });
  const paint = () => {
    const all = opened.has(title) || items.length <= FIRST + 1;
    list.replaceChildren(...(all ? items : items.slice(0, FIRST)));
    more.hidden = items.length <= FIRST + 1;
    more.textContent = all ? "Show fewer" : `Show all ${items.length}`;
    more.setAttribute("aria-expanded", String(all));
  };
  more.addEventListener("click", () => (opened.has(title) ? opened.delete(title) : opened.add(title), paint()));
  paint();
  return el("div", { class: "ranked" }, el("h3", {}, title), items.length ? [list, more] : el("p", { class: "soft" }, "Not recorded in this period"));
}
