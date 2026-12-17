// Charts as plain SVG. Each has a table with the same numbers.
import { el } from "/app.js";
import { calm, compact, count, numbers, percent, row, shape, table } from "/parts.js";

const minute = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });

function steps(top) {
  const raw = Math.max(top, 4) / 4;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].find((n) => n * power >= raw) * power);
  return [0, 1, 2, 3, 4].map((n) => n * step).filter((value, at, all) => at === 0 || all[at - 1] < top);
}

// Numbers count up the first time, and from the old to the new value later.
const shown = new Map();
function counter(id, value, format) {
  const node = el("strong", { class: "figure" }, format(value));
  const from = shown.get(id) ?? 0;
  shown.set(id, value);
  if (calm() || from === value || document.hidden) return node;
  const start = performance.now();
  const tick = (now) => {
    const part = Math.min(1, (now - start) / 600);
    node.textContent = format(part === 1 ? value : Math.round(from + (value - from) * (1 - (1 - part) ** 3)));
    if (part < 1 && node.isConnected) requestAnimationFrame(tick);
    else node.textContent = format(value);
  };
  requestAnimationFrame(tick);
  return node;
}

/** One number with its course over time. */
export function tile({ id, label, value, format = compact, note, values, color = "allow" }) {
  return el(
    "div",
    { class: `tile ${color}` },
    el("span", { class: "label" }, label),
    el("span", { class: "reading" }, typeof value === "number" ? counter(id, value, format) : el("strong", { class: "figure" }, value), note && el("span", { class: "soft" }, note)),
    values ? spark(values) : null,
  );
}

export function spark(values) {
  const [width, height, high] = [200, 44, Math.max(1, ...values)];
  const at = (value, index) => `${((index / Math.max(1, values.length - 1)) * width).toFixed(1)} ${(height - 2 - (value / high) * (height - 6)).toFixed(1)}`;
  const path = `M${values.map(at).join("L")}`;
  return shape("svg", { class: "spark", viewBox: `0 0 ${width} ${height}`, preserveAspectRatio: "none", "aria-hidden": "true" }, shape("path", { class: "area", d: `${path}L${width} ${height}L0 ${height}Z` }), shape("path", { class: "line", d: path }));
}

const legend = (series, total) =>
  el("div", { class: "legend" }, el("span", {}, "Total ", el("b", {}, compact(total))), series.map((s) => el("span", { class: `key ${s.color}` }, `${s.label} `, el("b", {}, compact(s.total)))));

/**
 * `series` is a list of { label, color, values }, one value per step of time.
 * `kind` is "lines" or "bars". Bars are stacked in the order of the list.
 */
export function chart({ name, first, step, series: all, kind }) {
  const series = all.map((s) => ({ ...s, total: s.values.reduce((sum, v) => sum + v, 0) })).filter((s) => s.total || all.length === 1);
  const length = all[0].values.length;
  const sums = Array.from({ length }, (_, at) => series.reduce((sum, s) => sum + s.values[at], 0));
  const high = kind === "bars" ? Math.max(0, ...sums) : Math.max(0, ...series.flatMap((s) => s.values));
  const box = el("div", { class: "chart" });
  const tip = el("div", { class: "tip", hidden: true });
  const frame = el("div", { class: "frame" });

  const draw = (width) => {
    const height = width < 520 ? 220 : 280;
    const ticks = steps(Math.max(high, 1));
    const top = ticks.at(-1);
    const left = 16 + compact(top).length * 7;
    const [floor, ceiling] = [height - 26, 10];
    const y = (value) => floor - (value / top) * (floor - ceiling);
    const slot = (width - left) / length;
    const middle = (at) => left + (at + 0.5) * slot;
    const svg = shape("svg", { viewBox: `0 0 ${width} ${height}`, height, role: "img", "aria-label": `${name}: ${series.map((s) => `${s.label} ${numbers.format(s.total)}`).join(", ")}. The table below has every value.` });
    for (const tick of ticks) {
      svg.append(shape("line", { class: tick ? "grid" : "grid base", x1: left, x2: width, y1: y(tick), y2: y(tick) }));
      svg.append(shape("text", { x: left - 10, y: y(tick) + 4, "text-anchor": "end" }, compact(tick)));
    }
    const apart = (length > 60 ? 16 : 10) * (width < 520 ? 2 : 1);
    for (let at = 0; at < length; at += apart) svg.append(shape("text", { x: middle(at), y: height - 5, "text-anchor": at ? "middle" : "start" }, minute.format((first + at * step) * 1000)));
    const marks = shape("g", { class: kind });
    if (kind === "bars") {
      const bar = Math.min(26, Math.max(2, slot - 2));
      for (let at = 0; at < length; at += 1) {
        let base = floor;
        for (const s of series) {
          if (!s.values[at]) continue;
          const gap = base < floor ? 2 : 0;
          const tall = Math.max(2, floor - y(s.values[at]) - gap);
          marks.append(shape("rect", { class: s.color, x: middle(at) - bar / 2, y: base - gap - tall, width: bar, height: tall, rx: Math.min(3, bar / 2) }));
          base -= gap + tall;
        }
      }
    } else {
      for (const s of series) {
        const point = (value, at) => `${middle(at).toFixed(1)} ${y(value).toFixed(1)}`;
        const path = `M${s.values.map(point).join("L")}`;
        marks.append(shape("path", { class: `area ${s.color}`, d: `${path}L${middle(length - 1)} ${floor}L${middle(0)} ${floor}Z` }));
        marks.append(shape("path", { class: `line ${s.color}`, d: path }));
      }
    }
    const ruler = shape("line", { class: "ruler", y1: ceiling, y2: floor, visibility: "hidden" });
    const dots = kind === "bars" ? [] : series.map((s) => shape("circle", { class: `dot ${s.color}`, r: 4, visibility: "hidden" }));
    svg.append(marks, ruler, ...dots);
    const leave = () => {
      tip.hidden = true;
      for (const node of [ruler, ...dots]) node.setAttribute("visibility", "hidden");
    };
    svg.addEventListener("pointerleave", leave);
    svg.addEventListener("pointermove", (event) => {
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
        el("strong", {}, `${minute.format(from * 1000)} to ${minute.format((from + step) * 1000)}`),
        ...series.map((s) => el("div", { class: `key ${s.color}` }, s.label, el("b", {}, numbers.format(s.values[at])))),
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

  const rows = sums.map((sum, at) => sum && row(minute.format((first + at * step) * 1000), ...series.map((s) => count(s.values[at])))).filter(Boolean).reverse();
  box.append(legend(series, sums.reduce((a, b) => a + b, 0)), frame, el("details", {}, el("summary", {}, "Show the numbers"), table(["Time", ...series.map((s) => `#${s.label}`)], rows, name)));
  return box;
}

/** One bar that shows how a total splits up. */
export function split(name, parts) {
  const total = parts.reduce((sum, p) => sum + p.total, 0);
  const bar = el("div", { class: "split", role: "img", "aria-label": `${name}: ${parts.map((p) => `${p.label} ${percent(p.total, total)}`).join(", ")}` });
  for (const part of parts) {
    const piece = el("span", { class: part.color, title: `${part.label}: ${percent(part.total, total)}` });
    piece.style.flexGrow = part.total;
    bar.append(piece);
  }
  return el("div", {}, legend(parts, total), bar);
}

/** The most frequent values with bars. `open` gets the value that was chosen. */
export function ranked(title, entries, open) {
  const high = Math.max(1, ...entries.map((e) => e[1]));
  const items = entries.map(([value, amount, text], at) => {
    const bar = el("span", { class: "bar" });
    bar.style.width = `${(amount / high) * 100}%`;
    const content = [bar, el("span", { class: "rank" }, String(at + 1)), el("span", { class: "value" }, value, text && el("small", {}, text)), el("span", { class: "amount" }, compact(amount))];
    return el("li", {}, open ? el("button", { type: "button", onclick: () => open(value) }, content) : el("div", {}, content));
  });
  return el("div", { class: "ranked" }, el("h3", {}, title), items.length ? el("ol", {}, items) : el("p", { class: "soft" }, "Not recorded in this period"));
}
