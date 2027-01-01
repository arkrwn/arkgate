// The picture of the live map: one canvas, drawn with the 2D context by the
// code below. Land is a dot for each cell of a grid (mapdata.js). A globe
// (orthographic) and a flat map (Equal Earth, the public formula of Savric,
// Patterson and Jenny, 2018) share the same points and arcs. The frame loop
// runs only while something moves: a head on its way, a ring, a turn of the
// globe, inertia. When nothing moves nothing is drawn again.
import { el } from "/app.js";
import { calm } from "/parts.js";
import { COLS, LAND, PLACES, ROWS, STEP } from "/mapdata.js";

const RAD = Math.PI / 180;
const MAX_ARCS = 80;
const SAMPLES = 32;
const FLIGHT_MS = 1150;
const RING_MS = 800;
const FADE_MS = 900;
const GLINT_MS = 1000;
const PING_MS = 480;
const REVEAL_MS = 520;
const TAIL = 12;
const PIECES = 6;
const SPIN = 7e-5;
const COLORS = ["ink", "soft", "line", "accent", "allow", "block", "respond", "divert", "shadow", "surface"];
// The first look of a page load sweeps the land in, once.
let revealed = false;
// Light comes from the upper left of the screen, so the shading never moves.
const LIGHT = (() => {
  const v = [-0.42, 0.52, 0.74];
  const n = Math.hypot(...v);
  return v.map((x) => x / n);
})();
const lift = (omega) => 0.015 + 0.15 * (omega / Math.PI) ** 0.9;

// Equal Earth, x and y for a latitude and a longitude in radians.
const A1 = 1.340264;
const A2 = -0.081106;
const A3 = 0.000893;
const A4 = 0.003796;
const SQ3 = Math.sqrt(3);
function equal(lat, lon, out) {
  const theta = Math.asin((SQ3 / 2) * Math.sin(lat));
  const t2 = theta * theta;
  const t6 = t2 * t2 * t2;
  out[0] = (2 * SQ3 * lon * Math.cos(theta)) / (3 * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2)));
  out[1] = theta * (A1 + A2 * t2 + t6 * (A3 + A4 * t2));
}

// The land: unit vectors and Equal Earth points of the cells on land. The
// southern cap is left out of the flat map.
const FLAT_SOUTH = -58 * RAD;
const FLAT_NORTH = 84 * RAD;
const land = (() => {
  const bytes = Uint8Array.from(atob(LAND), (c) => c.charCodeAt(0));
  const xyz = [];
  const flat = [];
  const two = [0, 0];
  for (let r = 0; r < ROWS; r += 1) {
    const lat = (90 - (r + 0.5) * STEP) * RAD;
    for (let c = 0; c < COLS; c += 1) {
      const at = r * COLS + c;
      if (!((bytes[at >> 3] >> (at & 7)) & 1)) continue;
      const lon = (-180 + (c + 0.5) * STEP) * RAD;
      xyz.push(Math.cos(lat) * Math.sin(lon), Math.sin(lat), Math.cos(lat) * Math.cos(lon));
      equal(lat, lon, two);
      flat.push(two[0], two[1], lat >= FLAT_SOUTH && lat <= FLAT_NORTH ? 1 : 0);
    }
  }
  return { xyz: new Float32Array(xyz), flat: new Float32Array(flat), count: xyz.length / 3 };
})();
const bounds = (() => {
  const two = [0, 0];
  equal(0, Math.PI, two);
  const width = two[0] * 2;
  equal(FLAT_NORTH, 0, two);
  const top = two[1];
  equal(FLAT_SOUTH, 0, two);
  return { width, top, bottom: two[1], middle: (top + two[1]) / 2, height: top - two[1] };
})();

export const PLACE = new Map(PLACES.map(([code, name, lat, lon]) => [code, { code, name, lat: lat * RAD, lon: lon * RAD }]));
const unit = (lat, lon) => [Math.cos(lat) * Math.sin(lon), Math.sin(lat), Math.cos(lat) * Math.cos(lon)];
const clamp = (v, low, high) => Math.min(high, Math.max(low, v));
const ease = (t) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);
const out = (t) => 1 - (1 - t) ** 3;
const width = (count) => Math.min(5.5, 0.9 + 1.25 * Math.log2(1 + count));
const rgb = (() => {
  const probe = document.createElement("canvas");
  probe.width = probe.height = 1;
  const c = probe.getContext("2d", { willReadFrequently: true });
  return (colour) => {
    c.clearRect(0, 0, 1, 1);
    c.fillStyle = "#888";
    c.fillStyle = colour;
    c.fillRect(0, 0, 1, 1);
    const [r, g, b] = c.getImageData(0, 0, 1, 1).data;
    return [r, g, b];
  };
})();
const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;

export function createStage(host, hooks) {
  const canvas = el("canvas", { class: "lm-canvas", tabindex: 0, role: "img" });
  host.append(canvas);
  const ctx = canvas.getContext("2d", { alpha: true });
  const cache = document.createElement("canvas");
  const cctx = cache.getContext("2d");
  const stats = { frames: 0, arcs: 0, merged: 0, turning: false, cost: 0 };
  canvas.stats = stats;

  let w = 0;
  let h = 0;
  let dpr = 1;
  let projection = "globe";
  const globe = { yaw: 12 * RAD, pitch: 16 * RAD, zoom: 1 };
  const flat = { k: 1, x: 0, y: 0 };
  let colors = {};
  let countries = new Map();
  let biggest = 1;
  let places = [];
  let selected = null;
  let hover = null;
  let raf = 0;
  let last = 0;
  let key = "";
  let gone = false;
  let attached = false;
  let oriented = false;
  let lastData = "";
  const flights = [];
  const rings = [];
  const pings = [];
  const glints = [];
  const anim = new Map();
  const reveal = { p: 1 };
  const spin = { on: false, until: 0, v: 0 };
  const area = { l: 0, t: 0, r: 0, b: 0 };
  let inside = false;
  let sprite = null;
  let spriteKey = "";
  let rgbs = {};
  let mapY = 0;
  const tweens = [];
  const speed = { yaw: 0, pitch: 0 };
  const dots = new Map();

  // Where the globe or the map is on the stage. Set by `layout`.
  let cx = 0;
  let cy = 0;
  let radius = 1;
  let scale = 1;
  let cyaw = 1;
  let syaw = 0;
  let cpit = 1;
  let spit = 0;
  const point = { x: 0, y: 0, z: 1 };
  const two = [0, 0];

  function readColors() {
    const style = getComputedStyle(host);
    colors = Object.fromEntries(COLORS.map((name) => [name, style.getPropertyValue(`--${name}`).trim() || "#888"]));
    rgbs = { accent: rgb(colors.accent), ink: rgb(colors.ink), surface: rgb(colors.surface) };
    spriteKey = "";
    key = "";
  }

  function layout() {
    const aw = Math.max(1, w - area.l - area.r);
    const ah = Math.max(1, h - area.t - area.b);
    cx = area.l + aw / 2;
    cy = area.t + ah / 2;
    // The globe leaves room for the highest arc, 0.165 of its radius.
    radius = (Math.min(aw, ah) / 2) * 0.82 * globe.zoom;
    scale = Math.min((aw - 36) / bounds.width, (ah - 36) / bounds.height) * flat.k;
    // North is the emptier half of the flat map, so the land sits a little low and the arcs have room.
    mapY = cy + ah * 0.03;
    cyaw = Math.cos(globe.yaw);
    syaw = Math.sin(globe.yaw);
    cpit = Math.cos(globe.pitch);
    spit = Math.sin(globe.pitch);
  }

  /** Puts a unit vector on the globe: screen x and y, and z toward the viewer. */
  function onGlobe(x, y, z, lift = 1) {
    const x1 = x * cyaw - z * syaw;
    const z1 = x * syaw + z * cyaw;
    const y2 = y * cpit - z1 * spit;
    const z2 = y * spit + z1 * cpit;
    point.x = cx + radius * lift * x1;
    point.y = cy - radius * lift * y2;
    point.z = z2;
    return point;
  }
  /** Puts a latitude and a longitude on the flat map. */
  function onMap(lat, lon) {
    equal(lat, lon, two);
    point.x = cx + flat.x + two[0] * scale;
    point.y = mapY + flat.y - (two[1] - bounds.middle) * scale;
    point.z = 1;
    return point;
  }
  function placeOf(code) {
    const one = PLACE.get(code);
    if (!one) return null;
    const p = projection === "globe" ? onGlobe(...unit(one.lat, one.lon)) : onMap(one.lat, one.lon);
    return { x: p.x, y: p.y, seen: p.z > 0.02 };
  }
  /** Where arcs end: the place of a proxy, or a hub at the edge of the map. */
  function target(proxy) {
    const found = proxy && places.find((p) => p.name === proxy);
    if (found) {
      const lat = found.latitude * RAD;
      const lon = found.longitude * RAD;
      const p = projection === "globe" ? onGlobe(...unit(lat, lon)) : onMap(lat, lon);
      return { x: p.x, y: p.y, seen: p.z > 0.02, lat, lon, label: found.label };
    }
    return { x: w - area.r - 64, y: h - area.b - 52, seen: true, hub: true, label: "Protected sites" };
  }

  // The arcs.
  function arc(code, proxy) {
    const from = PLACE.get(code);
    if (!from) return null;
    const found = proxy && places.find((p) => p.name === proxy);
    const a = unit(from.lat, from.lon);
    if (!found) return { code, proxy: null, a, from };
    const b = unit(found.latitude * RAD, found.longitude * RAD);
    const dot = clamp(a[0] * b[0] + a[1] * b[1] + a[2] * b[2], -1, 1);
    const omega = Math.acos(dot);
    const sine = Math.sin(omega) || 1;
    const points = new Float32Array((SAMPLES + 1) * 3);
    for (let i = 0; i <= SAMPLES; i += 1) {
      const t = i / SAMPLES;
      const s0 = omega < 1e-4 ? 1 - t : Math.sin((1 - t) * omega) / sine;
      const s1 = omega < 1e-4 ? t : Math.sin(t * omega) / sine;
      points[i * 3] = a[0] * s0 + b[0] * s1;
      points[i * 3 + 1] = a[1] * s0 + b[1] * s1;
      points[i * 3 + 2] = a[2] * s0 + b[2] * s1;
    }
    return { code, proxy, a, from, points, omega, to: found };
  }

  const line = [];
  const pool = [];
  const slot = (i) => (pool[i] ??= { x: 0, y: 0, v: true, k: 0 });
  const mark = (i, x, y, v, k) => {
    const p = slot(i);
    p.x = x;
    p.y = y;
    p.v = v;
    p.k = k;
    line.push(p);
    if (k) line.back = true;
  };
  /** The points of an arc on the screen: x, y, whether it is drawn, and whether it is behind the globe. */
  function trace(item) {
    line.length = 0;
    line.back = false;
    const end = target(item.proxy);
    if (!item.points) {
      // A hub: a curve on the screen, from the country to the corner, kept on the canvas.
      const start = placeOf(item.code);
      if (!start?.seen) return line;
      const mx = (start.x + end.x) / 2;
      const my = clamp((start.y + end.y) / 2 - Math.hypot(end.x - start.x, end.y - start.y) * 0.28, 14, h - 14);
      for (let i = 0; i <= SAMPLES; i += 1) {
        const t = i / SAMPLES;
        const u = 1 - t;
        mark(i, u * u * start.x + 2 * u * t * mx + t * t * end.x, u * u * start.y + 2 * u * t * my + t * t * end.y, true, 0);
      }
      return line;
    }
    if (projection === "globe") {
      const high = lift(item.omega);
      for (let i = 0; i <= SAMPLES; i += 1) {
        const t = i / SAMPLES;
        const p = onGlobe(item.points[i * 3], item.points[i * 3 + 1], item.points[i * 3 + 2], 1 + high * Math.sin(Math.PI * t));
        const front = p.z >= 0;
        // Behind the globe it shows only where it rises above the edge.
        mark(i, p.x, p.y, front || (p.x - cx) ** 2 + (p.y - cy) ** 2 > radius * radius, front ? 0 : 1);
      }
      return line;
    }
    // The flat map: the direct way across, bent upward, and never out of the canvas.
    const a = onMap(item.from.lat, item.from.lon);
    const [ax, ay] = [a.x, a.y];
    const b = onMap(item.to.latitude * RAD, item.to.longitude * RAD);
    const [bx, by] = [b.x, b.y];
    const room = Math.max(0, Math.min(ay, by) - 12);
    const peak = Math.min(Math.hypot(bx - ax, by - ay) * 0.3, h * 0.3, room);
    for (let i = 0; i <= SAMPLES; i += 1) {
      const t = i / SAMPLES;
      mark(i, ax + (bx - ax) * t, ay + (by - ay) * t - Math.sin(Math.PI * t) * peak, true, 0);
    }
    return line;
  }

  function strokeLine(path, from, to, back = 0) {
    let open = false;
    ctx.beginPath();
    const a = Math.max(0, Math.floor(from));
    const b = Math.min(path.length - 1, Math.ceil(to));
    for (let i = a; i <= b; i += 1) {
      const p = path[i];
      if (!p.v || p.k !== back) {
        open = false;
        continue;
      }
      if (open) ctx.lineTo(p.x, p.y);
      else {
        ctx.moveTo(p.x, p.y);
        open = true;
      }
    }
    ctx.stroke();
  }
  /** A piece of an arc: the part in front at full strength, the part behind the globe fainter. */
  function piece(path, from, to, alpha) {
    ctx.globalAlpha = alpha;
    strokeLine(path, from, to, 0);
    if (path.back) {
      ctx.globalAlpha = alpha * 0.4;
      strokeLine(path, from, to, 1);
    }
  }
  const at = (path, index) => {
    const i = clamp(index, 0, path.length - 1);
    const lowI = Math.floor(i);
    const highI = Math.min(path.length - 1, lowI + 1);
    const f = i - lowI;
    const [p, q] = [path[lowI], path[highI]];
    return { x: p.x + (q.x - p.x) * f, y: p.y + (q.y - p.y) * f, v: p.v && q.v, k: f < 0.5 ? p.k : q.k };
  };

  /** Draws a flight, or the still arc of a chosen country when `still` is set. */
  function drawArc(item, now, still) {
    const path = trace(item);
    if (path.length < 2) return;
    const colour = colors[item.decision] ?? colors.soft;
    ctx.strokeStyle = colour;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    const quiet = item.decision === "allow";
    const weight = width(item.count) * (quiet ? 0.6 : 1);
    if (still) {
      ctx.lineWidth = Math.max(1.4, weight * 0.7);
      piece(path, 0, SAMPLES, 0.55);
      ctx.globalAlpha = 1;
      return;
    }
    const age = now - item.t0;
    if (age < 0) return;
    const progress = item.calm ? 1 : clamp(age / item.dur, 0, 1);
    const landed = age - item.dur;
    const fade = landed > 0 ? 1 - clamp(landed / FADE_MS, 0, 1) : 1;
    const dim = quiet ? 0.5 : 1;
    // The whole track, faint, then a tail that thins and fades behind the head.
    ctx.lineWidth = Math.max(0.7, weight * 0.4);
    piece(path, 0, SAMPLES, (quiet ? 0.07 : 0.14) * fade);
    if (item.calm) {
      ctx.lineWidth = weight;
      piece(path, 0, SAMPLES, 0.8 * fade * dim);
    } else {
      const head = ease(progress) * SAMPLES;
      for (let part = 0; part < PIECES; part += 1) {
        const f = (part + 1) / PIECES;
        ctx.lineWidth = Math.max(0.6, weight * (0.3 + 0.7 * f));
        piece(path, head - TAIL * (1 - part / PIECES), head - TAIL * (1 - f), (0.1 + 0.8 * f) * fade * dim);
      }
      const tip = at(path, head);
      if (tip.v && fade > 0) {
        ctx.fillStyle = colour;
        ctx.globalAlpha = (tip.k ? 0.4 : 1) * fade * dim * 0.22;
        ctx.beginPath();
        ctx.arc(tip.x, tip.y, weight * 2.6 + 3, 0, 6.2832);
        ctx.fill();
        ctx.globalAlpha = (tip.k ? 0.4 : 1) * fade * dim;
        ctx.beginPath();
        ctx.arc(tip.x, tip.y, weight * 0.8 + 1.4, 0, 6.2832);
        ctx.fill();
      }
    }
    ctx.globalAlpha = 1;
  }

  // The land.
  const buckets = Array.from({ length: 9 }, () => []);
  const ALPHA = [0.2, 0.3, 0.42, 0.34, 0.5, 0.66, 0.5, 0.7, 0.86];
  const dotSize = () => (projection === "globe" ? Math.max(0.65, radius * STEP * RAD * 0.3) : Math.max(0.8, scale * 0.8616 * STEP * RAD * 0.34));

  /** The body of the globe and its rim of light. It never changes with the turn, so it is made once. */
  function makeSprite() {
    const half = Math.ceil(radius * 1.2);
    const size = half * 2;
    const k = `${Math.round(radius)}|${dpr}|${colors.accent}|${colors.surface}|${colors.ink}`;
    if (sprite && k === spriteKey) return;
    spriteKey = k;
    sprite ??= document.createElement("canvas");
    sprite.width = sprite.height = Math.ceil(size * dpr);
    sprite.half = half;
    const c = sprite.getContext("2d");
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    c.clearRect(0, 0, size, size);
    const [mx, my] = [half, half];
    const dark = (rgbs.surface[0] + rgbs.surface[1] + rgbs.surface[2]) / 3 < 128;
    // A body that is lighter toward the light and darker toward the edge.
    const body = c.createRadialGradient(mx + LIGHT[0] * radius * 0.55, my - LIGHT[1] * radius * 0.55, radius * 0.05, mx, my, radius);
    if (dark) {
      body.addColorStop(0, rgba(rgbs.ink, 0.16));
      body.addColorStop(0.6, rgba(rgbs.ink, 0.06));
      body.addColorStop(1, rgba(rgbs.ink, 0.02));
    } else {
      body.addColorStop(0, rgba(rgbs.surface, 0.9));
      body.addColorStop(0.6, rgba(rgbs.ink, 0.04));
      body.addColorStop(1, rgba(rgbs.ink, 0.1));
    }
    c.fillStyle = body;
    c.beginPath();
    c.arc(mx, my, radius, 0, 6.2832);
    c.fill();
    // The atmosphere: a soft ring of the accent, stronger on the lit side.
    const glow = c.createRadialGradient(mx, my, radius * 0.94, mx, my, radius * 1.13);
    glow.addColorStop(0, rgba(rgbs.accent, 0));
    glow.addColorStop(0.3, rgba(rgbs.accent, dark ? 0.11 : 0.09));
    glow.addColorStop(1, rgba(rgbs.accent, 0));
    c.fillStyle = glow;
    c.beginPath();
    c.arc(mx, my, radius * 1.13, 0, 6.2832);
    c.fill();
    const edge = c.createLinearGradient(mx - radius * 0.7, my - radius * 0.7, mx + radius * 0.7, my + radius * 0.7);
    edge.addColorStop(0, rgba(rgbs.accent, 0.7));
    edge.addColorStop(0.5, rgba(rgbs.accent, 0.16));
    edge.addColorStop(1, rgba(rgbs.accent, 0.04));
    c.strokeStyle = edge;
    c.lineWidth = 1.3;
    c.beginPath();
    c.arc(mx, my, radius, 0, 6.2832);
    c.stroke();
  }

  function graticuleGlobe(c) {
    c.strokeStyle = colors.line;
    c.lineWidth = 0.7;
    c.globalAlpha = 0.55;
    c.beginPath();
    const trace = (lat, lon, first) => {
      const [x, y, z] = unit(lat * RAD, lon * RAD);
      const p = onGlobe(x, y, z);
      if (p.z <= 0) return false;
      if (first) c.moveTo(p.x, p.y);
      else c.lineTo(p.x, p.y);
      return true;
    };
    for (let lat = -60; lat <= 60; lat += 30) {
      let open = false;
      for (let lon = -180; lon <= 180; lon += 6) open = trace(lat, lon, !open);
    }
    for (let lon = -150; lon <= 180; lon += 30) {
      let open = false;
      for (let lat = -84; lat <= 84; lat += 6) open = trace(lat, lon, !open);
    }
    c.stroke();
    c.globalAlpha = 1;
  }
  function graticuleFlat(c) {
    c.strokeStyle = colors.line;
    c.lineWidth = 0.7;
    c.globalAlpha = 0.5;
    c.beginPath();
    for (let lat = -30; lat <= 60; lat += 30) {
      for (let lon = -180; lon <= 180; lon += 6) {
        const p = onMap(lat * RAD, lon * RAD);
        if (lon === -180) c.moveTo(p.x, p.y);
        else c.lineTo(p.x, p.y);
      }
    }
    for (let lon = -150; lon <= 150; lon += 30) {
      for (let lat = -58; lat <= 84; lat += 6) {
        const p = onMap(lat * RAD, lon * RAD);
        if (lat === -58) c.moveTo(p.x, p.y);
        else c.lineTo(p.x, p.y);
      }
    }
    c.stroke();
    c.globalAlpha = 1;
  }

  function drawLand(c) {
    const sweep = reveal.p < 1 ? -1.1 + 2.2 * reveal.p : 2;
    if (projection === "globe") {
      makeSprite();
      c.drawImage(sprite, cx - sprite.half, cy - sprite.half, sprite.half * 2, sprite.half * 2);
      graticuleGlobe(c);
      const base = dotSize();
      for (const list of buckets) list.length = 0;
      const { xyz } = land;
      for (let i = 0; i < land.count; i += 1) {
        const x = xyz[i * 3];
        const y = xyz[i * 3 + 1];
        const z = xyz[i * 3 + 2];
        const x1 = x * cyaw - z * syaw;
        const z1 = x * syaw + z * cyaw;
        const z2 = y * spit + z1 * cpit;
        if (z2 <= 0.04) continue;
        const y2 = y * cpit - z1 * spit;
        if (x1 > sweep) continue;
        const lit = x1 * LIGHT[0] + y2 * LIGHT[1] + z2 * LIGHT[2];
        const depth = z2 > 0.55 ? 2 : z2 > 0.25 ? 1 : 0;
        buckets[depth * 3 + (lit > 0.55 ? 2 : lit > 0.1 ? 1 : 0)].push(cx + radius * x1, cy - radius * y2, z2);
      }
      c.fillStyle = colors.soft;
      buckets.forEach((list, level) => {
        if (!list.length) return;
        c.globalAlpha = ALPHA[level];
        c.beginPath();
        for (let i = 0; i < list.length; i += 3) {
          const r = base * (0.55 + 0.45 * list[i + 2]);
          c.moveTo(list[i] + r, list[i + 1]);
          c.arc(list[i], list[i + 1], r, 0, 6.2832);
        }
        c.fill();
      });
      c.globalAlpha = 1;
      return;
    }
    graticuleFlat(c);
    const r = dotSize();
    c.fillStyle = colors.soft;
    c.globalAlpha = 0.72;
    c.beginPath();
    const { flat: points } = land;
    const half = (bounds.width * scale) / 2;
    for (let i = 0; i < land.count; i += 1) {
      if (!points[i * 3 + 2]) continue;
      const x = cx + flat.x + points[i * 3] * scale;
      const y = mapY + flat.y - (points[i * 3 + 1] - bounds.middle) * scale;
      if (x < -4 || x > w + 4 || y < -4 || y > h + 4) continue;
      if (sweep < 2 && (x - cx) / half > sweep) continue;
      c.moveTo(x + r, y);
      c.arc(x, y, r, 0, 6.2832);
    }
    c.fill();
    c.globalAlpha = 1;
  }

  function stateKey() {
    return [projection, w, h, dpr, area.l, area.t, area.r, area.b, Math.round(reveal.p * 28), globe.yaw.toFixed(4), globe.pitch.toFixed(4), globe.zoom.toFixed(3), flat.k.toFixed(3), flat.x.toFixed(1), flat.y.toFixed(1)].join("|");
  }

  // The cells of land around a place, for the glint of a stopped request.
  const nearby = new Map();
  function around(code) {
    if (nearby.has(code)) return nearby.get(code);
    const one = PLACE.get(code);
    const found = { idx: [], wt: [] };
    if (one) {
      const [x, y, z] = unit(one.lat, one.lon);
      const reach = Math.cos(4.6 * STEP * RAD);
      const { xyz } = land;
      for (let i = 0; i < land.count; i += 1) {
        const d = xyz[i * 3] * x + xyz[i * 3 + 1] * y + xyz[i * 3 + 2] * z;
        if (d > reach) {
          found.idx.push(i);
          found.wt.push((d - reach) / (1 - reach));
        }
      }
    }
    nearby.set(code, found);
    return found;
  }
  function glint(code, decision, now) {
    const old = glints.find((g) => g.code === code);
    if (old) {
      old.t0 = now;
      old.decision = decision;
      return;
    }
    if (glints.length < 24) glints.push({ code, decision, t0: now });
  }
  function drawGlints(now) {
    const base = dotSize();
    for (const g of glints) {
      const age = (now - g.t0) / GLINT_MS;
      if (age < 0 || age > 1) continue;
      const { idx, wt } = around(g.code);
      ctx.globalAlpha = 0.8 * (1 - age) ** 1.6;
      ctx.fillStyle = colors[g.decision] ?? colors.block;
      ctx.beginPath();
      for (let k = 0; k < idx.length; k += 1) {
        const i = idx[k];
        let x;
        let y;
        let depth = 1;
        if (projection === "globe") {
          const px = land.xyz[i * 3];
          const py = land.xyz[i * 3 + 1];
          const pz = land.xyz[i * 3 + 2];
          const x1 = px * cyaw - pz * syaw;
          const z1 = px * syaw + pz * cyaw;
          depth = py * spit + z1 * cpit;
          if (depth <= 0.04) continue;
          x = cx + radius * x1;
          y = cy - radius * (py * cpit - z1 * spit);
        } else {
          if (!land.flat[i * 3 + 2]) continue;
          x = cx + flat.x + land.flat[i * 3] * scale;
          y = mapY + flat.y - (land.flat[i * 3 + 1] - bounds.middle) * scale;
        }
        const r = base * (0.75 + 0.6 * wt[k]) * (0.5 + 0.5 * depth);
        ctx.moveTo(x + r, y);
        ctx.arc(x, y, r, 0, 6.2832);
      }
      ctx.fill();
    }
    ctx.globalAlpha = 1;
  }

  // The sources: a ring as large as the requests, a disc inside as large as what was stopped.
  function drawSources() {
    dots.clear();
    const labelled = [];
    for (const [code, one] of countries) {
      const a = anim.get(code);
      if (!a || a.o < 0.3) continue;
      const p = placeOf(code);
      if (!p?.seen) continue;
      const outer = a.o;
      const inner = a.i;
      dots.set(code, { x: p.x, y: p.y, r: outer });
      const on = code === selected;
      const near = code === hover;
      ctx.globalAlpha = 0.2;
      ctx.fillStyle = colors.allow;
      ctx.beginPath();
      ctx.arc(p.x, p.y, outer, 0, 6.2832);
      ctx.fill();
      ctx.globalAlpha = on || near ? 1 : 0.75;
      ctx.strokeStyle = on || near ? colors.ink : colors.allow;
      ctx.lineWidth = on ? 2.2 : near ? 1.8 : 1.2;
      ctx.stroke();
      if (inner > 0.4) {
        ctx.globalAlpha = 0.9;
        ctx.fillStyle = colors.block;
        ctx.beginPath();
        ctx.arc(p.x, p.y, Math.max(1.6, inner), 0, 6.2832);
        ctx.fill();
      }
      if (one.listed > 0) {
        // Requests from an address on an address list: a broken ring around the source.
        ctx.globalAlpha = 0.95;
        ctx.strokeStyle = colors.ink;
        ctx.lineWidth = 1.4;
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.arc(p.x, p.y, outer + 3.5, 0, 6.2832);
        ctx.stroke();
        ctx.setLineDash([]);
      }
      if (on || near) labelled.push([code, p, outer]);
    }
    ctx.globalAlpha = 1;
    ctx.font = "500 12px system-ui, -apple-system, sans-serif";
    ctx.textBaseline = "middle";
    for (const [code, p, outer] of labelled) {
      const text = PLACE.get(code)?.name ?? code;
      const right = p.x + outer + 8 + ctx.measureText(text).width < w - 8;
      ctx.textAlign = right ? "left" : "right";
      ctx.lineWidth = 3;
      ctx.strokeStyle = colors.surface;
      ctx.strokeText(text, p.x + (right ? outer + 7 : -outer - 7), p.y);
      ctx.fillStyle = colors.ink;
      ctx.fillText(text, p.x + (right ? outer + 7 : -outer - 7), p.y);
    }
  }

  function drawTargets() {
    const seen = new Set();
    const list = places.length ? places.map((p) => p.name) : [null];
    ctx.font = "500 12px system-ui, -apple-system, sans-serif";
    ctx.textBaseline = "middle";
    for (const name of list) {
      const t = target(name);
      if (!t.seen || seen.has(t.label)) continue;
      seen.add(t.label);
      ctx.save();
      ctx.translate(t.x, t.y);
      ctx.rotate(Math.PI / 4);
      ctx.fillStyle = colors.ink;
      ctx.fillRect(-4.5, -4.5, 9, 9);
      ctx.strokeStyle = colors.ink;
      ctx.lineWidth = 1.2;
      ctx.globalAlpha = 0.5;
      ctx.strokeRect(-9, -9, 18, 18);
      ctx.restore();
      ctx.globalAlpha = 1;
      const near = t.x > w - 130;
      ctx.textAlign = near ? "right" : "left";
      ctx.lineWidth = 3;
      ctx.strokeStyle = colors.surface;
      ctx.strokeText(t.label, t.x + (near ? -16 : 16), t.y);
      ctx.fillStyle = colors.ink;
      ctx.fillText(t.label, t.x + (near ? -16 : 16), t.y);
    }
  }

  function draw(now) {
    layout();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const next = stateKey();
    if (next !== key) {
      cctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cctx.clearRect(0, 0, w, h);
      drawLand(cctx);
      key = next;
    }
    ctx.drawImage(cache, 0, 0, w, h);
    drawGlints(now);
    drawSources();
    if (selected) for (const item of stillArcs) drawArc(item, now, true);
    for (const item of flights) drawArc(item, now, false);
    for (const ring of rings) {
      const age = (now - ring.t0) / RING_MS;
      if (age < 0 || age > 1) continue;
      const t = target(ring.proxy);
      if (!t.seen) continue;
      ctx.globalAlpha = 0.75 * (1 - age);
      ctx.strokeStyle = colors[ring.decision] ?? colors.soft;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.arc(t.x, t.y, 5 + 24 * out(age), 0, 6.2832);
      ctx.stroke();
    }
    for (const ping of pings) {
      const age = (now - ping.t0) / PING_MS;
      if (age < 0 || age > 1) continue;
      const p = placeOf(ping.code);
      if (!p?.seen) continue;
      ctx.globalAlpha = 0.7 * (1 - age);
      ctx.strokeStyle = colors[ping.decision] ?? colors.soft;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.arc(p.x, p.y, 3 + 11 * out(age), 0, 6.2832);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    drawTargets();
  }

  // Selected: its arcs stay lit.
  let stillArcs = [];
  function lightSelected() {
    stillArcs = [];
    const one = selected && countries.get(selected);
    if (!one) return;
    for (const decision of ["allow", "shadow", "respond", "divert", "block"]) {
      if (!one[decision]) continue;
      const item = arc(selected, one.proxy ?? places[0]?.name ?? null);
      if (item) stillArcs.push({ ...item, decision, count: one[decision] });
    }
  }

  // The loop.
  let moving = false;
  const busy = () => moving || flights.length > 0 || rings.length > 0 || pings.length > 0 || glints.length > 0 || tweens.length > 0 || Math.abs(speed.yaw) > 2e-5 || Math.abs(speed.pitch) > 2e-5 || spin.v > 0 || wantsSpin(performance.now());
  const wantsSpin = (now) => spin.on && projection === "globe" && !calm() && now < spin.until && !inside && !selected && !drag && !hover;
  function step(now, dt) {
    for (let i = tweens.length - 1; i >= 0; i -= 1) {
      const tw = tweens[i];
      const t = clamp((now - tw.t0) / tw.dur, 0, 1);
      tw.apply(ease(t));
      if (t >= 1) tweens.splice(i, 1);
    }
    if (speed.yaw || speed.pitch) {
      globe.yaw += speed.yaw * dt;
      globe.pitch = clamp(globe.pitch + speed.pitch * dt, -85 * RAD, 85 * RAD);
      const keep = Math.exp(-dt / 320);
      speed.yaw *= keep;
      speed.pitch *= keep;
      if (Math.abs(speed.yaw) < 2e-5 && Math.abs(speed.pitch) < 2e-5) speed.yaw = speed.pitch = 0;
    }
    // The slow turn: it follows the traffic, and gives way to a hand on the stage.
    const aim = wantsSpin(now) ? SPIN : 0;
    if (aim || spin.v) {
      spin.v += (aim - spin.v) * (1 - Math.exp(-dt / 260));
      if (!aim && spin.v < 2e-7) spin.v = 0;
      globe.yaw += spin.v * dt;
    }
    stats.turning = spin.v > 2e-6;
    // Dots grow and shrink to their new size.
    moving = false;
    const ease1 = 1 - Math.exp(-dt / 100);
    for (const [code, a] of anim) {
      if (calm()) [a.o, a.i] = [a.to, a.ti];
      else {
        a.o += (a.to - a.o) * ease1;
        a.i += (a.ti - a.i) * ease1;
      }
      if (Math.abs(a.to - a.o) > 0.04 || Math.abs(a.ti - a.i) > 0.04) moving = true;
      else if (!a.to) anim.delete(code);
      else [a.o, a.i] = [a.to, a.ti];
    }
    for (let i = flights.length - 1; i >= 0; i -= 1) {
      const f = flights[i];
      const age = now - f.t0;
      if (!f.left && age >= 0 && !f.calm) {
        f.left = true;
        // A stopped request is marked where it came from: a ping and a glint of the land around.
        if (f.decision !== "allow") pings.push({ t0: now, code: f.code, decision: f.decision });
        if (f.decision === "block" || f.decision === "respond" || f.decision === "divert") glint(f.code, f.decision, now);
      }
      if (!f.landed && age >= f.dur && !f.calm) {
        f.landed = true;
        rings.push({ t0: now, proxy: f.proxy, decision: f.decision });
      }
      if (age > f.dur + FADE_MS) flights.splice(i, 1);
    }
    for (let i = rings.length - 1; i >= 0; i -= 1) if (now - rings[i].t0 > RING_MS) rings.splice(i, 1);
    for (let i = pings.length - 1; i >= 0; i -= 1) if (now - pings[i].t0 > PING_MS) pings.splice(i, 1);
    for (let i = glints.length - 1; i >= 0; i -= 1) if (now - glints[i].t0 > GLINT_MS) glints.splice(i, 1);
    stats.arcs = flights.length;
  }
  function frame(now) {
    raf = 0;
    if (gone) return;
    // The page builds the stage before it puts it in the document.
    if (!host.isConnected) return attached ? destroy() : undefined;
    attached = true;
    if (!revealed && w > 1 && countries.size && !calm()) {
      revealed = true;
      reveal.p = 0;
      const began = performance.now();
      tween(REVEAL_MS, (e) => {
        reveal.p = e;
        if (e >= 1) stats.revealMs = Math.round(performance.now() - began);
      });
    }
    const dt = last ? Math.min(60, now - last) : 16;
    last = now;
    const began = performance.now();
    step(now, dt);
    draw(now);
    stats.cost = Math.round((stats.cost * 0.9 + (performance.now() - began) * 0.1) * 100) / 100;
    stats.frames += 1;
    stats.firstAt ??= performance.now();
    if (busy() && !document.hidden) raf = requestAnimationFrame(frame);
    else last = 0;
  }
  function invalidate() {
    if (!raf && !gone && !document.hidden) raf = requestAnimationFrame(frame);
  }
  const visible = () => {
    if (!document.hidden) invalidate();
    else if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
      last = 0;
    }
  };
  document.addEventListener("visibilitychange", visible);
  let expiry = 0;

  function tween(dur, apply) {
    if (calm()) return apply(1), invalidate();
    tweens.push({ t0: performance.now(), dur, apply });
    invalidate();
  }

  // Size and colors.
  function resize() {
    const box = host.getBoundingClientRect();
    w = Math.max(1, Math.round(box.width));
    h = Math.max(1, Math.round(box.height));
    dpr = Math.min(2, window.devicePixelRatio || 1);
    for (const c of [canvas, cache]) {
      c.width = Math.round(w * dpr);
      c.height = Math.round(h * dpr);
    }
    key = "";
    readColors();
    invalidate();
  }
  const observer = new ResizeObserver(resize);
  observer.observe(host);
  const theme = new MutationObserver(() => (readColors(), invalidate()));
  theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const dim = () => (readColors(), invalidate());
  dark.addEventListener("change", dim);
  readColors();

  // Pointer, wheel and keys.
  const touches = new Map();
  let drag = null;
  let pinch = 0;
  const local = (event) => {
    const box = canvas.getBoundingClientRect();
    return [event.clientX - box.left, event.clientY - box.top];
  };
  function hit(x, y) {
    let best = null;
    let far = Infinity;
    for (const [code, d] of dots) {
      const dist = (d.x - x) ** 2 + (d.y - y) ** 2;
      if (dist <= (d.r + 6) ** 2 && dist < far) [best, far] = [code, dist];
    }
    return best;
  }
  function setHover(code, x, y) {
    if (code === hover) return;
    hover = code;
    canvas.classList.toggle("over", !!code);
    hooks.onHover?.(code, x, y);
    invalidate();
  }
  canvas.addEventListener("pointerdown", (event) => {
    canvas.setPointerCapture(event.pointerId);
    const [x, y] = local(event);
    touches.set(event.pointerId, { x, y });
    if (touches.size === 2) {
      const [a, b] = [...touches.values()];
      pinch = Math.hypot(a.x - b.x, a.y - b.y);
      drag = null;
      return;
    }
    speed.yaw = speed.pitch = 0;
    drag = { x, y, from: [x, y], t: performance.now(), moved: 0 };
  });
  canvas.addEventListener("pointermove", (event) => {
    const [x, y] = local(event);
    if (touches.has(event.pointerId)) touches.set(event.pointerId, { x, y });
    if (touches.size === 2) {
      const [a, b] = [...touches.values()];
      const now = Math.hypot(a.x - b.x, a.y - b.y);
      if (pinch) zoomBy(now / pinch, (a.x + b.x) / 2, (a.y + b.y) / 2);
      pinch = now;
      return;
    }
    if (!drag) return setHover(hit(x, y), x, y);
    const [dx, dy] = [x - drag.x, y - drag.y];
    const dt = Math.max(1, performance.now() - drag.t);
    drag.moved += Math.abs(dx) + Math.abs(dy);
    drag.x = x;
    drag.y = y;
    drag.t = performance.now();
    if (drag.moved < 4) return;
    setHover(null);
    if (projection === "globe") {
      const k = 1 / (radius * Math.max(0.35, cpit));
      globe.yaw -= dx * k;
      globe.pitch = clamp(globe.pitch + (dy / radius) * 1, -85 * RAD, 85 * RAD);
      speed.yaw = -(dx * k) / dt;
      speed.pitch = dy / radius / dt;
    } else {
      flat.x += dx;
      flat.y += dy;
      clampFlat();
    }
    invalidate();
  });
  const finish = (event) => {
    touches.delete(event.pointerId);
    if (touches.size < 2) pinch = 0;
    if (!drag) return;
    const [x, y] = local(event);
    if (drag.moved < 4) {
      const code = hit(x, y);
      hooks.onSelect?.(code === selected ? null : code);
    } else if (projection === "globe" && performance.now() - drag.t < 80 && !calm()) invalidate();
    else speed.yaw = speed.pitch = 0;
    drag = null;
  };
  canvas.addEventListener("pointerup", finish);
  canvas.addEventListener("pointercancel", () => (drag = null));
  canvas.addEventListener("pointerenter", (event) => {
    if (event.pointerType !== "touch") inside = true;
  });
  canvas.addEventListener("pointerleave", (event) => {
    inside = false;
    if (!drag && !event.buttons) setHover(null);
    invalidate();
  });
  canvas.addEventListener("dblclick", () => recentre());
  canvas.addEventListener("wheel", (event) => {
    event.preventDefault();
    const [x, y] = local(event);
    zoomBy(Math.exp(-event.deltaY * 0.0016), x, y);
  }, { passive: false });

  function clampFlat() {
    const reach = (w * 0.98 * (flat.k - 1)) / 2 + 40;
    const tall = (h * (flat.k - 1)) / 2 + 40;
    flat.x = clamp(flat.x, -reach, reach);
    flat.y = clamp(flat.y, -tall, tall);
  }
  function zoomBy(factor, x, y) {
    if (projection === "globe") globe.zoom = clamp(globe.zoom * factor, 0.75, 2.6);
    else {
      const before = flat.k;
      flat.k = clamp(flat.k * factor, 1, 6);
      const ratio = flat.k / before;
      flat.x = (x - cx) - ((x - cx) - flat.x) * ratio;
      flat.y = (y - cy) - ((y - cy) - flat.y) * ratio;
      layout();
      clampFlat();
    }
    invalidate();
  }
  /** The first look: the protected place a little right of the middle, so that arcs bend. */
  function home() {
    if (!places[0]) return [12 * RAD, 16 * RAD];
    return [places[0].longitude * RAD - 38 * RAD, clamp(places[0].latitude * RAD * 0.5 + 20 * RAD, -50 * RAD, 50 * RAD)];
  }
  function recentre() {
    if (projection === "globe") {
      const [homeYaw, homePitch] = home();
      const [y0, p0, z0] = [globe.yaw, globe.pitch, globe.zoom];
      const dyaw = Math.atan2(Math.sin(homeYaw - y0), Math.cos(homeYaw - y0));
      tween(700, (e) => {
        globe.yaw = y0 + dyaw * e;
        globe.pitch = p0 + (homePitch - p0) * e;
        globe.zoom = z0 + (1 - z0) * e;
      });
    } else {
      const [k0, x0, y0] = [flat.k, flat.x, flat.y];
      tween(500, (e) => {
        flat.k = k0 + (1 - k0) * e;
        flat.x = x0 * (1 - e);
        flat.y = y0 * (1 - e);
      });
    }
  }
  canvas.addEventListener("keydown", (event) => {
    const turn = 0.09 / globe.zoom;
    const keys = {
      ArrowLeft: () => (projection === "globe" ? (globe.yaw -= turn) : (flat.x += 40)),
      ArrowRight: () => (projection === "globe" ? (globe.yaw += turn) : (flat.x -= 40)),
      ArrowUp: () => (projection === "globe" ? (globe.pitch = clamp(globe.pitch + turn, -85 * RAD, 85 * RAD)) : (flat.y += 40)),
      ArrowDown: () => (projection === "globe" ? (globe.pitch = clamp(globe.pitch - turn, -85 * RAD, 85 * RAD)) : (flat.y -= 40)),
      "+": () => zoomBy(1.2, cx, cy),
      "=": () => zoomBy(1.2, cx, cy),
      "-": () => zoomBy(1 / 1.2, cx, cy),
      0: () => recentre(),
      Home: () => recentre(),
    };
    if (!keys[event.key]) return;
    event.preventDefault();
    keys[event.key]();
    if (projection === "flat") (layout(), clampFlat());
    invalidate();
  });

  function destroy() {
    gone = true;
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    clearTimeout(expiry);
    observer.disconnect();
    theme.disconnect();
    dark.removeEventListener("change", dim);
    document.removeEventListener("visibilitychange", visible);
  }

  const api = {
    canvas,
    stats,
    destroy,
    /** Globe or flat. */
    projection(name) {
      if (name === projection) return;
      projection = name;
      key = "";
      setHover(null);
      if (selected) focus(selected);
      invalidate();
    },
    /** The totals of the window: a list of { code, requests, stopped, allow, block, ... }. */
    data(list, where) {
      // The same numbers again change nothing, so nothing is drawn again.
      const sig = JSON.stringify([list.map((one) => [one.code, one.requests, one.stopped, one.listed ?? 0]), where]);
      if (sig === lastData) return;
      lastData = sig;
      countries = new Map(list.filter((one) => PLACE.has(one.code)).map((one) => [one.code, one]));
      biggest = Math.max(1, ...[...countries.values()].map((one) => one.requests));
      // Each dot grows or shrinks toward its new size.
      for (const [code, one] of countries) {
        const to = 3.2 + 11 * Math.sqrt(one.requests / biggest);
        const ti = to * Math.sqrt(one.stopped / Math.max(1, one.requests));
        const a = anim.get(code) ?? { o: calm() ? to : 0, i: calm() ? ti : 0 };
        [a.to, a.ti] = [to, ti];
        anim.set(code, a);
      }
      for (const [code, a] of anim) if (!countries.has(code)) [a.to, a.ti] = [0, 0];
      places = where;
      if (!oriented && places[0]) {
        // The first look is centred on the protected place.
        [globe.yaw, globe.pitch] = home();
        oriented = true;
        key = "";
      }
      if (selected && !countries.has(selected)) selected = null;
      lightSelected();
      invalidate();
    },
    /** Requests that just came: { code, proxy, decision, count }. Each makes one arc. */
    launch(list) {
      if (!list.length) return;
      const now = performance.now();
      const room = Math.max(0, MAX_ARCS - flights.length);
      // Allowed requests are the many: only the busiest few get an arc, so the map stays calm.
      const stopped = list.filter((one) => one.decision !== "allow").sort((a, b) => b.count - a.count);
      const allowed = list.filter((one) => one.decision === "allow").sort((a, b) => b.count - a.count).slice(0, 12);
      const wanted = [...stopped, ...allowed];
      stats.merged = Math.max(0, wanted.length - room);
      let n = 0;
      for (const item of wanted.slice(0, room)) {
        const made = arc(item.code, item.proxy);
        if (!made) continue;
        const long = made.omega ? 0.5 + 0.5 * (made.omega / Math.PI) : 0.7;
        // The requests of a round are spread over the next seconds, so the flow does not come in a burst.
        const delay = (n * 97 + item.code.charCodeAt(0) * 131 + item.code.charCodeAt(1) * 17) % 3600;
        flights.push({ ...made, decision: item.decision, count: item.count, t0: now + (calm() ? 0 : delay), dur: FLIGHT_MS * long + 300, calm: calm(), landed: false });
        n += 1;
      }
      stats.arcs = flights.length;
      if (calm()) {
        clearTimeout(expiry);
        expiry = setTimeout(() => {
          const cut = performance.now() - 3000;
          for (let i = flights.length - 1; i >= 0; i -= 1) if (flights[i].t0 < cut + 100) flights.splice(i, 1);
          invalidate();
        }, 3000);
      }
      invalidate();
    },
    /** Whether the globe turns by itself while requests arrive. */
    spin(on) {
      spin.on = !!on;
      invalidate();
    },
    /** Whether requests came in this poll. The turn goes on a little past the last one. */
    pulse(active) {
      spin.until = active ? performance.now() + 6500 : 0;
      invalidate();
    },
    /** Room that the page keeps for its own panels: left, top, right, bottom, in pixels. */
    inset(l, t, r, b) {
      Object.assign(area, { l, t, r, b });
      key = "";
      invalidate();
    },
    /** The points of the arcs now, as they are on the stage, for the browser test. */
    sample() {
      layout();
      return flights.map((f) => [...trace(f)].map((p) => [p.x, p.y, p.v, p.k]));
    },
    /** The box of the land on the flat map, or of the globe, on the stage. */
    box() {
      layout();
      if (projection === "globe") return { x0: cx - radius, y0: cy - radius, x1: cx + radius, y1: cy + radius };
      return { x0: cx + flat.x - (bounds.width * scale) / 2, x1: cx + flat.x + (bounds.width * scale) / 2, y0: mapY + flat.y - (bounds.height * scale) / 2, y1: mapY + flat.y + (bounds.height * scale) / 2 };
    },
    select(code) {
      selected = code;
      lightSelected();
      if (code) focus(code);
      invalidate();
    },
    highlight(code, x, y) {
      if (code !== hover) {
        hover = code;
        hooks.onHover?.(code, x, y);
        invalidate();
      }
    },
    /** Where a country is on the stage now, or null when it is not seen. */
    where: (code) => {
      layout();
      return placeOf(code);
    },
    resize,
    recentre,
    invalidate,
    get size() {
      return [w, h];
    },
  };
  // The browser test reaches the stage through its canvas.
  canvas.stage = api;
  return api;

  function focus(code) {
    const one = PLACE.get(code);
    if (!one) return;
    if (projection === "globe") {
      const [y0, p0] = [globe.yaw, globe.pitch];
      const dyaw = Math.atan2(Math.sin(one.lon - y0), Math.cos(one.lon - y0));
      const pitch = clamp(one.lat * 0.8, -55 * RAD, 55 * RAD);
      tween(750, (e) => {
        globe.yaw = y0 + dyaw * e;
        globe.pitch = p0 + (pitch - p0) * e;
      });
    } else {
      layout();
      equal(one.lat, one.lon, two);
      const k1 = Math.max(flat.k, 1.8);
      const base = scale / flat.k;
      const [k0, x0, y0] = [flat.k, flat.x, flat.y];
      const x1 = -two[0] * base * k1;
      const y1 = (two[1] - bounds.middle) * base * k1;
      tween(750, (e) => {
        flat.k = k0 + (k1 - k0) * e;
        flat.x = x0 + (x1 - x0) * e;
        flat.y = y0 + (y1 - y0) * e;
        layout();
        clampFlat();
      });
    }
  }
}
