// Builds crates/arkgate-admin/ui/mapdata.js from the Natural Earth 110m
// country file (public domain, see ATTRIBUTION.md). Usage:
//   node tools/geo/build-map-data.mjs <ne_110m_admin_0_countries.geojson> <out.js>
// The input is untrusted data: it is parsed as JSON, never run, every value is
// checked and bounded, and only two small tables are written out: a bitmap of
// the land (one bit for each cell of a latitude and longitude grid whose
// centre is on land) and the table of country places. The input file is not
// part of the repository.
import { readFileSync, statSync, writeFileSync } from "node:fs";

const STEP = 1.5;
const COLS = Math.round(360 / STEP);
const ROWS = Math.round(180 / STEP);
const MAX_BYTES = 8 << 20;

// Places that the 110m file lacks: small states and territories. The numbers
// are APPROXIMATE (a town or the middle of the islands, to about a degree) and
// only place a marker. They are written by hand from public knowledge, not
// from any file.
const EXTRA = [
  ["AD", "Andorra", 42.5, 1.52], ["AG", "Antigua and Barbuda", 17.06, -61.8], ["AI", "Anguilla", 18.22, -63.05],
  ["AS", "American Samoa", -14.27, -170.7], ["AW", "Aruba", 12.52, -69.97], ["AX", "Aland Islands", 60.2, 20.0],
  ["BB", "Barbados", 13.19, -59.54], ["BH", "Bahrain", 26.07, 50.56], ["BL", "Saint Barthelemy", 17.9, -62.83],
  ["BM", "Bermuda", 32.3, -64.75], ["BQ", "Caribbean Netherlands", 12.18, -68.25], ["BV", "Bouvet Island", -54.42, 3.36],
  ["CC", "Cocos Islands", -12.16, 96.87], ["CK", "Cook Islands", -21.24, -159.78], ["CV", "Cabo Verde", 16.0, -24.0],
  ["CW", "Curacao", 12.17, -68.99], ["CX", "Christmas Island", -10.49, 105.63], ["DM", "Dominica", 15.42, -61.35],
  ["FM", "Micronesia", 6.9, 158.2], ["FO", "Faroe Islands", 62.0, -6.8], ["GD", "Grenada", 12.12, -61.68],
  ["GF", "French Guiana", 4.0, -53.0], ["GG", "Guernsey", 49.46, -2.58], ["GI", "Gibraltar", 36.14, -5.35],
  ["GP", "Guadeloupe", 16.25, -61.58], ["GS", "South Georgia", -54.4, -36.6], ["GU", "Guam", 13.44, 144.79],
  ["HK", "Hong Kong", 22.32, 114.17], ["HM", "Heard Island", -53.1, 73.5], ["IM", "Isle of Man", 54.24, -4.55],
  ["IO", "British Indian Ocean Territory", -6.3, 71.9], ["JE", "Jersey", 49.21, -2.13], ["KI", "Kiribati", 1.45, 173.0],
  ["KM", "Comoros", -11.7, 43.3], ["KN", "Saint Kitts and Nevis", 17.36, -62.78], ["KY", "Cayman Islands", 19.31, -81.25],
  ["LC", "Saint Lucia", 13.91, -60.98], ["LI", "Liechtenstein", 47.14, 9.55], ["MC", "Monaco", 43.74, 7.42],
  ["MF", "Saint Martin", 18.08, -63.06], ["MH", "Marshall Islands", 7.1, 171.2], ["MO", "Macao", 22.2, 113.54],
  ["MP", "Northern Mariana Islands", 15.2, 145.75], ["MQ", "Martinique", 14.64, -61.0], ["MS", "Montserrat", 16.74, -62.19],
  ["MT", "Malta", 35.9, 14.4], ["MU", "Mauritius", -20.3, 57.55], ["MV", "Maldives", 3.2, 73.2],
  ["NF", "Norfolk Island", -29.04, 167.95], ["NR", "Nauru", -0.53, 166.93], ["NU", "Niue", -19.05, -169.87],
  ["PF", "French Polynesia", -17.68, -149.4], ["PM", "Saint Pierre and Miquelon", 46.83, -56.3], ["PN", "Pitcairn", -24.37, -128.32],
  ["PW", "Palau", 7.5, 134.6], ["RE", "Reunion", -21.12, 55.53], ["SC", "Seychelles", -4.68, 55.49],
  ["SG", "Singapore", 1.35, 103.82], ["SH", "Saint Helena", -15.95, -5.7], ["SJ", "Svalbard and Jan Mayen", 78.0, 16.0],
  ["SM", "San Marino", 43.94, 12.46], ["ST", "Sao Tome and Principe", 0.34, 6.73], ["SX", "Sint Maarten", 18.04, -63.07],
  ["TC", "Turks and Caicos", 21.8, -71.8], ["TK", "Tokelau", -9.2, -171.85], ["TO", "Tonga", -21.2, -175.2],
  ["TV", "Tuvalu", -8.52, 179.2], ["UM", "US Minor Outlying Islands", 19.3, 166.6], ["VA", "Vatican City", 41.9, 12.45],
  ["VC", "Saint Vincent and the Grenadines", 13.25, -61.2], ["VG", "British Virgin Islands", 18.42, -64.62],
  ["VI", "US Virgin Islands", 18.34, -64.9], ["WF", "Wallis and Futuna", -13.77, -177.15], ["WS", "Samoa", -13.76, -172.1],
  ["YT", "Mayotte", -12.83, 45.17],
];

const [input, output] = process.argv.slice(2);
if (!input || !output) {
  console.error("usage: node build-map-data.mjs <countries.geojson> <out.js>");
  process.exit(2);
}
if (statSync(input).size > MAX_BYTES) throw new Error("the input file is larger than expected");
const data = JSON.parse(readFileSync(input, "utf8"));
if (data?.type !== "FeatureCollection" || !Array.isArray(data.features) || data.features.length > 1000) throw new Error("not a country collection");

const number = (value, low, high) => {
  if (typeof value !== "number" || !Number.isFinite(value) || value < low || value > high) throw new Error(`bad coordinate ${value}`);
  return value;
};
const ring = (points) => {
  if (!Array.isArray(points) || points.length > 100_000) throw new Error("bad ring");
  return points.map((p) => [number(p?.[0], -180, 180), number(p?.[1], -90, 90)]);
};
/** The rings of a feature, as lists of points. */
function ringsOf(geometry) {
  if (geometry?.type === "Polygon") return geometry.coordinates.map(ring);
  if (geometry?.type === "MultiPolygon") return geometry.coordinates.flatMap((polygon) => polygon.map(ring));
  throw new Error("unexpected geometry");
}
const inside = (rings, x, y) => {
  let on = false;
  for (const points of rings) {
    for (let i = 0, j = points.length - 1; i < points.length; j = i++) {
      const [xi, yi] = points[i];
      const [xj, yj] = points[j];
      if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) on = !on;
    }
  }
  return on;
};

const bits = new Uint8Array(Math.ceil((COLS * ROWS) / 8));
const places = new Map();
let land = 0;
for (const feature of data.features) {
  const rings = ringsOf(feature.geometry);
  const box = rings.flat().reduce((b, [x, y]) => [Math.min(b[0], x), Math.min(b[1], y), Math.max(b[2], x), Math.max(b[3], y)], [180, 90, -180, -90]);
  for (let r = 0; r < ROWS; r++) {
    const lat = 90 - (r + 0.5) * STEP;
    if (lat < box[1] || lat > box[3]) continue;
    for (let c = 0; c < COLS; c++) {
      const lon = -180 + (c + 0.5) * STEP;
      if (lon < box[0] || lon > box[2]) continue;
      const at = r * COLS + c;
      if (bits[at >> 3] & (1 << (at & 7))) continue;
      if (inside(rings, lon, lat)) {
        bits[at >> 3] |= 1 << (at & 7);
        land += 1;
      }
    }
  }
  const p = feature.properties ?? {};
  const code = p.ISO_A2_EH;
  if (typeof code === "string" && /^[A-Z]{2}$/.test(code) && !places.has(code)) {
    const name = String(p.NAME_LONG ?? p.NAME ?? code).replace(/[^\p{L}\p{N} .,'()-]/gu, "").slice(0, 60);
    places.set(code, [code, name, Math.round(number(p.LABEL_Y, -90, 90) * 100) / 100, Math.round(number(p.LABEL_X, -180, 180) * 100) / 100]);
  }
}
for (const [code, name, lat, lon] of EXTRA) if (!places.has(code)) places.set(code, [code, name, lat, lon]);

const table = [...places.values()].sort((a, b) => a[0].localeCompare(b[0]));
const text = `// Generated by tools/geo/build-map-data.mjs from Natural Earth (public domain).
// Do not edit by hand. Land is one bit for each cell of a ${STEP} degree grid
// (row 0 is the northern edge), the table lists [code, name, latitude, longitude].
// Small states that the source lacks are approximate.
export const STEP = ${STEP};
export const COLS = ${COLS};
export const ROWS = ${ROWS};
export const LAND = "${Buffer.from(bits).toString("base64")}";
export const PLACES = ${JSON.stringify(table)};
`;
writeFileSync(output, text);
console.log(`${land} land cells of ${COLS * ROWS}, ${table.length} places, ${text.length} bytes`);
