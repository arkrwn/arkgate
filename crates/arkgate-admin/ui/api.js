// The operation list and examples come from the same document clients use.
import { api, el, problem } from "/app.js";
import { empty, failure, field, head, icon, info, listControls, notice, panel, tag, validateForm } from "/parts.js";

const pretty = (value) => JSON.stringify(value, null, 2);
const code = (text) => el("div", { class: "scroll" }, el("pre", {}, text));

export async function reference(_, question) {
  let spec;
  try {
    spec = await api("GET", "openapi.json");
  } catch (error) {
    return [head("API"), failure(error, () => location.reload())];
  }
  const paths = Object.entries(spec.paths).flatMap(([path, methods]) => Object.keys(methods).map((method) => [method.toUpperCase(), path]));
  const methods = [...new Set(paths.map(([method]) => method))];
  const pick = el("select", { onchange: () => draw() });
  const view = el("div");
  const list = listControls({
    path: "reference", question, label: "operations", placeholder: "Search operations",
    filters: [{ key: "method", label: "Method", options: [["", "All methods"], ...methods.map((method) => [method, method])] }],
    change: () => (refill(), draw()),
  });
  const chosen = field("operation", "Operation under /api/v1", pick);
  let shown = [];
  const refill = () => {
    const before = pick.value || "GET /overview";
    const needle = list.state.q.toLowerCase();
    shown = paths.filter(([method, path]) => (!list.state.method || method === list.state.method) && (!needle || `${method} ${path}`.toLowerCase().includes(needle)));
    pick.replaceChildren(...shown.map(([method, path]) => el("option", { value: `${method} ${path}` }, `${method} ${path}`)));
    pick.disabled = !shown.length;
    if (shown.some(([method, path]) => `${method} ${path}` === before)) pick.value = before;
    list.count(shown.length, paths.length);
  };
  const draw = () => {
    if (!shown.length) return view.replaceChildren(list.none(paths.length, empty("No operations", "The API document lists none.")));
    const [method, path] = pick.value.split(" ");
    const op = spec.paths[path][method.toLowerCase()];
    const parameter = op.parameters?.[0];
    const named = parameter?.name === "name";
    const id = parameter && el("input", { value: parameter.example, autocomplete: "off", spellcheck: "false", maxlength: 128, required: true });
    const input = op.requestBody?.content["application/json"];
    const body = input && el("textarea", { rows: 8, spellcheck: false, value: pretty(input.example) });
    const output = el("div", { role: "status", id: "response" });
    const details = Object.entries(op.responses).map(([status, entry]) => {
      const result = entry.$ref ? spec.components.responses[status] : entry;
      return el("details", {}, el("summary", {}, `${status} ${result.description}`), code(pretty(result.content["application/json"].example)));
    });
    // Keep passwords, CSRF values and secrets that are shown once in their own pages.
    const secret = Object.values(input?.schema.properties ?? {}).some((property) => property.format === "password");
    const separate = secret || path === "/session" || path.startsWith("/tokens");
    const changes = method !== "GET" && !["/analytics", "/policy/check", "/map", "/flows/simulate", "/flows/suggest"].includes(path);
    const send = el("button", { type: "submit" }, "Send");
    const form = el("form", {
      class: "narrow-form", novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault();
        if (!validateForm(form)) return;
        send.disabled = true;
        send.textContent = "Sending";
        output.replaceChildren();
        try {
          const data = body ? JSON.parse(body.value) : undefined;
          const endpoint = path.slice(1).replace(`{${parameter?.name}}`, encodeURIComponent(id?.value ?? ""));
          output.replaceChildren(code(pretty(await api(method, endpoint, data))));
        } catch (error) {
          if (error.status !== 401) output.replaceChildren(problem(error));
        } finally {
          send.disabled = false;
          send.textContent = "Send";
        }
      },
    },
    id && field("argument", named ? "Name" : "ID", id, {
      bound: named ? "No spaces, / ? or #" : "Letters, digits, - and _",
      check: (value) => ((named ? /^[^/?#\s]+$/ : /^[a-zA-Z0-9_-]+$/).test(value) ? "" : named ? "Use a valid name" : "Use a valid ID"),
    }),
    body && field("request-json", "JSON request body", body, {
      bound: "A JSON object",
      check: (value) => {
        try {
          const data = JSON.parse(value);
          return data && !Array.isArray(data) && typeof data === "object" ? "" : "Use a JSON object";
        } catch {
          return "Not valid JSON";
        }
      },
    }),
    changes && notice("warn", "This sends a real change."),
    send);
    const who = op.security.some((s) => s.token) ? "Session or token" : op.security.length ? "Session" : "No session";
    view.replaceChildren(panel(op.summary, { tools: el("div", { class: "row tight" }, tag(method), tag(who)) },
      ...(separate
        ? [notice("info", secret && path !== "/session" ? "Takes a password. Use Profile or Settings." : "Use sign-in, sign-out or Access tokens."), input && code(pretty(input.example))]
        : [form, output]),
      el("details", {}, el("summary", {}, "Response examples and errors"), details),
      el("details", {}, el("summary", {}, "OpenAPI operation"), code(pretty(op)))));
  };
  refill();
  draw();
  return [
    head("API", `${Object.keys(spec.paths ?? {}).length} paths in the admin API, version ${spec.info.version}.`, info("API", spec.info.description)),
    list.bar,
    chosen,
    el("a", { href: "/api/v1/openapi.json", download: "openapi.json" }, icon("download"), ` OpenAPI ${spec.openapi}`),
    view,
  ];
}
