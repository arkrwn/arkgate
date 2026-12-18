// The operation list and examples come from the same document clients use.
import { action, api, el } from "/app.js";
import { head, panel } from "/parts.js";

const pretty = (value) => JSON.stringify(value, null, 2);
const code = (text) => el("div", { class: "scroll" }, el("pre", {}, text));
const field = (label, input) => el("div", { class: "field" }, el("label", { for: input.id }, label), input);

export async function reference() {
  const spec = await api("GET", "openapi.json");
  const paths = Object.entries(spec.paths).flatMap(([path, methods]) =>
    Object.keys(methods).map((method) => [method.toUpperCase(), path]));
  const pick = el("select", { id: "operation", onchange: () => draw() },
    paths.map(([method, path]) => el("option", { value: method + " " + path }, method + " " + path)));
  pick.value = "GET /overview";
  const view = el("div");
  const draw = () => {
    const [method, path] = pick.value.split(" ");
    const op = spec.paths[path][method.toLowerCase()];
    const parameter = op.parameters?.[0];
    const id = parameter && el("input", { id: "argument", value: parameter.example, autocomplete: "off" });
    const named = parameter?.name === "name";
    const input = op.requestBody?.content["application/json"];
    const body = input && el("textarea", { id: "request-json", rows: 8, spellcheck: false, value: pretty(input.example) });
    const output = el("div", { role: "status", id: "response" });
    const details = Object.entries(op.responses).map(([status, entry]) => {
      const result = entry.$ref ? spec.components.responses[status] : entry;
      return el("details", {}, el("summary", {}, status + " " + result.description), code(pretty(result.content["application/json"].example)));
    });
    const send = action("Send request", async () => {
      if (id && !(named ? /^[^/?#\s]+$/ : /^[a-zA-Z0-9_-]+$/).test(id.value)) throw new Error(named ? "Enter a valid name." : "Enter a valid ID.");
      let data;
      if (body) {
        try { data = JSON.parse(body.value); }
        catch { throw new Error("Check the JSON in the request body."); }
        if (!data || Array.isArray(data) || typeof data !== "object") throw new Error("Send a JSON object.");
      }
      const endpoint = path.slice(1).replace("{" + parameter?.name + "}", encodeURIComponent(id?.value ?? ""));
      const answer = await api(method, endpoint, data);
      output.replaceChildren(code(pretty(answer)));
    }, { target: output });
    // Keep passwords, CSRF values and secrets that are shown once in their own pages.
    const secret = Object.values(input?.schema.properties ?? {}).some((property) => property.format === "password");
    const separate = secret || path === "/session" || path.startsWith("/tokens");
    const changes = method !== "GET" && !["/analytics", "/policy/check"].includes(path);
    view.replaceChildren(panel(op.summary, {},
      el("p", {}, op.security.some((s) => s.token) ? "Session or bearer token" : op.security.length ? "Session only" : "No session required"),
      ...(separate ? [el("p", {}, secret && path !== "/session" ? "This operation takes a password. Use its own page: Profile or Settings." : "Use sign-in, sign-out or Access tokens for this operation."), input && code(pretty(input.example))] : [
        id && field(named ? "Name" : "ID", id), body && field("JSON request body", body),
        changes && el("p", {}, "This sends a real change with your current permissions."), send, output,
      ]),
      el("details", {}, el("summary", {}, "Response examples and errors"), details),
      el("details", {}, el("summary", {}, "OpenAPI operation"), code(pretty(op)))));
  };
  draw();
  return [head("API", spec.info.description), field("Operation under /api/v1", pick),
    el("a", { href: "/api/v1/openapi.json", download: "openapi.json" }, "Download OpenAPI " + spec.openapi), view];
}
