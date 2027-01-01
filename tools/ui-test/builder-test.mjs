// Checks the text that the rule form writes, without a browser. The model
// lives in rule-model.js, which imports nothing, so it loads as it is.
import { pathToFileURL } from "node:url";
import { fileURLToPath } from "node:url";

const { fromModel, toModel, ruleText, blocks, place, toFilters, fromFilters } = await import(
  pathToFileURL(fileURLToPath(new URL("../../crates/arkgate-admin/ui/rule-model.js", import.meta.url))).href
);
import assert from "node:assert";
const rule = { id: "admin-geo-ua", mode: "shadow", when: { all: [ { path: { prefix: "/admin" } }, { any: [ { not: { country: ["ID","SG"] } }, { asn: [64496, 64511] }, { header: { name: "User-Agent", matcher: { regex: "(?i)\\b(sqlmap|nikto)\\b" } } }, { header: { name: "User-Agent", matcher: "absent" } }, { json: { pointer: "/q/type", matcher: { in: ["match", 1, true, "1"] } } }, { json: { pointer: "/n", matcher: { gt: 5 } } } ] } ] }, action: { kind: "divert", to: "honeypot", "strip-credentials": true, reason: "ADMIN_GEO_UA" } };
assert.deepStrictEqual(toModel(fromModel(rule.when)), rule.when);
const text = ruleText(rule);
assert(text.includes('json "/q/type" { in "match" 1 #true "1" }') && text.includes('header "User-Agent" absent=#true'));
const policy = `schema-version 1
// rule "fake" {
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    rule "old" {
        when { path prefix="/x{" }
        action "block" status=403 reason="X"
    }
}
exception "e" expires="2027-01-31" owner="t" {
    rule "old"
    when { ip "203.0.113.0/28" }
}
route "one" { match path-prefix="/b"; upstream "app"; on-engine-error "fail-closed" }
`;
const found = blocks(policy);
assert.deepStrictEqual(found.map((b) => [b.node, b.name, b.inside]), [["route","app",null],["rule","old","app"],["route","one",null]]);
const small = { id: "old", mode: "enforce", when: { path: { exact: "/y" } }, action: { kind: "block", status: 403, reason: "Y" } };
const replaced = place(policy, small, "app", "old");
assert(replaced.includes('        path exact="/y"') && !replaced.includes('/x{') && replaced.includes('    rule "old"\n    when'));
const added = place(policy, { ...small, id: "new" }, "app");
assert(added.indexOf('rule "new"') > added.indexOf('reason="X"') && added.indexOf('rule "new"') < added.indexOf('exception'));
const one = place(policy, { ...small, id: "n1" }, "one");
const global = place(policy, { ...small, id: "g" }, "");
assert(global.endsWith('}\n') && blocks(global).some((b) => b.name === "g" && b.inside === null));
assert.deepStrictEqual(blocks(one).filter((b)=>b.name==="n1")[0].inside, "one");
const f = toFilters({ group: "all", not: false, items: [ { field: "path", not: false, name: "", op: "prefix", value: "/admin" }, { field: "country", not: true, name: "", op: "in", value: "id, sg" }, { field: "header", not: false, name: "User-Agent", op: "contains", value: "curl" } ] });
assert.deepStrictEqual(f.filters, [ { field: "path", op: "starts_with", values: ["/admin"] }, { field: "country", op: "is_not", values: ["ID","SG"] }, { field: "user_agent", op: "contains", values: ["curl"] } ]);
assert(toFilters({ group: "all", not: false, items: [{ field: "path", not: false, name: "", op: "regex", value: "x" }] }).reason);
const back = fromFilters([ { field: "path", op: "starts_with", values: ["/a", "/b"] }, { field: "country", op: "is_not", values: ["ID"] }, { field: "decision", op: "is", values: ["block"] }, { field: "header:x-test", op: "is", values: ["1"] } ], (n) => n);
assert.deepStrictEqual(back.left, ["decision"]);
// A valid KDL escape that JSON does not know must not throw: the raw text is the name.
assert.doesNotThrow(() => blocks('route "a" {\n    rule "x\\u{41}\ty" {\n    }\n}\n'));
assert.deepStrictEqual(blocks('route "a" {\n    rule "x\\u{41}" {\n    }\n}\n').map((b) => b.name), ["a", "x\\u{41}"]);
console.log("passed");
