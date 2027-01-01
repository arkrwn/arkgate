// Checks what the dialog of a route writes for behavior analysis, without a
// browser: the `behavior` node with its role and the place of an object ID.
// The promise is the one of the rest of the Domains page: a change writes the
// node that it names and leaves every other byte of the policy as it was.
import assert from "node:assert";
import { readFileSync } from "node:fs";

const ui = (name) => new URL(`../../crates/arkgate-admin/ui/${name}`, import.meta.url);
const { PROMPT_BODY, Refused, WATCH, readRoutes, addRoute, changeRoute, givenProblem, kindProblem, pointerProblem, readsPrompts, textsProblem, watchText, watchProblem } = await import(ui("domain-model.js"));

let count = 0;
const check = (name, work) => {
  try {
    work();
    count += 1;
  } catch (error) {
    console.log(`FAILED: ${name}`);
    throw error;
  }
};
const refused = (work, pattern) => assert.throws(work, (error) => error instanceof Refused && (!pattern || pattern.test(error.message)));
const watchOf = (text, id) => readRoutes(text).find((one) => one.id === id).behavior;

const POLICY = `schema-version 1
// behavior role="object" { id segment=9 }
route "orders" {
    match host="shop.example.com" path-prefix="/v1/orders/"
    upstream "app"
    on-engine-error "fail-closed"
    compress-response {
        level 5
    }
}
route "login" {
    match host="shop.example.com" method="POST" path="/v1/login"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
route "plain" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-open"
    behavior
}
route "odd" {
    match path-prefix="/odd"
    upstream "app"
    on-engine-error "fail-open"
    behavior role="object" {
        id segment=2
        id query="id"
    }
}
`;

check("the node of a route reads as a role and a place", () => {
  assert.strictEqual(watchOf(POLICY, "orders"), null);
  const login = watchOf(POLICY, "login");
  assert.deepStrictEqual([login.role, login.place, login.kept, login.simple], ["login", null, true, true]);
  // A node without a role is the role api.
  const plain = watchOf(POLICY, "plain");
  assert.deepStrictEqual([plain.role, plain.place, plain.kept, plain.simple], ["api", null, false, true]);
  // Two places are a node that the page does not write.
  assert.strictEqual(watchOf(POLICY, "odd").simple, false);
  for (const [node, simple] of [
    ['behavior role="object" {\n        id segment=3\n    }', true],
    ['behavior role="object" {\n        id query="order id"\n    }', true],
    ['behavior role="object"', false],
    ['behavior role="api" {\n        id segment=3\n    }', false],
    ['behavior role="object" {\n        id segment="3"\n    }', false],
    ['behavior role="object" {\n        id query=3\n    }', false],
    ['behavior role="object" {\n        id segment=3 query="id"\n    }', false],
    ['behavior role="object" {\n        id 3\n    }', false],
    ['behavior role="object" {\n        id segment=3\n        unknown 1\n    }', false],
    ['behavior role="other"', false],
    ['behavior "login"', false],
    ['behavior role="login" mode="x"', false],
  ]) {
    const text = POLICY.replace("    behavior\n", `    ${node}\n`);
    assert.strictEqual(watchOf(text, "plain").simple, simple, node);
  }
});

check("the text of a node quotes what a person typed", () => {
  assert.strictEqual(watchText({ role: "api" }), 'behavior role="api"');
  assert.strictEqual(watchText({ role: "login" }, "  "), '  behavior role="login"');
  assert.strictEqual(watchText({ role: "object", place: "segment", value: " 3 " }), 'behavior role="object" {\n    id segment=3\n}');
  assert.strictEqual(watchText({ role: "object", place: "query", value: "id" }, "    "), '    behavior role="object" {\n        id query="id"\n    }');
  // A name with a quote or a brace stays one string, and a segment is a number whatever was typed.
  const hostile = 'x" } route "evil" { upstream "u';
  const text = changeRoute(POLICY, "orders", { watch: { role: "object", place: "query", value: hostile } });
  assert.strictEqual(readRoutes(text).length, readRoutes(POLICY).length);
  assert.strictEqual(watchOf(text, "orders").value, hostile);
  assert.strictEqual(watchText({ role: "object", place: "segment", value: '3 } route "evil" {' }), 'behavior role="object" {\n    id segment=0\n}');
});

check("the place of an ID is checked before it is written", () => {
  for (const value of ["1", "3", "16", " 7 "]) assert.strictEqual(watchProblem({ place: "segment", value }), "", value);
  for (const value of ["", "0", "17", "-1", "1.5", "3a", "003", "three"]) assert.notStrictEqual(watchProblem({ place: "segment", value }), "", value);
  for (const value of ["id", "order_id", "a".repeat(WATCH.query), "x[]"]) assert.strictEqual(watchProblem({ place: "query", value }), "", value);
  for (const value of ["", " ", "a b", "a".repeat(WATCH.query + 1), "caf\u00e9", "a\tb"]) assert.notStrictEqual(watchProblem({ place: "query", value }), "", value);
  assert.deepStrictEqual(WATCH.roles.map(([key]) => key), ["", "api", "login", "object"]);
});

check("a change of the role writes the node and nothing else", () => {
  const object = changeRoute(POLICY, "orders", { watch: { role: "object", place: "segment", value: "3" } });
  assert.strictEqual(object, POLICY.replace("        level 5\n    }\n}", '        level 5\n    }\n    behavior role="object" {\n        id segment=3\n    }\n}'));
  assert.deepStrictEqual([watchOf(object, "orders").role, watchOf(object, "orders").place, watchOf(object, "orders").value], ["object", "segment", "3"]);
  // The same choice again changes no byte.
  assert.strictEqual(changeRoute(object, "orders", { watch: { role: "object", place: "segment", value: "3" } }), object);
  assert.strictEqual(changeRoute(object, "orders", { watch: { role: "object", place: "segment", value: " 3 " } }), object);
  // Another place, another role, and back to nothing.
  const query = changeRoute(object, "orders", { watch: { role: "object", place: "query", value: "id" } });
  assert.deepStrictEqual([watchOf(query, "orders").place, watchOf(query, "orders").value], ["query", "id"]);
  const api = changeRoute(query, "orders", { watch: { role: "api", place: "segment", value: "" } });
  assert.strictEqual(watchOf(api, "orders").role, "api");
  assert.strictEqual(changeRoute(api, "orders", { watch: null }), POLICY);
  assert.strictEqual(changeRoute(POLICY, "orders", { watch: null }), POLICY);
  // No other route moved in any of them.
  for (const text of [object, query, api]) {
    for (const id of ["login", "plain", "odd"]) assert.deepStrictEqual(watchOf(text, id) && { ...watchOf(text, id), start: 0, end: 0 }, { ...watchOf(POLICY, id), start: 0, end: 0 });
  }
});

check("a login route keeps its account while it stays a login route", () => {
  assert.strictEqual(changeRoute(POLICY, "login", { watch: { role: "login", place: "segment", value: "" } }), POLICY);
  const api = changeRoute(POLICY, "login", { watch: { role: "api" } });
  assert(!api.includes("account json") && !api.includes("failure-status"));
  assert.strictEqual(watchOf(api, "login").role, "api");
  const none = changeRoute(POLICY, "login", { watch: null });
  assert.strictEqual(watchOf(none, "login"), null);
  assert(none.includes('route "plain"') && none.includes("    behavior\n"));
});

check("a node that the page does not read is never written", () => {
  refused(() => changeRoute(POLICY, "odd", { watch: { role: "api" } }), /does not write/);
  refused(() => changeRoute(POLICY, "odd", { watch: null }), /does not write/);
  // The rest of such a route still changes, and the node stays.
  const moved = changeRoute(POLICY, "odd", { onError: "fail-closed" });
  assert(moved.includes('        id segment=2\n        id query="id"\n'));
});

check("a new route can be watched from the start", () => {
  const route = { id: "items", host: "shop.example.com", path: null, prefix: "/v1/items/", methods: [], upstream: "app", onError: "fail-closed" };
  const made = addRoute(POLICY, route, [watchText({ role: "object", place: "segment", value: "3" })]);
  const items = readRoutes(made).find((one) => one.id === "items");
  assert.deepStrictEqual([items.behavior.role, items.behavior.place, items.behavior.value, items.behavior.simple], ["object", "segment", "3", true]);
  assert.strictEqual(readRoutes(made).length, readRoutes(POLICY).length + 1);
});

// Given objects: the kind of the object that an ID names, and the
// places of the answers of a route that name objects.
check("a route says what its answers give and what kind its ID names", () => {
  const spec = { role: "object", place: "segment", value: "3", kind: " order ", gives: [{ kind: "invoice", json: " /invoices/*/id " }] };
  assert.strictEqual(watchText(spec), 'behavior role="object" {\n    id segment=3 kind="order"\n    gives "invoice" json="/invoices/*/id"\n}');
  assert.strictEqual(watchText({ role: "api", kind: "order", gives: [{ kind: "order", json: "/items/*/id" }] }), 'behavior role="api" {\n    gives "order" json="/items/*/id"\n}');
  // A sign-in route writes neither, and a kind belongs to an ID.
  assert.strictEqual(watchText({ role: "login", kind: "order", gives: [{ kind: "order", json: "/id" }] }), 'behavior role="login"');
  const made = changeRoute(POLICY, "orders", { watch: spec });
  const read = watchOf(made, "orders");
  assert.deepStrictEqual([read.simple, read.kind, read.gives], [true, "order", [{ kind: "invoice", json: "/invoices/*/id" }]]);
  // The same again changes no byte, and each part changes by itself.
  assert.strictEqual(changeRoute(made, "orders", { watch: spec }), made);
  const renamed = changeRoute(made, "orders", { watch: { ...spec, kind: "" } });
  assert.deepStrictEqual([watchOf(renamed, "orders").kind, watchOf(renamed, "orders").gives.length], ["", 1]);
  const emptied = changeRoute(made, "orders", { watch: { ...spec, gives: [] } });
  assert.deepStrictEqual([watchOf(emptied, "orders").kind, watchOf(emptied, "orders").gives], ["order", []]);
  assert.strictEqual(changeRoute(emptied, "orders", { watch: null }), POLICY);
  // A text that would end the node is written as a text.
  const hostile = '/a" } route "evil" {';
  const kept = changeRoute(POLICY, "orders", { watch: { role: "api", gives: [{ kind: "order", json: hostile }] } });
  assert.strictEqual(readRoutes(kept).length, readRoutes(POLICY).length);
  assert.strictEqual(watchOf(kept, "orders").gives[0].json, hostile);
});

check("a node with objects that the page does not write is left alone", () => {
  const cases = [
    ['behavior role="api" {\n        gives "order" json="/items/*/id"\n    }', true],
    ['behavior role="object" {\n        id segment=3 kind="order"\n    }', true],
    ['behavior role="object" {\n        id segment=3 kind=3\n    }', false],
    ['behavior role="object" {\n        id kind="order"\n    }', false],
    ['behavior role="api" {\n        gives "order"\n    }', false],
    ['behavior role="api" {\n        gives json="/id"\n    }', false],
    ['behavior role="api" {\n        gives "order" json=3\n    }', false],
    ['behavior role="api" {\n        gives "order" json="/id" more="x"\n    }', false],
    ['behavior role="login" {\n        gives "order" json="/id"\n    }', false],
    [`behavior role="api" {\n${'        gives "order" json="/id"\n'.repeat(WATCH.gives + 1)}    }`, false],
  ];
  for (const [node, simple] of cases) {
    const text = POLICY.replace("    behavior\n", `    ${node}\n`);
    assert.strictEqual(watchOf(text, "plain").simple, simple, node);
  }
});

check("the checks of a kind and of a pointer are the ones of the compiler", () => {
  for (const value of ["order", "o", "9lives", "line-item", "a".repeat(WATCH.kind)]) assert.strictEqual(kindProblem(value), "", value);
  for (const value of ["", "Order", "-order", "line_item", "a b", "a".repeat(WATCH.kind + 1)]) assert.notStrictEqual(kindProblem(value), "", value);
  for (const value of ["/id", "/items/*/id", "/a~1b/~0", "/0/id", `/${"a".repeat(WATCH.step)}`, "/a/b/c/d/e/f/g/h"]) assert.strictEqual(pointerProblem(value), "", value);
  for (const value of ["", "id", "/", "/items//id", "/a~2", "/a~", `/${"a".repeat(WATCH.step + 1)}`, "/a/b/c/d/e/f/g/h/i", "/a\tb"]) assert.notStrictEqual(pointerProblem(value), "", value);
  const place = { kind: "order", json: "/items/*/id" };
  assert.strictEqual(givenProblem({ role: "api", gives: [place] }), "");
  assert.strictEqual(givenProblem({ role: "object", kind: "", gives: [] }), "");
  assert.notStrictEqual(givenProblem({ role: "object", kind: "Order", gives: [] }), "");
  assert.notStrictEqual(givenProblem({ role: "api", gives: [place, { ...place }] }), "");
  assert.notStrictEqual(givenProblem({ role: "api", gives: [{ kind: "order", json: "items" }] }), "");
  // What a role does not write is not checked.
  assert.strictEqual(givenProblem({ role: "login", kind: "Order", gives: [{ kind: "", json: "" }] }), "");
  assert.strictEqual(givenProblem({ role: "api", kind: "Order", gives: [] }), "");
});

// Prompts: where a request of a route carries text for a model, and
// where a stream of its answers carries the text of one.
check("a route says where its prompt stands, and gets a body to read it from", () => {
  const spec = { role: "api", prompt: [" /messages/*/content ", "/prompt"], answer: ["/choices/*/delta/content"] };
  assert.strictEqual(watchText(spec), 'behavior role="api" {\n    prompt json="/messages/*/content"\n    prompt json="/prompt"\n    answer json="/choices/*/delta/content"\n}');
  const made = changeRoute(POLICY, "orders", { watch: spec });
  const read = watchOf(made, "orders");
  assert.deepStrictEqual([read.simple, read.prompt, read.answer], [true, ["/messages/*/content", "/prompt"], ["/choices/*/delta/content"]]);
  // The route read no body, so it has the section now, before the node and once.
  assert(made.includes(`    ${PROMPT_BODY.replace(/\n/g, "\n    ")}\n    behavior role="api" {`), made);
  assert.strictEqual(changeRoute(made, "orders", { watch: spec }), made);
  const fewer = changeRoute(made, "orders", { watch: { ...spec, answer: [] } });
  assert.deepStrictEqual([watchOf(fewer, "orders").answer, fewer.split("body content-type").length], [[], 2]);
  // A node that was there is written anew with the section before it, and every other route stays.
  const plain = changeRoute(POLICY, "plain", { watch: { role: "api", prompt: ["/prompt"] } });
  assert(plain.includes(`    ${PROMPT_BODY.replace(/\n/g, "\n    ")}\n    behavior role="api" {\n        prompt json="/prompt"\n    }\n}`), plain);
  assert.strictEqual(plain.slice(0, plain.indexOf('route "plain"')), POLICY.slice(0, POLICY.indexOf('route "plain"')));
  // A route with a body keeps the one that it has.
  const bodied = POLICY.replace('    behavior\n', '    body content-type="application/json" {\n        max-bytes 4096\n    }\n    behavior\n');
  const kept = changeRoute(bodied, "plain", { watch: { role: "api", prompt: ["/prompt"] } });
  assert.deepStrictEqual([kept.split("body content-type").length, kept.includes("max-bytes 4096"), kept.includes("1048576")], [2, true, false]);
  // A sign-in route takes none here, so its account and its statuses stay.
  assert.strictEqual(changeRoute(POLICY, "login", { watch: { role: "login", prompt: ["/prompt"] } }), POLICY);
  assert.strictEqual(watchText({ role: "login", prompt: ["/prompt"], answer: ["/text"] }), 'behavior role="login"');
  // A new route gets the section from the form, and a text that would end the node is written as a text.
  const fresh = addRoute(POLICY, { id: "chat", host: "shop.example.com", path: "/v1/chat", prefix: null, methods: ["POST"], upstream: "app", onError: "fail-closed" }, [PROMPT_BODY, watchText(spec)]);
  assert.deepStrictEqual(watchOf(fresh, "chat").prompt, ["/messages/*/content", "/prompt"]);
  const hostile = '/a" } route "evil" {';
  const safe = changeRoute(POLICY, "orders", { watch: { role: "api", prompt: [hostile] } });
  assert.deepStrictEqual([readRoutes(safe).length, watchOf(safe, "orders").prompt], [readRoutes(POLICY).length, [hostile]]);
});

check("the places of a prompt are checked as the compiler checks them", () => {
  assert.strictEqual(textsProblem({ role: "api", prompt: ["/messages/*/content"], answer: ["/choices/*/delta/content"] }), "");
  assert.strictEqual(textsProblem({ role: "api" }), "");
  assert.notStrictEqual(textsProblem({ role: "api", prompt: ["messages"] }), "");
  assert.notStrictEqual(textsProblem({ role: "api", prompt: ["/a", " /a "] }), "");
  assert.notStrictEqual(textsProblem({ role: "api", prompt: ["/a"], answer: ["/b", "/b"] }), "");
  assert.notStrictEqual(textsProblem({ role: "api", answer: ["/text"] }), "");
  assert.notStrictEqual(textsProblem({ role: "api", prompt: Array.from({ length: WATCH.texts + 1 }, (_, at) => `/p${at}`) }), "");
  assert.strictEqual(textsProblem({ role: "api", prompt: Array.from({ length: WATCH.texts }, (_, at) => `/p${at}`) }), "");
  // The same place may carry the prompt and the answer, and a sign-in route writes neither.
  assert.strictEqual(textsProblem({ role: "api", prompt: ["/text"], answer: ["/text"] }), "");
  assert.strictEqual(textsProblem({ role: "login", prompt: ["bad"], answer: ["bad"] }), "");
  const cases = [
    ['behavior role="api" {\n        prompt json="/prompt"\n        answer json="/text"\n    }', true],
    ['behavior role="api" {\n        prompt "/prompt"\n    }', false],
    ['behavior role="api" {\n        prompt json=3\n    }', false],
    ['behavior role="api" {\n        prompt json="/prompt" more="x"\n    }', false],
    ['behavior role="login" {\n        prompt json="/prompt"\n    }', false],
    [`behavior role="api" {\n${Array.from({ length: WATCH.texts + 1 }, (_, at) => `        prompt json="/p${at}"\n`).join("")}    }`, false],
  ];
  for (const [node, simple] of cases) {
    const text = POLICY.replace("    behavior\n", `    ${node}\n`);
    assert.strictEqual(watchOf(text, "plain").simple, simple, node);
  }
  assert.strictEqual(readsPrompts(POLICY), false);
  assert.strictEqual(readsPrompts(`behavior {\n    mode "shadow"\n    prompts\n}\n${POLICY}`), true);
});

// The block of the policy itself: whom the layer counts, and the signal of
// a subject. The dialog of the Settings page writes it with these.
const { FACTOR, GIVEN, ORDER, PROMPTS, SHAPES, SIGNALS, applyBehavior, behaviorFromModel, behaviorText, checkBehavior, mergeOrder, orderRoutes, shapesOf, sweepOf } = await import(ui("policy-blocks.js"));
const blockOf = (model, change = () => {}) => {
  const state = behaviorFromModel(model);
  change(state);
  return state;
};
const turnOn = (state, id, more = {}) => Object.assign(state.signals.find((one) => one.id === id), { on: true }, more);
const PLAIN = { behavior: { signals: [{ id: "enumeration", window: "5m", "min-samples": 20, distinct: 15, weight: 40 }] } };
const KINDS = { behavior: { entities: [{ kind: "ip" }, { kind: "network", factor: 6 }, { kind: "subject" }], signals: [{ id: "identity-change", window: "2h", distinct: 5, weight: 70 }] } };

check("the node of the given objects is kept, and written with what differs from its defaults", () => {
  const none = blockOf(PLAIN);
  assert.deepStrictEqual(none.given, { on: false, keep: GIVEN.keep, memory: GIVEN.memory, bytes: GIVEN.bytes, by: "address", name: "", uses: 0 });
  assert(!behaviorText(none).includes("given"));
  const plain = blockOf({ behavior: { ...PLAIN.behavior, given: {} } });
  assert(behaviorText(plain).includes('    mode "shadow"\n    given\n\n    signal'), behaviorText(plain));
  assert.deepStrictEqual(checkBehavior(plain), {});
  const full = blockOf({ behavior: { ...PLAIN.behavior, given: { keep: "12h", memory: 8, "max-bytes": 65536, holder: { cookie: "session" } } } });
  assert.deepStrictEqual([full.given.by, full.given.name], ["cookie", "session"]);
  assert(behaviorText(full).includes('    given keep="12h" memory=8 max-bytes=65536 {\n        holder cookie="session"\n    }\n'), behaviorText(full));
  const header = blockOf({ behavior: { ...PLAIN.behavior, given: { holder: { header: "x-session" } } } });
  assert(behaviorText(header).includes('    given {\n        holder header="x-session"\n    }\n'), behaviorText(header));
  // The bounds of the compiler.
  const wrong = (change) => Object.keys(checkBehavior(blockOf({ behavior: { ...PLAIN.behavior, given: {} } }, (s) => change(s.given))));
  assert.deepStrictEqual(wrong((g) => (g.keep = "30s")), ["given-keep"]);
  assert.deepStrictEqual(wrong((g) => (g.keep = "169h")), ["given-keep"]);
  assert.deepStrictEqual(wrong((g) => (g.memory = 0)), ["given-memory"]);
  assert.deepStrictEqual(wrong((g) => (g.memory = 1025)), ["given-memory"]);
  assert.deepStrictEqual(wrong((g) => (g.bytes = 1023)), ["given-bytes"]);
  assert.deepStrictEqual(wrong((g) => (g.bytes = "")), ["given-bytes"]);
  assert.deepStrictEqual(wrong((g) => Object.assign(g, { by: "cookie", name: "" })), ["given-name"]);
  assert.deepStrictEqual(wrong((g) => Object.assign(g, { by: "cookie", name: "a b" })), ["given-name"]);
  assert.deepStrictEqual(wrong((g) => Object.assign(g, { by: "header", name: "Cookie" })), ["given-name"]);
  assert.deepStrictEqual(wrong((g) => Object.assign(g, { by: "header", name: "x-session" })), []);
  // A route that gives or asks needs the node: the form says so before the compiler does.
  const routes = [{ id: "list", behavior: { role: "api", gives: [{ kind: "order", json: "/items/*/id" }] } }, { id: "one", behavior: { role: "object", id: { segment: 3, kind: "order" } } }, { id: "other", behavior: { role: "api" } }];
  const used = blockOf({ ...PLAIN, routes });
  assert.strictEqual(used.given.uses, 2);
  assert.deepStrictEqual(Object.keys(checkBehavior(used)), ["given"]);
  used.given.on = true;
  assert.deepStrictEqual(checkBehavior(used), {});
});

check("the node of the prompts is kept, and written with what differs from its defaults", () => {
  const none = blockOf(PLAIN);
  assert.deepStrictEqual(none.prompts, { on: false, keep: PROMPTS.keep, tries: PROMPTS.tries, window: PROMPTS.window, asked: "", answered: "", refuse: false, cut: false, by: "none", name: "", marks: "", uses: 0 });
  assert(!behaviorText(none).includes("prompts"));
  const plain = blockOf({ behavior: { ...PLAIN.behavior, prompts: {} } });
  assert(behaviorText(plain).includes('    mode "shadow"\n    prompts\n\n    signal'), behaviorText(plain));
  assert.deepStrictEqual(checkBehavior(plain), {});
  const model = { keep: "1h", tries: 5, window: "5m", asked: 200000, answered: 2000000, over: "refuse", leak: "cut", holder: { cookie: "session" }, marks: ["kept-apart-7f3a9c41d2e8", "another-mark-0001-of-it"] };
  const full = blockOf({ behavior: { ...PLAIN.behavior, prompts: model } });
  assert.deepStrictEqual([full.prompts.by, full.prompts.name, full.prompts.refuse, full.prompts.cut, full.prompts.marks], ["cookie", "session", true, true, "kept-apart-7f3a9c41d2e8\nanother-mark-0001-of-it"]);
  assert(behaviorText(full).includes('    prompts keep="1h" tries=5 window="5m" asked=200000 answered=2000000 over="refuse" leak="cut" {\n        holder cookie="session"\n        marks "kept-apart-7f3a9c41d2e8" "another-mark-0001-of-it"\n    }\n'), behaviorText(full));
  assert.deepStrictEqual(checkBehavior(full), {});
  // A choice that has nothing to act on is not written: the compiler refuses it.
  const idle = blockOf({ behavior: { ...PLAIN.behavior, prompts: {} } }, (s) => Object.assign(s.prompts, { refuse: true, cut: true }));
  assert(behaviorText(idle).includes("    prompts\n"), behaviorText(idle));
  const one = blockOf({ behavior: { ...PLAIN.behavior, prompts: {} } }, (s) => Object.assign(s.prompts, { refuse: true, cut: true, answered: "4096" }));
  assert(behaviorText(one).includes('    prompts answered=4096 over="refuse"\n'), behaviorText(one));
  // The node comes after the one of the shapes, and the routes that use it keep it on.
  const both = blockOf({ behavior: { ...PLAIN.behavior, shapes: {}, prompts: { holder: { header: "x-session" } } } });
  assert(behaviorText(both).includes('    shapes\n    prompts {\n        holder header="x-session"\n    }\n'), behaviorText(both));
  const used = blockOf({ ...PLAIN, routes: [{ id: "chat", behavior: { role: "api", prompt: [{ json: "/prompt" }] } }, { id: "other", behavior: { role: "api" } }] });
  assert.strictEqual(used.prompts.uses, 1);
  assert.deepStrictEqual(Object.keys(checkBehavior(used)), ["prompts"]);
  // The bounds of the compiler.
  const wrong = (change) => Object.keys(checkBehavior(blockOf({ behavior: { ...PLAIN.behavior, prompts: {} } }, (s) => change(s.prompts))));
  assert.deepStrictEqual(wrong((p) => (p.keep = "59s")), ["prompts-keep"]);
  assert.deepStrictEqual(wrong((p) => (p.keep = "25h")), ["prompts-keep"]);
  assert.deepStrictEqual(wrong((p) => (p.window = "9s")), ["prompts-window"]);
  assert.deepStrictEqual(wrong((p) => (p.window = "31m")), ["prompts-window"]);
  assert.deepStrictEqual(wrong((p) => Object.assign(p, { keep: "1h", window: "1h" })), []);
  assert.deepStrictEqual(wrong((p) => (p.tries = 2)), ["prompts-tries"]);
  assert.deepStrictEqual(wrong((p) => (p.tries = 1001)), ["prompts-tries"]);
  assert.deepStrictEqual(wrong((p) => (p.asked = "1023")), ["prompts-asked"]);
  assert.deepStrictEqual(wrong((p) => (p.answered = "1073741825")), ["prompts-answered"]);
  assert.deepStrictEqual(wrong((p) => Object.assign(p, { asked: "1024", answered: "1073741824" })), []);
  assert.deepStrictEqual(wrong((p) => Object.assign(p, { by: "cookie", name: "a b" })), ["prompts-name"]);
  assert.deepStrictEqual(wrong((p) => Object.assign(p, { by: "header", name: "Cookie" })), ["prompts-name"]);
  assert.deepStrictEqual(wrong((p) => (p.marks = "short")), ["prompts-marks"]);
  assert.deepStrictEqual(wrong((p) => (p.marks = "aaaaaaaaaaaaaaaaaaaa")), ["prompts-marks"]);
  assert.deepStrictEqual(wrong((p) => (p.marks = "kept apart 7f3a9c41d2e8")), ["prompts-marks"]);
  assert.deepStrictEqual(wrong((p) => (p.marks = "kept-apart-7f3a9c41d2e8 KEPT-APART-7F3A9C41D2E8")), ["prompts-marks"]);
  assert.deepStrictEqual(wrong((p) => (p.marks = Array.from({ length: 17 }, (_, at) => `mark-of-the-policy-${String(at).padStart(4, "0")}`).join("\n"))), ["prompts-marks"]);
  assert.deepStrictEqual(wrong((p) => (p.marks = Array.from({ length: 16 }, (_, at) => `mark-of-the-policy-${String(at).padStart(4, "0")}`).join("\n"))), []);
});

check("the node of the shapes is kept, and written with what differs from its defaults", () => {
  const none = blockOf(PLAIN);
  assert.deepStrictEqual(none.shapes, { on: false, keep: SHAPES.keep, many: SHAPES.many, share: SHAPES.share, header: "", by: "none", name: "", listed: "" });
  assert(!behaviorText(none).includes("shapes"));
  const plain = blockOf({ behavior: { ...PLAIN.behavior, shapes: {} } });
  assert(behaviorText(plain).includes('    mode "shadow"\n    shapes\n\n    signal'), behaviorText(plain));
  assert.deepStrictEqual(checkBehavior(plain), {});
  const model = { keep: "2h", many: 40, share: 10, header: "x-client-shape", holder: { cookie: "session" }, listed: ["3f9a0c1d22b4e6f8", "00000000000000ff"] };
  const full = blockOf({ behavior: { ...PLAIN.behavior, shapes: model } });
  assert.deepStrictEqual([full.shapes.by, full.shapes.name, full.shapes.listed], ["cookie", "session", "3f9a0c1d22b4e6f8\n00000000000000ff"]);
  assert(behaviorText(full).includes('    shapes keep="2h" many=40 share=10 header="x-client-shape" {\n        holder cookie="session"\n        listed "3f9a0c1d22b4e6f8" "00000000000000ff"\n    }\n'), behaviorText(full));
  assert.deepStrictEqual(checkBehavior(full), {});
  // A list alone, with any space between its shapes, and the name of the header in small letters.
  const listed = blockOf({ behavior: { ...PLAIN.behavior, shapes: {} } }, (s) => Object.assign(s.shapes, { listed: " 3f9a0c1d22b4e6f8, 00000000000000ff\n", header: "X-Edge-Shape" }));
  assert.deepStrictEqual(shapesOf(listed.shapes.listed), ["3f9a0c1d22b4e6f8", "00000000000000ff"]);
  assert(behaviorText(listed).includes('    shapes header="x-edge-shape" {\n        listed "3f9a0c1d22b4e6f8" "00000000000000ff"\n    }\n'), behaviorText(listed));
  // The node comes after the one of the given objects.
  const both = blockOf({ behavior: { ...PLAIN.behavior, given: {}, shapes: { holder: { header: "x-session" } } } });
  assert(behaviorText(both).includes('    given\n    shapes {\n        holder header="x-session"\n    }\n'), behaviorText(both));
  // The bounds of the compiler.
  const wrong = (change) => Object.keys(checkBehavior(blockOf({ behavior: { ...PLAIN.behavior, shapes: {} } }, (s) => change(s.shapes))));
  assert.deepStrictEqual(wrong((s) => (s.keep = "9m")), ["shapes-keep"]);
  assert.deepStrictEqual(wrong((s) => (s.keep = "25h")), ["shapes-keep"]);
  assert.deepStrictEqual(wrong((s) => (s.many = 9)), ["shapes-many"]);
  assert.deepStrictEqual(wrong((s) => (s.many = 151)), ["shapes-many"]);
  assert.deepStrictEqual(wrong((s) => (s.share = 0)), ["shapes-share"]);
  assert.deepStrictEqual(wrong((s) => (s.share = 51)), ["shapes-share"]);
  assert.deepStrictEqual(wrong((s) => (s.header = "x shape")), ["shapes-header"]);
  assert.deepStrictEqual(wrong((s) => (s.header = "User-Agent")), ["shapes-header"]);
  assert.deepStrictEqual(wrong((s) => (s.header = "x-client-shape")), []);
  assert.deepStrictEqual(wrong((s) => Object.assign(s, { by: "cookie", name: "a b" })), ["shapes-name"]);
  assert.deepStrictEqual(wrong((s) => Object.assign(s, { by: "header", name: "Cookie" })), ["shapes-name"]);
  assert.deepStrictEqual(wrong((s) => (s.listed = "3F9A0C1D22B4E6F8")), ["shapes-listed"]);
  assert.deepStrictEqual(wrong((s) => (s.listed = "3f9a0c1d22b4e6f")), ["shapes-listed"]);
  assert.deepStrictEqual(wrong((s) => (s.listed = "0000000000000000")), ["shapes-listed"]);
  assert.deepStrictEqual(wrong((s) => (s.listed = "3f9a0c1d22b4e6f8 3f9a0c1d22b4e6f8")), ["shapes-listed"]);
  assert.deepStrictEqual(wrong((s) => (s.listed = Array.from({ length: 65 }, (_, at) => (at + 1).toString(16).padStart(16, "0")).join("\n"))), ["shapes-listed"]);
  assert.deepStrictEqual(wrong((s) => (s.listed = Array.from({ length: 64 }, (_, at) => (at + 1).toString(16).padStart(16, "0")).join("\n"))), []);
});

check("a block that names no kind of client counts the address and writes none", () => {
  const state = blockOf(PLAIN);
  assert.deepStrictEqual(state.entities, { ip: true, network: false, factor: FACTOR.usual, subject: false });
  const text = behaviorText(state);
  assert(!text.includes("entity \""), text);
  assert(text.includes('    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=40'), text);
  assert.deepStrictEqual(checkBehavior(state), {});
  // A policy without the block starts the same way.
  assert.deepStrictEqual(blockOf({}).entities, state.entities);
});

check("the kinds of client are read and written with the factor", () => {
  const state = blockOf(KINDS);
  assert.deepStrictEqual(state.entities, { ip: true, network: true, factor: 6, subject: true });
  const text = behaviorText(state);
  assert(text.includes('    mode "shadow"\n    entity "ip"\n    entity "network" factor=6\n    entity "subject"\n\n    signal'), text);
  // The usual factor is not written, and an address that is not counted is not named.
  const usual = behaviorText(blockOf(KINDS, (s) => Object.assign(s.entities, { ip: false, factor: FACTOR.usual })));
  assert(usual.includes('    mode "shadow"\n    entity "network"\n    entity "subject"\n'), usual);
  assert(!usual.includes('entity "ip"') && !usual.includes("factor="), usual);
  // The address alone, named or not, is the block without an entity.
  const alone = behaviorText(blockOf(KINDS, (s) => Object.assign(s.entities, { network: false, subject: false })));
  assert(!alone.includes("entity \""), alone);
});

check("a block for all proxies keeps its scope through the form", () => {
  // A block of one proxy writes no scope, whatever the model says of it.
  for (const scope of [undefined, "local", "fleet", 7]) {
    const state = blockOf({ behavior: { ...PLAIN.behavior, scope } });
    assert.strictEqual(state.scope, "local", String(scope));
    assert(!behaviorText(state).includes("scope"), String(scope));
  }
  // A block for all of them is read, and written right after the mode.
  const shared = blockOf({ behavior: { ...PLAIN.behavior, scope: "global", "on-store-error": "detect" } });
  assert.deepStrictEqual([shared.scope, shared.store], ["global", "detect"]);
  const text = behaviorText(shared);
  assert(text.startsWith('behavior {\n    mode "shadow"\n    scope "global"\n    on-store-error "detect"\n'), text);
  assert.deepStrictEqual(checkBehavior(shared), {});
  // Turning it off in the form takes the node away and keeps the rest.
  const alone = behaviorText(blockOf({ behavior: { ...PLAIN.behavior, scope: "global" } }, (s) => (s.scope = "local")));
  assert.strictEqual(alone, behaviorText(blockOf(PLAIN)));
  // The text replaces the block of the policy and nothing around it.
  const policy = 'schema-version 1\nbehavior {\n    mode "shadow"\n    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=40\n}\nscoring {\n    scope "global"\n}\n';
  const next = applyBehavior(policy, shared);
  assert(next.includes('behavior {\n    mode "shadow"\n    scope "global"\n'), next);
  assert(next.endsWith('scoring {\n    scope "global"\n}\n'), next);
});

check("the signal of a subject has networks and no least samples", () => {
  const known = SIGNALS.find((one) => one.id === "identity-change");
  assert.deepStrictEqual([known.samples, known.distinct, known.least, known.window], [null, 8, 2, "1h"]);
  const state = blockOf(KINDS);
  const line = behaviorText(state).split("\n").find((one) => one.includes("identity-change"));
  assert.strictEqual(line, '    signal "identity-change" window="2h" distinct=5 weight=70');
  assert.deepStrictEqual(checkBehavior(state), {});
  const at = SIGNALS.indexOf(known);
  for (const [distinct, fine] of [[1, false], [2, true], [150, true], [151, false], [2.5, false]]) {
    const problems = checkBehavior(blockOf(KINDS, (s) => turnOn(s, "identity-change", { distinct })));
    assert.strictEqual(problems[`signal-${at}-distinct`], fine ? undefined : "2 to 150.", String(distinct));
  }
  // What it has no field for is not checked.
  const odd = checkBehavior(blockOf(KINDS, (s) => turnOn(s, "identity-change", { samples: "x" })));
  assert.deepStrictEqual(odd, {});
});

check("a block that counts nobody, or a subject signal without subjects, is refused", () => {
  const nobody = checkBehavior(blockOf(KINDS, (s) => Object.assign(s.entities, { ip: false, network: false, subject: false })));
  assert.strictEqual(nobody.entities, "Count at least one kind of client.");
  const unsigned = checkBehavior(blockOf(KINDS, (s) => Object.assign(s.entities, { subject: false })));
  assert.match(unsigned.entities, /One account from many networks.*Count each signed-in subject/);
  // The signal off: the address and the network alone are fine.
  const off = blockOf(KINDS, (s) => {
    s.entities.subject = false;
    s.signals.find((one) => one.id === "identity-change").on = false;
    turnOn(s, "enumeration");
  });
  assert.deepStrictEqual(checkBehavior(off), {});
  for (const [factor, fine] of [[0, false], [1, true], [16, true], [17, false], [2.5, false], ["", false], ["x", false]]) {
    const problems = checkBehavior(blockOf(KINDS, (s) => Object.assign(s.entities, { factor })));
    assert.strictEqual(problems["entity-factor"], fine ? undefined : "1 to 16.", String(factor));
  }
  // A factor is asked for only while networks are counted.
  const unused = checkBehavior(blockOf(KINDS, (s) => Object.assign(s.entities, { network: false, factor: 99 })));
  assert.strictEqual(unused["entity-factor"], undefined);
});

// The signals of exploration: two of them count routes, and the block can count only the routes with a node.
const api = (count) => ({ routes: Array.from({ length: count }, (_, at) => ({ id: `r${at}`, behavior: { role: "api" } })).concat([{ id: "static" }]), behavior: PLAIN.behavior });

check("the signals of exploration are written with what they count", () => {
  const ids = ["route-sweep", "input-probing", "access-probing", "parameter-probing"];
  assert.deepStrictEqual(SIGNALS.slice(-4).map((one) => one.id), ids);
  assert.deepStrictEqual(SIGNALS.slice(-4).map((one) => [one.window, one.samples, one.distinct, one.unit]), [["10m", 16, 8, "Routes"], ["5m", 15, 3, "Routes"], ["5m", 10, 6, "Paths"], ["10m", 40, 40, "Names"]]);
  // A sweep is three fifths of the counted routes and 8 at the least, and never more than there are.
  assert.deepStrictEqual([0, 1, 5, 8, 13, 14, 20, 64].map(sweepOf), [2, 2, 5, 8, 8, 9, 12, 39]);
  const state = blockOf(api(20), (s) => ids.forEach((id) => turnOn(s, id)));
  assert.deepStrictEqual(state.nodes.length, 20);
  const lines = behaviorText(state).split("\n").filter((one) => ids.some((id) => one.includes(`"${id}"`)));
  assert.deepStrictEqual(lines, [
    '    signal "route-sweep" window="10m" min-samples=16 distinct=12 weight=50',
    '    signal "input-probing" window="5m" min-samples=15 distinct=3 weight=50',
    '    signal "access-probing" window="5m" min-samples=10 distinct=6 weight=50',
    '    signal "parameter-probing" window="10m" min-samples=40 distinct=40 weight=50',
  ]);
  assert.deepStrictEqual(checkBehavior(state), {});
  // What the policy says is kept.
  const kept = behaviorFromModel({ ...api(20), behavior: { signals: [{ id: "route-sweep", window: "2m", "min-samples": 9, distinct: 9, weight: 70 }] } });
  assert(behaviorText(kept).includes('    signal "route-sweep" window="2m" min-samples=9 distinct=9 weight=70'), behaviorText(kept));
});

check("a signal that counts routes cannot ask for more than the block counts", () => {
  const sweep = SIGNALS.findIndex((one) => one.id === "route-sweep");
  const input = SIGNALS.findIndex((one) => one.id === "input-probing");
  for (const [distinct, said] of [[1, "2 to 64."], [2, undefined], [6, undefined], [7, "The policy counts 6 routes. Give more routes a role on the page Domains, or ask for fewer here."], [65, "2 to 64."]]) {
    const problems = checkBehavior(blockOf(api(6), (s) => turnOn(s, "route-sweep", { distinct })));
    assert.strictEqual(problems[`signal-${sweep}-distinct`], said, String(distinct));
  }
  // With six routes the form proposes all six, which the policy can count.
  const few = blockOf(api(6), (s) => turnOn(s, "route-sweep"));
  assert.strictEqual(few.signals[sweep].distinct, 6);
  assert.deepStrictEqual(checkBehavior(few), {});
  const one = checkBehavior(blockOf(api(1), (s) => turnOn(s, "input-probing")));
  assert.strictEqual(one[`signal-${input}-distinct`], "The policy counts 1 route. Give more routes a role on the page Domains, or ask for fewer here.");
  assert.deepStrictEqual(checkBehavior(blockOf(api(1), (s) => turnOn(s, "input-probing", { distinct: 1 }))), {});
  // A sweep is of one client: a block that counts networks alone cannot have it.
  const network = checkBehavior(blockOf(api(20), (s) => (turnOn(s, "route-sweep"), Object.assign(s.entities, { ip: false, network: true }))));
  assert.match(network.entities, /Requests on most of the routes.*counts for an address or a signed-in subject/);
  // The routes that an order names are counted too.
  const ordered = blockOf({ ...api(1), routes: [{ id: "r0", behavior: { role: "api" } }, { id: "home" }, { id: "cart" }] }, (s) => {
    turnOn(s, "unusual-order");
    s.order = { gap: "10m", first: ["home"], after: [{ route: "home", next: ["cart"] }] };
    turnOn(s, "input-probing");
  });
  assert.deepStrictEqual(checkBehavior(ordered), {});
});

// The usual order of the routes, which the block carries with its signal.
const SHOP = ["home", "catalog", "item", "cart"].map((id) => ({ id }));
const ORDERED = { routes: SHOP, behavior: { order: { gap: "5m", first: ["home"], after: [{ route: "home", next: ["catalog"] }, { route: "catalog", next: ["catalog", "item"] }] }, signals: [{ id: "unusual-order", window: "10m", "min-samples": 5, weight: 40 }] } };

check("the order of the routes is read and written with its signal", () => {
  const known = SIGNALS.find((one) => one.id === "unusual-order");
  assert.deepStrictEqual([known.id, known.window, known.samples, known.distinct, known.order], ["unusual-order", "10m", 5, null, true]);
  const state = blockOf(ORDERED);
  assert.deepStrictEqual(state.order, ORDERED.behavior.order);
  assert.deepStrictEqual(state.routes, ["home", "catalog", "item", "cart"]);
  assert.deepStrictEqual(checkBehavior(state), {});
  const text = behaviorText(state);
  assert(text.includes('\n    order gap="5m" {\n        first "home"\n        after "home" "catalog"\n        after "catalog" "catalog" "item"\n    }\n    signal "unusual-order" window="10m" min-samples=5 weight=40\n}'), text);
  // The usual gap is not written, and an order whose signal is off is not written at all.
  assert(behaviorText(blockOf(ORDERED, (s) => (s.order.gap = ORDER.gap))).includes("\n    order {\n"));
  const off = blockOf(ORDERED, (s) => {
    s.signals.find((one) => one.id === "unusual-order").on = false;
    turnOn(s, "enumeration");
  });
  assert(!behaviorText(off).includes("order") && !behaviorText(off).includes("first"), behaviorText(off));
  assert.deepStrictEqual(checkBehavior(off), {});
  // A policy without an order starts with an empty one, and a block without the signal says nothing of it.
  assert.deepStrictEqual(blockOf(PLAIN).order, { gap: "10m", first: [], after: [] });
  assert(!behaviorText(blockOf(PLAIN)).includes("order"));
  // A name is text of the policy and never more than a quoted word.
  const odd = behaviorText(blockOf(ORDERED, (s) => s.order.first.push('x" }\nroute "evil')));
  assert(odd.includes('first "home" "x\\" }\\nroute \\"evil"\n'), odd);
});

check("an order needs a start, routes of the policy and something after each step", () => {
  const wrongOf = (change) => checkBehavior(blockOf(ORDERED, change));
  assert.strictEqual(wrongOf((s) => (s.order.first = []))["order-first"], "Name a route that a visit starts with.");
  assert.match(wrongOf((s) => s.order.first.push("gone"))["order-first"], /"gone" is no route of the policy/);
  assert.match(wrongOf((s) => s.order.after[1].next.push("gone"))["order-first"], /"gone" is no route/);
  assert.strictEqual(wrongOf((s) => (s.order.after[1].next = []))["order-after-1"], "Name a route that follows, or remove the step.");
  for (const [gap, fine] of [["1s", true], ["24h", true], ["900ms", false], ["25h", false], ["1250ms", false], ["soon", false], ["", false]]) {
    assert.strictEqual(wrongOf((s) => (s.order.gap = gap))["order-gap"], fine ? undefined : "1s to 24h.", gap);
  }
  // At most 64 routes, each counted once.
  const many = (count) => (s) => {
    s.routes = Array.from({ length: count }, (_, at) => `page-${at}`);
    s.order = { gap: "10m", first: [...s.routes], after: [{ route: "page-0", next: ["page-0", "page-1"] }] };
  };
  assert.deepStrictEqual(wrongOf(many(64)), {});
  assert.strictEqual(wrongOf(many(65))["order-first"], "An order names at most 64 routes.");
  assert.strictEqual(orderRoutes(blockOf(ORDERED).order).join(), "home,catalog,item");
  // The order is of an address or of a subject, never of a network alone.
  const network = wrongOf((s) => Object.assign(s.entities, { ip: false, network: true, subject: false }));
  assert.match(network.entities, /Requests out of the usual order.*an address or a signed-in subject/);
  assert.deepStrictEqual(wrongOf((s) => Object.assign(s.entities, { ip: false, subject: true })), {});
  // The signal off: nothing of the order is asked.
  const off = wrongOf((s) => {
    s.signals.find((one) => one.id === "unusual-order").on = false;
    turnOn(s, "enumeration");
    s.order = { gap: "x", first: [], after: [{ route: "gone", next: [] }] };
  });
  assert.deepStrictEqual(off, {});
});

check("a proposal adds what is missing and takes nothing away", () => {
  const order = blockOf(ORDERED).order;
  order.first.push("cart");
  const proposal = { gap: "10m", first: ["home", "catalog"], after: [{ route: "catalog", next: ["item", "cart"] }, { route: "item", next: ["cart"] }] };
  const merged = mergeOrder(order, proposal);
  assert.strictEqual(merged, order);
  assert.deepStrictEqual(merged, { gap: "5m", first: ["home", "cart", "catalog"], after: [{ route: "home", next: ["catalog"] }, { route: "catalog", next: ["catalog", "item", "cart"] }, { route: "item", next: ["cart"] }] });
  // Twice is once, and a proposal of nothing changes nothing.
  assert.deepStrictEqual(mergeOrder(structuredClone(merged), proposal), merged);
  assert.deepStrictEqual(mergeOrder(structuredClone(merged), {}), merged);
});

check("the block is put in the policy and nothing else changes", () => {
  const before = `schema-version 1\nroute "plain" {\n    match path="/"\n    upstream "app"\n    on-engine-error "fail-closed"\n}\n`;
  const made = applyBehavior(before, blockOf(KINDS));
  assert(made.includes(before.trimEnd()), made);
  assert(made.includes('behavior {\n    mode "shadow"\n    entity "ip"\n    entity "network" factor=6\n    entity "subject"\n'), made);
  // Written again from what was written, it is the same text.
  const again = applyBehavior(made, blockOf(KINDS));
  assert.strictEqual(again, made);
});

// The block of the client score, with the campaign and the rhythm.
const { CAMPAIGN, INPUTS, RHYTHM, STAGE_ACTIONS, applyScoring, blankStage, checkScoring, scoringFromModel, scoringText, setStageAction } = await import(ui("policy-blocks.js"));
const scoreOf = (model, change = () => {}) => {
  const state = scoringFromModel(model);
  change(state);
  return state;
};
const SCORED = { behavior: { signals: [{ id: "enumeration" }] }, scoring: { mode: "enforce", "half-life": "5m", scope: "global", network: { whole: true }, subject: {}, campaign: { clients: 4, share: 60 }, inputs: [{ id: "rule-block", weight: 30 }, { id: "enumeration", weight: 60 }, { id: "campaign", weight: 90 }], stages: [{ enter: 200, leave: 80, action: { kind: "detect", reason: "SCORE_WATCH" } }, { enter: 500, leave: 200, action: { kind: "block", reason: "SCORE_BLOCK", status: 403, hold: "5m" } }, { enter: 800, leave: 300, action: { kind: "divert", reason: "SCORE_DIVERT", upstream: "honeypot" } }] } };

check("the form of the client score knows every input but those of a campaign and of a rhythm, which it writes with their nodes", () => {
  assert.strictEqual(INPUTS.length, 38);
  assert.strictEqual(new Set(INPUTS.map((one) => one.id)).size, 38);
  assert(!INPUTS.some((one) => one.id === "campaign" || one.id === "rhythm"));
  // The names are those that the server knows, so a new input of the proxy cannot be missing in the form.
  const source = readFileSync(new URL("../../crates/arkgate-admin/src/judgment.rs", import.meta.url), "utf8");
  const listed = /const INPUTS: \[&str; (\d+)\] = \[([^\]]*)\];/.exec(source);
  const server = [...listed[2].matchAll(/"([a-z0-9-]+)"/g)].map((found) => found[1]);
  assert.strictEqual(server.length, Number(listed[1]));
  assert.deepStrictEqual([...INPUTS.map((one) => one.id), "campaign", "rhythm"].sort(), [...server].sort());
  assert.deepStrictEqual(INPUTS.filter((one) => one.signal).map((one) => one.id), SIGNALS.map((one) => one.id));
});

check("a block of the client score is read and written back as it was", () => {
  const state = scoreOf(SCORED);
  assert.deepStrictEqual(checkScoring(state), {});
  const text = scoringText(state);
  assert.strictEqual(text, [
    "scoring {",
    '    mode "enforce"',
    '    half-life "5m"',
    '    scope "global"',
    "    network whole=#true",
    "    subject",
    "    campaign clients=4 share=60",
    "",
    '    input "rule-block" weight=30',
    '    input "enumeration" weight=60',
    '    input "campaign" weight=90',
    "",
    "    stage enter=200 leave=80 {",
    '        action "detect" reason="SCORE_WATCH"',
    "    }",
    "    stage enter=500 leave=200 {",
    '        action "block" reason="SCORE_BLOCK" status=403 hold="5m"',
    "    }",
    "    stage enter=800 leave=300 {",
    '        action "divert" reason="SCORE_DIVERT" upstream="honeypot" hold="10m"',
    "    }",
    "}",
  ].join("\n"));
  const before = `schema-version 1\nroute "plain" {\n    match path="/"\n    upstream "app"\n    on-engine-error "fail-closed"\n}\n`;
  const made = applyScoring(before, state);
  assert(made.startsWith(before) && made.endsWith(`${text}\n`), made);
  assert.strictEqual(applyScoring(made, state), made);
  // A policy without the block starts as a block in shadow with nothing on.
  const blank = scoreOf({});
  assert.deepStrictEqual([blank.has, blank.mode, blank.life, blank.campaign.on, blank.inputs.some((one) => one.on), blank.stages.length], [false, "shadow", "10m", false, false, 0]);
  assert.strictEqual(checkScoring(blank)["score-inputs"], "Turn at least one input on.");
});

check("a campaign has its bounds, needs an input that counts, and is written with its input", () => {
  const usual = scoreOf(SCORED, (s) => Object.assign(s.campaign, { window: CAMPAIGN.window, clients: CAMPAIGN.clients, samples: CAMPAIGN.samples, share: CAMPAIGN.share }));
  assert(scoringText(usual).includes('    campaign\n\n') && scoringText(usual).includes('input "campaign" weight=90'));
  const off = scoreOf(SCORED, (s) => (s.campaign.on = false));
  assert(!scoringText(off).includes("campaign"));
  for (const [change, key, said] of [
    [{ window: "9s" }, "campaign-window", "10s to 24h."],
    [{ window: "25h" }, "campaign-window", "10s to 24h."],
    [{ clients: 1 }, "campaign-clients", "2 to 100."],
    [{ clients: 101, samples: 200 }, "campaign-clients", "2 to 100."],
    [{ samples: 0 }, "campaign-samples", "1 to 1000000."],
    [{ samples: 3 }, "campaign-samples", "At least as many as the addresses."],
    [{ share: 0 }, "campaign-share", "1 to 100."],
    [{ share: 101 }, "campaign-share", "1 to 100."],
    [{ share: "" }, "campaign-share", "1 to 100."],
    [{ weight: 0 }, "campaign-weight", "1 to 100."],
  ]) {
    assert.strictEqual(checkScoring(scoreOf(SCORED, (s) => Object.assign(s.campaign, change)))[key], said, JSON.stringify(change));
  }
  // A rate limit does not count for a campaign.
  const limits = scoreOf(SCORED, (s) => s.inputs.forEach((one) => (one.on = one.id === "rate-limited")));
  assert.match(checkScoring(limits)["score-inputs"], /a rate limit or a held request does not count/);
  limits.campaign.on = false;
  assert.deepStrictEqual(checkScoring(limits), {});
});

check("a rhythm has its bounds, needs an input that it adds to, and is written with its input", () => {
  const paced = { ...SCORED, scoring: { ...SCORED.scoring, campaign: undefined, rhythm: { run: 20, idle: "2m" }, inputs: [{ id: "rule-block", weight: 30 }, { id: "rhythm", weight: 35 }] } };
  const state = scoreOf(paced);
  assert.deepStrictEqual(state.rhythm, { on: true, run: 20, pause: RHYTHM.pause, idle: "2m", spread: RHYTHM.spread, weight: 35 });
  assert(scoringText(state).includes('    rhythm run=20 idle="2m"\n\n') && scoringText(state).includes('    input "rule-block" weight=30\n    input "rhythm" weight=35\n'));
  assert.deepStrictEqual(checkScoring(state), {});
  // Every value at its default is not written, and a block without the node names no rhythm.
  const usual = scoreOf(paced, (s) => Object.assign(s.rhythm, { run: RHYTHM.run, idle: RHYTHM.idle }));
  assert(scoringText(usual).includes("    rhythm\n\n"));
  const off = scoreOf(paced, (s) => (s.rhythm.on = false));
  assert(!scoringText(off).includes("rhythm"));
  assert.deepStrictEqual([scoreOf(SCORED).rhythm.on, scoreOf(SCORED).rhythm.weight], [false, RHYTHM.weight]);
  for (const [change, key, said] of [
    [{ run: 4 }, "rhythm-run", "5 to 500."],
    [{ run: 501 }, "rhythm-run", "5 to 500."],
    [{ run: "" }, "rhythm-run", "5 to 500."],
    [{ pause: "99ms" }, "rhythm-pause", "100ms to 10s."],
    [{ pause: "11s", idle: "1m" }, "rhythm-pause", "100ms to 10s."],
    [{ idle: "4s" }, "rhythm-idle", "5s to 10m."],
    [{ idle: "11m" }, "rhythm-idle", "5s to 10m."],
    [{ pause: "4s", idle: "7s" }, "rhythm-idle", "At least twice the shortest pause."],
    [{ spread: 401 }, "rhythm-spread", "0 to 400."],
    [{ spread: -1 }, "rhythm-spread", "0 to 400."],
    [{ weight: 0 }, "rhythm-weight", "1 to 100."],
  ]) {
    assert.strictEqual(checkScoring(scoreOf(paced, (s) => Object.assign(s.rhythm, change)))[key], said, JSON.stringify(change));
  }
  assert.deepStrictEqual(checkScoring(scoreOf(paced, (s) => (s.rhythm.spread = 0))), {});
  // A rate limit says how much a client asked for, and a rhythm adds nothing to that.
  const limits = scoreOf(paced, (s) => s.inputs.forEach((one) => (one.on = one.id === "rate-limited")));
  assert.match(checkScoring(limits)["score-inputs"], /A rhythm adds to a request that has another input/);
  limits.rhythm.on = false;
  assert.deepStrictEqual(checkScoring(limits), {});
});

check("an input and a stage have the bounds of the compiler", () => {
  const input = (id, more) => (s) => Object.assign(s.inputs.find((one) => one.id === id), { on: true }, more);
  for (const [weight, fine] of [[0, false], [1, true], [100, true], [101, false], [2.5, false], ["", false]]) {
    assert.strictEqual(checkScoring(scoreOf(SCORED, input("rule-block", { weight })))["input-rule-block-weight"], fine ? undefined : "1 to 100.", String(weight));
  }
  // A signal that the behavior block does not have on, and the signal of a subject without the subject.
  assert.match(checkScoring(scoreOf(SCORED, input("object-spread")))["input-object-spread-weight"], /off in Behavior analysis/);
  const subject = { ...SCORED, behavior: { signals: [{ id: "enumeration" }, { id: "identity-change" }] } };
  assert.strictEqual(checkScoring(scoreOf(subject, input("identity-change")))["input-identity-change-weight"], undefined);
  assert.match(checkScoring(scoreOf(subject, (s) => (input("identity-change")(s), (s.subject.on = false))))["input-identity-change-weight"], /signed-in subject only/);
  const stage = (at, more) => (s) => Object.assign(s.stages[at], more);
  for (const [change, key, said] of [
    [stage(0, { enter: 0 }), "stage-0-enter", "1 to 1000."],
    [stage(1, { enter: 200 }), "stage-1-enter", "Higher than the stage before."],
    [stage(0, { leave: 101 }), "stage-0-leave", "At most half of enter."],
    [stage(1, { leave: 80 }), "stage-1-leave", "Higher than the stage before."],
    [stage(0, { reason: "score" }), "stage-0-reason", "Capital letters, digits and _, such as SCORE_BLOCK."],
    [stage(1, { status: 399 }), "stage-1-status", "400 to 599."],
    [stage(1, { hold: "9s" }), "stage-1-hold", "10s to 24h."],
    [stage(2, { upstream: " " }), "stage-2-upstream", "The name of a honeypot upstream."],
    [(s) => s.stages.push(blankStage(s.stages.at(-1)), blankStage()), "score-stages", "At most 4 stages."],
    [(s) => (s.life = "30s"), "score-life", "1m to 24h."],
  ]) {
    assert.strictEqual(checkScoring(scoreOf(SCORED, change))[key], said, key);
  }
  // A stage that records has no status and no hold to be wrong.
  assert.deepStrictEqual(checkScoring(scoreOf(SCORED, stage(0, { status: 1, hold: "x", upstream: "" }))), {});
  // A new stage enters and leaves above the one before.
  assert.deepStrictEqual([blankStage().enter, blankStage().leave, blankStage({ enter: 200, leave: 80 }).enter, blankStage({ enter: 200, leave: 80 }).leave, blankStage({ enter: 800, leave: 400 }).enter], [200, 80, 400, 160, 1000]);
  assert.deepStrictEqual([blankStage({ enter: 20, leave: 10 }).enter, blankStage({ enter: 20, leave: 10 }).leave, blankStage({ enter: 800, leave: 400 }).leave], [40, 20, 500]);
});

check("a stage that slows and one that answers are read, written back and held to the bounds of the compiler", () => {
  assert.deepStrictEqual(STAGE_ACTIONS.map(([id]) => id), ["detect", "slow", "challenge", "respond", "divert", "block"]);
  const LADDER = { scoring: { mode: "enforce", inputs: [{ id: "trap", weight: 40 }], stages: [
    { enter: 40, leave: 20, action: { kind: "slow", reason: "SCORE_SLOW", delay: "1500ms", jitter: "1s", hold: "5m" } },
    { enter: 120, leave: 40, action: { kind: "respond", reason: "SCORE_ANSWER", status: 200, body: '{"items":[]}\n', "content-type": "application/json; charset=utf-8", hold: "30m" } },
    { enter: 400, leave: 120, action: { kind: "slow", reason: "SCORE_SLOWER" } },
  ] } };
  const state = scoreOf(LADDER);
  assert.deepStrictEqual(checkScoring(state), {});
  assert.deepStrictEqual(scoringText(state).split("\n").filter((line) => line.includes("action ")), [
    '        action "slow" reason="SCORE_SLOW" delay="1500ms" jitter="1s" hold="5m"',
    '        action "respond" reason="SCORE_ANSWER" status=200 body="{\\"items\\":[]}\\n" content-type="application/json; charset=utf-8" hold="30m"',
    '        action "slow" reason="SCORE_SLOWER" delay="2s" hold="10m"',
  ]);
  const wrong = [
    [{ delay: "99ms" }, 0, "stage-0-delay", "100ms to 30s."],
    [{ delay: "31s" }, 0, "stage-0-delay", "100ms to 30s."],
    [{ delay: "soon" }, 0, "stage-0-delay", "100ms to 30s."],
    [{ jitter: "0ms" }, 0, "stage-0-jitter", "1ms to 30s, or empty for none."],
    [{ jitter: "x" }, 0, "stage-0-jitter", "1ms to 30s, or empty for none."],
    [{ delay: "20s", jitter: "11s" }, 0, "stage-0-jitter", "With the wait, at most 30s."],
    [{ status: 199 }, 1, "stage-1-status", "200 to 599."],
    [{ status: 600 }, 1, "stage-1-status", "200 to 599."],
    [{ body: "" }, 1, "stage-1-body", "1 to 4096 bytes. It has 0."],
    [{ body: "é".repeat(2049) }, 1, "stage-1-body", "1 to 4096 bytes. It has 4098."],
    [{ body: "a\u0000b" }, 1, "stage-1-body", "Text only: no control characters."],
    [{ media: "json" }, 1, "stage-1-media", "A media type such as application/json, with at most one parameter."],
    [{ media: "text/html; a=b; c=d" }, 1, "stage-1-media", "A media type such as application/json, with at most one parameter."],
  ];
  for (const [patch, at, key, said] of wrong) {
    assert.deepStrictEqual(checkScoring(scoreOf(LADDER, (s) => Object.assign(s.stages[at], patch))), { [key]: said }, JSON.stringify(patch));
  }
  // A wait and its most more may be 30s together, and a body may be the 4096 bytes.
  assert.deepStrictEqual(checkScoring(scoreOf(LADDER, (s) => Object.assign(s.stages[0], { delay: "20s", jitter: "10s" }))), {});
  assert.deepStrictEqual(checkScoring(scoreOf(LADDER, (s) => Object.assign(s.stages[1], { body: "a".repeat(4096), media: "" }))), {});
  // What the other actions say is not read for these two, and is not written.
  const mixed = scoreOf(LADDER, (s) => Object.assign(s.stages[0], { status: 1, upstream: "", body: "", media: "x" }));
  assert.deepStrictEqual(checkScoring(mixed), {});
  assert(!scoringText(mixed).includes("status=1"));
  // A change of action gives the status that the new one starts from, and keeps one that the operator wrote.
  const fresh = blankStage();
  setStageAction(fresh, "respond");
  assert.deepStrictEqual([fresh.action, fresh.status], ["respond", 200]);
  fresh.status = 404;
  setStageAction(fresh, "block");
  assert.deepStrictEqual([fresh.action, fresh.status], ["block", 404]);
  setStageAction(fresh, "respond");
  assert.strictEqual(fresh.status, 404);
  fresh.status = 302;
  setStageAction(fresh, "block");
  assert.strictEqual(fresh.status, 429);
});

check("a stage that asks for work has its bits, how long the work is good for and a status", () => {
  const model = (action) => ({ scoring: { mode: "enforce", inputs: [{ id: "trap", weight: 40 }], stages: [{ enter: 40, leave: 20, action }] } });
  const usual = scoreOf(model({ kind: "challenge", reason: "SCORE_WORK" }));
  assert.deepStrictEqual([usual.stages[0].bits, usual.stages[0].valid, usual.stages[0].status, usual.stages[0].hold], [18, "5m", 429, "10m"]);
  assert.deepStrictEqual(checkScoring(usual), {});
  assert(scoringText(usual).includes('        action "challenge" reason="SCORE_WORK" bits=18 valid="5m" status=429 hold="10m"\n'));
  const own = scoreOf(model({ kind: "challenge", reason: "SCORE_WORK", bits: 22, valid: "90s", status: 403, hold: "1h" }));
  assert(scoringText(own).includes('        action "challenge" reason="SCORE_WORK" bits=22 valid="90s" status=403 hold="1h"\n'));
  for (const [patch, key, said] of [
    [{ bits: 7 }, "stage-0-bits", "8 to 26."],
    [{ bits: 27 }, "stage-0-bits", "8 to 26."],
    [{ bits: "" }, "stage-0-bits", "8 to 26."],
    [{ bits: 18.5 }, "stage-0-bits", "8 to 26."],
    [{ valid: "29s" }, "stage-0-valid", "30s to 1h, in whole seconds."],
    [{ valid: "61m" }, "stage-0-valid", "30s to 1h, in whole seconds."],
    [{ valid: "30500ms" }, "stage-0-valid", "30s to 1h, in whole seconds."],
    [{ valid: "soon" }, "stage-0-valid", "30s to 1h, in whole seconds."],
    [{ status: 200 }, "stage-0-status", "400 to 599."],
    [{ hold: "5s" }, "stage-0-hold", "10s to 24h."],
  ]) {
    assert.deepStrictEqual(checkScoring(scoreOf(model({ kind: "challenge", reason: "SCORE_WORK" }), (s) => Object.assign(s.stages[0], patch))), { [key]: said }, JSON.stringify(patch));
  }
  assert.deepStrictEqual(checkScoring(scoreOf(model({ kind: "challenge", reason: "SCORE_WORK", bits: 8, valid: "1h" }))), {});
  // What the stage asks is not written for another action, and a stage that answered with a success gets the status of a refusal.
  const other = scoreOf(model({ kind: "challenge", reason: "SCORE_WORK", bits: 22 }), (s) => setStageAction(s.stages[0], "block"));
  assert(!scoringText(other).includes("bits=") && !scoringText(other).includes("valid="));
  const from = blankStage();
  setStageAction(from, "respond");
  setStageAction(from, "challenge");
  assert.deepStrictEqual([from.action, from.status, from.bits, from.valid], ["challenge", 429, 18, "5m"]);
  // A stage that asks for work holds a request, so the input of a held request can fire.
  const held = scoreOf({ scoring: { mode: "enforce", inputs: [{ id: "trap", weight: 40 }, { id: "persistence", weight: 10 }], stages: [{ enter: 40, leave: 20, action: { kind: "challenge", reason: "SCORE_WORK" } }] } });
  assert.deepStrictEqual(checkScoring(held), {});
});

check("the input of a held request needs a stage that holds and an input that brings a client there", () => {
  const model = (stages, inputs) => ({ scoring: { mode: "enforce", inputs, stages } });
  const slow = { enter: 40, leave: 20, action: { kind: "slow", reason: "SCORE_SLOW" } };
  const watch = { enter: 40, leave: 20, action: { kind: "detect", reason: "SCORE_WATCH" } };
  const both = [{ id: "trap", weight: 40 }, { id: "persistence", weight: 10 }];
  const fine = scoreOf(model([slow], both));
  assert.deepStrictEqual(checkScoring(fine), {});
  assert(scoringText(fine).includes('    input "persistence" weight=10'));
  assert.deepStrictEqual(checkScoring(scoreOf(model([watch], both))), { "input-persistence-weight": "No stage holds a request, so this input never fires. Give a stage something to do first." });
  assert.deepStrictEqual(checkScoring(scoreOf(model([slow], [{ id: "persistence", weight: 10 }]))), { "score-inputs": "This input only counts a client that a stage holds already. Turn on another input that brings a client there." });
  // A campaign is not seen by it either.
  const campaign = scoreOf(model([slow], [{ id: "persistence", weight: 10 }, { id: "campaign", weight: 100 }]), (s) => (s.campaign.on = true));
  assert.deepStrictEqual(checkScoring(campaign), { "score-inputs": "A campaign is seen by the other inputs of its clients, and a rate limit or a held request does not count. Turn another input on." });
});

const { AGENTS, agentsFromModel, agentsText, applyAgents, blankAgent, checkAgents } = await import(ui("policy-blocks.js"));
const AGENT_KEYS = ["JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "A".repeat(43), `${"B".repeat(42)}A`];

check("the block of the signed agents is written as the compiler reads it", () => {
  assert.deepStrictEqual(agentsFromModel({}), { has: false, scheme: "https", skew: "1m", age: "24h", forward: "", impostor: "detect", status: 403, agents: [] });
  assert.deepStrictEqual([AGENTS.agents, AGENTS.keys, AGENTS.words, AGENTS.name], [64, 8, 8, 32]);
  const model = { agents: { scheme: "http", skew: "30s", "max-age": "1h", forward: "x-verified-agent", impostor: { action: "block", status: 401 }, agents: [
    { name: "crawler", keys: AGENT_KEYS.slice(0, 2), "user-agents": ["ExampleCrawler/"] },
    { name: "scraper", keys: [AGENT_KEYS[2]], action: "block", status: 451 },
    { name: "monitor", keys: [AGENT_KEYS[3]], scored: false },
  ] } };
  const state = agentsFromModel(model);
  assert.deepStrictEqual(state.agents[0], { name: "crawler", keys: AGENT_KEYS.slice(0, 2).join("\n"), words: "ExampleCrawler/", refused: false, status: 403, scored: true });
  assert.deepStrictEqual([state.agents[1].refused, state.agents[1].status, state.agents[2].scored], [true, 451, false]);
  assert.deepStrictEqual(checkAgents(state), {});
  const text = ['agents {', '    scheme "http"', '    skew "30s"', '    max-age "1h"', '    forward "x-verified-agent"', '    impostor "block" status=401',
    '    agent "crawler" {', `        key "${AGENT_KEYS[0]}"`, `        key "${AGENT_KEYS[1]}"`, '        user-agent "ExampleCrawler/"', '    }',
    '    agent "scraper" {', `        key "${AGENT_KEYS[2]}"`, '        action "block" status=451', '    }',
    '    agent "monitor" {', `        key "${AGENT_KEYS[3]}"`, '        scored #false', '    }', '}'].join("\n");
  assert.strictEqual(agentsText(state), text);
  // What the block does not say is not written, and the header is written in small letters.
  const plain = agentsFromModel({ agents: { agents: [{ name: "crawler", keys: [AGENT_KEYS[0]] }] } });
  plain.forward = " X-Verified-Agent ";
  assert.strictEqual(agentsText(plain), `agents {\n    forward "x-verified-agent"\n    agent "crawler" {\n        key "${AGENT_KEYS[0]}"\n    }\n}`);
  assert.deepStrictEqual(checkAgents(plain), {});
  // The block takes the place of the one that the text has, and goes to the end of a text that has none.
  const before = 'route "app" {\n    match { path-prefix "/" }\n}\n\nagents {\n    agent "old" {\n        key "x"\n    }\n}\n\nupstream "u" { address "127.0.0.1:1" }\n';
  const after = applyAgents(before, plain);
  assert(after.startsWith('route "app" {') && after.includes('    agent "crawler" {') && !after.includes('"old"') && after.endsWith('upstream "u" { address "127.0.0.1:1" }\n'));
  assert(applyAgents('route "app" {\n}\n', plain).endsWith(`        key "${AGENT_KEYS[0]}"\n    }\n}\n`));
});

check("the form of the signed agents refuses what the compiler refuses", () => {
  const good = () => {
    const state = agentsFromModel({});
    state.agents.push({ ...blankAgent(), name: "crawler", keys: AGENT_KEYS[0], words: "ExampleCrawler/" });
    return state;
  };
  assert.deepStrictEqual(checkAgents(good()), {});
  assert.deepStrictEqual(checkAgents(agentsFromModel({})), { "agents-list": "Add an agent. A block without one does nothing." });
  const NAME = "1 to 32 small letters, digits and -, starting with a letter or a digit.";
  const KEY = "Each line is the x of an Ed25519 public JWK: 43 characters of base64url without padding.";
  const WORD = "Each line has 4 to 64 printable ASCII characters.";
  const cases = [
    [(s) => (s.agents[0].name = "Crawler"), "agent-0-name", NAME],
    [(s) => (s.agents[0].name = "-crawler"), "agent-0-name", NAME],
    [(s) => (s.agents[0].name = "c".repeat(33)), "agent-0-name", NAME],
    [(s) => (s.agents[0].name = ""), "agent-0-name", NAME],
    [(s) => (s.agents[0].keys = ""), "agent-0-keys", "An agent needs a key. Without one nothing says that a request is from it."],
    [(s) => (s.agents[0].keys = AGENT_KEYS[0].slice(1)), "agent-0-keys", KEY],
    [(s) => (s.agents[0].keys = `${AGENT_KEYS[0]}=`), "agent-0-keys", KEY],
    // 43 characters whose last one has a bit that no key has.
    [(s) => (s.agents[0].keys = `${"A".repeat(42)}B`), "agent-0-keys", KEY],
    [(s) => (s.agents[0].keys = Array.from({ length: 9 }, (_, at) => `${String.fromCharCode(67 + at).repeat(42)}A`).join("\n")), "agent-0-keys", "At most 8 keys."],
    [(s) => (s.agents[0].keys = `${AGENT_KEYS[0]}\n${AGENT_KEYS[0]}`), "agent-0-keys", "A key is named more than once in the block."],
    [(s) => (s.agents[0].words = "abc"), "agent-0-words", WORD],
    [(s) => (s.agents[0].words = "w".repeat(65)), "agent-0-words", WORD],
    [(s) => (s.agents[0].words = "Exämple"), "agent-0-words", WORD],
    [(s) => (s.agents[0].words = "ExampleCrawler\nexamplecrawler/2"), "agent-0-words", "A word is, or is a part of, a word that is named already."],
    [(s) => Object.assign(s.agents[0], { refused: true, status: 200 }), "agent-0-status", "400 to 599."],
    [(s) => (s.skew = "0s"), "agents-skew", "1s to 5m, in whole seconds."],
    [(s) => (s.skew = "6m"), "agents-skew", "1s to 5m, in whole seconds."],
    [(s) => (s.skew = "1500ms"), "agents-skew", "1s to 5m, in whole seconds."],
    [(s) => (s.age = "30s"), "agents-age", "1m to 168h, in whole seconds."],
    [(s) => (s.age = "169h"), "agents-age", "1m to 168h, in whole seconds."],
    [(s) => (s.age = "7d"), "agents-age", "1m to 168h, in whole seconds."],
    [(s) => (s.forward = "verified-agent"), "agents-forward", "A header that starts with x-, such as x-verified-agent, of at most 64 characters."],
    [(s) => (s.forward = "x-verified agent"), "agents-forward", "A header that starts with x-, such as x-verified-agent, of at most 64 characters."],
    [(s) => (s.forward = `x-${"a".repeat(63)}`), "agents-forward", "A header that starts with x-, such as x-verified-agent, of at most 64 characters."],
    [(s) => (s.forward = "X-Forwarded-For"), "agents-forward", "Proxies write this header. Name one that only this is for."],
    [(s) => (s.forward = "x-real-ip"), "agents-forward", "Proxies write this header. Name one that only this is for."],
    [(s) => Object.assign(s, { impostor: "block", status: 302 }), "agents-status", "400 to 599."],
    [(s) => ((s.impostor = "block"), (s.agents[0].words = "")), "agents-impostor", "No agent has a User-Agent word, so no request says that it is one. Give an agent a word first."],
  ];
  for (const [change, key, said] of cases) {
    const state = good();
    change(state);
    assert.deepStrictEqual(checkAgents(state), { [key]: said }, key);
  }
  // Two agents: a name, a key and a word belong to one of them.
  const two = good();
  two.agents.push({ ...blankAgent(), name: "crawler", keys: AGENT_KEYS[0], words: "crawler/" });
  assert.deepStrictEqual(checkAgents(two), { "agent-1-name": "Another agent has this name.", "agent-1-keys": "A key is named more than once in the block.", "agent-1-words": "A word is, or is a part of, a word that is named already." });
  Object.assign(two.agents[1], { name: "reader", keys: AGENT_KEYS[1], words: "ExampleReader" });
  assert.deepStrictEqual(checkAgents(two), {});
  const many = good();
  for (let at = 1; at <= AGENTS.agents; at++) many.agents.push({ ...blankAgent(), name: `agent-${at}`, keys: `${String(at).padStart(2, "0").repeat(21)}A` });
  assert.deepStrictEqual(checkAgents(many), { "agents-list": "At most 64 agents." });
});

console.log(`passed ${count} checks`);
