// Checks the part of the Sequence flows page that needs no browser: the text
// of a flow block, its checks, the places of the cards and the wires.
import assert from "node:assert";
import { ARROW, CARD, EVERY_METHOD, LIMITS, TEMPLATES, kitCase, causeText, eventsAddress, extent, flowBlocks, flowText, freePlace, fresh, fromModel, held, hints, inWords, isName, layout, placeFlow, ports, positions, readyScripts, refusal, removeFlow, script, seconds, sortProblems, splitPath, stepName, topNodes, validate, waitsFor, wire, wires, withoutFlows } from "../../crates/arkgate-admin/ui/flow-model.js";

const policy = `schema-version 1
// flow "in-a-comment" { mode "shadow" }
/* flow "in-a-block" {
   } */
route "checkout-start" {
    match method="POST" path="/checkout/start"
    upstream "app"
    on-engine-error "fail-closed"
    rule "odd" {
        when { path prefix="/x{ flow \\"quoted\\" {" }
        action "block" status=403 reason="X"
    }
}

flow "checkout" {
    mode "shadow"                 // records only
    bind "ticket"
    carrier "cookie"
    expires "15m"
    reject status=403
    step "start"   route="checkout-start"
    step "confirm" route="checkout-confirm" { after "start"; at 320 120 }
    step "submit"  route="checkout-submit"  { after "confirm"; once; end; success 200 201 }
    step "cancel"  route="checkout-cancel"  {
        after "start"
        end
    }
}

test "a normal request passes" {
    request method="GET" path="/ok"
    expect "allow"
}
`;

// Reading: only the block at the top is a flow, not the ones in comments and strings.
const found = flowBlocks(policy);
assert.deepStrictEqual(found.map((one) => one.id), ["checkout"]);
const [block] = found;
assert.strictEqual(block.error, null);
assert.strictEqual(policy.slice(block.start, block.start + 15), 'flow "checkout"');
assert.strictEqual(policy[block.end - 1], "}");
const checkout = block.flow;
assert.strictEqual(checkout.comments, true, "a comment inside the block is noticed");
assert.deepStrictEqual(
  { ...checkout, comments: undefined },
  {
    id: "checkout",
    comments: undefined,
    mode: "shadow",
    bind: "ticket",
    carrier: "cookie",
    expires: "15m",
    reject: { status: 403 },
    steps: [
      { id: "start", route: "checkout-start", after: [], once: false, end: false, success: [] },
      { id: "confirm", route: "checkout-confirm", after: [["start"]], once: false, end: false, success: [], at: [320, 120] },
      { id: "submit", route: "checkout-submit", after: [["confirm"]], once: true, end: true, success: [200, 201] },
      { id: "cancel", route: "checkout-cancel", after: [["start"]], once: false, end: true, success: [] },
    ],
  },
);

// Writing: a fixed form that reads back as the same flow, twice.
const written = flowText(checkout);
assert.strictEqual(
  written,
  `flow "checkout" {
    mode "shadow"
    bind "ticket"
    carrier "cookie"
    expires "15m"
    reject status=403
    step "start" route="checkout-start"
    step "confirm" route="checkout-confirm" { after "start"; at 320 120 }
    step "submit" route="checkout-submit" { after "confirm"; once; end; success 200 201 }
    step "cancel" route="checkout-cancel" { after "start"; end }
}`,
);
const again = flowBlocks(written)[0].flow;
assert.deepStrictEqual(again, { ...checkout, comments: undefined } && Object.fromEntries(Object.entries(checkout).filter(([key]) => key !== "comments")));
assert.strictEqual(flowText(again), written);
// What the text left out stays out, so a flow that was not changed writes no difference.
const lean = flowBlocks('flow "a" {\n    mode "enforce"\n    expires "1h"\n    step "one" route="r1"\n}')[0];
assert.strictEqual(flowText(lean.flow), 'flow "a" {\n    mode "enforce"\n    expires "1h"\n    step "one" route="r1"\n}');
// Alternatives, in the order of the text.
const forked = flowBlocks('flow "f" { mode "shadow"; expires "10s"; step "a" route="ra"; step "b" route="rb"; step "c" route="rc" { after "a" "b"; after "b" } }')[0].flow;
assert.deepStrictEqual(forked.steps[2].after, [["a", "b"], ["b"]]);
assert.strictEqual(inWords(forked.steps[2]), "after a and b, or after b");
assert.strictEqual(inWords(forked.steps[0]), "at any time");
assert.strictEqual(inWords({ after: [["a", "b", "c"]] }), "after a, b and c");

// Replacing leaves every other byte of the policy as it is.
const changed = { ...again, mode: "enforce" };
const replaced = placeFlow(policy, changed);
assert.strictEqual(replaced.slice(0, block.start), policy.slice(0, block.start));
assert.strictEqual(replaced.slice(replaced.length - (policy.length - block.end)), policy.slice(block.end));
assert.strictEqual(flowBlocks(replaced)[0].flow.mode, "enforce");
assert.strictEqual(flowBlocks(replaced).length, 1);
// A new name replaces the block of the old one.
const renamed = placeFlow(policy, { ...again, id: "pay" }, "checkout");
assert.deepStrictEqual(flowBlocks(renamed).map((one) => one.id), ["pay"]);
assert.strictEqual(renamed.slice(0, block.start), policy.slice(0, block.start));
// A new flow goes after everything else, and taking it out again gives the text back.
const second = fresh("payout", ["checkout"]);
const added = placeFlow(policy, second);
assert(added.startsWith(policy) && added.endsWith("}\n"));
assert.strictEqual(added.slice(policy.length, policy.length + 15), '\nflow "payout" ');
assert.deepStrictEqual(flowBlocks(added).map((one) => one.id), ["checkout", "payout"]);
assert.strictEqual(removeFlow(added, "payout"), policy);
assert.strictEqual(placeFlow("", second), `${flowText(second)}\n`);
assert.strictEqual(placeFlow("schema-version 1", second), `schema-version 1\n\n${flowText(second)}\n`);
// Removing takes the block and its line, and nothing else.
const removed = removeFlow(policy, "checkout");
assert.strictEqual(removed, policy.slice(0, block.start - 1) + policy.slice(block.end + 1));
assert.strictEqual(flowBlocks(removed).length, 0);
assert.strictEqual(removeFlow(policy, "nothing"), policy);
// A flow that shares its line with another node keeps the neighbour.
const crowded = 'route "a" { upstream "x" }; flow "b" { mode "shadow"; expires "1m"; step "s" route="a" }\ntest "t" { }\n';
assert.strictEqual(removeFlow(crowded, "b"), 'route "a" { upstream "x" }; \ntest "t" { }\n');
assert.strictEqual(placeFlow(crowded, { ...flowBlocks(crowded)[0].flow, id: "c" }, "b").split("\n")[0], 'route "a" { upstream "x" }; flow "c" {');
// An indented block keeps its indent.
const indented = `  flow "i" {\n      mode "shadow"\n      expires "1m"\n      step "s" route="a"\n  }\n`;
assert.strictEqual(placeFlow(indented, flowBlocks(indented)[0].flow), `  flow "i" {\n      mode "shadow"\n      expires "1m"\n      step "s" route="a"\n  }\n`);
// The text without its flows keeps its line numbers.
const bare = withoutFlows(policy);
assert.strictEqual(bare.split("\n").length, policy.split("\n").length);
assert(!bare.includes("checkout-confirm") && bare.includes('test "a normal request passes"'));
assert.strictEqual(bare.split("\n").indexOf('test "a normal request passes" {'), policy.split("\n").indexOf('test "a normal request passes" {'));

// Hostile text. Nothing throws, and what cannot be read is said and left alone.
for (const text of [
  'flow "a" { mode "shadow" /- expires "1m"\n step "s" route="r" }',
  'flow "a" { mode "shadow"; unknown 1 }',
  'flow "a" { mode "shadow"; mode "enforce" }',
  'flow "a" { step "s" route="r" { after 1 } }',
  'flow "a" { step "s" route="r" { at 1.5 2 } }',
  'flow "a" { step "s" route="r" { color "red" } }',
  'flow "a" { step "s" route="r" other="x" }',
  'flow "a" "b" { }',
  'flow (t)"a" { }',
  'flow "a"',
  'flow "a" { step "s" route="r" {',
  'flow "a" { mode """\nx\n""" }',
  'flow "a\\q" { }',
  'flow 12 { }',
  `flow "big" { mode "shadow"; expires "1m"\n${Array.from({ length: 200 }, (_, at) => `step "s${at}" route="r${at}"`).join("\n")}\n}`,
]) {
  const [one] = flowBlocks(text);
  assert(one && one.flow === null && /^This block has .+\. The editor leaves it as it is\./.test(one.error), text);
  // Such a block is found for a replacement, so it is never doubled.
  assert.strictEqual(flowBlocks(placeFlow(`${text}\n`, fresh(null, []), one.id)).length, text.startsWith('flow "a"\n') ? 2 : 1, text);
}
assert.strictEqual(flowBlocks('flow "a\\"b}{" { mode "shadow" }')[0].id, 'a"b}{');
assert.strictEqual(flowBlocks('flow #"raw"name"# { mode "shadow" }')[0].flow.id, 'raw"name');
assert.strictEqual(flowBlocks('flow "a" { mode shadow; step s route=r }')[0].flow.steps[0].route, "r");
assert.strictEqual(flowBlocks('flow "tab\\tnew\\nline\\u{41}" { }')[0].flow.id, "tab\tnew\nlineA");
// A name that is not valid is written so that it reads back as the same name.
for (const id of ['a"b', "a\\b", "line\nbreak", "tab\there", "../../etc", "{}", "// x", "/* x", " ", ""]) {
  const text = flowText({ id, mode: "shadow", expires: "1m", steps: [{ id, route: id, after: [[id]], once: false, end: false, success: [] }] });
  const [one] = flowBlocks(`route "x" { }\n${text}\nroute "y" { }\n`);
  assert.strictEqual(one.flow.id, id);
  assert.deepStrictEqual([one.flow.steps[0].id, one.flow.steps[0].route, one.flow.steps[0].after], [id, id, [[id]]]);
  assert(validate(one.flow).some((problem) => problem.field === "id"));
}
// Text that never closes, and text that closes too often.
for (const text of ['route "a" { match path="/x', "/* never closed", '"never closed', '#"never closed', "} } } flow", "{{{{", 'flow "a" { } }', "\\", "flow", 'flow "', "flow {", "\ufeffflow"]) {
  assert.doesNotThrow(() => (flowBlocks(text), withoutFlows(text), removeFlow(text, "a"), placeFlow(text, fresh(null, []))), text);
}
assert.deepStrictEqual(topNodes('a 1; b "}" { c { d } }\n// e\nf /* g\n */ h\n').map(({ start, end }) => [start, end]), [[0, 3], [5, 22], [28, 40]]);
// 500 KB of policy with flows scattered in it.
{
  const filler = Array.from({ length: 6000 }, (_, at) => `route "r${at}" {\n    match path="/p${at}/{x}" // }\n    upstream "app"\n    on-engine-error "fail-closed"\n}\n`).join("");
  const large = `${filler}${flowText(again)}\n${filler.slice(0, 20_000)}`;
  assert(large.length > 500_000);
  const start = performance.now();
  const blocks = flowBlocks(large);
  const next = placeFlow(large, changed);
  const took = performance.now() - start;
  assert.strictEqual(blocks.length, 1);
  assert.strictEqual(next.length, large.length + 1);
  assert(took < 1500, `reading 500 KB took ${Math.round(took)} ms`);
}
// Deep nesting does not use the stack.
assert.doesNotThrow(() => flowBlocks(`flow "a" ${"{ x ".repeat(20_000)}`));

// The model of the admin role.
assert.deepStrictEqual(
  fromModel({ id: "checkout", mode: "shadow", bind: "ticket", carrier: "cookie", expires: "15m", reject: { status: 403 }, steps: [{ id: "start", route: "checkout-start", once: false, end: false, at: [80, 120] }, { id: "submit", route: "checkout-submit", after: [["start"]], once: true, end: true, success: [200, 201] }] }),
  { id: "checkout", mode: "shadow", bind: "ticket", carrier: "cookie", expires: "15m", reject: { status: 403 }, steps: [{ id: "start", route: "checkout-start", after: [], once: false, end: false, success: [], at: [80, 120] }, { id: "submit", route: "checkout-submit", after: [["start"]], once: true, end: true, success: [200, 201] }] },
);

// Checks.
const routes = ["checkout-start", "checkout-confirm", "checkout-submit", "checkout-cancel"].map((id) => ({ id, match: { methods: ["POST"], path: `/${id}` } }));
const messages = (flow, context) => validate(flow, context).map((problem) => `${problem.step ?? "flow"} ${problem.field}: ${problem.message}`);
assert.deepStrictEqual(messages(again, { routes }), []);
const step = (id, after = [], more = {}) => ({ id, route: `r-${id}`, after, once: false, end: false, success: [], ...more });
const flow = (steps, more = {}) => ({ id: "f", mode: "shadow", expires: "15m", steps, ...more });
assert.deepStrictEqual(messages(flow([]), {}), ["flow steps: A flow needs at least one step."]);
assert.deepStrictEqual(messages(flow([step("a")], { id: "" })), ["flow id: Give the flow a name."]);
for (const id of ["A", "1a", "a_b", "a".repeat(49), "-a", "a b"]) assert(messages(flow([step("a")], { id }))[0].startsWith("flow id: A name has 1 to 48 characters"), id);
assert.deepStrictEqual(messages(flow([step("a")], { id: "a".repeat(48) })), []);
assert.deepStrictEqual(messages(flow([step("a")]), { others: [{ id: "f", steps: [] }] }), ["flow id: Another flow is called f."]);
assert.deepStrictEqual(messages(flow([step("a")]), { others: Array.from({ length: 16 }, (_, at) => ({ id: `o${at}`, steps: [] })) }), ["flow id: A policy has at most 16 flows."]);
assert.deepStrictEqual(messages(flow([step("a")], { mode: undefined })), ["flow mode: Choose a mode: shadow or enforce."]);
assert.deepStrictEqual(messages(flow([step("a")], { mode: "off" })), ["flow mode: Choose a mode: shadow or enforce."]);
assert.deepStrictEqual(messages(flow([step("a")], { bind: "ip", carrier: "query" })), ["flow bind: A journey is bound to the ticket or to the subject.", "flow carrier: The ticket travels in a cookie or in a header."]);
for (const [expires, start] of [[undefined, "Say when"], ["", "Say when"], ["15", "A duration is"], ["1d", "A duration is"], ["9s", "A journey lasts 10 seconds"], ["25h", "A journey lasts 10 seconds"], ["9000ms", "A journey lasts 10 seconds"], ["10500ms", "A journey lasts whole"], ["-5m", "A duration is"]]) {
  assert(messages(flow([step("a")], { expires }))[0]?.startsWith(`flow expires: ${start}`), String(expires));
}
for (const expires of ["10s", "24h", "1440m", "86400s", "10000ms"]) assert.deepStrictEqual(messages(flow([step("a")], { expires })), [], expires);
assert.deepStrictEqual(seconds("15m"), { seconds: 900 });
for (const status of [399, 500, 403.5, "403"]) assert.deepStrictEqual(messages(flow([step("a")], { reject: { status } })), ["flow reject: The status of a refusal is 400 to 499."]);
assert.deepStrictEqual(messages(flow([step("a")], { reject: { status: 499 } })), []);
assert.deepStrictEqual(messages(flow(Array.from({ length: 33 }, (_, at) => step(`s${at}`)))), ["flow steps: A flow has at most 32 steps."]);
assert.deepStrictEqual(messages(flow(Array.from({ length: 32 }, (_, at) => step(`s${at}`)))), []);
// Steps: names, routes, requirements, statuses and places.
assert.deepStrictEqual(messages(flow([step(""), step("B"), step("a"), step("a")])), ["0 id: Give the step a name.", "1 id: A name has 1 to 48 characters: small letters, digits and dashes. It starts with a letter.", "3 id: Another step is called a.", "3 route: Route r-a is also the step a. A route is a step once."]);
assert.deepStrictEqual(messages(flow([step("a", [], { route: "" })])), ["0 route: Choose a route for this step."]);
assert.deepStrictEqual(messages(flow([step("a")]), { routes }), ["0 route: The policy has no route r-a."]);
assert.deepStrictEqual(messages(flow([step("a")]), { others: [{ id: "other", steps: [{ route: "r-a" }] }] }), ["0 route: Route r-a is a step of the flow other. A route belongs to one flow."]);
for (const key of ["cache-response", "aggregate-response", "ws-message"]) {
  assert.deepStrictEqual(messages(flow([step("a")]), { routes: [{ id: "r-a", [key]: {} }] }), [`0 route: Route r-a cannot be a step. It has ${key}, so it cannot be a step.`]);
  assert.strictEqual(held({ id: "x", [key]: { mode: "shadow" } }), `It has ${key}, so it cannot be a step.`);
}
assert.strictEqual(held({ id: "x", match: { methods: ["POST"], path: "/x" }, rules: [] }), null);
assert.strictEqual(held({ id: "x", match: { methods: ["GET", "HEAD"], path: "/x" } }), null);
// A route without a method cannot be a step, as the compiler says.
for (const open of [{ id: "r-a", match: { host: "shop.example.com", path: "/a" } }, { id: "r-a", match: { methods: [], "path-prefix": "/" } }, { id: "r-a" }]) {
  assert.strictEqual(held(open), EVERY_METHOD);
  assert.deepStrictEqual(messages(flow([step("a")]), { routes: [open] }), ["0 route: Route r-a matches every method. A step needs a route that names its method."]);
}
assert.strictEqual(EVERY_METHOD, "This route matches every method. A step needs a route that names its method.");
assert.deepStrictEqual(messages(flow([step("a")]), { routes: [{ id: "r-a", match: { methods: ["POST"], path: "/a" } }] }), []);
assert.deepStrictEqual(messages(flow([step("a"), step("b", [["b"]])])), ["1 after: A step cannot require itself."]);
assert.deepStrictEqual(validate(flow([step("a"), step("b", [["b"]])]))[0].wires, [[1, 0, 1]]);
assert.deepStrictEqual(messages(flow([step("a"), step("b", [["x"]])])), ["1 after: It requires x, and there is no such step."]);
assert.deepStrictEqual(messages(flow([step("a"), step("b", [[]])])), ["1 after: An alternative names at least one step."]);
assert.deepStrictEqual(messages(flow([step("a"), step("b", [["a"], ["a"], ["a"], ["a"], ["a"]])])), ["1 after: A step has at most 4 alternatives."]);
assert.deepStrictEqual(messages(flow([...Array.from({ length: 9 }, (_, at) => step(`s${at}`)), step("b", [Array.from({ length: 9 }, (_, at) => `s${at}`)])])), ["9 after: An alternative names at most 8 steps."]);
assert.deepStrictEqual(messages(flow([step("a", [], { success: [99, 200] })])), ["0 success: A success status is 100 to 599."]);
assert.deepStrictEqual(messages(flow([step("a", [], { success: [200, 201, 202, 203, 204, 205, 206, 207, 208] })])), ["0 success: A step has at most 8 success statuses."]);
assert.deepStrictEqual(messages(flow([step("a", [], { at: [0, 10001] })])), ["0 at: A position is 0 to 10000."]);
// No entry step, a circle, and a step behind the circle.
assert.deepStrictEqual(messages(flow([step("a", [["b"]]), step("b", [["a"]])])), ["flow steps: No step can start a journey. One step has to be without a requirement."]);
assert.deepStrictEqual(messages(flow([step("a"), step("b", [["a", "a"]])])), ["1 after: An alternative names a twice."]);
assert.deepStrictEqual(hints(flow([step("a", [], { once: true }), step("b", [["a"]], { once: true })])), [{ step: 0, message: "Once has no effect on a step without a requirement: such a step always passes." }]);
const stuck = validate(flow([step("start"), step("a", [["b"]]), step("b", [["a"]]), step("c", [["start", "b"]])]));
assert.deepStrictEqual(stuck.map((problem) => [problem.step, problem.message, problem.wires]), [
  [1, "It can never run: it waits for b, which waits for it in a circle.", [[1, 0, 2]]],
  [2, "It can never run: it waits for a, which waits for it in a circle.", [[2, 0, 1]]],
  [3, "It can never run: it waits for b, which can never run.", [[3, 0, 2]]],
]);
// A circle with a way in is allowed: every step can be reached.
assert.deepStrictEqual(messages(flow([step("start"), step("cart", [["start"], ["review"]]), step("review", [["cart"]])])), []);

// Connecting by hand: what a wire may not do, in a few words.
const chain = flow([step("a"), step("b", [["a"]]), step("c", [["b"]]), step("d")]);
assert.strictEqual(waitsFor(chain, 2, 0), true);
assert.strictEqual(waitsFor(chain, 0, 2), false);
assert.strictEqual(refusal(chain, 1, 1, 0), "A step cannot require itself");
assert.strictEqual(refusal(chain, 2, 0, "new"), "Would make a cycle: c already waits for a");
assert.strictEqual(refusal(chain, 0, 1, 0), "Already required");
assert.strictEqual(refusal(chain, 0, 1, "new"), "Already an alternative");
assert.strictEqual(refusal(chain, 3, 1, 0), null);
assert.strictEqual(refusal(chain, 3, 1, "new"), null);
assert.strictEqual(refusal(chain, 0, 3, 0), null);
assert.strictEqual(refusal(flow([step("a"), step("z"), step("b", [["a"], ["a", "z"], ["z", "a"], ["a", "a"]])]), 1, 2, "new"), "A step has at most 4 alternatives");
assert.strictEqual(refusal(flow([...Array.from({ length: 9 }, (_, at) => step(`s${at}`)), step("b", [Array.from({ length: 8 }, (_, at) => `s${at}`)])]), 8, 9, 0), "An alternative names at most 8 steps");
assert.strictEqual(stepName("checkout-start", { id: "checkout", steps: [] }), "start");
assert.strictEqual(stepName("checkout-start", { id: "checkout", steps: [{ id: "start" }] }), "start-2");
assert.strictEqual(stepName("Login_V2", { id: "x", steps: [] }), "login-v2");
assert.strictEqual(stepName("404", { id: "x", steps: [] }), "step-404");
assert.strictEqual(stepName("///", { id: "x", steps: [] }), "step");

// Places: the same every time, on the grid, nothing on top of something else.
const apart = (places) => places.every((a, i) => places.every((b, j) => i >= j || Math.abs(a[0] - b[0]) >= CARD.w + CARD.grid || Math.abs(a[1] - b[1]) >= CARD.h + CARD.grid));
const onGrid = (places) => places.every((spot) => spot.every((value) => value % CARD.grid === 0 && value >= 0 && value <= LIMITS.at));
const placed = layout(again);
assert.deepStrictEqual(placed, layout(JSON.parse(JSON.stringify(again))));
assert.deepStrictEqual(placed, [[40, 100], [300, 40], [560, 100], [300, 160]]);
// A chain of 32, 32 steps without a wire, and a wide tree.
const long = flow(Array.from({ length: 32 }, (_, at) => step(`s${at}`, at ? [[`s${at - 1}`]] : [])));
const loose = flow(Array.from({ length: 32 }, (_, at) => step(`s${at}`)));
const tree = flow(Array.from({ length: 32 }, (_, at) => step(`s${at}`, at ? [[`s${Math.floor((at - 1) / 3)}`]] : [])));
const mesh = flow(Array.from({ length: 32 }, (_, at) => step(`s${at}`, at > 3 ? [[`s${at - 4}`, `s${at - 3}`], [`s${at - 1}`]] : at ? [[`s${at - 1}`]] : [])));
for (const one of [long, loose, tree, mesh]) {
  const places = layout(one);
  assert.strictEqual(places.length, 32);
  assert(apart(places) && onGrid(places));
  assert.deepStrictEqual(places, layout(one));
  assert.deepStrictEqual(positions(one), places);
}
assert.deepStrictEqual(layout(long).map((spot) => spot[0]), Array.from({ length: 32 }, (_, at) => 40 + at * CARD.dx));
// Two alternatives of one step do not cross when their sources are in that order.
const crossed = flow([step("a"), step("b"), step("x", [["b"]]), step("y", [["a"]])]);
const order = layout(crossed);
assert(order[3][1] < order[2][1] === order[0][1] < order[1][1], "the layer is ordered by what it connects to");
// A circle in the text still gets a place for every step.
assert(apart(layout(flow([step("a", [["c"]]), step("b", [["a"]]), step("c", [["b"]])]))));
// Places of the text are kept, and a step without one gets a free place.
const mixed = flow([step("a", [], { at: [40, 40] }), step("b", [["a"]]), step("c", [["a"]], { at: [300, 100] })]);
const kept = positions(mixed);
assert.deepStrictEqual([kept[0], kept[2]], [[40, 40], [300, 100]]);
assert(apart(kept) && onGrid(kept));
assert.deepStrictEqual(positions(flow([step("a", [], { at: [47, 20000] })])), [[40, 10000]]);
assert.deepStrictEqual(freePlace([[40, 40]], [45, 38]), [40, 160]);
assert.deepStrictEqual(freePlace([], [45, 38]), [40, 40]);
assert.deepStrictEqual(extent([[40, 40], [300, 160]]), { x: 40, y: 40, w: 440, h: 192 });

// Wires: one curve from the right edge of a card to the port of its alternative.
const drawn = wires(again, placed);
assert.deepStrictEqual(drawn.map((one) => [one.from, one.to, one.line]), [[0, 1, 0], [1, 2, 0], [0, 3, 0]]);
assert.strictEqual(drawn[0].d, "M220 136C260 136 246 76 286 76");
assert(drawn.every((one) => one.clear && one.curves.length === 1));
// "All of" meets in one port, "one of" has a port for each alternative.
assert.deepStrictEqual(ports(forked.steps[2]), [24, 48]);
assert.deepStrictEqual(ports({ after: [] }), [36]);
const meeting = wires(forked, layout(forked));
const ends = meeting.map((one) => `${one.line}:${one.curves.at(-1)[3].join(",")}`);
assert.strictEqual(new Set(ends.filter((end) => end.startsWith("0:"))).size, 1);
assert.notStrictEqual(ends.find((end) => end.startsWith("0:")).slice(2), ends.find((end) => end.startsWith("1:")).slice(2));
// A wire goes round a card that stands in its way.
const through = wire([40, 40], [560, 76], [[300, 40]]);
assert(through.clear && through.curves.length === 3);
assert.strictEqual(wire([40, 40], [560, 76], []).curves.length, 1);
// The arrowhead points at the port and stops before it. The line ends inside the head.
const pointed = wire([40, 40], [560, 76], []);
assert.strictEqual(pointed.head, `M${560 - ARROW.tip} 76L${560 - ARROW.base} ${76 - ARROW.half}L${560 - ARROW.base} ${76 + ARROW.half}Z`);
assert.deepStrictEqual(pointed.curves.at(-1)[3], [560 - ARROW.base + 1, 76]);
assert.deepStrictEqual(through.curves.at(-1)[3], [560 - ARROW.base + 1, 76]);
// The last part of a path is kept whole when a line is short.
assert.deepStrictEqual(splitPath("/v1/checkout/submit"), ["/v1/checkout", "/submit"]);
assert.deepStrictEqual(splitPath("/login"), ["", "/login"]);
assert.deepStrictEqual(splitPath("/api/orders/*"), ["/api", "/orders/*"]);
assert.deepStrictEqual(splitPath("/api/orders/"), ["/api", "/orders/"]);
assert.deepStrictEqual(splitPath("/*"), ["", "/*"]);
assert.deepStrictEqual(splitPath("every path"), ["", "every path"]);
assert.deepStrictEqual(splitPath(null), ["", ""]);
// In every template no wire goes through a card.
assert.deepStrictEqual(TEMPLATES.map((one) => one.id), ["checkout", "sign-in", "password-reset", "payout", "sign-up"]);
for (const { id } of TEMPLATES) {
  const made = fresh(id, [id]);
  assert.strictEqual(made.id, `${id}-2`);
  assert.deepStrictEqual(validate(made).map((problem) => problem.field), made.steps.map(() => "route"), id);
  assert(apart(positions(made)) && wires(made, positions(made)).every((one) => one.clear), id);
  // The ask of a step is a hint for the page and is not part of the text.
  const written = { ...made, steps: made.steps.map(({ ask, ...step }) => step) };
  assert.deepStrictEqual(flowBlocks(flowText(made))[0].flow, written);
  assert.strictEqual(flowText(flowBlocks(flowText(made))[0].flow), flowText(made), id);
}
assert.deepStrictEqual(fresh(null, ["flow"]), { id: "flow-2", mode: "shadow", bind: "ticket", carrier: "cookie", expires: "15m", steps: [] });

// The simulator and the links.
assert.deepStrictEqual(script([{ kind: "step", step: "start", status: 200 }, { kind: "wait", seconds: 60 }, { kind: "wait", seconds: 30 }, { kind: "lose" }, { kind: "step", step: "confirm", status: "401" }, { kind: "step", step: "submit", status: 9 }, { kind: "wait", seconds: 5 }]), {
  events: [
    { step: "start", status: 200, wait_s: 0, fresh: false },
    { step: "confirm", status: 401, wait_s: 90, fresh: true },
    { step: "submit", status: 200, wait_s: 0, fresh: false },
  ],
  left: true,
});
assert.strictEqual(script([{ kind: "wait", seconds: 1e9 }, { kind: "step", step: "a", status: 200 }]).events[0].wait_s, 86400);
assert.strictEqual(causeText("out-of-sequence"), "A step that has to come first is not complete.");
assert.strictEqual(causeText("later"), "The cause is later.");
assert.strictEqual(eventsAddress("checkout", "start"), `#/events?last=86400&f=${encodeURIComponent('["flow","is","checkout"]')}&f=${encodeURIComponent('["flow_step","is","start"]')}`);
assert(isName("checkout-2") && !isName("Checkout") && !isName("") && !isName("a".repeat(49)));

// What the admin role says goes to the step that it names, to the step of
// the line, to the flow, or to the rest of the policy.
{
  const made = { id: "pay", mode: "shadow", expires: "15m", reject: { status: 404 }, steps: [{ id: "start", route: "a", after: [], success: [] }, { id: "pay\"it", route: "", after: [["start"]], success: [] }, { id: "start", route: "c", after: [], success: [] }] };
  const whole = placeFlow("schema-version 1\nroute \"a\" {\n}\n", made);
  const first = whole.split("\n").indexOf('flow "pay" {') + 1;
  const sorted = sortProblems(
    [
      { location: 'flow "pay" step "start"', message: "the step id is used more than once in this flow" },
      { location: 'flow "pay" step "pay\\"it"', message: 'route "" does not exist' },
      { location: 'flow "pay"', message: "reject status 404 is outside 400 to 499" },
      { location: 'flow "other" step "start"', message: "the step requires itself" },
      { location: "", line: first + 5, column: 5, message: "unknown node" },
      { location: "", line: first + 1, column: 5, message: "unknown mode" },
      { location: "", line: 2, column: 1, message: "a route needs an upstream" },
      { location: 'route "a"', message: "no upstream" },
    ],
    whole,
    made,
  );
  // Two steps are called start: the location names both, so both carry the problem.
  assert.deepStrictEqual([...sorted.steps].sort((a, b) => a[0] - b[0]), [[0, ["The step id is used more than once in this flow."]], [1, ["Choose a route for this step.", "Unknown node."]], [2, ["The step id is used more than once in this flow."]]]);
  assert.deepStrictEqual(sorted.flow, ["Reject status 404 is outside 400 to 499.", "Unknown mode."]);
  assert.deepStrictEqual(sorted.elsewhere.map((one) => one.message), ["The step requires itself.", "A route needs an upstream.", "No upstream."]);
  assert.strictEqual(sorted.ok, false);
}

// A case for the test kit, from a flow and the routes of its policy.
{
  const routesOf = (names, more = {}) => names.map((name) => ({ id: `checkout-${name}`, match: { methods: ["POST"], path: `/checkout/${name}`, ...more } }));
  const read = (text) => flowBlocks(text)[0].flow;
  const checkout = read(`flow "checkout" {
    mode "enforce"
    reject status=409
    step "start" route="checkout-start"
    step "confirm" route="checkout-confirm" { after "start"; gap min="2s" }
    step "submit" route="checkout-submit" { after "confirm"; once; end }
    step "cancel" route="checkout-cancel" { after "start"; end }
}`);
  const { case: kit, problems } = kitCase(checkout, routesOf(["start", "confirm", "submit", "cancel"]), 7);
  assert.deepStrictEqual(problems, []);
  assert(kit.about.startsWith("Flow checkout of policy version 7:"));
  assert.deepStrictEqual(kit.steps.map((step) => step.name), [
    "in order: step start passes and starts a journey",
    "in order: step confirm passes",
    "in order: step submit passes",
    "again after the journey is over: step submit is refused",
    "without a ticket: step confirm is refused",
    "a step left out: step start passes and starts a journey",
    "a step left out: step submit is refused",
  ]);
  const cookie = "__Host-arkgate-flow-checkout";
  // The first step carries no ticket, every later one the newest, and each passing step keeps the next.
  assert.deepStrictEqual(kit.steps[0], { name: kit.steps[0].name, request: { method: "POST", path: "/checkout/start" }, save: { ticket: { cookie } }, expect: { "status-not": [409] } });
  assert.deepStrictEqual(kit.steps[1], { name: kit.steps[1].name, wait: 3, request: { method: "POST", path: "/checkout/confirm", cookies: { [cookie]: "${ticket}" } }, save: { ticket: { cookie } }, expect: { "status-not": [409] } });
  assert.deepStrictEqual(kit.steps[3].expect, { status: 409, no_header: ["set-cookie"] });
  assert.strictEqual(kit.steps[4].request.cookies, undefined);
  assert.deepStrictEqual(kit.steps[6].request.cookies, { [cookie]: "${ticket}" });

  // The header carrier, values, a host and a subject.
  const api = read(`flow "api" {
    mode "enforce"
    bind "subject"
    carrier "header"
    step "start" route="checkout-start" { value "cart" json="/order/cart_id"; value "device" header="x-device" }
    step "confirm" route="checkout-confirm" { after "start"; value "cart" json="/order/cart_id" }
}`);
  const made = kitCase(api, routesOf(["start", "confirm"], { host: "*.shop.example" }));
  assert.deepStrictEqual(made.case.steps[0].request, { method: "POST", path: "/checkout/start", headers: { Host: "www.shop.example", Authorization: "Bearer PUT-A-TOKEN-HERE", "x-device": "device-1001" }, json: { order: { cart_id: "cart-1001" } } });
  assert.strictEqual(made.case.steps[1].request.headers["arkgate-flow"], "${ticket}");
  assert.deepStrictEqual(made.case.steps[0].save, { ticket: { header: "arkgate-flow" } });
  assert.deepStrictEqual(made.case.steps.at(-1).expect, { status: 403, no_header: ["arkgate-flow"] });
  assert(made.case.first.includes("PUT-A-TOKEN-HERE") && made.problems.some((text) => text.includes("bound to a subject")));

  // Shadow refuses nothing, a decoy answers in place of the proxy, and a step that the first one opens is not "left out".
  const shadow = kitCase({ ...checkout, mode: "shadow" }, routesOf(["start", "confirm", "submit", "cancel"]));
  assert.strictEqual(shadow.case.steps.length, 3);
  assert(shadow.problems[0].includes("shadow mode"));
  const decoy = kitCase({ ...checkout, decoy: "decoy" }, routesOf(["start", "confirm", "submit", "cancel"]));
  assert.deepStrictEqual(decoy.case.steps[3].expect, { no_header: ["set-cookie"] });
  const wide = read(`flow "wide" {
    mode "enforce"
    step "a" route="checkout-start"
    step "b" route="checkout-confirm" { after "a" }
    step "c" route="checkout-submit" { after "a" }
}`);
  assert(!kitCase(wide, routesOf(["start", "confirm", "submit"])).case.steps.some((step) => step.name.startsWith("a step left out")));
  // A route that the policy lacks and a flow without a start are named, and a pointer cannot reach a prototype.
  assert(kitCase(checkout, []).problems[0].includes("is not in the policy"));
  assert.deepStrictEqual(kitCase({ id: "none", mode: "enforce", steps: [{ id: "a", route: "r", after: [["a"]] }] }, []).case.steps, []);
  const odd = kitCase(read(`flow "p" {
    mode "enforce"
    step "a" route="checkout-start" { value "cart" json="/__proto__/polluted" }
}`), routesOf(["start"]));
  assert.strictEqual(Object.prototype.polluted, undefined);
  assert(odd.problems.some((text) => text.includes("pointer that this case cannot fill")) && odd.case.steps[0].request.json === undefined);
}
// Budget, tries, guards and a flow for all replicas.
{
  const read = (text) => flowBlocks(text)[0].flow;
  const text = `flow "login" {
    mode "enforce"
    expires "15m"
    scope "global"
    on-store-error "refuse"
    budget 20
    guard path-prefix="/login/" host="shop.example.com" { open "login-help" }
    guard path-prefix="/account"
    step "start" route="login-start"
    step "code" route="login-code" { after "start"; tries 3 }
    step "in" route="login-in" { after "code"; once; end }
}`;
  const login = read(text);
  assert.strictEqual(flowBlocks(text)[0].error, null);
  assert.deepStrictEqual([login.scope, login.onStoreError, login.budget], ["global", "refuse", 20]);
  assert.deepStrictEqual(login.guards, [{ prefix: "/login/", open: ["login-help"], host: "shop.example.com" }, { prefix: "/account", open: [] }]);
  assert.deepStrictEqual(login.steps.map((step) => step.tries), [undefined, 3, undefined]);
  // The text is the one that the page writes, and it reads back as the same flow.
  assert.strictEqual(flowText(login), text);
  assert.deepStrictEqual(read(flowText(login)), login);
  // The words without quotes that the server writes, and one `open` line for each route.
  const bare = read(`flow login {
    mode enforce
    expires "15m"
    scope global
    on-store-error refuse
    budget 20
    guard path-prefix="/login/" host=shop.example.com {
        open login-help
    }
    guard path-prefix="/account"
    step start route=login-start
    step code route=login-code {
        after start
        tries 3
    }
    step in route=login-in {
        after code
        once
        end
    }
}`);
  assert.deepStrictEqual(bare, login);
  assert.deepStrictEqual(read('flow "g" { mode "shadow"; expires "1m"; guard path-prefix="/a" { open "x"; open "y" "z" }; step "s" route="r" }').guards, [{ prefix: "/a", open: ["x", "y", "z"] }]);
  // A flow without them writes none of the lines.
  const plain = read('flow "p" { mode "shadow"; expires "1m"; step "s" route="r" }');
  assert.deepStrictEqual([plain.scope, plain.onStoreError, plain.budget, plain.guards], [undefined, undefined, undefined, undefined]);
  assert(!/scope|budget|guard|tries|on-store-error/.test(flowText(plain)));
  // The flow of the model of the server.
  const model = { id: "m", mode: "enforce", expires: "15m", scope: "global", "on-store-error": "refuse", budget: 9, guards: [{ "path-prefix": "/x", host: "a.example", open: ["r"] }], steps: [{ id: "a", route: "r1" }, { id: "b", route: "r2", after: [["a"]], tries: 4 }] };
  assert.deepStrictEqual(
    JSON.parse(JSON.stringify(fromModel(model))),
    { id: "m", mode: "enforce", expires: "15m", steps: [{ id: "a", route: "r1", after: [], once: false, end: false, success: [] }, { id: "b", route: "r2", after: [["a"]], once: false, end: false, success: [], tries: 4 }], scope: "global", onStoreError: "refuse", budget: 9, guards: [{ prefix: "/x", host: "a.example", open: ["r"] }] },
  );

  // The checks, with the bounds of the compiler.
  const routes = ["login-start", "login-code", "login-in", "login-help"].map((id) => ({ id, match: { methods: ["POST"], path: `/login/${id.slice(6)}`, host: "shop.example.com" } }));
  const said = (flow) => validate(flow, { routes }).map((problem) => `${problem.step ?? "flow"} ${problem.field}: ${problem.message}`);
  const second = (more) => ({ ...login, steps: login.steps.map((step, at) => (at === 1 ? { ...step, ...more } : step)) });
  assert.deepStrictEqual(said(login), []);
  assert.deepStrictEqual([LIMITS.budget, LIMITS.tries, LIMITS.triesSteps, LIMITS.guards, LIMITS.open, LIMITS.prefix], [65535, 255, 4, 4, 8, 256]);
  assert.deepStrictEqual(said({ ...login, scope: "all" }), ["flow scope: A flow is kept by each proxy alone or shared by all of them.", "flow scope: Only a flow that the proxies share says what happens while the store is away."]);
  assert.deepStrictEqual(said({ ...login, scope: "local" }), ["flow scope: Only a flow that the proxies share says what happens while the store is away."]);
  assert.deepStrictEqual(said({ ...login, scope: undefined }), ["flow scope: Only a flow that the proxies share says what happens while the store is away."]);
  assert.deepStrictEqual(said({ ...login, onStoreError: "wait" }), ["flow scope: While the store is away a proxy decides alone or refuses."]);
  assert.deepStrictEqual(said({ ...login, scope: "local", onStoreError: undefined }), []);
  for (const budget of [0, 65536, 1.5, "20", -1]) assert.deepStrictEqual(said({ ...login, budget }), ["flow budget: A budget is 1 to 65535 requests."], String(budget));
  for (const budget of [1, 65535]) assert.deepStrictEqual(said({ ...login, budget }), [], String(budget));
  for (const tries of [0, 256, 2.5, "3"]) assert.deepStrictEqual(said(second({ tries })), ["1 tries: Tries are 1 to 255 requests."], String(tries));
  for (const tries of [1, 255]) assert.deepStrictEqual(said(second({ tries })), [], String(tries));
  assert.deepStrictEqual(said({ ...login, steps: login.steps.map((step, at) => (at === 0 ? { ...step, tries: 2 } : step)) }), ["0 tries: An entry step counts no tries: every request on it may start a journey."]);
  const many = { id: "f", mode: "shadow", expires: "15m", steps: [{ id: "s0", route: "r0", after: [] }, ...Array.from({ length: 5 }, (_, at) => ({ id: `s${at + 1}`, route: `r${at + 1}`, after: [["s0"]], tries: 2 }))] };
  assert.deepStrictEqual(validate(many).map((problem) => problem.message), ["At most 4 steps of a flow count their tries."]);
  assert.deepStrictEqual(validate({ ...many, steps: many.steps.slice(0, 5) }), []);
  assert.deepStrictEqual(said({ ...login, guards: [{ prefix: "login", open: [] }, { prefix: "/a", host: "http://x", open: ["nope", "nope"] }, { prefix: "/b", open: ["login-code"] }, { prefix: "/c" }, { prefix: "/d" }] }), [
    "flow guards: A flow has at most 4 guards.",
    "flow guards: Guard 1: the path starts with a slash, such as /checkout.",
    "flow guards: Guard 2: the host is a name such as shop.example.com, without a scheme or a path.",
    "flow guards: Guard 2: a route is listed twice.",
    "flow guards: Guard 2: the policy has no route nope.",
  ]);
  assert.deepStrictEqual(said({ ...login, guards: [{ prefix: `/${"a".repeat(256)}`, open: [] }] }), ["flow guards: Guard 1: the path has at most 256 bytes and no control character."]);
  assert.deepStrictEqual(said({ ...login, guards: [{ prefix: "/a\u0000", open: [] }] }), ["flow guards: Guard 1: the path has at most 256 bytes and no control character."]);
  assert.deepStrictEqual(said({ ...login, guards: [{ prefix: `/${"a".repeat(255)}`, open: Array.from({ length: 9 }, (_, at) => `r${at}`) }] }).slice(0, 1), ["flow guards: Guard 1: at most 8 routes stay open."]);
  assert.deepStrictEqual(said({ ...login, guards: Array.from({ length: 4 }, (_, at) => ({ prefix: `/g${at}`, open: [] })) }), []);
  // What is allowed and probably not meant.
  assert.deepStrictEqual(hints(login), []);
  assert.deepStrictEqual(hints({ ...login, budget: 1 }), [{ step: null, message: "The budget of 1 is used up before a client that does every step in order is done." }]);
  assert.deepStrictEqual(hints({ ...login, budget: 2 }), []);
  assert.deepStrictEqual(hints({ ...login, mode: "shadow" }), [{ step: null, message: "In shadow mode a guard records a request beside the steps and refuses nothing." }]);

  // The three causes in words, for the record of a request and for the simulator.
  for (const cause of ["exhausted", "outside", "store"]) assert(!causeText(cause).startsWith("The cause is"), cause);
  assert.strictEqual(causeText("exhausted"), "The journey used up the tries of this step or the budget of the flow.");
  assert.strictEqual(causeText("outside"), "The path is closed by a guard of the flow and is none of its steps.");
  assert.strictEqual(causeText("store"), "The shared store did not answer, and the flow refuses a counted step without it.");

  // The scripts that are ready: one guess more than the step has tries, and one request more than the budget.
  const short = (rows) => rows.map((row) => `${row.step}:${row.status}`).join(" ");
  const ready = (flow) => Object.fromEntries(readyScripts(flow).map((one) => [one.id, one.reason ?? short(one.rows)]));
  assert.deepStrictEqual(Object.keys(ready(login)), ["honest", "skip", "replay", "fast", "stolen", "swapped", "guess", "endless"]);
  assert.strictEqual(ready(login).guess, "start:200 code:401 code:401 code:401 code:401");
  assert.strictEqual(ready(login).endless, "No step on the honest path can be sent again often enough.");
  const browse = read('flow "browse" { mode "enforce"; expires "15m"; budget 4; step "open" route="a"; step "page" route="b" { after "open" }; step "buy" route="c" { after "page"; once } }');
  assert.strictEqual(ready(browse).guess, "No step on the honest path counts its tries.");
  assert.strictEqual(ready(browse).endless, "open:200 page:401 page:401 page:401 page:401 page:401");
  assert.strictEqual(ready(plain).endless, "The flow has no budget.");
  const big = read('flow "big" { mode "enforce"; expires "15m"; budget 500; step "open" route="a"; step "page" route="b" { after "open"; tries 200 } }');
  assert.strictEqual(ready(big).guess, "The count is higher than a script has rows.");
  assert.deepStrictEqual(script(readyScripts(login).find((one) => one.id === "guess").rows).events.map((event) => [event.step, event.status]), [["start", 200], ["code", 401], ["code", 401], ["code", 401], ["code", 401]]);

  // The case for the test kit: the tries of a step, one more, and a path beside the steps of each guard.
  const kit = kitCase(login, routes);
  const names = kit.case.steps.map((step) => step.name);
  assert.deepStrictEqual(names.filter((name) => name.startsWith("3 tries")), ["3 tries: step start passes and starts a journey", "3 tries: step code passes", "3 tries: step code passes", "3 tries: step code passes"]);
  const more = kit.case.steps.find((step) => step.name === "one try more than the step allows: step code is refused");
  assert.deepStrictEqual(more.expect, { status: 403, no_header: ["set-cookie"] });
  const beside = kit.case.steps.filter((step) => step.name.startsWith("beside the steps"));
  assert.deepStrictEqual(beside.map((step) => step.request.path), ["/login/arkgate-testkit-outside", "/account/arkgate-testkit-outside"]);
  assert.deepStrictEqual(beside[0].request.headers.Host, "shop.example.com");
  for (const step of beside) assert.deepStrictEqual(step.expect, { "status-not": [200, 201, 202, 204], no_header: ["set-cookie"] });
  assert(kit.problems.some((problem) => problem.includes("does not use the budget up")));
  // A budget that a step can use up is used up, and one request more is refused.
  const spent = kitCase(browse, ["a", "b", "c"].map((id) => ({ id, match: { methods: ["POST"], path: `/${id}` } })));
  const last = spent.case.steps.filter((step) => step.name.includes("budget"));
  assert(last.length >= 2 && last.at(-1).expect.status === 403, JSON.stringify(last.map((step) => step.name)));
  // In shadow a guard refuses nothing, so the case sends nothing beside the steps.
  assert(!kitCase({ ...login, mode: "shadow" }, routes).case.steps.some((step) => step.name.startsWith("beside the steps")));
}
console.log("passed");
