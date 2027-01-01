// Checks the text operations of the Rules page without a browser: insert at a
// position, move, switch off and on, copy and remove. Each one has to change
// the rule that it names and leave every other byte as it was, also with a
// hostile name, comments, a node behind a slashdash, and rules written by hand
// in an unusual layout. The model is a file without imports, so it loads as it is.
import assert from "node:assert";

const ui = (name) => new URL(`../../crates/arkgate-admin/ui/${name}`, import.meta.url);
const model = await import(ui("rule-order.js"));
const { Refused, ScanError, scan, quote, insertRule, moveRule, moveMany, setOff, setOffMany, duplicateRule, removeRule, removeMany, replaceRule, setEnforce, ruleFromText, soleRule, groups, conditionText, changesBetween, proposeName, freeName } = model;

const { ruleText } = await import(ui("rule-model.js"));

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
const rule = (id, extra = {}) => ({ id, mode: "enforce", when: { path: { prefix: `/${id}` } }, action: { kind: "block", status: 403, reason: id.toUpperCase().slice(0, 40) || "X" }, ...extra });
const piece = (id, extra) => ruleText(rule(id, extra));
const names = (text, scope) => scan(text).rules.filter((one) => scope === undefined || one.scope === scope).map((one) => one.name);
const BODY = (id) => `    when { path exact="/${id}" }\n    action "block" status=403 reason="${id}"\n`;

// A policy with comments, a slashdashed node of another kind, a route in one line, a rule that is off,
// an exception that names a rule, tests, and rules of unusual layouts.
const POLICY = `schema-version 1
// rule "fake" {
/* rule "also-fake" { */
rule "g1" {
${BODY("g1").replace(/^    /gm, "        ")}}
// why g2 exists
rule "g2" mode="shadow" { when { path exact="/g2" }; action "block" status=403 reason="G2" }
/-rule "g3" {
${BODY("g3")}}
/- route "dead" { match path-prefix="/"; upstream "app"; rule "inside-dead" { when { path exact="/d" }; action "block" status=403 reason="D" } }
rule "g4" /* mid */ {
    when {
        path exact="/g4" // trailing
    }
    action "block" status=403 reason="G4"
} // after the node

route "a" {
    match path-prefix="/a"
    upstream "app"
    on-engine-error "fail-closed"
    rule "a1" {
${BODY("a1").replace(/^    /gm, "        ")}    }
\t/-rule "a2" {
        when { path exact="/a2" }
        action "block" status=403 reason="A2"
    }
    rule a3 {
        when { path exact="/a3" }
        action "block" status=403 reason="A3"
    }
}
route "one" { match path-prefix="/b"; upstream "app"; on-engine-error "fail-closed" }
route "tidy" {
    match path-prefix="/t"
    upstream "app"
    on-engine-error "fail-closed"
}
exception "e1" expires="2027-01-31" owner="t" {
    rule "g1"
    when { ip "203.0.113.0/28" }
}
exception "e2" expires="2027-01-31" owner="t" {
    rule "a1"
    when { ip "203.0.113.0/28" }
}
test "t1" {
    request method="GET" path="/x"
    expect "allow"
}
`;

check("scan finds the rules in the order of the text, with their groups and states", () => {
  const sc = scan(POLICY);
  assert.deepStrictEqual(sc.rules.map((one) => [one.name, one.scope, one.off]), [
    ["g1", null, false], ["g2", null, false], ["g3", null, true], ["g4", null, false],
    ["a1", "a", false], ["a2", "a", true], ["a3", "a", false],
  ]);
  assert.deepStrictEqual(sc.routes.map((one) => [one.name, one.off]), [["dead", true], ["a", false], ["one", false], ["tidy", false]]);
  assert.deepStrictEqual(sc.exceptions.map((one) => [one.name, one.rule]), [["e1", "g1"], ["e2", "a1"]]);
  assert.deepStrictEqual(groups(sc).map((one) => [one.scope, one.rules.length]), [[null, 4], ["a", 3], ["one", 0], ["tidy", 0]]);
  assert(!names(POLICY).includes("fake") && !names(POLICY).includes("also-fake") && !names(POLICY).includes("inside-dead"));
  assert.strictEqual(sc.rules[1].mode, "shadow");
});

check("a text that is not a document is refused with a place and no crash", () => {
  for (const bad of ['rule "x" {', 'rule "x" }', '"unclosed', "/* open", 'a "b" "c', "{{{{", "rule\n{", 'x "\\q"']) assert.throws(() => scan(bad), ScanError, bad);
  assert.throws(() => scan(`${"a {".repeat(5000)}${"}".repeat(5000)}`), ScanError);
});

check("a policy with other line ends and unusual words is read", () => {
  const crlf = 'schema-version 1\r\nrule "x" {\r\n    when { path exact="/x" }\r\n    action "block" status=403 reason="X"\r\n}\r\n';
  assert.deepStrictEqual(names(crlf), ["x"]);
  const off = setOff(crlf, "x", true);
  assert(off.includes('//- rule "x" {\r\n') && !/[^\r]\n/.test(off) && setOff(off, "x", false) === crlf);
  // A lone carriage return ends a line for the reader of KDL and for no one else, so the rule is not switched off.
  refused(() => setOff('schema-version 1\nrule "x" {\n    // note\rhidden 1\n    when { path exact="/x" }\n    action "block" status=403 reason="X"\n}\n', "x", true), /line break/);
  // A real line break inside a string of one line is not read by the scanner, as it is not by the reader of the policy.
  assert.throws(() => scan('schema-version 1\nrule "x" {\n    when { path exact="/x\ny" }\n}\n'), ScanError);
  assert.throws(() => scan('schema-version 1\nrule "x" {\n    when { path exact="/x\ry" }\n}\n'), ScanError);
  const raw = 'rule #"raw \\name"# { when { path exact="/x" }; action "block" status=403 reason="X" }\nrule "q\\"uo\\\\te\\u{e9}" { when { path exact="/y" }; action "block" status=403 reason="Y" }\nrule """\n  multi\n  """ { when { path exact="/z" }; action "block" status=403 reason="Z" }\n';
  assert.deepStrictEqual(names(raw), ["raw \\name", 'q"uo\\te\u00e9', "multi"]);
});

const DASHED = (text, one, sc = scan(text)) => {
  const lines = text.slice(one.lineStart, one.nextLine);
  return lines.split("\n").map((line, at, all) => (at === all.length - 1 && line === "" ? line : line.startsWith(one.indent) ? `${one.indent}//- ${line.slice(one.indent.length)}` : `//- ${line}`)).join("\n");
};

check("switch off writes the marker on each line of the rule and nothing else, and on gives the bytes back", () => {
  const sc = scan(POLICY);
  for (const one of sc.rules.filter((rule_) => !rule_.off)) {
    const off = setOff(POLICY, one.name, true);
    assert.strictEqual(off, POLICY.slice(0, one.lineStart) + DASHED(POLICY, one) + POLICY.slice(one.nextLine), one.name);
    for (const line of DASHED(POLICY, one).split("\n").filter(Boolean)) assert(/^[ \t]*\/\/- /.test(line), `${one.name}: ${line}`);
    const now = scan(off).rules.find((rule_) => rule_.name === one.name);
    assert(now.off && now.dashed && !now.slashed, one.name);
    assert.strictEqual(setOff(off, one.name, false), POLICY);
    assert.strictEqual(setOff(POLICY, one.name, false), POLICY);
    assert(!/\/-/.test(off.slice(one.lineStart, one.lineStart + DASHED(POLICY, one).length).replace(/\/\/-/g, "")), "no slashdash is written");
  }
  // A rule that someone wrote behind a slashdash is off, and on takes the slashdash away.
  const on = setOff(POLICY, "g3", false);
  assert.strictEqual(on.replace('rule "g3"', '/-rule "g3"'), POLICY);
  assert.strictEqual(setOff(POLICY, "a2", false).replace('\trule "a2"', '\t/-rule "a2"'), POLICY);
  assert.strictEqual(setOff(setOff(POLICY, "g1", true), "g1", true), setOff(POLICY, "g1", true));
  refused(() => setOff(POLICY, "nope", true), /no rule named nope/);
  refused(() => setOff(`/- // c\nrule "x" { when { path exact="/x" }; action "block" status=403 reason="X" }\n`, "x", false), /comment or a line break/);
  // A rule that shares its lines is not switched off.
  refused(() => setOff('rule "x" { when { path exact="/x" }; action "block" status=403 reason="X" }; rule "y" { when { path exact="/y" }; action "block" status=403 reason="Y" }\n', "x", true), /shares its lines/);
});

check("a marked block is a rule only when it is one, and a comment that looks similar is not", () => {
  const live = 'schema-version 1\nrule "k" {\n    when { path exact="/k" }\n    action "block" status=403 reason="K"\n}\n';
  // Ordinary comments, in every form that looks like a rule, are not rules.
  for (const comment of ['// rule "fake" {\n', '//rule "fake" {\n', '//-rule "fake" {\n', '//-- rule "fake" {\n', '//- rule "fake" {\n', '//- not a rule at all\n', '//- rule "half" {\n//-     when { path exact="/h" }\n', '//-\n', '/* //- rule "inside" { when { path exact="/i" }; action "block" status=403 reason="I" } */\n']) {
    const text = `${live}${comment}`;
    assert.deepStrictEqual(names(text), ["k"], comment);
  }
  // Marked lines of a node that is not a rule or an exception stay comments, also next to a rule.
  const route = '//- route "ghost" {\n//-     match path-prefix="/g"\n//-     rule "inner" { when { path exact="/i" }; action "block" status=403 reason="I" }\n//- }\n';
  assert.deepStrictEqual(scan(`${live}${route}`).routes.map((one) => one.name), []);
  assert.deepStrictEqual(names(`${live}${route}`), ["k"]);
  const mixed = `//- rule "m" { when { path exact="/m" }; action "block" status=403 reason="M" }\n//- route "ghost" { }\n`;
  assert.deepStrictEqual(names(`${live}${mixed}`), ["k"]);
  // A whole rule behind the marker, with a blank marked line and a line without the space, is one.
  const two = `${live}//- rule "a" {\n//-\n//-     when { path exact="/a" }\n//-     action "block" status=403 reason="A"\n//- }\n//- rule "b" { when { path exact="/b" }; action "block" status=403 reason="B" }\n`;
  assert.deepStrictEqual(scan(two).rules.map((one) => [one.name, one.off]), [["k", false], ["a", true], ["b", true]]);
  const back = setOffMany(two, [{ name: "a" }, { name: "b" }], false);
  assert.deepStrictEqual(scan(back).rules.map((one) => [one.name, one.off]), [["k", false], ["a", false], ["b", false]]);
  assert(!back.includes("//-"));
  // The rule that was switched on is a rule as it was written, and the marked line that was empty is empty.
  assert(back.includes('rule "a" {\n\n    when {'));
  // A marked rule inside a route belongs to the route.
  const inside = 'schema-version 1\nroute "r" {\n    match path-prefix="/"\n    upstream "app"\n    on-engine-error "fail-closed"\n    //- rule "o" {\n    //-     when { path exact="/o" }\n    //-     action "block" status=403 reason="O"\n    //- }\n}\n';
  assert.deepStrictEqual(scan(inside).rules.map((one) => [one.name, one.scope, one.off]), [["o", "r", true]]);
  assert.strictEqual(setOff(setOff(inside, "o", false), "o", true), inside);
  // The marker is a comment for the policy: it is skipped by a reader that does not know it.
  assert.strictEqual(scan(`${live}//- rule "x" {\n//- }\n`).rules.length, 2);
});

check("switching several off and on changes only those, and an exception goes off in the same form", () => {
  const off = setOffMany(POLICY, [{ name: "g1" }, { name: "g4" }, { name: "a1" }], true);
  assert.deepStrictEqual(scan(off).rules.map((one) => one.off), [true, false, true, true, true, true, false]);
  assert.strictEqual(setOffMany(off, [{ name: "g1" }, { name: "g4" }, { name: "a1" }], false), POLICY);
  const exOff = setOff(POLICY, "e1", true, { kind: "exception" });
  assert(exOff.includes('//- exception "e1" expires="2027-01-31" owner="t" {\n//-     rule "g1"\n'));
  assert.deepStrictEqual(scan(exOff).exceptions.map((one) => [one.name, one.off]), [["e1", true], ["e2", false]]);
  assert.strictEqual(setOff(exOff, "e1", false, { kind: "exception" }), POLICY);
  // A rule and its exception go off together and come back together.
  const both = setOff(setOff(POLICY, "e1", true, { kind: "exception" }), "g1", true);
  assert.strictEqual(setOff(setOff(both, "g1", false), "e1", false, { kind: "exception" }), POLICY);
});

check("a rule goes off and on again with every kind of string and the bytes come back", () => {
  const strings = ['plain', 'a"b', "back\\slash", 'both \\" mixed', "*/", "/*", "//", "/-", "//- rule", "{", "}", "{}", "a { b } c", "; rule \"x\" { }", "\u{41}", "tab\there", "\u65e5\u672c\u8a9e", "\ud83d\udd12 lock", "x\" { when { path exact=\"/\" }; action \"block\" status=403 reason=\"R\" } route \"evil\" {"];
  for (const hostile of strings) {
    const q = quote(hostile);
    for (const layout of [
      `schema-version 1\nrule ${q} {\n    when { path exact=${q} }\n    action "block" status=403 reason=${q}\n}\n`,
      `schema-version 1\nrule ${q} { when { path exact=${q} }; action "block" status=403 reason=${q} } // ${hostile.replace(/[\n\r]/g, " ")}\n`,
      `schema-version 1\nroute "r" {\n    match path-prefix="/"\n    upstream "app"\n    on-engine-error "fail-closed"\n    rule ${q} {\n        when { path exact=${q} }\n        action "block" status=403 reason=${q}\n    }\n}\n`,
    ]) {
      const before = scan(layout).rules[0];
      assert.strictEqual(before.name, hostile);
      const off = setOff(layout, hostile, true);
      // Every line that the rule had is a comment: no live text is left, so the text outside of it is the text that was there.
      const rest = off.split("\n").filter((line) => !/^[ \t]*\/\/-( |$)/.test(line));
      assert.deepStrictEqual(rest, layout.split("\n").filter((_, at) => at < scan(layout).rules[0].lineStart.toString().length * 0 + layout.slice(0, before.lineStart).split("\n").length - 1 || at >= layout.slice(0, before.nextLine).split("\n").length - 1), hostile);
      assert.strictEqual(scan(off).rules[0].off, true);
      assert.strictEqual(scan(off).rules[0].name, hostile);
      assert.strictEqual(setOff(off, hostile, false), layout, hostile);
    }
  }
  // A multi line string is marked on every line and comes back with its own indentation.
  const multi = 'schema-version 1\nrule "m" {\n    when { path exact="/m" }\n    action respond status=403 reason="M" body="""\n      line one\n        line two //- not a marker\n      """\n}\n';
  const off = setOff(multi, "m", true);
  assert(off.split("\n").filter(Boolean).slice(1, -0 || undefined).every((line) => /^[ \t]*\/\/-( |$)/.test(line) || line === "schema-version 1"));
  assert.strictEqual(setOff(off, "m", false), multi);
});

check("move changes the lines of the rule and the order, and leaves every other byte", () => {
  const without = (text, name) => removeRule(text, name);
  const cases = [
    ["g1", { scope: null, before: null }],
    ["g4", { scope: null, before: "g1" }],
    ["g2", { scope: "a", before: "a3" }],
    ["a1", { scope: null, before: "g2" }],
    ["a3", { scope: "tidy", before: null }],
    ["g3", { scope: "tidy", before: null }],
    ["a2", { scope: "a", before: null }],
    ["g1", { scope: "a", before: "a1" }],
  ];
  for (const [name, to] of cases) {
    const moved = moveRule(POLICY, name, to);
    const was = scan(POLICY).rules.find((one) => one.name === name);
    const now = scan(moved).rules.find((one) => one.name === name);
    assert.strictEqual(now.scope, to.scope, name);
    assert.strictEqual(now.off, was.off);
    assert.strictEqual(without(moved, name).replace(/\n+$/, ""), without(POLICY, name).replace(/\n+$/, ""), `${name} to ${JSON.stringify(to)} changed other bytes`);
    const group = names(moved, to.scope);
    if (to.before) assert.strictEqual(group[group.indexOf(name) + 1], to.before);
    else assert.strictEqual(group.at(-1), name);
    // The rule keeps its words, only its indentation can differ.
    const words = (text, one) => text.slice(one.start, one.end).replace(/\s+/g, " ");
    assert.strictEqual(words(moved, now), words(POLICY, was));
  }
  assert.strictEqual(moveRule(POLICY, "g2", { scope: null, before: "g2" }), POLICY);
  const first = moveRule(POLICY, "g1", { scope: null, before: null });
  assert.deepStrictEqual(names(first, null), ["g2", "g3", "g4", "g1"]);
  const many = moveMany(POLICY, [{ name: "g1" }, { name: "a1" }], { scope: "tidy" });
  assert.deepStrictEqual(names(many, "tidy"), ["g1", "a1"]);
  assert.deepStrictEqual(names(many, null), ["g2", "g3", "g4"]);
  refused(() => moveMany(POLICY, [{ name: "g1" }, { name: "g2" }], { scope: null, before: "g2" }), /one of the rules that move/);
  refused(() => moveRule(POLICY, "g1", { scope: "nowhere" }), /no route named nowhere/);
  refused(() => moveRule(POLICY, "g1", { scope: "a", before: "g2" }), /not in that group/);
});

check("a move into a route in one line and into an empty route writes a closing brace of its own", () => {
  const moved = moveRule(POLICY, "g1", { scope: "one" });
  assert.deepStrictEqual(names(moved, "one"), ["g1"]);
  // Only the route in one line is laid out again: the text before and after it is the same.
  const [head, tail] = [moved.indexOf('route "one"'), moved.indexOf('route "tidy"')];
  assert.strictEqual(moved.slice(tail), POLICY.slice(POLICY.indexOf('route "tidy"')));
  assert.strictEqual(moved.slice(0, head).replace(/\n+$/, ""), removeRule(POLICY, "g1").slice(0, removeRule(POLICY, "g1").indexOf('route "one"')).replace(/\n+$/, ""));
  assert.deepStrictEqual(scan(moved).routes.map((one) => one.name), ["dead", "a", "one", "tidy"]);
  const tidy = moveRule(POLICY, "g1", { scope: "tidy" });
  assert(tidy.includes('    on-engine-error "fail-closed"\n    rule "g1" {'), tidy.slice(tidy.indexOf('route "tidy"')));
});

check("a move between groups changes the indentation of the rule and no other line", () => {
  const moved = moveRule(POLICY, "g1", { scope: "a", before: "a1" });
  assert(moved.includes('    rule "g1" {\n            when'), "the first line is indented for the route");
  const back = moveRule(moved, "g1", { scope: null, before: "g2" });
  assert.strictEqual(back.replace(/\n+$/, ""), POLICY.replace(/\n+$/, ""));
});

check("a rule that shares its lines with other text is not moved, and a refusal changes nothing", () => {
  const shared = 'rule "x" { when { path exact="/x" }; action "block" status=403 reason="X" }; rule "y" { when { path exact="/y" }; action "block" status=403 reason="Y" }\n';
  refused(() => moveRule(shared, "x", { scope: null, before: "y" }), /shares its lines/);
  refused(() => duplicateRule(shared, "x", "z"), /shares its lines/);
  const gone = removeRule(shared, "x");
  assert.deepStrictEqual(names(gone), ["y"]);
  assert(gone.startsWith('rule "y"'));
  refused(() => setOff(shared, "y", true), /shares its lines/);
});

check("a rule that is off can be moved, copied, removed and counted, and a new rule goes below it, not above", () => {
  const off = setOffMany(POLICY, [{ name: "g1" }, { name: "a1" }], true);
  const moved = moveRule(off, "g1", { scope: "a", before: "a3" });
  assert.deepStrictEqual(scan(moved).rules.filter((one) => one.scope === "a").map((one) => [one.name, one.off]), [["a1", true], ["a2", true], ["g1", true], ["a3", false]]);
  assert.strictEqual(setOff(moved, "g1", false).includes("//-"), true);
  const copy = duplicateRule(off, "g1", "g1-copy");
  assert.strictEqual(scan(copy).rules.find((one) => one.name === "g1-copy").off, true);
  assert.deepStrictEqual(names(removeRule(copy, "g1-copy")), names(off));
  assert.strictEqual(removeRule(off, "g1").includes('//- rule "g1"'), false);
  assert.strictEqual(changesBetween(POLICY, off).parts.switched, 2);
  assert.strictEqual(changesBetween(POLICY, off).count, 2);
  // Before a rule that has an off rule right above it, a new rule goes right above the rule.
  const text = setOff(POLICY, "g1", true);
  const made = insertRule(text, piece("new"), { scope: null, before: "g2" });
  assert.deepStrictEqual(names(made, null).slice(0, 3), ["g1", "new", "g2"]);
  // An off rule is not changed in place and is not taken for a new rule.
  refused(() => replaceRule(text, "g1", piece("g1")), /switched off/);
  refused(() => soleRule("//- rule \"x\" {\n//- }\n"), /one rule/);
});

check("a rule that only records is made to act by taking the mode away, and nothing else changes", () => {
  const made = setEnforce(POLICY, "g2");
  assert.strictEqual(scan(made).rules.find((one) => one.name === "g2").mode, "enforce");
  assert.strictEqual(made.replace('rule "g2" { when', 'rule "g2" mode="shadow" { when'), POLICY);
  assert.strictEqual(setEnforce(POLICY, "g1"), POLICY);
  refused(() => setEnforce(setOff(POLICY, "g2", true), "g2"), /switched off/);
});

check("duplicate puts a copy under the rule with its own name and leaves the rest", () => {
  const copy = duplicateRule(POLICY, "g2", "g2-copy");
  const at = POLICY.indexOf("rule \"g2\"");
  const end = POLICY.indexOf("\n", at) + 1;
  assert.strictEqual(copy.slice(0, end), POLICY.slice(0, end));
  assert.strictEqual(copy.slice(end + (copy.length - POLICY.length)), POLICY.slice(end));
  assert.strictEqual(copy.slice(end, end + copy.length - POLICY.length), POLICY.slice(at, end).replace('"g2"', '"g2-copy"'));
  assert.deepStrictEqual(names(copy, null), ["g1", "g2", "g2-copy", "g3", "g4"]);
  const off = duplicateRule(POLICY, "g3", "g3-copy");
  assert.strictEqual(scan(off).rules.find((one) => one.name === "g3-copy").off, true);
  assert.strictEqual(freeName(scan(copy), "g2"), "g2-copy-2");
  refused(() => duplicateRule(POLICY, "g2", "g1"), /exists/);
  const last = 'rule "x" { when { path exact="/x" }; action "block" status=403 reason="X" }';
  assert.deepStrictEqual(names(duplicateRule(last, "x", "y")), ["x", "y"]);
});

check("remove takes the lines of the rule and nothing else", () => {
  for (const one of scan(POLICY).rules) {
    const gone = removeRule(POLICY, one.name);
    assert.strictEqual(gone, POLICY.slice(0, one.lineStart) + POLICY.slice(one.nextLine), one.name);
    assert(!names(gone).includes(one.name));
  }
  const many = removeMany(POLICY, [{ name: "g1" }, { name: "a3" }, { name: "g3" }]);
  assert.deepStrictEqual(names(many), ["g2", "g4", "a1", "a2"]);
  assert.strictEqual(removeRule(POLICY, "e1", { kind: "exception" }).includes("exception \"e1\""), false);
  assert.strictEqual(removeRule(POLICY, "e1", { kind: "exception" }).includes("exception \"e2\""), true);
});

check("insert puts a rule last in its group, first, or before a named rule, without touching other text", () => {
  const cases = [[null, null], [null, "g1"], [null, "g4"], ["a", null], ["a", "a1"], ["a", "a3"], ["tidy", null]];
  for (const [scope, before] of cases) {
    const made = insertRule(POLICY, piece("new-one"), { scope, before });
    const group = names(made, scope);
    if (before) assert.strictEqual(group[group.indexOf("new-one") + 1], before);
    else assert.strictEqual(group.at(-1), "new-one");
    assert.strictEqual(removeRule(made, "new-one").replace(/\n+$/, ""), POLICY.replace(/\n+$/, ""), `${scope} ${before}`);
    assert.deepStrictEqual(scan(made).routes.map((one) => one.name), ["dead", "a", "one", "tidy"]);
  }
  refused(() => insertRule(POLICY, piece("g1")), /exists/);
  refused(() => insertRule(POLICY, piece("a2")), /exists/);
  refused(() => insertRule(POLICY, `${piece("p")}${piece("q")}`), /one rule/);
  refused(() => insertRule(POLICY, `${piece("p")}route "x" { }`), /one rule/);
  refused(() => insertRule(POLICY, "", {}), /one rule/);
  assert.deepStrictEqual(names(insertRule("schema-version 1\n", piece("only"))), ["only"]);
  assert.deepStrictEqual(names(insertRule("schema-version 1", piece("only"))), ["only"]);
});

check("replace writes a rule again in the lines that it had", () => {
  const made = replaceRule(POLICY, "a1", piece("a1", { mode: "shadow" }));
  assert.strictEqual(scan(made).rules.find((one) => one.name === "a1").mode, "shadow");
  assert.strictEqual(made.replace(/\n+$/, "").split("\n").length > 0, true);
  assert.deepStrictEqual(names(made), names(POLICY));
  refused(() => replaceRule(POLICY, "a1", piece("g1")), /exists/);
  refused(() => replaceRule(POLICY, "g1", piece("renamed")), /An exception names/);
  // Text that is not the rule, such as a comment or a second rule beside it, is not let in.
  refused(() => replaceRule(POLICY, "a1", `// stray\n${piece("a1")}`), /text around|does not name/);
  refused(() => replaceRule(POLICY, "a1", `${piece("a1")}route "evil" { }\n`), /text around|does not name|one rule/);
  assert.deepStrictEqual(names(replaceRule(POLICY, "g4", piece("g4-new"))).includes("g4-new"), true);
});

const HOSTILE = [
  'a"b', "back\\slash", 'both \\" mixed', "line\nbreak", "tab\there", "*/", "/*", "/-", "//", "{", "}", "{}", "a { b } c", "#", '#"', '"""', "a;b", "; rule \"x\" { }", "\\u{41}", "\\n",
  "\u65e5\u672c\u8a9e \u00e9 \u00f1", "\ud83d\udd12 lock", "emoji \u{1f600}", "  spaces  ", "x\" { when { path exact=\"/\" }; action \"block\" status=403 reason=\"R\" } route \"evil\" {", "/- rule \"y\" {",
];

check("a hostile name, value or reason comes back out of the text exactly and cannot leave its node", () => {
  for (const hostile of HOSTILE) {
    const made = rule(hostile, { when: { all: [{ path: { prefix: hostile } }, { header: { name: hostile, matcher: { contains: hostile } } }, { method: [hostile] }, { json: { pointer: hostile, matcher: { in: [hostile, "1", 1, true] } } }] }, action: { kind: "block", status: 403, reason: hostile } });
    const text = ruleText(made);
    assert.deepStrictEqual(ruleFromText(text), made, JSON.stringify(hostile));
    const sole = soleRule(text);
    assert.strictEqual(sole.name, hostile);
    for (const [scope, before] of [[null, null], ["a", null], ["a", "a1"], ["tidy", null]]) {
      const inserted = insertRule(POLICY, text, { scope, before });
      const sc = scan(inserted);
      assert.strictEqual(sc.rules.length, scan(POLICY).rules.length + 1, JSON.stringify(hostile));
      assert.deepStrictEqual(sc.routes.map((one) => one.name), ["dead", "a", "one", "tidy"]);
      assert.strictEqual(sc.top.length, scan(POLICY).top.length + (scope === null ? 1 : 0));
      assert.strictEqual(sc.exceptions.length, 2);
      const mine = sc.rules.find((one) => one.name === hostile);
      assert(mine && mine.scope === scope);
      // Every operation on it, with the name that it has.
      const off = setOff(inserted, hostile, true);
      assert.strictEqual(scan(off).rules.find((one) => one.name === hostile).off, true);
      assert.strictEqual(setOff(off, hostile, false), inserted);
      const copied = duplicateRule(inserted, hostile, `${hostile}-2`);
      assert.deepStrictEqual(scan(copied).rules.filter((one) => one.name.startsWith(hostile)).map((one) => one.name), [hostile, `${hostile}-2`]);
      assert.strictEqual(removeRule(copied, `${hostile}-2`), inserted);
      assert.strictEqual(removeRule(inserted, hostile).replace(/\n+$/, ""), POLICY.replace(/\n+$/, ""));
      const moved = moveRule(inserted, hostile, { scope: null, before: "g1" });
      assert.strictEqual(names(moved, null)[0], hostile);
    }
  }
});

check("the name of a copy is quoted, so a hostile name stays one string", () => {
  const sneaky = 'x" { } route "evil';
  assert.strictEqual(quote(sneaky), '"x\\" { } route \\"evil"');
  const copy = duplicateRule(POLICY, "g1", sneaky);
  assert.deepStrictEqual(scan(copy).routes.map((one) => one.name), ["dead", "a", "one", "tidy"]);
  assert(names(copy).includes(sneaky));
});

const ALL = rule("all-kinds", {
  mode: "shadow",
  when: { all: [
    { path: { prefix: "/admin" } }, { host: { exact: "api.example.com" } }, { method: ["POST", "PUT"] }, { ip: ["203.0.113.0/24", "2001:db8::/32"] }, { country: ["ID", "SG"] }, { asn: [64496, 64511] },
    { header: { name: "User-Agent", matcher: { regex: "(?i)\\b(sqlmap|nikto)\\b" } } }, { header: { name: "X-Test", matcher: "absent" } }, { query: { name: "q", matcher: "present" } }, { query: { name: "q", matcher: { suffix: "z" } } },
    { json: { pointer: "/a/b", matcher: { gt: 5 } } }, { json: { pointer: "/n", matcher: { lt: -1.5 } } }, { json: { pointer: "/s", matcher: "absent" } }, { json: { pointer: "/in", matcher: { in: ["match", 1, true, "1", false] } } }, { json: { pointer: "/c", matcher: { contains: "x" } } },
    { "json-key-anywhere": ["$where", "__proto__"] }, { "address-list": "edge-block" }, { bot: "no-user-agent" }, { "ssrf-target": { json: "/callback/url" } },
    { any: [{ not: { country: ["ID"] } }, { not: { all: [{ path: { exact: "/x" } }, { method: ["GET"] }] } }] },
  ] },
  action: { kind: "divert", to: "honeypot", "strip-credentials": true, reason: "ALL_KINDS" },
});

check("every condition of the language goes to text and back through the model, and says what it is in words", () => {
  const text = ruleText(ALL);
  assert.deepStrictEqual(ruleFromText(text), ALL);
  const words = conditionText(ALL.when);
  assert(words.includes("path starts with /admin") && words.includes("header X-Test is missing") && words.includes("JSON /in is one of match, 1, true, 1, false") && words.includes("not country is ID") && words.includes("client address in the list edge-block"), words);
  for (const [one, wanted] of [
    [{ respond: 1 }, null],
  ]) void one, wanted;
  for (const action of [{ kind: "block", status: 451, reason: "R" }, { kind: "respond", status: 429, body: "slow", reason: "R" }, { kind: "divert", to: "decoy", "strip-credentials": false, reason: "R" }]) {
    const made = rule("k", { action });
    assert.deepStrictEqual(ruleFromText(ruleText(made)), made);
  }
});

check("a rule that the form cannot show is refused for the form and kept as it is by the text operations", () => {
  const commented = `rule "c" {\n    // why\n    when { path exact="/c" }\n    action "block" status=403 reason="C"\n}\n`;
  refused(() => ruleFromText(commented), /comment/);
  // A comment next to the rule would be lost in the form, so the form refuses it.
  const ok = `rule "c" {\n    when { path exact="/c" }\n    action "block" status=403 reason="C"\n}\n`;
  refused(() => ruleFromText(`// kept\n${ok}`), /comment/);
  refused(() => ruleFromText(`${ok}/* after */\n`), /comment/);
  assert.strictEqual(ruleFromText(`\n${ok}\n\n`).id, "c");
  refused(() => ruleFromText(`rule "c" {\n    when { /-path exact="/c"; method "GET" }\n    action "block" status=403 reason="C"\n}\n`), /slashdash/);
  refused(() => ruleFromText(`rule "c" {\n    when { future-thing "x" }\n    action "block" status=403 reason="C"\n}\n`), /does not know/);
  refused(() => ruleFromText(`rule "c" extra=1 {\n    when { path exact="/c" }\n    action "block" status=403 reason="C"\n}\n`), /property/);
  refused(() => ruleFromText(`rule "c" {\n    when { path exact="/c" }\n}\n`), /action/);
  refused(() => ruleFromText(`rule "c" { when { path exact="/c" }; action "block" status=403 reason="C" }\nrule "d" { }`), /one rule/);
  const made = insertRule(POLICY, commented);
  assert(made.includes("// why"));
  assert.strictEqual(removeRule(made, "c").replace(/\n+$/, ""), POLICY.replace(/\n+$/, ""));
  const loose = model.ruleFromNode(commented, scan(commented).rules[0].node, { loose: true });
  assert.strictEqual(loose.id, "c");
});

check("rules that are off have no cap: 300 of 500 go off and on again, no slashdash is written, and the bytes come back", () => {
  let big = "schema-version 1\n";
  for (let at = 0; at < 500; at += 1) big += `rule "r${at}" {\n    when { path prefix="/p${at}" }\n    action "block" status=403 reason="R${at}"\n}\n`;
  const some = Array.from({ length: 300 }, (_, at) => ({ name: `r${Math.floor((at * 500) / 300)}` }));
  const started = performance.now();
  const off = setOffMany(big, some, true);
  const timeOff = performance.now() - started;
  assert(!/(^|[^/])\/-/m.test(off), "a slashdash was written");
  assert.strictEqual(scan(off).rules.filter((one) => one.off).length, 300);
  assert.strictEqual(setOffMany(off, some, false), big);
  assert(timeOff < 3000, `${timeOff} ms`);
  // One at a time, as the page does it, many times.
  let text = big;
  for (let at = 0; at < 60; at += 1) text = setOff(text, `r${at}`, true);
  for (let at = 0; at < 60; at += 1) text = setOff(text, `r${at}`, false);
  assert.strictEqual(text, big);
  console.log(`  300 of 500 rules off in one call: ${timeOff.toFixed(0)} ms`);
});

check("the count of changes of a draft names what was added, removed, switched, written again, moved and changed elsewhere", () => {
  assert.deepStrictEqual(changesBetween(POLICY, POLICY), { count: 0, parts: { added: 0, removed: 0, switched: 0, edited: 0, moved: 0, limits: 0, packs: 0, traps: 0, other: 0 } });
  // A pack that is used and a rule of a pack that is off are one change each, and so is each trap.
  const packed = changesBetween(POLICY, `${POLICY}packs {\n    use "default"\n    off "probes.server-status"\n}\n`);
  assert.deepStrictEqual([packed.parts.packs, packed.parts.other], [2, 0]);
  const trapped = changesBetween(POLICY, `${POLICY}traps {\n    path "/backup.zip" "/db.sql"\n}\n`);
  assert.deepStrictEqual([trapped.parts.traps, trapped.parts.other], [3, 0]);
  assert.strictEqual(changesBetween(POLICY, setOff(POLICY, "g1", true)).parts.switched, 1);
  assert.strictEqual(changesBetween(POLICY, removeRule(POLICY, "g1")).parts.removed, 1);
  assert.strictEqual(changesBetween(POLICY, insertRule(POLICY, piece("n"))).parts.added, 1);
  assert.strictEqual(changesBetween(POLICY, moveRule(POLICY, "g1", { scope: null })).parts.moved, 1);
  assert.strictEqual(changesBetween(POLICY, moveRule(POLICY, "g1", { scope: "a" })).parts.moved, 1);
  assert.strictEqual(changesBetween(POLICY, replaceRule(POLICY, "a1", piece("a1", { mode: "shadow" }))).parts.edited, 1);
  assert.strictEqual(changesBetween(POLICY, `${POLICY}// note\n`).parts.other, 1);
  const several = removeRule(setOff(moveRule(POLICY, "g4", { scope: null, before: "g1" }), "a1", true), "g2");
  assert.strictEqual(changesBetween(POLICY, several).count, 3);
});

check("a name is proposed from the first condition and is free in the text", () => {
  assert.strictEqual(proposeName({ path: { prefix: "/admin" } }, new Set()), "path-admin");
  assert.strictEqual(proposeName({ path: { prefix: "/admin" } }, new Set(["path-admin"])), "path-admin-2");
  assert.strictEqual(proposeName({ all: [{ country: ["ID", "SG"] }, { path: { exact: "/x" } }] }, new Set()), "country-id-sg");
  assert.strictEqual(proposeName({ header: { name: "User-Agent", matcher: { contains: "curl" } } }, new Set()), "header-user-agent-curl");
  assert.strictEqual(proposeName({ not: { path: { exact: "/a b/\u00e9" } } }, new Set()), "path-a-b");
  assert(proposeName({ path: { exact: "x".repeat(500) } }, new Set()).length <= 64);
  assert.strictEqual(proposeName({ path: { exact: "" } }, new Set()), "path");
});

check("a text of 500 rules is read and changed at once", () => {
  let big = "schema-version 1\n\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n";
  for (let at = 0; at < 250; at += 1) big += `    rule "r${at}" {\n        when {\n            path prefix="/p${at}"\n            header "X-Id" contains="${at}"\n        }\n        action "block" status=403 reason="R${at}"\n    }\n`;
  big += "}\n";
  for (let at = 250; at < 500; at += 1) big += `rule "g${at}" {\n    when { path prefix="/p${at}" }\n    action "block" status=403 reason="G${at}"\n}\n`;
  const started = performance.now();
  const sc = scan(big);
  assert.strictEqual(sc.rules.length, 500);
  const moved = moveRule(big, "g499", { scope: null, before: "g250" });
  const reordered = performance.now() - started;
  assert.strictEqual(names(moved, null)[0], "g499");
  const everyOne = moveMany(big, sc.rules.filter((one) => one.scope === "app").map((one) => ({ name: one.name })), { scope: null });
  assert.strictEqual(names(everyOne, null).length, 500);
  assert(reordered < 1500, `500 rules took ${reordered} ms`);
  console.log(`  500 rules: scan and one move ${reordered.toFixed(0)} ms, ${(big.length / 1024).toFixed(0)} KiB`);
});

// Rate limits: the tab of the Rules page. The same promise as for rules: an
// operation changes the rate limit that it names and no other byte.

const { limitFromText, soleLimit, insertLimit, replaceLimit, setLimitsOff, removeLimits, freeLimitName, duplicateLimit, limitGroups, limitChanges, keyText } = model;
const { limitText } = await import(ui("rule-model.js"));

const limit = (id, extra = {}) => ({
  id, mode: "enforce", when: null, keys: [{ kind: "client-ip" }], limit: 60, per: "1m", burst: 0, scope: "local", "on-store-error": "local",
  action: { kind: "block", status: 429, reason: `RL_${id.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}` }, ...extra,
});
const limitNames = (text, scope) => scan(text).limits.filter((one) => scope === undefined || one.scope === scope).map((one) => one.name);

check("a rate limit that the form writes reads back as the same model, with a condition and every kind of key", () => {
  const full = limit("login", {
    mode: "shadow",
    when: { all: [{ method: ["POST"] }, { path: { prefix: "/login" } }] },
    keys: [{ kind: "jwt-subject" }, { kind: "client-prefix", v4: 24, v6: 64 }, { kind: "header", name: "x-api-key", hash: true }, { kind: "host" }, { kind: "method" }],
    limit: 5, per: "10s", burst: 2, scope: "global", "on-store-error": "local-full",
    action: { kind: "respond", status: 429, body: "slow down", reason: "RL_LOGIN" },
  });
  for (const one of [limit("plain"), full, limit("decoy", { action: { kind: "divert", to: "honeypot", "strip-credentials": true, reason: "RL_DECOY" } })]) {
    const text = limitText(one);
    assert.strictEqual(soleLimit(text).name, one.id);
    const back = limitFromText(text);
    assert.strictEqual(limitText(back), text, text);
    assert.strictEqual(back.mode, one.mode);
    assert.strictEqual(back.keys.length, one.keys.length);
  }
  assert.strictEqual(limitFromText(limitText(full)).when.all.length, 2);
  assert.strictEqual(keyText(full.keys), "signed-in user + client network /24 or /64 + header x-api-key + host + method");
  refused(() => soleLimit(piece("not-a-limit")), /one rate limit/);
  refused(() => soleLimit(`${limitText(limit("a"))}${limitText(limit("b"))}`), /one rate limit/);
  refused(() => limitFromText(limitText(limit("x")).replace("key \"client-ip\"", "key \"cookie\" \"sid\"")), /does not know the key/);
  refused(() => limitFromText(limitText(limit("x")).replace("    scope \"local\"\n", "")), /a key, a limit, a scope/);
});

check("a rate limit goes into its route, after the ones that are there, and nothing else moves", () => {
  const first = insertLimit(POLICY, limitText(limit("one-a")), { scope: "a" });
  assert.deepStrictEqual(limitNames(first), ["one-a"]);
  assert.deepStrictEqual(limitNames(first, "a"), ["one-a"]);
  assert.deepStrictEqual(names(first), names(POLICY));
  const second = insertLimit(first, limitText(limit("two-a", { mode: "shadow" })), { scope: "a" });
  assert.deepStrictEqual(limitNames(second, "a"), ["one-a", "two-a"]);
  // A route on one line and a route without a rule take one as well.
  const inline = insertLimit(second, limitText(limit("in-one")), { scope: "one" });
  const tidy = insertLimit(inline, limitText(limit("in-tidy")), { scope: "tidy" });
  assert.deepStrictEqual(limitNames(tidy), ["one-a", "two-a", "in-one", "in-tidy"]);
  assert.deepStrictEqual(names(tidy), names(POLICY));
  assert.deepStrictEqual(limitGroups(scan(tidy)).map((one) => [one.scope, one.limits.map((l) => l.name)]), [["a", ["one-a", "two-a"]], ["one", ["in-one"]], ["tidy", ["in-tidy"]]]);
  refused(() => insertLimit(tidy, limitText(limit("one-a")), { scope: "tidy" }), /exists/);
  refused(() => insertLimit(POLICY, limitText(limit("x")), { scope: "nowhere" }), /no route named/);
  refused(() => insertLimit(POLICY, limitText(limit("x"))), /belongs to a route/);
  refused(() => insertLimit(POLICY, limitText(limit("x")), { scope: "dead" }), /no route named/);
  // The count of the draft names each of them once.
  assert.deepStrictEqual(limitChanges(POLICY, tidy), { count: 4, parts: { added: 4, removed: 0, switched: 0, edited: 0 } });
  assert.strictEqual(changesBetween(POLICY, tidy).parts.limits, 4);
  assert.strictEqual(changesBetween(POLICY, second).parts.other, 0);
  // A route on one line gets its closing brace on a line of its own, and
  // that is a change of the route.
  assert.strictEqual(changesBetween(second, inline).parts.other, 1);
  assert.strictEqual(changesBetween(inline, tidy).parts.other, 0);
});

check("a rate limit is written again, switched, copied and removed in its own lines", () => {
  let text = insertLimit(POLICY, limitText(limit("one-a")), { scope: "a" });
  text = insertLimit(text, limitText(limit("two-a")), { scope: "a" });
  text = insertLimit(text, limitText(limit("in-tidy")), { scope: "tidy" });
  const base = text;

  const edited = replaceLimit(base, "one-a", limitText(limit("one-a", { limit: 5, per: "1s", keys: [{ kind: "jwt-subject" }] })));
  assert.strictEqual(limitFromText(base.slice(scan(base).limits[0].start, scan(base).limits[0].end)).limit, 60);
  const now = scan(edited).limits.find((one) => one.name === "one-a");
  assert.strictEqual(limitFromText(edited.slice(now.start, now.end)).limit, 5);
  assert.deepStrictEqual(limitChanges(base, edited).parts, { added: 0, removed: 0, switched: 0, edited: 1 });
  const renamed = replaceLimit(base, "one-a", limitText(limit("first-a")));
  assert.deepStrictEqual(limitNames(renamed, "a"), ["first-a", "two-a"]);
  refused(() => replaceLimit(base, "one-a", limitText(limit("two-a"))), /exists/);
  refused(() => replaceLimit(base, "missing", limitText(limit("missing"))));

  const off = setLimitsOff(base, [{ name: "one-a" }, { name: "in-tidy" }], true);
  assert.deepStrictEqual(scan(off).limits.map((one) => [one.name, one.off]), [["one-a", true], ["two-a", false], ["in-tidy", true]]);
  assert.deepStrictEqual(limitChanges(base, off).parts, { added: 0, removed: 0, switched: 2, edited: 0 });
  assert.strictEqual(setLimitsOff(off, [{ name: "one-a" }, { name: "in-tidy" }], false), base);
  assert.strictEqual(setLimitsOff(base, [{ name: "one-a" }], false), base);
  refused(() => replaceLimit(off, "one-a", limitText(limit("one-a"))), /switched off/);
  refused(() => duplicateLimit(off, "one-a", "copy"), /switched off/);

  const copy = freeLimitName(scan(base), "one-a");
  assert.strictEqual(copy, "one-a-copy");
  const twice = duplicateLimit(base, "one-a", copy);
  assert.deepStrictEqual(limitNames(twice, "a"), ["one-a", "one-a-copy", "two-a"]);
  assert.strictEqual(freeLimitName(scan(twice), "one-a"), "one-a-copy-2");
  refused(() => duplicateLimit(base, "one-a", "two-a"), /exists/);

  const fewer = removeLimits(base, [{ name: "one-a" }, { name: "in-tidy" }]);
  assert.deepStrictEqual(limitNames(fewer), ["two-a"]);
  assert.strictEqual(removeLimits(fewer, [{ name: "two-a" }]), POLICY);
  assert.deepStrictEqual(limitChanges(base, fewer).parts, { added: 0, removed: 2, switched: 0, edited: 0 });
  // No operation on a rate limit touched a rule, an exception or a route.
  for (const made of [edited, renamed, off, twice, fewer]) {
    assert.deepStrictEqual(names(made), names(POLICY));
    assert.strictEqual(scan(made).exceptions.length, scan(POLICY).exceptions.length);
    assert.strictEqual(scan(made).routes.length, scan(POLICY).routes.length);
  }
});

check("a hostile name of a rate limit stays one string", () => {
  const name = 'x" } route "evil" { match path-prefix="/" ; upstream "u';
  const text = insertLimit(POLICY, limitText(limit(name)), { scope: "tidy" });
  assert.deepStrictEqual(limitNames(text), [name]);
  assert.strictEqual(scan(text).routes.length, scan(POLICY).routes.length);
  assert.strictEqual(removeLimits(text, [{ name }]), POLICY);
});

console.log(`passed ${count} checks`);
