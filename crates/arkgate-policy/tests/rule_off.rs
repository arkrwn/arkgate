//! The Rules page of the admin UI switches a rule off by writing the marker
//! `//- ` in front of every line of the rule: line comments, which the parser
//! skips at no cost. A rule written behind the slashdash of KDL
//! (`/-rule`) is skipped as well, but the parser caps how many blocks there can
//! be behind slashdashes, which is why the page does not write them. These
//! tests pin down what the parser and the compiler of this repository do with
//! both: the node is skipped, the compiled policy and its hash are those of a
//! policy without the rule, an exception that names the rule stops the compile,
//! the order of the text is the order of the compiled rules, and the guard on
//! slashdashes is unchanged.

use std::path::Path;

use arkgate_config::kdl;
use arkgate_policy::compile::compile;
use arkgate_policy::hash::policy_hash;

const HEAD: &str = "schema-version 1\n\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n";

fn rule(name: &str, indent: &str) -> String {
    format!(
        "{indent}rule \"{name}\" {{\n{indent}    when {{ path exact=\"/{name}\" }}\n{indent}    action \"block\" status=403 reason=\"R_{}\"\n{indent}}}\n",
        name.to_uppercase().replace('-', "_")
    )
}

fn off(name: &str, indent: &str, dash: &str) -> String {
    rule(name, indent).replacen("rule", &format!("{dash}rule"), 1)
}

fn build(global: &[String], route: &[String], tail: &str) -> String {
    format!("{HEAD}{}}}\n{}{tail}", route.concat(), global.concat())
}

fn hash_of(text: &str) -> Result<String, String> {
    let policy = kdl::from_str(text).map_err(|error| error.to_string())?;
    let compiled = compile(&policy, Path::new(".")).map_err(|error| format!("{error:?}"))?;
    policy_hash(&compiled).map_err(|error| format!("{error:?}"))
}

#[test]
fn a_rule_behind_the_slashdash_is_the_policy_without_it() {
    let without = build(&[rule("g1", "")], &[rule("a1", "    ")], "");
    for dash in ["/-", "/- ", "/-\t"] {
        let with = build(
            &[rule("g1", ""), off("g2", "", dash)],
            &[rule("a1", "    "), off("a2", "    ", dash)],
            "",
        );
        assert_eq!(
            hash_of(&with).unwrap(),
            hash_of(&without).unwrap(),
            "dash {dash:?}"
        );
    }
    // A hidden rule of any size and layout.
    let long = "/-rule \"g2\" mode=\"shadow\" {\n    when {\n        // a comment\n        any { path prefix=\"/a\"; not { country \"ID\" } }\n        json \"/q\" { in 1 2 \"x\" }\n    }\n    action \"block\" status=403 reason=\"G2\"\n}\n";
    let with = build(
        &[rule("g1", ""), long.to_string()],
        &[rule("a1", "    ")],
        "",
    );
    assert_eq!(hash_of(&with).unwrap(), hash_of(&without).unwrap());
    // And it is not a no-op when switched on.
    let on = build(&[rule("g1", ""), rule("g2", "")], &[rule("a1", "    ")], "");
    assert_ne!(hash_of(&on).unwrap(), hash_of(&without).unwrap());
}

#[test]
fn a_name_that_is_off_is_free_for_another_rule_and_a_name_that_is_on_is_not() {
    let both = build(&[rule("g1", ""), off("g1", "", "/-")], &[], "");
    assert!(hash_of(&both).is_ok());
    let twice = build(&[rule("g1", ""), rule("g1", "")], &[], "");
    assert!(
        hash_of(&twice)
            .unwrap_err()
            .contains("duplicate rule identifier")
    );
}

#[test]
fn an_exception_that_names_a_rule_that_is_off_does_not_compile_until_it_is_off_too() {
    let exception = "exception \"e\" expires=\"2999-01-31\" owner=\"t\" {\n    rule \"g1\"\n    when { ip \"203.0.113.0/28\" }\n}\n";
    let on = build(&[rule("g1", "")], &[], exception);
    assert!(hash_of(&on).is_ok());
    let off_rule = build(&[off("g1", "", "/-")], &[], exception);
    let message = hash_of(&off_rule).unwrap_err();
    assert!(message.contains("rule `g1` does not exist"), "{message}");
    let both = build(&[off("g1", "", "/-")], &[], &format!("/-{exception}"));
    assert_eq!(
        hash_of(&both).unwrap(),
        hash_of(&build(&[], &[], "")).unwrap()
    );
}

#[test]
fn the_order_of_the_text_is_the_order_of_the_compiled_rules() {
    let text = build(
        &[
            rule("g1", ""),
            rule("g2", ""),
            off("g3", "", "/-"),
            rule("g4", ""),
        ],
        &[rule("a2", "    "), rule("a1", "    ")],
        "",
    );
    let policy = kdl::from_str(&text).unwrap();
    let compiled = compile(&policy, Path::new(".")).unwrap();
    let globals: Vec<_> = compiled.rules.iter().map(|one| one.id.as_str()).collect();
    assert_eq!(globals, ["g1", "g2", "g4"]);
    let routed: Vec<_> = compiled.routes[0]
        .rules
        .iter()
        .map(|one| one.id.as_str())
        .collect();
    assert_eq!(routed, ["a2", "a1"]);
    // Moving a rule in the text changes the order and the hash.
    let moved = build(
        &[
            rule("g2", ""),
            rule("g1", ""),
            off("g3", "", "/-"),
            rule("g4", ""),
        ],
        &[rule("a2", "    "), rule("a1", "    ")],
        "",
    );
    assert_ne!(hash_of(&moved).unwrap(), hash_of(&text).unwrap());
}

/// The number of rules behind a slashdash that a document of this size takes.
/// The guard stays as it is: it protects the admin role from a document that
/// makes the parser work in proportion to two to the power of the blocks. This
/// is why the page does not write a slashdash, and the tests above of lines
/// with the marker show that those have no cap.
#[test]
fn the_parser_refuses_too_many_blocks_behind_slashdashes_for_the_size_of_the_document() {
    let padding = "// padding\n".repeat(280);
    let base = format!("schema-version 1\n{padding}");
    let hidden = |n: usize| {
        (0..n)
            .map(|at| off(&format!("r{at}"), "", "/-"))
            .collect::<String>()
    };
    let size = base.len();
    // size * 2^n is at most 4 MiB.
    let limit = (4_194_304f64 / size as f64).log2().floor() as usize;
    assert!(kdl::from_str(&format!("{base}{}", hidden(limit))).is_ok());
    let message = kdl::from_str(&format!("{base}{}", hidden(limit + 1)))
        .unwrap_err()
        .to_string();
    assert!(message.contains("too many blocks behind /-"), "{message}");
}

/// Every line of a rule with the marker at the indentation of the rule, the way
/// the page writes it (`dashLines` in `crates/arkgate-admin/ui/rule-order.js`).
fn marked(text: &str, indent: &str) -> String {
    text.split_inclusive('\n')
        .map(|line| match line.strip_prefix(indent) {
            Some(rest) => format!("{indent}//- {rest}"),
            None => format!("//- {line}"),
        })
        .collect()
}

/// The strings that the language allows, as source text: escapes, a raw
/// string, a multi line string, and the characters that mean something to the
/// parser or to a person reading a policy.
const LITERALS: [&str; 14] = [
    "\"plain\"",
    "\"a\\\"b\"",
    "\"back\\\\slash\"",
    "\"line\\nbreak and \\r and \\t\"",
    "\"\\u{41}\\u{2028}\"",
    "\"*/\"",
    "\"/*\"",
    "\"//\"",
    "\"/-\"",
    "\"//- rule\"",
    "\"{ } a { b } c ; rule \\\"x\\\" {\"",
    "#\"raw \\n \"quote\" and \\ \"#",
    "\"\"\"\n    one\n      two // not a comment\n    \"\"\"",
    "\"x\\\" { when { path exact=\\\"/\\\" }; action \\\"block\\\" status=403 reason=\\\"R\\\" } route \\\"evil\\\" {\"",
];

fn hostile_rule(literal: &str, indent: &str) -> String {
    let body = format!(
        "rule {literal} {{\n    when {{ path exact={literal} }}\n    action \"block\" status=403 reason={literal}\n}}\n"
    );
    body.split_inclusive('\n')
        .map(|line| format!("{indent}{line}"))
        .collect()
}

#[test]
fn a_rule_in_marked_lines_is_the_policy_without_it_whatever_its_strings() {
    let without = build(&[rule("g1", "")], &[rule("a1", "    ")], "");
    for literal in LITERALS {
        // The marked rule is global once, in the route once, and last once.
        let global = marked(&hostile_rule(literal, ""), "");
        let routed = marked(&hostile_rule(literal, "    "), "    ");
        let with = build(
            &[rule("g1", ""), global.clone()],
            &[routed.clone(), rule("a1", "    ")],
            "",
        );
        assert_eq!(
            hash_of(&with).unwrap(),
            hash_of(&without).unwrap(),
            "{literal}"
        );
        // Marked lines of two rules in a row are two rules that are off.
        let two = build(
            &[global.clone(), global, rule("g1", "")],
            &[routed.clone(), routed, rule("a1", "    ")],
            "",
        );
        assert_eq!(
            hash_of(&two).unwrap(),
            hash_of(&without).unwrap(),
            "{literal}"
        );
    }
}

#[test]
fn a_line_break_inside_a_string_is_refused_and_a_marker_on_every_line_covers_it() {
    // A string of one line cannot hold a real line break: the reader refuses it.
    let live = "rule \"x\" {\n    when { path exact=\"/a\nrule y\" }\n    action \"block\" status=403 reason=\"R\"\n}\n";
    assert!(kdl::from_str(&build(&[live.to_string()], &[], "")).is_err());
    // With the marker on every line, as the page writes it, what was a line of text is a comment.
    let hidden = marked(live, "");
    let policy = build(&[rule("g1", ""), hidden], &[], "");
    assert_eq!(
        hash_of(&policy).unwrap(),
        hash_of(&build(&[rule("g1", "")], &[], "")).unwrap()
    );
    // A line that does not have the marker is live text, which is why every line gets one.
    let half =
        live.replacen("\n    when", "\n//- when", 1)
            .replacen("rule \"x\"", "//- rule \"x\"", 1);
    assert!(kdl::from_str(&build(&[half], &[], "")).is_err());
}

#[test]
fn a_character_that_ends_a_line_for_some_readers_is_refused_inside_a_marked_rule() {
    // The marker is safe only because the reader refuses these everywhere, comments included.
    for sign in [
        "\r", "\u{000b}", "\u{000c}", "\u{0085}", "\u{2028}", "\u{2029}",
    ] {
        let text = format!(
            "{HEAD}}}\n//- rule \"x\" {{\n//-     // a note{sign}rule \"live\" {{ when {{ path exact=\"/l\" }}; action \"block\" status=403 reason=\"L\" }}\n//- }}\n"
        );
        let error = kdl::from_str(&text).unwrap_err().to_string();
        assert!(
            error.contains("is not allowed in a policy"),
            "{sign:?} {error}"
        );
    }
    // A carriage return before a line feed is a line break of its own and is fine.
    let crlf = format!(
        "{HEAD}}}\r\n//- rule \"x\" {{\r\n//-     when {{ path exact=\"/x\" }}\r\n//- }}\r\n"
    );
    assert!(kdl::from_str(&crlf).is_ok());
}

#[test]
fn an_exception_that_names_a_rule_is_marked_with_it() {
    let exception = "exception \"e\" expires=\"2999-01-31\" owner=\"t\" {\n    rule \"g1\"\n    when { ip \"203.0.113.0/28\" }\n}\n";
    let none = hash_of(&build(&[], &[], "")).unwrap();
    // The rule alone is marked: the exception names a rule that is gone.
    let alone = build(&[marked(&rule("g1", ""), "")], &[], exception);
    assert!(
        hash_of(&alone)
            .unwrap_err()
            .contains("rule `g1` does not exist")
    );
    // Both are marked: the policy is as if neither were there.
    let both = build(&[marked(&rule("g1", ""), "")], &[], &marked(exception, ""));
    assert_eq!(hash_of(&both).unwrap(), none);
}

#[test]
fn rules_that_are_off_in_marked_lines_have_no_cap() {
    // Behind a slashdash the parser stops at a few blocks for a document of this size, as the next test shows. Lines of comment cost nothing.
    let hidden: Vec<String> = (0..400)
        .map(|at| marked(&rule(&format!("r{at}"), ""), ""))
        .collect();
    let text = build(&[rule("g1", "")], &[], &hidden.concat());
    assert!(text.len() > 40_000);
    let without = build(&[rule("g1", "")], &[], "");
    assert_eq!(hash_of(&text).unwrap(), hash_of(&without).unwrap());
}
