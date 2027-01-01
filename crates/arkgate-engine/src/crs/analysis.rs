//! Facts about an imported expression that let the evaluator skip it.
//!
//! The importer runs this once per rule. It is too slow for the request path.

use crate::ir::Pattern;
use regex_automata::{Input, hybrid::dfa::DFA, util::syntax};
use std::collections::HashSet;

/// Upper bound on the automaton states one search visits.
const STATE_LIMIT: usize = 20_000;

/// Bytes that ordinary values often contain, most common first. The search
/// tries to drop these from the answer, so that a rule is only kept awake by
/// bytes that ordinary values rarely contain.
const COMMON: &[u8] = b" ._-,@:/=&?+%#!*;~";

/// True when the expression can match some text made only of `alphabet`.
/// `None` when the search gave up.
fn can_match(dfa: &DFA, alphabet: &[u8]) -> Option<bool> {
    let mut cache = dfa.create_cache();
    let start = dfa.start_state_forward(&mut cache, &Input::new(b"")).ok()?;
    // Bytes of one class behave alike, so one of each is enough.
    let mut classes = HashSet::new();
    let bytes: Vec<u8> = alphabet
        .iter()
        .copied()
        .filter(|&b| classes.insert(dfa.byte_classes().get(b)))
        .collect();
    let mut seen = HashSet::from([start]);
    let mut todo = vec![start];
    while let Some(state) = todo.pop() {
        if seen.len() > STATE_LIMIT {
            return None;
        }
        // A match is reported one step late, at the next byte or at the end.
        if dfa.next_eoi_state(&mut cache, state).ok()?.is_match() {
            return Some(true);
        }
        for &byte in &bytes {
            let next = dfa.next_state(&mut cache, state, byte).ok()?;
            if next.is_match() {
                return Some(true);
            }
            if !next.is_dead() && !next.is_quit() && seen.insert(next) {
                todo.push(next);
            }
        }
    }
    Some(false)
}

/// Returns bytes of which every text that the expression matches contains at
/// least one. An empty answer means no such set was found.
///
/// The expression is read exactly as the evaluator compiles it: on bytes,
/// with a dot that matches a line feed and anchors that match at every line.
pub fn required_bytes(pattern: &Pattern) -> Vec<u8> {
    let config = DFA::config()
        .cache_capacity(64 << 20)
        .skip_cache_capacity_check(true);
    let syntax = syntax::Config::new()
        .unicode(false)
        .utf8(false)
        .dot_matches_new_line(true)
        .multi_line(true);
    let Ok(dfa) = DFA::builder()
        .configure(config)
        .syntax(syntax)
        .build(&pattern.source)
    else {
        return Vec::new();
    };
    let mut allowed: Vec<u8> = (0..=255u8).filter(u8::is_ascii_alphanumeric).collect();
    // An expression that matches plain letters and digits needs nothing else.
    if can_match(&dfa, &allowed) != Some(false) {
        return Vec::new();
    }
    for &byte in COMMON {
        allowed.push(byte);
        if can_match(&dfa, &allowed) != Some(false) {
            allowed.pop();
        }
    }
    (0..=255u8).filter(|b| !allowed.contains(b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn required(source: &str) -> Vec<u8> {
        required_bytes(&Pattern {
            source: source.into(),
        })
    }

    #[test]
    fn plain_expressions_need_nothing() {
        for source in ["(?i)union", "a|<b", "^$", "x*", r"\bselect\b"] {
            assert!(required(source).is_empty(), "{source}");
        }
        assert!(required("(").is_empty());
    }

    #[test]
    fn common_bytes_are_dropped_when_the_rest_still_covers_every_match() {
        // Every match has an angle bracket, so a space alone cannot wake the rule.
        let tag = required(r"(?i)<script[^>]*>");
        assert!(tag.contains(&b'<') && !tag.contains(&b' ') && !tag.contains(&b'.'));
        // A match can consist of letters and a dot only, so the dot stays.
        let dotted = required(r"(?i)\.php\d?$");
        assert!(dotted.contains(&b'.') && !dotted.contains(&b' '));
        // Either byte alone can complete a match, so both stay.
        let either = required(r"a(?:\(|;)b");
        assert!(either.contains(&b'(') && either.contains(&b';'));
        // A line feed inside a value counts like any other byte.
        assert!(required(r"a\nb").contains(&b'\n'));
    }

    #[test]
    fn the_answer_is_sound_on_samples() {
        let cases = [
            (r"(?i)<script[^>]*>", "<SCRIPT x>"),
            (r"(?:^|[^a-z])cmd\.exe", " cmd.exe"),
            (r"\$\{[^}]+\}", "${jndi}"),
            (r"(?i)\bon\w+\s*=", "onload ="),
        ];
        for (source, sample) in cases {
            let needed = required(source);
            assert!(!needed.is_empty(), "{source}");
            assert!(sample.bytes().any(|b| needed.contains(&b)), "{source}");
        }
    }
}
