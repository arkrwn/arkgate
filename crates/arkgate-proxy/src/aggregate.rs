//! The answer of an aggregate route of ADR 0049: what one backend answer
//! must be, and how the answers become one JSON object.
//!
//! Pure: bytes in, bytes out. It never touches Pingora, the filesystem or
//! the network, and it builds no JSON tree: a checked answer stays the text
//! that came, so the memory is the body and not a multiple of it.

use arkgate_engine::ir::{AggregateFailure, AggregateRoute};
use std::collections::BTreeMap;

/// The member that only the proxy writes. A backend key may not start with
/// it, so no backend answer can shadow it. It is written first, before
/// every key of a backend, so that a reader finds it without reading on.
pub const RESERVED: &str = "_arkgate";

/// The most levels of the combined body, the object that the proxy writes
/// counted as the first. A client that reads the answer with a limit of 32
/// can read every answer that this module gives.
pub const MAX_DEPTH: usize = 32;

/// The deepest value of one backend answer, its outermost value at 0. That
/// value is the second level of the combined body, so 30 here is level 32
/// there. The limit of a transformation is its own and two higher: an
/// answer that it takes whole would be too deep under a key.
const BACKEND_DEPTH: usize = MAX_DEPTH - 2;

/// Checks one backend answer in one pass and gives its text back.
pub fn value(body: &[u8], max_bytes: u64) -> Result<&[u8], &'static str> {
    // The checks of a transformation apply here too: UTF-8, duplicate keys,
    // numbers that cannot be kept, trailing bytes and the size, by the same
    // code. They walk the bytes once and keep no tree. Only the depth is
    // lower, by the level that the combined object adds.
    let checked = crate::transform::check_within(body, max_bytes, BACKEND_DEPTH);
    checked.map_err(|refused| match refused {
        crate::transform::Refused::TooLarge => "size",
        crate::transform::Refused::Parse => "parse",
        crate::transform::Refused::Number => "number",
        crate::transform::Refused::DuplicateKey => "duplicate-key",
        crate::transform::Refused::Depth => "depth",
        crate::transform::Refused::Pointer => "pointer",
    })?;
    Ok(body)
}

/// What the client gets from the backend answers, in the order of the block.
#[derive(Debug)]
pub enum Answer {
    Complete(Vec<u8>),
    Partial(Vec<u8>),
    /// Nothing to send: a backend failed under `on-failure "all"`, or all did.
    Failed,
}

/// Combines the answers, one per backend and in the order of the block.
/// `Err` is a refusal that no failure mode passes on.
pub fn answer(
    route: &AggregateRoute,
    answers: Vec<Option<Vec<u8>>>,
) -> Result<Answer, &'static str> {
    let mut members: BTreeMap<&str, &[u8]> = BTreeMap::new();
    let mut failed = Vec::new();
    for (backend, answer) in route.backends.iter().zip(&answers) {
        match answer {
            Some(text) => {
                members.insert(backend.key.as_str(), text.as_slice());
            }
            None => failed.push(backend.key.as_str()),
        }
    }
    let partial = !failed.is_empty();
    if partial && (route.on_failure == AggregateFailure::All || members.is_empty()) {
        return Ok(Answer::Failed);
    }
    let mut body = Vec::new();
    body.push(b'{');
    if partial {
        // Not a member of the map: the order of the bytes would put a key
        // that starts with an upper case letter or a digit before it.
        failed.sort();
        serde_json::to_writer(&mut body, RESERVED).map_err(|_| "parse")?;
        body.push(b':');
        serde_json::to_writer(&mut body, &serde_json::json!({ "partial": failed }))
            .map_err(|_| "parse")?;
    }
    // The text of a backend goes in as it came: a number keeps its spelling
    // and nothing is parsed twice.
    for (key, text) in &members {
        if body.len() > 1 {
            body.push(b',');
        }
        serde_json::to_writer(&mut body, key).map_err(|_| "parse")?;
        body.push(b':');
        body.extend_from_slice(text);
    }
    body.push(b'}');
    if body.len() as u64 > route.max_total_bytes {
        return Err("size");
    }
    Ok(if partial {
        Answer::Partial(body)
    } else {
        Answer::Complete(body)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_engine::ir::AggregateBackend;

    fn route(on_failure: AggregateFailure) -> AggregateRoute {
        AggregateRoute {
            timeout_ms: 2000,
            backend_timeout_ms: 1000,
            max_bytes: 1024,
            max_total_bytes: 1024,
            on_failure,
            backends: vec![
                AggregateBackend {
                    upstream: "a".into(),
                    path: "/a".into(),
                    key: "a".into(),
                    forward_headers: Vec::new(),
                },
                AggregateBackend {
                    upstream: "b".into(),
                    path: "/b".into(),
                    key: "b".into(),
                    forward_headers: Vec::new(),
                },
            ],
        }
    }

    fn some(text: &str) -> Option<Vec<u8>> {
        Some(text.as_bytes().to_vec())
    }

    #[test]
    fn a_value_is_read_only_as_a_whole_checked_json() {
        assert_eq!(value(br#"{"a":1}"#, 1024), Ok(br#"{"a":1}"#.as_slice()));
        // The text is kept as it came, so a number keeps its spelling.
        assert_eq!(value(br#"{"a":1e2}"#, 1024), Ok(br#"{"a":1e2}"#.as_slice()));
        assert_eq!(value(br#"{"a":1"#, 1024).unwrap_err(), "parse");
        assert_eq!(value(br#"[]"#, 1024), Ok(b"[]".as_slice()));
        assert_eq!(
            value(br#"{"a":1,"a":2}"#, 1024).unwrap_err(),
            "duplicate-key"
        );
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert_eq!(value(deep.as_bytes(), 1024).unwrap_err(), "depth");
        assert_eq!(value(br#"{"a":1e400}"#, 1024).unwrap_err(), "number");
        assert_eq!(value(br#"{"a":1}"#, 4).unwrap_err(), "size");
    }

    /// The levels of a JSON text, counted without the code under test: one
    /// for each open bracket around a value, and one for a value that is
    /// not a container.
    fn levels(text: &str) -> usize {
        let (mut open, mut deepest, mut in_string, mut escaped) = (0usize, 0usize, false, false);
        let mut previous = b' ';
        for byte in text.bytes() {
            if in_string {
                match byte {
                    _ if escaped => escaped = false,
                    b'\\' => escaped = true,
                    b'"' => in_string = false,
                    _ => {}
                }
                continue;
            }
            match byte {
                b'[' | b'{' => {
                    open += 1;
                    deepest = deepest.max(open);
                }
                b']' | b'}' => open -= 1,
                b'"' => {
                    in_string = true;
                    deepest = deepest.max(open + 1);
                }
                b'0'..=b'9' | b't' | b'f' | b'n' if matches!(previous, b'[' | b':' | b',') => {
                    deepest = deepest.max(open + 1);
                }
                _ => {}
            }
            previous = byte;
        }
        deepest
    }

    fn nested(arrays: usize, inside: &str) -> String {
        "[".repeat(arrays) + inside + &"]".repeat(arrays)
    }

    #[test]
    fn the_combined_body_has_at_most_32_levels() {
        // At the limit: the combined object and 31 levels of a backend.
        let deepest = [nested(31, ""), nested(30, "1"), nested(30, r#""x""#)];
        for text in &deepest {
            assert_eq!(value(text.as_bytes(), 1024), Ok(text.as_bytes()), "{text}");
            let answers = vec![some(text), some("{}")];
            let Answer::Complete(body) = answer(&route(AggregateFailure::All), answers).unwrap()
            else {
                panic!("not a complete answer");
            };
            let body = String::from_utf8(body).unwrap();
            assert_eq!(levels(&body), MAX_DEPTH, "{body}");
            // A reader with the usual limits takes it.
            assert!(serde_json::from_str::<serde_json::Value>(&body).is_ok());
        }
        // One level more. The transformation takes two more than that.
        for text in [nested(32, ""), nested(31, "1"), nested(31, r#"{"a":1}"#)] {
            assert_eq!(value(text.as_bytes(), 1024).unwrap_err(), "depth", "{text}");
            assert!(crate::transform::check(text.as_bytes(), 1024).is_ok());
        }
        // The marker of a partial answer is far from the limit.
        let Answer::Partial(body) = answer(
            &route(AggregateFailure::Partial),
            vec![some(&deepest[0]), None],
        )
        .unwrap() else {
            panic!("not a partial answer");
        };
        assert_eq!(levels(&String::from_utf8(body).unwrap()), MAX_DEPTH);
    }

    #[test]
    fn every_answer_goes_under_its_key() {
        let answers = vec![some(r#"{"n":1}"#), some(r#"{"n":2}"#)];
        let Answer::Complete(body) = answer(&route(AggregateFailure::All), answers).unwrap() else {
            panic!("not a complete answer");
        };
        assert_eq!(
            String::from_utf8(body).unwrap(),
            r#"{"a":{"n":1},"b":{"n":2}}"#
        );
    }

    #[test]
    fn a_failure_follows_the_mode() {
        let one_failed = || vec![some(r#"{"n":1}"#), None];
        assert!(matches!(
            answer(&route(AggregateFailure::All), one_failed()).unwrap(),
            Answer::Failed
        ));
        let Answer::Partial(body) =
            answer(&route(AggregateFailure::Partial), one_failed()).unwrap()
        else {
            panic!("not a partial answer");
        };
        assert_eq!(
            String::from_utf8(body).unwrap(),
            r#"{"_arkgate":{"partial":["b"]},"a":{"n":1}}"#
        );
        // Nothing succeeded, whatever the mode.
        assert!(matches!(
            answer(&route(AggregateFailure::Partial), vec![None, None]).unwrap(),
            Answer::Failed
        ));
    }

    #[test]
    fn the_marker_is_the_first_member_whatever_the_keys_are() {
        // An upper case letter and a digit sort before `_`.
        let mut route = route(AggregateFailure::Partial);
        route.backends[0].key = "Zed".into();
        route.backends[1].key = "0".into();
        let Answer::Partial(body) = answer(&route, vec![some("1"), None]).unwrap() else {
            panic!("not a partial answer");
        };
        assert_eq!(
            String::from_utf8(body).unwrap(),
            r#"{"_arkgate":{"partial":["0"]},"Zed":1}"#
        );
    }

    #[test]
    fn the_combined_body_is_bounded() {
        let mut route = route(AggregateFailure::All);
        route.max_total_bytes = 10;
        assert_eq!(
            answer(&route, vec![some(r#"{"n":1}"#), some(r#"{"n":2}"#)]).unwrap_err(),
            "size"
        );
    }
}
