//! The answer of an aggregate route of ADR 0049: what one backend answer
//! must be, and how the answers become one JSON object.
//!
//! Pure: bytes in, a value out. It never touches Pingora, the filesystem or
//! the network.

use arkgate_engine::ir::{AggregateFailure, AggregateRoute};
use serde_json::{Map, Value};

/// The member that only the proxy writes. A backend key may not start with
/// it, so no backend answer can shadow it.
pub const RESERVED: &str = "_arkgate";

/// The parsed value of one backend answer, or the cause of its refusal.
pub fn value(body: &[u8], max_bytes: u64) -> Result<Value, &'static str> {
    // The checks of a transformation apply here too: depth, duplicate keys
    // and numbers that cannot be kept exactly.
    crate::transform::check(body, max_bytes).map_err(|refused| match refused {
        crate::transform::Refused::TooLarge => "size",
        crate::transform::Refused::Parse => "parse",
        crate::transform::Refused::Number => "number",
        crate::transform::Refused::DuplicateKey => "duplicate-key",
        crate::transform::Refused::Depth => "depth",
        crate::transform::Refused::Pointer => "pointer",
    })?;
    serde_json::from_slice(body).map_err(|_| "parse")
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
pub fn answer(route: &AggregateRoute, answers: Vec<Option<Value>>) -> Result<Answer, &'static str> {
    let (mut members, mut failed) = (Map::new(), Vec::new());
    for (backend, answer) in route.backends.iter().zip(answers) {
        match answer {
            Some(value) => {
                members.insert(backend.key.clone(), value);
            }
            None => failed.push(backend.key.clone()),
        }
    }
    let partial = !failed.is_empty();
    if partial {
        if route.on_failure == AggregateFailure::All || members.is_empty() {
            return Ok(Answer::Failed);
        }
        failed.sort();
        let marker = Map::from_iter([(
            "partial".to_owned(),
            Value::Array(failed.into_iter().map(Value::String).collect()),
        )]);
        members.insert(RESERVED.to_owned(), Value::Object(marker));
    }
    let body = serde_json::to_vec(&Value::Object(members)).map_err(|_| "parse")?;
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
    use serde_json::json;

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

    #[test]
    fn a_value_is_read_only_as_a_whole_checked_json() {
        assert_eq!(value(br#"{"a":1}"#, 1024), Ok(json!({"a": 1})));
        assert_eq!(value(br#"{"a":1"#, 1024).unwrap_err(), "parse");
        assert_eq!(value(br#"[]"#, 1024), Ok(json!([])));
        assert_eq!(
            value(br#"{"a":1,"a":2}"#, 1024).unwrap_err(),
            "duplicate-key"
        );
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert_eq!(value(deep.as_bytes(), 1024).unwrap_err(), "depth");
        assert_eq!(value(br#"{"a":1e400}"#, 1024).unwrap_err(), "number");
        assert_eq!(value(br#"{"a":1}"#, 4).unwrap_err(), "size");
    }

    #[test]
    fn every_answer_goes_under_its_key() {
        let answers = vec![Some(json!({"n": 1})), Some(json!({"n": 2}))];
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
        let one_failed = || vec![Some(json!({"n": 1})), None];
        assert!(matches!(
            answer(&route(AggregateFailure::All), one_failed()).unwrap(),
            Answer::Failed
        ));
        let Answer::Partial(body) =
            answer(&route(AggregateFailure::Partial), one_failed()).unwrap()
        else {
            panic!("not a partial answer");
        };
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["a"], json!({"n": 1}));
        assert_eq!(value[RESERVED]["partial"], json!(["b"]));
        assert!(value.get("b").is_none());
        // Nothing succeeded, whatever the mode.
        assert!(matches!(
            answer(&route(AggregateFailure::Partial), vec![None, None]).unwrap(),
            Answer::Failed
        ));
    }

    #[test]
    fn the_combined_body_is_bounded() {
        let mut route = route(AggregateFailure::All);
        route.max_total_bytes = 10;
        assert_eq!(
            answer(&route, vec![Some(json!({"n": 1})), Some(json!({"n": 2}))]).unwrap_err(),
            "size"
        );
    }
}
