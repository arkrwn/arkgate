#![no_main]

use arkgate_engine::ir::{AggregateBackend, AggregateFailure, AggregateRoute};
use arkgate_proxy::aggregate::{Answer, answer, value};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// The members of all objects of a value.
fn members(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(members).sum(),
        Value::Object(inner) => inner.len() + inner.values().map(members).sum::<usize>(),
        _ => 0,
    }
}

/// The colons of a JSON text that are not in a string: one for each member
/// as it was written. `serde_json` keeps the last of two members with one
/// name, so a text with more colons than its value has members had a name
/// twice.
fn written(text: &[u8]) -> usize {
    let (mut count, mut inside, mut escaped) = (0, false, false);
    for byte in text {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if inside => escaped = true,
            b'"' => inside = !inside,
            b':' if !inside => count += 1,
            _ => {}
        }
    }
    count
}

fn backend(key: &str) -> AggregateBackend {
    AggregateBackend {
        upstream: key.into(),
        path: "/".into(),
        key: key.into(),
        forward_headers: Vec::new(),
    }
}

// A body that the aggregate takes is exactly one JSON value for another
// parser, with no member name twice, and the combined body is one object
// with the configured keys, the marker when a backend failed, and the same
// values.
fuzz_target!(|data: &[u8]| {
    let Some((&choice, body)) = data.split_first() else {
        return;
    };
    if value(body, 1 << 20).is_err() {
        return;
    }
    let read: Value = serde_json::from_slice(body).expect("a taken body is one JSON value");
    assert_eq!(written(body), members(&read), "a member name twice");
    let partial = choice & 1 == 1;
    let route = AggregateRoute {
        timeout_ms: 2000,
        backend_timeout_ms: 1000,
        max_bytes: 1 << 20,
        max_total_bytes: 1 << 22,
        on_failure: AggregateFailure::Partial,
        backends: vec![backend("a"), backend("Zed")],
    };
    let answers = vec![Some(body.to_vec()), (!partial).then(|| body.to_vec())];
    let combined = match answer(&route, answers) {
        Ok(Answer::Complete(combined)) if !partial => combined,
        Ok(Answer::Partial(combined)) if partial => combined,
        _ => panic!("two bodies within the limits were not combined"),
    };
    let whole: Value = serde_json::from_slice(&combined).expect("the combined body is JSON");
    let Value::Object(inner) = &whole else {
        panic!("the combined body is no object");
    };
    assert_eq!(written(&combined), members(&whole), "a key twice");
    let names: Vec<&str> = inner.keys().map(String::as_str).collect();
    if partial {
        assert_eq!(names, ["_arkgate", "a"]);
        assert_eq!(inner["_arkgate"], serde_json::json!({"partial": ["Zed"]}));
    } else {
        assert_eq!(names, ["Zed", "a"]);
        assert_eq!(inner["Zed"], read);
    }
    assert_eq!(inner["a"], read);
});
