#![no_main]

// `arkgate import-krakend` reads a file that somebody else wrote. Three
// inputs come from each run: the bytes as they are, a nesting probe, and a
// configuration built from the bytes, so that the checks below see real
// endpoints and not only refused files.
//
// What must hold for every input:
// - no panic, and the same bytes out for the same bytes in
// - the nesting bound: a value deeper than `MAX_DEPTH` is never read
// - a bounded report: at most `MAX_ENTRIES` entries, and at most
//   1024 bytes for each entry, 4096 for each endpoint, 8 times the source
//   and 4096 more
// - every policy that comes out compiles
// - without an allowed kind, no route for an endpoint that has an entry
//   that is `unsafe`, blocking or `manual-action`, nor when the root has one
//   that is `unsafe` or blocking
// - with kinds allowed, a route only when every unsafe kind of its endpoint
//   was allowed, and the route names exactly those kinds
// - no string value of the source in the report: the built configuration
//   carries a marker in its values, and the marker never comes out

use arkgate_policy::compile::compile;
use arkgate_policy::krakend::{
    Class, Error, MAX_DEPTH, MAX_ENDPOINTS, MAX_ENTRIES, Output, Status, UNSAFE_KINDS, translate,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use std::path::Path;

/// Planted in string values. It is not a kind, a code or a word of a
/// sentence of the translator, and it has no character that JSON escapes.
const MARKER: &str = "zq7MARKERzq7";

fn rendered(output: &Output) -> (Vec<u8>, Vec<u8>) {
    let policy = serde_json::to_vec(&output.policy).expect("a policy is JSON");
    let report = serde_json::to_vec(&output.report).expect("a report is JSON");
    (policy, report)
}

/// The deepest nesting of arrays and objects, outside strings.
fn nesting(source: &[u8]) -> usize {
    let (mut depth, mut deepest, mut text, mut escaped) = (0usize, 0usize, false, false);
    for byte in source {
        match (text, escaped, byte) {
            (true, true, _) => escaped = false,
            (true, false, b'\\') => escaped = true,
            (_, false, b'"') => text = !text,
            (false, _, b'[' | b'{') => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            (false, _, b']' | b'}') => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

fn check(source: &[u8], allow: &[&str], planted: bool) {
    let first = translate(source, allow);
    let second = translate(source, allow);
    let (output, again) = match (first, second) {
        (Ok(output), Ok(again)) => (output, again),
        (Err(first), Err(second)) => return assert_eq!(first, second),
        _ => panic!("one run read the source and the other did not"),
    };
    let (policy, report) = rendered(&output);
    assert_eq!(
        (&policy, &report),
        (&rendered(&again).0, &rendered(&again).1)
    );
    assert_eq!(output.upstreams, again.upstreams);
    assert!(
        nesting(source) <= usize::from(MAX_DEPTH),
        "a value deeper than the bound was read"
    );

    let (entries, endpoints) = (&output.report.entries, &output.report.endpoints);
    assert!(entries.len() <= MAX_ENTRIES && endpoints.len() <= MAX_ENDPOINTS);
    let bound = 1024 * entries.len() + 4096 * endpoints.len() + 8 * source.len() + 4096;
    assert!(
        report.len() <= bound,
        "a report of {} bytes for {}",
        report.len(),
        source.len()
    );
    assert!(output.policy.routes.len() <= endpoints.len());
    assert!(output.upstreams.len() <= 128 * endpoints.len());

    // A policy without routes is the same empty policy every time.
    if !output.policy.routes.is_empty() {
        compile(&output.policy, Path::new(".")).expect("an emitted policy compiles");
    }

    let below = |pointer: &str, base: &str| {
        pointer
            .strip_prefix(base)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let root = |pointer: &str| !below(pointer, "/endpoints");
    for endpoint in endpoints {
        let mine = |pointer: &str| below(pointer, &endpoint.pointer) || root(pointer);
        let own = || entries.iter().filter(|e| mine(&e.pointer));
        let mut kinds: Vec<&str> = own()
            .filter(|e| e.class == Class::Unsafe)
            .map(|e| e.code)
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        let blocked = own().any(|e| e.blocking)
            || own().any(|e| e.class == Class::ManualAction && !root(&e.pointer));
        let written = output
            .policy
            .routes
            .iter()
            .any(|r| Some(&r.id) == endpoint.route.as_ref());
        assert_eq!(written, endpoint.route.is_some());
        if written {
            assert!(
                !blocked,
                "a route for an endpoint that cannot be translated"
            );
            assert!(
                kinds.iter().all(|kind| allow.contains(kind)),
                "a route for a kind that was not allowed"
            );
            assert_eq!(
                endpoint.allowed, kinds,
                "the route does not say what was allowed"
            );
            let status = if kinds.is_empty() {
                Status::Emitted
            } else {
                Status::EmittedUnsafe
            };
            assert_eq!(endpoint.status, status);
        } else {
            assert!(endpoint.allowed.is_empty());
        }
    }
    if planted {
        let found = |bytes: &[u8]| bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes());
        assert!(!found(&report), "a value of the source is in the report");
        assert!(
            !found(output.upstreams.as_bytes()),
            "a value of the source is in the upstream lines"
        );
    }
}

/// Takes the next choice among `count`. The choices never run out, so a
/// short input builds a whole configuration too.
fn pick(choices: &mut impl Iterator<Item = u8>, count: u8) -> u8 {
    choices.next().unwrap_or(0) % count
}

/// An endless row of choices that every byte of the input changes.
fn choices(data: &[u8]) -> impl Iterator<Item = u8> {
    let mix = |state: u64, byte: &u8| (state ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    let mut state = data.iter().fold(0xcbf2_9ce4_8422_2325, mix) | 1;
    std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u8
    })
}

/// Sets a member to one of the values, or leaves it out for `null`.
fn set(bytes: &mut impl Iterator<Item = u8>, object: &mut Value, name: &str, values: &[Value]) {
    let value = &values[usize::from(pick(bytes, values.len() as u8))];
    if !value.is_null() {
        object[name] = value.clone();
    }
}

/// A configuration whose shape the bytes choose. Free text carries the marker.
fn build(data: &[u8]) -> Value {
    let bytes = &mut choices(data);
    let paths = [
        "/a",
        "/a/{id}",
        "/b/c",
        "/b/{x}/d",
        "/A",
        "/",
        "/a/../b",
        MARKER,
        "/zq7MARKERzq7?",
    ];
    let hosts = [
        json!(["http://10.0.0.1:8080"]),
        json!(["http://[fd00::1]"]),
        json!(["http://zq7MARKERzq7.internal"]),
        json!(["https://10.0.0.2"]),
        json!(["http://u:zq7MARKERzq7@10.0.0.3"]),
        json!(["http://10.0.0.1:80", "http://10.0.0.4:80"]),
        json!("zq7MARKERzq7"),
    ];
    let lists = [
        json!(["*"]),
        json!(["X-zq7MARKERzq7"]),
        json!([]),
        Value::Null,
        json!(MARKER),
    ];
    let encodings = [json!("no-op"), json!("json"), Value::Null, json!(MARKER)];
    let spaces = [
        "auth/validator",
        "qos/ratelimit/router",
        "security/cors",
        "security/http",
        "qos/circuit-breaker",
        "modifier/lua-endpoint",
        "telemetry/logging",
        "x/unknown",
    ];
    let mut endpoints = Vec::new();
    for _ in 0..pick(bytes, 6) {
        let path = paths[usize::from(pick(bytes, paths.len() as u8))];
        let mut backend = json!({ "url_pattern": path, "note": MARKER });
        set(bytes, &mut backend, "host", &hosts);
        set(bytes, &mut backend, "encoding", &encodings);
        set(
            bytes,
            &mut backend,
            "deny",
            &[Value::Null, Value::Null, json!([MARKER])],
        );
        set(
            bytes,
            &mut backend,
            "method",
            &[Value::Null, Value::Null, json!("POST")],
        );
        let mut endpoint = json!({ "endpoint": path, "backend": [backend] });
        set(
            bytes,
            &mut endpoint,
            "method",
            &[Value::Null, json!("GET"), json!("POST"), json!(MARKER)],
        );
        set(bytes, &mut endpoint, "output_encoding", &encodings);
        set(bytes, &mut endpoint, "input_headers", &lists);
        set(bytes, &mut endpoint, "input_query_strings", &lists);
        set(
            bytes,
            &mut endpoint,
            "timeout",
            &[Value::Null, json!(MARKER)],
        );
        set(
            bytes,
            &mut endpoint,
            "x-free",
            &[Value::Null, json!({ "deep": [MARKER] })],
        );
        let space = pick(bytes, 2 * spaces.len() as u8);
        if let Some(space) = spaces.get(usize::from(space)) {
            endpoint["extra_config"] = json!({ *space: { "jwk_url": MARKER } });
        }
        if pick(bytes, 8) == 0 {
            endpoint["backend"] = json!([endpoint["backend"][0], endpoint["backend"][0]]);
        }
        endpoints.push(endpoint);
    }
    let mut root = json!({ "version": 3, "name": MARKER, "endpoints": endpoints });
    set(bytes, &mut root, "host", &hosts);
    set(bytes, &mut root, "output_encoding", &encodings);
    let space = pick(bytes, 4 * spaces.len() as u8);
    if let Some(space) = spaces.get(usize::from(space)) {
        root["extra_config"] = json!({ *space: { "secret": MARKER } });
    }
    root
}

fuzz_target!(|data: &[u8]| {
    // The kinds that this run allows, one bit each. Two bytes cover the 11
    // kinds of UNSAFE_KINDS without shifting past a u8.
    const _: () = assert!(UNSAFE_KINDS.len() <= u16::BITS as usize);
    let bits = data
        .first_chunk::<2>()
        .map_or(0, |bytes| u16::from_le_bytes(*bytes));
    let kinds = UNSAFE_KINDS.into_iter().enumerate();
    let allow: Vec<&str> = kinds
        .filter(|(index, _)| bits >> index & 1 == 1)
        .map(|(_, kind)| kind)
        .collect();

    check(data, &[], false);
    check(data, &allow, false);

    // A value nested up to 47 levels: read at the bound, refused above it.
    let depth = usize::from(data.get(2).copied().unwrap_or(0) % 48);
    let probe = format!(
        "{{\"version\":3,\"x\":{}0{}}}",
        "[".repeat(depth),
        "]".repeat(depth)
    );
    let read = translate(probe.as_bytes(), &[]);
    if depth < usize::from(MAX_DEPTH) {
        assert!(read.is_ok(), "{depth} arrays in an object were refused");
    } else {
        assert!(
            matches!(read, Err(Error::Syntax(_))),
            "{depth} arrays in an object were read"
        );
    }

    let built = build(data.get(3..).unwrap_or_default()).to_string();
    check(built.as_bytes(), &[], true);
    check(built.as_bytes(), &allow, true);
    check(built.as_bytes(), &UNSAFE_KINDS, true);
});
