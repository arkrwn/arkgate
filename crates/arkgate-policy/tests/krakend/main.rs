//! Tests of the KrakenD translation, see ADR 0055.
//!
//! The fixtures are synthetic and written for these tests. Run with
//! `UPDATE_GOLDEN=1` to write the golden reports again, then read the diff.

use std::path::{Path, PathBuf};

use arkgate_config::model::{Expect, ExpectAction, TestCase, TestRequest};
use arkgate_policy::compile::compile;
use arkgate_policy::krakend::{
    Class, Error, MAX_BYTES, MAX_DEPTH, MAX_ENDPOINTS, Output, Status, translate,
};
use arkgate_policy::selftest;
use serde_json::{Value, json};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/krakend/fixtures")
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(name)).expect("the fixture exists")
}

fn run(source: &Value, allow_unsafe: bool) -> Output {
    translate(source.to_string().as_bytes(), allow_unsafe).expect("the source is read")
}

/// The three files as the command writes them.
fn rendered(output: &Output) -> String {
    let policy = serde_json::to_string_pretty(&output.policy).unwrap();
    let report = serde_json::to_string_pretty(&output.report).unwrap();
    format!("{policy}\n{}\n{report}\n", output.upstreams)
}

/// An endpoint that Arkgate expresses exactly, with one member replaced.
fn exact(name: &str, value: Value) -> Value {
    let mut endpoint = json!({
        "endpoint": "/a",
        "output_encoding": "no-op",
        "input_headers": ["*"],
        "input_query_strings": ["*"],
        "backend": [{ "host": ["http://10.0.0.1:80"], "url_pattern": "/a", "encoding": "no-op" }]
    });
    if !name.is_empty() {
        endpoint[name] = value;
    }
    endpoint
}

fn file(endpoints: Vec<Value>) -> Value {
    json!({ "version": 3, "endpoints": endpoints })
}

fn codes(output: &Output) -> Vec<&str> {
    output.report.entries.iter().map(|e| e.code).collect()
}

fn golden(name: &str, allow_unsafe: bool, expected: &str) {
    let output = translate(&fixture(name), allow_unsafe).unwrap();
    compile(&output.policy, Path::new(".")).expect("the emitted policy compiles");
    let text = serde_json::to_string_pretty(&output.report).unwrap() + "\n";
    let path = fixtures().join(expected);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let wanted = std::fs::read_to_string(&path).expect("the golden report exists");
    assert_eq!(text, wanted, "{expected} differs, see UPDATE_GOLDEN");
}

#[test]
fn the_reports_match_the_golden_files() {
    golden("exact.json", false, "exact.report.json");
    golden("mixed.json", false, "mixed.report.json");
    golden("mixed.json", true, "mixed.unsafe.report.json");
}

#[test]
fn an_exact_configuration_becomes_routes_with_no_flag() {
    let output = translate(&fixture("exact.json"), false).unwrap();
    let summary = &output.report.summary;
    assert_eq!((summary.endpoints, summary.routes), (3, 3));
    assert_eq!((summary.unsafe_, summary.manual_action), (0, 0));
    let routes = &output.policy.routes;
    assert_eq!(routes[0].matcher.path.as_deref(), Some("/v1/status"));
    assert_eq!(routes[0].matcher.methods, ["GET"]);
    let rewrite = routes[0].rewrite.as_ref().unwrap();
    assert_eq!(rewrite.strip_prefix.as_deref(), Some("/v1"));
    assert_eq!(rewrite.prepend_prefix.as_deref(), Some("/internal"));
    assert!(rewrite.request_headers.is_empty());
    assert_eq!(routes[1].matcher.methods, ["POST"]);
    assert_eq!(routes[1].upstream, "kd-u1");
    // The same address is one upstream, and a path that stays is no rewrite.
    assert_eq!(routes[2].upstream, "kd-u0");
    assert_eq!(routes[2].rewrite, None);
    assert_eq!(
        output.upstreams,
        "upstream name=\"kd-u0\" address=\"10.20.0.5:8080\"\nupstream name=\"kd-u1\" address=\"[fd00:20::7]:9000\"\n"
    );
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    for name in ["exact.json", "mixed.json"] {
        for allow_unsafe in [false, true] {
            let first = rendered(&translate(&fixture(name), allow_unsafe).unwrap());
            let second = rendered(&translate(&fixture(name), allow_unsafe).unwrap());
            assert_eq!(first, second);
        }
    }
    // The order of the members in the source makes no difference either.
    let a = br#"{"version":3,"name":"n","port":1,"endpoints":[]}"#;
    let b = br#"{"endpoints":[],"port":1,"name":"n","version":3}"#;
    let entries = |source: &[u8]| {
        serde_json::to_string(&translate(source, false).unwrap().report.entries).unwrap()
    };
    assert_eq!(entries(a), entries(b));
}

#[test]
fn a_restriction_that_is_not_carried_over_never_gives_an_open_route() {
    let namespace = |name: &str| ("extra_config", json!({ name: {} }));
    let backend = |name: &str, value: Value| {
        let mut endpoint = exact("", Value::Null);
        endpoint["backend"][0][name] = value;
        ("backend", endpoint["backend"].take())
    };
    let cases = [
        ("input_headers", json!(["Authorization"])),
        ("input_headers", json!([])),
        ("input_headers", json!(["*", "X-A"])),
        ("input_query_strings", json!(["page"])),
        ("output_encoding", json!("json")),
        ("endpoint", json!("/a/{id}")),
        namespace("auth/validator"),
        namespace("auth/signer"),
        namespace("qos/ratelimit/router"),
        namespace("security/bot-detector"),
        namespace("security/http"),
        namespace("validation/cel"),
        namespace("validation/json-schema"),
        namespace("something/new"),
        backend("encoding", json!("json")),
        backend("deny", json!(["secret"])),
        backend("allow", json!(["public"])),
        backend("input_headers", json!(["X-A"])),
        backend("extra_config", json!({ "qos/ratelimit/proxy": {} })),
    ];
    for (name, value) in cases {
        let mut endpoint = exact(name, value.clone());
        if name == "endpoint" {
            endpoint["backend"][0]["url_pattern"] = value.clone();
        }
        let source = file(vec![endpoint]);
        let closed = run(&source, false);
        assert!(closed.policy.routes.is_empty(), "{name} {value}");
        assert_eq!(
            closed.report.endpoints[0].status,
            Status::WithheldUnsafe,
            "{name} {value}"
        );
        assert_eq!(closed.report.endpoints[0].route, None);
        assert!(!closed.report.endpoints[0].because.is_empty());

        // The flag writes the route, and the report still says unsafe.
        let open = run(&source, true);
        assert_eq!(open.policy.routes.len(), 1, "{name} {value}");
        assert_eq!(open.report.endpoints[0].status, Status::EmittedUnsafe);
        assert!(open.report.summary.unsafe_ > 0);
        compile(&open.policy, Path::new(".")).expect("the emitted policy compiles");
    }
    // The member that is not there is a setting too.
    let mut bare = exact("", Value::Null);
    for name in ["input_headers", "input_query_strings", "output_encoding"] {
        bare.as_object_mut().unwrap().remove(name);
    }
    let output = run(&file(vec![bare]), false);
    assert!(output.policy.routes.is_empty());
    let implied = output
        .report
        .entries
        .iter()
        .filter(|e| e.implied && e.class == Class::Unsafe);
    assert_eq!(implied.count(), 3);
}

#[test]
fn a_restriction_at_the_root_holds_every_endpoint_back() {
    let mut source = file(vec![exact("", Value::Null), exact("endpoint", json!("/b"))]);
    assert_eq!(run(&source, false).policy.routes.len(), 2);
    source["extra_config"] = json!({ "security/http": { "allowed_hosts": ["a.test"] } });
    let output = run(&source, false);
    assert!(output.policy.routes.is_empty());
    for endpoint in &output.report.endpoints {
        assert_eq!(endpoint.status, Status::WithheldUnsafe);
        assert_eq!(endpoint.because, ["/extra_config/security~1http"]);
    }
    // A plugin of the server is never run, and no flag writes its routes.
    source["extra_config"] = json!({ "plugin/http-server": { "name": ["x"] } });
    let output = run(&source, true);
    assert!(output.policy.routes.is_empty());
    assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
}

#[test]
fn no_emitted_route_has_an_unsafe_entry_without_the_flag() {
    let output = translate(&fixture("mixed.json"), false).unwrap();
    for endpoint in &output.report.endpoints {
        let inside = format!("{}/", endpoint.pointer);
        let risky = output.report.entries.iter().any(|entry| {
            (entry.class == Class::Unsafe || entry.blocking)
                && (entry.pointer.starts_with(&inside) || entry.pointer == endpoint.pointer)
        });
        assert_eq!(endpoint.route.is_some(), !risky, "{}", endpoint.pointer);
    }
    let ids: Vec<_> = output.policy.routes.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["kd-e0"]);
    // Every setting has one entry and so one class.
    let entries = &output.report.entries;
    let mut settings: Vec<_> = entries.iter().map(|e| (&e.pointer, &e.setting)).collect();
    settings.sort();
    settings.dedup();
    assert_eq!(settings.len(), entries.len());
    let summary = &output.report.summary;
    let classes = [
        summary.supported,
        summary.translated,
        summary.emulated,
        summary.unsupported,
        summary.manual_action,
        summary.unsafe_,
    ];
    assert_eq!(classes.iter().sum::<usize>(), entries.len());
    assert!(classes.iter().all(|count| *count > 0), "{classes:?}");
}

#[test]
fn a_variable_segment_is_narrowed_by_a_rule() {
    let mut output = translate(&fixture("mixed.json"), true).unwrap();
    let route = output
        .policy
        .routes
        .iter()
        .find(|r| r.id == "kd-e1")
        .unwrap();
    assert_eq!(route.matcher.path_prefix.as_deref(), Some("/users/"));
    assert_eq!(
        route.rewrite.as_ref().unwrap().prepend_prefix.as_deref(),
        Some("/api")
    );
    // Exact places come first, since the first route that matches wins.
    assert_eq!(output.policy.routes.last().unwrap().id, "kd-e1");
    // With an allow list the two credentials are removed unless listed.
    let account = output
        .policy
        .routes
        .iter()
        .find(|r| r.id == "kd-e2")
        .unwrap();
    let removed: Vec<_> = account
        .rewrite
        .as_ref()
        .unwrap()
        .request_headers
        .iter()
        .collect();
    assert_eq!(removed.len(), 1);
    assert!(removed[0].name == "cookie" && removed[0].remove);

    let case = |path: &str, action, reason: Option<&str>| TestCase {
        name: path.to_owned(),
        request: TestRequest {
            method: "GET".into(),
            path: path.into(),
            ..TestRequest::default()
        },
        expect: Expect {
            action,
            reason: reason.map(str::to_owned),
        },
    };
    let refused = Some("KD_PATH_PATTERN");
    output.policy.tests = vec![
        case("/users/17", ExpectAction::Allow, None),
        case("/users/17/keys", ExpectAction::Block, refused),
        case("/users/", ExpectAction::Block, refused),
        case("/users", ExpectAction::Block, refused),
        case("/open/ping", ExpectAction::Allow, None),
    ];
    let compiled = compile(&output.policy, Path::new(".")).unwrap();
    selftest::run(&compiled, &output.policy.tests, 0).unwrap();
}

#[test]
fn endpoints_that_would_share_a_matcher_get_no_route() {
    let variable = |path: &str| {
        let mut endpoint = exact("endpoint", json!(path));
        endpoint["backend"][0]["url_pattern"] = json!(path);
        endpoint
    };
    let source = file(vec![
        variable("/u/{id}"),
        variable("/u/{id}/keys"),
        exact("endpoint", json!("/Same")),
        exact("endpoint", json!("/same")),
        exact("endpoint", json!("/other")),
    ]);
    let output = run(&source, true);
    let ids: Vec<_> = output.policy.routes.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["kd-e4"]);
    assert_eq!(
        codes(&output)
            .iter()
            .filter(|c| **c == "matcher-overlap")
            .count(),
        4
    );
    // One entry per setting, also after an overlap was found.
    let entries = &output.report.entries;
    let mut settings: Vec<_> = entries.iter().map(|e| (&e.pointer, &e.setting)).collect();
    settings.sort();
    settings.dedup();
    assert_eq!(settings.len(), entries.len());
}

#[test]
fn paths_that_are_not_plain_are_not_routed() {
    for path in [
        "/../../etc/passwd",
        "/a/../b",
        "/a//b",
        "/a/",
        "a",
        "",
        "/a?x=1",
        "/a/*",
        "/a/:id",
        "/a/{id",
        "/a/x{id}",
        "/a/{}",
        "/a/{a.b}",
        "/a b",
        "/a\n",
        "/\u{e9}",
    ] {
        let output = run(&file(vec![exact("endpoint", json!(path))]), true);
        assert!(output.policy.routes.is_empty(), "{path:?}");
        assert!(codes(&output).contains(&"path-not-plain"), "{path:?}");
    }
    let long = format!("/{}", "a".repeat(1024));
    assert!(
        run(&file(vec![exact("endpoint", json!(long))]), true)
            .policy
            .routes
            .is_empty()
    );
    // A backend path that is not a prefix change of the endpoint path.
    for pattern in ["/x/{id}/y", "/a/{other}", "/a?debug=1", "/{id}/a"] {
        let mut endpoint = exact("endpoint", json!("/a/{id}"));
        endpoint["backend"][0]["url_pattern"] = json!(pattern);
        let output = run(&file(vec![endpoint]), true);
        assert!(output.policy.routes.is_empty(), "{pattern}");
    }
    // The root cannot get a prefix without a slash at its end.
    let mut root = exact("endpoint", json!("/"));
    root["backend"][0]["url_pattern"] = json!("/x");
    assert!(run(&file(vec![root]), true).policy.routes.is_empty());
}

#[test]
fn hosts_are_addresses_and_never_names_or_secrets() {
    let cases = [
        ("http://user:hunter2secret@10.0.0.1:80", "host-credentials"),
        ("https://hunter2secret@10.0.0.1", "host-credentials"),
        ("https://10.0.0.1:8443", "host-tls"),
        ("file:///etc/passwd", "host-scheme"),
        ("amqp://10.0.0.1:5672", "host-scheme"),
        ("10.0.0.1:80", "host-scheme"),
        ("HTTP://10.0.0.1:80", "host-scheme"),
        ("http://hunter2secret.internal:8080", "host-name"),
        ("http://10.0.0.1:80/base", "host-name"),
        ("http://10.0.0.1:99999", "host-name"),
        ("http://", "host-name"),
        ("http://0.0.0.0:80", "host-address"),
        ("http://10.0.0.1:0", "host-address"),
    ];
    for (host, code) in cases {
        let mut endpoint = exact("", Value::Null);
        endpoint["backend"][0]["host"] = json!([host]);
        let output = run(&file(vec![endpoint]), true);
        assert!(output.policy.routes.is_empty(), "{host}");
        assert!(output.upstreams.is_empty(), "{host}");
        assert!(
            codes(&output).contains(&code),
            "{host} {:?}",
            codes(&output)
        );
        assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
        assert!(!rendered(&output).contains("hunter2secret"), "{host}");
    }
    for (host, address) in [
        ("http://10.0.0.1", "10.0.0.1:80"),
        ("http://[::1]", "[::1]:80"),
    ] {
        let mut endpoint = exact("", Value::Null);
        endpoint["backend"][0]["host"] = json!([host]);
        let output = run(&file(vec![endpoint]), false);
        assert_eq!(output.report.upstreams[0].address.to_string(), address);
    }
    // Two hosts are a pool, and nobody picks one of them.
    let mut pool = exact("", Value::Null);
    pool["backend"][0]["host"] = json!(["http://10.0.0.1:80", "http://10.0.0.2:80"]);
    let output = run(&file(vec![pool]), true);
    assert!(output.policy.routes.is_empty() && codes(&output).contains(&"pool-planned"));
}

#[test]
fn no_text_of_the_source_reaches_a_name_or_a_value() {
    let mut endpoint = exact("", Value::Null);
    endpoint["x-note"] = json!("hunter2secret ../../etc/passwd");
    endpoint["input_headers"] = json!(["X-hunter2secret"]);
    endpoint["extra_config"] =
        json!({ "auth/validator": { "jwk_url": "https://hunter2secret.test/k" } });
    let mut source = file(vec![endpoint]);
    source["name"] = json!("../../hunter2secret");
    let output = run(&source, true);
    let text = rendered(&output);
    assert!(
        !text.contains("hunter2secret") && !text.contains(".."),
        "{text}"
    );
    assert_eq!(output.policy.routes[0].id, "kd-e0");
    assert_eq!(output.policy.routes[0].upstream, "kd-u0");
    // A member name is in a pointer, escaped as RFC 6901 asks.
    let pointers: Vec<_> = output
        .report
        .entries
        .iter()
        .map(|e| e.pointer.as_str())
        .collect();
    assert!(pointers.contains(&"/endpoints/0/extra_config/auth~1validator"));
    assert!(pointers.contains(&"/endpoints/0/x-note"));
}

#[test]
fn a_template_marker_is_never_rendered() {
    let mut endpoint = exact("", Value::Null);
    endpoint["backend"][0]["host"] = json!(["{{ .service.host }}"]);
    let output = run(&file(vec![endpoint, exact("endpoint", json!("/b"))]), true);
    assert_eq!(output.policy.routes.len(), 1);
    assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
    let entry = output
        .report
        .entries
        .iter()
        .find(|e| e.code == "template-marker")
        .unwrap();
    assert_eq!(entry.pointer, "/endpoints/0/backend/0/host/0");
    assert_eq!(entry.class, Class::ManualAction);
    // A marker outside the endpoints may mean anything, so nothing is written.
    let mut source = file(vec![exact("", Value::Null)]);
    source["extra_config"] = json!({ "{{ include \"x\" }}": {} });
    assert!(run(&source, true).policy.routes.is_empty());
    // A raw template is not JSON and is refused as a whole.
    let raw = br#"{"version": 3, "endpoints": [{{ range .e }}{}{{ end }}]}"#;
    assert!(matches!(translate(raw, true), Err(Error::Syntax(_))));
}

#[test]
fn wrong_types_are_reported_and_never_panic() {
    // Without the flag, so that a wrong value which reads as a restriction
    // counts too: no route may come out of any of them.
    for value in [
        json!(1),
        json!("x"),
        json!(null),
        json!([]),
        json!({}),
        json!(true),
        json!(-1.5),
    ] {
        let whole = run(&file(vec![value.clone()]), true);
        assert!(whole.policy.routes.is_empty(), "{value}");
        for name in [
            "endpoint",
            "method",
            "backend",
            "output_encoding",
            "input_headers",
        ] {
            let output = run(&file(vec![exact(name, value.clone())]), false);
            assert!(output.policy.routes.is_empty(), "{name} {value}");
        }
        for name in ["host", "url_pattern", "method", "encoding", "extra_config"] {
            let mut endpoint = exact("", Value::Null);
            endpoint["backend"][0][name] = value.clone();
            let output = run(&file(vec![endpoint]), false);
            let fine = name == "extra_config" && value.is_object();
            assert_eq!(
                output.policy.routes.is_empty(),
                !fine,
                "backend {name} {value}"
            );
        }
        let mut source = file(vec![exact("", Value::Null)]);
        source["extra_config"] = value.clone();
        assert_eq!(
            run(&source, true).policy.routes.is_empty(),
            !value.is_object(),
            "root {value}"
        );
    }
    // A number where a word or a list belongs is a wrong type under any flag.
    for name in [
        "method",
        "backend",
        "output_encoding",
        "input_headers",
        "extra_config",
    ] {
        let output = run(&file(vec![exact(name, json!(1))]), true);
        assert!(output.policy.routes.is_empty(), "{name}");
        assert!(codes(&output).contains(&"wrong-type"), "{name}");
    }
    for source in [
        json!({ "version": "3", "endpoints": [] }),
        json!({ "version": 2, "endpoints": [] }),
        json!({ "version": 3.0, "endpoints": [] }),
        json!({ "version": 3, "endpoints": {} }),
        json!({ "endpoints": [] }),
        json!([3]),
        json!(3),
    ] {
        let result = translate(source.to_string().as_bytes(), true);
        assert_eq!(result.unwrap_err(), Error::NotVersion3, "{source}");
    }
    for source in [
        "",
        "{",
        "{\"version\":3}x",
        "\u{feff}{}",
        "{'version':3}",
        "{\"version\":3,}",
    ] {
        assert!(
            matches!(translate(source.as_bytes(), true), Err(Error::Syntax(_))),
            "{source}"
        );
    }
    assert!(matches!(
        translate(&[0xff, 0xfe, 0x00], true),
        Err(Error::Syntax(_))
    ));
    // A file without endpoints is read and gives an empty policy.
    let empty = translate(br#"{"version":3}"#, false).unwrap();
    assert!(empty.policy.routes.is_empty() && empty.report.endpoints.is_empty());
}

#[test]
fn a_repeated_member_name_is_refused() {
    for source in [
        r#"{"version":3,"version":3,"endpoints":[]}"#,
        r#"{"version":3,"endpoints":[{"endpoint":"/a","input_headers":["*"],"input_headers":[]}]}"#,
        r#"{"version":3,"extra_config":{"a":1,"a":2}}"#,
        r#"{"version":3,"a":1,"a":2}"#,
    ] {
        let Err(Error::Syntax(problem)) = translate(source.as_bytes(), true) else {
            panic!("{source} was read");
        };
        assert!(problem.contains("repeated"), "{problem}");
    }
}

#[test]
fn the_size_is_bounded_at_the_bound_and_one_above() {
    let head = r#"{"version":3,"endpoints":[]"#;
    let padded = |size: usize| format!("{head}{}}}", " ".repeat(size - head.len() - 1));
    assert_eq!(padded(MAX_BYTES).len(), MAX_BYTES);
    assert!(translate(padded(MAX_BYTES).as_bytes(), false).is_ok());
    let result = translate(padded(MAX_BYTES + 1).as_bytes(), false);
    assert_eq!(result.unwrap_err(), Error::TooLarge);
    // A file full of members stays inside the bound of time and memory.
    let mut many = String::from(r#"{"version":3"#);
    for index in 0.. {
        let member = format!(",\"k{index}\":0");
        if many.len() + member.len() + 1 > MAX_BYTES {
            break;
        }
        many.push_str(&member);
    }
    many.push('}');
    assert!(
        translate(many.as_bytes(), false)
            .unwrap()
            .report
            .entries
            .len()
            > 50_000
    );
}

#[test]
fn the_nesting_is_bounded_at_the_bound_and_one_above() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    // At the bound the value is read, and then it is not a configuration.
    let at = translate(nested(usize::from(MAX_DEPTH)).as_bytes(), false);
    assert_eq!(at.unwrap_err(), Error::NotVersion3);
    let Err(Error::Syntax(problem)) =
        translate(nested(usize::from(MAX_DEPTH) + 1).as_bytes(), false)
    else {
        panic!("one level too deep was read");
    };
    assert!(problem.contains("nesting"), "{problem}");
    let objects = "{\"a\":".repeat(40) + "1" + &"}".repeat(40);
    assert!(matches!(
        translate(objects.as_bytes(), false),
        Err(Error::Syntax(_))
    ));
    let deep = nested(100_000);
    assert!(matches!(
        translate(deep.as_bytes(), false),
        Err(Error::Syntax(_))
    ));
}

#[test]
fn the_endpoints_are_bounded_at_the_bound_and_one_above() {
    let many = |count: usize| {
        let endpoints = (0..count)
            .map(|i| exact("endpoint", json!(format!("/e{i}"))))
            .collect();
        file(endpoints).to_string()
    };
    let at = translate(many(MAX_ENDPOINTS).as_bytes(), false).unwrap();
    assert_eq!(at.policy.routes.len(), MAX_ENDPOINTS);
    assert_eq!(at.report.upstreams.len(), 1);
    compile(&at.policy, Path::new(".")).expect("the emitted policy compiles");
    let above = translate(many(MAX_ENDPOINTS + 1).as_bytes(), false);
    assert_eq!(above.unwrap_err(), Error::TooManyEndpoints);
    // A restriction at the root is named by every endpoint, eight at most.
    let mut source = file(vec![exact("", Value::Null)]);
    let namespaces: serde_json::Map<_, _> = (0..50)
        .map(|i| (format!("security/n{i}"), json!({})))
        .collect();
    source["extra_config"] = Value::Object(namespaces);
    assert_eq!(run(&source, false).report.endpoints[0].because.len(), 8);
}
