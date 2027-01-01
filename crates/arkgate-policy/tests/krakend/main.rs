//! Tests of the KrakenD translation.
//!
//! The fixtures are synthetic and written for these tests. Run with
//! `UPDATE_GOLDEN=1` to write the golden reports again, then read the diff.

use std::path::{Path, PathBuf};

use arkgate_config::model::{Expect, ExpectAction, TestCase, TestRequest};
use arkgate_policy::compile::compile;
use arkgate_policy::krakend::{
    Class, Error, MAX_BYTES, MAX_DEPTH, MAX_ENDPOINTS, MAX_ENTRIES, Output, Status, UNSAFE_KINDS,
    translate,
};
use arkgate_policy::selftest;
use serde_json::{Value, json};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/krakend/fixtures")
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(name)).expect("the fixture exists")
}

/// No unsafe kind is allowed, and all of them.
const NONE: &[&str] = &[];
const ALL: &[&str] = &UNSAFE_KINDS;

fn run(source: &Value, allow: &[&str]) -> Output {
    translate(source.to_string().as_bytes(), allow).expect("the source is read")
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

fn entry<'a>(output: &'a Output, pointer: &str) -> &'a arkgate_policy::krakend::Entry {
    output
        .report
        .entries
        .iter()
        .find(|e| e.pointer == pointer)
        .unwrap_or_else(|| panic!("no entry {pointer}: {:?}", codes(output)))
}

fn golden(name: &str, allow: &[&str], expected: &str) {
    let output = translate(&fixture(name), allow).unwrap();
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
    golden("exact.json", NONE, "exact.report.json");
    golden("mixed.json", NONE, "mixed.report.json");
    golden("mixed.json", ALL, "mixed.unsafe.report.json");
}

#[test]
fn an_exact_configuration_becomes_routes_with_no_flag() {
    let output = translate(&fixture("exact.json"), NONE).unwrap();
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
        for allow in [NONE, ALL] {
            let first = rendered(&translate(&fixture(name), allow).unwrap());
            let second = rendered(&translate(&fixture(name), allow).unwrap());
            assert_eq!(first, second);
        }
    }
    let mut tls = file(vec![
        exact("", Value::Null),
        json!({
            "endpoint": "/secure",
            "input_headers": ["*"],
            "input_query_strings": ["*"],
            "backend": [{ "host": ["https://API.Example.com:8443"], "url_pattern": "/secure", "encoding": "no-op" }]
        }),
        json!({
            "endpoint": "/ip",
            "input_headers": ["*"],
            "input_query_strings": ["*"],
            "backend": [{ "host": ["https://10.0.0.9:8443"], "url_pattern": "/ip", "encoding": "no-op" }]
        }),
    ]);
    tls["client_tls"] = json!({ "ca_certs": ["ca.pem"] });
    for allow in [NONE, ALL] {
        let first = translate(tls.to_string().as_bytes(), allow).unwrap();
        let second = translate(tls.to_string().as_bytes(), allow).unwrap();
        assert_eq!(rendered(&first), rendered(&second));
        assert_eq!(first.upstreams, second.upstreams);
    }
    // The order of the members in the source makes no difference either.
    let a = br#"{"version":3,"name":"n","port":1,"endpoints":[]}"#;
    let b = br#"{"endpoints":[],"port":1,"name":"n","version":3}"#;
    let entries = |source: &[u8]| {
        serde_json::to_string(&translate(source, NONE).unwrap().report.entries).unwrap()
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
        let closed = run(&source, NONE);
        assert!(closed.policy.routes.is_empty(), "{name} {value}");
        assert_eq!(
            closed.report.endpoints[0].status,
            Status::WithheldUnsafe,
            "{name} {value}"
        );
        assert_eq!(closed.report.endpoints[0].route, None);
        assert!(!closed.report.endpoints[0].because.is_empty());

        assert!(closed.report.endpoints[0].allowed.is_empty());

        // Allowing exactly the kinds of this endpoint writes the route. The
        // entries still say unsafe and the route says what was allowed.
        let unsafe_codes = |output: &Output| {
            let entries = output.report.entries.iter();
            let codes = entries.filter(|e| e.class == Class::Unsafe).map(|e| e.code);
            let mut codes: Vec<_> = codes.collect();
            codes.sort_unstable();
            codes.dedup();
            codes
        };
        let kinds = unsafe_codes(&closed);
        assert!(!kinds.is_empty() && kinds.iter().all(|k| UNSAFE_KINDS.contains(k)));
        let open = run(&source, &kinds);
        assert_eq!(open.policy.routes.len(), 1, "{name} {value}");
        assert_eq!(open.report.endpoints[0].status, Status::EmittedUnsafe);
        assert_eq!(open.report.endpoints[0].allowed, kinds);
        assert_eq!(open.report.allow_unsafe, kinds);
        assert_eq!(unsafe_codes(&open), kinds);
        compile(&open.policy, Path::new(".")).expect("the emitted policy compiles");

        // Every other kind together does not write it: one kind that was
        // not named is enough to hold the route back.
        for missing in &kinds {
            let others: Vec<&str> = ALL.iter().copied().filter(|k| k != missing).collect();
            let held = run(&source, &others);
            assert!(
                held.policy.routes.is_empty(),
                "{name} {value} without {missing}"
            );
            assert_eq!(held.report.endpoints[0].status, Status::WithheldUnsafe);
            assert!(held.report.endpoints[0].allowed.is_empty());
        }
    }
    // The member that is not there is a setting too.
    let mut bare = exact("", Value::Null);
    for name in ["input_headers", "input_query_strings", "output_encoding"] {
        bare.as_object_mut().unwrap().remove(name);
    }
    let output = run(&file(vec![bare]), NONE);
    assert!(output.policy.routes.is_empty());
    let implied = output
        .report
        .entries
        .iter()
        .filter(|e| e.implied && e.class == Class::Unsafe);
    assert_eq!(implied.count(), 3);
}

#[test]
fn each_unsafe_kind_is_allowed_by_its_own_name() {
    // An allow list for headers and one for the query are two decisions.
    let mut endpoint = exact("input_headers", json!(["X-A"]));
    endpoint["input_query_strings"] = json!(["page"]);
    let source = file(vec![endpoint, exact("endpoint", json!("/b"))]);
    for allow in [&["header-allow-list"][..], &["query-allow-list"][..]] {
        let output = run(&source, allow);
        assert_eq!(
            output.report.endpoints[0].status,
            Status::WithheldUnsafe,
            "{allow:?}"
        );
        assert_eq!(output.policy.routes.len(), 1);
    }
    // The order and a repeat make no difference, and the report has one order.
    let output = run(
        &source,
        &["query-allow-list", "header-allow-list", "query-allow-list"],
    );
    assert_eq!(
        output.report.allow_unsafe,
        ["header-allow-list", "query-allow-list"]
    );
    assert_eq!(
        output.report.endpoints[0].allowed,
        ["header-allow-list", "query-allow-list"]
    );
    assert_eq!(output.report.endpoints[0].status, Status::EmittedUnsafe);
    // A route with nothing unsafe used nothing, whatever was allowed.
    assert_eq!(output.report.endpoints[1].status, Status::Emitted);
    assert!(output.report.endpoints[1].allowed.is_empty());
    // A kind at the root is a kind of every route.
    let mut rooted = source.clone();
    rooted["extra_config"] = json!({ "security/http": {} });
    let both = ["header-allow-list", "query-allow-list"];
    assert!(run(&rooted, &both).policy.routes.is_empty());
    let output = run(&rooted, &["restriction-not-translated"]);
    assert_eq!(
        output.report.endpoints[1].allowed,
        ["restriction-not-translated"]
    );
    assert_eq!(output.report.endpoints[0].status, Status::WithheldUnsafe);
    // A word that is no kind is refused, also a class or a code that is not unsafe.
    for kind in [
        "",
        "all",
        "*",
        "unsafe",
        "path-lenient",
        "wrong-type",
        "Header-Allow-List",
    ] {
        let result = translate(source.to_string().as_bytes(), &[kind]);
        assert_eq!(result.unwrap_err(), Error::UnknownKind, "{kind}");
    }
    // The list of kinds is every unsafe code and nothing else.
    let mixed = translate(&fixture("mixed.json"), NONE).unwrap();
    for entry in &mixed.report.entries {
        assert_eq!(
            entry.class == Class::Unsafe,
            UNSAFE_KINDS.contains(&entry.code),
            "{}",
            entry.code
        );
    }
}

#[test]
fn a_restriction_at_the_root_holds_every_endpoint_back() {
    let mut source = file(vec![exact("", Value::Null), exact("endpoint", json!("/b"))]);
    assert_eq!(run(&source, NONE).policy.routes.len(), 2);
    source["extra_config"] = json!({ "security/http": { "allowed_hosts": ["a.test"] } });
    let output = run(&source, NONE);
    assert!(output.policy.routes.is_empty());
    for endpoint in &output.report.endpoints {
        assert_eq!(endpoint.status, Status::WithheldUnsafe);
        assert_eq!(endpoint.because, ["/extra_config/security~1http"]);
    }
    // A plugin of the server is never run, and no flag writes its routes.
    source["extra_config"] = json!({ "plugin/http-server": { "name": ["x"] } });
    let output = run(&source, ALL);
    assert!(output.policy.routes.is_empty());
    assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
}

#[test]
fn no_emitted_route_has_an_unsafe_entry_without_the_flag() {
    let output = translate(&fixture("mixed.json"), NONE).unwrap();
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
    let mut output = translate(&fixture("mixed.json"), ALL).unwrap();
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
    let output = run(&source, ALL);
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
        let output = run(&file(vec![exact("endpoint", json!(path))]), ALL);
        assert!(output.policy.routes.is_empty(), "{path:?}");
        assert!(codes(&output).contains(&"path-not-plain"), "{path:?}");
    }
    let long = format!("/{}", "a".repeat(1024));
    assert!(
        run(&file(vec![exact("endpoint", json!(long))]), ALL)
            .policy
            .routes
            .is_empty()
    );
    // A backend path that is not a prefix change of the endpoint path.
    for pattern in ["/x/{id}/y", "/a/{other}", "/a?debug=1", "/{id}/a"] {
        let mut endpoint = exact("endpoint", json!("/a/{id}"));
        endpoint["backend"][0]["url_pattern"] = json!(pattern);
        let output = run(&file(vec![endpoint]), ALL);
        assert!(output.policy.routes.is_empty(), "{pattern}");
    }
    // The root cannot get a prefix without a slash at its end.
    let mut root = exact("endpoint", json!("/"));
    root["backend"][0]["url_pattern"] = json!("/x");
    assert!(run(&file(vec![root]), ALL).policy.routes.is_empty());
}

#[test]
fn hosts_are_addresses_and_never_names_or_secrets() {
    let cases = [
        ("http://user:hunter2secret@10.0.0.1:80", "host-credentials"),
        ("https://hunter2secret@10.0.0.1", "host-credentials"),
        ("https://10.0.0.1:8443", "tls-server-name"),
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
        let output = run(&file(vec![endpoint]), ALL);
        assert!(output.policy.routes.is_empty(), "{host}");
        assert!(output.report.upstreams.is_empty(), "{host}");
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
        let output = run(&file(vec![endpoint]), NONE);
        assert_eq!(output.report.upstreams[0].address.to_string(), address);
    }
    // Two hosts are a pool, and nobody picks one of them.
    let mut pool = exact("", Value::Null);
    pool["backend"][0]["host"] = json!(["http://10.0.0.1:80", "http://10.0.0.2:80"]);
    let output = run(&file(vec![pool]), ALL);
    assert!(output.policy.routes.is_empty() && codes(&output).contains(&"pool-not-translated"));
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
    let output = run(&source, ALL);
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
    let output = run(&file(vec![endpoint, exact("endpoint", json!("/b"))]), ALL);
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
    assert!(run(&source, ALL).policy.routes.is_empty());
    // A raw template is not JSON and is refused as a whole.
    let raw = br#"{"version": 3, "endpoints": [{{ range .e }}{}{{ end }}]}"#;
    assert!(matches!(translate(raw, ALL), Err(Error::Syntax(_))));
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
        let whole = run(&file(vec![value.clone()]), ALL);
        assert!(whole.policy.routes.is_empty(), "{value}");
        for name in [
            "endpoint",
            "method",
            "backend",
            "output_encoding",
            "input_headers",
        ] {
            let output = run(&file(vec![exact(name, value.clone())]), NONE);
            assert!(output.policy.routes.is_empty(), "{name} {value}");
        }
        for name in ["host", "url_pattern", "method", "encoding", "extra_config"] {
            let mut endpoint = exact("", Value::Null);
            endpoint["backend"][0][name] = value.clone();
            let output = run(&file(vec![endpoint]), NONE);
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
            run(&source, ALL).policy.routes.is_empty(),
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
        let output = run(&file(vec![exact(name, json!(1))]), ALL);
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
        let result = translate(source.to_string().as_bytes(), ALL);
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
            matches!(translate(source.as_bytes(), ALL), Err(Error::Syntax(_))),
            "{source}"
        );
    }
    assert!(matches!(
        translate(&[0xff, 0xfe, 0x00], ALL),
        Err(Error::Syntax(_))
    ));
    // A file without endpoints is read and gives an empty policy.
    let empty = translate(br#"{"version":3}"#, NONE).unwrap();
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
        let Err(Error::Syntax(problem)) = translate(source.as_bytes(), ALL) else {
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
    assert!(translate(padded(MAX_BYTES).as_bytes(), NONE).is_ok());
    let result = translate(padded(MAX_BYTES + 1).as_bytes(), NONE);
    assert_eq!(result.unwrap_err(), Error::TooLarge);
    // A file full of settings is refused before a report is made of it.
    let mut many = String::from(r#"{"version":3"#);
    for index in 0.. {
        let member = format!(",\"k{index}\":0");
        if many.len() + member.len() + 1 > MAX_BYTES {
            break;
        }
        many.push_str(&member);
    }
    many.push('}');
    assert_eq!(
        translate(many.as_bytes(), NONE).unwrap_err(),
        Error::TooManySettings
    );
}

#[test]
fn the_entries_are_bounded_at_the_bound_and_one_above() {
    // `version` is one entry, and each other member is one more.
    let members = |count: usize| {
        let more: String = (1..count).map(|i| format!(",\"k{i}\":0")).collect();
        format!("{{\"version\":3{more}}}")
    };
    let at = translate(members(MAX_ENTRIES).as_bytes(), NONE).unwrap();
    assert_eq!(at.report.entries.len(), MAX_ENTRIES);
    let above = translate(members(MAX_ENTRIES + 1).as_bytes(), NONE);
    assert_eq!(above.unwrap_err(), Error::TooManySettings);
}

#[test]
fn a_long_name_is_not_repeated_for_everything_below_it() {
    // One marker per member is reported, so a long name above many markers
    // cannot multiply into a report that is far larger than the source.
    let long = "n".repeat(50_000);
    let markers = vec![json!("{{ x }}"); 20_000];
    let mut source = file(vec![exact("", Value::Null)]);
    source[long.as_str()] = json!({ "inner": markers });
    let output = run(&source, ALL);
    assert!(output.policy.routes.is_empty());
    let found = output
        .report
        .entries
        .iter()
        .filter(|e| e.code == "template-marker");
    let found: Vec<_> = found.collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].pointer, format!("/{long}/inner/0"));
    assert!(serde_json::to_vec(&output.report).unwrap().len() < 4 * source.to_string().len());
    // A pointer that long is in its entry and not in the list of each endpoint.
    assert!(output.report.endpoints[0].because.is_empty());
    assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
}

#[test]
fn the_nesting_is_bounded_at_the_bound_and_one_above() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    // At the bound the value is read, and then it is not a configuration.
    let at = translate(nested(usize::from(MAX_DEPTH)).as_bytes(), NONE);
    assert_eq!(at.unwrap_err(), Error::NotVersion3);
    let Err(Error::Syntax(problem)) =
        translate(nested(usize::from(MAX_DEPTH) + 1).as_bytes(), NONE)
    else {
        panic!("one level too deep was read");
    };
    assert!(problem.contains("nesting"), "{problem}");
    let objects = "{\"a\":".repeat(40) + "1" + &"}".repeat(40);
    assert!(matches!(
        translate(objects.as_bytes(), NONE),
        Err(Error::Syntax(_))
    ));
    let deep = nested(100_000);
    assert!(matches!(
        translate(deep.as_bytes(), NONE),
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
    let at = translate(many(MAX_ENDPOINTS).as_bytes(), NONE).unwrap();
    assert_eq!(at.policy.routes.len(), MAX_ENDPOINTS);
    assert_eq!(at.report.upstreams.len(), 1);
    compile(&at.policy, Path::new(".")).expect("the emitted policy compiles");
    let above = translate(many(MAX_ENDPOINTS + 1).as_bytes(), NONE);
    assert_eq!(above.unwrap_err(), Error::TooManyEndpoints);
    // A restriction at the root is named by every endpoint, eight at most.
    let mut source = file(vec![exact("", Value::Null)]);
    let namespaces: serde_json::Map<_, _> = (0..50)
        .map(|i| (format!("security/n{i}"), json!({})))
        .collect();
    source["extra_config"] = Value::Object(namespaces);
    assert_eq!(run(&source, NONE).report.endpoints[0].because.len(), 8);
}

#[test]
fn https_hosts_become_tls_templates_for_the_operator() {
    let cases = [
        (
            "https://10.0.0.1:8443",
            "tls-server-name",
            "// upstream name=\"kd-u0\" address=\"10.0.0.1:8443\" { tls { server-name \"<server-name>\" } }\n",
        ),
        (
            "https://10.0.0.1",
            "tls-server-name",
            "// upstream name=\"kd-u0\" address=\"10.0.0.1:443\" { tls { server-name \"<server-name>\" } }\n",
        ),
        (
            "https://[fd00::7]:8443",
            "tls-server-name",
            "// upstream name=\"kd-u0\" address=\"[fd00::7]:8443\" { tls { server-name \"<server-name>\" } }\n",
        ),
        (
            "https://API.Example.COM:8443/",
            "tls-host-name",
            "// upstream name=\"kd-u0\" address=\"<address>:8443\" { tls { server-name \"api.example.com\" } }\n",
        ),
        (
            "https://api.example.com",
            "tls-host-name",
            "// upstream name=\"kd-u0\" address=\"<address>:443\" { tls { server-name \"api.example.com\" } }\n",
        ),
    ];
    for (host, code, line) in cases {
        let mut endpoint = exact("", Value::Null);
        endpoint["backend"][0]["host"] = json!([host]);
        let output = run(&file(vec![endpoint]), ALL);
        assert!(output.policy.routes.is_empty(), "{host}");
        assert!(output.report.upstreams.is_empty(), "{host}");
        assert_eq!(output.upstreams, line, "{host}");
        let entry = output
            .report
            .entries
            .iter()
            .find(|e| e.pointer == "/endpoints/0/backend/0/host")
            .unwrap();
        assert_eq!(entry.class, Class::ManualAction, "{host}");
        assert_eq!(entry.code, code, "{host}");
        assert!(entry.blocking, "{host}");
        assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
        let text = serde_json::to_string(&output.report).unwrap();
        if host.contains("api") {
            assert!(!text.contains("api.example.com"), "{host}");
        }
        if host.contains("10.0.0.1") {
            assert!(!text.contains("10.0.0.1"), "{host}");
        }
    }
    // An invalid host or one of several hosts stays as the first slice says.
    for host in [
        "https://",
        "https://10.0.0.1:0",
        "https://0.0.0.0:443",
        "https://api_example.com:443",
        "https://api.example.com:99999",
        "https://api.example.com:0",
        "https://api.example.com:443/base",
    ] {
        let mut endpoint = exact("", Value::Null);
        endpoint["backend"][0]["host"] = json!([host]);
        let output = run(&file(vec![endpoint]), ALL);
        assert!(
            output.policy.routes.is_empty() && output.upstreams.is_empty(),
            "{host}"
        );
        assert!(
            output.report.endpoints[0].status == Status::NotTranslatable,
            "{host}"
        );
    }
    let mut mixed = exact("", Value::Null);
    mixed["backend"][0]["host"] = json!(["http://10.0.0.1:80", "https://10.0.0.2:443"]);
    let output = run(&file(vec![mixed]), ALL);
    assert!(output.policy.routes.is_empty() && codes(&output).contains(&"pool-not-translated"));
    assert!(output.upstreams.is_empty());
    let mut both = exact("", Value::Null);
    both["backend"][0]["host"] = json!(["https://10.0.0.2:443", "https://10.0.0.3:443"]);
    let output = run(&file(vec![both]), ALL);
    assert!(codes(&output).contains(&"pool-not-translated") && output.upstreams.is_empty());
    // A name that does not exist is never resolved: no socket is opened.
    let mut endpoint = exact("", Value::Null);
    endpoint["backend"][0]["host"] = json!(["https://no-such-host.invalid:443"]);
    let output = run(&file(vec![endpoint]), ALL);
    assert_eq!(
        output.upstreams,
        "// upstream name=\"kd-u0\" address=\"<address>:443\" { tls { server-name \"no-such-host.invalid\" } }\n"
    );
}

#[test]
fn client_tls_ca_paths_and_unsafe_switches_are_read() {
    let with_root = |root: Value, endpoint: Value, allow: &[&str]| {
        let mut source = file(vec![endpoint]);
        if !root.is_null() {
            source["client_tls"] = root;
        }
        run(&source, allow)
    };
    // One supported CA path maps to the tls block of a host template.
    let mut secure = exact("", Value::Null);
    secure["backend"][0]["host"] = json!(["https://api.example.com:8443"]);
    let output = with_root(json!({ "ca_certs": ["ca.pem"] }), secure.clone(), NONE);
    let ca = entry(&output, "/client_tls/ca_certs");
    assert_eq!(
        (ca.class, ca.code, ca.blocking),
        (Class::Translated, "tls-ca-file", false)
    );
    assert_eq!(
        output.upstreams,
        "// upstream name=\"kd-u0\" address=\"<address>:8443\" { tls { server-name \"api.example.com\"; ca \"ca.pem\" } }\n"
    );
    assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
    // An empty list leaves the system roots.
    let output = with_root(json!({ "ca_certs": [] }), exact("", Value::Null), NONE);
    assert_eq!(
        entry(&output, "/client_tls/ca_certs").code,
        "tls-ca-default"
    );
    assert_eq!(
        output.upstreams,
        "upstream name=\"kd-u0\" address=\"10.0.0.1:80\"\n"
    );
    // Anything else is manual action and writes no guessed CA path.
    for ca in [
        json!([]),
        json!(["a.pem", "b.pem"]),
        json!(["../ca.pem"]),
        json!(["/etc/my ca.pem"]),
        json!(["ca\"x.pem"]),
        json!([""]),
        json!(1),
        json!("ca.pem"),
    ] {
        if ca == json!([]) {
            continue;
        }
        let mut endpoint = exact("", Value::Null);
        endpoint["backend"][0]["host"] = json!(["https://10.0.0.9:8443"]);
        let output = with_root(json!({ "ca_certs": ca }), endpoint, NONE);
        let found = entry(&output, "/client_tls/ca_certs");
        assert_eq!(found.class, Class::ManualAction, "{ca}");
        assert_eq!(found.code, "tls-ca-manual", "{ca}");
        assert_eq!(
            output.upstreams,
            "// upstream name=\"kd-u0\" address=\"10.0.0.9:8443\" { tls { server-name \"<server-name>\"; ca \"<ca-file>\" } }\n",
            "{ca}"
        );
        assert!(
            !serde_json::to_string(&output.report)
                .unwrap()
                .contains("ca.pem"),
            "{ca}"
        );
    }
    // Each switch that weakens TLS is unsafe and never written, also when
    // its kind is allowed.
    for (name, code) in [
        ("allow_insecure_connections", "tls-verification-off"),
        ("disable_host_checking", "tls-host-check-off"),
    ] {
        let root = json!({ name: true });
        let closed = with_root(root.clone(), exact("", Value::Null), NONE);
        let found = entry(&closed, &format!("/client_tls/{name}"));
        assert_eq!((found.class, found.code), (Class::Unsafe, code), "{name}");
        assert!(
            found.detail.contains("also when this kind is allowed"),
            "{name}"
        );
        assert!(UNSAFE_KINDS.contains(&code));
        assert!(closed.policy.routes.is_empty(), "{name}");
        assert!(!closed.upstreams.contains("insecure"), "{name}");
        let open = with_root(root, exact("", Value::Null), &[code]);
        assert_eq!(
            open.report.endpoints[0].status,
            Status::EmittedUnsafe,
            "{name}"
        );
        assert_eq!(open.report.endpoints[0].allowed, [code]);
        assert_eq!(
            open.upstreams,
            "upstream name=\"kd-u0\" address=\"10.0.0.1:80\"\n"
        );
        assert!(!open.upstreams.contains("insecure") && !open.upstreams.contains("host_checking"));
        // A false value is read and no unsafe kind is raised.
        let off = with_root(json!({ name: false }), exact("", Value::Null), NONE);
        assert_eq!(
            entry(&off, &format!("/client_tls/{name}")).class,
            Class::Supported
        );
        assert_eq!(off.report.endpoints[0].status, Status::Emitted);
    }
    // The old root spelling is also unsafe and also never written.
    let mut old = file(vec![exact("", Value::Null)]);
    old["disable_host_checking"] = json!(true);
    let output = run(&old, NONE);
    let found = entry(&output, "/disable_host_checking");
    assert_eq!(
        (found.class, found.code),
        (Class::Unsafe, "tls-host-check-off")
    );
    assert!(output.policy.routes.is_empty());
    // A client TLS setting this version does not know is unsafe.
    let output = with_root(
        json!({ "min_version": "TLS10" }),
        exact("", Value::Null),
        NONE,
    );
    let found = entry(&output, "/client_tls/min_version");
    assert_eq!(
        (found.class, found.code),
        (Class::Unsafe, "tls-setting-not-translated")
    );
    // An https route stays without a route whatever kinds are allowed.
    let output = with_root(
        json!({ "allow_insecure_connections": true, "disable_host_checking": true }),
        secure,
        ALL,
    );
    assert!(output.policy.routes.is_empty());
    assert_eq!(output.report.endpoints[0].status, Status::NotTranslatable);
    // A bad client_tls shape is a wrong type and blocks.
    let mut source = file(vec![exact("", Value::Null)]);
    source["client_tls"] = json!([]);
    let output = run(&source, ALL);
    assert_eq!(entry(&output, "/client_tls").code, "wrong-type");
    assert!(output.policy.routes.is_empty());
}
