//! Tests for the embedded policy test runner.

use std::path::Path;

use arkgate_config::model::*;
use arkgate_policy::PolicyError;
use arkgate_policy::compile::compile;
use arkgate_policy::selftest::run;

const NOW: u64 = 1_800_000_000;

fn action(kind: ActionKind, status: Option<u16>, to: Option<&str>, reason: &str) -> Action {
    Action {
        kind,
        status,
        body: None,
        to: to.map(Into::into),
        strip_credentials: None,
        reason: reason.into(),
    }
}

/// A policy with a global admin rule, an exception, and a search route with body rules.
fn policy() -> Policy {
    Policy {
        schema_version: 1,
        rules: vec![
            Rule {
                id: "admin-geo".into(),
                mode: Mode::Enforce,
                when: Condition::All(vec![
                    Condition::Path(StrMatch::Prefix("/admin".into())),
                    Condition::Not(Box::new(Condition::Country(vec!["ID".into()]))),
                ]),
                action: action(ActionKind::Divert, None, Some("honeypot"), "ADMIN_GEO"),
            },
            Rule {
                id: "debug-flag".into(),
                mode: Mode::Enforce,
                when: Condition::Query {
                    name: "debug".into(),
                    matcher: ValueMatch::Exact("a b".into()),
                },
                action: action(ActionKind::Block, Some(403), None, "DEBUG_FLAG"),
            },
            Rule {
                id: "scanner".into(),
                mode: Mode::Shadow,
                when: Condition::Header {
                    name: "user-agent".into(),
                    matcher: ValueMatch::Contains("sqlmap".into()),
                },
                action: action(ActionKind::Block, Some(403), None, "SCANNER"),
            },
        ],
        exceptions: vec![Exception {
            id: "vendor".into(),
            rule: "admin-geo".into(),
            when: Condition::Ip(vec!["203.0.113.0/28".into()]),
            expires: "2027-01-31".into(),
            owner: "infosec".into(),
        }],
        routes: vec![Route {
            id: "search".into(),
            matcher: RouteMatch {
                host: Some("api.example.com".into()),
                methods: vec!["POST".into()],
                path: Some("/v1/search".into()),
                path_prefix: None,
            },
            upstream: "backend".into(),
            on_engine_error: FailPolicy::FailOpen,
            body: Some(Body {
                content_type: "application/json".into(),
                max_bytes: 4096,
                max_keys: None,
                max_depth: Some(8),
                max_inspect_time: "5ms".into(),
                on_oversize: BodyFailure::Block { status: 413 },
                on_unparseable: BodyFailure::Block { status: 400 },
                schema: None,
            }),
            rules: vec![Rule {
                id: "es-forbidden-keys".into(),
                mode: Mode::Enforce,
                when: Condition::JsonKeyAnywhere(vec!["script".into()]),
                action: action(ActionKind::Block, Some(422), None, "ES_FORBIDDEN_KEY"),
            }],
            rate_limits: Vec::new(),
            cors: None,
            crs: None,
            crs_off: false,
            rewrite: None,
            transform_response: None,
            cache_response: None,
            aggregate_response: None,
            compress_response: None,
            ws_message: None,
            grpc: None,
            behavior: None,
        }],
        ..Policy::default()
    }
}

fn request(method: &str, path: &str) -> TestRequest {
    TestRequest {
        method: method.into(),
        path: path.into(),
        ..TestRequest::default()
    }
}

fn case(name: &str, request: TestRequest, expect: ExpectAction, reason: Option<&str>) -> TestCase {
    TestCase {
        name: name.into(),
        request,
        expect: Expect {
            action: expect,
            reason: reason.map(Into::into),
        },
    }
}

fn search(body: &str) -> TestRequest {
    TestRequest {
        host: Some("api.example.com".into()),
        body: Some(body.into()),
        ..request("POST", "/v1/search")
    }
}

/// Runs the cases and returns each failure as `location: message`.
fn failures(cases: Vec<TestCase>) -> Vec<String> {
    let compiled = compile(&policy(), Path::new(".")).unwrap();
    match run(&compiled, &cases, NOW) {
        Ok(()) => Vec::new(),
        Err(PolicyError::TestsFailed(list)) => list
            .into_iter()
            .map(|d| format!("{}: {}", d.location, d.message))
            .collect(),
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn passing_cases() {
    let cases = vec![
        case("plain", request("GET", "/"), ExpectAction::Allow, None),
        case(
            "admin from abroad",
            TestRequest {
                country: Some("us".into()),
                ..request("GET", "/admin/users")
            },
            ExpectAction::Divert,
            Some("ADMIN_GEO"),
        ),
        case(
            "admin from home",
            TestRequest {
                country: Some("id".into()),
                ..request("GET", "/admin/users")
            },
            ExpectAction::Allow,
            None,
        ),
        case(
            "search ok",
            search(r#"{"query":{"type":"match"}}"#),
            ExpectAction::Allow,
            None,
        ),
        case(
            "search with script",
            search(r#"{"query":{"script":{}}}"#),
            ExpectAction::Block,
            Some("ES_FORBIDDEN_KEY"),
        ),
        case(
            "search with broken body",
            search("{oops"),
            ExpectAction::Block,
            Some("BODY_UNPARSEABLE"),
        ),
    ];
    assert_eq!(failures(cases), Vec::<String>::new());
}

#[test]
fn empty_test_list_passes() {
    assert!(failures(Vec::new()).is_empty());
}

#[test]
fn path_and_query_are_normalized_like_a_real_request() {
    let cases = vec![
        case(
            "encoded and dotted path still reaches the admin rule",
            request("GET", "/public/..//%61dmin/x"),
            ExpectAction::Divert,
            Some("ADMIN_GEO"),
        ),
        case(
            "query is split from the path and decoded",
            request("GET", "/?x=1&debug=a+b"),
            ExpectAction::Block,
            Some("DEBUG_FLAG"),
        ),
        case(
            "query does not leak into the path",
            request("GET", "/?next=/admin"),
            ExpectAction::Allow,
            None,
        ),
    ];
    assert_eq!(failures(cases), Vec::<String>::new());
}

#[test]
fn defaults_are_applied() {
    // The default address is outside the exception range, the default host is
    // empty so the search route does not match, and header names are lowercased.
    let cases = vec![
        case(
            "default ip is not exempt",
            request("GET", "/admin"),
            ExpectAction::Divert,
            None,
        ),
        case(
            "exempt ip",
            TestRequest {
                ip: Some("203.0.113.5".into()),
                ..request("GET", "/admin")
            },
            ExpectAction::Allow,
            None,
        ),
        case(
            "no host means no route",
            TestRequest {
                body: Some("{oops".into()),
                ..request("POST", "/v1/search")
            },
            ExpectAction::Allow,
            None,
        ),
        case(
            "shadow rule does not change the action",
            TestRequest {
                headers: vec![("User-Agent".into(), "sqlmap/1.7".into())],
                ..request("GET", "/")
            },
            ExpectAction::Allow,
            None,
        ),
    ];
    assert_eq!(failures(cases), Vec::<String>::new());
}

#[test]
fn content_type_header_is_used_for_the_body() {
    let mut wrong_type = search("{}");
    wrong_type.headers = vec![("Content-Type".into(), "text/plain".into())];
    let mut with_charset = search("{}");
    with_charset.headers = vec![(
        "content-type".into(),
        "application/json; charset=utf-8".into(),
    )];
    let cases = vec![
        case(
            "wrong type",
            wrong_type,
            ExpectAction::Block,
            Some("BODY_CONTENT_TYPE"),
        ),
        case("charset", with_charset, ExpectAction::Allow, None),
        case("default type", search("{}"), ExpectAction::Allow, None),
    ];
    assert_eq!(failures(cases), Vec::<String>::new());
}

#[test]
fn wrong_action_is_reported() {
    let found = failures(vec![case(
        "should block",
        request("GET", "/"),
        ExpectAction::Block,
        None,
    )]);
    assert_eq!(
        found,
        vec!["tests[should block]: expected block, got allow (no reason)"]
    );
}

#[test]
fn missing_reason_is_reported() {
    let found = failures(vec![case(
        "wrong reason",
        search(r#"{"script":1}"#),
        ExpectAction::Block,
        Some("SOMETHING_ELSE"),
    )]);
    assert_eq!(
        found,
        vec!["tests[wrong reason]: expected reason SOMETHING_ELSE, got ES_FORBIDDEN_KEY"]
    );
}

#[test]
fn shadow_reason_does_not_satisfy_an_expected_reason() {
    let found = failures(vec![case(
        "shadow",
        TestRequest {
            headers: vec![("user-agent".into(), "sqlmap".into())],
            ..request("GET", "/")
        },
        ExpectAction::Allow,
        Some("SCANNER"),
    )]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("expected reason SCANNER"), "{found:#?}");
}

#[test]
fn every_failure_is_reported() {
    let found = failures(vec![
        case("a", request("GET", "/"), ExpectAction::Block, None),
        case("ok", request("GET", "/"), ExpectAction::Allow, None),
        case("b", request("GET", "/admin"), ExpectAction::Allow, None),
    ]);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].starts_with("tests[a]:"));
    assert!(found[1].starts_with("tests[b]:"));
    assert!(found[1].contains("got divert (ADMIN_GEO)"), "{found:#?}");
}

#[test]
fn invalid_test_requests_are_failures() {
    let found = failures(vec![
        case(
            "bad ip",
            TestRequest {
                ip: Some("not-an-ip".into()),
                ..request("GET", "/")
            },
            ExpectAction::Allow,
            None,
        ),
        case(
            "bad path",
            request("GET", "no-slash"),
            ExpectAction::Allow,
            None,
        ),
        case(
            "bad encoding",
            request("GET", "/a%zz"),
            ExpectAction::Allow,
            None,
        ),
        case(
            "bad query",
            request("GET", "/?a=%"),
            ExpectAction::Allow,
            None,
        ),
    ]);
    assert_eq!(found.len(), 4, "{found:#?}");
    assert!(found[0].contains("invalid request ip"), "{found:#?}");
    assert!(found[1].contains("invalid request path"), "{found:#?}");
    assert!(found[2].contains("invalid request path"), "{found:#?}");
    assert!(found[3].contains("invalid request query"), "{found:#?}");
}

#[test]
fn exception_expiry_uses_the_given_time() {
    let compiled = compile(&policy(), Path::new(".")).unwrap();
    let exempt = vec![case(
        "exempt ip",
        TestRequest {
            ip: Some("203.0.113.5".into()),
            ..request("GET", "/admin")
        },
        ExpectAction::Allow,
        None,
    )];
    assert!(run(&compiled, &exempt, NOW).is_ok());
    let after_expiry = 1_801_440_000;
    assert!(matches!(
        run(&compiled, &exempt, after_expiry),
        Err(PolicyError::TestsFailed(_))
    ));
}
