//! Tests for policy evaluation.

use std::net::IpAddr;

use arkgate_engine::decision::{Action, Decision, Mode, ReasonCode};
use arkgate_engine::eval::{
    REASON_BODY_CONTENT_TYPE, REASON_BODY_OVERSIZE, REASON_BODY_SCHEMA, REASON_BODY_UNPARSEABLE,
};
use arkgate_engine::ir::*;
use arkgate_engine::{BodyView, ClientIdentity, Engine, EngineError, RequestView};

const NOW: u64 = 1_800_000_000;
const JSON: &str = "application/json";

/// An owned request that can lend a `RequestView`.
struct Request {
    method: &'static str,
    host: &'static str,
    path: &'static str,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    ip: IpAddr,
    country: Option<&'static str>,
    asn: Option<u32>,
    body: Option<(&'static str, Vec<u8>)>,
    oversize: bool,
}

impl Request {
    fn new(method: &'static str, path: &'static str) -> Self {
        Self {
            method,
            host: "api.example.com",
            path,
            query: Vec::new(),
            headers: Vec::new(),
            ip: "198.51.100.7".parse().unwrap(),
            country: None,
            asn: None,
            body: None,
            oversize: false,
        }
    }

    fn json(mut self, text: &str) -> Self {
        self.body = Some((JSON, text.as_bytes().to_vec()));
        self
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn query(mut self, name: &str, value: &str) -> Self {
        self.query.push((name.into(), value.into()));
        self
    }

    fn view(&self) -> RequestView<'_> {
        RequestView {
            method: self.method,
            host: self.host,
            path: self.path,
            raw_path: self.path,
            query: &self.query,
            headers: &self.headers,
            client: ClientIdentity {
                ip: self.ip,
                ingress: None,
                country: self.country,
                asn: self.asn,
            },
            body: match (&self.body, self.oversize) {
                (_, true) => BodyView::Oversize,
                (Some((content_type, data)), false) => BodyView::Bytes { content_type, data },
                (None, false) => BodyView::Absent,
            },
            protocol: "HTTP/1.1",
            raw_query: None,
        }
    }
}

fn reason(code: &str) -> ReasonCode {
    ReasonCode::new(code).unwrap()
}

fn rule(id: &str, when: Condition) -> Rule {
    Rule {
        id: id.into(),
        mode: Mode::Enforce,
        when,
        action: Action::Block { status: 403 },
        reason: reason(&id.to_uppercase().replace('-', "_")),
    }
}

fn shadow(id: &str, when: Condition) -> Rule {
    Rule {
        mode: Mode::Shadow,
        ..rule(id, when)
    }
}

fn test(predicate: Predicate) -> Condition {
    Condition::Test(predicate)
}

fn path_prefix(prefix: &str) -> Condition {
    test(Predicate::Path {
        matcher: StrMatch::Prefix(prefix.into()),
    })
}

fn body_policy() -> BodyPolicy {
    BodyPolicy {
        content_type: JSON.into(),
        max_bytes: 1024,
        max_keys: None,
        max_depth: 8,
        max_inspect_ms: 5,
        on_oversize: BodyFailure::Block { status: 413 },
        on_unparseable: BodyFailure::Block { status: 400 },
        schema: None,
    }
}

fn route(id: &str, method: &str, path: PathMatch) -> Route {
    Route {
        id: id.into(),
        matcher: RouteMatch {
            host: Some("api.example.com".into()),
            methods: if method.is_empty() {
                Vec::new()
            } else {
                vec![method.into()]
            },
            path,
        },
        upstream: "backend".into(),
        on_engine_error: FailPolicy::FailOpen,
        body: None,
        rules: Vec::new(),
        rate_limits: Vec::new(),
        cors: None,
        crs: None,
        rewrite: None,
        transform: None,
        cache: None,
        compress: None,
        aggregate: None,
        ws: None,
        grpc: None,
        behavior: None,
    }
}

fn policy() -> CompiledPolicy {
    CompiledPolicy {
        schema_version: 1,
        trust: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        exceptions: Vec::new(),
        crs: None,
        behavior: None,
        scoring: None,
        flows: Vec::new(),
        ..CompiledPolicy::default()
    }
}

fn search_route() -> Route {
    Route {
        body: Some(body_policy()),
        ..route("search", "POST", PathMatch::Exact("/v1/search".into()))
    }
}

fn run(policy: CompiledPolicy, request: &Request) -> Decision {
    Engine::new(policy)
        .unwrap()
        .evaluate(&request.view(), NOW)
        .unwrap()
}

/// Evaluates one global rule against one request and reports whether it matched.
fn matches(when: Condition, request: &Request) -> bool {
    let mut p = policy();
    p.rules.push(rule("probe", when));
    run(p, request).stops_request()
}

#[test]
fn empty_policy_allows_everything() {
    let decision = run(policy(), &Request::new("GET", "/"));
    assert_eq!(decision, Decision::allow(None));
}

#[test]
fn first_matching_route_wins() {
    let mut p = policy();
    p.routes = vec![
        route("exact", "GET", PathMatch::Exact("/v1/users".into())),
        route("prefix", "", PathMatch::Prefix("/v1/".into())),
        route("any", "", PathMatch::Any),
    ];
    let engine = Engine::new(p).unwrap();
    let route_of = |method: &'static str, path: &'static str| {
        engine
            .evaluate(&Request::new(method, path).view(), NOW)
            .unwrap()
            .route
    };
    assert_eq!(route_of("GET", "/v1/users").as_deref(), Some("exact"));
    assert_eq!(route_of("get", "/v1/users").as_deref(), Some("exact"));
    assert_eq!(route_of("POST", "/v1/users").as_deref(), Some("prefix"));
    assert_eq!(route_of("GET", "/v1/users/7").as_deref(), Some("prefix"));
    assert_eq!(route_of("GET", "/health").as_deref(), Some("any"));
}

/// A path names a place, and applications read one place in several ways:
/// with a slash at the end, with path parameters, in another case. A route
/// or a rule for a place must not be passed by one of these.
#[test]
fn a_place_is_matched_as_a_lenient_upstream_reads_it() {
    let mut p = policy();
    p.routes = vec![
        route("admin", "", PathMatch::Exact("/admin".into())),
        route("files", "", PathMatch::Prefix("/files/".into())),
        route("any", "", PathMatch::Any),
    ];
    let engine = Engine::new(p).unwrap();
    let route_of = |path: &'static str| {
        engine
            .evaluate(&Request::new("GET", path).view(), NOW)
            .unwrap()
            .route
            .unwrap()
    };
    for path in [
        "/admin",
        "/admin/",
        "/admin;x",
        "/admin;x=1/",
        "/admin/;x",
        "/;x/admin",
        "/Admin",
        "/ADMIN/",
    ] {
        assert_eq!(route_of(path), "admin", "{path}");
    }
    for path in [
        "/files/a",
        "/files",
        "/files/",
        "/files;x/a",
        "/FILES/a",
        "/files;x",
    ] {
        assert_eq!(route_of(path), "files", "{path}");
    }
    for path in [
        "/administrator",
        "/admin/users",
        "/admi",
        "/filesystem",
        "/",
        "/x/admin",
    ] {
        assert_eq!(route_of(path), "any", "{path}");
    }

    let exact = |value: &str| {
        test(Predicate::Path {
            matcher: StrMatch::Exact(value.into()),
        })
    };
    for path in ["/admin", "/admin/", "/admin;x", "/Admin", "/admin;a/;b"] {
        assert!(
            matches(exact("/admin"), &Request::new("GET", path)),
            "{path}"
        );
        assert!(
            matches(exact("/admin/"), &Request::new("GET", path)),
            "{path}"
        );
    }
    assert!(!matches(
        exact("/admin"),
        &Request::new("GET", "/admin/users")
    ));
    assert!(!matches(exact("/admin"), &Request::new("GET", "/")));
    assert!(matches(exact("/"), &Request::new("GET", "/")));
    assert!(matches(exact("/"), &Request::new("GET", "/;x")));
    assert!(!matches(exact("/"), &Request::new("GET", "/a")));
    for path in ["/admin/users", "/admin", "/admin;x/users", "/ADMIN/users"] {
        assert!(
            matches(path_prefix("/admin/"), &Request::new("GET", path)),
            "{path}"
        );
    }
    assert!(!matches(
        path_prefix("/admin/"),
        &Request::new("GET", "/administrator")
    ));
    // A value that has a path parameter or another case itself still
    // matches what it matched before.
    assert!(matches(exact("/a;b"), &Request::new("GET", "/a;b")));
    assert!(matches(path_prefix("/A;b"), &Request::new("GET", "/A;bc")));
}

#[test]
fn route_host_ignores_case_and_port() {
    let mut p = policy();
    p.routes = vec![route("r", "", PathMatch::Any)];
    let engine = Engine::new(p).unwrap();
    for (host, expected) in [
        ("api.example.com", true),
        ("API.EXAMPLE.COM", true),
        ("api.example.com:8443", true),
        ("other.example.com", false),
        ("", false),
    ] {
        let mut request = Request::new("GET", "/");
        request.host = host;
        let decision = engine.evaluate(&request.view(), NOW).unwrap();
        assert_eq!(decision.route.is_some(), expected, "{host}");
        assert_eq!(engine.route("GET", host, "/").is_some(), expected, "{host}");
    }
}

#[test]
fn no_matching_route_still_applies_global_rules() {
    let mut p = policy();
    p.rules = vec![rule("admin", path_prefix("/admin"))];
    let decision = run(p, &Request::new("GET", "/admin/users"));
    assert_eq!(decision.action, Action::Block { status: 403 });
    assert_eq!(decision.route, None);
    assert_eq!(decision.reasons, vec![reason("ADMIN")]);
    assert_eq!(decision.matched, vec!["admin"]);
}

#[test]
fn global_rules_run_before_route_rules() {
    let mut p = policy();
    p.rules = vec![rule("global", path_prefix("/v1"))];
    let mut r = route("r", "", PathMatch::Any);
    r.rules = vec![rule("local", path_prefix("/v1"))];
    p.routes = vec![r];
    let decision = run(p, &Request::new("GET", "/v1/x"));
    assert_eq!(decision.matched, vec!["global"]);
    assert_eq!(decision.route.as_deref(), Some("r"));
}

#[test]
fn first_enforced_match_ends_evaluation() {
    let mut p = policy();
    let mut second = rule("second", path_prefix("/"));
    second.action = Action::Divert {
        upstream: "honeypot".into(),
        strip_credentials: true,
    };
    p.rules = vec![
        rule("miss", path_prefix("/nope")),
        rule("first", path_prefix("/")),
        second,
    ];
    let decision = run(p, &Request::new("GET", "/x"));
    assert_eq!(decision.matched, vec!["first"]);
    assert_eq!(decision.action, Action::Block { status: 403 });
}

#[test]
fn shadow_matches_are_recorded_and_never_enforced() {
    let mut p = policy();
    p.rules = vec![
        shadow("watch-a", path_prefix("/")),
        shadow("watch-b", path_prefix("/")),
    ];
    let decision = run(p.clone(), &Request::new("GET", "/x"));
    assert_eq!(decision.action, Action::Allow);
    assert!(!decision.stops_request());
    assert!(decision.reasons.is_empty());
    assert_eq!(
        decision.shadow_reasons,
        vec![reason("WATCH_A"), reason("WATCH_B")]
    );
    assert_eq!(decision.matched, vec!["watch-a", "watch-b"]);

    p.rules.push(rule("enforce", path_prefix("/")));
    let decision = run(p, &Request::new("GET", "/x"));
    assert_eq!(decision.action, Action::Block { status: 403 });
    assert_eq!(decision.reasons, vec![reason("ENFORCE")]);
    assert_eq!(decision.shadow_reasons.len(), 2);
    assert_eq!(decision.matched.len(), 3);
}

#[test]
fn combinators() {
    let request = Request::new("GET", "/a");
    let yes = || path_prefix("/a");
    let no = || path_prefix("/b");
    assert!(matches(Condition::All(vec![]), &request));
    assert!(!matches(Condition::Any(vec![]), &request));
    assert!(matches(Condition::All(vec![yes(), yes()]), &request));
    assert!(!matches(Condition::All(vec![yes(), no()]), &request));
    assert!(matches(Condition::Any(vec![no(), yes()]), &request));
    assert!(!matches(Condition::Any(vec![no(), no()]), &request));
    assert!(matches(Condition::Not(Box::new(no())), &request));
    assert!(!matches(Condition::Not(Box::new(yes())), &request));
}

#[test]
fn ip_predicate() {
    let nets = |texts: &[&str]| {
        test(Predicate::Ip {
            cidrs: texts.iter().map(|t| t.parse().unwrap()).collect(),
        })
    };
    let mut request = Request::new("GET", "/");
    assert!(matches(nets(&["198.51.100.0/24"]), &request));
    assert!(matches(
        nets(&["203.0.113.0/24", "198.51.100.7/32"]),
        &request
    ));
    assert!(!matches(nets(&["203.0.113.0/24"]), &request));
    assert!(!matches(nets(&["2001:db8::/32"]), &request));
    request.ip = "2001:db8::7".parse().unwrap();
    assert!(matches(nets(&["2001:db8::/32"]), &request));
}

#[test]
fn country_and_asn_never_match_when_unknown() {
    let country = || {
        test(Predicate::Country {
            codes: vec!["ID".into(), "SG".into()],
        })
    };
    let asn = || {
        test(Predicate::Asn {
            numbers: vec![64496, 64511],
        })
    };
    let mut request = Request::new("GET", "/");
    assert!(!matches(country(), &request));
    assert!(!matches(asn(), &request));
    // "Not in the allowed countries" must not match when the country is unknown
    // only because the inner test is false. This documents that behavior.
    assert!(matches(Condition::Not(Box::new(country())), &request));

    request.country = Some("ID");
    request.asn = Some(64511);
    assert!(matches(country(), &request));
    assert!(matches(asn(), &request));
    request.country = Some("US");
    request.asn = Some(64500);
    assert!(!matches(country(), &request));
    assert!(!matches(asn(), &request));
}

#[test]
fn host_path_and_method_predicates() {
    let mut request = Request::new("POST", "/v1/Users");
    request.host = "API.Example.com:443";
    assert!(matches(
        test(Predicate::Host {
            matcher: StrMatch::Exact("api.example.com".into())
        }),
        &request
    ));
    assert!(matches(
        test(Predicate::Host {
            matcher: StrMatch::Suffix(".example.com".into())
        }),
        &request
    ));
    assert!(matches(
        test(Predicate::Path {
            matcher: StrMatch::Regex(Pattern {
                source: "^/v[0-9]+/".into()
            })
        }),
        &request
    ));
    // A place is matched without regard to case. The other operators
    // look at the text as it is.
    assert!(matches(
        test(Predicate::Path {
            matcher: StrMatch::Exact("/v1/users".into())
        }),
        &request
    ));
    assert!(!matches(
        test(Predicate::Path {
            matcher: StrMatch::Suffix("/users".into())
        }),
        &request
    ));
    assert!(!matches(
        test(Predicate::Path {
            matcher: StrMatch::Exact("/v1/user".into())
        }),
        &request
    ));
    assert!(matches(
        test(Predicate::Method {
            methods: vec!["GET".into(), "POST".into()]
        }),
        &request
    ));
    assert!(!matches(
        test(Predicate::Method {
            methods: vec!["DELETE".into()]
        }),
        &request
    ));
}

#[test]
fn header_and_query_predicates() {
    let header = |matcher| {
        test(Predicate::Header {
            name: "user-agent".into(),
            matcher,
        })
    };
    let contains = |text: &str| ValueMatch::Value(StrMatch::Contains(text.into()));
    let bare = Request::new("GET", "/");
    assert!(matches(header(ValueMatch::Absent), &bare));
    assert!(!matches(header(ValueMatch::Present), &bare));
    assert!(!matches(header(contains("sqlmap")), &bare));

    let request = Request::new("GET", "/")
        .header("user-agent", "curl/8")
        .header("user-agent", "sqlmap/1.7")
        .query("debug", "1")
        .query("id", "7")
        .query("id", "8");
    assert!(!matches(header(ValueMatch::Absent), &request));
    assert!(matches(header(ValueMatch::Present), &request));
    assert!(matches(header(contains("sqlmap")), &request));
    assert!(!matches(header(contains("nikto")), &request));

    let query = |name: &str, matcher| {
        test(Predicate::Query {
            name: name.into(),
            matcher,
        })
    };
    assert!(matches(query("debug", ValueMatch::Present), &request));
    assert!(matches(query("trace", ValueMatch::Absent), &request));
    assert!(matches(
        query("id", ValueMatch::Value(StrMatch::Exact("8".into()))),
        &request
    ));
    assert!(!matches(
        query("id", ValueMatch::Value(StrMatch::Exact("9".into()))),
        &request
    ));
}

/// Evaluates one route rule against a JSON body on the search route.
fn body_rule_matches(matcher: JsonMatch, pointer: &str, body: Option<&str>) -> bool {
    let mut r = search_route();
    r.rules = vec![rule(
        "probe",
        test(Predicate::Json {
            pointer: pointer.into(),
            matcher,
        }),
    )];
    let mut p = policy();
    p.routes = vec![r];
    let mut request = Request::new("POST", "/v1/search");
    if let Some(text) = body {
        request = request.json(text);
    }
    run(p, &request).reasons == vec![reason("PROBE")]
}

#[test]
fn json_predicates() {
    let body = Some(r#"{"query":{"type":"match","text":"hello"},"size":50,"exact":true,"n":null}"#);
    let string = |text: &str| JsonScalar::String(text.into());

    assert!(body_rule_matches(JsonMatch::Present, "/query/type", body));
    assert!(body_rule_matches(JsonMatch::Present, "/n", body));
    assert!(!body_rule_matches(JsonMatch::Present, "/missing", body));
    assert!(body_rule_matches(JsonMatch::Absent, "/missing", body));
    assert!(!body_rule_matches(JsonMatch::Absent, "/size", body));

    assert!(body_rule_matches(
        JsonMatch::In(vec![string("term"), string("match")]),
        "/query/type",
        body
    ));
    assert!(!body_rule_matches(
        JsonMatch::In(vec![string("term")]),
        "/query/type",
        body
    ));
    assert!(body_rule_matches(
        JsonMatch::In(vec![JsonScalar::Number(50.0)]),
        "/size",
        body
    ));
    assert!(body_rule_matches(
        JsonMatch::In(vec![JsonScalar::Bool(true)]),
        "/exact",
        body
    ));
    assert!(!body_rule_matches(
        JsonMatch::In(vec![string("50")]),
        "/size",
        body
    ));

    assert!(body_rule_matches(JsonMatch::Gt(49.0), "/size", body));
    assert!(!body_rule_matches(JsonMatch::Gt(50.0), "/size", body));
    assert!(body_rule_matches(JsonMatch::Lt(51.0), "/size", body));
    assert!(!body_rule_matches(JsonMatch::Gt(1.0), "/query/type", body));
    assert!(!body_rule_matches(JsonMatch::Gt(1.0), "/missing", body));

    assert!(body_rule_matches(
        JsonMatch::Str(StrMatch::Prefix("hel".into())),
        "/query/text",
        body
    ));
    assert!(!body_rule_matches(
        JsonMatch::Str(StrMatch::Prefix("50".into())),
        "/size",
        body
    ));
}

#[test]
fn request_without_a_body_sees_no_values() {
    assert!(body_rule_matches(JsonMatch::Absent, "/query", None));
    assert!(!body_rule_matches(JsonMatch::Present, "/query", None));
    assert!(!body_rule_matches(JsonMatch::Gt(0.0), "/size", None));
}

#[test]
fn allowlist_rule_blocks_a_missing_or_unlisted_value() {
    let allowlist = || {
        Condition::Not(Box::new(test(Predicate::Json {
            pointer: "/query/type".into(),
            matcher: JsonMatch::In(vec![JsonScalar::String("match".into())]),
        })))
    };
    let blocked = |body: Option<&str>| {
        let mut r = search_route();
        r.rules = vec![rule("es-query-type", allowlist())];
        let mut p = policy();
        p.routes = vec![r];
        let mut request = Request::new("POST", "/v1/search");
        if let Some(text) = body {
            request = request.json(text);
        }
        run(p, &request).stops_request()
    };
    assert!(!blocked(Some(r#"{"query":{"type":"match"}}"#)));
    assert!(blocked(Some(r#"{"query":{"type":"script"}}"#)));
    assert!(blocked(Some(r#"{"query":{}}"#)));
    assert!(blocked(None));
}

#[test]
fn json_key_anywhere_predicate() {
    let run_with = |body: &str| {
        let mut r = search_route();
        r.rules = vec![rule(
            "forbidden",
            test(Predicate::JsonKeyAnywhere {
                keys: vec!["script".into(), "runtime_mappings".into()],
            }),
        )];
        let mut p = policy();
        p.routes = vec![r];
        run(p, &Request::new("POST", "/v1/search").json(body)).stops_request()
    };
    assert!(run_with(r#"{"a":[{"b":{"script":{}}}]}"#));
    assert!(run_with(r#"{"runtime_mappings":{}}"#));
    assert!(!run_with(r#"{"a":"script"}"#));
}

fn body_decision(route: Route, request: &Request) -> Decision {
    let mut p = policy();
    p.routes = vec![route];
    run(p, request)
}

#[test]
fn oversize_body_follows_the_route_policy() {
    let mut request = Request::new("POST", "/v1/search");
    request.oversize = true;
    let decision = body_decision(search_route(), &request);
    assert_eq!(decision.action, Action::Block { status: 413 });
    assert_eq!(decision.reasons, vec![reason(REASON_BODY_OVERSIZE)]);
    assert_eq!(decision.route.as_deref(), Some("search"));

    let mut pass = search_route();
    pass.body.as_mut().unwrap().on_oversize = BodyFailure::Pass;
    assert_eq!(body_decision(pass, &request).action, Action::Allow);
}

#[test]
fn body_longer_than_the_limit_is_treated_as_oversize() {
    let big = format!(r#"{{"pad":"{}"}}"#, "x".repeat(2000));
    let request = Request::new("POST", "/v1/search").json(&big);
    let decision = body_decision(search_route(), &request);
    assert_eq!(decision.reasons, vec![reason(REASON_BODY_OVERSIZE)]);
}

#[test]
fn unparseable_body_follows_the_route_policy() {
    let request = Request::new("POST", "/v1/search").json("{not json");
    let decision = body_decision(search_route(), &request);
    assert_eq!(decision.action, Action::Block { status: 400 });
    assert_eq!(decision.reasons, vec![reason(REASON_BODY_UNPARSEABLE)]);

    let mut pass = search_route();
    pass.body.as_mut().unwrap().on_unparseable = BodyFailure::Pass;
    pass.rules = vec![rule(
        "needs-body",
        test(Predicate::Json {
            pointer: "/a".into(),
            matcher: JsonMatch::Present,
        }),
    )];
    assert_eq!(body_decision(pass, &request).action, Action::Allow);
}

#[test]
fn wrong_media_type_is_blocked() {
    let mut request = Request::new("POST", "/v1/search");
    request.body = Some(("text/plain", b"{}".to_vec()));
    let decision = body_decision(search_route(), &request);
    assert_eq!(decision.action, Action::Block { status: 415 });
    assert_eq!(decision.reasons, vec![reason(REASON_BODY_CONTENT_TYPE)]);
}

#[test]
fn schema_violation_blocks_with_400() {
    let mut r = search_route();
    r.body.as_mut().unwrap().schema = Some(Schema::Object {
        properties: vec![(
            "size".into(),
            Schema::Number {
                minimum: Some(1.0),
                maximum: Some(100.0),
                integer: true,
            },
        )],
        required: vec!["size".into()],
        additional_properties: false,
    });
    let ok = Request::new("POST", "/v1/search").json(r#"{"size":10}"#);
    assert_eq!(body_decision(r.clone(), &ok).action, Action::Allow);

    for bad in [r#"{"size":1000}"#, r#"{}"#, r#"{"size":10,"extra":1}"#] {
        let decision = body_decision(r.clone(), &Request::new("POST", "/v1/search").json(bad));
        assert_eq!(decision.action, Action::Block { status: 400 }, "{bad}");
        assert_eq!(decision.reasons, vec![reason(REASON_BODY_SCHEMA)], "{bad}");
    }

    // A request without a body is not validated against the schema.
    let empty = Request::new("POST", "/v1/search");
    assert_eq!(body_decision(r, &empty).action, Action::Allow);
}

#[test]
fn route_without_a_body_section_never_reads_the_body() {
    let r = route("plain", "POST", PathMatch::Exact("/v1/search".into()));
    let garbage = Request::new("POST", "/v1/search").json("{not json");
    assert_eq!(body_decision(r.clone(), &garbage).action, Action::Allow);

    let mut oversize = Request::new("POST", "/v1/search");
    oversize.oversize = true;
    assert_eq!(body_decision(r, &oversize).action, Action::Allow);
}

#[test]
fn global_rules_do_not_see_the_body() {
    let mut p = policy();
    p.rules = vec![rule(
        "global-json",
        test(Predicate::JsonKeyAnywhere {
            keys: vec!["script".into()],
        }),
    )];
    p.routes = vec![search_route()];
    let request = Request::new("POST", "/v1/search").json(r#"{"script":1}"#);
    assert_eq!(run(p, &request).action, Action::Allow);
}

#[test]
fn form_bodies_follow_the_route_policy() {
    let mut r = search_route();
    r.body.as_mut().unwrap().content_type = "application/x-www-form-urlencoded".into();
    let mut p = policy();
    p.routes = vec![r.clone()];
    let mut request = Request::new("POST", "/v1/search");
    request.body = Some(("application/x-www-form-urlencoded", b"a=1".to_vec()));
    let result = Engine::new(p).unwrap().evaluate(&request.view(), NOW);
    assert_eq!(result.unwrap().action, Action::Allow);
    request.body = Some(("application/x-www-form-urlencoded", b"a=1&%61=2".to_vec()));
    assert_eq!(
        body_decision(r, &request).action,
        Action::Block { status: 400 }
    );
}

fn exception(id: &str, rule: &str, expires_at: u64) -> Exception {
    Exception {
        id: id.into(),
        rule: rule.into(),
        when: test(Predicate::Ip {
            cidrs: vec!["198.51.100.0/24".parse().unwrap()],
        }),
        expires_at,
        owner: "infosec".into(),
    }
}

#[test]
fn active_exception_removes_its_rule() {
    let mut p = policy();
    p.rules = vec![
        rule("admin", path_prefix("/admin")),
        rule("other", path_prefix("/admin")),
    ];
    p.exceptions = vec![exception("vendor", "admin", NOW + 1)];
    let decision = run(p, &Request::new("GET", "/admin"));
    // The exception skips `admin`, and the next rule still applies.
    assert_eq!(decision.matched, vec!["vendor", "other"]);
    assert_eq!(decision.reasons, vec![reason("OTHER")]);
}

#[test]
fn exception_only_applies_when_its_condition_matches() {
    let mut p = policy();
    p.rules = vec![rule("admin", path_prefix("/admin"))];
    p.exceptions = vec![exception("vendor", "admin", NOW + 1)];
    let mut outsider = Request::new("GET", "/admin");
    outsider.ip = "203.0.113.9".parse().unwrap();
    let decision = run(p, &outsider);
    assert_eq!(decision.matched, vec!["admin"]);
    assert!(decision.stops_request());
}

#[test]
fn expired_exception_has_no_effect() {
    for expires_at in [NOW, NOW - 1, 0] {
        let mut p = policy();
        p.rules = vec![rule("admin", path_prefix("/admin"))];
        p.exceptions = vec![exception("vendor", "admin", expires_at)];
        let decision = run(p, &Request::new("GET", "/admin"));
        assert_eq!(decision.matched, vec!["admin"], "{expires_at}");
        assert!(decision.stops_request());
    }
}

#[test]
fn exception_applies_to_shadow_and_route_rules() {
    let mut r = route("r", "", PathMatch::Any);
    r.rules = vec![shadow("watch", path_prefix("/"))];
    let mut p = policy();
    p.routes = vec![r];
    p.exceptions = vec![exception("vendor", "watch", NOW + 1)];
    let decision = run(p, &Request::new("GET", "/x"));
    assert_eq!(decision.matched, vec!["vendor"]);
    assert!(decision.shadow_reasons.is_empty());
}

#[test]
fn rate_limits_are_not_evaluated_yet() {
    let mut r = route("r", "", PathMatch::Any);
    r.rate_limits = vec![RateLimit {
        id: "l".into(),
        mode: Mode::Enforce,
        when: None,
        key: vec![KeyPart::ClientIp],
        limit: 1,
        per_ms: 60_000,
        burst: 0,
        scope: LimitScope::Local,
        on_store_error: StoreErrorPolicy::Local,
        action: Action::Block { status: 429 },
        reason: reason("RL"),
    }];
    let mut p = policy();
    p.routes = vec![r];
    let engine = Engine::new(p).unwrap();
    for _ in 0..5 {
        let decision = engine
            .evaluate(&Request::new("GET", "/").view(), NOW)
            .unwrap();
        assert_eq!(decision.action, Action::Allow);
    }
}

fn limited(id: &str, when: Option<Condition>) -> RateLimit {
    RateLimit {
        id: id.into(),
        mode: Mode::Enforce,
        when,
        key: vec![KeyPart::ClientIp],
        limit: 1,
        per_ms: 60_000,
        burst: 0,
        scope: LimitScope::Local,
        on_store_error: StoreErrorPolicy::Local,
        action: Action::Block { status: 429 },
        reason: reason("RL"),
    }
}

#[test]
fn the_condition_of_a_rate_limit_says_which_requests_it_counts() {
    let mut first = route("first", "", PathMatch::Prefix("/a".into()));
    first.rate_limits = vec![
        limited("all", None),
        limited("admin", Some(path_prefix("/a/admin"))),
    ];
    let mut second = search_route();
    second.rate_limits = vec![limited(
        "exports",
        Some(test(Predicate::Json {
            pointer: "/kind".into(),
            matcher: JsonMatch::In(vec![JsonScalar::String("export".into())]),
        })),
    )];
    let mut p = policy();
    p.routes = vec![first, second];
    let engine = Engine::new(p.clone()).unwrap();
    let routes = &engine.policy().routes;
    let counts = |route: &Route, limit: usize, request: &Request| {
        engine.limit_counts(route, limit, &request.view(), None)
    };
    // No condition: every request. A condition: the ones that match.
    assert!(counts(&routes[0], 0, &Request::new("GET", "/a/x")));
    assert!(counts(
        &routes[0],
        1,
        &Request::new("GET", "/a/admin/users")
    ));
    assert!(!counts(&routes[0], 1, &Request::new("GET", "/a/x")));
    // A limit or a route that this engine does not know counts: the
    // stricter answer.
    assert!(counts(&routes[0], 2, &Request::new("GET", "/a/x")));
    let stranger = route("stranger", "", PathMatch::Any);
    assert!(counts(&stranger, 0, &Request::new("GET", "/a/x")));
    // A copy of a route is found by its name and gets its own conditions.
    let copy = p.routes[0].clone();
    assert!(!counts(&copy, 1, &Request::new("GET", "/a/x")));
    assert!(counts(&copy, 1, &Request::new("GET", "/a/admin")));

    // A JSON value is read from the body that the route parsed, and a
    // request without one sees no value.
    let body = |text: &str| {
        let policy = routes[1].body.as_ref().unwrap();
        arkgate_engine::body::parse(policy, JSON, text.as_bytes())
            .unwrap()
            .unwrap()
    };
    let post = Request::new("POST", "/v1/search");
    let (export, view) = (body(r#"{"kind":"export"}"#), body(r#"{"kind":"view"}"#));
    assert!(engine.limit_counts(&routes[1], 0, &post.view(), Some(&export)));
    assert!(!engine.limit_counts(&routes[1], 0, &post.view(), Some(&view)));
    assert!(!engine.limit_counts(&routes[1], 0, &post.view(), None));
}

#[test]
fn a_bad_pattern_in_the_condition_of_a_rate_limit_fails_when_the_engine_is_built() {
    let mut r = route("r", "", PathMatch::Any);
    r.rate_limits = vec![limited(
        "l",
        Some(test(Predicate::Path {
            matcher: StrMatch::Regex(Pattern {
                source: "(unclosed".into(),
            }),
        })),
    )];
    let mut p = policy();
    p.routes = vec![r];
    assert!(matches!(
        Engine::new(p),
        Err(EngineError::InvalidPattern { .. })
    ));
}

#[test]
fn invalid_pattern_fails_when_the_engine_is_built() {
    let mut p = policy();
    p.rules = vec![rule(
        "bad",
        test(Predicate::Path {
            matcher: StrMatch::Regex(Pattern {
                source: "(unclosed".into(),
            }),
        }),
    )];
    assert!(matches!(
        Engine::new(p),
        Err(EngineError::InvalidPattern { .. })
    ));
}

#[test]
fn engine_is_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
}

/// A program with a request rule at level 1 and at level 2, and a response
/// rule at level 2. Each looks for one word.
fn leveled_program() -> arkgate_engine::crs::Program {
    let rule = |id: u32, phase: u8, variable: &str, word: &str, level: &str| {
        format!(
            r#"{{"id":{id},"phase":{phase},"links":[{{"include":[{{"variable":"{variable}",
            "key":null,"count":false}}],"exclude":[],"transforms":[],
            "operator":{{"contains":"{word}"}},"negated":false,"multi_match":false,
            "removals":[],"derive":[],"operand_header":null}}],"unless":[],
            "forces_request_body":false,"points":5{level}}}"#
        )
    };
    let rules = [
        rule(1001, 1, "request-headers", "blocked", ""),
        rule(1002, 1, "request-headers", "strict", r#","level":2"#),
        rule(1003, 4, "response-body", "leak", r#","level":2"#),
    ];
    let text = format!(
        r#"{{"inbound":5,"outbound":4,"rules":[{}]}}"#,
        rules.join(",")
    );
    serde_json::from_str(&text).unwrap()
}

fn leveled_policy(detection_level: u8, blocking_level: u8) -> CompiledPolicy {
    let mut p = policy();
    p.crs = Some(leveled_program());
    p.routes.push(Route {
        crs: Some(CrsRoute {
            mode: Mode::Enforce,
            max_bytes: 1024,
            max_inspect_ms: 5,
            on_incomplete: BodyFailure::Pass,
            inspect_responses: true,
            detection_level,
            blocking_level,
        }),
        ..route("app", "", PathMatch::Any)
    });
    p
}

#[test]
fn crs_levels_of_a_route_choose_the_rules_and_the_scores_that_block() {
    let outcome = |detection: u8, blocking: u8, value: &str| {
        let request = Request::new("GET", "/").header("x-test", value);
        let decision = run(leveled_policy(detection, blocking), &request);
        let blocked = matches!(decision.action, Action::Block { status: 403 });
        (decision.matched, decision.score, blocked)
    };
    let ids = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
    // At level 1 the rule of level 2 does not run.
    assert_eq!(outcome(1, 1, "strict"), (ids(&[]), Some(0), false));
    assert_eq!(
        outcome(1, 1, "blocked strict"),
        (ids(&["crs-1001"]), Some(5), true)
    );
    // Detected at level 2, and it blocks only when the blocking level says so.
    assert_eq!(
        outcome(2, 1, "strict"),
        (ids(&["crs-1002"]), Some(5), false)
    );
    assert_eq!(outcome(2, 2, "strict"), (ids(&["crs-1002"]), Some(5), true));
    assert_eq!(
        outcome(2, 1, "blocked strict"),
        (ids(&["crs-1001", "crs-1002"]), Some(10), true)
    );

    // The response rules run at the levels of the route too.
    let verdict = |detection: u8, blocking: u8| {
        let p = leveled_policy(detection, blocking);
        let settings = p.routes[0].crs.clone().unwrap();
        let engine = Engine::new(p).unwrap();
        let verdict = engine.evaluate_response(200, &[], Some(b"a leak"), &settings);
        let verdict = verdict.unwrap();
        (verdict.matched.len(), verdict.score, verdict.over_threshold)
    };
    assert_eq!(verdict(1, 1), (0, 0, false));
    assert_eq!(verdict(2, 1), (1, 5, false));
    assert_eq!(verdict(2, 2), (1, 5, true));
}

#[test]
fn a_policy_with_a_crs_level_outside_the_range_does_not_load() {
    for (detection, blocking) in [(0, 0), (0, 1), (1, 0), (5, 1), (1, 2), (255, 255)] {
        let result = Engine::new(leveled_policy(detection, blocking));
        assert!(
            matches!(result, Err(EngineError::Rejected(_))),
            "levels {detection} and {blocking}"
        );
    }
    // A compiled route that was written before levels is at level 1.
    let mut json = serde_json::to_value(leveled_policy(1, 1)).unwrap();
    let crs = json["routes"][0]["crs"].as_object_mut().unwrap();
    assert!(!crs.contains_key("detection_level") && !crs.contains_key("blocking_level"));
    let old: CompiledPolicy = serde_json::from_value(json).unwrap();
    assert_eq!(old, leveled_policy(1, 1));
}

#[test]
fn ssrf_target_reads_names_without_case_and_every_value() {
    let query = |name: &str| {
        test(Predicate::SsrfTarget {
            source: arkgate_engine::ssrf::Source::Query(name.into()),
        })
    };
    let bad = "http://127.0.0.1/";
    assert!(matches(
        query("url"),
        &Request::new("GET", "/").query("URL", bad)
    ));
    assert!(matches(
        query("Url"),
        &Request::new("GET", "/")
            .query("url", "http://example.com/")
            .query("uRl", bad)
    ));
    assert!(!matches(
        query("url"),
        &Request::new("GET", "/").query("url", "http://example.com/")
    ));
}

#[test]
fn ssrf_target_in_a_body_reads_arrays_and_names_without_case() {
    let probe = |body: &str| {
        let mut r = search_route();
        r.rules = vec![rule(
            "probe",
            test(Predicate::SsrfTarget {
                source: arkgate_engine::ssrf::Source::Json("/url".into()),
            }),
        )];
        let mut p = policy();
        p.routes = vec![r];
        let request = Request::new("POST", "/v1/search").json(body);
        run(p, &request).reasons == vec![reason("PROBE")]
    };
    assert!(probe(r#"{"URL":"http://127.0.0.1/"}"#));
    assert!(probe(r#"{"url":["http://example.com/","http://[::1]/"]}"#));
    assert!(probe(
        r#"{"url":"http://example.com/","Url":"http://127.0.0.1/"}"#
    ));
    assert!(!probe(r#"{"url":["http://example.com/"]}"#));
}

#[test]
fn ssrf_target_reads_array_names() {
    let query = test(Predicate::SsrfTarget {
        source: arkgate_engine::ssrf::Source::Query("url".into()),
    });
    for name in ["url[]", "url[0]", "URL[a]"] {
        assert!(matches(
            query.clone(),
            &Request::new("GET", "/").query(name, "http://127.0.0.1/")
        ));
    }
    assert!(!matches(
        query,
        &Request::new("GET", "/").query("urls[]", "http://127.0.0.1/")
    ));
}
