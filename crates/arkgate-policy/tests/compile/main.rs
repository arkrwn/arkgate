//! Tests for policy validation, compilation, and hashing.

use std::path::{Path, PathBuf};

use arkgate_config::model::*;
use arkgate_engine::decision::Action as CompiledAction;
use arkgate_engine::ir;
use arkgate_policy::PolicyError;
use arkgate_policy::compile::{DEFAULT_MAX_DEPTH, compile};
use arkgate_policy::hash::policy_hash;

mod behavior;
mod flow;
mod given;
mod prompts;
mod scoring;
mod shapes;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/compile/fixtures")
}

fn block(status: u16, reason: &str) -> Action {
    Action {
        kind: ActionKind::Block,
        status: Some(status),
        body: None,
        to: None,
        strip_credentials: None,
        reason: reason.into(),
    }
}

fn rule(id: &str, when: Condition) -> Rule {
    Rule {
        id: id.into(),
        mode: Mode::Enforce,
        when,
        action: block(403, "TEST_RULE"),
    }
}

fn get() -> Condition {
    Condition::Method(vec!["GET".into()])
}

fn body() -> Body {
    Body {
        content_type: "Application/JSON".into(),
        max_bytes: 65536,
        max_keys: None,
        max_depth: None,
        max_inspect_time: "5ms".into(),
        on_oversize: BodyFailure::Block { status: 413 },
        on_unparseable: BodyFailure::Pass,
        schema: None,
    }
}

fn route(id: &str) -> Route {
    Route {
        id: id.into(),
        matcher: RouteMatch {
            host: Some("API.Example.com".into()),
            methods: vec!["post".into()],
            path: Some("/v1/search".into()),
            path_prefix: None,
        },
        upstream: "krakend".into(),
        on_engine_error: FailPolicy::FailOpen,
        body: Some(body()),
        rules: Vec::new(),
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
    }
}

fn limit(id: &str) -> RateLimit {
    RateLimit {
        id: id.into(),
        mode: Mode::Enforce,
        when: None,
        key: vec![KeyPart::ClientIp],
        limit: 10,
        per: "1m".into(),
        burst: 5,
        scope: LimitScope::Global,
        on_store_error: StoreErrorPolicy::Local,
        action: block(429, "RL_TEST"),
    }
}

fn policy() -> Policy {
    Policy {
        schema_version: 1,
        routes: vec![route("search")],
        ..Policy::default()
    }
}

/// Compiles and returns every diagnostic as `location: message`.
fn problems(policy: &Policy) -> Vec<String> {
    match compile(policy, &fixtures()) {
        Ok(_) => Vec::new(),
        Err(PolicyError::Invalid(diagnostics)) => diagnostics
            .into_iter()
            .map(|d| format!("{}: {}", d.location, d.message))
            .collect(),
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

fn assert_problem(policy: &Policy, location: &str, fragment: &str) {
    let found = problems(policy);
    assert!(
        found
            .iter()
            .any(|p| p.starts_with(location) && p.contains(fragment)),
        "expected {location:?} with {fragment:?}, found {found:#?}"
    );
}

#[test]
fn valid_policy_compiles_and_normalizes() {
    let mut p = policy();
    p.trust.push(Ingress {
        id: "edge".into(),
        peer_cidrs: PeerCidrs::Inline(vec!["192.0.2.77/24".into(), "198.51.100.9".into()]),
        mtls_required: true,
        client_ip: ClientIpSource::Header("CF-Connecting-IP".into()),
    });
    p.routes[0].rules.push(rule(
        "r1",
        Condition::All(vec![
            Condition::Country(vec!["id".into()]),
            Condition::Method(vec!["get".into()]),
            Condition::Header {
                name: "User-Agent".into(),
                matcher: ValueMatch::Regex("(?i)sqlmap".into()),
            },
            Condition::Json {
                pointer: "/query/type".into(),
                matcher: JsonMatch::Exact("match".into()),
            },
        ]),
    ));
    p.routes[0].rate_limits.push(limit("l1"));

    let compiled = compile(&p, &fixtures()).unwrap();
    assert_eq!(
        compiled.trust[0].peer_cidrs,
        vec![
            "192.0.2.0/24".parse().unwrap(),
            "198.51.100.9/32".parse().unwrap()
        ]
    );
    assert_eq!(
        compiled.trust[0].client_ip,
        ir::ClientIpSource::Header {
            name: "cf-connecting-ip".into()
        }
    );
    let route = &compiled.routes[0];
    assert_eq!(route.matcher.host.as_deref(), Some("api.example.com"));
    assert_eq!(route.matcher.methods, vec!["POST"]);
    assert_eq!(
        route.matcher.path,
        ir::PathMatch::Exact("/v1/search".into())
    );
    let body = route.body.as_ref().unwrap();
    assert_eq!(body.content_type, "application/json");
    assert_eq!(body.max_depth, DEFAULT_MAX_DEPTH);
    assert_eq!(body.max_inspect_ms, 5);
    assert_eq!(route.rate_limits[0].per_ms, 60_000);
    assert_eq!(route.rules[0].action, CompiledAction::Block { status: 403 });
    assert_eq!(route.rules[0].reason.as_str(), "TEST_RULE");
    match &route.rules[0].when {
        ir::Condition::All(children) => {
            assert_eq!(
                children[0],
                ir::Condition::Test(ir::Predicate::Country {
                    codes: vec!["ID".into()]
                })
            );
            assert_eq!(
                children[1],
                ir::Condition::Test(ir::Predicate::Method {
                    methods: vec!["GET".into()]
                })
            );
            assert!(matches!(
                &children[2],
                ir::Condition::Test(ir::Predicate::Header { name, .. }) if name == "user-agent"
            ));
        }
        other => panic!("unexpected condition: {other:?}"),
    }
}

#[test]
fn every_problem_is_reported_together() {
    let mut p = policy();
    p.schema_version = 9;
    p.routes[0].upstream = " ".into();
    p.routes[0].rate_limits.push(RateLimit {
        limit: 0,
        per: "soon".into(),
        ..limit("l1")
    });
    let found = problems(&p);
    assert!(found.len() >= 4, "{found:#?}");
    assert_problem(&p, "schema-version", "unsupported");
    assert_problem(&p, "routes[search].upstream", "empty");
    assert_problem(
        &p,
        "routes[search].rate-limits[l1].limit",
        "greater than zero",
    );
    assert_problem(&p, "routes[search].rate-limits[l1].per", "invalid duration");
}

#[test]
fn networks_are_validated() {
    let mut p = policy();
    p.rules.push(rule(
        "ok",
        Condition::Ip(vec!["203.0.113.0/24".into(), "2001:db8::1".into()]),
    ));
    assert!(problems(&p).is_empty());
    p.rules.push(rule(
        "bad",
        Condition::Ip(vec!["203.0.113.0/33".into(), "nope".into()]),
    ));
    assert_problem(&p, "rules[bad].when.ip", "invalid network `203.0.113.0/33`");
    assert_problem(&p, "rules[bad].when.ip", "invalid network `nope`");
    p.rules.push(rule("empty", Condition::Ip(vec![])));
    assert_problem(&p, "rules[empty].when.ip", "at least one");
}

#[test]
fn country_codes_methods_and_headers_are_validated() {
    let mut p = policy();
    p.rules
        .push(rule("c", Condition::Country(vec!["IDN".into()])));
    p.rules
        .push(rule("m", Condition::Method(vec!["GE T".into()])));
    p.rules.push(rule(
        "h",
        Condition::Header {
            name: "bad name".into(),
            matcher: ValueMatch::Present,
        },
    ));
    p.rules.push(rule("a", Condition::Asn(vec![])));
    assert_problem(&p, "rules[c].when.country", "invalid country code");
    assert_problem(&p, "rules[m].when.method", "invalid method");
    assert_problem(&p, "rules[h].when.header[bad name]", "invalid header name");
    assert_problem(&p, "rules[a].when.asn", "at least one");
}

#[test]
fn reason_codes_and_statuses_are_validated() {
    let mut p = policy();
    let mut bad_reason = rule("r", get());
    bad_reason.action.reason = "not ok".into();
    let mut bad_status = rule("s", get());
    bad_status.action.status = Some(200);
    let mut no_status = rule("n", get());
    no_status.action.status = None;
    p.rules = vec![bad_reason, bad_status, no_status];
    p.routes[0].body.as_mut().unwrap().on_oversize = BodyFailure::Block { status: 302 };
    assert_problem(&p, "rules[r].action.reason", "invalid reason code");
    assert_problem(&p, "rules[s].action", "status 200 is outside 400 to 599");
    assert_problem(&p, "rules[n].action", "`status` is required");
    assert_problem(&p, "routes[search].body.on-oversize", "status 302");
}

#[test]
fn actions_are_checked_per_kind() {
    let action = |kind, status, body: Option<&str>, to: Option<&str>| Action {
        kind,
        status,
        body: body.map(Into::into),
        to: to.map(Into::into),
        strip_credentials: None,
        reason: "X".into(),
    };
    let mut p = policy();
    p.rules = vec![
        Rule {
            action: action(ActionKind::Respond, Some(200), Some("page"), None),
            ..rule("respond-ok", get())
        },
        Rule {
            action: action(ActionKind::Divert, None, None, Some("honeypot")),
            ..rule("divert-ok", get())
        },
    ];
    let compiled = compile(&p, &fixtures()).unwrap();
    assert_eq!(
        compiled.rules[0].action,
        CompiledAction::Respond {
            status: 200,
            body: "page".into(),
            content_type: None,
        }
    );
    assert_eq!(
        compiled.rules[1].action,
        CompiledAction::Divert {
            upstream: "honeypot".into(),
            strip_credentials: true
        }
    );

    p.rules = vec![
        Rule {
            action: action(ActionKind::Respond, Some(200), None, None),
            ..rule("respond-no-body", get())
        },
        Rule {
            action: action(ActionKind::Divert, None, None, None),
            ..rule("divert-no-to", get())
        },
        Rule {
            action: action(ActionKind::Divert, Some(403), None, Some("h")),
            ..rule("divert-status", get())
        },
        Rule {
            action: action(ActionKind::Block, Some(403), None, Some("h")),
            ..rule("block-to", get())
        },
    ];
    assert_problem(&p, "rules[respond-no-body].action", "needs a `body`");
    assert_problem(&p, "rules[divert-no-to].action", "needs `to`");
    assert_problem(&p, "rules[divert-status].action", "`status` does not apply");
    assert_problem(&p, "rules[block-to].action", "`to` does not apply");
}

#[test]
fn json_pointers_are_validated() {
    let json = |pointer: &str| Condition::Json {
        pointer: pointer.into(),
        matcher: JsonMatch::Present,
    };
    let mut p = policy();
    p.routes[0].rules = vec![rule("ok", json("/a~1b/~0c")), rule("root", json(""))];
    assert!(problems(&p).is_empty());
    p.routes[0].rules = vec![
        rule("no-slash", json("a/b")),
        rule("bad-escape", json("/a~2")),
    ];
    assert_problem(
        &p,
        "routes[search].rules[no-slash].when.json[a/b]",
        "invalid JSON Pointer",
    );
    assert_problem(
        &p,
        "routes[search].rules[bad-escape].when.json[/a~2]",
        "invalid JSON Pointer",
    );
}

#[test]
fn json_conditions_need_a_body_section() {
    let json = || Condition::Json {
        pointer: "/a".into(),
        matcher: JsonMatch::Present,
    };
    let mut p = policy();
    p.routes[0].rules = vec![rule("in-route", json())];
    assert!(problems(&p).is_empty());

    p.routes[0].body = None;
    assert_problem(
        &p,
        "routes[search].rules[in-route].when.json[/a]",
        "no `body` section",
    );

    let mut p = policy();
    p.rules = vec![rule(
        "global",
        Condition::Not(Box::new(Condition::JsonKeyAnywhere(vec!["script".into()]))),
    )];
    assert_problem(
        &p,
        "rules[global].when.not.json-key-anywhere",
        "only be used inside a route",
    );

    let mut p = policy();
    p.routes[0].body = None;
    p.routes[0].rate_limits = vec![RateLimit {
        key: vec![KeyPart::Json {
            pointer: "/username".into(),
            lowercase: true,
            hash: true,
        }],
        ..limit("l")
    }];
    assert_problem(&p, "routes[search].rate-limits[l].key", "no `body` section");
}

#[test]
fn identifiers_must_be_unique() {
    let mut p = policy();
    p.routes.push(route("search"));
    p.rules = vec![rule("same", get())];
    p.routes[0].rules = vec![rule("same", get())];
    p.routes[0].rate_limits = vec![limit("l"), limit("l")];
    p.rules.push(rule("", get()));
    assert_problem(&p, "routes[search]", "duplicate route identifier");
    assert_problem(
        &p,
        "routes[search].rules[same]",
        "duplicate rule identifier",
    );
    assert_problem(
        &p,
        "routes[search].rate-limits[l]",
        "duplicate rate limit identifier",
    );
    assert_problem(&p, "rules[]", "must not be empty");
}

#[test]
fn exceptions_are_validated() {
    let exception = |id: &str, rule: &str, expires: &str, owner: &str| Exception {
        id: id.into(),
        rule: rule.into(),
        when: Condition::Ip(vec!["203.0.113.0/28".into()]),
        expires: expires.into(),
        owner: owner.into(),
    };
    let mut p = policy();
    p.rules = vec![rule(
        "admin",
        Condition::Path(StrMatch::Prefix("/admin".into())),
    )];
    p.exceptions = vec![exception("ok", "admin", "2027-01-31", "infosec")];
    let compiled = compile(&p, &fixtures()).unwrap();
    assert_eq!(compiled.exceptions[0].expires_at, 1_801_440_000);

    p.exceptions = vec![
        exception("ghost", "missing", "2027-01-31", "infosec"),
        exception("date", "admin", "31-01-2027", "infosec"),
        exception("owner", "admin", "2027-01-31", " "),
    ];
    assert_problem(&p, "exceptions[ghost].rule", "does not exist");
    assert_problem(&p, "exceptions[date].expires", "invalid date");
    assert_problem(&p, "exceptions[owner].owner", "must not be empty");
}

#[test]
fn route_match_is_validated() {
    let mut p = policy();
    p.routes[0].matcher.path_prefix = Some("/v1".into());
    assert_problem(&p, "routes[search].match", "only one of");
    p.routes[0].matcher.path_prefix = None;
    p.routes[0].matcher.path = Some("v1/search".into());
    assert_problem(&p, "routes[search].match", "must start with `/`");

    let mut p = policy();
    p.routes[0].matcher = RouteMatch::default();
    let compiled = compile(&p, &fixtures()).unwrap();
    assert_eq!(compiled.routes[0].matcher.path, ir::PathMatch::Any);
    assert_eq!(compiled.routes[0].matcher.host, None);
}

#[test]
fn rate_limit_keys_are_validated() {
    let mut p = policy();
    p.routes[0].rate_limits = vec![
        RateLimit {
            key: vec![],
            ..limit("empty")
        },
        RateLimit {
            key: vec![KeyPart::ClientPrefix { v4: 33, v6: 64 }],
            ..limit("prefix")
        },
        RateLimit {
            key: vec![KeyPart::Header("X Tenant".into())],
            ..limit("header")
        },
    ];
    assert_problem(
        &p,
        "routes[search].rate-limits[empty].key",
        "at least one key part",
    );
    assert_problem(&p, "routes[search].rate-limits[prefix].key", "out of range");
    assert_problem(
        &p,
        "routes[search].rate-limits[header].key",
        "invalid header name",
    );
}

#[test]
fn a_rate_limit_takes_a_condition_and_the_subject_of_a_token() {
    use arkgate_config::{Format, formats};
    let mut p = policy();
    p.routes[0].rate_limits = vec![
        RateLimit {
            when: Some(Condition::All(vec![
                Condition::Method(vec!["post".into()]),
                Condition::Json {
                    pointer: "/query/type".into(),
                    matcher: JsonMatch::Exact("match".into()),
                },
            ])),
            key: vec![KeyPart::JwtSubject, KeyPart::ClientIp],
            ..limit("some")
        },
        limit("all"),
    ];
    let compiled = compile(&p, &fixtures()).unwrap();
    let limits = &compiled.routes[0].rate_limits;
    assert_eq!(
        limits[0].key,
        [ir::KeyPart::JwtSubject, ir::KeyPart::ClientIp]
    );
    // The condition is normalized like the one of a rule.
    match limits[0].when.as_ref().unwrap() {
        ir::Condition::All(children) => assert_eq!(
            children[0],
            ir::Condition::Test(ir::Predicate::Method {
                methods: vec!["POST".into()]
            })
        ),
        other => panic!("{other:?}"),
    }
    assert!(limits[1].when.is_none());
    // The condition is part of the policy, so it changes the hash.
    let hash = policy_hash(&compiled).unwrap();
    let mut without = p.clone();
    without.routes[0].rate_limits[0].when = None;
    assert_ne!(
        policy_hash(&compile(&without, &fixtures()).unwrap()).unwrap(),
        hash
    );
    // Every format writes and reads it back to the same policy.
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &p).unwrap();
        let again = formats::parse(format, &text).unwrap();
        assert_eq!(again, p, "{format:?}\n{text}");
        let compiled = compile(&again, &fixtures()).unwrap();
        assert_eq!(policy_hash(&compiled).unwrap(), hash, "{format:?}");
    }
}

#[test]
fn the_condition_of_a_rate_limit_is_checked_like_the_one_of_a_rule() {
    let at = "routes[search].rate-limits[l].when";
    let with = |when: Condition, body: bool| {
        let mut p = policy();
        if !body {
            p.routes[0].body = None;
        }
        p.routes[0].rate_limits = vec![RateLimit {
            when: Some(when),
            ..limit("l")
        }];
        p
    };
    let json = Condition::Json {
        pointer: "/kind".into(),
        matcher: JsonMatch::Exact("export".into()),
    };
    assert!(problems(&with(json.clone(), true)).is_empty());
    assert_problem(&with(json, false), at, "no `body` section");
    let pattern = Condition::Path(StrMatch::Regex("(unclosed".into()));
    assert_problem(&with(pattern, true), at, "invalid pattern `(unclosed`");
    let header = Condition::Header {
        name: "X Tenant".into(),
        matcher: ValueMatch::Exact("a".into()),
    };
    assert_problem(&with(header, true), at, "invalid header name");
    assert_problem(&with(Condition::Ip(Vec::new()), true), at, "at least one");
}

#[test]
fn patterns_are_checked_at_compile_time() {
    let mut p = policy();
    p.rules = vec![
        rule(
            "good",
            Condition::Path(StrMatch::Regex("^/v[0-9]+/".into())),
        ),
        rule("bad", Condition::Path(StrMatch::Regex("(unclosed".into()))),
        rule(
            "lookahead",
            Condition::Host(StrMatch::Regex("a(?=b)".into())),
        ),
    ];
    let found = problems(&p);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_problem(&p, "rules[bad].when.path", "invalid pattern `(unclosed`");
    assert_problem(&p, "rules[lookahead].when.host", "invalid pattern");
}

#[test]
fn schema_file_is_converted() {
    let mut p = policy();
    p.routes[0].body.as_mut().unwrap().schema = Some("search.json".into());
    let compiled = compile(&p, &fixtures()).unwrap();
    let schema = compiled.routes[0]
        .body
        .as_ref()
        .unwrap()
        .schema
        .as_ref()
        .unwrap();
    let ir::Schema::Object {
        properties,
        required,
        additional_properties,
    } = schema
    else {
        panic!("expected an object schema, got {schema:?}");
    };
    assert_eq!(required, &vec!["query".to_string()]);
    assert!(!additional_properties);
    let property = |name: &str| &properties.iter().find(|(n, _)| n == name).unwrap().1;
    assert_eq!(
        property("size"),
        &ir::Schema::Number {
            minimum: Some(1.0),
            maximum: Some(100.0),
            integer: true
        }
    );
    assert_eq!(
        property("fields"),
        &ir::Schema::Array {
            items: Box::new(ir::Schema::String {
                min_length: None,
                max_length: None,
                pattern: None,
                one_of: vec![]
            }),
            max_items: Some(10)
        }
    );
    assert_eq!(property("exact"), &ir::Schema::Boolean);
    assert_eq!(property("cursor"), &ir::Schema::Null);
    assert_eq!(property("extra"), &ir::Schema::Any);
    let ir::Schema::Object {
        properties: query,
        additional_properties: open,
        ..
    } = property("query")
    else {
        panic!("expected an object");
    };
    assert!(open);
    assert!(query.iter().any(|(name, schema)| name == "type"
        && matches!(schema, ir::Schema::String { one_of, .. } if one_of.len() == 3)));
}

#[test]
fn unsupported_schema_keywords_are_errors() {
    let mut p = policy();
    p.routes[0].body.as_mut().unwrap().schema = Some("unsupported.json".into());
    let location = "routes[search].body.schema#/properties/";
    assert_problem(&p, &format!("{location}a"), "unsupported keyword `format`");
    assert_problem(
        &p,
        &format!("{location}b"),
        "`type` is required when `oneOf` is used",
    );
    assert_problem(&p, &format!("{location}c"), "unsupported type `tuple`");
    assert_problem(&p, &format!("{location}d"), "invalid pattern");
}

#[test]
fn schema_path_is_confined() {
    for (path, fragment) in [
        ("missing.json", "cannot read schema file"),
        ("broken.json", "not valid JSON"),
        (
            "../compile/fixtures/search.json",
            "must be relative and stay inside",
        ),
        ("/etc/hostname", "must be relative and stay inside"),
        ("", "must be relative and stay inside"),
    ] {
        let mut p = policy();
        p.routes[0].body.as_mut().unwrap().schema = Some(path.into());
        assert_problem(&p, "routes[search].body.schema", fragment);
    }
}

#[test]
fn body_section_is_validated() {
    let mut p = policy();
    {
        let body = p.routes[0].body.as_mut().unwrap();
        body.content_type = "application/json; charset=utf-8".into();
        body.max_bytes = 0;
        body.max_inspect_time = "fast".into();
    }
    assert_problem(&p, "routes[search].body.content-type", "without parameters");
    assert_problem(&p, "routes[search].body.max-bytes", "greater than zero");
    assert_problem(
        &p,
        "routes[search].body.max-inspect-time",
        "invalid duration",
    );
}

#[test]
fn hash_is_stable_and_sensitive() {
    let mut p = policy();
    p.routes[0].rate_limits.push(limit("l1"));
    let first = policy_hash(&compile(&p, &fixtures()).unwrap()).unwrap();
    let again = policy_hash(&compile(&p, &fixtures()).unwrap()).unwrap();
    assert_eq!(first, again);
    assert_eq!(first.len(), 64);
    assert!(
        first
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    p.routes[0].rate_limits[0].limit = 11;
    let changed = policy_hash(&compile(&p, &fixtures()).unwrap()).unwrap();
    assert_ne!(first, changed);
}

#[test]
fn hash_ignores_spelling_that_compiles_to_the_same_policy() {
    let a = policy();
    let mut b = policy();
    b.routes[0].matcher.host = Some("api.example.com".into());
    b.routes[0].matcher.methods = vec!["POST".into()];
    b.routes[0].body.as_mut().unwrap().content_type = "application/json".into();
    b.routes[0].body.as_mut().unwrap().max_depth = Some(DEFAULT_MAX_DEPTH);
    assert_eq!(
        policy_hash(&compile(&a, &fixtures()).unwrap()).unwrap(),
        policy_hash(&compile(&b, &fixtures()).unwrap()).unwrap()
    );
}

const NAMED: &str = r#"schema-version 1
cidr-list "edges" "192.0.2.0/24" "2001:db8::/32"
trust {
    ingress "one" {
        peer-cidrs list="edges"
        client-ip header="X-Real-IP"
    }
    ingress "two" {
        peer-cidrs list="edges"
        client-ip header="X-Real-IP"
    }
}
"#;

#[test]
fn named_and_inline_networks_have_identical_hashes() {
    use arkgate_config::{Format, formats};
    let policy = arkgate_config::kdl::from_str(NAMED).unwrap();
    let mut inline = policy.clone();
    let values = inline.cidr_lists.pop().unwrap().networks;
    for ingress in &mut inline.trust {
        ingress.peer_cidrs = PeerCidrs::Inline(values.clone());
    }
    let expected = policy_hash(&compile(&inline, &fixtures()).unwrap()).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &policy).unwrap();
        let parsed = formats::parse(format, &text).unwrap();
        assert_eq!(parsed, policy);
        assert_eq!(
            policy_hash(&compile(&parsed, &fixtures()).unwrap()).unwrap(),
            expected
        );
    }
}

#[test]
fn invalid_or_ambiguous_lists_fail() {
    use arkgate_config::kdl::from_str;
    let invalid = NAMED.replace("list=", "\"192.0.2.1\" list=");
    assert!(from_str(&invalid).is_err());
    for bad in [
        NAMED.replace("list=\"edges\"", "list=\"missing\""),
        NAMED.replace("192.0.2.0/24", "invalid"),
        format!("{NAMED}cidr-list \"edges\" \"192.0.2.1\"\n"),
    ] {
        assert!(!problems(&from_str(&bad).unwrap()).is_empty());
    }
}

fn crs() -> Crs {
    Crs {
        mode: Mode::Shadow,
        max_bytes: 4096,
        max_inspect_time: "20ms".into(),
        on_incomplete: BodyFailure::Block { status: 400 },
        inspect_responses: false,
        detection_level: 1,
        blocking_level: 1,
    }
}

#[test]
fn crs_report_is_compiled_into_the_policy() {
    let mut p = policy();
    p.crs = Some("crs-report.json".into());
    p.routes[0].body = None;
    p.routes[0].crs = Some(crs());
    let compiled = compile(&p, &fixtures()).unwrap();
    assert_eq!(compiled.crs.as_ref().unwrap().rules.len(), 1);
    let route = compiled.routes[0].crs.as_ref().unwrap();
    assert_eq!(route.mode, arkgate_engine::Mode::Shadow);
    assert_eq!((route.max_bytes, route.max_inspect_ms), (4096, 20));
    assert_eq!(route.on_incomplete, ir::BodyFailure::Block { status: 400 });
    // The program is part of the hash.
    let mut without = p.clone();
    without.crs = None;
    without.routes[0].crs = None;
    let plain = compile(&without, &fixtures()).unwrap();
    assert_ne!(
        policy_hash(&compiled).unwrap(),
        policy_hash(&plain).unwrap()
    );
    arkgate_engine::Engine::new(compiled).unwrap();
}

#[test]
fn crs_settings_are_validated() {
    let mut p = policy();
    p.routes[0].body = None;
    p.routes[0].crs = Some(crs());
    let id = p.routes[0].id.clone();
    let at = |part: &str| format!("routes[{id}].crs{part}");
    assert_problem(&p, &at(""), "no top level `crs` program");

    p.crs = Some("crs-report.json".into());
    // A body policy and the CRS setting can share a route.
    p.routes[0].body = Some(body());
    assert!(compile(&p, &fixtures()).is_ok());
    p.routes[0].body = None;
    p.routes[0].crs_off = true;
    assert_problem(&p, &format!("routes[{id}]"), "cannot both be set");
    p.routes[0].crs_off = false;

    p.routes[0].crs.as_mut().unwrap().max_bytes = 0;
    assert_problem(&p, &at(".max-bytes"), "must be positive");
    p.routes[0].crs.as_mut().unwrap().max_bytes = 1;
    p.routes[0].crs.as_mut().unwrap().max_inspect_time = "soon".into();
    assert!(
        problems(&p)
            .iter()
            .any(|line| line.starts_with(&at(".max-inspect-time")))
    );
    p.routes[0].crs = Some(crs());

    for (path, fragment) in [
        ("../crs-report.json", "must be relative and stay inside"),
        ("missing.json", "cannot read CRS report"),
        ("crs-broken.json", "not a report written by"),
        ("search.json", "not a report written by"),
    ] {
        p.crs = Some(path.into());
        assert_problem(&p, "crs", fragment);
    }
}

#[test]
fn crs_default_applies_to_routes_without_their_own_setting() {
    let mut p = policy();
    p.crs = Some("crs-report.json".into());
    p.crs_default = Some(crs());
    let mut own = p.routes[0].clone();
    own.id = "own".into();
    own.matcher.path = Some("/own".into());
    own.matcher.path_prefix = None;
    own.rules.clear();
    own.rate_limits.clear();
    own.crs = Some(Crs {
        mode: Mode::Enforce,
        max_bytes: 9,
        ..crs()
    });
    let mut off = own.clone();
    off.id = "off".into();
    off.matcher.path = Some("/off".into());
    off.crs = None;
    off.crs_off = true;
    p.routes.push(own);
    p.routes.push(off);
    let compiled = compile(&p, &fixtures()).unwrap();
    let setting = |at: usize| {
        compiled.routes[at]
            .crs
            .as_ref()
            .map(|c| (c.mode, c.max_bytes))
    };
    assert_eq!(setting(0), Some((arkgate_engine::Mode::Shadow, 4096)));
    assert_eq!(setting(1), Some((arkgate_engine::Mode::Enforce, 9)));
    assert_eq!(setting(2), None);

    p.crs = None;
    p.routes.truncate(1);
    assert_problem(&p, "crs-default", "no top level `crs` program");
    p.crs = Some("crs-report.json".into());
    p.crs_default.as_mut().unwrap().max_bytes = 0;
    assert_problem(&p, "crs-default.max-bytes", "must be positive");
}

fn header(name: &str, set: Option<&str>, remove: bool) -> HeaderEdit {
    HeaderEdit {
        name: name.into(),
        set: set.map(str::to_owned),
        remove,
    }
}

#[test]
fn rewrite_rejections_are_reported() {
    let value = |len: usize| "a".repeat(len);
    let cases: Vec<(Rewrite, &str)> = vec![
        (
            Rewrite {
                request_headers: vec![header("Host", Some("x"), false)],
                host: None,

                ..Rewrite::default()
            },
            "cannot be rewritten",
        ),
        (
            Rewrite {
                request_headers: vec![
                    header("X-A", Some("1"), false),
                    header("x-a", Some("2"), false),
                ],
                host: None,

                ..Rewrite::default()
            },
            "appears more than once",
        ),
        (
            Rewrite {
                request_headers: vec![header("X-A", Some("1"), true)],
                host: None,

                ..Rewrite::default()
            },
            "exactly one",
        ),
        (
            Rewrite {
                request_headers: vec![header("X-A", None, false)],
                host: None,

                ..Rewrite::default()
            },
            "exactly one",
        ),
        (
            Rewrite {
                request_headers: vec![header("X-A", Some(&value(1025)), false)],
                host: None,

                ..Rewrite::default()
            },
            "1024",
        ),
        (
            Rewrite {
                request_headers: vec![header("X-A", Some("a\nb"), false)],
                host: None,

                ..Rewrite::default()
            },
            "control",
        ),
        (
            Rewrite {
                request_headers: (0..17)
                    .map(|i| header(&format!("X-{i}"), Some("v"), false))
                    .collect(),
                host: None,

                ..Rewrite::default()
            },
            "at most 16",
        ),
        (
            Rewrite {
                request_headers: (0..9)
                    .map(|i| header(&format!("X-{i}"), Some(&value(1024)), false))
                    .collect(),
                host: None,

                ..Rewrite::default()
            },
            "8 KiB",
        ),
        (
            Rewrite {
                request_headers: Vec::new(),
                host: Some("bad host".into()),

                ..Rewrite::default()
            },
            "invalid host",
        ),
        (
            Rewrite {
                request_headers: vec![header("X-Forwarded-For", Some("1.2.3.4"), false)],
                host: None,

                ..Rewrite::default()
            },
            "cannot be rewritten",
        ),
        (
            Rewrite {
                request_headers: vec![header("X_Arkgate_Trace", None, true)],
                host: None,

                ..Rewrite::default()
            },
            "cannot be rewritten",
        ),
        (
            Rewrite {
                request_headers: vec![header("x_arkgate-client_ip", Some("1.2.3.4"), false)],
                host: None,

                ..Rewrite::default()
            },
            "cannot be rewritten",
        ),
        (
            Rewrite {
                request_headers: vec![header("Content_Length", Some("0"), false)],
                host: None,

                ..Rewrite::default()
            },
            "cannot be rewritten",
        ),
        (
            Rewrite {
                request_headers: vec![header("X_Forwarded_For", None, true)],
                host: None,

                ..Rewrite::default()
            },
            "cannot be rewritten",
        ),
        (
            Rewrite {
                request_headers: vec![header("x-arkgate-trace", Some("a00000000000002b"), false)],
                host: None,

                ..Rewrite::default()
            },
            "cannot be rewritten",
        ),
    ];
    for (rewrite, fragment) in cases {
        let mut p = policy();
        p.routes[0].rewrite = Some(rewrite);
        assert_problem(&p, "routes[search].rewrite", fragment);
    }
}

#[test]
fn cors_round_trips_and_rejects_ambiguous_configuration() {
    use arkgate_config::{
        Format,
        formats::{parse, serialize},
    };
    let text = r#"schema-version 1
route "web" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    cors credentials=#true max-age=600 {
        origins "https://app.example" "http://[::1]:8080"
        methods "GET" "POST"
        headers "Authorization"
        expose "X-Id"
    }
}
"#;
    let p = parse(Format::Kdl, text).unwrap();
    let hash = |policy: &Policy| policy_hash(&compile(policy, &fixtures()).unwrap()).unwrap();
    for f in [Format::Kdl, Format::Toml, Format::Json] {
        let other = parse(f, &serialize(f, &p).unwrap()).unwrap();
        assert_eq!(other, p);
        assert_eq!(hash(&p), hash(&other));
    }
    for origin in [
        "*",
        "null",
        "file://app",
        "https://A",
        "https://a:443",
        "https://a:01",
        "http://user@a",
        "http://a/path",
        "https://a?x",
        "http://a#x",
        "https://*.example",
        "https://a:65536",
        "http://[bad]",
    ] {
        let mut bad = p.clone();
        bad.routes[0].cors.as_mut().unwrap().origins = vec![origin.into()];
        assert!(!problems(&bad).is_empty(), "{origin}");
    }
    let mut bad = p.clone();
    bad.routes[0].matcher.methods = vec!["GET".into()];
    assert_problem(&bad, "", "OPTIONS");
    for change in ["max-age=86401", "headers", "expose", "methods", "origins"] {
        let mut bad = p.clone();
        let c = bad.routes[0].cors.as_mut().unwrap();
        match change {
            "headers" => c.headers = vec!["bad name".into()],
            "expose" => c.expose = vec!["x".repeat(256)],
            "methods" => c.methods.clear(),
            "origins" => c.origins = vec!["https://app.example".into(); 33],
            _ => c.max_age = 86401,
        }
        assert!(!problems(&bad).is_empty());
    }
}

#[test]
fn path_rewrite_rejections_are_reported() {
    let long = format!("/{}", "a".repeat(1024));
    for prefix in [
        "api".to_string(),
        "/a/../b".to_string(),
        "/a\nb".to_string(),
        "/api/".to_string(),
        "/".to_string(),
        long,
    ] {
        let mut p = policy();
        p.routes[0].rewrite = Some(Rewrite {
            strip_prefix: Some(prefix.clone()),
            prepend_prefix: None,
            ..Rewrite::default()
        });
        assert_problem(&p, "routes[search].rewrite", "path prefix");
    }
    let mut p = policy();
    p.routes[0].rewrite = Some(Rewrite {
        strip_prefix: Some("/api".into()),
        prepend_prefix: Some("/v2".into()),
        ..Rewrite::default()
    });
    assert!(problems(&p).is_empty(), "{:?}", problems(&p));
}

fn transform(operations: Vec<TransformOp>, max_bytes: Option<u64>) -> TransformResponse {
    TransformResponse {
        max_bytes,
        json: TransformJson { operations },
    }
}

fn remove(pointer: &str) -> TransformOp {
    TransformOp::Remove {
        pointer: pointer.into(),
    }
}

fn rename(pointer: &str, to: &str) -> TransformOp {
    TransformOp::Rename {
        pointer: pointer.into(),
        to: to.into(),
    }
}

fn keep(pointers: &[&str]) -> TransformOp {
    TransformOp::Keep {
        pointers: pointers.iter().map(|p| (*p).into()).collect(),
    }
}

fn cache(ttl: u64, kinds: &[&str], vary: &[&str]) -> CacheResponse {
    CacheResponse {
        ttl,
        max_bytes: None,
        content_types: kinds.iter().map(|k| (*k).into()).collect(),
        vary: vary.iter().map(|v| (*v).into()).collect(),
    }
}

#[test]
fn cache_settings_are_checked_and_made_lower_case() {
    let json = ["application/json"];
    let nine: Vec<String> = (0..9).map(|n| format!("x-h{n}")).collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    let big = CacheResponse {
        max_bytes: Some((1 << 20) + 1),
        ..cache(60, &json, &[])
    };
    for (value, fragment) in [
        (cache(0, &json, &[]), "between 1 and 3600"),
        (cache(3601, &json, &[]), "between 1 and 3600"),
        (big, "between 1 and 1048576"),
        (cache(60, &[], &[]), "1 to 8 media types"),
        (cache(60, &["json"], &[]), "media type"),
        (
            cache(60, &["application/json; charset=utf-8"], &[]),
            "media type",
        ),
        (cache(60, &["*/*"], &[]), "media type"),
        (cache(60, &json, &nine), "at most 8"),
        (cache(60, &json, &["bad name"]), "name of a header"),
        (cache(60, &json, &["Cookie"]), "never cached"),
        (cache(60, &json, &["authorization"]), "never cached"),
    ] {
        let mut p = policy();
        p.routes[0].cache_response = Some(value);
        assert_problem(&p, "routes[search].cache-response", fragment);
    }
    let mut p = policy();
    p.routes[0].cache_response = Some(cache(
        60,
        &["Text/Plain", "application/json"],
        &["X-Tenant", "Accept-Language", "x-tenant"],
    ));
    let compiled = compile(&p, &fixtures()).unwrap();
    assert_eq!(
        compiled.routes[0].cache,
        Some(ir::CacheRoute {
            ttl: 60,
            max_bytes: 262144,
            content_types: vec!["application/json".into(), "text/plain".into()],
            vary: vec!["accept-language".into(), "x-tenant".into()],
        })
    );
    assert_eq!(
        compile(&policy(), &fixtures()).unwrap().routes[0].cache,
        None
    );
}

#[test]
fn transform_rejections_are_reported() {
    let long_pointer = format!("/{}", "a".repeat(512));
    let cases = vec![
        (transform(vec![], None), "at least one"),
        (
            transform((0..17).map(|i| remove(&format!("/x{i}"))).collect(), None),
            "at most 16",
        ),
        (transform(vec![remove("data")], None), "starts with"),
        (transform(vec![remove("")], None), "starts with"),
        (transform(vec![remove(&long_pointer)], None), "512"),
        (transform(vec![remove("/a~2")], None), "~"),
        (transform(vec![remove("/a/*b")], None), "whole segment"),
        (transform(vec![rename("/a", "")], None), "rename target"),
        (
            transform(vec![rename("/a", &"x".repeat(129))], None),
            "rename target",
        ),
        (transform(vec![keep(&[])], None), "keep"),
        (transform(vec![remove("/a")], Some(0)), "between 1"),
        (
            transform(vec![remove("/a")], Some((1 << 20) + 1)),
            "between 1",
        ),
    ];
    for (value, fragment) in cases {
        let mut p = policy();
        p.routes[0].transform_response = Some(value);
        assert_problem(&p, "routes[search].transform-response", fragment);
    }
    let mut p = policy();
    p.routes[0].transform_response = Some(transform(
        vec![
            remove("/data/items/*/internal"),
            rename("/data/user", "name"),
            keep(&["/data/items/*/id"]),
        ],
        Some(262144),
    ));
    assert!(problems(&p).is_empty(), "{:?}", problems(&p));
}

fn aggregate() -> AggregateResponse {
    AggregateResponse {
        timeout: "2s".into(),
        backend_timeout: Some("1500ms".into()),
        max_bytes: Some(262144),
        max_total_bytes: None,
        on_failure: AggregateFailure::All,
        backends: vec![
            AggregateBackend {
                upstream: "krakend".into(),
                path: "/api/users".into(),
                key: "users".into(),
                forward_headers: Vec::new(),
            },
            AggregateBackend {
                upstream: "orders".into(),
                path: "/api/orders?owner=me".into(),
                key: "orders".into(),
                forward_headers: vec!["Authorization".into()],
            },
        ],
    }
}

fn with_aggregate(change: impl FnOnce(&mut AggregateResponse)) -> Policy {
    let mut p = policy();
    let mut block = aggregate();
    change(&mut block);
    p.routes[0].aggregate_response = Some(block);
    p
}

const AT: &str = "routes[search].aggregate-response";

macro_rules! refuses {
    ($change:expr, $fragment:expr) => {
        assert_problem(&with_aggregate($change), AT, $fragment)
    };
}

#[test]
fn an_aggregate_compiles_to_its_limits() {
    let compiled = compile(&with_aggregate(|_| {}), &fixtures()).unwrap();
    let a = compiled.routes[0].aggregate.as_ref().unwrap();
    assert_eq!(
        (
            a.timeout_ms,
            a.backend_timeout_ms,
            a.max_bytes,
            a.max_total_bytes
        ),
        (2000, 1500, 262144, 262144)
    );
    assert_eq!(a.on_failure, ir::AggregateFailure::All);
    assert_eq!(a.backends[1].forward_headers, ["authorization"]);
    let compiled = compile(
        &with_aggregate(|a| {
            a.on_failure = AggregateFailure::Partial;
            a.backend_timeout = None;
        }),
        &fixtures(),
    )
    .unwrap();
    let a = compiled.routes[0].aggregate.as_ref().unwrap();
    // The backend timeout defaults to the whole one.
    assert_eq!(
        (a.backend_timeout_ms, a.on_failure),
        (a.timeout_ms, ir::AggregateFailure::Partial)
    );
}

#[test]
fn a_bad_aggregate_is_refused() {
    refuses!(|a| a.backends.truncate(1), "2 to 8 backends");
    refuses!(
        |a| a.backends = vec![a.backends[0].clone(); 9],
        "2 to 8 backends"
    );
    refuses!(|a| a.backends[1].key = "users".into(), "duplicate key");
    refuses!(|a| a.backends[1].key = "_ArkGate".into(), "reserved");
    refuses!(|a| a.backends[1].key = "a".repeat(129), "1 to 128 bytes");
    refuses!(|a| a.backends[1].key = "a\u{7}".into(), "control");
    refuses!(
        |a| a.backends[1].path = "api".into(),
        "must start with one `/`"
    );
    refuses!(
        |a| a.backends[1].path = "//api".into(),
        "must start with one `/`"
    );
    refuses!(|a| a.backends[1].path = "/a#b".into(), "`#`");
    refuses!(|a| a.backends[1].path = "/a b".into(), "printable ASCII");
    refuses!(
        |a| a.backends[1].path = "/a\u{e9}".into(),
        "printable ASCII"
    );
    refuses!(
        |a| a.backends[1].path = "/a\u{7f}".into(),
        "printable ASCII"
    );
    refuses!(
        |a| a.backends[1].path = format!("/{}", "a".repeat(8192)),
        "8192"
    );
    refuses!(
        |a| a.backends[1].upstream = " ".into(),
        "upstream must not be empty"
    );
    refuses!(|a| a.timeout = "soon".into(), "invalid duration");
    refuses!(|a| a.timeout = "5ms".into(), "10ms and 30s");
    refuses!(|a| a.timeout = "31s".into(), "10ms and 30s");
    refuses!(
        |a| a.backend_timeout = Some("3s".into()),
        "longer than `timeout`"
    );
    refuses!(|a| a.max_bytes = Some(0), "1 and 1048576");
    refuses!(|a| a.max_total_bytes = Some(1048577), "1 and 1048576");
    // What changes the framing, the encoding or the connection of a
    // sub-request, also in the spelling that some upstreams read as the
    // same name.
    for header in [
        "connection",
        "host",
        "te",
        "Content-Length",
        "content_length",
        "Transfer-Encoding",
        "transfer_encoding",
        "Upgrade",
        "Expect",
        "Trailer",
        "Keep-Alive",
        "keep_alive",
        "Proxy-Authorization",
        "proxy_authorization",
        "Proxy-Connection",
        "proxy-anything",
        "proxy_anything",
    ] {
        refuses!(
            |a| a.backends[1].forward_headers = vec![header.into()],
            "cannot be forwarded"
        );
    }
    // What every sub-request has already, from the proxy.
    for header in [
        "forwarded",
        "x-arkgate-trace",
        "x_arkgate_trace",
        "Accept",
        "Accept-Encoding",
        "accept_encoding",
        "Accept-Language",
        "accept_language",
        "User-Agent",
        "user_agent",
    ] {
        refuses!(
            |a| a.backends[1].forward_headers = vec![header.into()],
            "written by the proxy"
        );
    }
    // A name that only starts like one of them is a header like any other.
    let p = with_aggregate(|a| {
        a.backends[1].forward_headers = vec!["Accept-Version".into(), "X-Proxy-Id".into()]
    });
    assert!(problems(&p).is_empty(), "{:?}", problems(&p));
    refuses!(
        |a| a.backends[1].forward_headers = vec!["bad name".into()],
        "invalid header name"
    );
    refuses!(
        |a| a.backends[1].forward_headers = vec!["x".into(), "X".into()],
        "more than once"
    );
    refuses!(
        |a| a.backends[1].forward_headers = (0..9).map(|n| format!("x-h{n}")).collect(),
        "at most 8"
    );

    let mut p = with_aggregate(|_| {});
    p.routes[0].upstream = "other".into();
    assert_problem(&p, AT, "first backend");
    let mut p = with_aggregate(|_| {});
    p.routes[0].cache_response = Some(CacheResponse {
        ttl: 60,
        max_bytes: None,
        content_types: vec!["application/json".into()],
        vary: Vec::new(),
    });
    assert_problem(&p, AT, "cache-response");
    let mut p = with_aggregate(|_| {});
    p.routes[0].rewrite = Some(Rewrite::default());
    assert_problem(&p, AT, "rewrite");
}

#[test]
fn a_policy_without_aggregation_keeps_its_hash() {
    let compiled = compile(&policy(), &fixtures()).unwrap();
    // The field is left out when it is absent, so the canonical form and
    // the hash of a policy without the block do not change.
    let route = serde_json::to_value(&compiled.routes[0]).unwrap();
    assert!(route.get("aggregate").is_none());
    let with_block = compile(&with_aggregate(|_| {}), &fixtures()).unwrap();
    assert_ne!(
        policy_hash(&compiled).unwrap(),
        policy_hash(&with_block).unwrap()
    );
}

#[test]
fn an_aggregate_is_not_combined_with_a_skipped_response_step() {
    let mut p = with_aggregate(|_| {});
    p.routes[0].transform_response = Some(transform(vec![remove("/a")], None));
    assert_problem(&p, AT, "transform-response");
    let mut p = with_aggregate(|_| {});
    p.routes[0].crs = Some(Crs {
        inspect_responses: true,
        ..crs()
    });
    assert_problem(&p, AT, "inspection of responses");
}

#[test]
fn hash_of_a_policy_at_the_first_level_is_unchanged() {
    // The hash of this policy on main at 26c5cb8, before a rule and a route
    // carried a paranoia level.
    const BEFORE: &str = "e85497cdffa5d5cfc2ab396421882c5dd3452ccb1b2d8219b883fec891a0883c";
    let mut p = policy();
    p.crs = Some("crs-report.json".into());
    p.crs_default = Some(crs());
    let mut own = p.routes[0].clone();
    own.id = "own".into();
    own.matcher.path = Some("/own".into());
    own.matcher.path_prefix = None;
    own.rules.clear();
    own.rate_limits.clear();
    own.crs = Some(Crs {
        mode: Mode::Enforce,
        ..crs()
    });
    p.routes.push(own);
    let compiled = compile(&p, &fixtures()).unwrap();
    assert_eq!(policy_hash(&compiled).unwrap(), BEFORE);
}

#[test]
fn crs_levels_are_checked_and_a_route_overrides_the_default() {
    let mut p = policy();
    p.crs = Some("crs-report-level-2.json".into());
    p.crs_default = Some(Crs {
        detection_level: 2,
        ..crs()
    });
    let mut own = p.routes[0].clone();
    own.id = "own".into();
    own.matcher.path = Some("/own".into());
    own.matcher.path_prefix = None;
    own.rules.clear();
    own.rate_limits.clear();
    own.crs = Some(Crs {
        detection_level: 2,
        blocking_level: 2,
        ..crs()
    });
    let mut first = own.clone();
    first.id = "first".into();
    first.matcher.path = Some("/first".into());
    first.crs = Some(crs());
    p.routes.push(own);
    p.routes.push(first);
    let compiled = compile(&p, &fixtures()).unwrap();
    let levels = |at: usize| {
        let crs = compiled.routes[at].crs.as_ref().unwrap();
        (crs.detection_level, crs.blocking_level)
    };
    assert_eq!((levels(0), levels(1), levels(2)), ((2, 1), (2, 2), (1, 1)));
    let rules = &compiled.crs.as_ref().unwrap().rules;
    assert_eq!((rules[0].level, rules[1].level), (1, 2));
    // Only a level above 1 is written into the compiled form.
    let json = serde_json::to_value(&compiled).unwrap();
    assert_eq!(json["routes"][0]["crs"]["detection_level"], 2);
    assert!(json["routes"][0]["crs"].get("blocking_level").is_none());
    assert!(json["routes"][2]["crs"].get("detection_level").is_none());
    arkgate_engine::Engine::new(compiled).unwrap();

    let set = |p: &mut Policy, detection: u8, blocking: u8| {
        let crs = p.routes[1].crs.as_mut().unwrap();
        (crs.detection_level, crs.blocking_level) = (detection, blocking);
    };
    for (detection, blocking, part, fragment) in [
        (0, 1, "detection-level", "must be from 1 to 4"),
        (5, 1, "detection-level", "must be from 1 to 4"),
        (255, 1, "detection-level", "must be from 1 to 4"),
        (2, 0, "blocking-level", "must be from 1 to 4"),
        (4, 5, "blocking-level", "must be from 1 to 4"),
        (1, 2, "blocking-level", "may not exceed the detection level"),
        // The report holds no rule above level 2.
        (3, 1, "detection-level", "imported at paranoia level 2"),
        (4, 4, "detection-level", "imported at paranoia level 2"),
    ] {
        set(&mut p, detection, blocking);
        assert_problem(&p, &format!("routes[own].crs.{part}"), fragment);
    }
    set(&mut p, 2, 2);
    p.crs_default.as_mut().unwrap().detection_level = 3;
    assert_problem(
        &p,
        "crs-default.detection-level",
        "imported at paranoia level 2",
    );
    // A report without a level is a report at level 1.
    p.crs_default.as_mut().unwrap().detection_level = 1;
    p.crs = Some("crs-report.json".into());
    assert_problem(
        &p,
        "routes[own].crs.detection-level",
        "imported at paranoia level 1",
    );
    // A level that the importer cannot have written.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("crs-levels");
    std::fs::create_dir_all(&dir).unwrap();
    let report = std::fs::read_to_string(fixtures().join("crs-report-level-2.json")).unwrap();
    for bad in ["0", "5", "\"2\"", "-1", "2.5"] {
        let text = report.replace("\"paranoia_level\":2", &format!("\"paranoia_level\":{bad}"));
        std::fs::write(dir.join("crs-report.json"), text).unwrap();
        let Err(PolicyError::Invalid(found)) = compile(&p, &dir) else {
            panic!("level {bad} was accepted");
        };
        let refused = |d: &arkgate_policy::Diagnostic| {
            d.location == "crs" && d.message.contains("not a report written by")
        };
        assert!(found.iter().any(refused), "{bad}: {found:?}");
    }
}

fn ws() -> WsMessage {
    WsMessage {
        mode: Mode::Shadow,
        max_frame_bytes: None,
        max_message_bytes: None,
        max_fragments: None,
        deadline: None,
        rate: None,
        on_uninspectable: WsUninspectable::Block,
    }
}

fn with_ws(change: impl FnOnce(&mut WsMessage)) -> Policy {
    let mut p = policy();
    let mut block = ws();
    change(&mut block);
    p.routes[0].ws_message = Some(block);
    p
}

#[test]
fn a_ws_message_block_compiles_to_its_limits() {
    let compiled = compile(&with_ws(|_| {}), &fixtures()).unwrap();
    let ws = compiled.routes[0].ws.as_ref().unwrap();
    assert_eq!(
        (
            ws.mode,
            ws.max_frame_bytes,
            ws.max_message_bytes,
            ws.max_fragments,
            ws.deadline_ms,
            ws.rate,
            ws.on_uninspectable
        ),
        (
            arkgate_engine::decision::Mode::Shadow,
            65536,
            256 << 10,
            128,
            10_000,
            100,
            ir::WsUninspectable::Block
        )
    );
    let compiled = compile(
        &with_ws(|w| {
            w.mode = Mode::Enforce;
            w.max_frame_bytes = Some(1024);
            w.max_message_bytes = Some(4096);
            w.max_fragments = Some(8);
            w.deadline = Some("500ms".into());
            w.rate = Some(10);
            w.on_uninspectable = WsUninspectable::Pass;
        }),
        &fixtures(),
    )
    .unwrap();
    let ws = compiled.routes[0].ws.as_ref().unwrap();
    assert_eq!(
        (
            ws.max_frame_bytes,
            ws.max_message_bytes,
            ws.max_fragments,
            ws.deadline_ms,
            ws.rate
        ),
        (1024, 4096, 8, 500, 10)
    );
    assert_eq!(ws.on_uninspectable, ir::WsUninspectable::Pass);
}

#[test]
fn a_bad_ws_message_block_is_refused() {
    macro_rules! refuses_ws {
        ($change:expr, $fragment:expr) => {
            assert_problem(&with_ws($change), "routes[search].ws-message", $fragment)
        };
    }
    refuses_ws!(
        |w: &mut WsMessage| w.max_frame_bytes = Some(0),
        "1 and 65536"
    );
    refuses_ws!(
        |w: &mut WsMessage| w.max_frame_bytes = Some(65537),
        "1 and 65536"
    );
    refuses_ws!(
        |w: &mut WsMessage| w.max_message_bytes = Some(0),
        "1 and 1048576"
    );
    refuses_ws!(
        |w: &mut WsMessage| w.max_message_bytes = Some((1 << 20) + 1),
        "1 and 1048576"
    );
    refuses_ws!(|w: &mut WsMessage| w.max_fragments = Some(0), "1 and 128");
    refuses_ws!(|w: &mut WsMessage| w.max_fragments = Some(129), "1 and 128");
    refuses_ws!(|w: &mut WsMessage| w.rate = Some(0), "1 and 100");
    refuses_ws!(|w: &mut WsMessage| w.rate = Some(101), "1 and 100");
    refuses_ws!(
        |w: &mut WsMessage| w.deadline = Some("1ms".into()),
        "10ms and 10s"
    );
    refuses_ws!(
        |w: &mut WsMessage| w.deadline = Some("11s".into()),
        "10ms and 10s"
    );
    refuses_ws!(
        |w: &mut WsMessage| w.deadline = Some("soon".into()),
        "invalid duration"
    );
    refuses_ws!(
        |w: &mut WsMessage| {
            w.max_frame_bytes = Some(4096);
            w.max_message_bytes = Some(1024);
        },
        "at most a message"
    );
}
