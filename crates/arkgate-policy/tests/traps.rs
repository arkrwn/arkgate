//! The `traps` block, and the `answers` block,
//! What a policy gets from each, and what the compiler refuses.

use std::path::Path;

use arkgate_config::model::Policy;
use arkgate_config::{Format, formats};
use arkgate_engine::CompiledPolicy;
use arkgate_engine::decision::{Action, Mode};
use arkgate_engine::ir::{LureKind, Predicate};
use arkgate_policy::PolicyError;
use arkgate_policy::compile::compile;
use arkgate_policy::hash::policy_hash;

const CANARY: &str = "decoy-key-7Qz4Xn1TrapW9c2Lk";

fn policy(text: &str) -> Policy {
    formats::parse(Format::Kdl, text).unwrap_or_else(|error| panic!("{error:?}\n{text}"))
}

fn compiled(text: &str) -> CompiledPolicy {
    compile(&policy(text), Path::new(".")).unwrap_or_else(|error| panic!("{error:?}\n{text}"))
}

/// The messages of a policy that does not compile.
fn refused(text: &str) -> String {
    match compile(&policy(text), Path::new(".")) {
        Err(PolicyError::Invalid(list)) => list
            .iter()
            .map(|one| format!("{}: {}", one.location, one.message))
            .collect::<Vec<_>>()
            .join("\n"),
        other => panic!("expected a refusal, got {other:?}\n{text}"),
    }
}

/// A policy with one block.
fn with(block: &str) -> String {
    format!("schema-version 1\n{block}\n")
}

fn traps(lines: &str) -> String {
    with(&format!("traps {{\n{lines}\n}}"))
}

fn answers(lines: &str) -> String {
    with(&format!("answers {{\n{lines}\n}}"))
}

const WHOLE: &str = r#"schema-version 1
rule "own" {
    when {
        path prefix="/partners"
    }
    action "block" status=403 reason="OWN"
}
packs {
    use "probes"
}
traps mode="shadow" status=410 {
    path "/backup.zip"
    path "/db.sql"
    prefix "/internal-debug/"
    parameter "debug" "is_admin"
    header "X-Debug-Token"
    cookie "admin_session" "sso.debug"
    credential "decoy-key-7Qz4Xn1TrapW9c2Lk"
    decoy "/.env.production" body="API_KEY=decoy-key-7Qz4Xn1TrapW9c2Lk\n"
    decoy "/keys.json" status=203 content-type="application/json; charset=utf-8" body="{}"
    lure "header" name="X-Debug-Endpoint" path="/debug/session/"
    lure "html" path="/staff/export/" text="todo: remove"
    lure "html" path="/staff/import/"
    lure "robots" path="/staff-archive/"
}
answers {
    status 404
    keep 429 401
    body "{\"error\":\"not found\"}" content-type="application/json"
    header "Cache-Control" "no-store"
    header "X-Frame-Options" "DENY"
    delay "40ms" jitter="60ms"
}
"#;

#[test]
fn the_block_becomes_rules_that_run_before_every_other_rule() {
    let policy = compiled(WHOLE);
    let ids: Vec<&str> = policy.rules.iter().map(|rule| rule.id.as_str()).collect();
    let first = [
        "trap.credential",
        "trap.lure",
        "trap.decoy-1",
        "trap.decoy-2",
        "trap.path",
        "trap.parameter",
        "trap.header",
        "trap.cookie",
        "own",
    ];
    assert_eq!(ids[..first.len()], first);
    assert!(
        ids[first.len()..]
            .iter()
            .all(|id| id.starts_with("probes."))
    );
    let reasons: Vec<&str> = policy.rules[..8]
        .iter()
        .map(|rule| rule.reason.as_str())
        .collect();
    assert_eq!(
        reasons,
        [
            "TRAP_CREDENTIAL",
            "TRAP_LURE",
            "TRAP_DECOY",
            "TRAP_DECOY",
            "TRAP_PATH",
            "TRAP_PARAMETER",
            "TRAP_HEADER",
            "TRAP_COOKIE"
        ]
    );
    for rule in &policy.rules[..8] {
        assert_eq!(rule.mode, Mode::Shadow, "{}", rule.id);
    }
    // The status of the block is the status of every trap that refuses,
    // and a decoy has the status and the media type of its own.
    assert_eq!(policy.rules[0].action, Action::Block { status: 410 });
    assert_eq!(policy.rules[4].action, Action::Block { status: 410 });
    assert_eq!(
        policy.rules[2].action,
        Action::Respond {
            status: 200,
            body: format!("API_KEY={CANARY}\n"),
            content_type: Some("text/plain".into()),
        }
    );
    assert_eq!(
        policy.rules[3].action,
        Action::Respond {
            status: 203,
            body: "{}".into(),
            content_type: Some("application/json; charset=utf-8".into()),
        }
    );
    let text = serde_json::to_string(&policy.rules[0].when).unwrap();
    assert!(text.contains(CANARY), "{text}");
    let found = |rule: usize, what: &str| {
        let text = serde_json::to_string(&policy.rules[rule].when).unwrap();
        assert!(text.contains(what), "{what} in {text}");
    };
    // The name of a header is compared in lowercase, and a dot in the
    // name of a cookie is a dot.
    found(6, "x-debug-token");
    found(7, r"sso\\.debug");
    found(7, "admin_session");
}

#[test]
fn the_lures_and_the_face_reach_the_proxy_as_they_were_written() {
    let policy = compiled(WHOLE);
    let lures: Vec<_> = policy
        .lures
        .iter()
        .map(|lure| {
            (
                lure.kind,
                lure.path.as_str(),
                lure.name.as_deref(),
                lure.text.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        lures,
        [
            (
                LureKind::Header,
                "/debug/session/",
                Some("x-debug-endpoint"),
                None
            ),
            (LureKind::Html, "/staff/export/", None, Some("todo: remove")),
            (
                LureKind::Html,
                "/staff/import/",
                None,
                Some("internal diagnostics:")
            ),
            (LureKind::Robots, "/staff-archive/", None, None),
        ]
    );
    let face = policy.answers.as_ref().unwrap();
    assert_eq!(face.status, Some(404));
    assert_eq!(face.keep, [401, 429]);
    assert_eq!(face.body.as_deref(), Some("{\"error\":\"not found\"}"));
    assert_eq!(face.content_type.as_deref(), Some("application/json"));
    assert_eq!(
        face.headers,
        [
            ("cache-control".to_string(), "no-store".to_string()),
            ("x-frame-options".to_string(), "DENY".to_string())
        ]
    );
    assert_eq!((face.delay_ms, face.jitter_ms), (40, 60));
}

#[test]
fn a_policy_without_the_blocks_compiles_as_it_always_did() {
    let plain = compiled("schema-version 1\n");
    assert!(plain.lures.is_empty() && plain.answers.is_none());
    let text = serde_json::to_string(&plain).unwrap();
    assert!(
        !text.contains("lures") && !text.contains("answers"),
        "{text}"
    );
    // Each block changes the hash, so a proxy takes it as a new policy.
    let hashes = [
        policy_hash(&plain).unwrap(),
        policy_hash(&compiled(&traps("path \"/backup.zip\""))).unwrap(),
        policy_hash(&compiled(&traps(
            "path \"/backup.zip\"\nlure \"robots\" path=\"/old/\"",
        )))
        .unwrap(),
        policy_hash(&compiled(&answers("status 404"))).unwrap(),
        policy_hash(&compiled(&answers("status 403"))).unwrap(),
    ];
    let different: std::collections::HashSet<_> = hashes.iter().collect();
    assert_eq!(different.len(), hashes.len());
}

#[test]
fn the_blocks_are_the_same_in_every_format() {
    let model = policy(WHOLE);
    let hash = policy_hash(&compiled(WHOLE)).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &model).unwrap();
        let back =
            formats::parse(format, &text).unwrap_or_else(|error| panic!("{error:?}\n{text}"));
        assert_eq!(back, model, "{format:?}\n{text}");
        let again = compile(&back, Path::new(".")).unwrap();
        assert_eq!(policy_hash(&again).unwrap(), hash, "{format:?}");
    }
}

#[test]
fn an_exception_and_a_test_name_a_trap_like_any_rule() {
    let text = format!(
        "{}{}",
        traps("path \"/backup.zip\"\ncredential \"decoy-key-7Qz4Xn1TrapW9c2Lk\""),
        r#"exception "backup-job" expires="2099-01-01" owner="platform" {
    rule "trap.path"
    when {
        ip "203.0.113.0/28"
    }
}
test "the job passes" {
    request method="GET" path="/backup.zip" ip="203.0.113.5"
    expect "allow"
}
test "everybody else does not" {
    request method="GET" path="/BACKUP.zip/" ip="192.0.2.7"
    expect "block" reason="TRAP_PATH"
}
test "the canary in a query" {
    request method="GET" path="/items?key=decoy-key-7Qz4Xn1TrapW9c2Lk" ip="192.0.2.7"
    expect "block" reason="TRAP_CREDENTIAL"
}
test "the canary in Basic credentials" {
    request method="GET" path="/items" ip="192.0.2.7" {
        header "authorization" "Basic ZGVjb3kta2V5LTdRejRYbjFUcmFwVzljMkxrOng="
    }
    expect "block" reason="TRAP_CREDENTIAL"
}
test "the canary less one character" {
    request method="GET" path="/items?key=decoy-key-7Qz4Xn1TrapW9c2L" ip="192.0.2.7"
    expect "allow"
}
"#
    );
    let model = policy(&text);
    let policy = compiled(&text);
    arkgate_policy::selftest::run(&policy, &model.tests, 1_800_000_000)
        .unwrap_or_else(|error| panic!("{error:?}"));
    assert!(matches!(
        &policy.rules[0].when,
        arkgate_engine::ir::Condition::Test(Predicate::Canary { values }) if values == &[CANARY.to_string()]
    ));
}

#[test]
fn a_trap_that_would_catch_real_clients_is_refused() {
    let route = "route \"shop\" {\n    match path=\"/Cart\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\nroute \"api\" {\n    match path-prefix=\"/api/v1\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n";
    let on = |lines: &str| refused(&format!("{}{route}", traps(lines)));
    // The place of a route, as the engine reads a place.
    assert!(on("path \"/cart/\"").contains("takes requests of the route `shop`"));
    assert!(on("decoy \"/cart\" body=\"x\"").contains("takes requests of the route `shop`"));
    // A prefix that holds the place or the prefix of a route.
    assert!(on("prefix \"/api/\"").contains("takes requests of the route `api`"));
    assert!(on("prefix \"/ca\"").contains("takes requests of the route `shop`"));
    assert!(on("lure \"robots\" path=\"/api/\"").contains("takes requests of the route `api`"));
    // What only lies beside them is a trap like any other.
    compiled(&format!(
        "{}{route}",
        traps("path \"/cart.bak\"\nprefix \"/api/v0/\"\nlure \"robots\" path=\"/api-old/\"")
    ));

    for header in [
        "Cookie",
        "user-agent",
        "Sec-Fetch-Mode",
        "authorization",
        "x-arkgate-trace",
    ] {
        let message = refused(&traps(&format!("header \"{header}\"")));
        assert!(
            message.contains("would catch everybody"),
            "{header}: {message}"
        );
    }
    let cases = [
        ("path \"/\"", "cannot be a trap"),
        ("path \"backup.zip\"", "a path starts with `/`"),
        ("path \"/a b\"", "printable ASCII"),
        ("path \"/a%2Fb\"", "written without"),
        ("path \"/a?b=1\"", "written without"),
        ("path \"/a//b\"", "no empty segment"),
        ("path \"/a/../b\"", "no empty segment"),
        ("path \"/a\" \"/A\"", "`/A` is named more than once"),
        (
            "path \"/a\"\ndecoy \"/a\" body=\"x\"",
            "`/a` is named more than once",
        ),
        ("parameter \"de bug\"", "the name of a parameter"),
        ("parameter \"debug\" \"debug\"", "named more than once"),
        ("header \"X Debug\"", "no name of a header"),
        ("header \"X-Debug\" \"x-debug\"", "named more than once"),
        ("cookie \"a=b\"", "the name of a cookie"),
        ("cookie \"sid\" \"sid\"", "named more than once"),
        ("credential \"short\"", "a canary is 16 to 128 characters"),
        (
            "credential \"aaaaaaaaaaaaaaaaaaaaaaaa\"",
            "a canary is 16 to 128 characters",
        ),
        (
            "credential \"decoy key 7Qz4Xn1TrapW9c2Lk\"",
            "a canary is 16 to 128 characters",
        ),
        (
            "credential \"decoy-key-7Qz4Xn1TrapW9c2Lk\" \"decoy-key-7Qz4Xn1TrapW9c2Lk\"",
            "the canary is named more than once",
        ),
        ("decoy \"/x\" body=\"\"", "a body is 1 to 4096 bytes"),
        ("decoy \"/x\" status=101 body=\"x\"", "status"),
        (
            "decoy \"/x\" content-type=\"text\" body=\"x\"",
            "is no media type",
        ),
        (
            "decoy \"/x\" content-type=\"text/plain\\r\\nx: y\" body=\"x\"",
            "is no media type",
        ),
        ("lure \"header\" path=\"/debug/s/\"", "needs a `name`"),
        (
            "lure \"header\" name=\"Content-Length\" path=\"/debug/s/\"",
            "the proxy writes itself",
        ),
        (
            "lure \"header\" name=\"X-A\" path=\"/a/b/\"\nlure \"header\" name=\"x-a\" path=\"/c/d/\"",
            "the header of another lure",
        ),
        (
            "lure \"header\" name=\"X-A\" text=\"x\" path=\"/a/b/\"",
            "`text` is for a lure in a page",
        ),
        (
            "lure \"html\" name=\"X-A\" path=\"/a/b/\"",
            "`name` is for a lure in a header",
        ),
        (
            "lure \"html\" path=\"/a/b/\" text=\"a --> <script>\"",
            "the words of a lure",
        ),
        (
            "lure \"html\" path=\"/a/b/\" text=\"a -- b\"",
            "the words of a lure",
        ),
        ("lure \"robots\" path=\"/a/b\"", "ends with `/`"),
        (
            "lure \"robots\" path=\"/a/\"",
            "the path of a lure is 4 to 128 characters",
        ),
        (
            "lure \"robots\" path=\"/a~b/\"",
            "the path of a lure is 4 to 128 characters",
        ),
        (
            "lure \"robots\" path=\"/old/\"\nlure \"html\" path=\"/OLD/\"",
            "is the path of two lures",
        ),
    ];
    for (lines, expected) in cases {
        let message = refused(&traps(lines));
        assert!(message.contains(expected), "{lines}: {message}");
    }
    let message = refused(&with("traps status=302 {\n    path \"/x\"\n}"));
    assert!(message.contains("traps.status"), "{message}");
    let message = refused(&with("traps {\n}"));
    assert!(message.contains("the block has no trap"), "{message}");
}

#[test]
fn the_counts_of_a_block_have_limits() {
    let many = |word: &str, count: usize, each: &dyn Fn(usize) -> String| {
        let lines: Vec<String> = (0..count).map(|n| format!("{word} {}", each(n))).collect();
        traps(&lines.join("\n"))
    };
    let path = |n: usize| format!("\"/p{n}\"");
    compiled(&many("path", 256, &path));
    assert!(refused(&many("path", 257, &path)).contains("at most 256 are allowed, found 257"));
    assert!(refused(&many("prefix", 65, &|n| format!("\"/p{n}/\""))).contains("at most 64"));
    assert!(refused(&many("parameter", 65, &|n| format!("\"p{n}\""))).contains("at most 64"));
    assert!(refused(&many("header", 33, &|n| format!("\"x-trap-{n}\""))).contains("at most 32"));
    assert!(refused(&many("cookie", 33, &|n| format!("\"c{n}\""))).contains("at most 32"));
    let canary = |n: usize| format!("\"decoy-key-7Qz4Xn1Trap-{n:04}\"");
    compiled(&many("credential", 64, &canary));
    assert!(refused(&many("credential", 65, &canary)).contains("at most 64"));
    let decoy = |n: usize| format!("\"/d{n}\" body=\"x\"");
    assert!(refused(&many("decoy", 17, &decoy)).contains("at most 16"));
    let lure = |n: usize| format!("\"robots\" path=\"/old-{n}/\"");
    compiled(&many("lure", 8, &lure));
    assert!(refused(&many("lure", 9, &lure)).contains("at most 8"));
    let body = "x".repeat(4097);
    assert!(refused(&traps(&format!("decoy \"/x\" body=\"{body}\""))).contains("1 to 4096 bytes"));
}

#[test]
fn no_other_rule_may_look_like_a_trap() {
    let rule = |id: &str, reason: &str| {
        with(&format!(
            "rule \"{id}\" {{\n    when {{\n        path exact=\"/x\"\n    }}\n    action \"block\" status=403 reason=\"{reason}\"\n}}\ntraps {{\n    path \"/backup.zip\"\n}}"
        ))
    };
    // Combined scoring reads a trap from its reason.
    assert!(refused(&rule("mine", "TRAP_PATH")).contains("TRAP_"));
    assert!(refused(&rule("mine", "TRAP_OF_MINE")).contains("TRAP_"));
    // A rule of the policy with the name of a rule of the block.
    assert!(refused(&rule("trap.path", "MINE")).contains("trap.path"));
    compiled(&rule("trap-of-mine", "MINE"));
}

#[test]
fn a_face_that_says_nothing_or_too_much_is_refused() {
    let cases = [
        ("", "the block sets nothing"),
        ("status 200", "answers.status"),
        ("status 302", "answers.status"),
        ("keep 401", "the block has no `status`"),
        ("status 404\nkeep 401 401", "named more than once"),
        ("status 404\nkeep 200", "answers.keep[0]"),
        ("body \"\"", "a body is 1 to 4096 bytes"),
        ("body \"x\" content-type=\"json\"", "is no media type"),
        ("header \"Content-Length\" \"0\"", "the proxy writes itself"),
        ("header \"Retry-After\" \"1\"", "the proxy writes itself"),
        (
            "header \"x-arkgate-trace\" \"1\"",
            "the proxy writes itself",
        ),
        ("header \"X A\" \"1\"", "no name of a header"),
        (
            "header \"X-A\" \"1\"\nheader \"x-a\" \"2\"",
            "set more than once",
        ),
        ("header \"X-A\" \" padded\"", "the value of a header"),
        (
            "header \"X-A\" \"a\\r\\nSet-Cookie: b\"",
            "the value of a header",
        ),
        ("delay \"2001ms\"", "at most 2000 ms"),
        ("delay \"10ms\" jitter=\"3s\"", "at most 2000 ms"),
        ("delay \"soon\"", "answers.delay"),
        // A wait of nothing is for a face with a random time. A random
        // time of nothing is none, and neither alone is a face.
        ("delay \"5ms\" jitter=\"0ms\"", "greater than zero"),
        ("delay \"0ms\"", "the block sets nothing"),
    ];
    for (lines, expected) in cases {
        let message = refused(&answers(lines));
        assert!(message.contains(expected), "{lines}: {message}");
    }
    let most = (0..9)
        .map(|n| format!("header \"X-H{n}\" \"1\""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(refused(&answers(&most)).contains("at most 8"));
    let keep = (400..417)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(refused(&answers(&format!("status 404\nkeep {keep}"))).contains("at most 16"));
    // Each of these alone is a face.
    for lines in [
        "status 404",
        "body \"no\"",
        "header \"X-A\" \"1\"",
        "delay \"0ms\" jitter=\"5ms\"",
        "delay \"2s\" jitter=\"2s\"",
    ] {
        compiled(&answers(lines));
    }
}

#[test]
fn a_block_is_written_once() {
    for block in [
        "traps {\n    path \"/x\"\n}",
        "answers {\n    status 404\n}",
    ] {
        let text = with(&format!("{block}\n{block}"));
        assert!(formats::parse(Format::Kdl, &text).is_err(), "{text}");
    }
    let unknown = with("traps {\n    paths \"/x\"\n}");
    assert!(formats::parse(Format::Kdl, &unknown).is_err());
    let unknown = with("answers {\n    code 404\n}");
    assert!(formats::parse(Format::Kdl, &unknown).is_err());
    let kind = with("traps {\n    lure \"css\" path=\"/a/b/\"\n}");
    assert!(formats::parse(Format::Kdl, &kind).is_err());
}
