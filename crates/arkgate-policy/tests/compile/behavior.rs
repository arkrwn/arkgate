//! The `behavior` block: defaults, every bound at its limit and
//! one beyond, and the hash.

use arkgate_config::{Format, formats};
use arkgate_engine::ir::Behavior as Limits;
use arkgate_engine::scoring as ir_scoring;
use arkgate_policy::compile::compile_with_warnings;

use super::*;

const KDL: &str = r#"schema-version 1
behavior {
    signal "auth-failure-burst" window="5m" min-samples=10 weight=60
    signal "credential-stuffing" window="10m" min-samples=10 distinct=5 weight=80
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50
    score "auth" half-life="10m" {
        stage enter=150 leave=50 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
        stage enter=400 leave=200 {
            action "detect" reason="BHV_AUTH_HIGH"
        }
    }
}
route "auth-login" {
    match host="api.example.com" method="POST" path="/v1/auth/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 8192
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
"#;

const JSON: &str = r#"{
  "schema-version": 1,
  "behavior": {
    "signals": [
      {"id": "enumeration", "weight": 50},
      {"id": "credential-stuffing", "weight": 80},
      {"id": "auth-failure-burst", "weight": 60}
    ],
    "scores": [
      {"id": "auth", "stages": [
        {"enter": 150, "leave": 50, "action": {"kind": "detect", "reason": "BHV_AUTH_SEEN"}},
        {"enter": 400, "leave": 200, "action": {"kind": "detect", "reason": "BHV_AUTH_HIGH"}}
      ]}
    ]
  },
  "routes": [{
    "id": "auth-login",
    "match": {"host": "api.example.com", "methods": ["POST"], "path": "/v1/auth/login"},
    "upstream": "app",
    "on-engine-error": "fail-closed",
    "body": {
      "content-type": "application/json", "max-bytes": 8192, "max-inspect-time": "5ms",
      "on-oversize": {"block": {"status": 413}}, "on-unparseable": {"block": {"status": 400}}
    },
    "behavior": {"role": "login", "account": {"json": "/username", "lowercase": true}}
  }]
}"#;

fn base() -> Policy {
    formats::parse(Format::Kdl, KDL).unwrap()
}

/// The base policy after `change`.
fn with(change: impl FnOnce(&mut Policy)) -> Policy {
    let mut policy = base();
    change(&mut policy);
    policy
}

fn block(policy: &mut Policy) -> &mut Behavior {
    policy.behavior.as_mut().unwrap()
}

fn node(policy: &mut Policy) -> &mut RouteBehavior {
    policy.routes[0].behavior.as_mut().unwrap()
}

fn stage(enter: u32, leave: u32) -> BehaviorStage {
    BehaviorStage {
        enter,
        leave,
        action: BehaviorAction {
            kind: BehaviorActionKind::Detect,
            reason: "BHV_TEST".into(),
        },
    }
}

fn accepts(change: impl FnOnce(&mut Policy)) -> ir::CompiledPolicy {
    let policy = with(change);
    let found = problems(&policy);
    assert!(found.is_empty(), "{found:#?}");
    compile(&policy, &fixtures()).unwrap()
}

fn refuses(change: impl FnOnce(&mut Policy), location: &str, fragment: &str) {
    assert_problem(&with(change), location, fragment);
}

#[test]
fn the_block_compiles_to_ticks_in_a_fixed_order() {
    let compiled = accepts(|_| {});
    let b = compiled.behavior.as_ref().unwrap();
    assert_eq!(b.mode, arkgate_engine::Mode::Shadow);
    assert_eq!(b.on_store_error, ir::BehaviorStoreError::Local);
    assert_eq!(b.on_error, ir::BehaviorError::Allow);
    let signals: Vec<_> = (b.signals.iter())
        .map(|s| (s.id, s.window_ticks, s.min_samples, s.distinct, s.weight))
        .collect();
    use ir::BehaviorSignalId::*;
    assert_eq!(
        signals,
        [
            (AuthFailureBurst, 3_000, 10, None, 60),
            (CredentialStuffing, 6_000, 10, Some(5), 80),
            (Enumeration, 3_000, 20, Some(15), 50),
        ]
    );
    // Every score that a signal feeds is there, named or not.
    let scores: Vec<_> = (b.scores.iter())
        .map(|s| (s.id, s.half_life_ticks, s.stages.len()))
        .collect();
    use ir::BehaviorScoreId::*;
    assert_eq!(
        scores,
        [(Auth, 6_000, 2), (Bot, 6_000, 0), (Recon, 6_000, 0)]
    );
    let stage = &b.scores[0].stages[1];
    assert_eq!((stage.enter, stage.leave), (400, 200));
    assert_eq!(stage.action, ir::BehaviorAction::Detect);
    assert_eq!(stage.reason.as_str(), "BHV_AUTH_HIGH");
    // Twice the longest window, here 10 minutes.
    assert_eq!(b.idle_ticks, 12_000);
    let route = compiled.routes[0].behavior.as_ref().unwrap();
    assert_eq!(route.role, ir::BehaviorRole::Login);
    let account = route.account.as_ref().unwrap();
    assert_eq!(
        (account.pointer.as_str(), account.lowercase),
        ("/username", true)
    );
    assert_eq!(route.failure_status, [401, 403]);
}

#[test]
fn what_the_policy_leaves_out_takes_the_defaults_of_the_adr() {
    let written = compile(&base(), &fixtures()).unwrap();
    let bare = accepts(|p| {
        for signal in &mut block(p).signals {
            (signal.window, signal.min_samples, signal.distinct) = (None, None, None);
        }
        block(p).scores[0].half_life = None;
        node(p).failure_status.clear();
    });
    assert_eq!(bare, written);
    let explicit = accepts(|p| {
        block(p).mode = Some(Mode::Shadow);
        block(p).on_store_error = BehaviorStoreError::Local;
        block(p).on_error = BehaviorError::Allow;
        block(p).signals.reverse();
        for id in [BehaviorScoreId::Recon, BehaviorScoreId::Bot] {
            block(p).scores.push(BehaviorScore {
                id,
                half_life: Some("10m".into()),
                stages: Vec::new(),
            });
        }
    });
    assert_eq!(explicit, written);

    let other = accepts(|p| {
        block(p).on_store_error = BehaviorStoreError::Detect;
        block(p).on_error = BehaviorError::Route;
        block(p).signals.truncate(1);
        *node(p) = RouteBehavior::default();
    });
    let b = other.behavior.as_ref().unwrap();
    assert_eq!(b.on_store_error, ir::BehaviorStoreError::Detect);
    assert_eq!(b.on_error, ir::BehaviorError::Route);
    // Only `auth` is fed by `auth-failure-burst`.
    assert_eq!(b.scores.len(), 1);
    assert_eq!(b.idle_ticks, 6_000);
    let route = other.routes[0].behavior.as_ref().unwrap();
    assert_eq!(route.role, ir::BehaviorRole::Api);
    assert!(route.account.is_none() && route.failure_status.is_empty());
}

#[test]
fn the_same_block_in_kdl_json_and_toml_gives_one_hash() {
    let kdl = base();
    let hash = policy_hash(&compile(&kdl, &fixtures()).unwrap()).unwrap();
    // Written by hand, in another order and with the defaults left out.
    let json = formats::parse(Format::Json, JSON).unwrap();
    assert_eq!(
        policy_hash(&compile(&json, &fixtures()).unwrap()).unwrap(),
        hash
    );
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &kdl).unwrap();
        let again = formats::parse(format, &text).unwrap();
        assert_eq!(again, kdl, "{format:?}");
        let compiled = compile(&again, &fixtures()).unwrap();
        assert_eq!(policy_hash(&compiled).unwrap(), hash, "{format:?}");
    }
}

#[test]
fn the_block_is_what_changes_the_hash() {
    let with_block = compile(&base(), &fixtures()).unwrap();
    let plain = with(|p| {
        p.behavior = None;
        p.routes[0].behavior = None;
    });
    let without = compile(&plain, &fixtures()).unwrap();
    assert_ne!(
        policy_hash(&with_block).unwrap(),
        policy_hash(&without).unwrap()
    );
    let json = serde_json::to_string(&without).unwrap();
    assert!(!json.contains("behavior"), "{json}");
    // Every setting of the block is part of the hash.
    let mut hashes = vec![policy_hash(&with_block).unwrap()];
    let changes: [fn(&mut Policy); 9] = [
        |p| block(p).on_store_error = BehaviorStoreError::LocalFull,
        |p| block(p).on_error = BehaviorError::Route,
        |p| block(p).signals[0].weight = 61,
        |p| block(p).signals[0].window = Some("6m".into()),
        |p| block(p).signals[1].distinct = Some(6),
        |p| block(p).scores[0].half_life = Some("11m".into()),
        |p| block(p).scores[0].stages[0].leave = 49,
        |p| node(p).account.as_mut().unwrap().lowercase = false,
        |p| node(p).failure_status = vec![401],
    ];
    for change in changes {
        hashes.push(policy_hash(&accepts(change)).unwrap());
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), 10);
}

#[test]
fn a_window_and_a_half_life_stay_within_what_the_structures_hold() {
    let at = "behavior.signals[enumeration].window";
    for (text, ticks) in [("1s", 10), ("1500ms", 15), ("24h", 864_000)] {
        let compiled = accepts(|p| block(p).signals[2].window = Some(text.into()));
        let b = compiled.behavior.unwrap();
        assert_eq!(b.signals[2].window_ticks, ticks);
        // A window has six buckets, and each has at least one tick.
        assert!(b.signals[2].window_ticks / 6 >= 1);
        assert_eq!(b.idle_ticks, (2 * ticks).max(12_000));
        assert!(b.idle_ticks <= 2 * Limits::MAX_WINDOW_TICKS);
    }
    for (text, fragment) in [
        ("900ms", "outside 1s to 24h"),
        ("86401s", "outside 1s to 24h"),
        ("86400100ms", "outside 1s to 24h"),
        ("1050ms", "not a multiple of 100ms"),
        ("0s", "greater than zero"),
        ("5 minutes", "invalid duration"),
        ("99999999999999999999h", "invalid duration"),
        ("18446744073709551615h", "too large"),
    ] {
        refuses(
            |p| block(p).signals[2].window = Some(text.into()),
            at,
            fragment,
        );
    }

    let at = "behavior.scores[auth].half-life";
    for (text, ticks) in [("1m", 600), ("24h", 864_000)] {
        let compiled = accepts(|p| block(p).scores[0].half_life = Some(text.into()));
        assert_eq!(compiled.behavior.unwrap().scores[0].half_life_ticks, ticks);
    }
    for text in ["59s", "59900ms", "1441m", "25h"] {
        let change = |p: &mut Policy| block(p).scores[0].half_life = Some(text.into());
        refuses(change, at, "outside 1m to 24h");
    }
}

#[test]
fn counts_and_thresholds_stay_within_what_a_cell_can_count() {
    let at = "behavior.signals[enumeration]";
    for value in [1, 65_535] {
        let compiled = accepts(|p| block(p).signals[2].min_samples = Some(value));
        assert_eq!(
            u32::from(compiled.behavior.unwrap().signals[2].min_samples),
            value
        );
    }
    for value in [0, 65_536, u32::MAX] {
        let change = |p: &mut Policy| block(p).signals[2].min_samples = Some(value);
        refuses(
            change,
            &format!("{at}.min-samples"),
            "outside 1 to 65535: one bucket",
        );
    }

    for value in [1, 150] {
        let compiled = accepts(|p| block(p).signals[2].distinct = Some(value));
        assert_eq!(
            compiled.behavior.unwrap().signals[2].distinct,
            Some(value as u16)
        );
    }
    // Above 150 a set of 128 bits can read as saturated, and the error says so.
    for value in [0, 151, 250, u32::MAX] {
        let change = |p: &mut Policy| block(p).signals[2].distinct = Some(value);
        refuses(
            change,
            &format!("{at}.distinct"),
            "outside 1 to 150: a set of 128 bits",
        );
    }
    refuses(
        |p| block(p).signals[0].distinct = Some(5),
        "behavior.signals[auth-failure-burst].distinct",
        "counts no distinct values",
    );

    for value in [0, 100] {
        let compiled = accepts(|p| block(p).signals[2].weight = value);
        assert_eq!(
            u32::from(compiled.behavior.unwrap().signals[2].weight),
            value
        );
    }
    for value in [101, u32::MAX] {
        let change = |p: &mut Policy| block(p).signals[2].weight = value;
        refuses(change, &format!("{at}.weight"), "outside 0 to 100");
    }
    // The most that one firing adds can never pass the top of a score.
    assert!(Limits::MAX_WEIGHT <= Limits::MAX_SCORE && Limits::MAX_SCORE <= u32::from(u16::MAX));
}

#[test]
fn stages_are_bounded_and_ordered() {
    let at = "behavior.scores[auth].stages";
    let set = |stages: Vec<BehaviorStage>| move |p: &mut Policy| block(p).scores[0].stages = stages;

    let compiled = accepts(set(vec![
        stage(1, 0),
        stage(2, 1),
        stage(999, 499),
        stage(1000, 500),
    ]));
    assert_eq!(
        compiled.behavior.unwrap().scores[0].stages.len(),
        Limits::MAX_STAGES
    );
    let five = vec![
        stage(1, 0),
        stage(2, 1),
        stage(3, 1),
        stage(4, 2),
        stage(5, 2),
    ];
    refuses(set(five), at, "at most 4, found 5");

    refuses(
        set(vec![stage(1001, 0)]),
        &format!("{at}[0].enter"),
        "outside 1 to 1000",
    );
    refuses(
        set(vec![stage(0, 0)]),
        &format!("{at}[0].enter"),
        "outside 1 to 1000",
    );
    refuses(
        set(vec![stage(100, 51)]),
        &format!("{at}[0].leave"),
        "at most half",
    );
    refuses(
        set(vec![stage(101, 51)]),
        &format!("{at}[0].leave"),
        "at most half",
    );
    refuses(
        set(vec![stage(100, u32::MAX)]),
        &format!("{at}[0].leave"),
        "at most half",
    );
    accepts(set(vec![stage(101, 50)]));
    for second in [100, 99] {
        let stages = vec![stage(100, 50), stage(second, 10)];
        refuses(
            set(stages),
            &format!("{at}[1].enter"),
            "above the stage before",
        );
    }

    // `leave` rises with the stages too: equal and one below are refused.
    accepts(set(vec![stage(100, 20), stage(200, 21)]));
    accepts(set(vec![stage(100, 0), stage(200, 1)]));
    for second in [20, 19, 0] {
        let stages = vec![stage(100, 20), stage(200, second)];
        refuses(
            set(stages),
            &format!("{at}[1].leave"),
            "leaves above the stage before",
        );
    }

    let reason =
        |text: String| move |p: &mut Policy| block(p).scores[0].stages[0].action.reason = text;
    accepts(reason("B".repeat(64)));
    for text in [
        "B".repeat(65),
        String::new(),
        "bhv_seen".into(),
        "BHV SEEN".into(),
        "BHV\u{0}".into(),
    ] {
        refuses(
            reason(text),
            &format!("{at}[0].action.reason"),
            "invalid reason code",
        );
    }
}

#[test]
fn signals_and_scores_are_counted_and_named_once() {
    let signal = |id| BehaviorSignal {
        id,
        window: None,
        min_samples: None,
        distinct: None,
        weight: 1,
    };
    // Three signals exist, so the bound of 13 is met only by naming one twice.
    refuses(
        |p| block(p).signals.push(signal(BehaviorSignalId::Enumeration)),
        "behavior.signals[enumeration]",
        "more than once",
    );
    let many = |count: usize| {
        move |p: &mut Policy| {
            block(p).signals = vec![signal(BehaviorSignalId::Enumeration); count];
        }
    };
    assert!(
        !problems(&with(many(13)))
            .iter()
            .any(|p| p.contains("at most"))
    );
    refuses(many(14), "behavior.signals", "at most 13, found 14");
    refuses(
        |p| block(p).signals.clear(),
        "behavior.signals",
        "at least one signal",
    );

    let score = |id| BehaviorScore {
        id,
        half_life: None,
        stages: Vec::new(),
    };
    refuses(
        |p| block(p).scores.push(score(BehaviorScoreId::Auth)),
        "behavior.scores[auth]",
        "more than once",
    );
    let many = |count: usize| {
        move |p: &mut Policy| block(p).scores = vec![score(BehaviorScoreId::Bot); count]
    };
    assert!(
        !problems(&with(many(5)))
            .iter()
            .any(|p| p.contains("at most"))
    );
    refuses(many(6), "behavior.scores", "at most 5, found 6");
    // `recon` is fed by `enumeration` only.
    refuses(
        |p| {
            block(p).signals.truncate(2);
            block(p).scores.push(score(BehaviorScoreId::Recon));
        },
        "behavior.scores[recon]",
        "no named signal feeds this score",
    );

    refuses(
        |p| block(p).mode = Some(Mode::Enforce),
        "behavior.mode",
        "not available yet",
    );
    accepts(|p| block(p).mode = Some(Mode::Shadow));
}

#[test]
fn a_login_route_without_an_account_warns_and_one_with_it_is_quiet() {
    let (_, warnings) = compile_with_warnings(&base(), &fixtures()).unwrap();
    assert!(warnings.is_empty(), "{warnings:#?}");
    let policy = with(|p| node(p).account = None);
    let (compiled, warnings) = compile_with_warnings(&policy, &fixtures()).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert_eq!(warnings[0].location, "routes[auth-login].behavior");
    assert!(
        warnings[0].message.contains("credential-stuffing"),
        "{:?}",
        warnings[0]
    );
    // A warning does not change the compiled policy or its hash.
    let plain = compile(&policy, &fixtures()).unwrap();
    assert_eq!(compiled, plain);
    assert_eq!(
        policy_hash(&compiled).unwrap(),
        policy_hash(&plain).unwrap()
    );
    // An api route without an account is quiet.
    let mut other = policy.clone();
    other.routes[0].behavior = Some(RouteBehavior {
        role: BehaviorRole::Api,
        ..RouteBehavior::default()
    });
    let (_, warnings) = compile_with_warnings(&other, &fixtures()).unwrap();
    assert!(warnings.is_empty(), "{warnings:#?}");
}

#[test]
fn a_hostile_number_of_entries_gives_a_bounded_number_of_problems() {
    let policy = with(|p| {
        let (signal, score) = (block(p).signals[2].clone(), block(p).scores[0].clone());
        block(p).signals = vec![signal; 20_000];
        block(p).scores = vec![score; 20_000];
        block(p).scores[0].stages = vec![stage(0, 9); 20_000];
        node(p).failure_status = vec![99; 20_000];
    });
    let found = problems(&policy);
    assert!(found.len() > 4 && found.len() < 40, "{}", found.len());
}

#[test]
fn a_route_node_is_checked_against_the_route_and_the_block() {
    let at = "routes[auth-login].behavior";
    let more = |count: usize| {
        move |p: &mut Policy| {
            for index in 1..count {
                let mut route = route(&format!("r{index}"));
                route.behavior = Some(RouteBehavior::default());
                p.routes.push(route);
            }
        }
    };
    assert_eq!(
        accepts(more(64))
            .routes
            .iter()
            .filter(|r| r.behavior.is_some())
            .count(),
        64
    );
    refuses(more(65), "behavior.routes", "at most 64, found 65");
    refuses(|p| p.behavior = None, at, "no top level `behavior` block");

    let statuses = |list: &[u16]| {
        let list = list.to_vec();
        move |p: &mut Policy| node(p).failure_status = list
    };
    let eight = [400, 401, 403, 404, 409, 422, 429, 599];
    let compiled = accepts(statuses(&[599, 401, 403, 404, 409, 422, 429, 400]));
    assert_eq!(
        compiled.routes[0].behavior.as_ref().unwrap().failure_status,
        eight
    );
    let at_status = format!("{at}.failure-status");
    refuses(
        statuses(&[400, 401, 403, 404, 409, 422, 429, 500, 599]),
        &at_status,
        "at most 8, found 9",
    );
    refuses(statuses(&[399]), &at_status, "outside 400 to 599");
    refuses(statuses(&[600]), &at_status, "outside 400 to 599");
    refuses(statuses(&[401, 401]), &at_status, "listed twice");
    refuses(
        |p| {
            node(p).role = BehaviorRole::Api;
            node(p).account = None;
        },
        &at_status,
        "only a route with the role \"login\"",
    );

    let pointer =
        |text: String| move |p: &mut Policy| node(p).account.as_mut().unwrap().json = text;
    let at_account = format!("{at}.account");
    accepts(pointer(format!("/{}", "a".repeat(255))));
    refuses(
        pointer(format!("/{}", "a".repeat(256))),
        &at_account,
        "1 to 256 bytes",
    );
    refuses(pointer(String::new()), &at_account, "1 to 256 bytes");
    refuses(
        pointer("username".into()),
        &at_account,
        "invalid JSON Pointer",
    );
    refuses(pointer("/a~2".into()), &at_account, "invalid JSON Pointer");
    refuses(
        pointer("/a\u{7}".into()),
        &at_account,
        "no control characters",
    );
    refuses(
        |p| p.routes[0].body = None,
        &at_account,
        "no `body` section",
    );
    refuses(
        |p| {
            node(p).role = BehaviorRole::Api;
            node(p).failure_status.clear();
        },
        &at_account,
        "only a route with the role \"login\"",
    );
    // Without a method the page of the login would count as a sign-in.
    refuses(
        |p| p.routes[0].matcher.methods.clear(),
        at,
        "needs a `method`",
    );
}

const OBJECT: &str = r#"schema-version 1
behavior {
    signal "sequential-id" weight=60
    signal "object-probing" weight=50
    signal "object-spread" weight=40
    score "bot" half-life="10m" {
        stage enter=100 leave=40 {
            action "detect" reason="BHV_BOT_SEEN"
        }
    }
    score "recon" half-life="10m" {
        stage enter=100 leave=40 {
            action "detect" reason="BHV_RECON_SEEN"
        }
    }
}
route "order" {
    match host="api.example.com" path-prefix="/v1/orders/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="object" {
        id segment=3
    }
}
"#;

fn object() -> Policy {
    formats::parse(Format::Kdl, OBJECT).unwrap()
}

/// The object policy with another `id` on its route, or none.
fn placed(id: Option<BehaviorObjectId>) -> Policy {
    let mut policy = object();
    node(&mut policy).id = id;
    policy
}

fn segment(segment: u32) -> Option<BehaviorObjectId> {
    Some(BehaviorObjectId {
        segment: Some(segment),
        query: None,
        kind: None,
    })
}

fn query(name: &str) -> Option<BehaviorObjectId> {
    Some(BehaviorObjectId {
        segment: None,
        query: Some(name.into()),
        kind: None,
    })
}

#[test]
fn an_object_route_compiles_with_the_place_of_its_id_and_the_defaults() {
    let policy = object();
    assert!(problems(&policy).is_empty(), "{:#?}", problems(&policy));
    let compiled = compile(&policy, &fixtures()).unwrap();
    let node = compiled.routes[0].behavior.as_ref().unwrap();
    assert_eq!(node.role, ir::BehaviorRole::Object);
    assert_eq!(node.object, Some(ir::BehaviorObjectId::Segment(3)));
    assert!(node.account.is_none() && node.failure_status.is_empty());
    // Five minutes are 3000 ticks, and each signal has its own counts.
    let behavior = compiled.behavior.as_ref().unwrap();
    let found: Vec<_> = behavior
        .signals
        .iter()
        .map(|s| (s.id, s.window_ticks, s.min_samples, s.distinct, s.weight))
        .collect();
    use ir::BehaviorSignalId::{ObjectProbing, ObjectSpread, SequentialId};
    assert_eq!(
        found,
        [
            (SequentialId, 3_000, 8, None, 60),
            (ObjectProbing, 3_000, 20, Some(10), 50),
            (ObjectSpread, 3_000, 50, Some(40), 40),
        ]
    );
    // A query parameter instead of a segment.
    let compiled = compile(&placed(query("order_id")), &fixtures()).unwrap();
    assert_eq!(
        compiled.routes[0].behavior.as_ref().unwrap().object,
        Some(ir::BehaviorObjectId::Query("order_id".into()))
    );
}

#[test]
fn the_place_of_an_id_is_bounded_and_belongs_to_an_object_route() {
    let at = "routes[order].behavior.id";
    for good in [1, 16] {
        let found = problems(&placed(segment(good)));
        assert!(found.is_empty(), "{good}: {found:#?}");
    }
    for bad in [0, 17, u32::MAX] {
        assert_problem(&placed(segment(bad)), at, "a segment of the path");
    }
    for good in ["a", "order_id", "ids[]", &"q".repeat(64)] {
        let found = problems(&placed(query(good)));
        assert!(found.is_empty(), "{good}: {found:#?}");
    }
    let name = "1 to 64 visible ASCII bytes";
    for bad in ["", "a b", "a\tb", "a\u{0}", "caf\u{e9}", &"q".repeat(65)] {
        assert_problem(&placed(query(bad)), at, name);
    }
    // One place, and exactly one.
    assert_problem(&placed(None), at, "needs an `id`");
    let both = Some(BehaviorObjectId {
        segment: Some(3),
        query: Some("id".into()),
        kind: None,
    });
    assert_problem(&placed(both), at, "and not both");
    let neither = Some(BehaviorObjectId::default());
    assert_problem(&placed(neither), at, "and not both");
    // No other role takes one.
    for role in [BehaviorRole::Api, BehaviorRole::Login] {
        let mut policy = object();
        node(&mut policy).role = role;
        assert_problem(&policy, at, "only a route with the role \"object\"");
    }
}

#[test]
fn an_object_route_reads_the_same_in_kdl_json_and_toml() {
    for policy in [object(), placed(query("order_id"))] {
        let hash = policy_hash(&compile(&policy, &fixtures()).unwrap()).unwrap();
        for format in [Format::Kdl, Format::Json, Format::Toml] {
            let text = formats::serialize(format, &policy).unwrap();
            let again = formats::parse(format, &text).unwrap();
            assert_eq!(again, policy, "{format:?}\n{text}");
            let compiled = compile(&again, &fixtures()).unwrap();
            assert_eq!(policy_hash(&compiled).unwrap(), hash, "{format:?}");
        }
    }
    // The place changes the hash, and so does the role.
    let hash = |policy: &Policy| policy_hash(&compile(policy, &fixtures()).unwrap()).unwrap();
    assert_ne!(hash(&object()), hash(&placed(segment(4))));
    assert_ne!(hash(&object()), hash(&placed(query("id"))));
    // What the text may not say.
    for bad in [
        "id segment=3 query=\"id\" extra=1",
        "id 3",
        "id segment=\"3\"",
        "id query=3",
        "id segment=-1",
    ] {
        let text = OBJECT.replace("id segment=3", bad);
        assert!(formats::parse(Format::Kdl, &text).is_err(), "{bad}");
    }
    let twice = OBJECT.replace("id segment=3", "id segment=3\n        id query=\"id\"");
    assert!(formats::parse(Format::Kdl, &twice).is_err());
}

// The kinds of client.

const KINDS: &str = r#"schema-version 1
behavior {
    entity "ip"
    entity "network" factor=6
    entity "subject"
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50
    signal "identity-change" weight=70
}
scoring {
    mode "enforce"
    network whole=#true
    subject spares=#true
    input "rule-block" weight=30
    input "enumeration" weight=60
    input "identity-change" weight=70
    stage enter=200 leave=80 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
}
route "api" {
    match host="api.example.com" path-prefix="/v1/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
"#;

fn kinds() -> Policy {
    formats::parse(Format::Kdl, KINDS).unwrap()
}

fn entity(kind: BehaviorEntityKind, factor: Option<u32>) -> BehaviorEntity {
    BehaviorEntity { kind, factor }
}

fn entities(policy: &mut Policy) -> &mut Vec<BehaviorEntity> {
    &mut policy.behavior.as_mut().unwrap().entities
}

fn kinds_with(change: impl FnOnce(&mut Policy)) -> Policy {
    let mut policy = kinds();
    change(&mut policy);
    policy
}

#[test]
fn the_kinds_of_client_compile_with_their_factor_and_the_new_signal() {
    let (compiled, warnings) = compile_with_warnings(&kinds(), &fixtures()).unwrap();
    assert!(warnings.is_empty(), "{warnings:#?}");
    let b = compiled.behavior.as_ref().unwrap();
    assert_eq!(
        b.entities,
        ir::BehaviorEntities {
            ip: true,
            network: Some(6),
            subject: true
        }
    );
    // One subject from 8 networks in an hour, and its least is its distinct.
    let change = b.signals.last().unwrap();
    assert_eq!(change.id, ir::BehaviorSignalId::IdentityChange);
    assert_eq!(
        (change.window_ticks, change.min_samples, change.distinct),
        (36_000, 8, Some(8))
    );
    assert_eq!(change.weight, 70);
    // It adds to `auth`, so that score exists without being named.
    assert!((b.scores.iter()).any(|score| score.id == ir::BehaviorScoreId::Auth));
    // Twice the longest window, which is the hour of the new signal.
    assert_eq!(b.idle_ticks, 72_000);

    let s = compiled.scoring.as_ref().unwrap();
    assert_eq!(s.subject, Some(ir_scoring::ScoringSubject { spares: true }));
    assert_eq!(s.network, Some(ir_scoring::ScoringNetwork { whole: true }));
    assert!((s.inputs.iter()).any(|input| input.id == ir_scoring::ScoringInputId::IdentityChange));

    // What is left out: the factor is 4, and a node without a property is
    // the careful one.
    let bare = kinds_with(|p| {
        entities(p)[1].factor = None;
        let scoring = p.scoring.as_mut().unwrap();
        scoring.network = Some(Default::default());
        scoring.subject = Some(Default::default());
    });
    let compiled = compile(&bare, &fixtures()).unwrap();
    assert_eq!(compiled.behavior.unwrap().entities.network, Some(4));
    let s = compiled.scoring.unwrap();
    assert_eq!(
        s.subject,
        Some(ir_scoring::ScoringSubject { spares: false })
    );
    assert_eq!(s.network, Some(ir_scoring::ScoringNetwork { whole: false }));
}

#[test]
fn the_kinds_read_the_same_in_kdl_json_and_toml() {
    let kdl = kinds();
    let hash = policy_hash(&compile(&kdl, &fixtures()).unwrap()).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &kdl).unwrap();
        let again = formats::parse(format, &text).unwrap();
        assert_eq!(again, kdl, "{format:?}");
        let compiled = compile(&again, &fixtures()).unwrap();
        assert_eq!(policy_hash(&compiled).unwrap(), hash, "{format:?}");
    }
    // The text of the block names what the policy named. The writer
    // leaves the quotes of a plain word out.
    let text = formats::serialize(Format::Kdl, &kdl).unwrap();
    for line in [
        "entity network factor=6",
        "entity subject\n",
        "network whole=#true",
        "subject spares=#true",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
}

#[test]
fn a_policy_that_names_no_kind_is_what_it_was() {
    // The address alone, named or not, is one compiled policy and one hash,
    // and nothing of the new nodes is in its bytes.
    let plain = compile(&base(), &fixtures()).unwrap();
    let named = with(|p| block(p).entities = vec![entity(BehaviorEntityKind::Ip, None)]);
    let named = compile(&named, &fixtures()).unwrap();
    assert_eq!(policy_hash(&named).unwrap(), policy_hash(&plain).unwrap());
    let json = serde_json::to_string(&plain).unwrap();
    for word in ["entities", "subject", "network", "identity"] {
        assert!(!json.contains(word), "{word}: {json}");
    }
    // Each kind and each property is part of the hash.
    let mut hashes = vec![policy_hash(&compile(&kinds(), &fixtures()).unwrap()).unwrap()];
    let changes: [fn(&mut Policy); 6] = [
        |p| entities(p)[1].factor = Some(7),
        |p| {
            entities(p).remove(0);
        },
        |p| p.scoring.as_mut().unwrap().network = None,
        |p| p.scoring.as_mut().unwrap().network = Some(Default::default()),
        |p| p.scoring.as_mut().unwrap().subject = Some(Default::default()),
        |p| block(p).signals[1].distinct = Some(9),
    ];
    for change in changes {
        let compiled = compile(&kinds_with(change), &fixtures()).unwrap();
        hashes.push(policy_hash(&compiled).unwrap());
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), 7);
}

#[test]
fn an_entity_is_named_once_and_only_a_network_has_a_factor() {
    use BehaviorEntityKind::{Network, Subject};
    let problem = |change: fn(&mut Policy), location: &str, fragment: &str| {
        assert_problem(&kinds_with(change), location, fragment);
    };
    problem(
        |p| entities(p).push(entity(Subject, None)),
        "behavior.entities",
        "at most 3",
    );
    problem(
        |p| entities(p)[0] = entity(Subject, None),
        "behavior.entities[2]",
        "named more than once",
    );
    problem(
        |p| entities(p)[0].factor = Some(4),
        "behavior.entities[0].factor",
        "\"network\" only",
    );
    problem(
        |p| entities(p)[2].factor = Some(4),
        "behavior.entities[2].factor",
        "\"network\" only",
    );
    for factor in [0, 17, u32::MAX] {
        let policy = kinds_with(|p| entities(p)[1].factor = Some(factor));
        assert_problem(&policy, "behavior.entities[1].factor", "outside");
    }
    for factor in [1, 16] {
        let policy = kinds_with(|p| entities(p)[1].factor = Some(factor));
        let compiled = compile(&policy, &fixtures()).unwrap();
        assert_eq!(
            compiled.behavior.unwrap().entities.network,
            Some(factor as u8)
        );
    }
    // A block may count networks and subjects and not the address.
    let policy = kinds_with(|p| {
        entities(p).remove(0);
    });
    let found = compile(&policy, &fixtures()).unwrap().behavior.unwrap();
    assert!(!found.entities.ip && found.entities.subject);
    // A hostile list is one problem for its length and a few for its start.
    let policy = kinds_with(|p| *entities(p) = vec![entity(Network, Some(99)); 20_000]);
    let found = problems(&policy);
    assert!(found.len() >= 2 && found.len() < 12, "{}", found.len());
}

#[test]
fn identity_change_needs_a_subject_and_counts_networks() {
    fn last(p: &mut Policy) -> &mut BehaviorSignal {
        block(p).signals.last_mut().unwrap()
    }
    let at = "behavior.signals[identity-change]";
    assert_problem(
        &kinds_with(|p| {
            entities(p).pop();
        }),
        at,
        "entity \"subject\"",
    );
    // A block without an entity counts the address alone.
    assert_problem(
        &kinds_with(|p| entities(p).clear()),
        at,
        "entity \"subject\"",
    );
    assert_problem(
        &kinds_with(|p| last(p).min_samples = Some(8)),
        &format!("{at}.min-samples"),
        "no `min-samples`",
    );
    assert_problem(
        &kinds_with(|p| last(p).distinct = Some(1)),
        &format!("{at}.distinct"),
        "2 to 150",
    );
    assert_problem(
        &kinds_with(|p| last(p).distinct = Some(151)),
        &format!("{at}.distinct"),
        "outside",
    );
    for distinct in [2, 150] {
        let policy = kinds_with(|p| last(p).distinct = Some(distinct));
        let compiled = compile(&policy, &fixtures()).unwrap();
        let signal = compiled.behavior.unwrap().signals.pop().unwrap();
        // The least is the networks themselves.
        assert_eq!(
            (signal.min_samples, signal.distinct),
            (distinct as u16, Some(distinct as u16))
        );
    }
}

#[test]
fn an_input_that_can_feed_no_score_warns() {
    let policy = kinds_with(|p| p.scoring.as_mut().unwrap().subject = None);
    let (compiled, warnings) = compile_with_warnings(&policy, &fixtures()).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert_eq!(warnings[0].location, "scoring.inputs[identity-change]");
    assert!(warnings[0].message.contains("subject"), "{:?}", warnings[0]);
    // The warning changes nothing of the policy.
    assert_eq!(compiled, compile(&policy, &fixtures()).unwrap());
}

#[test]
fn the_text_of_the_new_nodes_is_strict() {
    let parse = |text: &str| formats::parse(Format::Kdl, text).map(|_| ());
    let swap = |from: &str, to: &str| {
        assert!(KINDS.contains(from), "{from}");
        KINDS.replace(from, to)
    };
    assert!(parse(KINDS).is_ok());
    for (from, to) in [
        ("entity \"subject\"", "entity \"asn\""),
        ("entity \"subject\"", "entity"),
        ("entity \"subject\"", "entity \"subject\" \"ip\""),
        ("factor=6", "factor=\"6\""),
        ("factor=6", "weight=6"),
        ("network whole=#true", "network whole=1"),
        ("network whole=#true", "network \"all\""),
        (
            "network whole=#true",
            "network whole=#true {\n mode \"x\"\n }",
        ),
        ("subject spares=#true", "subject spares=\"yes\""),
        ("subject spares=#true", "subject keeps=#true"),
        ("subject spares=#true", "subject spares=#true\n    subject"),
        ("network whole=#true", "network\n    network"),
    ] {
        assert!(parse(&swap(from, to)).is_err(), "{to}");
    }
}

// The order of the routes.

const ORDER: &str = r#"schema-version 1
behavior {
    entity "ip"
    entity "subject"
    order gap="5m" {
        first "home" "catalog"
        after "home" "catalog" "account"
        after "catalog" "catalog" "item"
        after "item" "item" "catalog" "cart"
        after "cart" "checkout"
    }
    signal "unusual-order" weight=40
}
scoring {
    mode "enforce"
    input "unusual-order" weight=50
    stage enter=100 leave=20 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
}
route "account" {
    match host="shop.example.com" path-prefix="/account/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
route "home" {
    match host="shop.example.com" path="/"
    upstream "app"
    on-engine-error "fail-closed"
}
route "catalog" {
    match host="shop.example.com" path-prefix="/catalog/"
    upstream "app"
    on-engine-error "fail-closed"
}
route "item" {
    match host="shop.example.com" path-prefix="/item/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="object" {
        id segment=2
    }
}
route "cart" {
    match host="shop.example.com" path-prefix="/cart/"
    upstream "app"
    on-engine-error "fail-closed"
}
route "checkout" {
    match host="shop.example.com" path-prefix="/checkout/"
    upstream "app"
    on-engine-error "fail-closed"
}
route "other" {
    match host="shop.example.com" path-prefix="/static/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

fn ordered() -> Policy {
    formats::parse(Format::Kdl, ORDER).unwrap()
}

fn order(policy: &mut Policy) -> &mut BehaviorOrder {
    policy.behavior.as_mut().unwrap().order.as_mut().unwrap()
}

fn ordered_with(change: impl FnOnce(&mut Policy)) -> Policy {
    let mut policy = ordered();
    change(&mut policy);
    policy
}

fn places(routes: &[u8]) -> u64 {
    routes.iter().fold(0, |all, place| all | (1 << place))
}

#[test]
fn an_order_compiles_to_places_and_one_bit_for_each_step() {
    let (compiled, warnings) = compile_with_warnings(&ordered(), &fixtures()).unwrap();
    assert!(warnings.is_empty(), "{warnings:#?}");
    let b = compiled.behavior.as_ref().unwrap();
    let found = b.order.as_ref().unwrap();
    // The place of a route is its rank among the routes of the order by
    // their position in the policy: account 0, home 1, catalog 2, item 3,
    // cart 4 and checkout 5. The route `other` has none.
    assert_eq!(found.routes, [0, 1, 2, 3, 4, 5]);
    assert_eq!(found.gap_ticks, 3_000);
    assert_eq!(found.first, places(&[1, 2]));
    assert_eq!(
        found.after,
        [
            0,
            places(&[2, 0]),
            places(&[2, 3]),
            places(&[3, 2, 4]),
            places(&[5]),
            0
        ]
    );
    assert_ne!(found.mark, 0);
    for (route, place) in [(0, Some(0)), (5, Some(5)), (6, None), (u16::MAX, None)] {
        assert_eq!(found.place(route), place);
    }
    // Five requests out of order in ten minutes, and no distinct values.
    let signal = &b.signals[0];
    assert_eq!(signal.id, ir::BehaviorSignalId::UnusualOrder);
    assert_eq!(
        (signal.window_ticks, signal.min_samples, signal.distinct),
        (6_000, 5, None)
    );
    // It adds to `bot`, and a cell stays for twice the window.
    assert_eq!(b.scores.len(), 1);
    assert_eq!(b.scores[0].id, ir::BehaviorScoreId::Bot);
    assert_eq!(b.idle_ticks, 12_000);
    // A route of the order is counted as one with the role `api` when it
    // has no node of its own, and a node of its own stays what it is.
    let role = |name: &str| {
        let route = compiled.routes.iter().find(|route| route.id == name);
        route.unwrap().behavior.as_ref().map(|node| node.role)
    };
    for name in ["home", "catalog", "cart", "checkout", "account"] {
        assert_eq!(role(name), Some(ir::BehaviorRole::Api), "{name}");
    }
    assert_eq!(role("item"), Some(ir::BehaviorRole::Object));
    assert_eq!(role("other"), None);
    let inputs = &compiled.scoring.as_ref().unwrap().inputs;
    assert!(
        inputs
            .iter()
            .any(|input| input.id == ir_scoring::ScoringInputId::UnusualOrder)
    );

    // What is left out: a gap of ten minutes. A gap above the window keeps
    // a cell for twice the gap.
    let bare = ordered_with(|p| order(p).gap = None);
    let found = compile(&bare, &fixtures()).unwrap().behavior.unwrap();
    assert_eq!(found.order.unwrap().gap_ticks, 6_000);
    let long = ordered_with(|p| order(p).gap = Some("1h".into()));
    let found = compile(&long, &fixtures()).unwrap().behavior.unwrap();
    assert_eq!(found.idle_ticks, 72_000);
}

#[test]
fn an_order_reads_the_same_in_kdl_json_and_toml() {
    let kdl = ordered();
    let compiled = compile(&kdl, &fixtures()).unwrap();
    let hash = policy_hash(&compiled).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &kdl).unwrap();
        let again = formats::parse(format, &text).unwrap();
        assert_eq!(again, kdl, "{format:?}");
        let compiled = compile(&again, &fixtures()).unwrap();
        assert_eq!(policy_hash(&compiled).unwrap(), hash, "{format:?}");
    }
    let text = formats::serialize(Format::Kdl, &kdl).unwrap();
    for line in [
        "order gap=\"5m\" {",
        "first home catalog\n",
        "after item item catalog cart\n",
        "after cart checkout\n",
        "signal unusual-order weight=40",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    // Two `first` nodes are one list.
    let split = ORDER.replace(
        "first \"home\" \"catalog\"",
        "first \"home\"\n        first \"catalog\"",
    );
    assert_eq!(formats::parse(Format::Kdl, &split).unwrap(), kdl);
}

#[test]
fn a_policy_without_an_order_is_what_it_was() {
    let json = serde_json::to_string(&compile(&kinds(), &fixtures()).unwrap()).unwrap();
    assert!(!json.contains("order"), "{json}");
    // Each part of an order is part of the hash, and so is the name of a
    // route: the mark is made of the names.
    let plain = compile(&ordered(), &fixtures()).unwrap();
    let mut hashes = vec![policy_hash(&plain).unwrap()];
    let changes: [fn(&mut Policy); 6] = [
        |p| order(p).gap = Some("6m".into()),
        |p| order(p).first.push("account".into()),
        |p| {
            order(p).after[2].next.pop();
        },
        |p| order(p).after[0].next.push("item".into()),
        |p| {
            order(p).after.remove(1);
        },
        |p| {
            p.routes[4].id = "basket".into();
            order(p).after[2].next[2] = "basket".into();
            order(p).after[3].route = "basket".into();
        },
    ];
    let mut marks = vec![plain.behavior.unwrap().order.unwrap().mark];
    for change in changes {
        let compiled = compile(&ordered_with(change), &fixtures()).unwrap();
        hashes.push(policy_hash(&compiled).unwrap());
        marks.push(compiled.behavior.unwrap().order.unwrap().mark);
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), 7);
    // The mark follows the list of routes and nothing else of the order.
    assert!(marks[..6].iter().all(|mark| *mark == marks[0]), "{marks:?}");
    assert_ne!(marks[6], marks[0]);
}

#[test]
fn an_order_names_routes_of_the_policy_once_and_has_a_start() {
    let problem = |change: fn(&mut Policy), location: &str, fragment: &str| {
        assert_problem(&ordered_with(change), location, fragment);
    };
    problem(
        |p| order(p).first.push("nowhere".into()),
        "behavior.order",
        "\"nowhere\" is no route of the policy",
    );
    problem(
        |p| order(p).after[0].next.push("nowhere".into()),
        "behavior.order",
        "\"nowhere\" is no route",
    );
    problem(
        |p| order(p).first.clear(),
        "behavior.order.first",
        "at least one route that a visit starts with",
    );
    problem(
        |p| order(p).first.push("home".into()),
        "behavior.order.first",
        "\"home\" is named more than once",
    );
    problem(
        |p| {
            let again = order(p).after[0].clone();
            order(p).after.push(again);
        },
        "behavior.order.after[home]",
        "more than one `after`",
    );
    problem(
        |p| order(p).after[0].next.clear(),
        "behavior.order.after[home]",
        "at least one route that follows",
    );
    problem(
        |p| order(p).after[0].next.push("catalog".into()),
        "behavior.order.after[home]",
        "\"catalog\" is named more than once",
    );
    for gap in ["0s", "900ms", "25h", "soon", "1250ms"] {
        let policy = ordered_with(|p| order(p).gap = Some(gap.into()));
        assert!(!problems(&policy).is_empty(), "{gap}");
        assert_problem(&policy, "behavior.order.gap", "");
    }
    for gap in ["1s", "24h"] {
        let policy = ordered_with(|p| order(p).gap = Some(gap.into()));
        assert!(problems(&policy).is_empty(), "{gap}");
    }
    // An order and its signal belong together.
    problem(
        |p| block(p).signals.clear(),
        "behavior.order",
        "name the signal \"unusual-order\"",
    );
    problem(
        |p| block(p).order = None,
        "behavior.signals[unusual-order]",
        "the block needs an `order`",
    );
    // A network has no order, so one of the other two kinds is counted.
    problem(
        |p| block(p).entities = vec![entity(BehaviorEntityKind::Network, None)],
        "behavior.order",
        "for an address or for a subject",
    );
    let subject_only =
        ordered_with(|p| block(p).entities = vec![entity(BehaviorEntityKind::Subject, None)]);
    assert!(problems(&subject_only).is_empty());
    // A route that nothing leads to compiles with a warning.
    let lonely = ordered_with(|p| {
        order(p).after[0].next.retain(|name| name != "account");
        order(p).after[3].next.push("account".into());
        order(p).after[3].next.retain(|name| name != "account");
        order(p).after.push(BehaviorOrderStep {
            route: "account".into(),
            next: vec!["home".into()],
        });
    });
    let (_, warnings) = compile_with_warnings(&lonely, &fixtures()).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert_eq!(warnings[0].location, "behavior.order");
    assert!(
        warnings[0].message.contains("\"account\""),
        "{:?}",
        warnings[0]
    );
}

#[test]
fn an_order_has_at_most_as_many_routes_as_a_set_has_bits() {
    let many = |count: usize| {
        ordered_with(|p| {
            let template = p.routes[1].clone();
            for at in 0..count {
                let mut route = template.clone();
                route.id = format!("page-{at}");
                route.matcher.path = Some(format!("/page-{at}"));
                order(p).first.push(route.id.clone());
                p.routes.push(route);
            }
        })
    };
    // Six routes of the order already, and the routes of a block are at
    // most 64 as well.
    let full = compile(&many(58), &fixtures()).unwrap();
    let found = full.behavior.unwrap().order.unwrap();
    assert_eq!((found.routes.len(), found.after.len()), (64, 64));
    assert_eq!(found.first.count_ones(), 60);
    assert_problem(&many(59), "behavior.order.routes", "at most 64, found 65");
    // A hostile list is refused for its length, before a name is looked
    // up: one problem, whatever the names are.
    let names = |count: usize| {
        (0..count)
            .map(|at| format!("none-{at}"))
            .collect::<Vec<_>>()
    };
    let changes: [&dyn Fn(&mut Policy); 3] = [
        &|p| order(p).first = names(200_000),
        &|p| order(p).after[0].next = names(200_000),
        &|p| {
            let step = |name: String| BehaviorOrderStep {
                route: name,
                next: vec!["home".into()],
            };
            order(p).after = names(200_000).into_iter().map(step).collect();
        },
    ];
    for change in changes {
        let mut policy = ordered();
        change(&mut policy);
        let started = std::time::Instant::now();
        let found = problems(&policy);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert!(
            found[0].starts_with("behavior.order.routes: "),
            "{found:#?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
    // Sixty-four unknown names are a bounded number of problems.
    let unknown = ordered_with(|p| order(p).first = names(64));
    assert!(problems(&unknown).len() <= 16);
}

#[test]
fn the_text_of_an_order_is_strict() {
    let parse = |text: &str| formats::parse(Format::Kdl, text).map(|_| ());
    let swap = |from: &str, to: &str| {
        assert!(ORDER.contains(from), "{from}");
        ORDER.replace(from, to)
    };
    assert!(parse(ORDER).is_ok());
    for (from, to) in [
        ("order gap=\"5m\" {", "order \"shop\" gap=\"5m\" {"),
        ("order gap=\"5m\" {", "order gap=300 {"),
        ("order gap=\"5m\" {", "order window=\"5m\" {"),
        ("first \"home\" \"catalog\"", "first"),
        ("first \"home\" \"catalog\"", "first \"home\" 7"),
        ("first \"home\" \"catalog\"", "first \"home\" weight=1"),
        ("after \"cart\" \"checkout\"", "after"),
        ("after \"cart\" \"checkout\"", "then \"cart\" \"checkout\""),
        (
            "after \"cart\" \"checkout\"",
            "after \"cart\" \"checkout\" {\n first \"home\"\n }",
        ),
        (
            "    signal \"unusual-order\" weight=40",
            "    order {\n first \"home\"\n }\n    signal \"unusual-order\" weight=40",
        ),
    ] {
        assert!(parse(&swap(from, to)).is_err(), "{to}");
    }
    // An unknown field of the other two forms is refused as well.
    let json = formats::serialize(Format::Json, &ordered()).unwrap();
    assert!(json.contains("\"gap\": \"5m\""), "{json}");
    let wrong = json.replace("\"gap\": \"5m\"", "\"gap\": \"5m\", \"learn\": true");
    assert!(formats::parse(Format::Json, &wrong).is_err());
}

/// The two blocks that the replicas of a proxy can share.
const SHARED: &str = r#"schema-version 1
behavior {
    BEHAVIOR
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50
}
scoring {
    mode "shadow"
    SCORING
    input "enumeration" weight=100
    stage enter=100 leave=10 {
        action "detect" reason="SCORE_SEEN"
    }
}
route "api" {
    match path-prefix="/api"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
"#;

fn shared(behavior: &str, scoring: &str) -> String {
    SHARED
        .replace("BEHAVIOR", behavior)
        .replace("SCORING", scoring)
}

#[test]
fn a_block_for_all_replicas_compiles_to_one_bit_and_changes_the_hash() {
    let global = "scope \"global\"";
    let mut hashes = Vec::new();
    for (behavior, scoring) in [("", ""), (global, ""), ("", global), (global, global)] {
        let policy = formats::parse(Format::Kdl, &shared(behavior, scoring)).unwrap();
        assert!(problems(&policy).is_empty());
        let compiled = compile(&policy, &fixtures()).unwrap();
        let block = compiled.behavior.as_ref().unwrap();
        let scores = compiled.scoring.as_ref().unwrap();
        assert_eq!(
            (block.global, scores.global),
            (!behavior.is_empty(), !scoring.is_empty())
        );
        let hash = policy_hash(&compiled).unwrap();
        // The same in the three forms of a policy.
        for format in [Format::Kdl, Format::Json, Format::Toml] {
            let text = formats::serialize(format, &policy).unwrap();
            let again = formats::parse(format, &text).unwrap();
            assert_eq!(again, policy, "{format:?}");
            let compiled = compile(&again, &fixtures()).unwrap();
            assert_eq!(policy_hash(&compiled).unwrap(), hash, "{format:?}");
        }
        let text = formats::serialize(Format::Kdl, &policy).unwrap();
        let written = text.matches("scope global").count();
        assert_eq!(
            written,
            usize::from(block.global) + usize::from(scores.global)
        );
        hashes.push(hash);
    }
    // Two replicas on two of these policies do not count for each other,
    // and the hash is what tells them.
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), 4);
}

#[test]
fn a_block_of_one_replica_is_what_it_was() {
    let plain = formats::parse(Format::Kdl, &shared("", "")).unwrap();
    let compiled = compile(&plain, &fixtures()).unwrap();
    // Neither the policy nor what it compiles to names the scope.
    for text in [
        formats::serialize(Format::Kdl, &plain).unwrap(),
        formats::serialize(Format::Json, &plain).unwrap(),
        formats::serialize(Format::Toml, &plain).unwrap(),
        serde_json::to_string(&compiled).unwrap(),
    ] {
        assert!(
            !text.contains("scope") && !text.contains("global"),
            "{text}"
        );
    }
    // `local` is the scope that a block has without the node.
    let local = "scope \"local\"";
    let named = formats::parse(Format::Kdl, &shared(local, local)).unwrap();
    assert_eq!(named, plain);
    // A compiled policy of before reads as one of a single replica.
    let json = serde_json::to_string(&compiled).unwrap();
    let again: ir::CompiledPolicy = serde_json::from_str(&json).unwrap();
    assert!(!again.behavior.unwrap().global && !again.scoring.unwrap().global);
}

#[test]
fn the_scope_of_a_block_is_one_of_two_words() {
    let parse = |behavior: &str, scoring: &str| {
        formats::parse(Format::Kdl, &shared(behavior, scoring)).map(|_| ())
    };
    assert!(parse("scope \"global\"", "scope \"global\"").is_ok());
    for wrong in [
        "scope",
        "scope \"fleet\"",
        "scope \"Global\"",
        "scope 1",
        "scope #true",
        "scope \"global\" \"local\"",
        "scope \"global\"\n    scope \"global\"",
        "scope \"global\" store=\"redis\"",
        "scope \"global\" {\n    }",
    ] {
        assert!(parse(wrong, "").is_err(), "behavior: {wrong}");
        assert!(parse("", wrong).is_err(), "scoring: {wrong}");
    }
    // The other two forms take the same two words.
    let policy = formats::parse(Format::Kdl, &shared("scope \"global\"", "")).unwrap();
    let json = formats::serialize(Format::Json, &policy).unwrap();
    assert!(json.contains("\"scope\": \"global\""), "{json}");
    for wrong in ["\"fleet\"", "true", "1", "null"] {
        let text = json.replace("\"scope\": \"global\"", &format!("\"scope\": {wrong}"));
        assert!(formats::parse(Format::Json, &text).is_err(), "{wrong}");
    }
}

// The signals of exploration.

/// A policy with one route that the block does not count and `routes`
/// that it does, and a block with `signals`.
fn exploring(routes: usize, signals: &str) -> Policy {
    let mut text = format!(
        "schema-version 1\nbehavior {{\n{signals}\n}}\nroute \"static\" {{\n    match host=\"api.example.com\" path-prefix=\"/static/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}}\n"
    );
    for at in 0..routes {
        text.push_str(&format!(
            "route \"r{at}\" {{\n    match host=\"api.example.com\" path=\"/v1/r{at}\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n    behavior role=\"api\"\n}}\n"
        ));
    }
    formats::parse(Format::Kdl, &text).unwrap()
}

const EXPLORING: &str = r#"    signal "route-sweep" weight=60
    signal "input-probing" weight=50
    signal "access-probing" weight=50
    signal "parameter-probing" weight=40"#;

#[test]
fn the_signals_of_exploration_compile_with_their_defaults_and_the_routes() {
    use ir::BehaviorSignalId::*;
    let policy = exploring(20, EXPLORING);
    assert!(problems(&policy).is_empty(), "{:#?}", problems(&policy));
    let compiled = compile(&policy, &fixtures()).unwrap();
    let b = compiled.behavior.unwrap();
    let found: Vec<_> = (b.signals.iter())
        .map(|s| (s.id, s.window_ticks, s.min_samples, s.distinct, s.weight))
        .collect();
    // A sweep is three fifths of the 20 routes that the block counts.
    assert_eq!(
        found,
        [
            (RouteSweep, 6_000, 16, Some(12), 60),
            (InputProbing, 3_000, 15, Some(3), 50),
            (AccessProbing, 3_000, 10, Some(6), 50),
            (ParameterProbing, 6_000, 40, Some(40), 40),
        ]
    );
    // The routes with a node, by their position: the first has none.
    assert_eq!(b.routes, (1..=20).collect::<Vec<u16>>());
    // They feed `bot` and `recon`, which are there without being named.
    let scores: Vec<_> = b.scores.iter().map(|score| score.id).collect();
    assert_eq!(
        scores,
        [ir::BehaviorScoreId::Bot, ir::BehaviorScoreId::Recon]
    );
    for id in [RouteSweep, InputProbing, AccessProbing, ParameterProbing] {
        let input = ir_scoring::ScoringInputId::named(id.name()).unwrap();
        assert!(input.behavior_signal(), "{}", id.name());
    }
    assert!(RouteSweep.one_client() && UnusualOrder.one_client());
    assert!(!InputProbing.one_client() && !ParameterProbing.one_client());
}

#[test]
fn a_sweep_needs_a_share_of_the_routes_and_no_more_than_there_are() {
    let sweep = |routes: usize, signal: &str| {
        let policy = exploring(routes, signal);
        let found = problems(&policy);
        assert!(found.is_empty(), "{routes}: {found:#?}");
        let compiled = compile(&policy, &fixtures()).unwrap();
        compiled.behavior.unwrap().signals[0].distinct
    };
    let plain = "    signal \"route-sweep\" weight=60";
    // Three fifths, rounded up, and eight at the least.
    for (routes, needs) in [(8, 8), (13, 8), (14, 9), (20, 12), (64, 39)] {
        assert_eq!(sweep(routes, plain), Some(needs), "{routes}");
    }
    // What the policy says, from two routes to all of them.
    let set = |distinct: u32| format!("    signal \"route-sweep\" distinct={distinct} weight=60");
    assert_eq!(sweep(7, &set(2)), Some(2));
    assert_eq!(sweep(7, &set(7)), Some(7));
    assert_eq!(sweep(64, &set(64)), Some(64));

    let at = "behavior.signals[route-sweep].distinct";
    // Fewer routes than the least that a sweep needs by itself.
    let few = exploring(7, plain);
    assert_problem(&few, at, "needs 8 different routes and the block counts 7");
    assert_problem(&few, at, "when `distinct` is not set");
    // More than the block counts, and one route.
    assert_problem(&exploring(8, &set(9)), at, "needs 9 different routes");
    assert_problem(&exploring(8, &set(1)), at, "1 is outside 2 to 64");
    // The other signal that counts routes.
    let input = "    signal \"input-probing\" weight=50";
    let at = "behavior.signals[input-probing].distinct";
    assert_problem(&exploring(2, input), at, "needs 3 different routes");
    assert!(problems(&exploring(3, input)).is_empty());
    let one = "    signal \"input-probing\" distinct=1 weight=50";
    assert!(problems(&exploring(1, one)).is_empty());
}

#[test]
fn a_sweep_is_counted_for_one_client() {
    let network = format!("    entity \"network\"\n{EXPLORING}");
    let policy = exploring(20, &network);
    let at = "behavior.signals[route-sweep]";
    assert_problem(&policy, at, "never for a network");
    for kind in ["ip", "subject"] {
        let block = format!("    entity \"network\"\n    entity \"{kind}\"\n{EXPLORING}");
        let found = problems(&exploring(20, &block));
        assert!(found.is_empty(), "{kind}: {found:#?}");
    }
    // The other three are counted for a network too.
    let rest = "    entity \"network\"\n    signal \"input-probing\" weight=50\n    signal \"access-probing\" weight=50\n    signal \"parameter-probing\" weight=40";
    assert!(problems(&exploring(20, rest)).is_empty());
}

#[test]
fn a_block_without_a_signal_that_counts_routes_is_what_it_was() {
    let compiled = compile(&base(), &fixtures()).unwrap();
    let b = compiled.behavior.unwrap();
    assert!(b.routes.is_empty());
    assert!(!serde_json::to_string(&b).unwrap().contains("\"routes\""));
    // A block with the signals that count paths and names has none either.
    let rest =
        "    signal \"access-probing\" weight=50\n    signal \"parameter-probing\" weight=40";
    let compiled = compile(&exploring(20, rest), &fixtures()).unwrap();
    assert!(compiled.behavior.unwrap().routes.is_empty());
    // The routes are part of the block, and so of the hash: a route with a
    // node that moves gives the bits of a cell another meaning.
    let moved = |from: usize| {
        let mut policy = exploring(20, "    signal \"route-sweep\" distinct=8 weight=60");
        let node = policy.routes[from].behavior.take();
        policy.routes[0].behavior = node;
        let compiled = compile(&policy, &fixtures()).unwrap();
        let routes = compiled.behavior.as_ref().unwrap().routes.clone();
        (routes, policy_hash(&compiled).unwrap())
    };
    let (first, second) = (moved(1), moved(2));
    assert_eq!(first.0[..2], [0, 2]);
    assert_eq!(second.0[..2], [0, 1]);
    assert_ne!(first.1, second.1);
}
