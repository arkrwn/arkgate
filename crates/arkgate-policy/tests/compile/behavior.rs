//! The `behavior` block of ADR 0051: defaults, every bound at its limit and
//! one beyond, and the hash.

use arkgate_config::{Format, formats};
use arkgate_engine::ir::Behavior as Limits;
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
