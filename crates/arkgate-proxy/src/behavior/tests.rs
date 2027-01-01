use super::*;
use arkgate_engine::body;

/// A login route and a block whose first firing enters the stage.
fn policy(window: &str) -> CompiledPolicy {
    let text = format!(
        r#"schema-version 1
behavior {{
    signal "auth-failure-burst" window="{window}" min-samples=10 weight=100
    signal "credential-stuffing" window="{window}" min-samples=10 distinct=5 weight=100
    signal "enumeration" window="{window}" min-samples=20 distinct=15 weight=100
    score "auth" {{
        stage enter=50 leave=20 {{
            action "detect" reason="BHV_AUTH_SEEN"
        }}
    }}
    score "recon" {{
        stage enter=50 leave=20 {{
            action "detect" reason="BHV_RECON_SEEN"
        }}
    }}
}}
route "login" {{
    match method="POST" path="/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {{
        max-bytes 8192
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }}
    behavior role="login" {{
        account json="/username" lowercase=#true
        failure-status 401 403
    }}
}}
route "api" {{
    match path="/api"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}}
"#
    );
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, &text).unwrap();
    arkgate_policy::compile::compile(&source, std::path::Path::new(".")).unwrap()
}

fn tracker(cells: u32) -> Tracker {
    Tracker::new(cells, Metrics::new().unwrap()).unwrap()
}

fn errors(tracker: &Tracker, cause: &str) -> bool {
    let text = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    text.contains(&format!(
        "arkgate_behavior_errors_total{{cause=\"{cause}\"}} 1\n"
    ))
}

fn node(policy: &CompiledPolicy, route: usize) -> &ir::RouteBehavior {
    policy.routes[route].behavior.as_ref().unwrap()
}

/// One failed login of `client` at `now`, and the stages it is in.
fn fails(tracker: &Tracker, policy: &CompiledPolicy, client: &str, now: Tick) -> Vec<String> {
    let seen = tracker.seen(client.parse().unwrap(), "/login", 0);
    let account = tracker.key.hash(TAG_ACCOUNT, &[b"synthetic-account"]);
    let said = tracker.observe(
        &seen,
        node(policy, 0),
        Some(account),
        (401, false, true),
        now,
    );
    said.unwrap().0
}

fn metric(tracker: &Tracker, series: &str) -> bool {
    let text = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    text.lines().any(|line| line == series)
}

#[test]
fn the_setting_has_the_range_of_the_table() {
    assert_eq!(cells(None), Ok(65_536));
    assert_eq!(cells(Some(1_024)), Ok(1_024));
    assert_eq!(cells(Some(1_048_576)), Ok(1_048_576));
    for outside in [0, 1_023, 1_048_577, u32::MAX] {
        let said = cells(Some(outside)).unwrap_err();
        assert_eq!(said, "behavior-cells is 1024 to 1048576 cells");
    }
}

#[test]
fn a_policy_without_the_block_has_no_table_and_observes_nothing() {
    let tracker = tracker(1_024);
    let source = "schema-version 1\n";
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, source).unwrap();
    let plain = arkgate_policy::compile::compile(&source, std::path::Path::new(".")).unwrap();
    tracker.retain(&plain);
    assert!(!tracker.active() && tracker.table.load().is_none());
    // Even a caller that asks anyway gets nothing and counts nothing.
    let with = policy("1m");
    let seen = tracker.seen("192.0.2.1".parse().unwrap(), "/login", 0);
    let said = tracker.observe(&seen, node(&with, 0), None, (401, false, true), 0);
    assert_eq!(said, None);
    assert_eq!(tracker.stats(), table::Stats::default());
}

#[test]
fn a_burst_enters_a_stage_and_another_client_is_not_touched() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    for now in 0..9 {
        assert!(fails(&tracker, &policy, "192.0.2.1", now).is_empty());
    }
    assert_eq!(fails(&tracker, &policy, "192.0.2.1", 9), ["BHV_AUTH_SEEN"]);
    // The stage shows on a later request of that client, whatever it is.
    let seen = tracker.seen("192.0.2.1".parse().unwrap(), "/api", 1);
    let said = tracker.observe(&seen, node(&policy, 1), None, (200, false, true), 10);
    assert_eq!(said.unwrap().0, ["BHV_AUTH_SEEN"]);
    assert!(fails(&tracker, &policy, "192.0.2.2", 10).is_empty());
    // An IPv6 client is its /64.
    for now in 0..9 {
        fails(&tracker, &policy, &format!("2001:db8:0:1::{now}"), now + 10);
    }
    assert!(fails(&tracker, &policy, "2001:db8:0:2::1", 20).is_empty());
    assert_eq!(
        fails(&tracker, &policy, "2001:db8:0:1::ffff", 20),
        ["BHV_AUTH_SEEN"]
    );
    assert_eq!(tracker.stats().cells(), 4);
}

/// A local answer of the proxy, such as a WAF block with 403, is no failed
/// sign-in. Only an answer from the upstream counts.
#[test]
fn a_local_answer_is_no_failed_sign_in() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    let seen = tracker.seen("192.0.2.9".parse().unwrap(), "/login", 0);
    let route = node(&policy, 0);
    let account = tracker.key.hash(TAG_ACCOUNT, &[b"synthetic-account"]);
    for now in 0..40 {
        let said = tracker.observe(&seen, route, Some(account), (403, false, false), now);
        assert_eq!(said, Some((vec![], None)));
    }
    let metrics = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    assert!(!metrics.contains("arkgate_behavior_signals_total"));
    assert!(!metrics.contains("arkgate_behavior_stages_total"));
    // The same client with ten upstream 403 answers does fire.
    for now in 40..49 {
        let said = tracker.observe(&seen, route, Some(account), (403, false, true), now);
        assert_eq!(said, Some((vec![], None)));
    }
    let said = tracker.observe(&seen, route, Some(account), (403, false, true), 49);
    assert_eq!(said.unwrap().0, ["BHV_AUTH_SEEN"]);
}

#[test]
fn a_reload_keeps_the_cells_of_an_unchanged_block_and_drops_the_others() {
    let (tracker, first) = (tracker(1_024), policy("1m"));
    tracker.retain(&first);
    for now in 0..10 {
        fails(&tracker, &first, "192.0.2.1", now);
    }
    // Another route, the same block: every cell stays.
    let mut other = first.clone();
    other.routes.pop();
    tracker.retain(&other);
    assert_eq!(fails(&tracker, &first, "192.0.2.1", 10), ["BHV_AUTH_SEEN"]);
    // Another window: the table is empty again, and as large as before.
    let second = policy("2m");
    tracker.retain(&second);
    assert_eq!(tracker.stats().cells(), 0);
    assert!(fails(&tracker, &second, "192.0.2.1", 11).is_empty());
    let capacity = |tracker: &Tracker| -> usize {
        let cells = tracker.table.load_full().unwrap();
        let shards = cells.shards.iter();
        shards.map(|shard| shard.lock().unwrap().capacity()).sum()
    };
    assert_eq!(capacity(&tracker), 1_024);
    // No block: no table, and every stage ends at once.
    let mut none = second.clone();
    none.behavior = None;
    tracker.retain(&none);
    assert!(!tracker.active());
}

#[test]
fn a_change_of_a_recorded_only_field_keeps_the_cells() {
    let tracked = tracker(1_024);
    let first = policy("1m");
    tracked.retain(&first);
    for now in 0..10 {
        fails(&tracked, &first, "192.0.2.1", now);
    }
    assert_eq!(tracked.stats().cells(), 1);
    let mut changed = first.clone();
    {
        let block = changed.behavior.as_mut().unwrap();
        block.mode = arkgate_engine::Mode::Enforce;
        block.on_error = ir::BehaviorError::Route;
        block.on_store_error = ir::BehaviorStoreError::Detect;
        block.scores[0].stages[0].reason = arkgate_engine::ReasonCode::new("BHV_OTHER").unwrap();
    }
    tracked.retain(&changed);
    assert_eq!(tracked.stats().cells(), 1);
    // The stage survived, and its record carries the new reason code.
    let seen = tracked.seen("192.0.2.1".parse().unwrap(), "/api", 1);
    let said = tracked.observe(&seen, node(&changed, 1), None, (200, false, true), 10);
    assert_eq!(said.unwrap().0, ["BHV_OTHER"]);

    // A change of a window, a weight or a stage threshold starts empty.
    for change in [
        |p: &mut CompiledPolicy| p.behavior.as_mut().unwrap().signals[0].weight = 99,
        |p: &mut CompiledPolicy| p.behavior.as_mut().unwrap().signals[0].window_ticks = 1_200,
        |p: &mut CompiledPolicy| p.behavior.as_mut().unwrap().scores[0].half_life_ticks = 12_000,
        |p: &mut CompiledPolicy| p.behavior.as_mut().unwrap().scores[0].stages[0].enter = 60,
    ] {
        let tracked = tracker(1_024);
        let first = policy("1m");
        tracked.retain(&first);
        for now in 0..10 {
            fails(&tracked, &first, "192.0.2.1", now);
        }
        assert_eq!(tracked.stats().cells(), 1);
        let mut changed = first;
        change(&mut changed);
        tracked.retain(&changed);
        assert_eq!(tracked.stats().cells(), 0);
    }
}

#[test]
fn a_flood_of_keys_stays_within_the_table() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    for client in 0..20_000u32 {
        let address = std::net::Ipv4Addr::from(client).to_string();
        fails(&tracker, &policy, &address, client / 100);
    }
    let stats = tracker.stats();
    assert!(stats.cells() <= 1_024 && stats.evicted > 0, "{stats:?}");
    assert_eq!(stats.refused, 0);
}

#[test]
fn a_panic_and_a_poisoned_lock_are_counted_and_nothing_else_happens() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    tracker
        .fail
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = tracker.seen("192.0.2.1".parse().unwrap(), "/login", 0);
    let observe =
        |seen: &Seen| tracker.observe(seen, node(&policy, 0), None, (401, false, true), 0);
    assert_eq!(observe(&seen), None);
    assert!(errors(&tracker, "panic"));
    tracker
        .fail
        .store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(observe(&seen), Some((vec![], None)));
    // A panic under the lock of one shard: that shard is left alone.
    let cells = tracker.table.load_full().unwrap();
    let shard = &cells.shards[Table::shard_of(&seen.entity)];
    let held = catch_unwind(AssertUnwindSafe(|| {
        let _held = shard.lock().unwrap();
        panic!("synthetic")
    }));
    assert!(held.is_err() && shard.is_poisoned());
    assert_eq!(observe(&seen), None);
    assert!(errors(&tracker, "lock"));
    let other = (2..255u8)
        .map(|last| tracker.seen(format!("192.0.2.{last}").parse().unwrap(), "/login", 0))
        .find(|other| Table::shard_of(&other.entity) != Table::shard_of(&seen.entity));
    assert_eq!(observe(&other.unwrap()), Some((vec![], None)));
}

#[test]
fn an_account_is_a_short_string_and_only_its_hash_is_kept() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    let route = &policy.routes[0];
    let node = route.behavior.as_ref().unwrap().account.as_ref().unwrap();
    let read = |text: &str| {
        let body = body::parse(
            route.body.as_ref().unwrap(),
            "application/json",
            text.as_bytes(),
        );
        tracker.account(node, &body.unwrap().unwrap())
    };
    let alice = read(r#"{"username":"Alice"}"#).unwrap();
    assert_eq!(read(r#"{"username":"alice","password":"x"}"#), Some(alice));
    assert_ne!(read(r#"{"username":"bob"}"#), Some(alice));
    assert!(!errors(&tracker, "account"));
    // The hash is keyed: another process gives another one.
    let elsewhere = self::tracker(1_024);
    let body = body::parse(
        route.body.as_ref().unwrap(),
        "application/json",
        br#"{"username":"alice"}"#,
    );
    assert_ne!(
        elsewhere.account(node, &body.unwrap().unwrap()),
        Some(alice)
    );
    let long = format!(r#"{{"username":"{}"}}"#, "a".repeat(MAX_ACCOUNT + 1));
    let longest = format!(r#"{{"username":"{}"}}"#, "a".repeat(MAX_ACCOUNT));
    assert!(read(&longest).is_some());
    for (number, text) in [
        r#"{"user":"alice"}"#,
        r#"{"username":7}"#,
        r#"{"username":""}"#,
        r#"{"username":["a"]}"#,
        &long,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(read(text), None, "{text}");
        let count = format!(
            "arkgate_behavior_errors_total{{cause=\"account\"}} {}\n",
            number + 1
        );
        assert!(
            String::from_utf8(tracker.metrics.render().unwrap())
                .unwrap()
                .contains(&count)
        );
    }
}

#[test]
fn the_record_names_the_signal_and_the_stage_and_nothing_of_the_client() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    let seen = tracker.seen("192.0.2.77".parse().unwrap(), "/login", 0);
    let account = tracker.key.hash(TAG_ACCOUNT, &[b"synthetic-account"]);
    let observe = |now| {
        tracker.observe(
            &seen,
            node(&policy, 0),
            Some(account),
            (401, false, true),
            now,
        )
    };
    for now in 0..9 {
        assert_eq!(observe(now), Some((vec![], None)));
    }
    let (reasons, record) = observe(9).unwrap();
    let text = serde_json::to_string(&record.unwrap()).unwrap();
    assert_eq!(
        text,
        r#"{"mode":"shadow","entity":"ip","scores":{"auth":50},"stage":{"score":"auth","level":1,"action":"detect","reason":"BHV_AUTH_SEEN"},"signals":[{"id":"auth-failure-burst","contribution":50,"confidence":50,"window_s":60,"evidence":{"samples":10}}]}"#
    );
    assert_eq!(reasons, ["BHV_AUTH_SEEN"]);
    // Afterwards the stage alone, as long as it holds.
    let (_, record) = observe(9).unwrap();
    let record = record.unwrap();
    assert!(record.signals.is_empty() && record.stage.is_some());
    for series in [
        r#"arkgate_behavior_signals_total{kind="ip",mode="shadow",signal="auth-failure-burst"} 1"#,
        r#"arkgate_behavior_stages_total{action="detect",kind="ip",mode="shadow",score="auth"} 1"#,
        "arkgate_behavior_seconds_count 11",
    ] {
        assert!(metric(&tracker, series), "{series}");
    }
    // No label and no field has the address, the account or a hash.
    let metrics = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    let hex = |hash: &Hashed| -> String {
        let bytes = hash.as_bytes().iter();
        bytes.map(|byte| format!("{byte:02x}")).collect()
    };
    for secret in [
        "192.0.2.77",
        "synthetic",
        &hex(&seen.entity)[..16],
        &hex(&account)[..16],
    ] {
        assert!(
            !metrics.contains(secret) && !text.contains(secret),
            "{secret}"
        );
    }
}

#[test]
fn the_largest_record_is_within_1600_bytes() {
    let reason = "B".repeat(64);
    let signal = |id| BehaviorSignalRecord {
        id,
        contribution: 100,
        confidence: 100,
        window_s: 86_400,
        evidence: BehaviorEvidence { samples: u32::MAX },
    };
    let record = BehaviorRecord {
        mode: "shadow",
        entity: "ip",
        scores: SCORES.into_iter().map(|score| (score, 1000)).collect(),
        stage: Some(BehaviorStageRecord {
            score: "recon",
            level: 4,
            action: "detect",
            reason,
        }),
        signals: SIGNALS.into_iter().map(signal).collect(),
        also: Vec::new(),
    };
    // Every signal at once, which no request can do: a failed sign-in is
    // no request for an object.
    let size = serde_json::to_string(&record).unwrap().len();
    assert!(size <= 1_600, "{size}");
    // Each other kind of client of the request adds at most as much.
    let other = |entity| crate::BehaviorAlso {
        entity,
        scores: record.scores.clone(),
        stage: record.stage.clone(),
        signals: record.signals.clone(),
    };
    let all = BehaviorRecord {
        also: vec![other("network"), other("subject")],
        ..record.clone()
    };
    let size = serde_json::to_string(&all).unwrap().len();
    assert!(size <= 3 * 1_600, "{size}");
}

#[test]
fn a_record_without_the_field_is_as_before() {
    let mode = crate::ListenerMode::Waf;
    let mut record = crate::AuditRecord::start(mode, "192.0.2.1".parse().unwrap(), "1-a".into());
    let plain = serde_json::to_string(&record).unwrap();
    assert!(plain.ends_with(r#""status":0}"#) && !plain.contains("behavior"));
    record.behavior = Some(BehaviorRecord {
        mode: "shadow",
        entity: "ip",
        scores: Default::default(),
        stage: None,
        signals: vec![],
        also: Vec::new(),
    });
    let with = serde_json::to_string(&record).unwrap();
    let field = r#","behavior":{"mode":"shadow","entity":"ip"}}"#;
    assert_eq!(with, format!("{}{field}", plain.strip_suffix('}').unwrap()));
}

#[test]
fn the_table_counts_what_it_drops() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    for client in 0..5_000u32 {
        let address = std::net::Ipv4Addr::from(client).to_string();
        fails(&tracker, &policy, &address, 0);
    }
    let text = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    let dropped = format!(
        "arkgate_behavior_evictions_total{{cause=\"capacity\",kind=\"all\"}} {}\n",
        tracker.stats().evicted
    );
    assert!(
        tracker.stats().evicted > 0 && text.contains(&dropped),
        "{text}"
    );
}

/// What an ingress on a dual-stack socket writes for an IPv4 client is
/// that client, and not one cell for all of them.
#[test]
fn a_mapped_address_is_its_ipv4_address() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    let entity = |client: &str| tracker.seen(client.parse().unwrap(), "/login", 0).entity;
    assert_eq!(entity("::ffff:192.0.2.1"), entity("192.0.2.1"));
    assert_ne!(entity("::ffff:192.0.2.1"), entity("::ffff:192.0.2.2"));
    // Five failures of one client and five of another are no burst.
    for now in 0..5 {
        assert!(fails(&tracker, &policy, "::ffff:192.0.2.1", now).is_empty());
        assert!(fails(&tracker, &policy, "::ffff:192.0.2.2", now).is_empty());
    }
    assert_eq!(tracker.stats().cells(), 2);
    // The two forms of one client are one cell.
    for now in 5..9 {
        assert!(fails(&tracker, &policy, "192.0.2.1", now).is_empty());
    }
    assert_eq!(
        fails(&tracker, &policy, "::ffff:192.0.2.1", 9),
        ["BHV_AUTH_SEEN"]
    );
    assert_eq!(tracker.stats().cells(), 2);
}

/// The limits of the `/64` rule, as the guide states them: no other form
/// that embeds an IPv4 address is read.
#[test]
fn nat64_and_ipv4_compatible_addresses_share_the_cell_of_their_64() {
    let tracker = tracker(1_024);
    let entity = |client: &str| tracker.seen(client.parse().unwrap(), "/login", 0).entity;
    assert_eq!(
        entity("64:ff9b::192.0.2.1"),
        entity("64:ff9b::198.51.100.7")
    );
    assert_ne!(entity("64:ff9b::192.0.2.1"), entity("192.0.2.1"));
    assert_eq!(entity("::192.0.2.1"), entity("::198.51.100.7"));
    assert_ne!(entity("::192.0.2.1"), entity("192.0.2.1"));
    // The loopback address is in that same /64, and a mapped one is not.
    assert_eq!(entity("::192.0.2.1"), entity("::1"));
    assert_ne!(entity("::192.0.2.1"), entity("::ffff:192.0.2.1"));
}

/// Forty failed sign-ins, each with a view of the page between them. A
/// request without an account is no sign-in, so it hides nothing and is
/// no error of the account.
#[test]
fn a_page_view_between_failed_logins_hides_nothing() {
    let (tracker, policy) = (tracker(1_024), policy("1m"));
    tracker.retain(&policy);
    let seen = tracker.seen("192.0.2.1".parse().unwrap(), "/login", 0);
    let mut staged = None;
    for attempt in 0..40u32 {
        let said = fails(&tracker, &policy, "192.0.2.1", attempt);
        staged = staged.or((!said.is_empty()).then_some(attempt));
        let view = tracker.observe(&seen, node(&policy, 0), None, (200, false, true), attempt);
        assert_eq!(view.unwrap().0, said);
    }
    assert_eq!(staged, Some(9));
    let text = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    assert!(!text.contains("cause=\"account\""), "{text}");
    // Views alone, and failures without an account, are nothing at all.
    for now in 0..40 {
        let seen = tracker.seen("192.0.2.2".parse().unwrap(), "/login", 0);
        for status in [200, 401] {
            let said = tracker.observe(&seen, node(&policy, 0), None, (status, false, true), now);
            assert_eq!(said, Some((vec![], None)));
        }
    }
}

/// The limit that the guide states: a client with fewer than 8 requests
/// is forgotten when new addresses fill the probation list between two of
/// them, and is not when they are few.
#[test]
fn a_flood_of_new_addresses_makes_the_table_forget_a_new_client() {
    for (flood, seen) in [(3u32, true), (512, false)] {
        let (tracker, policy) = (tracker(1_024), policy("1m"));
        tracker.retain(&policy);
        let mut staged = false;
        for attempt in 0..10u32 {
            staged |= !fails(&tracker, &policy, "192.0.2.1", 0).is_empty();
            for other in 0..flood {
                let other = std::net::Ipv4Addr::from(0x0a00_0000 + attempt * flood + other);
                fails(&tracker, &policy, &other.to_string(), 0);
            }
        }
        assert_eq!(staged, seen, "{flood}");
    }
}

#[test]
fn the_object_id_is_one_segment_or_one_query_value() {
    use ir::BehaviorObjectId::{Query, Segment};
    let query = vec![
        ("page".to_owned(), "2".to_owned()),
        ("id".to_owned(), "41".to_owned()),
        ("id".to_owned(), "42".to_owned()),
        ("empty".to_owned(), String::new()),
    ];
    let path = "/api/orders/1007/items";
    let of = |place: ir::BehaviorObjectId| super::object_text(&place, path, &query);
    assert_eq!(of(Segment(1)), Some("api"));
    assert_eq!(of(Segment(3)), Some("1007"));
    assert_eq!(of(Segment(4)), Some("items"));
    assert_eq!(of(Segment(5)), None);
    assert_eq!(of(Segment(0)), None);
    // The first value of the name, and never a name that is only similar.
    assert_eq!(of(Query("id".into())), Some("41"));
    assert_eq!(of(Query("ID".into())), None);
    assert_eq!(of(Query("empty".into())), None);
    assert_eq!(of(Query("none".into())), None);
    // An empty segment and an ID of more than 128 bytes are no ID.
    assert_eq!(super::object_text(&Segment(2), "/a//b", &[]), None);
    let long = format!("/{}", "9".repeat(129));
    assert_eq!(super::object_text(&Segment(1), &long, &[]), None);
    assert!(super::object_text(&Segment(1), &long[..129], &[]).is_some());
}

#[test]
fn an_id_of_digits_is_a_number() {
    assert_eq!(super::object_number("0"), Some(0));
    assert_eq!(super::object_number("007"), Some(7));
    assert_eq!(
        super::object_number("9999999999999999999"),
        Some(9_999_999_999_999_999_999)
    );
    for text in [
        "",
        "-1",
        "+1",
        "1.0",
        "0x10",
        "12a",
        "99999999999999999999",
        "１",
    ] {
        assert_eq!(super::object_number(text), None, "{text}");
    }
}

#[test]
fn the_same_id_on_two_routes_is_two_objects() {
    let tracker = Tracker::new(1024, Metrics::new().unwrap()).unwrap();
    let place = ir::BehaviorObjectId::Segment(2);
    let client = "203.0.113.9".parse().unwrap();
    let seen = |route| tracker.seen_at(client, ("/orders/42", &[]), route, Some(&place));
    let (one, same, other) = (seen(0), seen(0), seen(1));
    assert_eq!(one.object, same.object);
    assert_ne!(one.object, other.object);
    assert_eq!(one.object.unwrap().1, Some(42));
    assert!(tracker.seen(client, "/orders/42", 0).object.is_none());
}

// The kinds of client.

/// An api route, the three kinds of client with a factor of 2, a scan
/// signal and the sighting signal of a subject.
fn kinds() -> CompiledPolicy {
    let text = r#"schema-version 1
behavior {
    entity "ip"
    entity "network" factor=2
    entity "subject"
    signal "enumeration" window="1m" min-samples=4 distinct=2 weight=100
    signal "identity-change" window="1h" distinct=3 weight=100
    score "auth" {
        stage enter=50 leave=20 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
    }
    score "recon" {
        stage enter=50 leave=20 {
            action "detect" reason="BHV_RECON_SEEN"
        }
    }
}
route "api" {
    match path-prefix="/api"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
"#;
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, text).unwrap();
    arkgate_policy::compile::compile(&source, std::path::Path::new(".")).unwrap()
}

/// One request of `client` for `path` that the upstream answered with
/// `status`, with the subject of its token when it had one.
fn asks(
    tracker: &Tracker,
    policy: &CompiledPolicy,
    (client, path, status): (&str, &str, u16),
    subject: Option<&[u8]>,
    now: Tick,
) -> Counted {
    let seen = tracker.seen(client.parse().unwrap(), path, 0);
    let outcome = (status, false, true);
    let counted = tracker.observe_as(&seen, node(policy, 0), None, outcome, subject, now);
    counted.unwrap()
}

#[test]
fn a_scan_from_many_addresses_of_one_network_is_recorded_for_the_network() {
    let (tracker, policy) = (tracker(1_024), kinds());
    tracker.retain(&policy);
    // Eight addresses of one /24, one missing path each: no address has the
    // four answers of its own test, and the network has its eight.
    let mut last = None;
    for host in 1..=8u32 {
        let (client, path) = (format!("198.51.100.{host}"), format!("/api/{host}"));
        let counted = asks(&tracker, &policy, (&client, &path, 404), None, host);
        // Each of them is one more of what the scan signal counts.
        assert_eq!(counted.network_samples, ["enumeration"], "{host}");
        if host < 8 {
            assert_eq!(counted.record, None, "{host}");
        }
        last = Some(counted);
    }
    let counted = last.unwrap();
    assert_eq!(counted.reasons, ["BHV_RECON_SEEN"]);
    let text = serde_json::to_string(&counted.record.unwrap()).unwrap();
    // The address has nothing to say, so the record is the one of the
    // network and there is no `also`.
    assert_eq!(
        text,
        r#"{"mode":"shadow","entity":"network","scores":{"bot":50,"recon":50},"stage":{"score":"recon","level":1,"action":"detect","reason":"BHV_RECON_SEEN"},"signals":[{"id":"enumeration","contribution":50,"confidence":50,"window_s":60,"evidence":{"samples":8}}]}"#
    );
    // A request that found its page is no sample, and it still says that
    // its network is in a stage.
    let counted = asks(
        &tracker,
        &policy,
        ("198.51.100.9", "/api/home", 200),
        None,
        9,
    );
    assert!(counted.network_samples.is_empty());
    let record = counted.record.unwrap();
    assert_eq!((record.entity, record.signals.len()), ("network", 0));
    assert!(record.stage.is_some() && record.also.is_empty());
    // An address of another network knows nothing of it.
    let counted = asks(
        &tracker,
        &policy,
        ("203.0.113.9", "/api/home", 200),
        None,
        9,
    );
    assert_eq!((counted.record, counted.reasons.len()), (None, 0));

    let metrics = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    for series in [
        r#"arkgate_behavior_signals_total{kind="network",mode="shadow",signal="enumeration"} 1"#,
        r#"arkgate_behavior_stages_total{action="detect",kind="network",mode="shadow",score="recon"} 1"#,
    ] {
        assert!(metrics.contains(series), "{series}\n{metrics}");
    }
    assert!(!metrics.contains(r#"kind="ip",mode="shadow",signal="enumeration""#));
    // Ten addresses and two networks share the one table.
    assert_eq!(tracker.stats().cells(), 12);
}

#[test]
fn an_address_and_its_network_and_its_subject_are_one_record() {
    let (tracker, policy) = (tracker(1_024), kinds());
    tracker.retain(&policy);
    // One address scans alone: its own test at four, its network at eight.
    let subject: Option<&[u8]> = Some(b"synthetic-subject");
    let mut records = Vec::new();
    for at in 1..=8u32 {
        let path = format!("/api/{at}");
        let counted = asks(&tracker, &policy, ("198.51.100.7", &path, 404), subject, at);
        records.push(counted.record);
    }
    let fourth = records[3].clone().unwrap();
    // The address and the subject both had four: the record is of the
    // address, and the subject is in `also`.
    assert_eq!((fourth.entity, fourth.signals.len()), ("ip", 1));
    assert_eq!(fourth.also.len(), 1);
    assert_eq!(
        (fourth.also[0].entity, fourth.also[0].signals.len()),
        ("subject", 1)
    );
    assert_eq!(fourth.fired("ip").len(), 1);
    assert_eq!(fourth.fired("subject").len(), 1);
    assert!(fourth.fired("network").is_empty());
    // At the eighth the network fires, and the two others say their stage.
    let eighth = records[7].clone().unwrap();
    assert_eq!(eighth.entity, "ip");
    let kinds: Vec<&str> = eighth.also.iter().map(|other| other.entity).collect();
    assert_eq!(kinds, ["network", "subject"]);
    assert_eq!(eighth.fired("network").len(), 1);
    assert!(eighth.fired("ip").is_empty() && eighth.fired("subject").is_empty());
    assert!(eighth.also.iter().all(|other| other.stage.is_some()));
    // Nothing of the subject or of a hash is written.
    let text = serde_json::to_string(&eighth).unwrap();
    let seen = tracker.seen("198.51.100.7".parse().unwrap(), "/api/1", 0);
    let hex = |hashed: &Hashed| -> String {
        let bytes = hashed.as_bytes().iter();
        bytes.map(|byte| format!("{byte:02x}")).collect()
    };
    let subject_key = tracker.key.hash(TAG_SUBJECT, &[b"synthetic-subject"]);
    let network_key = tracker.network("198.51.100.7".parse().unwrap());
    let metrics = String::from_utf8(tracker.metrics.render().unwrap()).unwrap();
    for secret in [
        "synthetic-subject",
        &hex(&subject_key)[..16],
        &hex(&network_key)[..16],
        &hex(&seen.entity)[..16],
    ] {
        assert!(
            !text.contains(secret) && !metrics.contains(secret),
            "{secret}"
        );
    }
    for kind in ["ip", "network", "subject"] {
        let series = format!(
            r#"arkgate_behavior_signals_total{{kind="{kind}",mode="shadow",signal="enumeration"}} 1"#
        );
        assert!(metrics.contains(&series), "{series}\n{metrics}");
    }
}

#[test]
fn one_subject_from_many_networks_is_recorded_and_no_address_knows_it() {
    let (tracker, policy) = (tracker(1_024), kinds());
    tracker.retain(&policy);
    let subject: Option<&[u8]> = Some(b"synthetic-subject");
    // Two networks, many requests and many addresses: under the test of 3.
    for at in 0..40u32 {
        let client = format!("198.51.{}.{}", 100 + at % 2, 1 + at);
        let counted = asks(&tracker, &policy, (&client, "/api/me", 200), subject, at);
        assert_eq!(counted.record, None, "{at}");
    }
    // The third network. Two can share a bit of the set, so one more is
    // asked when the third did not settle it.
    let mut fired = None;
    for (at, client) in ["203.0.113.5", "192.0.2.5", "198.18.0.5"]
        .into_iter()
        .enumerate()
    {
        let counted = asks(
            &tracker,
            &policy,
            (client, "/api/me", 200),
            subject,
            50 + at as u32,
        );
        if let Some(record) = counted.record {
            assert_eq!(counted.reasons, ["BHV_AUTH_SEEN"]);
            fired = Some(record);
            break;
        }
    }
    let record = fired.expect("three to five networks are a change");
    assert_eq!(record.entity, "subject");
    assert_eq!(record.signals[0].id, "identity-change");
    assert_eq!(record.signals[0].window_s, 3_600);
    assert_eq!(record.scores.get("auth"), Some(&50));
    // The same travel without a token is nobody's.
    let (tracker, policy) = (self::tracker(1_024), kinds());
    tracker.retain(&policy);
    for at in 0..40u32 {
        let client = format!("198.{at}.100.1");
        let counted = asks(&tracker, &policy, (&client, "/api/me", 200), None, at);
        assert_eq!(counted.record, None);
    }
    // And a policy that does not count subjects has none, token or not.
    let (tracker, policy) = (self::tracker(1_024), self::policy("1m"));
    tracker.retain(&policy);
    for at in 0..40u32 {
        let client = format!("198.{at}.100.1");
        let seen = tracker.seen(client.parse().unwrap(), "/api", 0);
        let outcome = (200, false, true);
        let counted = tracker.observe_as(&seen, node(&policy, 1), None, outcome, subject, at);
        let counted = counted.unwrap();
        assert_eq!(counted.record, None);
        assert!(counted.network_samples.is_empty());
    }
    // Forty addresses and nothing else.
    assert_eq!(tracker.stats().cells(), 40);
}

#[test]
fn turning_a_kind_on_or_off_keeps_the_cells_and_a_factor_does_not() {
    let (tracker, policy) = (tracker(1_024), kinds());
    tracker.retain(&policy);
    for at in 1..=3u32 {
        let path = format!("/api/{at}");
        asks(&tracker, &policy, ("198.51.100.7", &path, 404), None, at);
    }
    // Without the subject: the three answers of the address stay, and the
    // fourth fires.
    let mut same = policy.clone();
    same.behavior.as_mut().unwrap().entities.subject = false;
    tracker.retain(&same);
    let counted = asks(&tracker, &same, ("198.51.100.7", "/api/4", 404), None, 4);
    assert_eq!(counted.record.unwrap().fired("ip").len(), 1);
    // Another factor is another threshold: every cell starts again.
    let mut other = same.clone();
    other.behavior.as_mut().unwrap().entities.network = Some(3);
    tracker.retain(&other);
    let counted = asks(&tracker, &other, ("198.51.100.7", "/api/5", 404), None, 5);
    assert_eq!(counted.record, None);
}

/// A shop of four routes with an order: a visit starts at home,
/// the catalog follows home and the cart follows the catalog. Nothing leads
/// to the export. The address and the subject are counted.
fn ordered() -> CompiledPolicy {
    let text = r#"schema-version 1
behavior {
    entity "ip"
    entity "network" factor=1
    entity "subject"
    order gap="1m" {
        first "home"
        after "home" "catalog"
        after "catalog" "catalog" "cart"
        after "export" "export"
    }
    signal "unusual-order" window="1m" min-samples=3 weight=100
    score "bot" {
        stage enter=50 leave=20 {
            action "detect" reason="BHV_BOT_SEEN"
        }
    }
}
route "home" {
    match path="/"
    upstream "app"
    on-engine-error "fail-closed"
}
route "catalog" {
    match path-prefix="/catalog"
    upstream "app"
    on-engine-error "fail-closed"
}
route "cart" {
    match path-prefix="/cart"
    upstream "app"
    on-engine-error "fail-closed"
}
route "export" {
    match path-prefix="/export"
    upstream "app"
    on-engine-error "fail-closed"
}
route "static" {
    match path-prefix="/static"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
"#;
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, text).unwrap();
    let (policy, warnings) =
        arkgate_policy::compile::compile_with_warnings(&source, std::path::Path::new(".")).unwrap();
    // Nothing leads to the export, and the compiler says so.
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    policy
}

/// One request of `client` on the route at `route` that the upstream
/// answered with 200.
fn visits(
    tracker: &Tracker,
    policy: &CompiledPolicy,
    (client, route): (&str, usize),
    subject: Option<&[u8]>,
    now: Tick,
) -> Counted {
    let seen = tracker.seen(client.parse().unwrap(), "/", route);
    let outcome = (200, false, true);
    let counted = tracker.observe_as(&seen, node(policy, route), None, outcome, subject, now);
    counted.unwrap()
}

#[test]
fn a_client_that_leaves_the_order_of_the_routes_is_recorded() {
    let (tracker, policy) = (tracker(1_024), ordered());
    tracker.retain(&policy);
    let (home, catalog, cart, export, plain) = (0, 1, 2, 3, 4);
    // A visitor: home, the catalog twice and the cart. Nothing to record.
    for (at, route) in [home, catalog, catalog, cart].into_iter().enumerate() {
        let counted = visits(&tracker, &policy, ("198.51.100.1", route), None, at as Tick);
        assert_eq!((counted.record, counted.reasons.len()), (None, 0), "{at}");
    }
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="ip",order="usual"} 4"#
    ));
    assert!(!metric(&tracker, r#"order="unusual""#));
    // A script: the cart, the export and the cart again. Nothing leads
    // from one to the other, so the third request out of order fires, and
    // the stage of `bot` is entered.
    let mut last = None;
    for (at, route) in [cart, export, cart].into_iter().enumerate() {
        let counted = visits(
            &tracker,
            &policy,
            ("203.0.113.9", route),
            None,
            10 + at as Tick,
        );
        if at < 2 {
            assert_eq!(counted.record, None, "{at}");
        }
        // The order is of an address and of a subject, never of a network.
        assert!(counted.network_samples.is_empty());
        last = Some(counted);
    }
    let counted = last.unwrap();
    assert_eq!(counted.reasons, ["BHV_BOT_SEEN"]);
    let record = serde_json::to_value(counted.record.unwrap()).unwrap();
    assert_eq!(record["entity"], "ip");
    assert_eq!(record["signals"][0]["id"], "unusual-order");
    assert_eq!(record["signals"][0]["evidence"]["samples"], 3);
    assert_eq!(record["stage"]["reason"], "BHV_BOT_SEEN");
    // The record names no route and no path: the event has its own route.
    let text = record.to_string();
    for word in ["export", "cart", "203.0.113"] {
        assert!(!text.contains(word), "{word}: {text}");
    }
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_signals_total{kind="ip",mode="shadow",signal="unusual-order"} 1"#
    ));
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="ip",order="unusual"} 3"#
    ));
    assert!(!metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="network""#
    ));
    // A route that the order does not name is counted for the other
    // signals and is no step of a visit.
    visits(&tracker, &policy, ("198.51.100.1", plain), None, 20);
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="ip",order="usual"} 4"#
    ));
}

#[test]
fn the_order_of_a_subject_is_its_own_whatever_address_it_comes_from() {
    let (tracker, policy) = (tracker(1_024), ordered());
    tracker.retain(&policy);
    let (home, catalog, cart) = (0, 1, 2);
    // One signed-in person on the way: each request from another address.
    // No address has a visit, and the subject has one that is in order.
    let walk = [home, catalog, catalog, cart, home, catalog, cart];
    let mut fired = Vec::new();
    for (at, route) in walk.into_iter().enumerate() {
        let client = format!("198.51.{at}.7");
        let counted = visits(
            &tracker,
            &policy,
            (&client, route),
            Some(b"alice"),
            at as Tick,
        );
        fired.push(counted.record.is_some());
    }
    // Each address but the ones that ask for home starts where no visit
    // starts, once: one request out of order is far below the least.
    assert_eq!(fired, [false; 7]);
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="subject",order="usual"} 7"#
    ));
    assert!(!metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="subject",order="unusual"}"#
    ));
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="ip",order="unusual"} 5"#
    ));
}

#[test]
fn a_new_order_keeps_the_cells_and_forgets_the_visits() {
    let (tracker, policy) = (tracker(1_024), ordered());
    tracker.retain(&policy);
    let (home, catalog, cart) = (0, 1, 2);
    visits(&tracker, &policy, ("198.51.100.1", home), None, 1);
    visits(&tracker, &policy, ("198.51.100.1", catalog), None, 2);
    let cells = tracker.stats().cells();
    assert!(cells > 0);
    // The same order with one more step: the table stays and so does the
    // visit, because the list of routes is the same.
    let mut wider = policy.clone();
    let order = wider.behavior.as_mut().unwrap().order.as_mut().unwrap();
    order.first |= 1 << 2;
    tracker.retain(&wider);
    assert_eq!(tracker.stats().cells(), cells);
    visits(&tracker, &wider, ("198.51.100.1", cart), None, 3);
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="ip",order="usual"} 3"#
    ));
    // An order over another list of routes: the table stays, and the
    // places that a cell remembers are not read as places of the new list.
    let mut other = policy.clone();
    other
        .behavior
        .as_mut()
        .unwrap()
        .order
        .as_mut()
        .unwrap()
        .mark ^= 0x5a5a;
    tracker.retain(&other);
    assert_eq!(tracker.stats().cells(), cells);
    visits(&tracker, &other, ("198.51.100.1", cart), None, 4);
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_hops_total{kind="ip",order="unusual"} 1"#
    ));
}

/// A replica of a fleet of `replicas` with the key that all of them have,
/// and whether its store answers.
fn replica(replicas: u32, online: bool) -> Tracker {
    let metrics = Metrics::new().unwrap();
    let keys = crate::share::Keys::of(b"synthetic key of a fleet of proxies, 48 bytes...").unwrap();
    let share = Arc::new(Share::new(&keys, metrics.clone()));
    share.set(true, online);
    Tracker::shared(1_024, metrics, keys.hash, share, replicas)
}

/// The same policy for all replicas of a fleet.
fn global(mut policy: CompiledPolicy) -> CompiledPolicy {
    policy.behavior.as_mut().unwrap().global = true;
    policy
}

/// What `from` tells of a request, counted by `to`.
fn passes(counted: &Counted, to: &Tracker, now: Tick) -> Learned {
    let told = counted.told.expect("a block that the replicas share tells");
    to.learn(&told.cells, &told.seen, now)
}

#[test]
fn two_replicas_read_the_walk_of_one_client_as_one_visit() {
    let policy = global(ordered());
    let (a, b) = (replica(2, true), replica(2, true));
    a.retain(&policy);
    b.retain(&policy);
    let (home, catalog, cart, export) = (0, 1, 2, 3);
    let visitor = "198.51.100.1";
    // A visitor whose requests arrive in turn on the two replicas: home,
    // the catalog twice and the cart. Each replica hears of the requests
    // of the other one, so each sees the whole visit and nothing out of
    // order.
    for (at, route) in [home, catalog, catalog, cart].into_iter().enumerate() {
        let (here, there) = if at % 2 == 0 { (&a, &b) } else { (&b, &a) };
        let counted = visits(here, &policy, (visitor, route), None, at as Tick);
        assert_eq!((&counted.record, counted.reasons.len()), (&None, 0), "{at}");
        assert_eq!(passes(&counted, there, at as Tick), Learned::default());
    }
    for tracker in [&a, &b] {
        assert!(metric(
            tracker,
            r#"arkgate_behavior_hops_total{kind="ip",order="usual"} 4"#
        ));
        assert!(!metric(tracker, r#"order="unusual""#));
    }
    // Without the word of the other one, the replica that gets the catalog
    // first has never seen the home page of that client.
    let (alone, other) = (replica(2, true), replica(2, true));
    alone.retain(&policy);
    other.retain(&policy);
    visits(&other, &policy, ("198.51.100.2", home), None, 0);
    visits(&alone, &policy, ("198.51.100.2", catalog), None, 1);
    assert!(metric(
        &alone,
        r#"arkgate_behavior_hops_total{kind="ip",order="unusual"} 1"#
    ));

    // A script that spreads its requests: the cart here, the export there
    // and the cart here again. No replica has three of them, and each
    // knows of three: the signal fires on the one that answered the third,
    // and on the other one when it hears of it.
    let script = "203.0.113.9";
    let first = visits(&a, &policy, (script, cart), None, 10);
    assert_eq!(passes(&first, &b, 10), Learned::default());
    let second = visits(&b, &policy, (script, export), None, 11);
    assert_eq!(
        (&second.record, passes(&second, &a, 11)),
        (&None, Learned::default())
    );
    let third = visits(&a, &policy, (script, cart), None, 12);
    let record = serde_json::to_value(third.record.as_ref().unwrap()).unwrap();
    assert_eq!(record["signals"][0]["id"], "unusual-order");
    assert_eq!(record["signals"][0]["evidence"]["samples"], 3);
    let learned = passes(&third, &b, 12);
    let order = 1u16 << (ir::BehaviorSignalId::UnusualOrder as usize);
    assert_eq!(learned.fired, [order, 0, 0]);
    for tracker in [&a, &b] {
        assert!(metric(
            tracker,
            r#"arkgate_behavior_signals_total{kind="ip",mode="shadow",signal="unusual-order"} 1"#
        ));
    }
}

#[test]
fn a_request_is_told_with_the_cells_that_counted_it() {
    let policy = ordered();
    // A block of one replica tells nothing.
    let local = replica(2, true);
    local.retain(&policy);
    let counted = visits(&local, &policy, ("198.51.100.1", 0), Some(b"alice"), 0);
    assert_eq!(counted.told, None);
    // A block for all replicas tells the cell of each kind of client that
    // the request has and the policy counts, and what the request was.
    let policy = global(policy);
    let tracker = replica(2, true);
    tracker.retain(&policy);
    let with = visits(&tracker, &policy, ("198.51.100.1", 1), Some(b"alice"), 0);
    let told = with.told.unwrap();
    assert!(told.cells.iter().all(Option::is_some));
    assert_eq!(
        (told.seen.route, told.seen.network),
        (Some(1), told.cells[1])
    );
    assert_eq!((told.seen.login, told.seen.not_found), (None, None));
    let without = visits(&tracker, &policy, ("198.51.100.1", 1), None, 1);
    let cells = without.told.unwrap().cells;
    assert_eq!(
        (cells[0], cells[1], cells[2]),
        (told.cells[0], told.cells[1], None)
    );
    // A tracker of a process without the key has nobody to tell.
    let single = tracker_of(&policy);
    assert_eq!(
        visits(&single, &policy, ("198.51.100.1", 1), None, 0).told,
        None
    );
}

fn tracker_of(policy: &CompiledPolicy) -> Tracker {
    let tracker = tracker(1_024);
    tracker.retain(policy);
    tracker
}

#[test]
fn what_is_told_counts_only_where_the_policy_shares_and_counts_the_kind() {
    let shared = global(ordered());
    let from = replica(2, true);
    from.retain(&shared);
    let counted = visits(&from, &shared, ("203.0.113.9", 2), Some(b"alice"), 0);
    let told = counted.told.unwrap();
    // A replica whose block is of one replica counts nothing of it.
    let local = replica(2, true);
    local.retain(&ordered());
    assert_eq!(local.learn(&told.cells, &told.seen, 0), Learned::default());
    assert_eq!(local.stats().cells(), 0);
    // A replica without the block has no table to count in.
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, "schema-version 1\n");
    let plain = arkgate_policy::compile::compile(&source.unwrap(), std::path::Path::new("."));
    let none = replica(2, true);
    none.retain(&plain.unwrap());
    assert_eq!(none.learn(&told.cells, &told.seen, 0), Learned::default());
    // A policy that counts the address alone takes the cell of the address
    // and leaves the two others out.
    let mut narrow = shared.clone();
    narrow.behavior.as_mut().unwrap().entities = ir::BehaviorEntities::default();
    let one = replica(2, true);
    one.retain(&narrow);
    one.learn(&told.cells, &told.seen, 0);
    assert_eq!(one.stats().cells(), 1);
    // The policy of the sender: three cells.
    let all = replica(2, true);
    all.retain(&shared);
    all.learn(&told.cells, &told.seen, 0);
    assert_eq!(all.stats().cells(), 3);
    // A record with no cell at all.
    assert_eq!(all.learn(&[None; 3], &told.seen, 0), Learned::default());
    assert_eq!(all.stats().cells(), 3);
}

/// The failed sign-in at which the burst fires for a client, of 12.
fn fires_at(tracker: &Tracker, policy: &CompiledPolicy, client: &str) -> Option<usize> {
    (1..=12).find(|at| !fails(tracker, policy, client, *at as Tick).is_empty())
}

#[test]
fn a_replica_that_counts_alone_divides_its_thresholds() {
    let shared = global(policy("1m"));
    let start = |replicas: u32, online: bool, policy: &CompiledPolicy| {
        let tracker = replica(replicas, online);
        tracker.retain(policy);
        tracker
    };
    // The store answers: each replica has the requests of all, and the
    // threshold is the one of the policy.
    assert_eq!(
        fires_at(&start(2, true, &shared), &shared, "192.0.2.1"),
        Some(10)
    );
    // The store is away: each of two replicas has half of them.
    assert_eq!(
        fires_at(&start(2, false, &shared), &shared, "192.0.2.1"),
        Some(5)
    );
    // Ten by three, rounded up.
    assert_eq!(
        fires_at(&start(3, false, &shared), &shared, "192.0.2.1"),
        Some(4)
    );
    assert_eq!(
        fires_at(&start(64, false, &shared), &shared, "192.0.2.1"),
        Some(1)
    );
    // One replica has all of them, with or without a store.
    assert_eq!(
        fires_at(&start(1, false, &shared), &shared, "192.0.2.1"),
        Some(10)
    );
    // `local-full` and `detect` keep the thresholds of the policy.
    for kept in [
        ir::BehaviorStoreError::LocalFull,
        ir::BehaviorStoreError::Detect,
    ] {
        let mut full = shared.clone();
        full.behavior.as_mut().unwrap().on_store_error = kept;
        assert_eq!(
            fires_at(&start(2, false, &full), &full, "192.0.2.1"),
            Some(10)
        );
    }
    // A block of one replica never divides: it never had a store.
    let local = policy("1m");
    assert_eq!(
        fires_at(&start(2, false, &local), &local, "192.0.2.1"),
        Some(10)
    );
    // The store comes back, and the threshold with it: the same cells.
    let tracker = start(2, false, &shared);
    for at in 1..=4 {
        assert!(fails(&tracker, &shared, "192.0.2.7", at).is_empty());
    }
    tracker.share.as_ref().unwrap().set(true, true);
    for at in 5..=9 {
        assert!(fails(&tracker, &shared, "192.0.2.7", at).is_empty(), "{at}");
    }
    assert!(!fails(&tracker, &shared, "192.0.2.7", 10).is_empty());
}

#[test]
fn replicas_with_one_key_give_a_client_one_cell() {
    let (a, b) = (replica(2, true), replica(2, true));
    let client: IpAddr = "198.51.100.1".parse().unwrap();
    let (one, other) = (a.seen(client, "/login", 0), b.seen(client, "/login", 0));
    assert_eq!((one.entity, one.path), (other.entity, other.path));
    assert_eq!(a.network(client), b.network(client));
    // A process that drew its key has cells of its own.
    let drawn = tracker(1_024);
    assert_ne!(drawn.seen(client, "/login", 0).entity, one.entity);
}

// Exploration.

/// Twelve routes that the block counts and the four signals with small
/// thresholds, each of which enters a stage with its first firing.
fn exploring(signals: &str) -> CompiledPolicy {
    let mut text = format!(
        r#"schema-version 1
behavior {{
{signals}
    score "recon" {{
        stage enter=20 leave=5 {{
            action "detect" reason="BHV_RECON_SEEN"
        }}
    }}
}}
"#
    );
    for at in 0..12 {
        text.push_str(&format!(
            "route \"r{at}\" {{\n    match path=\"/api/r{at}\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n    behavior role=\"api\"\n}}\n"
        ));
    }
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, &text).unwrap();
    arkgate_policy::compile::compile(&source, std::path::Path::new(".")).unwrap()
}

const EXPLORING: &str = r#"    signal "route-sweep" window="10m" min-samples=8 distinct=8 weight=60
    signal "input-probing" window="5m" min-samples=6 distinct=3 weight=50
    signal "access-probing" window="5m" min-samples=6 distinct=4 weight=50
    signal "parameter-probing" window="10m" min-samples=20 distinct=20 weight=40"#;

/// One request of `client` on the route `route` with `query` that the
/// upstream answered with `status`, and the signals that fired at it.
fn explores(
    tracker: &Tracker,
    policy: &CompiledPolicy,
    client: &str,
    (route, query): (usize, &[&str]),
    status: u16,
) -> Vec<&'static str> {
    let path = format!("/api/r{route}");
    let query: Vec<(String, String)> = (query.iter())
        .map(|name| ((*name).to_owned(), "1".to_owned()))
        .collect();
    let seen = tracker.seen_at(client.parse().unwrap(), (&path, &query), route, None);
    let outcome = (status, false, true);
    let counted = tracker.observe_as(&seen, node(policy, route), None, outcome, None, 10);
    let record = counted.unwrap().record;
    record.map_or_else(Vec::new, |record| {
        record.signals.iter().map(|signal| signal.id).collect()
    })
}

#[test]
fn a_client_that_maps_the_routes_is_recorded_and_one_that_uses_a_few_is_not() {
    let policy = exploring(EXPLORING);
    let tracker = tracker(1_024);
    tracker.retain(&policy);
    // A person on three routes, again and again.
    for request in 0..60 {
        let fired = explores(&tracker, &policy, "192.0.2.1", (request % 3, &[]), 200);
        assert!(fired.is_empty(), "{request}: {fired:?}");
    }
    // A client that takes one route after the other fires at the eighth.
    let mut fired = Vec::new();
    for route in 0..12 {
        fired.push(explores(&tracker, &policy, "192.0.2.2", (route, &[]), 200));
    }
    assert!(fired[..7].iter().all(Vec::is_empty), "{fired:?}");
    assert_eq!(fired[7], ["route-sweep"]);
    assert!(metric(
        &tracker,
        r#"arkgate_behavior_signals_total{kind="ip",mode="shadow",signal="route-sweep"} 1"#
    ));
}

#[test]
fn refused_input_and_forbidden_paths_are_recorded_by_what_the_upstream_said() {
    let policy = exploring(EXPLORING);
    let tracker = tracker(1_024);
    tracker.retain(&policy);
    // What the application refused on three routes: six answers.
    let mut fired = Vec::new();
    for request in 0..6 {
        fired.extend(explores(
            &tracker,
            &policy,
            "192.0.2.1",
            (request % 3, &[]),
            422,
        ));
    }
    assert_eq!(fired, ["input-probing"]);
    // The same statuses from the proxy itself say nothing of the client.
    for request in 0..12 {
        let path = format!("/api/r{}", request % 3);
        let seen = tracker.seen("192.0.2.2".parse().unwrap(), &path, request % 3);
        let outcome = (400, false, false);
        let counted =
            tracker.observe_as(&seen, node(&policy, request % 3), None, outcome, None, 10);
        assert_eq!(counted.unwrap().record, None, "{request}");
    }
    // Answers 403 over six routes, which are six paths.
    let mut fired = Vec::new();
    for route in 0..6 {
        fired.extend(explores(&tracker, &policy, "192.0.2.3", (route, &[]), 403));
    }
    assert_eq!(fired, ["access-probing"]);
}

#[test]
fn the_names_of_parameters_are_counted_as_hashes_and_only_for_the_signal() {
    let policy = exploring(EXPLORING);
    let tracker = tracker(1_024);
    tracker.retain(&policy);
    let pairs = |names: &[String]| -> Vec<(String, String)> {
        names
            .iter()
            .map(|name| (name.clone(), "1".to_owned()))
            .collect()
    };
    let names = |count: usize| -> Vec<String> { (0..count).map(|n| format!("p{n}")).collect() };
    // One bit for each name, the same for the same name, and none without
    // a query.
    assert!(tracker.names(&[]).is_empty());
    let few = tracker.names(&pairs(&names(5)));
    assert_eq!(few.bits().len(), 5);
    assert_eq!(few, tracker.names(&pairs(&names(5))));
    assert_eq!(few.bits()[..2], tracker.names(&pairs(&names(2))).bits()[..]);
    // A long name is its first 64 bytes.
    let long = "n".repeat(64);
    let longer = format!("{long}-and-more");
    let one = |name: &str| tracker.names(&pairs(&[name.to_owned()]));
    assert_eq!(one(&long), one(&longer));
    // More names than are counted: 16 of them, from another place for
    // each request, so every name is counted before long.
    let many = pairs(&names(40));
    let mut seen = std::collections::HashSet::new();
    for _ in 0..40 {
        let run = tracker.names(&many);
        assert_eq!(run.bits().len(), 16);
        seen.extend(run.bits().iter().copied());
    }
    let all: std::collections::HashSet<u8> = (many.iter())
        .map(|(name, _)| tracker.key.hash(TAG_NAME, &[name.as_bytes()]).as_bytes()[15] & 0x7f)
        .collect();
    assert_eq!(seen, all);
    // A client that tries new names with each request is recorded.
    let mut fired = Vec::new();
    for request in 0..6 {
        let tried: Vec<String> = (0..8).map(|n| format!("try-{request}-{n}")).collect();
        let tried: Vec<&str> = tried.iter().map(String::as_str).collect();
        fired.extend(explores(&tracker, &policy, "192.0.2.1", (0, &tried), 200));
    }
    assert_eq!(fired, ["parameter-probing"]);
    // An application with the same names in every request is not.
    for request in 0..60 {
        let fired = explores(
            &tracker,
            &policy,
            "192.0.2.2",
            (0, &["q", "page", "sort"]),
            200,
        );
        assert!(fired.is_empty(), "{request}: {fired:?}");
    }
    // A policy without the signal hashes no name.
    let plain =
        exploring("    signal \"route-sweep\" window=\"10m\" min-samples=8 distinct=8 weight=60");
    let other = self::tracker(1_024);
    other.retain(&plain);
    assert!(other.names(&pairs(&names(5))).is_empty());
}

#[test]
fn other_routes_with_a_node_start_the_cells_again() {
    let policy = exploring(EXPLORING);
    let tracker = tracker(1_024);
    tracker.retain(&policy);
    for route in 0..7 {
        explores(&tracker, &policy, "192.0.2.1", (route, &[]), 200);
    }
    // The same block again keeps what was counted: the eighth route fires.
    tracker.retain(&exploring(EXPLORING));
    assert_eq!(
        explores(&tracker, &policy, "192.0.2.1", (7, &[]), 200),
        ["route-sweep"]
    );
    // A route that loses its node gives every later route another bit, so
    // the cells start again.
    let mut fewer = exploring(EXPLORING);
    fewer.routes[0].behavior = None;
    fewer.behavior.as_mut().unwrap().routes.remove(0);
    assert!(!same_cells(
        policy.behavior.as_ref().unwrap(),
        fewer.behavior.as_ref().unwrap()
    ));
    tracker.retain(&fewer);
    assert_eq!(tracker.stats().cells(), 0);
}
