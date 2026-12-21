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
        r#"arkgate_behavior_signals_total{mode="shadow",signal="auth-failure-burst"} 1"#,
        r#"arkgate_behavior_stages_total{action="detect",mode="shadow",score="auth"} 1"#,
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
fn the_largest_record_is_within_1024_bytes() {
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
    };
    let size = serde_json::to_string(&record).unwrap().len();
    assert!(size <= 1_024, "{size}");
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
        "arkgate_behavior_evictions_total{{cause=\"capacity\",kind=\"ip\"}} {}\n",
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
