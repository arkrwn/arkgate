//! The third stage of the flows in the proxy: the counts in the table, the guard, the facts
//! between replicas and the asks of the store. Hostile inputs first.

use super::*;
use crate::flow::share::{Answer, Ask, Fact};
use std::sync::atomic::AtomicU64;

/// A sign-in: a step with 2 tries, two steps that run once, and one that
/// can be sent again.
const LOGIN: &str = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    strikes 2
    step "start" route="start"
    step "confirm" route="confirm" { after "start"; tries 2 }
    step "pay" route="pay" { after "confirm"; once }
    step "submit" route="submit" { after "pay"; once; end; success 201 }
    step "cancel" route="cancel" { after "start" }
}
"#;

/// The same for all replicas, with `more` as further lines of the flow.
fn global(more: &str) -> String {
    LOGIN
        .replacen("strikes 2", &format!("scope \"global\"\n    {more}"), 1)
        .replace("\n    \n", "\n")
}

fn go(asked: &(Decision, AuditRecord)) {
    assert!(matches!(asked.0, Decision::Go(_)), "{:?}", asked.1.flow);
}

/// A request that the upstream answers with a status that is no success.
fn fail(bench: &Bench, route: &str, ticket: &str) {
    let asked = bench.ask(route, Some(ticket));
    go(&asked);
    let (header, audit) = bench.answer_at(asked, 401, NOW);
    assert!(!audit.flow.unwrap().completed);
    assert!(cookie(&header, "checkout").is_none());
}

fn exhausted(asked: &(Decision, AuditRecord)) {
    refused(asked, 403, "exhausted", "FLOW_EXHAUSTED");
}

#[test]
fn the_table_counts_the_tries_of_a_step_whatever_the_upstream_answers() {
    let bench = Bench::new(LOGIN);
    let started = bench.step("start", None, 200);
    fail(&bench, "confirm", &started);
    fail(&bench, "confirm", &started);
    // One more than the step allows, and it stays refused.
    for _ in 0..5 {
        exhausted(&bench.ask("confirm", Some(&started)));
    }
    // Five refusals are no strike: the journey is not locked at 2, and a
    // step without tries still passes.
    go(&bench.ask("cancel", Some(&started)));
    // Another journey has tries of its own.
    let other = bench.step("start", None, 200);
    go(&bench.ask("confirm", Some(&other)));
}

#[test]
fn the_right_answer_at_the_last_try_completes_the_step_and_no_ticket_brings_tries_back() {
    let bench = Bench::new(LOGIN);
    let started = bench.step("start", None, 200);
    fail(&bench, "confirm", &started);
    let confirmed = bench.step("confirm", Some(&started), 200);
    // The journey goes on.
    go(&bench.ask("pay", Some(&confirmed)));
    // The count is in the table and not in a ticket: neither the new
    // ticket nor the old one has a try left.
    exhausted(&bench.ask("confirm", Some(&confirmed)));
    exhausted(&bench.ask("confirm", Some(&started)));
}

#[test]
fn a_request_that_another_cause_refuses_uses_no_try() {
    let flow = LOGIN
        .replace("strikes 2\n", "")
        .replace("after \"confirm\"; once", "after \"confirm\"; tries 1");
    let bench = Bench::new(&flow);
    let started = bench.step("start", None, 200);
    for _ in 0..4 {
        let asked = bench.ask("pay", Some(&started));
        refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    }
    let confirmed = bench.step("confirm", Some(&started), 200);
    // The one try of the step is still there.
    fail(&bench, "pay", &confirmed);
    exhausted(&bench.ask("pay", Some(&confirmed)));
}

#[test]
fn a_budget_ends_a_journey_and_an_entry_step_starts_the_next() {
    let flow = LOGIN
        .replace("strikes 2", "budget 3")
        .replace("; tries 2", "");
    let bench = Bench::new(&flow);
    let started = bench.step("start", None, 200);
    // The request that started the journey is not one of the three.
    let one = bench.step("confirm", Some(&started), 200);
    let two = bench.step("confirm", Some(&one), 200);
    fail(&bench, "cancel", &two);
    for (route, ticket) in [("confirm", &two), ("cancel", &two), ("pay", &two)] {
        exhausted(&bench.ask(route, Some(ticket)));
    }
    // An older ticket of the journey has no request left either.
    exhausted(&bench.ask("confirm", Some(&started)));
    // The entry step leaves the journey behind and starts a new one, with
    // a budget of its own.
    let asked = bench.ask("start", Some(&two));
    go(&asked);
    assert_eq!(asked.1.flow.as_ref().unwrap().verdict, "start");
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let again = cookie(&header, "checkout").unwrap();
    assert_ne!(again, two);
    go(&bench.ask("confirm", Some(&again)));
}

fn audit() -> AuditRecord {
    let ip = "192.0.2.7".parse().unwrap();
    let mut audit = AuditRecord::start(ListenerMode::Gateway, ip, "p".into());
    audit.decision = "allow";
    audit
}

#[test]
fn a_request_outside_a_guard_is_refused_without_a_ticket_or_a_step() {
    let guarded = LOGIN.replace("strikes 2", "guard path-prefix=\"/shop/\"");
    let bench = Bench::new(&guarded);
    let mut record = audit();
    let decision = bench.flows.outside(&bench.policy, 0, &mut record);
    assert!(matches!(decision, Decision::Refuse(403)));
    assert_eq!((record.decision, record.status), ("block", 403));
    assert_eq!(record.reasons, ["FLOW_OUTSIDE"]);
    assert!(record.shadow_reasons.is_empty());
    let flow = record.flow.unwrap();
    assert_eq!((flow.id.as_str(), flow.step.as_str()), ("checkout", ""));
    assert_eq!((flow.verdict, flow.cause), ("reject", Some("outside")));
    assert!(!flow.completed && flow.journey.is_none() && !flow.decoy);
    // It took no place in the table.
    assert_eq!(bench.flows.held(), 0);

    // The status of the flow.
    let bench =
        Bench::new(&guarded.replace("expires \"15m\"", "expires \"15m\"\n    reject status=409"));
    let mut record = audit();
    let decision = bench.flows.outside(&bench.policy, 0, &mut record);
    assert!(matches!(decision, Decision::Refuse(409)));
    assert_eq!(record.status, 409);

    // A decoy takes the request, and decides the status.
    let bench =
        Bench::new(&guarded.replace("expires \"15m\"", "expires \"15m\"\n    decoy \"decoy\""));
    let mut record = audit();
    let decision = bench.flows.outside(&bench.policy, 0, &mut record);
    assert!(matches!(decision, Decision::Decoy(403)));
    assert_eq!(record.decision, "block");
    assert_eq!(record.reasons, ["FLOW_OUTSIDE"]);

    // In shadow the request goes on, and the record says what would be.
    let bench = Bench::new(&guarded.replace("\"enforce\"", "\"shadow\""));
    let mut record = audit();
    let decision = bench.flows.outside(&bench.policy, 0, &mut record);
    assert!(matches!(decision, Decision::Shadow));
    assert_eq!(record.decision, "shadow");
    assert!(record.reasons.is_empty());
    assert_eq!(record.shadow_reasons, ["FLOW_OUTSIDE"]);
    assert_eq!(record.flow.unwrap().cause, Some("outside"));

    // A flow that the policy does not have decides nothing.
    let mut record = audit();
    let decision = bench.flows.outside(&bench.policy, 9, &mut record);
    assert!(matches!(decision, Decision::Shadow));
    assert_eq!(record.decision, "allow");
    assert!(record.flow.is_none() && record.shadow_reasons.is_empty());
}

/// Two replicas with one key file and no store between them.
fn pair(flows: &str) -> (Bench, Bench, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("flow.key");
    std::fs::write(&file, [9u8; 32]).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let key = || Key::load(Some(&file)).unwrap();
    let a = Bench::of(key(), 1_024, flows);
    let b = Bench::of(key(), 1_024, flows);
    (a, b, dir)
}

/// A store that says yes to everything.
fn willing(ask: &Ask) -> Option<Answer> {
    Some(match ask {
        Ask::Take { .. } => Answer::Taken,
        Ask::Give { .. } => Answer::Held,
        Ask::Try { .. } => Answer::Count(1),
    })
}

/// The facts that a replica wants to send, each read by the other.
fn carry(from: &Bench, to: &Bench) -> usize {
    let facts = from.flows.share.waiting();
    for fact in &facts {
        assert!(to.flows.learn(fact, NOW), "{fact:?}");
    }
    facts.len()
}

#[test]
fn a_fact_takes_a_once_step_an_end_and_a_lock_to_the_other_replica() {
    let (a, b, _dir) = pair(&global(""));
    a.flows.share.play(willing);
    let started = a.step("start", None, 200);
    let confirmed = a.step("confirm", Some(&started), 200);
    // Nothing that a ticket shows whole is a fact.
    assert_eq!(carry(&a, &b), 0);
    let paid = a.step("pay", Some(&confirmed), 200);
    // The other replica has not seen the journey: the older ticket passes.
    go(&b.ask("pay", Some(&confirmed)));
    assert_eq!(carry(&a, &b), 1);
    refused(
        &b.ask("pay", Some(&confirmed)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    // A fact takes away and opens nothing: the step after `pay` still
    // needs a ticket that shows `pay`.
    let asked = b.ask("submit", Some(&confirmed));
    refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");

    // A replica without a store tells nobody.
    assert_eq!(b.flows.share.waiting().len(), 0);

    // One strike locks a journey of this flow, and the lock is a fact.
    let (c, d, _other) = pair(&global("strikes 1"));
    c.flows.share.play(willing);
    let begun = c.step("start", None, 200);
    let asked = c.ask("pay", Some(&begun));
    refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    go(&d.ask("confirm", Some(&begun)));
    assert_eq!(carry(&c, &d), 1);
    refused(
        &d.ask("confirm", Some(&begun)),
        403,
        "locked",
        "FLOW_LOCKED",
    );

    // The end of a journey.
    let asked = a.ask("submit", Some(&paid));
    let (_, record) = a.answer_at(asked, 201, NOW);
    assert!(record.flow.unwrap().completed);
    go(&b.ask("cancel", Some(&paid)));
    assert_eq!(carry(&a, &b), 1);
    refused(&b.ask("cancel", Some(&paid)), 403, "ended", "FLOW_ENDED");
}

#[test]
fn a_fact_that_this_key_did_not_sign_changes_nothing() {
    let (a, b, _dir) = pair(&global(""));
    a.flows.share.play(willing);
    let started = a.step("start", None, 200);
    let confirmed = a.step("confirm", Some(&started), 200);
    a.step("pay", Some(&confirmed), 200);
    let [fact] = a.flows.share.waiting().try_into().unwrap();
    let passes = || go(&b.ask("pay", Some(&confirmed)));
    // Every bit of the fact and of its MAC.
    for at in 0..fact.len() * 8 {
        let mut changed = fact;
        changed[at / 8] ^= 1 << (at % 8);
        assert!(!b.flows.learn(&changed, NOW), "bit {at}");
    }
    // Any other length, and nothing.
    assert!(!b.flows.learn(&fact[..fact.len() - 1], NOW));
    assert!(!b.flows.learn(&[fact.as_slice(), &[0]].concat(), NOW));
    assert!(!b.flows.learn(&[], NOW));
    assert_eq!(b.flows.held(), 0);
    passes();
    // Another key: a writer of the store that has none of ours.
    let stranger = Bench::new(&global(""));
    assert!(!stranger.flows.learn(&fact, NOW));
    // The same key and a policy whose flow is not global, or has another
    // shape.
    let local = Bench::of(
        Key::load(Some(&_dir.path().join("flow.key"))).unwrap(),
        1_024,
        LOGIN,
    );
    assert!(!local.flows.learn(&fact, NOW));
    let other = global("").replace("tries 2", "tries 3");
    let reshaped = Bench::of(
        Key::load(Some(&_dir.path().join("flow.key"))).unwrap(),
        1_024,
        &other,
    );
    assert!(!reshaped.flows.learn(&fact, NOW));
    // A fact of a journey that is past its life, or that starts further
    // ahead than a clock may be off, is read and kept nowhere.
    let before = b.flows.held();
    assert!(b.flows.learn(&fact, NOW + 900));
    assert!(b.flows.learn(&fact, NOW - 3_600));
    assert_eq!(b.flows.held(), before);
    passes();
    // And the fact as it was sent holds.
    assert!(b.flows.learn(&fact, NOW));
    assert!(b.flows.learn(&fact, NOW), "twice changes nothing");
    refused(
        &b.ask("pay", Some(&confirmed)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    let (read, _) = Fact::open(&fact).unwrap();
    assert!(!read.ended && !read.locked);
    assert_eq!(read.used.count_ones(), 1);
}

#[test]
fn a_local_flow_tells_nobody() {
    let bench = Bench::new(LOGIN);
    bench.flows.share.play(willing);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    bench.step("pay", Some(&confirmed), 200);
    assert!(bench.flows.share.waiting().is_empty());
}

/// Runs a future of the request path to its end.
fn wait<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(future)
}

/// What the request path does after `check` let a request pass.
fn through(bench: &Bench, asked: (Decision, AuditRecord)) -> (Decision, AuditRecord) {
    through_at(bench, asked, NOW)
}

fn through_at(bench: &Bench, asked: (Decision, AuditRecord), now: u64) -> (Decision, AuditRecord) {
    let (decision, mut audit) = asked;
    let Decision::Go(pending) = decision else {
        return (decision, audit);
    };
    let decision = wait(bench.flows.shared(&bench.policy, pending, now, &mut audit));
    (decision, audit)
}

/// An ask without the journey: `take once:2`, `try tries:1`, `try spent`.
fn short(ask: &Ask) -> String {
    let (verb, key) = match ask {
        Ask::Take { key, .. } => ("take", key),
        Ask::Give { key, .. } => ("give", key),
        Ask::Try { key, .. } => ("try", key),
    };
    let mut parts = key.strip_prefix("arkgate:flow:").unwrap().split(':');
    let kind = parts.next().unwrap();
    let journey = parts.next().unwrap();
    assert_eq!(journey.len(), 32, "{key}");
    match parts.next() {
        Some(step) => format!("{verb} {kind}:{step}"),
        None => format!("{verb} {kind}"),
    }
}

type Log = Arc<Mutex<Vec<String>>>;

/// Starts the share of a bench with a played store, and gives its log.
fn play(bench: &Bench, answer: impl Fn(&Ask) -> Option<Answer> + Send + 'static) -> Log {
    let log = Log::default();
    let seen = Arc::clone(&log);
    bench.flows.share.play(move |ask| {
        seen.lock().unwrap().push(short(ask));
        answer(ask)
    });
    log
}

fn said(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// Waits for something that another thread does.
fn eventually(what: &str, done: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(8),
            "{what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn only_a_counted_step_of_a_global_flow_asks_the_store() {
    let bench = Bench::new(&global(""));
    let log = play(&bench, willing);
    // The start of a journey, and a step without a count.
    let asked = through(&bench, bench.ask("start", None));
    go(&asked);
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let started = cookie(&header, "checkout").unwrap();
    go(&through(&bench, bench.ask("cancel", Some(&started))));
    // A request that the replica refuses itself.
    let asked = through(&bench, bench.ask("pay", Some(&started)));
    refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    assert_eq!(said(&log), Vec::<String>::new());
    // A step with tries, and a step that runs once.
    let asked = through(&bench, bench.ask("confirm", Some(&started)));
    go(&asked);
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let confirmed = cookie(&header, "checkout").unwrap();
    assert_eq!(said(&log), ["try tries:1"]);
    go(&through(&bench, bench.ask("pay", Some(&confirmed))));
    assert_eq!(said(&log)[1], "take once:2");

    // A flow that is not global asks nothing at all.
    let local = Bench::new(LOGIN);
    let log = play(&local, willing);
    let started = local.step("start", None, 200);
    let asked = through(&local, local.ask("confirm", Some(&started)));
    go(&asked);
    let (header, _) = local.answer_at(asked, 200, NOW);
    let confirmed = cookie(&header, "checkout").unwrap();
    go(&through(&local, local.ask("pay", Some(&confirmed))));
    assert_eq!(said(&log), Vec::<String>::new());
}

#[test]
fn the_store_counts_the_tries_of_all_replicas() {
    let bench = Bench::new(&global(""));
    // The other replicas used both tries of this journey.
    let count = Arc::new(AtomicU64::new(2));
    let seen = Arc::clone(&count);
    let log = play(&bench, move |ask| match ask {
        Ask::Try { .. } => Some(Answer::Count(seen.fetch_add(1, Ordering::Relaxed) + 1)),
        other => willing(other),
    });
    let started = bench.step("start", None, 200);
    let asked = through(&bench, bench.ask("confirm", Some(&started)));
    exhausted(&asked);
    assert_eq!(said(&log), ["try tries:1"]);
    // From now on this replica knows it, and asks no more.
    exhausted(&bench.ask("confirm", Some(&started)));
    exhausted(&through(&bench, bench.ask("confirm", Some(&started))));
    assert_eq!(said(&log), ["try tries:1"]);
    // No strike, and no other step is closed.
    go(&bench.ask("cancel", Some(&started)));
}

#[test]
fn the_store_gives_a_once_step_to_one_request() {
    let bench = Bench::new(&global(""));
    let taken = Arc::new(AtomicBool::new(true));
    let held = Arc::clone(&taken);
    let log = play(&bench, move |ask| match ask {
        Ask::Take { .. } if held.load(Ordering::Relaxed) => Some(Answer::Held),
        other => willing(other),
    });
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    // Another replica holds the step, or ran it.
    let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
    refused(&asked, 403, "repeated", "FLOW_REPEATED");
    assert_eq!(said(&log), ["take once:2"]);
    // The step of this table is free again, and nothing was given back to
    // the store: the step there is not this request's.
    taken.store(false, Ordering::Relaxed);
    let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
    go(&asked);
    assert_eq!(said(&log), ["take once:2", "take once:2"]);
    // The upstream says that it did not run the step: it is given back, in
    // the store as in the table.
    let (_, record) = bench.answer_at(asked, 500, NOW);
    assert!(!record.flow.unwrap().completed);
    eventually("the step is given back", || said(&log).len() == 3);
    assert_eq!(said(&log)[2], "give once:2");
    // The next request takes it and completes it, and gives nothing back.
    let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
    go(&asked);
    let (header, record) = bench.answer_at(asked, 200, NOW);
    assert!(record.flow.unwrap().completed);
    assert!(cookie(&header, "checkout").is_some());
    assert_eq!(bench.flows.share.waiting().len(), 1, "the fact of the step");
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(said(&log).len(), 4);
    assert_eq!(said(&log)[3], "take once:2");
}

#[test]
fn a_request_that_never_reached_an_upstream_gives_its_step_back() {
    let bench = Bench::new(&global(""));
    let log = play(&bench, willing);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
    go(&asked);
    // The client went away before the request was written.
    drop(asked);
    eventually("the step is given back", || {
        said(&log).contains(&"give once:2".to_owned())
    });
    go(&bench.ask("pay", Some(&confirmed)));
}

#[test]
fn the_store_counts_the_budget_and_an_entry_step_starts_again() {
    let bench = Bench::new(&global("budget 5"));
    let count = Arc::new(AtomicU64::new(5));
    let seen = Arc::clone(&count);
    let log = play(&bench, move |ask| match ask {
        Ask::Try { key, .. } if key.contains(":spent:") => {
            Some(Answer::Count(seen.fetch_add(1, Ordering::Relaxed) + 1))
        }
        other => willing(other),
    });
    let started = bench.step("start", None, 200);
    // The other replicas forwarded the five requests of this journey.
    let asked = through(&bench, bench.ask("cancel", Some(&started)));
    exhausted(&asked);
    assert_eq!(said(&log), ["try spent"]);
    // This replica knows it now: no step of the journey asks again.
    exhausted(&bench.ask("confirm", Some(&started)));
    assert_eq!(said(&log), ["try spent"]);

    // An entry step of a journey that the store says is used up starts a
    // new journey, as it does on one proxy.
    let fresh = Bench::new(&global("budget 5"));
    let count = Arc::new(AtomicU64::new(5));
    let log = play(&fresh, move |ask| match ask {
        Ask::Try { .. } => Some(Answer::Count(count.fetch_add(1, Ordering::Relaxed) + 1)),
        other => willing(other),
    });
    let started = fresh.step("start", None, 200);
    let asked = fresh.ask("start", Some(&started));
    assert_eq!(asked.1.flow.as_ref().unwrap().verdict, "pass");
    let asked = through(&fresh, asked);
    go(&asked);
    assert_eq!(said(&log), ["try spent"]);
    let record = asked.1.flow.as_ref().unwrap();
    assert_eq!((record.verdict, record.journey.as_deref()), ("start", None));
    let (header, record) = fresh.answer_at(asked, 200, NOW);
    assert!(record.flow.unwrap().completed);
    let again = cookie(&header, "checkout").unwrap();
    assert_ne!(again, started);
}

#[test]
fn the_store_is_asked_in_the_order_of_a_proxy_alone() {
    // `pay` runs once and has tries, in a flow with a budget.
    let flow = global("budget 9").replace(
        "after \"confirm\"; once",
        "after \"confirm\"; once; tries 3",
    );
    let bench = Bench::new(&flow);
    // What the store says: 0 yes to all, 1 the step is held, 2 the tries
    // are used up, 3 the budget is, 4 nothing at the first ask.
    let says = Arc::new(AtomicU64::new(0));
    let mode = Arc::clone(&says);
    let log = play(&bench, move |ask| {
        match (mode.load(Ordering::Relaxed), ask) {
            (1, Ask::Take { .. }) => Some(Answer::Held),
            (2, Ask::Try { key, .. }) if key.contains(":tries:") => Some(Answer::Count(4)),
            (3, Ask::Try { key, .. }) if key.contains(":spent:") => Some(Answer::Count(10)),
            (4, _) => None,
            (_, other) => willing(other),
        }
    });
    let since = |from: usize| said(&log)[from..].to_vec();
    let started = bench.step("start", None, 200);
    let asked = through(&bench, bench.ask("confirm", Some(&started)));
    go(&asked);
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let confirmed = cookie(&header, "checkout").unwrap();
    assert_eq!(since(0), ["try tries:1", "try spent"]);

    // Another request has the step: no try and nothing of the budget.
    says.store(1, Ordering::Relaxed);
    let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
    refused(&asked, 403, "repeated", "FLOW_REPEATED");
    assert_eq!(since(2), ["take once:2"]);

    // The tries are used up: nothing of the budget, and the step that
    // this request took goes back to the store.
    says.store(2, Ordering::Relaxed);
    exhausted(&through(&bench, bench.ask("pay", Some(&confirmed))));
    eventually("the step is given back", || since(3).len() == 3);
    assert_eq!(since(3), ["take once:2", "try tries:2", "give once:2"]);

    // The budget is used up: the step goes back as well. The tries of the
    // step are known here by now, so another journey shows it.
    says.store(0, Ordering::Relaxed);
    let other = bench.step("start", None, 200);
    let asked = through(&bench, bench.ask("confirm", Some(&other)));
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let other = cookie(&header, "checkout").unwrap();
    let from = said(&log).len();
    says.store(3, Ordering::Relaxed);
    exhausted(&through(&bench, bench.ask("pay", Some(&other))));
    eventually("the step is given back", || since(from).len() == 4);
    assert_eq!(
        since(from),
        ["take once:2", "try tries:2", "try spent", "give once:2"]
    );

    // A store without an answer is asked once for a request.
    let third = bench.step("start", None, 200);
    let from = said(&log).len();
    says.store(4, Ordering::Relaxed);
    let asked = through(&bench, bench.ask("confirm", Some(&third)));
    go(&asked);
    assert_eq!(since(from), ["try tries:1"]);
}

#[test]
fn a_request_that_the_store_stops_costs_the_journey_nothing() {
    // `pay` runs once and has two tries, in a flow with a budget of 3 that
    // refuses while the store is away.
    let flow = global("budget 3\n    on-store-error \"refuse\"")
        .replace(
            "after \"confirm\"; once",
            "after \"confirm\"; once; tries 2",
        )
        .replace("after \"start\"; tries 2", "after \"start\"");
    let bench = Bench::new(&flow);
    // What the store says: 0 yes to all, 1 the step is held, 2 nothing.
    let says = Arc::new(AtomicU64::new(0));
    let mode = Arc::clone(&says);
    play(&bench, move |ask| {
        match (mode.load(Ordering::Relaxed), ask) {
            (1, Ask::Take { .. }) => Some(Answer::Held),
            (2, _) => None,
            (_, other) => willing(other),
        }
    });
    let started = bench.step("start", None, 200);
    let asked = through(&bench, bench.ask("confirm", Some(&started)));
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let confirmed = cookie(&header, "checkout").unwrap();
    // Far more requests than the tries and the budget have, each stopped
    // by the store: another request has the step, or the store is away.
    for _ in 0..6 {
        says.store(1, Ordering::Relaxed);
        let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
        refused(&asked, 403, "repeated", "FLOW_REPEATED");
        says.store(2, Ordering::Relaxed);
        let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
        assert!(
            matches!(asked.0, Decision::Refuse(503)),
            "{:?}",
            asked.1.flow
        );
    }
    // The journey has what it had: one request of three is used, and no
    // try. Two requests on `pay` pass this table, and no third.
    says.store(0, Ordering::Relaxed);
    for _ in 0..2 {
        let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
        go(&asked);
        bench.answer_at(asked, 500, NOW);
    }
    exhausted(&bench.ask("pay", Some(&confirmed)));
    exhausted(&bench.ask("cancel", Some(&confirmed)));
}

#[test]
fn a_store_that_is_away_lets_the_replica_decide_or_refuses() {
    let away = |_: &Ask| None;
    // `on-store-error "local"`, the default: the replica goes on alone.
    let bench = Bench::new(&global(""));
    let log = play(&bench, away);
    let started = bench.step("start", None, 200);
    let asked = through(&bench, bench.ask("confirm", Some(&started)));
    go(&asked);
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let confirmed = cookie(&header, "checkout").unwrap();
    let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
    go(&asked);
    assert_eq!(said(&log), ["try tries:1", "take once:2"]);
    // The ask may have reached the store. A request that goes on keeps the
    // step as its own and gives it back when the upstream did not run it.
    bench.answer_at(asked, 500, NOW);
    eventually("the step is given back", || {
        said(&log).last().is_some_and(|last| last == "give once:2")
    });
    // The table of the replica still counts: two tries and no more.
    fail(&bench, "confirm", &started);
    exhausted(&bench.ask("confirm", Some(&started)));

    // `on-store-error "refuse"`: 503, and it is no refusal of the client.
    let bench = Bench::new(&global("on-store-error \"refuse\""));
    let log = play(&bench, away);
    let started = bench.step("start", None, 200);
    let asked = through(&bench, bench.ask("confirm", Some(&started)));
    assert!(
        matches!(asked.0, Decision::Refuse(503)),
        "{:?}",
        asked.1.flow
    );
    let record = asked.1.flow.as_ref().unwrap();
    assert_eq!((record.verdict, record.cause), ("reject", Some("store")));
    assert_eq!((asked.1.decision, asked.1.status), ("block", 503));
    assert_eq!(asked.1.reasons, ["FLOW_STORE"]);
    assert_eq!(said(&log), ["try tries:1"]);
    // A step that asks nothing still passes, and so does a new journey.
    go(&through(&bench, bench.ask("cancel", Some(&started))));
    go(&through(&bench, bench.ask("start", None)));

    // A step that runs once is not taken at all, and is free afterwards.
    let once = global("on-store-error \"refuse\"").replace("; tries 2", "");
    let bench = Bench::new(&once);
    let log = play(&bench, away);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let asked = through(&bench, bench.ask("pay", Some(&confirmed)));
    assert!(
        matches!(asked.0, Decision::Refuse(503)),
        "{:?}",
        asked.1.flow
    );
    assert_eq!(asked.1.reasons, ["FLOW_STORE"]);
    eventually("what may have been taken is given back", || {
        said(&log) == ["take once:2", "give once:2"]
    });
    go(&bench.ask("pay", Some(&confirmed)));

    // In shadow the flow changes nothing for a client.
    let shadow = global("on-store-error \"refuse\"").replace("\"enforce\"", "\"shadow\"");
    let bench = Bench::new(&shadow);
    play(&bench, away);
    let started = bench.step("start", None, 200);
    let asked = through(&bench, bench.ask("confirm", Some(&started)));
    go(&asked);
    assert_eq!(asked.1.decision, "allow");
    assert!(asked.1.reasons.is_empty());
    assert_eq!(asked.1.shadow_reasons, ["FLOW_STORE"]);
}

#[test]
fn a_refusal_of_the_store_in_shadow_is_recorded_and_forwarded() {
    let shadow = global("").replace("\"enforce\"", "\"shadow\"");
    let bench = Bench::new(&shadow);
    play(&bench, |ask| match ask {
        Ask::Try { .. } => Some(Answer::Count(9)),
        other => willing(other),
    });
    let started = bench.step("start", None, 200);
    let (decision, record) = through(&bench, bench.ask("confirm", Some(&started)));
    assert!(matches!(decision, Decision::Shadow));
    assert_eq!(record.decision, "shadow");
    assert!(record.reasons.is_empty());
    assert_eq!(record.shadow_reasons, ["FLOW_EXHAUSTED"]);
    let flow = record.flow.unwrap();
    assert_eq!((flow.verdict, flow.cause), ("reject", Some("exhausted")));
}

/// A store on loopback, as `tests/store.rs` starts one.
struct Store(std::process::Child, std::net::SocketAddr);

impl Store {
    fn start() -> Self {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let port = addr.port().to_string();
        let child = std::process::Command::new("redis-server")
            .args(["--bind", "127.0.0.1", "--port", &port])
            .args(["--save", "", "--appendonly", "no"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Self(child, addr)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A request at the time of the clock, with the cookie of the flow.
fn ask_at(bench: &Bench, route: &str, ticket: Option<&str>, now: u64) -> (Decision, AuditRecord) {
    let cookie = ticket.map(|ticket| format!("__Host-arkgate-flow-checkout={ticket}"));
    let headers: Vec<(&str, &str)> = cookie.iter().map(|c| ("cookie", c.as_str())).collect();
    through_at(bench, bench.ask_at(route, &headers, None, now), now)
}

/// The same, answered by the upstream with `status`: the ticket of the
/// answer, when the step completed.
fn step_at(
    bench: &Bench,
    route: &str,
    ticket: Option<&str>,
    status: u16,
    now: u64,
) -> Option<String> {
    let asked = ask_at(bench, route, ticket, now);
    go(&asked);
    let (header, _) = bench.answer_at(asked, status, now);
    cookie(&header, "checkout")
}

#[test]
fn two_replicas_share_a_flow_through_a_store_and_go_on_when_it_stops() {
    let store = Store::start();
    let (a, b, _dir) = pair(&global("budget 60"));
    let counted = Metrics::new().unwrap();
    for (bench, metrics) in [(&a, counted.clone()), (&b, Metrics::new().unwrap())] {
        share::start(store.1, &bench.flows, metrics).unwrap();
        eventually("the store is reached", || bench.flows.share.online());
    }
    // The facts that the first replica read and took.
    let read = || {
        let text = String::from_utf8(counted.render().unwrap()).unwrap();
        let line = "arkgate_flow_store_total{event=\"fact_read\"} ";
        let found = text.lines().find_map(|l| l.strip_prefix(line));
        found.map_or(0, |count| count.parse::<u64>().unwrap())
    };
    // The facts are read at the time of the machine, so the journeys of
    // this test start now.
    let now = crate::snapshot::now();
    let started = step_at(&a, "start", None, 200, now).unwrap();

    // The tries of a step are counted once for both: one here, one there,
    // and the third is refused wherever it arrives.
    assert_eq!(step_at(&a, "confirm", Some(&started), 401, now), None);
    let confirmed = step_at(&b, "confirm", Some(&started), 200, now).unwrap();
    for bench in [&a, &b] {
        exhausted(&ask_at(bench, "confirm", Some(&started), now));
    }

    // Two requests on a step that runs once reach two replicas together:
    // both pass their own table, and the store gives the step to one.
    let cookie_line = format!("__Host-arkgate-flow-checkout={confirmed}");
    let headers = [("cookie", cookie_line.as_str())];
    let first = a.ask_at("pay", &headers, None, now);
    let second = b.ask_at("pay", &headers, None, now);
    go(&first);
    go(&second);
    let first = through_at(&a, first, now);
    let second = through_at(&b, second, now);
    go(&first);
    refused(&second, 403, "repeated", "FLOW_REPEATED");

    // The upstream did not run it: the step is free for the next request,
    // on the other replica as well, as soon as the store has it back. A
    // request that finds it held spends nothing of the budget.
    a.answer_at(first, 500, now);
    let start = std::time::Instant::now();
    let paid = loop {
        let asked = ask_at(&b, "pay", Some(&confirmed), now);
        if matches!(asked.0, Decision::Go(_)) {
            let (header, record) = b.answer_at(asked, 200, now);
            assert!(record.flow.unwrap().completed);
            break cookie(&header, "checkout").unwrap();
        }
        refused(&asked, 403, "repeated", "FLOW_REPEATED");
        assert!(start.elapsed() < std::time::Duration::from_secs(8));
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    // The store refuses the older ticket on the other replica at once, and
    // within a moment the fact makes its own table refuse it, without an
    // ask.
    refused(
        &ask_at(&a, "pay", Some(&confirmed), now),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    eventually("the fact of the step arrives", || read() > 0);
    let asked = a.ask_at("pay", &headers, None, now);
    refused(&asked, 403, "repeated", "FLOW_REPEATED");

    // The budget is one for both, and the store counts what was forwarded:
    // two requests on `confirm` and two on `pay`. The requests that the
    // tries or the step that runs once refused are none of the 60. So 56
    // more pass, wherever they arrive, and the next one does not.
    let mut passed = 0;
    let last = loop {
        let bench = if passed % 2 == 0 { &a } else { &b };
        let asked = ask_at(bench, "cancel", Some(&paid), now);
        if !matches!(asked.0, Decision::Go(_)) {
            break asked;
        }
        bench.answer_at(asked, 401, now);
        passed += 1;
        assert!(passed <= 60, "the budget never ends");
    };
    exhausted(&last);
    assert_eq!(passed, 56);
    for bench in [&a, &b, &a] {
        exhausted(&ask_at(bench, "cancel", Some(&paid), now));
    }

    // The end of a journey reaches the other replica as a fact.
    let other = step_at(&a, "start", None, 200, now).unwrap();
    let other = step_at(&a, "confirm", Some(&other), 200, now).unwrap();
    let other = step_at(&a, "pay", Some(&other), 200, now).unwrap();
    let ended = step_at(&a, "submit", Some(&other), 201, now).unwrap();
    let line = format!("__Host-arkgate-flow-checkout={other}");
    eventually("the fact of the end arrives", || {
        let asked = b.ask_at("cancel", &[("cookie", line.as_str())], None, now);
        asked.1.flow.as_ref().unwrap().cause == Some("ended")
    });
    drop(ended);

    // The store stops. The flow has `on-store-error "local"`, so a replica
    // goes on with its own table.
    drop(store);
    eventually("the store is seen to be away", || !b.flows.share.online());
    let begun = step_at(&b, "start", None, 200, now).unwrap();
    assert_eq!(step_at(&b, "confirm", Some(&begun), 401, now), None);
    assert_eq!(step_at(&b, "confirm", Some(&begun), 401, now), None);
    exhausted(&ask_at(&b, "confirm", Some(&begun), now));
}
