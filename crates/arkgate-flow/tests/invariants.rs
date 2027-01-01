//! What holds for every flow and every client, checked on flows and
//! scripts from a generator that gives the same ones on every run.

use arkgate_engine::Mode;
use arkgate_engine::ir::{Flow, FlowBind, FlowCarrier, FlowStep};
use arkgate_flow::{
    Carried, Cause, Event, Journey, MAX_EVENTS, Outcome, State, Verdict, is_expired, is_success,
    simulate,
};

/// The rule of the first stage: no clock, no value.
fn check(flow: &Flow, step: u8, journey: &Journey) -> Verdict {
    arkgate_flow::check(flow, step, journey, 0, &[Carried::None; 2])
}

fn complete(flow: &Flow, step: u8, state: State) -> State {
    arkgate_flow::complete(flow, step, state, 0, &[Carried::None; 2])
}

/// splitmix64.
struct Random(u64);

impl Random {
    fn word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `limit`, which is not 0.
    fn below(&mut self, limit: usize) -> usize {
        (self.word() % limit as u64) as usize
    }

    fn one_in(&mut self, chances: usize) -> bool {
        self.below(chances) == 0
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

fn flow(expires_s: u32, steps: Vec<FlowStep>) -> Flow {
    Flow {
        id: "f".into(),
        mode: Mode::Enforce,
        bind: FlowBind::Ticket,
        carrier: FlowCarrier::Cookie,
        expires_s,
        status: 403,
        shape: 0,
        steps,
        pin: Vec::new(),
        strikes: None,
        decoy: None,
        values: Vec::new(),
        global: false,
        store_refuses: false,
        budget: None,
        guards: Vec::new(),
    }
}

fn step(at: usize, after: Vec<Vec<u8>>, random: &mut Random) -> FlowStep {
    let mut success = Vec::new();
    if random.one_in(3) {
        for _ in 0..=random.below(8) {
            success.push(random.pick(&[200, 201, 204, 302, 404, 500]));
        }
        success.sort_unstable();
        success.dedup();
    }
    FlowStep {
        id: format!("s{at}"),
        route: format!("r{at}"),
        after,
        once: random.one_in(4),
        end: random.one_in(6),
        success,
        gap_min_s: None,
        gap_max_s: None,
        values: Vec::new(),
        tries: None,
    }
}

/// A flow that the compiler accepts: 1 to 32 steps, an entry step first,
/// at most 4 lines of at most 8 steps, no step that needs itself, and
/// every step reachable, because its first line names earlier steps only.
fn valid_flow(random: &mut Random) -> Flow {
    let count = match random.below(6) {
        0 => 32,
        1 => 1 + random.below(3),
        _ => 1 + random.below(32),
    };
    let mut steps = Vec::new();
    for at in 0..count {
        let mut after = Vec::new();
        if at > 0 && !random.one_in(8) {
            for line in 0..=random.below(4) {
                let mut needs = Vec::new();
                let most = if random.one_in(4) { 8 } else { 2 };
                for _ in 0..=random.below(most) {
                    let need = if line == 0 {
                        random.below(at)
                    } else {
                        // Any other step, also a later one.
                        (at + 1 + random.below(count - 1)) % count
                    };
                    needs.push(u8::try_from(need).unwrap());
                }
                needs.sort_unstable();
                needs.dedup();
                after.push(needs);
            }
        }
        steps.push(step(at, after, random));
    }
    let expires_s = random.pick(&[10, 60, 900, 86_400]);
    flow(expires_s, steps)
}

/// A flow that no compiler writes: any number of steps, lines without a
/// step, steps that the flow does not have, and long lists.
fn hostile_flow(random: &mut Random) -> Flow {
    let count = match random.below(5) {
        0 => 0,
        1 => 33 + random.below(8),
        _ => random.below(33),
    };
    let mut steps = Vec::new();
    for at in 0..count {
        let mut after = Vec::new();
        for _ in 0..random.below(7) {
            let mut needs = Vec::new();
            for _ in 0..random.below(12) {
                needs.push(match random.below(4) {
                    0 => random.word() as u8,
                    1 => random.pick(&[31, 32, 33, 63, 64, 254, 255]),
                    _ => random.below(count.max(1)) as u8,
                });
            }
            after.push(needs);
        }
        let mut made = step(at, after, random);
        if random.one_in(4) {
            made.success = (0..random.below(12))
                .map(|_| random.word() as u16)
                .collect();
        }
        steps.push(made);
    }
    let expires_s = random.pick(&[0, 1, 10, 900, u32::MAX - 1, u32::MAX]);
    flow(expires_s, steps)
}

fn script(random: &mut Random, flow: &Flow, hostile: bool) -> Vec<Event> {
    let length = match random.below(8) {
        0 => MAX_EVENTS + random.below(8),
        _ => 1 + random.below(40),
    };
    let steps = flow.steps.len().max(1);
    (0..length)
        .map(|_| Event {
            step: if random.one_in(if hostile { 4 } else { 40 }) {
                random.word() as u8
            } else {
                random.below(steps) as u8
            },
            // Mostly a success, so that journeys get somewhere.
            status: if random.one_in(5) {
                random.pick(&[0, 199, 300, 302, 404, 500, 599, u16::MAX])
            } else {
                random.pick(&[200, 200, 200, 201, 204, 299])
            },
            wait_s: match random.below(if hostile { 6 } else { 30 }) {
                0 => random.pick(&[10, 60, 900, 86_400]),
                1 => random.below(20) as u32,
                2 if hostile => random.pick(&[u32::MAX, u32::MAX - 1, u32::MAX / 2]),
                _ => 0,
            },
            fresh: random.one_in(25),
            values: [arkgate_flow::Carried::None; 2],
            client: 0,
        })
        .collect()
}

/// The steps of the flow that 32 bits hold, as bits.
fn bits_of(flow: &Flow) -> u32 {
    (0..flow.steps.len().min(32)).fold(0, |all, at| all | 1 << at)
}

/// The rule of section 3, written again from the text of the design and from
/// nothing in the crate: sets of step numbers instead of bits.
mod model {
    use std::collections::BTreeSet;

    use super::*;

    #[derive(Clone, Debug, Default, PartialEq)]
    pub struct Run {
        pub complete: BTreeSet<usize>,
        pub ended: bool,
        pub started: u64,
        /// The clock of the newest completion plus 1, as the simulator
        /// hands `clock + 1` to the rule, never above `u32::MAX`.
        pub last: u32,
    }

    impl Run {
        pub fn state(&self) -> State {
            State {
                done: self.complete.iter().fold(0, |all, at| all | 1 << at),
                ended: self.ended,
                last: self.last,
                ..State::default()
            }
        }
    }

    pub fn line_holds(line: &[u8], complete: &BTreeSet<usize>) -> bool {
        !line.is_empty()
            && line
                .iter()
                .all(|need| complete.contains(&usize::from(*need)))
    }

    pub fn succeeds(step: &FlowStep, status: u16) -> bool {
        if step.success.is_empty() {
            (200..300).contains(&status)
        } else {
            step.success.contains(&status)
        }
    }

    /// The verdict for a request on `at`, with the run that the client
    /// holds and whether that run is past its life.
    pub fn verdict(flow: &Flow, at: usize, held: Option<&Run>, expired: bool) -> Verdict {
        let Some(step) = flow.steps.get(at).filter(|_| at < 32) else {
            return Verdict::Reject(Cause::NoJourney);
        };
        let usable = held.filter(|_| !expired);
        if step.after.is_empty() {
            return match usable {
                Some(run) if !run.ended => Verdict::Pass,
                _ => Verdict::Start,
            };
        }
        let Some(run) = usable else {
            let cause = if held.is_some() {
                Cause::Expired
            } else {
                Cause::NoJourney
            };
            return Verdict::Reject(cause);
        };
        if run.ended {
            return Verdict::Reject(Cause::Ended);
        }
        if step.once && run.complete.contains(&at) {
            return Verdict::Reject(Cause::Repeated);
        }
        if !step
            .after
            .iter()
            .any(|line| line_holds(line, &run.complete))
        {
            return Verdict::Reject(Cause::OutOfSequence);
        }
        Verdict::Pass
    }
}

/// Runs the script through the simulator and through the model, and checks
/// every outcome against the model and against the invariants. Gives back
/// how many requests passed, so that a test can tell that it tested.
fn follow(flow: &Flow, script: &[Event], case: &str) -> usize {
    let outcomes = simulate(flow, script);
    assert_eq!(outcomes.len(), script.len().min(MAX_EVENTS), "{case}");

    let mut clock = 0u64;
    let mut held: Option<model::Run> = None;
    // The states that the journey of the client went through, oldest first.
    let mut history: Vec<State> = Vec::new();
    let mut passed = 0;

    for (number, (event, outcome)) in script.iter().zip(&outcomes).enumerate() {
        let case = format!("{case}, event {number}: {event:?} gave {outcome:?}");
        clock = (clock + u64::from(event.wait_s)).min(u64::from(u32::MAX));
        if event.fresh {
            held = None;
            history.clear();
        }
        let at = usize::from(event.step);
        let before = held.clone();
        let expired = before
            .as_ref()
            .is_some_and(|run| clock - run.started >= u64::from(flow.expires_s));
        assert_eq!(outcome.expired, expired, "{case}");

        let expected = model::verdict(flow, at, before.as_ref(), expired);
        assert_eq!(outcome.verdict, expected, "{case}");

        // No step whose `after` does not hold in the state before it ever
        // passes, and nothing passes in a journey that is gone or ended.
        let step = flow.steps.get(at);
        if outcome.verdict == Verdict::Pass {
            let run = before.as_ref().expect("a journey for a pass");
            let step = step.expect("a step for a pass");
            assert!(!expired && !run.ended, "{case}");
            assert!(
                step.after.is_empty()
                    || step
                        .after
                        .iter()
                        .any(|line| model::line_holds(line, &run.complete)),
                "{case}"
            );
            assert!(!(step.once && !step.after.is_empty() && run.complete.contains(&at)));
        }
        if outcome.verdict == Verdict::Start {
            assert!(step.expect("a step for a start").after.is_empty(), "{case}");
        }

        // A step completes only when it was not refused and the status is
        // a success, and then always.
        let admitted = matches!(outcome.verdict, Verdict::Start | Verdict::Pass);
        let success = step.is_some_and(|step| model::succeeds(step, event.status));
        assert_eq!(outcome.completed, admitted && success, "{case}");
        if let Some(step) = step {
            assert_eq!(is_success(step, event.status), success, "{case}");
        }
        passed += usize::from(outcome.verdict == Verdict::Pass && outcome.completed);

        if outcome.completed {
            let step = step.expect("a step that completed");
            let mut run = match outcome.verdict {
                Verdict::Start => {
                    history.clear();
                    model::Run {
                        started: clock,
                        ..model::Run::default()
                    }
                }
                _ => before.clone().expect("a journey for a pass"),
            };
            run.complete.insert(at);
            run.ended |= step.end;
            let now = u32::try_from(clock + 1).unwrap_or(u32::MAX);
            run.last = run.last.max(now);
            held = Some(run);
        }
        let state = held.as_ref().map(model::Run::state).unwrap_or_default();
        assert_eq!(outcome.state, state, "{case}");
        assert_eq!(state.done & !bits_of(flow), 0, "{case}");
        if !outcome.completed {
            // A refusal and a failure change nothing.
            let unchanged = before.as_ref().map(model::Run::state).unwrap_or_default();
            assert_eq!(outcome.state, unchanged, "{case}");
        }

        // Inside one journey a step never gets lost and an end stays, and
        // an older view of the journey merged into a newer one changes
        // nothing: not the steps and not the end.
        if held.is_some() {
            for older in &history {
                assert_eq!(older.done & !state.done, 0, "{case}");
                assert!(state.ended || !older.ended, "{case}");
                assert_eq!(state.merge(*older), state, "{case}");
                assert_eq!(older.merge(state), state, "{case}");
            }
            history.push(state);
        }
    }
    passed
}

#[test]
fn the_simulator_follows_the_rule_on_valid_flows() {
    let mut random = Random(0x0060);
    let (mut passed, mut events) = (0, 0);
    for number in 0..400 {
        let flow = valid_flow(&mut random);
        for run in 0..25 {
            let script = script(&mut random, &flow, false);
            events += script.len().min(MAX_EVENTS);
            passed += follow(&flow, &script, &format!("flow {number}, script {run}"));
        }
    }
    // The scripts are not all refusals: more than a tenth of the requests
    // went past the rule and completed a step of a live journey.
    assert!(passed * 10 > events, "{passed} of {events}");
}

#[test]
fn the_simulator_follows_the_rule_on_hostile_flows() {
    let mut random = Random(0xbad_f10e);
    for number in 0..600 {
        let flow = hostile_flow(&mut random);
        for run in 0..10 {
            let script = script(&mut random, &flow, true);
            follow(&flow, &script, &format!("flow {number}, script {run}"));
        }
    }
}

#[test]
fn a_client_that_walks_a_valid_flow_in_order_completes_every_step() {
    // The generator promises that every step can be reached. A client that
    // keeps trying what is open reaches them all, unless an `end` step
    // stops the journey first.
    let mut random = Random(7);
    for number in 0..300 {
        let mut flow = valid_flow(&mut random);
        for step in &mut flow.steps {
            step.end = false;
            step.success.clear();
        }
        let mut journey = Journey::None(Cause::NoJourney);
        for _ in 0..flow.steps.len() {
            for at in 0..flow.steps.len() {
                let at = u8::try_from(at).unwrap();
                let state = match (check(&flow, at, &journey), journey) {
                    (Verdict::Start, _) => State::default(),
                    (Verdict::Pass, Journey::Live(state)) => state,
                    _ => continue,
                };
                journey = Journey::Live(complete(&flow, at, state));
            }
        }
        let Journey::Live(state) = journey else {
            panic!("flow {number} never started");
        };
        assert_eq!(state.done, bits_of(&flow), "flow {number}");
    }
}

#[test]
fn check_and_complete_hold_on_any_flow_step_and_state() {
    let mut random = Random(0xc0ffee);
    for number in 0..400 {
        let flow = if number % 2 == 0 {
            hostile_flow(&mut random)
        } else {
            valid_flow(&mut random)
        };
        let known = bits_of(&flow);
        for _ in 0..40 {
            let state = State {
                done: match random.below(4) {
                    0 => random.word() as u32,
                    1 => u32::MAX,
                    2 => 0,
                    _ => random.word() as u32 & known,
                },
                ended: random.one_in(4),
                ..State::default()
            };
            let causes = [
                Cause::NoJourney,
                Cause::Forged,
                Cause::Shape,
                Cause::Expired,
                Cause::Actor,
            ];
            let cause = random.pick(&causes);
            for at in 0..=u8::MAX {
                // Formatted only when an assertion fails.
                let case = (number, at, state);
                let index = usize::from(at);
                let step = flow.steps.get(index).filter(|_| index < 32);
                let live = check(&flow, at, &Journey::Live(state));
                let none = check(&flow, at, &Journey::None(cause));

                let after = complete(&flow, at, state);
                // Nothing is ever taken away, and at most the bit of the
                // step is added.
                assert_eq!(state.done & !after.done, 0, "{case:?}");
                assert!(after.ended || !state.ended, "{case:?}");
                let Some(step) = step else {
                    let refused = Verdict::Reject(Cause::NoJourney);
                    assert_eq!((live, none), (refused, refused), "{case:?}");
                    assert_eq!(after, state, "{case:?}");
                    continue;
                };
                assert_eq!(after.done, state.done | 1 << at, "{case:?}");
                assert_eq!(after.ended, state.ended || step.end, "{case:?}");
                assert_eq!(complete(&flow, at, after), after, "{case:?}");

                if step.after.is_empty() {
                    let expected = if state.ended {
                        Verdict::Start
                    } else {
                        Verdict::Pass
                    };
                    assert_eq!((live, none), (expected, Verdict::Start), "{case:?}");
                    continue;
                }
                // Without a journey a step that is not an entry is refused
                // with the cause that came in.
                assert_eq!(none, Verdict::Reject(cause), "{case:?}");
                let holds = step.after.iter().any(|line| {
                    !line.is_empty()
                        && line.iter().all(|need| {
                            usize::from(*need) < flow.steps.len().min(32)
                                && state.done >> need & 1 == 1
                        })
                });
                let expected = if state.ended {
                    Verdict::Reject(Cause::Ended)
                } else if step.once && state.done >> at & 1 == 1 {
                    Verdict::Reject(Cause::Repeated)
                } else if !holds {
                    Verdict::Reject(Cause::OutOfSequence)
                } else {
                    Verdict::Pass
                };
                assert_eq!(live, expected, "{case:?}");
            }
        }
    }
}

#[test]
fn merge_is_a_union() {
    fn state(random: &mut Random) -> State {
        State {
            done: match random.below(5) {
                0 => 0,
                1 => u32::MAX,
                2 => 1 << random.below(32),
                _ => random.word() as u32,
            },
            ended: random.one_in(2),
            ..State::default()
        }
    }
    let mut random = Random(0x5eed);
    for _ in 0..20_000 {
        let (a, b, c) = (state(&mut random), state(&mut random), state(&mut random));
        // The order does not matter.
        assert_eq!(a.merge(b), b.merge(a));
        // Nor how three are grouped.
        assert_eq!(a.merge(b).merge(c), a.merge(b.merge(c)));
        // Once is as good as twice.
        assert_eq!(a.merge(a), a);
        assert_eq!(a.merge(b).merge(b), a.merge(b));
        assert_eq!(a.merge(State::default()), a);
        // Nothing of either side is lost.
        let merged = a.merge(b);
        assert_eq!((a.done | b.done) & !merged.done, 0);
        assert_eq!(merged.done & !(a.done | b.done), 0);
        assert_eq!(merged.ended, a.ended || b.ended);
    }
}

/// A script without a wait and without a lost ticket: one journey after
/// the other, none of them expired.
fn quiet(random: &mut Random, flow: &Flow, most: usize) -> Vec<Event> {
    script(random, flow, false)
        .into_iter()
        .take(most)
        .map(|event| Event {
            wait_s: 0,
            fresh: false,
            ..event
        })
        .collect()
}

#[test]
fn an_old_ticket_never_opens_what_the_table_closed() {
    // A client keeps an older ticket of its journey and sends it again.
    //
    // A proxy that has the journey in its table merges the two, and the
    // old ticket adds nothing. A proxy that does not have it decides on
    // the ticket alone. Section 5 of the design says what that may differ in:
    // the journey looks less far along, which refuses more, and `once` and
    // `end` are not seen. Nothing else: the old ticket never passes a step
    // that the newer state refuses as out of sequence.
    let mut random = Random(0x01d);
    let (mut replayed, mut behind, mut same) = (0, 0, 0);
    for number in 0..300 {
        let flow = valid_flow(&mut random);
        let outcomes = simulate(&flow, &quiet(&mut random, &flow, MAX_EVENTS));
        // The views of one journey: from a start to the next start.
        let mut views: Vec<State> = Vec::new();
        for outcome in &outcomes {
            if outcome.verdict == Verdict::Start && outcome.completed {
                views.clear();
            }
            let table = outcome.state;
            for ticket in &views {
                assert_eq!(table.merge(*ticket), table, "flow {number}");
                for (at, step) in flow.steps.iter().enumerate() {
                    let at = u8::try_from(at).unwrap();
                    let old = check(&flow, at, &Journey::Live(*ticket));
                    let new = check(&flow, at, &Journey::Live(table));
                    let case = (number, at, ticket, table);
                    match (old, new) {
                        _ if old == new => same += 1,
                        // An entry step is never refused. After the end it
                        // starts a new journey, which the old ticket does
                        // not know.
                        (Verdict::Pass, Verdict::Start) => {
                            assert!(step.after.is_empty() && table.ended, "{case:?}");
                        }
                        // The two exceptions: the old ticket does not show
                        // that the step ran once or that the journey ended.
                        (Verdict::Pass, Verdict::Reject(Cause::Repeated)) => {
                            assert!(step.once && !table.ended, "{case:?}");
                            replayed += 1;
                        }
                        (Verdict::Pass | Verdict::Reject(_), Verdict::Reject(Cause::Ended)) => {
                            assert!(table.ended && !ticket.ended, "{case:?}");
                            replayed += usize::from(old == Verdict::Pass);
                        }
                        // Less far along: the old ticket refuses what the
                        // journey has reached since, or what it has done
                        // once since.
                        (Verdict::Reject(Cause::OutOfSequence), Verdict::Pass) => behind += 1,
                        (
                            Verdict::Reject(Cause::OutOfSequence),
                            Verdict::Reject(Cause::Repeated),
                        ) => {}
                        _ => panic!("{old:?} on the old ticket, {new:?} on the table: {case:?}"),
                    }
                }
            }
            if outcome.completed {
                views.push(table);
            }
        }
    }
    // The test saw each kind of difference, and many pairs without one.
    assert!(replayed > 1000 && behind > 1000 && same > 100_000);
}

#[test]
fn two_replicas_that_went_apart_merge_to_the_stricter_journey() {
    // One journey, then two replicas that each saw other requests of it.
    // The union of their views ends when one of them ended, has a `once`
    // step complete when one of them completed it, and passes every other
    // step that one of them passes alone.
    let mut random = Random(0x2e9);
    let (mut apart, mut together) = (0, 0);
    for number in 0..4000 {
        let flow = valid_flow(&mut random);
        let shared = quiet(&mut random, &flow, 24);
        let view = |random: &mut Random| -> Option<State> {
            let mut all = shared.clone();
            all.extend(quiet(random, &flow, 12));
            let outcomes = simulate(&flow, &all);
            let started = |part: &[Outcome]| {
                part.iter()
                    .any(|outcome| outcome.verdict == Verdict::Start && outcome.completed)
            };
            // The journey of the shared part, and no new one after it.
            let (before, after) = outcomes.split_at_checked(shared.len())?;
            let last = outcomes.last()?;
            (started(before) && !started(after)).then_some(last.state)
        };
        let (Some(a), Some(b)) = (view(&mut random), view(&mut random)) else {
            continue;
        };
        let merged = a.merge(b);
        assert_eq!(merged, b.merge(a), "flow {number}");
        let ended = a.ended || b.ended;
        apart += usize::from(a.done & !b.done != 0 && b.done & !a.done != 0);

        for (at, step) in flow.steps.iter().enumerate() {
            let complete_in_one = (a.done | b.done) >> at & 1 == 1;
            let at = u8::try_from(at).unwrap();
            let on = |state| check(&flow, at, &Journey::Live(state));
            let case = (number, at, a, b);
            let verdict = on(merged);
            if step.after.is_empty() {
                let expected = if ended { Verdict::Start } else { Verdict::Pass };
                assert_eq!(verdict, expected, "{case:?}");
            } else if ended {
                assert_eq!(verdict, Verdict::Reject(Cause::Ended), "{case:?}");
            } else if step.once && complete_in_one {
                assert_eq!(verdict, Verdict::Reject(Cause::Repeated), "{case:?}");
            } else if on(a) == Verdict::Pass || on(b) == Verdict::Pass {
                assert_eq!(verdict, Verdict::Pass, "{case:?}");
            } else {
                // Neither passes it alone. Together they may: a line of
                // two steps, one complete on each replica.
                assert!(
                    matches!(
                        verdict,
                        Verdict::Pass | Verdict::Reject(Cause::OutOfSequence)
                    ),
                    "{case:?}"
                );
                together += usize::from(verdict == Verdict::Pass);
            }
        }
    }
    // The test saw replicas that each had a step the other lacked, and
    // steps that only the two views together pass.
    assert!(apart > 200 && together > 0, "{apart} {together}");
}

#[test]
fn expiry_is_the_same_for_the_simulator_and_for_a_caller() {
    // One entry step, then a second request after a wait: the simulator
    // says expired exactly when `is_expired` does for the same numbers.
    let mut random = Random(0xe0);
    for _ in 0..5000 {
        let expires_s = random.pick(&[0, 1, 10, 900, 86_400, u32::MAX]);
        let entry = FlowStep {
            id: "a".into(),
            route: "a".into(),
            after: Vec::new(),
            once: false,
            end: false,
            success: Vec::new(),
            gap_min_s: None,
            gap_max_s: None,
            values: Vec::new(),
            tries: None,
        };
        let flow = flow(expires_s, vec![entry]);
        let first = random.pick(&[0, 1, 5, 1 << 20, u32::MAX - 900, u32::MAX]);
        let nearby = expires_s
            .saturating_sub(1)
            .saturating_add(random.below(3) as u32);
        let wait = if random.one_in(2) {
            nearby
        } else {
            random.word() as u32
        };
        let event = |wait_s| Event {
            step: 0,
            status: 200,
            wait_s,
            fresh: false,
            values: [arkgate_flow::Carried::None; 2],
            client: 0,
        };
        let outcomes = simulate(&flow, &[event(first), event(wait)]);
        let now = u64::from(first.saturating_add(wait));
        assert_eq!(outcomes[1].expired, is_expired(&flow, first, now));
        let expected = if outcomes[1].expired {
            Verdict::Start
        } else {
            Verdict::Pass
        };
        assert_eq!(outcomes[1].verdict, expected);
    }
}
