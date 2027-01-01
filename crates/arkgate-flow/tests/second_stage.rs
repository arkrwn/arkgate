//! The second stage of the rule: the pin, the gap, the values and
//! the strikes. Hostile inputs first.

use arkgate_engine::Mode;
use arkgate_engine::ir::{Flow, FlowBind, FlowCarrier, FlowStep, KeyPart};
use arkgate_flow::{
    Carried, Cause, Event, Journey, Outcome, Refusal, State, Verdict, check, complete, is_strike,
    readable, simulate,
};

const START: u8 = 0;
const STEP: u8 = 1;
const LAST: u8 = 2;

fn step(id: &str, after: &[&[u8]]) -> FlowStep {
    FlowStep {
        id: id.into(),
        route: format!("route-{id}"),
        after: after.iter().map(|line| line.to_vec()).collect(),
        once: false,
        end: false,
        success: Vec::new(),
        gap_min_s: None,
        gap_max_s: None,
        values: Vec::new(),
        tries: None,
    }
}

/// start, a step with a gap of 10 to 60 seconds and a last step.
fn flow() -> Flow {
    let mut middle = step("middle", &[&[START]]);
    middle.gap_min_s = Some(10);
    middle.gap_max_s = Some(60);
    Flow {
        id: "checkout".into(),
        mode: Mode::Enforce,
        bind: FlowBind::Ticket,
        carrier: FlowCarrier::Cookie,
        expires_s: 3600,
        status: 403,
        shape: 7,
        pin: vec![KeyPart::ClientIp],
        strikes: Some(3),
        decoy: None,
        values: vec!["order".into(), "cart".into()],
        steps: vec![step("start", &[]), middle, step("last", &[&[STEP]])],
        global: false,
        store_refuses: false,
        budget: None,
        guards: Vec::new(),
    }
}

fn tag(byte: u8) -> [u8; 8] {
    [byte; 8]
}

const NONE: [Carried; 2] = [Carried::None; 2];

fn live(state: State) -> Journey {
    Journey::Live(state)
}

fn reject(cause: Cause) -> Verdict {
    Verdict::Reject(cause)
}

fn at(last: u32) -> State {
    State {
        done: 0b1,
        last,
        ..State::default()
    }
}

#[test]
fn the_gap_passes_at_exactly_min_and_max_and_fails_one_second_outside() {
    let flow = flow();
    let state = at(1000);
    for (now, expected) in [
        (1000, reject(Cause::TooEarly)),
        (1009, reject(Cause::TooEarly)),
        (1010, Verdict::Pass),
        (1060, Verdict::Pass),
        (1061, reject(Cause::TooLate)),
        (u64::from(u32::MAX), reject(Cause::TooLate)),
    ] {
        assert_eq!(
            check(&flow, STEP, &live(state), now, &NONE),
            expected,
            "now {now}"
        );
    }
}

#[test]
fn a_clock_behind_the_ticket_counts_as_no_time_has_passed() {
    let flow = flow();
    // `last` is ahead of `now`: elapsed is 0, so a `min` refuses.
    assert_eq!(
        check(&flow, STEP, &live(at(5000)), 10, &NONE),
        reject(Cause::TooEarly)
    );
    // Only `min`, only `max`.
    let mut only_min = flow.clone();
    only_min.steps[1].gap_max_s = None;
    assert_eq!(
        check(&only_min, STEP, &live(at(1000)), 1_000_000, &NONE),
        Verdict::Pass
    );
    let mut only_max = flow.clone();
    only_max.steps[1].gap_min_s = None;
    assert_eq!(
        check(&only_max, STEP, &live(at(1000)), 1000, &NONE),
        Verdict::Pass
    );
    assert_eq!(
        check(&only_max, STEP, &live(at(1000)), 1061, &NONE),
        reject(Cause::TooLate)
    );
}

#[test]
fn a_journey_with_no_completion_has_no_gap_to_measure() {
    let flow = flow();
    let state = State {
        done: 1,
        last: 0,
        ..State::default()
    };
    assert_eq!(check(&flow, STEP, &live(state), 1, &NONE), Verdict::Pass);
}

#[test]
fn the_entry_step_ignores_gap_lock_end_and_values() {
    let flow = flow();
    let locked = State {
        locked: true,
        ..at(1000)
    };
    let ended = State {
        ended: true,
        ..at(1000)
    };
    // A locked or an ended journey is left behind: the entry step starts a
    // new one, so a client can always begin again.
    assert_eq!(
        check(&flow, START, &live(locked), 1000, &NONE),
        Verdict::Start
    );
    assert_eq!(
        check(&flow, START, &live(ended), 1000, &NONE),
        Verdict::Start
    );
    assert_eq!(
        check(&flow, START, &live(at(1000)), 1000, &NONE),
        Verdict::Pass
    );
    // A value that cannot be read is no reason to refuse an entry step.
    let carried = [Carried::Missing, Carried::Tag(tag(9))];
    assert_eq!(
        check(&flow, START, &live(at(1000)), 1000, &carried),
        Verdict::Pass
    );
    assert_eq!(
        check(&flow, START, &Journey::None(Cause::Actor), 1000, &carried),
        Verdict::Start
    );
}

#[test]
fn a_locked_journey_is_refused_on_every_step_that_is_no_entry_step() {
    let flow = flow();
    let locked = State {
        done: 0b11,
        locked: true,
        last: 1000,
        ..State::default()
    };
    for step in [STEP, LAST] {
        assert_eq!(
            check(&flow, step, &live(locked), 1020, &NONE),
            reject(Cause::Locked),
            "step {step}"
        );
    }
}

#[test]
fn the_causes_come_in_the_order_of_the_record() {
    let mut flow = flow();
    flow.steps[1].once = true;
    let all = State {
        done: 0b11,
        ended: true,
        locked: true,
        last: 1000,
        ..State::default()
    };
    // Ended before locked before repeated before out of sequence before
    // the gap before the value.
    let mut state = all;
    assert_eq!(
        check(&flow, STEP, &live(state), 1001, &[Carried::Missing; 2]),
        reject(Cause::Ended)
    );
    state.ended = false;
    assert_eq!(
        check(&flow, STEP, &live(state), 1001, &[Carried::Missing; 2]),
        reject(Cause::Locked)
    );
    state.locked = false;
    assert_eq!(
        check(&flow, STEP, &live(state), 1001, &[Carried::Missing; 2]),
        reject(Cause::Repeated)
    );
    state.done = 0;
    assert_eq!(
        check(&flow, STEP, &live(state), 1001, &[Carried::Missing; 2]),
        reject(Cause::OutOfSequence)
    );
    state.done = 1;
    assert_eq!(
        check(&flow, STEP, &live(state), 1001, &[Carried::Missing; 2]),
        reject(Cause::TooEarly)
    );
    assert_eq!(
        check(&flow, STEP, &live(state), 1020, &[Carried::Missing; 2]),
        reject(Cause::Mismatch)
    );
}

#[test]
fn a_later_step_with_another_value_or_without_it_is_a_mismatch() {
    let flow = flow();
    let fixed = State {
        values: [tag(1), [0; 8]],
        ..at(1000)
    };
    let pass = |carried: [Carried; 2]| check(&flow, STEP, &live(fixed), 1020, &carried);
    assert_eq!(pass([Carried::Tag(tag(1)), Carried::None]), Verdict::Pass);
    assert_eq!(
        pass([Carried::Tag(tag(2)), Carried::None]),
        reject(Cause::Mismatch)
    );
    assert_eq!(
        pass([Carried::Missing, Carried::None]),
        reject(Cause::Mismatch)
    );
    // The step has no value in the slot: nothing to compare.
    assert_eq!(pass(NONE), Verdict::Pass);
    // A tag in the second slot, which the journey has not fixed, fixes it
    // later and is no mismatch. A slot that cannot be read is one, fixed
    // or not.
    assert_eq!(pass([Carried::None, Carried::Tag(tag(5))]), Verdict::Pass);
    assert_eq!(
        pass([Carried::None, Carried::Missing]),
        reject(Cause::Mismatch)
    );
    // Not fixed and unreadable: refused as well.
    let open = at(1000);
    assert_eq!(
        check(
            &flow,
            STEP,
            &live(open),
            1020,
            &[Carried::Missing, Carried::None]
        ),
        reject(Cause::Mismatch)
    );
}

#[test]
fn a_value_that_cannot_be_read_completes_no_step() {
    assert!(readable(&NONE));
    assert!(readable(&[Carried::Tag(tag(1)), Carried::None]));
    assert!(!readable(&[Carried::Missing, Carried::None]));
    assert!(!readable(&[Carried::None, Carried::Missing]));
    let outcomes = simulate(
        &flow(),
        &[Event {
            step: START,
            status: 200,
            wait_s: 0,
            fresh: false,
            values: [Carried::Missing, Carried::None],
            client: 0,
        }],
    );
    // The request goes on and is no refusal, but no journey starts.
    assert_eq!(outcomes[0].verdict, Verdict::Start);
    assert!(!outcomes[0].completed);
    assert_eq!(outcomes[0].state, State::default());
}

#[test]
fn completing_never_takes_last_back_nor_overwrites_a_fixed_value() {
    let flow = flow();
    let state = State {
        done: 1,
        last: 5000,
        values: [tag(1), [0; 8]],
        locked: true,
        ..State::default()
    };
    // A stale view: the request was decided against an older clock.
    let after = complete(
        &flow,
        STEP,
        state,
        10,
        &[Carried::Tag(tag(2)), Carried::Tag(tag(3))],
    );
    assert_eq!(after.last, 5000);
    // The first slot stays, the empty one is fixed.
    assert_eq!(after.values, [tag(1), tag(3)]);
    assert!(after.locked);
    assert_eq!(after.done, 0b11);
    // A step outside the flow changes nothing.
    assert_eq!(complete(&flow, 9, state, 9999, &NONE), state);
    assert_eq!(complete(&flow, 200, state, 9999, &NONE), state);
    // Later is later.
    assert_eq!(complete(&flow, STEP, state, 6000, &NONE).last, 6000);
    assert_eq!(complete(&flow, STEP, state, u64::MAX, &NONE).last, u32::MAX);
}

#[test]
fn a_stale_view_cannot_undo_last_or_a_value_in_a_merge() {
    let newer = State {
        done: 0b11,
        last: 900,
        values: [tag(4), [0; 8]],
        ..State::default()
    };
    let stale = State {
        done: 0b01,
        last: 100,
        values: [[0; 8], tag(8)],
        ..State::default()
    };
    let merged = newer.merge(stale);
    assert_eq!(merged.last, 900);
    assert_eq!(merged.done, 0b11);
    assert_eq!(merged.values, [tag(4), tag(8)]);
    assert_eq!(merged, stale.merge(newer));
}

#[test]
fn merge_is_commutative_associative_and_idempotent_with_the_smaller_value_winning() {
    let views = [
        State::default(),
        State {
            done: 1,
            last: 5,
            values: [tag(3), [0; 8]],
            ..State::default()
        },
        State {
            done: 2,
            ended: true,
            last: 9,
            values: [tag(2), tag(7)],
            ..State::default()
        },
        State {
            done: 4,
            locked: true,
            last: u32::MAX,
            values: [[0; 8], tag(6)],
            ..State::default()
        },
    ];
    for a in views {
        assert_eq!(a.merge(a), a);
        for b in views {
            assert_eq!(a.merge(b), b.merge(a));
            for c in views {
                assert_eq!(a.merge(b).merge(c), a.merge(b.merge(c)));
            }
        }
    }
    // Of two that differ the smaller wins, one that is set beats none.
    let merged = views[1].merge(views[2]);
    assert_eq!(merged.values, [tag(2), tag(7)]);
    // Sticky.
    let merged = views[2].merge(views[3]);
    assert!(merged.ended && merged.locked);
}

#[test]
fn only_these_refusals_are_strikes() {
    let none = Refusal::default();
    let counted = [
        Cause::Repeated,
        Cause::OutOfSequence,
        Cause::TooEarly,
        Cause::TooLate,
        Cause::Mismatch,
    ];
    let never = [
        Cause::NoJourney,
        Cause::Forged,
        Cause::Shape,
        Cause::Expired,
        Cause::Actor,
        Cause::Ended,
        Cause::Locked,
    ];
    for cause in counted {
        assert!(is_strike(cause, none), "{cause:?}");
    }
    for cause in never {
        for cross_site_navigation in [false, true] {
            for pending in [false, true] {
                for clock_behind in [false, true] {
                    let refusal = Refusal {
                        cross_site_navigation,
                        pending,
                        clock_behind,
                    };
                    assert!(!is_strike(cause, refusal), "{cause:?} {refusal:?}");
                }
            }
        }
    }
    // A request that another site caused is no strike, whatever it is.
    let cross = Refusal {
        cross_site_navigation: true,
        ..none
    };
    for cause in counted {
        assert!(!is_strike(cause, cross), "{cause:?}");
    }
    // A step still in flight is no repeat, and a clock behind is no haste.
    let pending = Refusal {
        pending: true,
        ..none
    };
    assert!(!is_strike(Cause::Repeated, pending));
    assert!(is_strike(Cause::OutOfSequence, pending));
    let behind = Refusal {
        clock_behind: true,
        ..none
    };
    assert!(!is_strike(Cause::TooEarly, behind));
    assert!(is_strike(Cause::TooLate, behind));
    assert!(is_strike(Cause::Repeated, behind));
}

fn event(step: u8, wait_s: u32) -> Event {
    Event {
        step,
        status: 200,
        wait_s,
        fresh: false,
        values: NONE,
        client: 0,
    }
}

fn verdicts(outcomes: &[Outcome]) -> Vec<Verdict> {
    outcomes.iter().map(|outcome| outcome.verdict).collect()
}

#[test]
fn a_journey_is_locked_at_exactly_n_strikes_and_an_entry_step_starts_again() {
    let flow = flow();
    // Strikes of `strikes 3`: a step out of its order each time.
    let script = [
        event(START, 0),
        event(LAST, 0),
        event(LAST, 0),
        event(LAST, 0),
        // Locked now, whatever the step would have been.
        event(STEP, 20),
        event(LAST, 0),
        // An entry step starts a new journey with no strikes.
        event(START, 0),
        event(LAST, 0),
    ];
    let outcomes = simulate(&flow, &script);
    assert_eq!(
        verdicts(&outcomes),
        [
            Verdict::Start,
            reject(Cause::OutOfSequence),
            reject(Cause::OutOfSequence),
            reject(Cause::OutOfSequence),
            reject(Cause::Locked),
            reject(Cause::Locked),
            Verdict::Start,
            reject(Cause::OutOfSequence),
        ]
    );
    let strikes: Vec<u8> = outcomes.iter().map(|outcome| outcome.strikes).collect();
    assert_eq!(strikes, [0, 1, 2, 3, 3, 3, 0, 1]);
    let locked: Vec<bool> = outcomes.iter().map(|outcome| outcome.locked).collect();
    assert_eq!(
        locked,
        [false, false, false, true, true, true, false, false]
    );
}

#[test]
fn one_strike_less_than_the_limit_does_not_lock() {
    let flow = flow();
    let outcomes = simulate(
        &flow,
        &[
            event(START, 0),
            event(LAST, 0),
            event(LAST, 0),
            event(STEP, 10),
        ],
    );
    assert_eq!(outcomes[3].verdict, Verdict::Pass);
    assert!(!outcomes[3].locked);
}

#[test]
fn only_a_live_journey_collects_strikes() {
    let flow = flow();
    // No journey, a lost ticket, an expired journey and the wrong client
    // are refusals that count against nobody.
    let mut lost = event(STEP, 0);
    lost.fresh = true;
    let mut other = event(STEP, 0);
    other.client = 1;
    let outcomes = simulate(
        &flow,
        &[
            lost,
            event(START, 0),
            other,
            other,
            other,
            other,
            event(STEP, 3600),
            event(STEP, 0),
        ],
    );
    assert_eq!(
        verdicts(&outcomes),
        [
            reject(Cause::NoJourney),
            Verdict::Start,
            reject(Cause::Actor),
            reject(Cause::Actor),
            reject(Cause::Actor),
            reject(Cause::Actor),
            reject(Cause::Expired),
            reject(Cause::Expired),
        ]
    );
    assert!(outcomes.iter().all(|outcome| outcome.strikes == 0));
    assert!(outcomes.iter().all(|outcome| !outcome.locked));
}

#[test]
fn a_ticket_moved_to_a_client_with_another_pin_gives_actor_and_without_a_pin_passes() {
    let with_pin = flow();
    let mut moved = event(STEP, 10);
    moved.client = 2;
    let outcomes = simulate(&with_pin, &[event(START, 0), moved]);
    assert_eq!(outcomes[1].verdict, reject(Cause::Actor));
    assert!(!outcomes[1].completed);

    let mut without = flow();
    without.pin.clear();
    let outcomes = simulate(&without, &[event(START, 0), moved]);
    assert_eq!(outcomes[1].verdict, Verdict::Pass);
}

#[test]
fn a_step_fired_before_min_is_too_early_and_after_max_is_too_late() {
    let flow = flow();
    let outcomes = simulate(
        &flow,
        &[
            event(START, 0),
            event(STEP, 9),
            // 10 seconds after the start: exactly `min`.
            event(STEP, 1),
        ],
    );
    assert_eq!(outcomes[1].verdict, reject(Cause::TooEarly));
    assert_eq!(outcomes[2].verdict, Verdict::Pass);
    let outcomes = simulate(&flow, &[event(START, 0), event(STEP, 61)]);
    assert_eq!(outcomes[1].verdict, reject(Cause::TooLate));
    let outcomes = simulate(&flow, &[event(START, 0), event(STEP, 60)]);
    assert_eq!(outcomes[1].verdict, Verdict::Pass);
}

#[test]
fn values_in_the_simulator_fix_on_the_first_step_and_hold_the_later_ones() {
    let flow = flow();
    let carry = |step, wait, carried| Event {
        values: carried,
        ..event(step, wait)
    };
    let outcomes = simulate(
        &flow,
        &[
            carry(START, 0, [Carried::Tag(tag(1)), Carried::None]),
            carry(STEP, 10, [Carried::Tag(tag(2)), Carried::None]),
            carry(STEP, 10, [Carried::None, Carried::None]),
            carry(STEP, 10, [Carried::Missing, Carried::None]),
            carry(STEP, 10, [Carried::Tag(tag(1)), Carried::None]),
        ],
    );
    assert_eq!(
        verdicts(&outcomes),
        [
            Verdict::Start,
            reject(Cause::Mismatch),
            Verdict::Pass,
            reject(Cause::Mismatch),
            Verdict::Pass,
        ]
    );
    assert_eq!(outcomes[0].state.values[0], tag(1));
    assert_eq!(outcomes[2].state.values[0], tag(1));
}
