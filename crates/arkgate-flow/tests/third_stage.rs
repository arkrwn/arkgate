//! The third stage of the rule: the budget of a journey and the
//! tries of a step. Hostile inputs first.

use arkgate_engine::Mode;
use arkgate_engine::ir::{Flow, FlowBind, FlowCarrier, FlowStep};
use arkgate_flow::{
    Carried, Cause, Event, Journey, Refusal, State, Verdict, check, complete, count, counts,
    is_strike, simulate,
};

const START: u8 = 0;
const CODE: u8 = 1;
const OTHER: u8 = 2;
const LAST: u8 = 3;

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

/// start, a step with 3 tries, a step beside it without a count, and a last
/// step that runs once and ends the journey.
fn flow() -> Flow {
    let mut code = step("code", &[&[START]]);
    code.tries = Some(3);
    let mut last = step("last", &[&[CODE]]);
    last.once = true;
    last.end = true;
    Flow {
        id: "login".into(),
        mode: Mode::Enforce,
        bind: FlowBind::Ticket,
        carrier: FlowCarrier::Cookie,
        expires_s: 3600,
        status: 403,
        shape: 7,
        pin: Vec::new(),
        strikes: Some(3),
        decoy: None,
        values: Vec::new(),
        steps: vec![step("start", &[]), code, step("other", &[&[START]]), last],
        global: false,
        store_refuses: false,
        budget: None,
        guards: Vec::new(),
    }
}

const NONE: [Carried; 2] = [Carried::None; 2];

fn live(state: State) -> Journey {
    Journey::Live(state)
}

fn exhausted() -> Verdict {
    Verdict::Reject(Cause::Exhausted)
}

/// A journey that completed its first step.
fn started() -> State {
    State {
        done: 0b1,
        ..State::default()
    }
}

#[test]
fn a_step_passes_its_tries_and_not_one_request_more() {
    let flow = flow();
    let mut state = started();
    for tried in 0..3 {
        assert_eq!(
            check(&flow, CODE, &live(state), 10, &NONE),
            Verdict::Pass,
            "{tried}"
        );
        state = count(&flow, CODE, state);
    }
    assert_eq!(state.tries, [3, 0, 0, 0]);
    assert_eq!(check(&flow, CODE, &live(state), 10, &NONE), exhausted());
    // And it stays so, however often it is asked.
    for _ in 0..300 {
        state = count(&flow, CODE, state);
    }
    assert_eq!(state.tries[0], u8::MAX);
    assert_eq!(check(&flow, CODE, &live(state), 10, &NONE), exhausted());
}

#[test]
fn the_tries_of_one_step_refuse_no_other_step() {
    let flow = flow();
    let state = State {
        tries: [u8::MAX, 0, 0, 0],
        ..started()
    };
    assert_eq!(check(&flow, CODE, &live(state), 10, &NONE), exhausted());
    assert_eq!(check(&flow, OTHER, &live(state), 10, &NONE), Verdict::Pass);
    // A step without tries changes no count of a step.
    assert_eq!(count(&flow, OTHER, state), state);
    assert!(counts(&flow, CODE) && !counts(&flow, OTHER) && !counts(&flow, START));
}

#[test]
fn a_budget_passes_its_requests_and_not_one_more_on_any_step() {
    let mut flow = flow();
    flow.budget = Some(2);
    let mut state = started();
    assert!(counts(&flow, OTHER) && counts(&flow, CODE));
    for step in [OTHER, CODE] {
        assert_eq!(check(&flow, step, &live(state), 10, &NONE), Verdict::Pass);
        state = count(&flow, step, state);
    }
    assert_eq!((state.spent, state.tries[0]), (2, 1));
    for step in [CODE, OTHER] {
        assert_eq!(
            check(&flow, step, &live(state), 10, &NONE),
            exhausted(),
            "{step}"
        );
    }
    let full = State {
        spent: u16::MAX,
        ..state
    };
    assert_eq!(count(&flow, OTHER, full).spent, u16::MAX);
}

#[test]
fn an_entry_step_leaves_a_journey_that_is_used_up_behind() {
    let mut flow = flow();
    flow.budget = Some(2);
    let spent = State {
        spent: 2,
        ..started()
    };
    // Not refused, and not passed in the old journey: a new one.
    assert_eq!(check(&flow, START, &live(spent), 10, &NONE), Verdict::Start);
    let left = State {
        spent: 1,
        ..started()
    };
    assert_eq!(check(&flow, START, &live(left), 10, &NONE), Verdict::Pass);
    // The tries of another step do not end a journey for its entry step.
    let tried = State {
        tries: [u8::MAX; 4],
        ..started()
    };
    assert_eq!(check(&flow, START, &live(tried), 10, &NONE), Verdict::Pass);
}

#[test]
fn every_other_cause_comes_before_exhausted() {
    let mut flow = flow();
    flow.budget = Some(1);
    flow.steps[usize::from(CODE)].gap_min_s = Some(10);
    flow.steps[usize::from(CODE)].once = true;
    let used = State {
        spent: 9,
        tries: [u8::MAX; 4],
        last: 100,
        ..started()
    };
    let reject = Verdict::Reject;
    let cases = [
        (
            State {
                ended: true,
                ..used
            },
            CODE,
            105,
            reject(Cause::Ended),
        ),
        (
            State {
                locked: true,
                ..used
            },
            CODE,
            105,
            reject(Cause::Locked),
        ),
        (
            State { done: 0b11, ..used },
            CODE,
            200,
            reject(Cause::Repeated),
        ),
        (used, LAST, 200, reject(Cause::OutOfSequence)),
        (used, CODE, 105, reject(Cause::TooEarly)),
        (used, CODE, 200, exhausted()),
    ];
    for (state, step, now, expected) in cases {
        assert_eq!(
            check(&flow, step, &live(state), now, &NONE),
            expected,
            "{state:?} {step}"
        );
    }
    // A request without a journey is refused for that, not for a count.
    let none = Journey::None(Cause::Forged);
    assert_eq!(check(&flow, CODE, &none, 200, &NONE), reject(Cause::Forged));
}

#[test]
fn a_count_is_no_strike_and_neither_is_a_path_beside_the_steps() {
    for cause in [Cause::Exhausted, Cause::Outside] {
        assert!(!is_strike(cause, Refusal::default()), "{cause:?}");
    }
    assert_eq!(Cause::Exhausted.label(), "exhausted");
    assert_eq!(Cause::Exhausted.reason(), "FLOW_EXHAUSTED");
    assert_eq!(Cause::Outside.label(), "outside");
    assert_eq!(Cause::Outside.reason(), "FLOW_OUTSIDE");
}

#[test]
fn a_step_whose_tries_have_no_place_is_refused_and_never_free() {
    // No compiler writes this: five steps with tries, and a limit of 0.
    let mut flow = flow();
    let mut steps = vec![step("start", &[])];
    for at in 0..5 {
        let mut one = step(&format!("s{at}"), &[&[START]]);
        one.tries = Some(200);
        steps.push(one);
    }
    flow.steps = steps;
    let state = started();
    for at in 1..=4 {
        assert_eq!(check(&flow, at, &live(state), 10, &NONE), Verdict::Pass);
    }
    assert_eq!(flow.tries_of(5), None);
    assert_eq!(check(&flow, 5, &live(state), 10, &NONE), exhausted());
    assert_eq!(count(&flow, 5, state), state);
    flow.steps[1].tries = Some(0);
    assert_eq!(check(&flow, 1, &live(state), 10, &NONE), exhausted());
}

#[test]
fn completing_a_step_keeps_the_counts_and_a_merge_keeps_the_higher() {
    let mut flow = flow();
    flow.budget = Some(50);
    let state = State {
        spent: 7,
        tries: [2, 0, 0, 0],
        ..started()
    };
    let after = complete(&flow, CODE, state, 100, &NONE);
    assert_eq!((after.spent, after.tries), (7, [2, 0, 0, 0]));
    assert_eq!(after.done, 0b11);
    let other = State {
        spent: 3,
        tries: [1, 9, 0, 0],
        ..started()
    };
    for merged in [state.merge(other), other.merge(state)] {
        assert_eq!((merged.spent, merged.tries), (7, [2, 9, 0, 0]));
    }
    assert_eq!(state.merge(state), state);
}

fn event(step: u8, status: u16) -> Event {
    Event {
        step,
        status,
        wait_s: 0,
        fresh: false,
        values: NONE,
        client: 0,
    }
}

#[test]
fn the_simulator_counts_a_request_whatever_the_upstream_answers() {
    let flow = flow();
    // A client that guesses: four wrong codes after the start.
    let mut script = vec![event(START, 200)];
    script.extend((0..4).map(|_| event(CODE, 401)));
    let verdicts: Vec<_> = simulate(&flow, &script)
        .iter()
        .map(|outcome| outcome.verdict)
        .collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Start,
            Verdict::Pass,
            Verdict::Pass,
            Verdict::Pass,
            exhausted()
        ]
    );
    // The right code at the third try completes the step, and the last
    // step still runs.
    let script = [
        event(START, 200),
        event(CODE, 401),
        event(CODE, 401),
        event(CODE, 200),
        event(LAST, 200),
    ];
    let outcomes = simulate(&flow, &script);
    assert!(outcomes.iter().all(|one| one.verdict != exhausted()));
    assert!(outcomes[3].completed && outcomes[4].completed && outcomes[4].state.ended);
    assert_eq!(outcomes[3].strikes, 0);
}

#[test]
fn the_simulator_ends_a_journey_without_an_end_at_its_budget() {
    let mut flow = flow();
    flow.budget = Some(3);
    // The request that starts the journey is not one of its budget.
    let mut script = vec![event(START, 200)];
    script.extend((0..4).map(|_| event(OTHER, 200)));
    script.push(event(START, 200));
    script.push(event(OTHER, 200));
    let verdicts: Vec<_> = simulate(&flow, &script)
        .iter()
        .map(|outcome| outcome.verdict)
        .collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Start,
            Verdict::Pass,
            Verdict::Pass,
            Verdict::Pass,
            exhausted(),
            // The entry step starts again, with a budget of its own.
            Verdict::Start,
            Verdict::Pass,
        ]
    );
}
