//! The rule of section 3 as tables: a flow, a sequence of
//! requests with the status that the upstream answers, and what has to
//! happen to each.

use arkgate_engine::Mode;
use arkgate_engine::ir::{Flow, FlowBind, FlowCarrier, FlowStep};
use arkgate_flow::{
    Carried, Cause, Event, Journey, Outcome, Refusal, State, Verdict, is_strike, is_success,
    simulate,
};

/// The rule of the first stage: no clock, no value.
fn check(flow: &Flow, step: u8, journey: &Journey) -> Verdict {
    arkgate_flow::check(flow, step, journey, 0, &[Carried::None; 2])
}

fn complete(flow: &Flow, step: u8, state: State) -> State {
    arkgate_flow::complete(flow, step, state, 0, &[Carried::None; 2])
}

use Verdict::{Pass, Start};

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

trait With {
    fn once(self) -> Self;
    fn end(self) -> Self;
    fn success(self, statuses: &[u16]) -> Self;
}

impl With for FlowStep {
    fn once(mut self) -> Self {
        self.once = true;
        self
    }

    fn end(mut self) -> Self {
        self.end = true;
        self
    }

    fn success(mut self, statuses: &[u16]) -> Self {
        self.success = statuses.to_vec();
        self
    }
}

fn flow(steps: Vec<FlowStep>) -> Flow {
    Flow {
        id: "f".into(),
        mode: Mode::Enforce,
        bind: FlowBind::Ticket,
        carrier: FlowCarrier::Cookie,
        expires_s: 900,
        status: 403,
        shape: 1,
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

fn reject(cause: Cause) -> Verdict {
    Verdict::Reject(cause)
}

/// The flow of the design: start, confirm, then submit or cancel.
fn checkout() -> Flow {
    flow(vec![
        step("start", &[]),
        step("confirm", &[&[0]]),
        step("submit", &[&[1]]).once().end().success(&[200, 201]),
        step("cancel", &[&[0]]).end(),
    ])
}

/// A cart, two ways to pay, and a step that takes either.
fn payment() -> Flow {
    flow(vec![
        step("cart", &[]),
        step("card", &[&[0]]),
        step("wallet", &[&[0]]),
        step("pay", &[&[1], &[2]]).end(),
    ])
}

/// Shipping needs the address and the payment, or the express step alone.
fn shipping() -> Flow {
    flow(vec![
        step("cart", &[]),
        step("address", &[&[0]]),
        step("payment", &[&[0]]),
        step("ship", &[&[1, 2], &[4]]),
        step("express", &[&[0]]),
    ])
}

/// Two ways in.
fn doors() -> Flow {
    flow(vec![
        step("login", &[]),
        step("guest", &[]),
        step("browse", &[&[0], &[1]]),
        step("account", &[&[0, 2]]),
    ])
}

fn retry() -> Flow {
    flow(vec![
        step("a", &[]),
        step("b", &[&[0]]).once(),
        step("c", &[&[1]]),
    ])
}

fn two() -> Flow {
    flow(vec![step("a", &[]), step("b", &[&[0]])])
}

/// A request: the step and the status that the upstream answers.
type Request = (u8, u16);
/// What happens to it: the verdict, whether the step completed, and the
/// complete steps and the end of the journey afterwards.
type Seen = (Verdict, bool, u32, bool);

/// What a proxy does with a sequence of requests of one client, written
/// here with the three functions it calls: the verdict, whether the step
/// completed, and the state of the journey after the request.
fn run(flow: &Flow, script: &[Request]) -> Vec<Seen> {
    let mut journey: Option<State> = None;
    let mut seen = Vec::new();
    for &(step, status) in script {
        let carried = journey.map_or(Journey::None(Cause::NoJourney), Journey::Live);
        let verdict = check(flow, step, &carried);
        let base = match verdict {
            Verdict::Start => Some(State::default()),
            Verdict::Pass => journey,
            Verdict::Reject(_) => None,
        };
        let success = flow
            .steps
            .get(usize::from(step))
            .is_some_and(|found| is_success(found, status));
        let completed = match base {
            Some(state) if success => {
                journey = Some(complete(flow, step, state));
                true
            }
            _ => false,
        };
        let state = journey.unwrap_or_default();
        seen.push((verdict, completed, state.done, state.ended));
    }
    seen
}

struct Case {
    name: &'static str,
    flow: Flow,
    rows: Vec<(Request, Seen)>,
}

fn cases() -> Vec<Case> {
    use Cause::{Ended, NoJourney, OutOfSequence, Repeated};
    vec![
        Case {
            name: "rule 1 and 6: a journey in order",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 201), (Pass, true, 0b0111, true)),
            ],
        },
        Case {
            name: "rule 2: no journey",
            flow: checkout(),
            rows: vec![
                ((1, 200), (reject(NoJourney), false, 0, false)),
                ((2, 200), (reject(NoJourney), false, 0, false)),
                ((3, 200), (reject(NoJourney), false, 0, false)),
            ],
        },
        Case {
            name: "rule 3: nothing but an entry step after the end",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, true)),
                // Submit is `once` and complete too: the end comes first.
                ((2, 200), (reject(Ended), false, 0b0111, true)),
                ((1, 200), (reject(Ended), false, 0b0111, true)),
                ((3, 200), (reject(Ended), false, 0b0111, true)),
            ],
        },
        Case {
            name: "an entry step after the end starts a new journey",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, true)),
                // Nothing of the old journey is left.
                ((0, 200), (Start, true, 0b0001, false)),
                ((2, 200), (reject(OutOfSequence), false, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, true)),
            ],
        },
        Case {
            name: "an entry step that fails after the end starts nothing",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((3, 200), (Pass, true, 0b1001, true)),
                ((0, 500), (Start, false, 0b1001, true)),
                ((1, 200), (reject(Ended), false, 0b1001, true)),
            ],
        },
        Case {
            name: "rule 5: a step that was skipped",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((2, 200), (reject(OutOfSequence), false, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, true)),
            ],
        },
        Case {
            name: "a status that is no success completes nothing",
            flow: checkout(),
            rows: vec![
                ((0, 500), (Start, false, 0, false)),
                ((1, 200), (reject(NoJourney), false, 0, false)),
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 503), (Pass, false, 0b0001, false)),
                ((2, 200), (reject(OutOfSequence), false, 0b0001, false)),
                ((1, 404), (Pass, false, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, true)),
            ],
        },
        Case {
            name: "a list of success statuses replaces 200 to 299",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 204), (Pass, false, 0b0011, false)),
                ((2, 299), (Pass, false, 0b0011, false)),
                ((2, 202), (Pass, false, 0b0011, false)),
                // It did not complete, so `once` and `end` did not happen.
                ((2, 201), (Pass, true, 0b0111, true)),
            ],
        },
        Case {
            name: "without a list every status of 200 to 299 is a success",
            flow: two(),
            rows: vec![
                ((0, 199), (Start, false, 0, false)),
                ((0, 300), (Start, false, 0, false)),
                ((0, 0), (Start, false, 0, false)),
                ((0, 100), (Start, false, 0, false)),
                ((0, 599), (Start, false, 0, false)),
                ((0, u16::MAX), (Start, false, 0, false)),
                ((0, 299), (Start, true, 0b01, false)),
                ((1, 199), (Pass, false, 0b01, false)),
                ((1, 300), (Pass, false, 0b01, false)),
                ((1, 200), (Pass, true, 0b11, false)),
            ],
        },
        Case {
            name: "rule 4: a step that is once",
            flow: retry(),
            rows: vec![
                ((0, 200), (Start, true, 0b001, false)),
                // A try that failed is not the one time.
                ((1, 500), (Pass, false, 0b001, false)),
                ((1, 200), (Pass, true, 0b011, false)),
                ((1, 200), (reject(Repeated), false, 0b011, false)),
                ((2, 200), (Pass, true, 0b111, false)),
                ((1, 200), (reject(Repeated), false, 0b111, false)),
                // A step that is not `once` runs as often as it likes.
                ((2, 200), (Pass, true, 0b111, false)),
                ((2, 200), (Pass, true, 0b111, false)),
            ],
        },
        Case {
            name: "alternatives: the second line holds",
            flow: payment(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((3, 200), (reject(OutOfSequence), false, 0b0001, false)),
                ((2, 200), (Pass, true, 0b0101, false)),
                ((3, 200), (Pass, true, 0b1101, true)),
            ],
        },
        Case {
            name: "alternatives: the first line holds",
            flow: payment(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((3, 200), (Pass, true, 0b1011, true)),
            ],
        },
        Case {
            name: "alternatives: both lines hold",
            flow: payment(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, false)),
                ((3, 200), (Pass, true, 0b1111, true)),
            ],
        },
        Case {
            name: "a line of two steps needs both",
            flow: shipping(),
            rows: vec![
                ((0, 200), (Start, true, 0b00001, false)),
                ((3, 200), (reject(OutOfSequence), false, 0b00001, false)),
                ((1, 200), (Pass, true, 0b00011, false)),
                ((3, 200), (reject(OutOfSequence), false, 0b00011, false)),
                ((2, 200), (Pass, true, 0b00111, false)),
                ((3, 200), (Pass, true, 0b01111, false)),
            ],
        },
        Case {
            name: "a line of two steps in the other order",
            flow: shipping(),
            rows: vec![
                ((0, 200), (Start, true, 0b00001, false)),
                ((2, 200), (Pass, true, 0b00101, false)),
                ((3, 200), (reject(OutOfSequence), false, 0b00101, false)),
                ((1, 200), (Pass, true, 0b00111, false)),
                ((3, 200), (Pass, true, 0b01111, false)),
            ],
        },
        Case {
            name: "a line of one step beside a line of two",
            flow: shipping(),
            rows: vec![
                ((0, 200), (Start, true, 0b00001, false)),
                ((1, 200), (Pass, true, 0b00011, false)),
                ((4, 200), (Pass, true, 0b10011, false)),
                ((3, 200), (Pass, true, 0b11011, false)),
            ],
        },
        Case {
            name: "two entry steps: the second one starts",
            flow: doors(),
            rows: vec![
                ((2, 200), (reject(NoJourney), false, 0, false)),
                ((1, 200), (Start, true, 0b0010, false)),
                ((2, 200), (Pass, true, 0b0110, false)),
                ((3, 200), (reject(OutOfSequence), false, 0b0110, false)),
                // The other entry step joins the journey that is live.
                ((0, 200), (Pass, true, 0b0111, false)),
                ((3, 200), (Pass, true, 0b1111, false)),
            ],
        },
        Case {
            name: "two entry steps: the first one starts",
            flow: doors(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, false)),
            ],
        },
        Case {
            name: "an entry step in a live journey keeps what is complete",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
                ((0, 200), (Pass, true, 0b0011, false)),
                ((0, 500), (Pass, false, 0b0011, false)),
                ((2, 200), (Pass, true, 0b0111, true)),
            ],
        },
        Case {
            name: "an end that is not the last step of the policy",
            flow: checkout(),
            rows: vec![
                ((0, 200), (Start, true, 0b0001, false)),
                ((3, 200), (Pass, true, 0b1001, true)),
                ((1, 200), (reject(Ended), false, 0b1001, true)),
                ((3, 200), (reject(Ended), false, 0b1001, true)),
            ],
        },
        Case {
            name: "a flow of one step that is entry and end",
            flow: flow(vec![step("ping", &[]).end()]),
            rows: vec![
                ((0, 200), (Start, true, 0b1, true)),
                ((0, 200), (Start, true, 0b1, true)),
                ((0, 500), (Start, false, 0b1, true)),
                ((0, 200), (Start, true, 0b1, true)),
            ],
        },
        Case {
            name: "rule 1 comes first: once does not refuse an entry step",
            flow: flow(vec![step("a", &[]).once(), step("b", &[&[0]])]),
            rows: vec![
                ((0, 200), (Start, true, 0b01, false)),
                ((0, 200), (Pass, true, 0b01, false)),
                ((1, 200), (Pass, true, 0b11, false)),
                ((0, 200), (Pass, true, 0b11, false)),
            ],
        },
        Case {
            name: "a step that the flow does not have",
            flow: checkout(),
            rows: vec![
                ((4, 200), (reject(NoJourney), false, 0, false)),
                ((0, 200), (Start, true, 0b0001, false)),
                ((4, 200), (reject(NoJourney), false, 0b0001, false)),
                ((31, 200), (reject(NoJourney), false, 0b0001, false)),
                ((32, 200), (reject(NoJourney), false, 0b0001, false)),
                ((u8::MAX, 200), (reject(NoJourney), false, 0b0001, false)),
                ((1, 200), (Pass, true, 0b0011, false)),
            ],
        },
        Case {
            name: "a flow without a step",
            flow: flow(Vec::new()),
            rows: vec![
                ((0, 200), (reject(NoJourney), false, 0, false)),
                ((1, 200), (reject(NoJourney), false, 0, false)),
                ((u8::MAX, 200), (reject(NoJourney), false, 0, false)),
            ],
        },
    ]
}

#[test]
fn the_rule_by_table() {
    for case in cases() {
        let script: Vec<Request> = case.rows.iter().map(|row| row.0).collect();
        let expected: Vec<Seen> = case.rows.iter().map(|row| row.1).collect();
        assert_eq!(run(&case.flow, &script), expected, "{}", case.name);

        // The simulator runs the same rule and has to agree.
        let events: Vec<Event> = script
            .iter()
            .map(|&(step, status)| Event {
                step,
                status,
                wait_s: 0,
                fresh: false,
                values: [arkgate_flow::Carried::None; 2],
                client: 0,
            })
            .collect();
        // A refusal of a live journey for a cause of `is_strike` is a
        // strike, and a start begins a journey with none.
        let mut strikes = 0u8;
        let outcomes: Vec<Outcome> = expected
            .iter()
            .map(|&(verdict, completed, done, ended)| {
                match verdict {
                    Start => strikes = 0,
                    Verdict::Reject(cause) if is_strike(cause, Refusal::default()) => strikes += 1,
                    _ => {}
                }
                Outcome {
                    verdict,
                    completed,
                    state: State {
                        done,
                        ended,
                        // Every request is at second 0, so `now` is 1 and the
                        // journey that holds a step has `last` 1.
                        last: u32::from(done != 0),
                        ..State::default()
                    },
                    expired: false,
                    strikes,
                    locked: false,
                }
            })
            .collect();
        assert_eq!(simulate(&case.flow, &events), outcomes, "{}", case.name);
    }
}

#[test]
fn a_flow_of_32_steps_uses_every_bit() {
    let mut steps = vec![step("s0", &[])];
    for at in 1..32u8 {
        steps.push(step(&format!("s{at}"), &[&[at - 1]]));
    }
    let last = steps.pop().expect("32 steps").once().end();
    steps.push(last);
    let flow = flow(steps);

    // The last step before the others: refused, whatever the bit.
    let early = run(&flow, &[(0, 200), (31, 200)]);
    assert_eq!(
        early.last(),
        Some(&(reject(Cause::OutOfSequence), false, 1, false))
    );

    let script: Vec<Request> = (0..32).map(|step| (step, 200)).collect();
    let seen = run(&flow, &script);
    for (at, row) in seen.iter().enumerate() {
        let verdict = if at == 0 { Start } else { Pass };
        let done = u32::MAX >> (31 - at);
        assert_eq!(*row, (verdict, true, done, at == 31), "step {at}");
    }
    assert_eq!(
        check(
            &flow,
            31,
            &Journey::Live(State {
                done: u32::MAX,
                ended: false,
                ..State::default()
            })
        ),
        reject(Cause::Repeated)
    );
}

#[test]
fn a_step_past_32_is_refused_even_as_an_entry_step() {
    // The compiler stops at 32 steps. A flow from somewhere else that has
    // more cannot keep those steps in 32 bits, so they never pass.
    let steps: Vec<FlowStep> = (0..40).map(|at| step(&format!("s{at}"), &[])).collect();
    let flow = flow(steps);
    let live = State {
        done: u32::MAX,
        ended: false,
        ..State::default()
    };
    for at in 0..=u8::MAX {
        let expected = if at < 32 {
            (Start, Pass)
        } else {
            (reject(Cause::NoJourney), reject(Cause::NoJourney))
        };
        let seen = (
            check(&flow, at, &Journey::None(Cause::NoJourney)),
            check(&flow, at, &Journey::Live(live)),
        );
        assert_eq!(seen, expected, "step {at}");
        if at >= 32 {
            assert_eq!(complete(&flow, at, State::default()), State::default());
            assert_eq!(complete(&flow, at, live), live);
        }
    }
}

#[test]
fn the_cause_of_a_missing_journey_is_handed_back() {
    let flow = checkout();
    let causes = [
        Cause::NoJourney,
        Cause::Forged,
        Cause::Shape,
        Cause::Expired,
        Cause::Actor,
    ];
    for cause in causes {
        let journey = Journey::None(cause);
        // Rule 1: an entry step is never refused.
        assert_eq!(check(&flow, 0, &journey), Start, "{cause:?}");
        // Rule 2, for every step that is not an entry.
        for step in 1..4 {
            assert_eq!(check(&flow, step, &journey), reject(cause), "{cause:?}");
        }
    }
}

#[test]
fn the_rules_apply_in_their_order() {
    let flow = flow(vec![
        step("a", &[]),
        step("b", &[&[0]]).once(),
        step("c", &[&[0, 1]]),
    ]);
    let live = |done, ended| {
        Journey::Live(State {
            done,
            ended,
            ..State::default()
        })
    };
    let rows = [
        // Rule 1 before all: an entry step with any journey.
        (0, live(0, false), Pass),
        (0, live(0b111, false), Pass),
        (0, live(0b111, true), Start),
        (0, live(0, true), Start),
        // Rule 3 before 4 and 5: ended, complete and once, nothing holds.
        (1, live(0b010, true), reject(Cause::Ended)),
        (1, live(0, true), reject(Cause::Ended)),
        (2, live(0b111, true), reject(Cause::Ended)),
        // Rule 4 before 5: complete and once while its line does not hold.
        (1, live(0b010, false), reject(Cause::Repeated)),
        (1, live(0b011, false), reject(Cause::Repeated)),
        // Rule 5: a live journey without the steps.
        (1, live(0, false), reject(Cause::OutOfSequence)),
        (1, live(0b100, false), reject(Cause::OutOfSequence)),
        (2, live(0b001, false), reject(Cause::OutOfSequence)),
        (2, live(0b010, false), reject(Cause::OutOfSequence)),
        (2, live(0b100, false), reject(Cause::OutOfSequence)),
        // Rule 6.
        (1, live(0b001, false), Pass),
        (1, live(0b101, false), Pass),
        (2, live(0b011, false), Pass),
        (2, live(0b111, false), Pass),
        // Bits of steps that the flow does not have change nothing.
        (2, live(!0b011, false), reject(Cause::OutOfSequence)),
        (2, live(u32::MAX, false), Pass),
    ];
    for (step, journey, expected) in rows {
        assert_eq!(check(&flow, step, &journey), expected, "{step} {journey:?}");
    }
}

#[test]
fn a_line_that_the_compiler_never_writes_does_not_hold() {
    let everything = Journey::Live(State {
        done: u32::MAX,
        ended: false,
        ..State::default()
    });
    let refused = reject(Cause::OutOfSequence);
    let rows: [(&[&[u8]], Verdict); 9] = [
        // A line without a step.
        (&[&[]], refused),
        (&[&[], &[]], refused),
        // A step that the flow does not have, or that 32 bits do not hold.
        (&[&[2]], refused),
        (&[&[31]], refused),
        (&[&[32]], refused),
        (&[&[u8::MAX]], refused),
        (&[&[0, 2]], refused),
        // A good line beside a bad one is enough, as with every other.
        (&[&[], &[0]], Pass),
        (&[&[200], &[0]], Pass),
    ];
    for (after, expected) in rows {
        let flow = flow(vec![step("a", &[]), step("b", after)]);
        assert_eq!(check(&flow, 1, &everything), expected, "{after:?}");
    }
    // A step that needs itself can never be the first to run.
    let flow = flow(vec![step("a", &[]), step("b", &[&[1]])]);
    let started = Journey::Live(State {
        done: 0b01,
        ended: false,
        ..State::default()
    });
    assert_eq!(check(&flow, 1, &started), refused);
}

#[test]
fn success_by_table() {
    let default = step("a", &[]);
    let listed = step("a", &[]).success(&[200, 201]);
    let odd = step("a", &[]).success(&[302, 404, 599]);
    let long = step("a", &[]).success(&(100..=599).step_by(7).collect::<Vec<u16>>());
    let rows: [(&FlowStep, u16, bool); 24] = [
        (&default, 199, false),
        (&default, 200, true),
        (&default, 204, true),
        (&default, 299, true),
        (&default, 300, false),
        (&default, 0, false),
        (&default, 100, false),
        (&default, 404, false),
        (&default, 500, false),
        (&default, u16::MAX, false),
        (&listed, 200, true),
        (&listed, 201, true),
        (&listed, 202, false),
        (&listed, 204, false),
        (&listed, 199, false),
        (&listed, 500, false),
        // A list can name a status outside 200 to 299, and then nothing
        // else counts.
        (&odd, 302, true),
        (&odd, 404, true),
        (&odd, 599, true),
        (&odd, 200, false),
        (&odd, 0, false),
        // A list longer than the compiler allows is read to its end.
        (&long, 100, true),
        (&long, 597, true),
        (&long, 598, false),
    ];
    for (step, status, expected) in rows {
        assert_eq!(is_success(step, status), expected, "{status}");
    }
}

#[test]
fn complete_by_table() {
    let flow = checkout();
    let state = |done, ended| State {
        done,
        ended,
        ..State::default()
    };
    let rows = [
        // A start.
        (0, state(0, false), state(0b0001, false)),
        // A step is added and nothing is taken away.
        (1, state(0b0001, false), state(0b0011, false)),
        (1, state(0b1001, false), state(0b1011, false)),
        // Again changes nothing.
        (1, state(0b0011, false), state(0b0011, false)),
        // An end step ends, and an end stays.
        (2, state(0b0011, false), state(0b0111, true)),
        (3, state(0b0001, false), state(0b1001, true)),
        (1, state(0b0001, true), state(0b0011, true)),
        // A step outside the flow.
        (4, state(0b0001, false), state(0b0001, false)),
        (u8::MAX, state(0, false), state(0, false)),
        // Bits that were there stay, also the ones of no step.
        (0, state(0xf000_0000, false), state(0xf000_0001, false)),
    ];
    for (step, before, after) in rows {
        assert_eq!(complete(&flow, step, before), after, "{step} {before:?}");
    }
}

#[test]
fn merge_by_table() {
    let state = |done, ended| State {
        done,
        ended,
        ..State::default()
    };
    let rows = [
        (state(0, false), state(0, false), state(0, false)),
        (state(0b01, false), state(0b10, false), state(0b11, false)),
        (state(0b01, true), state(0b10, false), state(0b11, true)),
        (state(0b01, false), state(0b10, true), state(0b11, true)),
        (state(0b11, true), state(0, false), state(0b11, true)),
        (
            state(u32::MAX, false),
            state(1, true),
            state(u32::MAX, true),
        ),
    ];
    for (left, right, merged) in rows {
        assert_eq!(left.merge(right), merged);
        assert_eq!(right.merge(left), merged);
    }
    assert_eq!(State::default(), state(0, false));
}
