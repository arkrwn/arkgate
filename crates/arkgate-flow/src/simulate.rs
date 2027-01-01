//! The simulator of the admin role.

use arkgate_engine::ir::Flow;

use crate::rule::{
    Carried, Cause, Journey, Refusal, State, Verdict, check, complete, count, is_expired,
    is_strike, is_success, readable,
};

/// One request of the virtual client and the answer of the upstream to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    /// The index of the step in the flow.
    pub step: u8,
    /// The status that the upstream answers when the request reaches it.
    pub status: u16,
    /// Seconds that pass before the request.
    pub wait_s: u32,
    /// The client lost its ticket before the request.
    pub fresh: bool,
    /// What the request carries for each value slot of the step.
    pub values: [Carried; 2],
    /// The virtual client that sends the request, 0 to 3. A journey that
    /// one client started and another continues has no usable journey with
    /// the cause [`Cause::Actor`] when the flow has a pin.
    pub client: u8,
}

/// What a proxy does with one [`Event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// The step completed: the request was not refused and the status is a
    /// success of the step.
    pub completed: bool,
    /// The journey that the client holds after the event. Empty when it
    /// holds none.
    pub state: State,
    /// The journey that the client held at the event was past its life.
    pub expired: bool,
    /// The strikes of the journey that the client holds after the event.
    pub strikes: u8,
    /// The journey is locked after the event.
    pub locked: bool,
}

/// The most events of one script. The rest is ignored.
pub const MAX_EVENTS: usize = 64;

/// Runs a script of one virtual client through one proxy, with the same
/// [`check`], [`is_success`], [`complete`] and [`is_expired`] as a proxy.
///
/// - The clock starts at 0 seconds. `wait_s` moves it before the event. It
///   stops at `u32::MAX` seconds and never wraps.
/// - The client keeps the last ticket it was given and sends it with every
///   request, also when the journey of that ticket expired or ended: such a
///   request is answered as a proxy answers it, with `expired` or `ended`.
///   `fresh` drops the ticket before the event. The proxy would still have
///   the journey in its table, but nothing names it any more, so it is gone.
/// - The proxy is one replica whose table never fills, so the state of a
///   journey is exactly what its completed steps made it.
/// - A journey that completes an entry step under [`Verdict::Start`] starts
///   at the time of that event.
/// - The mode of the flow plays no part: the outcome is what `enforce`
///   does, which is also what `shadow` records and completes.
/// - An event on a step that the flow does not have is refused with
///   [`Cause::NoJourney`] and completes nothing.
/// - A request that passes in a journey that exists is counted for the
///   `budget` of the flow and the `tries` of its step, as a proxy counts it
///   when it forwards the request. A guard is not played: a script has
///   steps and no other paths.
///
/// At most [`MAX_EVENTS`] events are run, so the answer has at most that
/// many outcomes, one for each event in the order of the script.
#[must_use]
pub fn simulate(flow: &Flow, script: &[Event]) -> Vec<Outcome> {
    let mut outcomes = Vec::with_capacity(script.len().min(MAX_EVENTS));
    let mut clock = 0u32;
    // The journey of the ticket that the client holds, its start, the
    // client that started it and its strikes.
    let mut held: Option<Held> = None;

    for event in script.iter().take(MAX_EVENTS) {
        clock = clock.saturating_add(event.wait_s);
        // The gap counts from `last`, and 0 means none, so the clock of the
        // gap starts at 1.
        let now = u64::from(clock) + 1;
        if event.fresh {
            held = None;
        }
        let (journey, expired) = match held {
            None => (Journey::None(Cause::NoJourney), false),
            Some(live) if is_expired(flow, live.started, u64::from(clock)) => {
                (Journey::None(Cause::Expired), true)
            }
            Some(live) if !flow.pin.is_empty() && live.client != event.client => {
                (Journey::None(Cause::Actor), false)
            }
            Some(live) => (Journey::Live(live.state), false),
        };
        let verdict = check(flow, event.step, &journey, now, &event.values);
        if let (Verdict::Reject(cause), Journey::Live(_), Some(live)) =
            (verdict, journey, held.as_mut())
            && is_strike(cause, Refusal::default())
        {
            live.strikes = live.strikes.saturating_add(1);
            if flow.strikes.is_some_and(|limit| live.strikes >= limit) {
                live.state.locked = true;
            }
        }
        // A request that passes in a journey that exists is forwarded, and
        // the journey counts it, whatever the upstream answers.
        if let (Verdict::Pass, Some(live)) = (verdict, held.as_mut()) {
            live.state = count(flow, event.step, live.state);
        }
        // The state that a success builds on.
        let base = match (verdict, held) {
            (Verdict::Start, _) => Some(Held {
                state: State::default(),
                started: clock,
                client: event.client,
                strikes: 0,
            }),
            (Verdict::Pass, Some(live)) => Some(live),
            (Verdict::Pass, None) | (Verdict::Reject(_), _) => None,
        };
        let step = flow.steps.get(usize::from(event.step));
        let completed = match (base, step) {
            (Some(live), Some(step))
                if is_success(step, event.status) && readable(&event.values) =>
            {
                held = Some(Held {
                    state: complete(flow, event.step, live.state, now, &event.values),
                    ..live
                });
                true
            }
            _ => false,
        };
        outcomes.push(Outcome {
            verdict,
            completed,
            state: held.map_or_else(State::default, |live| live.state),
            expired,
            strikes: held.map_or(0, |live| live.strikes),
            locked: held.is_some_and(|live| live.state.locked),
        });
    }
    outcomes
}

/// The journey that the virtual client holds.
#[derive(Clone, Copy)]
struct Held {
    state: State,
    started: u32,
    client: u8,
    strikes: u8,
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_engine::Mode;
    use arkgate_engine::ir::{FlowBind, FlowCarrier, FlowStep};

    const START: u8 = 0;
    const CONFIRM: u8 = 1;
    const SUBMIT: u8 = 2;

    fn step(id: &str, after: &[&[u8]], end: bool) -> FlowStep {
        FlowStep {
            id: id.into(),
            route: format!("route-{id}"),
            after: after.iter().map(|line| line.to_vec()).collect(),
            once: false,
            end,
            success: Vec::new(),
            gap_min_s: None,
            gap_max_s: None,
            values: Vec::new(),
            tries: None,
        }
    }

    /// start, confirm after start, submit after confirm and the end.
    fn checkout(expires_s: u32) -> Flow {
        Flow {
            id: "checkout".into(),
            mode: Mode::Enforce,
            bind: FlowBind::Ticket,
            carrier: FlowCarrier::Cookie,
            expires_s,
            status: 403,
            shape: 0x0102_0304,
            pin: Vec::new(),
            strikes: None,
            decoy: None,
            values: Vec::new(),
            steps: vec![
                step("start", &[], false),
                step("confirm", &[&[START]], false),
                step("submit", &[&[CONFIRM]], true),
            ],
            global: false,
            store_refuses: false,
            budget: None,
            guards: Vec::new(),
        }
    }

    fn event(step: u8, status: u16, wait_s: u32, fresh: bool) -> Event {
        Event {
            step,
            status,
            wait_s,
            fresh,
            values: [Carried::None; 2],
            client: 0,
        }
    }

    fn ok(step: u8) -> Event {
        event(step, 200, 0, false)
    }

    /// `last` is the clock of the newest completion plus 1, because the
    /// simulator hands `clock + 1` to the rule as `now`.
    fn outcome(verdict: Verdict, completed: bool, done: u32, ended: bool, last: u32) -> Outcome {
        Outcome {
            verdict,
            completed,
            state: State {
                done,
                ended,
                last,
                ..State::default()
            },
            expired: false,
            strikes: 0,
            locked: false,
        }
    }

    #[test]
    fn a_journey_in_order_passes_and_ends() {
        let outcomes = simulate(&checkout(900), &[ok(START), ok(CONFIRM), ok(SUBMIT)]);
        assert_eq!(
            outcomes,
            [
                outcome(Verdict::Start, true, 0b001, false, 1),
                outcome(Verdict::Pass, true, 0b011, false, 1),
                outcome(Verdict::Pass, true, 0b111, true, 1),
            ]
        );
    }

    #[test]
    fn an_empty_script_has_no_outcome() {
        assert!(simulate(&checkout(900), &[]).is_empty());
    }

    #[test]
    fn a_journey_lives_until_its_last_second() {
        // The journey starts at second 5 and lives for 60.
        let script = [
            event(START, 200, 5, false),
            event(CONFIRM, 500, 59, false),
            event(CONFIRM, 200, 1, false),
        ];
        let outcomes = simulate(&checkout(60), &script);
        assert_eq!(
            outcomes,
            [
                outcome(Verdict::Start, true, 0b001, false, 6),
                outcome(Verdict::Pass, false, 0b001, false, 6),
                Outcome {
                    expired: true,
                    ..outcome(Verdict::Reject(Cause::Expired), false, 0b001, false, 6)
                },
            ]
        );
    }

    #[test]
    fn an_entry_step_starts_a_new_journey_after_the_old_one_expired() {
        let script = [
            ok(START),
            ok(CONFIRM),
            event(START, 200, 60, false),
            ok(SUBMIT),
            ok(CONFIRM),
            // The new journey started at second 60, so it lives to 120.
            event(SUBMIT, 200, 59, false),
        ];
        let outcomes = simulate(&checkout(60), &script);
        assert_eq!(
            outcomes,
            [
                outcome(Verdict::Start, true, 0b001, false, 1),
                outcome(Verdict::Pass, true, 0b011, false, 1),
                // The old journey is gone with what it had complete.
                Outcome {
                    expired: true,
                    ..outcome(Verdict::Start, true, 0b001, false, 61)
                },
                // A step out of sequence in a live journey is a strike, and
                // the journey keeps it.
                Outcome {
                    strikes: 1,
                    ..outcome(
                        Verdict::Reject(Cause::OutOfSequence),
                        false,
                        0b001,
                        false,
                        61
                    )
                },
                Outcome {
                    strikes: 1,
                    ..outcome(Verdict::Pass, true, 0b011, false, 61)
                },
                Outcome {
                    strikes: 1,
                    ..outcome(Verdict::Pass, true, 0b111, true, 120)
                },
            ]
        );
    }

    #[test]
    fn an_entry_step_that_fails_leaves_the_expired_ticket_with_the_client() {
        let script = [ok(START), event(START, 500, 60, false), ok(CONFIRM)];
        let outcomes = simulate(&checkout(60), &script);
        let expired = |verdict| Outcome {
            expired: true,
            ..outcome(verdict, false, 0b001, false, 1)
        };
        assert_eq!(
            outcomes,
            [
                outcome(Verdict::Start, true, 0b001, false, 1),
                expired(Verdict::Start),
                expired(Verdict::Reject(Cause::Expired)),
            ]
        );
    }

    #[test]
    fn a_client_that_lost_its_ticket_has_no_journey() {
        let script = [
            ok(START),
            event(CONFIRM, 200, 0, true),
            ok(CONFIRM),
            event(START, 200, 0, true),
            ok(CONFIRM),
        ];
        let outcomes = simulate(&checkout(900), &script);
        assert_eq!(
            outcomes,
            [
                outcome(Verdict::Start, true, 0b001, false, 1),
                outcome(Verdict::Reject(Cause::NoJourney), false, 0, false, 0),
                outcome(Verdict::Reject(Cause::NoJourney), false, 0, false, 0),
                outcome(Verdict::Start, true, 0b001, false, 1),
                outcome(Verdict::Pass, true, 0b011, false, 1),
            ]
        );
    }

    #[test]
    fn a_lost_ticket_is_not_an_expired_one() {
        // The ticket is dropped before the time is looked at.
        let script = [ok(START), event(CONFIRM, 200, 3600, true)];
        let outcomes = simulate(&checkout(60), &script);
        assert_eq!(
            outcomes.last(),
            Some(&outcome(
                Verdict::Reject(Cause::NoJourney),
                false,
                0,
                false,
                0
            ))
        );
    }

    #[test]
    fn a_step_outside_the_flow_is_refused_and_changes_nothing() {
        for step in [3, 31, 32, 200, u8::MAX] {
            let outcomes = simulate(&checkout(900), &[ok(START), ok(step), ok(CONFIRM)]);
            assert_eq!(
                outcomes,
                [
                    outcome(Verdict::Start, true, 0b001, false, 1),
                    outcome(Verdict::Reject(Cause::NoJourney), false, 0b001, false, 1),
                    outcome(Verdict::Pass, true, 0b011, false, 1),
                ],
                "step {step}"
            );
        }
    }

    #[test]
    fn a_script_is_cut_at_the_limit() {
        for (events, expected) in [
            (MAX_EVENTS - 1, MAX_EVENTS - 1),
            (MAX_EVENTS, MAX_EVENTS),
            (MAX_EVENTS + 1, MAX_EVENTS),
            (10 * MAX_EVENTS, MAX_EVENTS),
        ] {
            let script = vec![ok(START); events];
            assert_eq!(simulate(&checkout(900), &script).len(), expected);
        }
        // What is cut is not run: the step that would start the journey is
        // the first event past the limit.
        let mut script = vec![ok(CONFIRM); MAX_EVENTS];
        script.push(ok(START));
        script.push(ok(CONFIRM));
        let outcomes = simulate(&checkout(900), &script);
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.verdict == Verdict::Reject(Cause::NoJourney))
        );
    }

    #[test]
    fn the_clock_stops_at_its_end_and_does_not_wrap() {
        let mut flow = checkout(u32::MAX);
        let script = [
            ok(START),
            event(CONFIRM, 200, u32::MAX - 1, false),
            // One more second is the whole life of the journey.
            event(SUBMIT, 200, 1, false),
            event(START, 200, u32::MAX, false),
            // A journey that starts at the end of the clock never ages.
            event(CONFIRM, 200, u32::MAX, false),
        ];
        let outcomes = simulate(&flow, &script);
        assert_eq!(
            outcomes,
            [
                outcome(Verdict::Start, true, 0b001, false, 1),
                outcome(Verdict::Pass, true, 0b011, false, u32::MAX),
                Outcome {
                    expired: true,
                    ..outcome(
                        Verdict::Reject(Cause::Expired),
                        false,
                        0b011,
                        false,
                        u32::MAX
                    )
                },
                Outcome {
                    expired: true,
                    ..outcome(Verdict::Start, true, 0b001, false, u32::MAX)
                },
                outcome(Verdict::Pass, true, 0b011, false, u32::MAX),
            ]
        );

        // A flow without a life: every journey is expired at once.
        flow.expires_s = 0;
        let outcomes = simulate(&flow, &[ok(START), ok(CONFIRM)]);
        assert_eq!(
            outcomes.last(),
            Some(&Outcome {
                expired: true,
                ..outcome(Verdict::Reject(Cause::Expired), false, 0b001, false, 1)
            })
        );
    }

    #[test]
    fn the_mode_of_the_flow_plays_no_part() {
        let script = [ok(CONFIRM), ok(START), ok(SUBMIT), ok(CONFIRM), ok(SUBMIT)];
        let enforce = checkout(900);
        let shadow = Flow {
            mode: Mode::Shadow,
            ..enforce.clone()
        };
        assert_eq!(simulate(&enforce, &script), simulate(&shadow, &script));
    }
}
