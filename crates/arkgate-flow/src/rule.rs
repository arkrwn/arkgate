//! The rule of section 3 of the design: which request on a step passes, and
//! what a completed step does to a journey.

use arkgate_engine::ir::{Flow, FlowStep};

/// The merged state of one journey. Bit i of `done` is step i of the flow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub done: u32,
    pub ended: bool,
    /// Unix seconds of the newest completion. 0: none.
    pub last: u32,
    /// The value tags that the journey fixed, by slot. All zero: not fixed.
    pub values: [[u8; 8]; 2],
    /// The journey is locked by its strikes. Comes from the table only, a
    /// ticket never says it.
    pub locked: bool,
    /// The requests of the journey that were forwarded, for the `budget`
    /// of the flow. Comes from the table only.
    pub spent: u16,
    /// The requests that were forwarded on the steps with `tries`, at the
    /// place that [`Flow::tries_of`] gives a step. Comes from the table
    /// only.
    pub tries: [u8; Flow::MAX_TRIES_STEPS],
}

/// What the request on a step carries for one slot of the flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carried {
    /// The step has no value in this slot.
    None,
    /// The step has one and the request carries none that is usable.
    Missing,
    /// The tag of the value of the request, see [`crate::value_tag`].
    Tag([u8; 8]),
}

impl State {
    /// The union of two views of one journey: a step is complete when one
    /// of them says so, the journey ended or is locked when one of them
    /// says so, `last` is the newer one and, for each slot, the value that
    /// is set wins, and of two that differ the smaller does. Of two counts
    /// the larger one stays.
    ///
    /// The order does not matter and a view merged twice changes nothing,
    /// so the ticket and the table can be merged in any order. Nothing is
    /// ever taken away: an old view cannot make a step open again or make
    /// an ended journey live.
    #[must_use]
    pub fn merge(self, other: State) -> State {
        let mut values = [[0u8; 8]; 2];
        for ((slot, mine), theirs) in values.iter_mut().zip(self.values).zip(other.values) {
            *slot = if mine == [0u8; 8] {
                theirs
            } else if theirs == [0u8; 8] {
                mine
            } else {
                mine.min(theirs)
            };
        }
        let mut tries = self.tries;
        for (mine, theirs) in tries.iter_mut().zip(other.tries) {
            *mine = (*mine).max(theirs);
        }
        State {
            done: self.done | other.done,
            ended: self.ended || other.ended,
            last: self.last.max(other.last),
            values,
            locked: self.locked || other.locked,
            spent: self.spent.max(other.spent),
            tries,
        }
    }
}

/// What happens to a request on a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// An entry step without a live journey, or with one that ended. The
    /// request is forwarded and a success starts a new journey: the caller
    /// draws a new id and completes the step from `State::default()`.
    Start,
    /// The request is forwarded and a success completes the step in the
    /// journey that the client has.
    Pass,
    /// The request is not forwarded in `enforce`, and never completes the
    /// step.
    Reject(Cause),
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The client sent no ticket, or more than one, or the flow has no such
    /// step.
    NoJourney,
    /// What the client sent is not a ticket of this proxy.
    Forged,
    /// The ticket belongs to another shape of the flow.
    Shape,
    /// The journey is past its life.
    Expired,
    /// The ticket is bound to another subject.
    Actor,
    /// The journey ended.
    Ended,
    /// The step is `once` and complete.
    Repeated,
    /// No `after` line of the step holds.
    OutOfSequence,
    /// The step came sooner than its `gap` allows.
    TooEarly,
    /// The step came later than its `gap` allows.
    TooLate,
    /// The request carries another value than the one the journey fixed,
    /// or none.
    Mismatch,
    /// The journey had too many strikes.
    Locked,
    /// The `tries` of the step or the `budget` of the flow are used up.
    Exhausted,
    /// The path is under a guard of the flow and the route is no step of
    /// it. [`check`] never gives this cause: the caller decides it for a
    /// request that is on no step.
    Outside,
}

impl Cause {
    /// The cause as the audit record and the admin role show it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::NoJourney => "no-journey",
            Self::Forged => "forged",
            Self::Shape => "shape",
            Self::Expired => "expired",
            Self::Actor => "actor",
            Self::Ended => "ended",
            Self::Repeated => "repeated",
            Self::OutOfSequence => "out-of-sequence",
            Self::TooEarly => "too-early",
            Self::TooLate => "too-late",
            Self::Mismatch => "mismatch",
            Self::Locked => "locked",
            Self::Exhausted => "exhausted",
            Self::Outside => "outside",
        }
    }

    /// The reason code of a refusal.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::NoJourney => "FLOW_NO_JOURNEY",
            Self::Forged => "FLOW_FORGED",
            Self::Shape => "FLOW_SHAPE",
            Self::Expired => "FLOW_EXPIRED",
            Self::Actor => "FLOW_ACTOR",
            Self::Ended => "FLOW_ENDED",
            Self::Repeated => "FLOW_REPEATED",
            Self::OutOfSequence => "FLOW_OUT_OF_SEQUENCE",
            Self::TooEarly => "FLOW_TOO_EARLY",
            Self::TooLate => "FLOW_TOO_LATE",
            Self::Mismatch => "FLOW_MISMATCH",
            Self::Locked => "FLOW_LOCKED",
            Self::Exhausted => "FLOW_EXHAUSTED",
            Self::Outside => "FLOW_OUTSIDE",
        }
    }
}

/// What else is known about a refusal when it is asked whether it is a
/// strike. Every field is false for a refusal that nothing excuses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refusal {
    /// The request can be a top-level navigation that another site made
    /// the browser of a victim send with the flow cookie: the header says
    /// `Sec-Fetch-Site: cross-site`, the method is GET or HEAD and the ticket
    /// came in the cookie. A third party can do nothing else with a cookie
    /// that is `SameSite=Lax`, and can never make a browser send a ticket in
    /// a header. The caller computes it from those three facts.
    pub cross_site_navigation: bool,
    /// The step is held by a request that is still in flight (a double
    /// click), and is not complete.
    pub pending: bool,
    /// `last` of the journey is later than the clock of this proxy: a
    /// replica or a clock that went back is behind, and not the client.
    pub clock_behind: bool,
}

/// Whether a refusal with this cause is a strike against a live journey.
/// This is the one place that says which refusals count.
#[must_use]
pub fn is_strike(cause: Cause, refusal: Refusal) -> bool {
    if refusal.cross_site_navigation {
        return false;
    }
    match cause {
        Cause::Repeated => !refusal.pending,
        Cause::TooEarly => !refusal.clock_behind,
        Cause::OutOfSequence | Cause::TooLate | Cause::Mismatch => true,
        Cause::NoJourney
        | Cause::Forged
        | Cause::Shape
        | Cause::Expired
        | Cause::Actor
        | Cause::Ended
        | Cause::Locked
        // The count is the brake, and a path beside the steps belongs to
        // no journey.
        | Cause::Exhausted
        | Cause::Outside => false,
    }
}

/// Whether a request that carries `carried` may complete its step. A value
/// that the step declares and the request does not carry in a way that can
/// be read ([`Carried::Missing`]) completes nothing: no ticket comes of it.
#[must_use]
pub fn readable(carried: &[Carried; 2]) -> bool {
    !carried.contains(&Carried::Missing)
}

/// What the carrier gave, after [`crate::open`] and the checks of time and
/// subject that need the clock and the identity of the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Journey {
    /// A usable journey: the state of the ticket merged with the state of
    /// the table.
    Live(State),
    /// No usable journey. The cause is one of `NoJourney`, `Forged`,
    /// `Shape`, `Expired` and `Actor`.
    None(Cause),
}

/// The step at this index and its bit in the set of complete steps. `None`
/// for an index that the flow does not have or that 32 bits cannot hold.
fn step_at(flow: &Flow, step: u8) -> Option<(&FlowStep, u32)> {
    let found = flow.steps.get(usize::from(step))?;
    Some((found, 1u32.checked_shl(u32::from(step))?))
}

/// The bits of the steps that the flow has.
pub(crate) fn mask(flow: &Flow) -> u32 {
    u32::try_from(flow.steps.len())
        .ok()
        .and_then(|steps| 1u32.checked_shl(steps))
        .map_or(u32::MAX, |above| above.wrapping_sub(1))
}

/// Every step of the line is complete. A line without a step, or with a
/// step that the flow does not have, never holds.
fn holds(flow: &Flow, line: &[u8], done: u32) -> bool {
    !line.is_empty()
        && line
            .iter()
            .all(|&need| step_at(flow, need).is_some_and(|(_, bit)| done & bit != 0))
}

/// The rule of section 3 of the design and for a request on `step`
/// of `flow` at `now`, in unix seconds.
///
/// 1. An entry step passes: [`Verdict::Pass`] with a live journey that has
///    neither ended nor is locked, [`Verdict::Start`] otherwise, so a client
///    that is locked out can always begin again.
/// 2. No usable journey: refused with the cause of [`Journey::None`].
/// 3. The journey ended: [`Cause::Ended`].
/// 4. The journey is locked: [`Cause::Locked`].
/// 5. The step is `once` and complete: [`Cause::Repeated`].
/// 6. No `after` line holds: [`Cause::OutOfSequence`].
/// 7. The time since `last` is outside the `gap` of the step:
///    [`Cause::TooEarly`] or [`Cause::TooLate`].
/// 8. A slot that the step declares and the request carries in no way that
///    can be read ([`Carried::Missing`]), or carries another value than the
///    one the journey fixed: [`Cause::Mismatch`].
/// 9. The `tries` of the step or the `budget` of the flow are used up:
///    [`Cause::Exhausted`].
/// 10. Otherwise the request passes.
///
/// A journey whose `budget` is used up is left behind by an entry step as
/// an ended one is: rule 1 gives [`Verdict::Start`].
///
/// A step that the flow does not have is refused with
/// [`Cause::NoJourney`]. Does not allocate.
#[must_use]
pub fn check(
    flow: &Flow,
    step: u8,
    journey: &Journey,
    now: u64,
    carried: &[Carried; 2],
) -> Verdict {
    let Some((found, bit)) = step_at(flow, step) else {
        return Verdict::Reject(Cause::NoJourney);
    };
    if found.after.is_empty() {
        return match journey {
            Journey::Live(state) if !state.ended && !state.locked && !spent(flow, state) => {
                Verdict::Pass
            }
            Journey::Live(_) | Journey::None(_) => Verdict::Start,
        };
    }
    let state = match journey {
        Journey::Live(state) => state,
        Journey::None(cause) => return Verdict::Reject(*cause),
    };
    if state.ended {
        return Verdict::Reject(Cause::Ended);
    }
    if state.locked {
        return Verdict::Reject(Cause::Locked);
    }
    if found.once && state.done & bit != 0 {
        return Verdict::Reject(Cause::Repeated);
    }
    if !found.after.iter().any(|line| holds(flow, line, state.done)) {
        return Verdict::Reject(Cause::OutOfSequence);
    }
    if state.last != 0 {
        let elapsed = now.saturating_sub(u64::from(state.last));
        if found.gap_min_s.is_some_and(|min| elapsed < u64::from(min)) {
            return Verdict::Reject(Cause::TooEarly);
        }
        if found.gap_max_s.is_some_and(|max| elapsed > u64::from(max)) {
            return Verdict::Reject(Cause::TooLate);
        }
    }
    for (fixed, carries) in state.values.iter().zip(carried) {
        let alike = match carries {
            Carried::None => true,
            // A value that cannot be read fixes nothing and matches
            // nothing, whether the slot is fixed or not.
            Carried::Missing => false,
            Carried::Tag(tag) => *fixed == [0u8; 8] || tag == fixed,
        };
        if !alike {
            return Verdict::Reject(Cause::Mismatch);
        }
    }
    // A step with `tries` that has no place for its count, which no
    // compiler writes, is used up: nothing that is not counted passes.
    let tried = found.tries.is_some()
        && flow
            .tries_of(usize::from(step))
            .is_none_or(|(place, limit)| state.tries.get(place).is_none_or(|used| *used >= limit));
    if tried || spent(flow, state) {
        return Verdict::Reject(Cause::Exhausted);
    }
    Verdict::Pass
}

/// The `budget` of the flow is used up in this journey.
fn spent(flow: &Flow, state: &State) -> bool {
    flow.budget.is_some_and(|budget| state.spent >= budget)
}

/// The state after one more request of the journey was forwarded on `step`:
/// one more of its `budget`, and one more of the `tries` of the step. The
/// caller calls it for a request that [`check`] let pass in a journey that
/// exists, at the moment it decides to forward it, and keeps the result in
/// its table: a ticket never carries a count. A flow without `budget` and a
/// step without `tries` change nothing. Does not allocate.
#[must_use]
pub fn count(flow: &Flow, step: u8, state: State) -> State {
    let mut after = state;
    if flow.budget.is_some() {
        after.spent = after.spent.saturating_add(1);
    }
    if let Some((place, _)) = flow.tries_of(usize::from(step))
        && let Some(used) = after.tries.get_mut(place)
    {
        *used = used.saturating_add(1);
    }
    after
}

/// Whether the flow counts a request on `step`, so that [`count`] changes
/// the state of its journey.
#[must_use]
pub fn counts(flow: &Flow, step: u8) -> bool {
    flow.budget.is_some() || flow.tries_of(usize::from(step)).is_some()
}

/// Whether this status of the upstream completes the step: one of its
/// `success` statuses, or 200 to 299 when it lists none. Does not allocate.
#[must_use]
pub fn is_success(step: &FlowStep, status: u16) -> bool {
    if step.success.is_empty() {
        (200..=299).contains(&status)
    } else {
        step.success.contains(&status)
    }
}

/// The state after `step` completed at `now` (unix seconds): its bit is
/// set, the journey ended when the step is `end`, `last` is `now` unless it
/// is newer already, and a slot that was not fixed takes the tag that the
/// request carried.
///
/// For [`Verdict::Start`] pass `State::default()`, for [`Verdict::Pass`] the
/// state of the journey. A step that the flow does not have changes
/// nothing. Does not allocate.
#[must_use]
pub fn complete(flow: &Flow, step: u8, state: State, now: u64, carried: &[Carried; 2]) -> State {
    let Some((found, bit)) = step_at(flow, step) else {
        return state;
    };
    let mut values = state.values;
    for (slot, carries) in values.iter_mut().zip(carried) {
        if let Carried::Tag(tag) = carries
            && *slot == [0u8; 8]
        {
            *slot = *tag;
        }
    }
    State {
        done: state.done | bit,
        ended: state.ended || found.end,
        last: state.last.max(u32::try_from(now).unwrap_or(u32::MAX)),
        values,
        locked: state.locked,
        spent: state.spent,
        tries: state.tries,
    }
}

/// Whether a journey that started at `started` is past its life at `now`,
/// both in seconds of the same clock.
///
/// A journey lives for `expires_s` seconds: it is expired when
/// `now - started >= expires_s`. A start that lies after `now` counts as
/// age zero. The proxy passes unix seconds and the simulator its virtual
/// clock, so both end a journey at the same second. Does not allocate.
#[must_use]
pub fn is_expired(flow: &Flow, started: u32, now: u64) -> bool {
    now.saturating_sub(u64::from(started)) >= u64::from(flow.expires_s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAUSES: [Cause; 12] = [
        Cause::NoJourney,
        Cause::Forged,
        Cause::Shape,
        Cause::Expired,
        Cause::Actor,
        Cause::Ended,
        Cause::Repeated,
        Cause::OutOfSequence,
        Cause::TooEarly,
        Cause::TooLate,
        Cause::Mismatch,
        Cause::Locked,
    ];

    #[test]
    fn labels_and_reasons_are_the_ones_of_the_design() {
        let expected = [
            ("no-journey", "FLOW_NO_JOURNEY"),
            ("forged", "FLOW_FORGED"),
            ("shape", "FLOW_SHAPE"),
            ("expired", "FLOW_EXPIRED"),
            ("actor", "FLOW_ACTOR"),
            ("ended", "FLOW_ENDED"),
            ("repeated", "FLOW_REPEATED"),
            ("out-of-sequence", "FLOW_OUT_OF_SEQUENCE"),
            ("too-early", "FLOW_TOO_EARLY"),
            ("too-late", "FLOW_TOO_LATE"),
            ("mismatch", "FLOW_MISMATCH"),
            ("locked", "FLOW_LOCKED"),
        ];
        for (cause, (label, reason)) in CAUSES.into_iter().zip(expected) {
            assert_eq!((cause.label(), cause.reason()), (label, reason));
            // The reason is the label in the form of a reason code.
            let derived = format!("FLOW_{}", label.replace('-', "_").to_uppercase());
            assert_eq!(reason, derived);
        }
    }

    fn flow_of(steps: usize) -> Flow {
        Flow {
            id: "f".into(),
            mode: arkgate_engine::Mode::Enforce,
            bind: arkgate_engine::ir::FlowBind::Ticket,
            carrier: arkgate_engine::ir::FlowCarrier::Cookie,
            expires_s: 60,
            status: 403,
            shape: 0,
            pin: Vec::new(),
            strikes: None,
            decoy: None,
            values: Vec::new(),
            steps: (0..steps)
                .map(|at| FlowStep {
                    id: format!("s{at}"),
                    route: format!("r{at}"),
                    after: Vec::new(),
                    once: false,
                    end: false,
                    success: Vec::new(),
                    gap_min_s: None,
                    gap_max_s: None,
                    values: Vec::new(),
                    tries: None,
                })
                .collect(),
            global: false,
            store_refuses: false,
            budget: None,
            guards: Vec::new(),
        }
    }

    #[test]
    fn the_mask_is_the_bits_of_the_steps() {
        let expected = [
            (0, 0),
            (1, 1),
            (2, 0b11),
            (31, u32::MAX >> 1),
            (32, u32::MAX),
            (33, u32::MAX),
            (300, u32::MAX),
        ];
        for (steps, bits) in expected {
            assert_eq!(mask(&flow_of(steps)), bits, "{steps} steps");
        }
    }

    #[test]
    fn a_step_has_a_bit_only_inside_the_flow_and_inside_32_bits() {
        let flow = flow_of(40);
        for step in 0..=u8::MAX {
            let bit = step_at(&flow, step).map(|(_, bit)| bit);
            let expected = (step < 32).then(|| 1u32 << step);
            assert_eq!(bit, expected, "step {step}");
        }
        assert!(step_at(&flow_of(0), 0).is_none());
        assert!(step_at(&flow_of(3), 3).is_none());
    }

    #[test]
    fn a_journey_expires_at_its_last_second_and_not_before() {
        let flow = flow_of(1);
        assert!(!is_expired(&flow, 100, 159));
        assert!(is_expired(&flow, 100, 160));
        assert!(is_expired(&flow, 100, u64::MAX));
        // A start after now is age zero, at both ends of the clock.
        assert!(!is_expired(&flow, 100, 0));
        assert!(!is_expired(&flow, u32::MAX, 0));
        assert!(!is_expired(&flow, u32::MAX, u64::from(u32::MAX) + 59));
        assert!(is_expired(&flow, u32::MAX, u64::from(u32::MAX) + 60));
        // No life at all: expired at once.
        let mut none = flow_of(1);
        none.expires_s = 0;
        assert!(is_expired(&none, 7, 7));
        let mut long = flow_of(1);
        long.expires_s = u32::MAX;
        assert!(!is_expired(&long, 0, u64::from(u32::MAX) - 1));
        assert!(is_expired(&long, 0, u64::from(u32::MAX)));
    }
}
