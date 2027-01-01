// contract

//! Arkgate sequence flows: the rule, the ticket and the simulator.
//!
//! A flow is an order of steps that a client has to follow, see
//! This crate is the part of it that
//! decides: the proxy and the admin role both call it, so the simulator of
//! the admin role cannot drift from what a proxy does.
//!
//! The crate is pure. It has no I/O, no clock, no randomness and no key: the
//! caller passes the time, draws the id of a journey and owns the key behind
//! [`Mac`]. It has no `unsafe` and no path that panics, whatever the input.
//! [`check`], [`is_success`], [`is_strike`], [`complete`], [`State::merge`], [`is_expired`]
//! and [`open`] run for every request of an enrolled route and do not
//! allocate.
//!
//! # What the caller does
//!
//! 1. [`Program::place`] says whether the route of a request is a step.
//! 2. [`open`] reads the ticket that the client sent. The caller then checks
//!    the time with [`is_expired`] and, for a flow that binds the subject,
//!    compares [`Ticket::subject`] with [`subject_tag`]. The result is a
//!    [`Journey`]: the state of the ticket merged with the state of the
//!    table, or the cause that there is none.
//! 3. [`check`] gives the [`Verdict`].
//! 4. When the upstream answers a request that was not refused,
//!    [`is_success`] says whether the step completed and [`complete`] gives
//!    the new state, which [`seal`] turns into the next ticket.
//!
//! Two things stay with the caller, because they need its clock and its
//! table, and this crate has neither:
//!
//! - **A start in the future.** [`is_expired`] counts a start that lies
//!   after the time of the caller as age zero, so that a small difference
//!   between the clocks of two replicas does not end a journey. The caller
//!   refuses a ticket whose start is further ahead than the difference it
//!   allows. Without that check such a ticket would live for its whole
//!   life and for the time until its start as well.
//! - **Two requests at once on a `once` step.** [`check`] reads a state and
//!   changes nothing. Two requests of one journey that arrive together
//!   both pass it, before either has an answer that [`complete`] could
//!   record. The caller reserves a `once` step in its table when the
//!   request passes, under the lock of the table, refuses a second request
//!   while the step is reserved, and gives the reservation back when the
//!   request ends without a success.
//!
//! # Choices that the design left open
//!
//! These are decided here, and each is tested.
//!
//! - **A step that the flow does not have.** A step index at or above the
//!   number of steps, or at or above 32, is refused by [`check`] with
//!   [`Cause::NoJourney`], is never complete, and [`complete`] returns the
//!   state as it was. The compiler never emits such a flow. A flow that came
//!   from somewhere else is refused more, never less.
//! - **An `after` line without a step.** The compiler requires at least one
//!   step in a line. An empty line never holds, so a step whose lines are
//!   all empty is refused with [`Cause::OutOfSequence`].
//! - **An entry step.** Rule 1 comes first: a request on an entry step is
//!   never refused, also when the journey ended or the step is `once`. With
//!   a live journey that has not ended the verdict is [`Verdict::Pass`] and
//!   the step is added to that journey. In every other case it is
//!   [`Verdict::Start`] and a success starts a new journey.
//! - **The cause of a missing journey.** [`check`] hands the cause of
//!   [`Journey::None`] back as it got it, for a step that is not an entry.
//! - **The text of a ticket.** Base64url without padding, written here. 84
//!   bytes are 672 bits and 112 characters are 672 bits, so no character has
//!   spare bits: every text of 112 alphabet characters is the text of exactly
//!   one sequence of 84 bytes, and there is no second spelling of a ticket.
//!   [`open`] takes exactly [`TICKET_CHARS`] characters of the 64 of the
//!   alphabet and nothing else: no padding, no `+` or `/`, no white space.
//! - **What [`open`] tells.** One of three faults and no position. The tag
//!   is compared in constant time. The decoding is not, because nothing in
//!   a ticket is a secret to the client that holds it. [`Mac::mac`] is not
//!   called for a text that is [`Fault::Malformed`].
//! - **A bit of a step that the flow does not have.** [`open`] refuses a
//!   ticket with such a bit as [`Fault::Shape`]. [`seal`] does not write
//!   such a bit, so what it writes always opens for the same flow and key.
//! - **What the MAC is given.** Parts that are one input also when they
//!   are put end to end, with the length of the id of the flow between the
//!   domain and the id, see [`Mac`]. A MAC that does no framing of its own
//!   is as safe as one that does.
//! - **A subject tag of all zero.** Zero means unbound. Should the 8 bytes
//!   of [`subject_tag`] all be zero, the last one becomes 1, so a ticket
//!   that is bound never reads as unbound.
//! - **The end of a journey.** A journey that started at `started` is
//!   expired at `started + expires` and from then on, see [`is_expired`]. A
//!   start that lies after the time of the caller counts as age zero.
//! - **The simulator.** See [`simulate`] for its clock and its client.
//!
//! [`is_expired`], the derives on [`Journey`], [`Event`] and [`Outcome`],
//! and `Clone` and `Debug` on [`Program`] are additions to the contract of
//! the work streams. Nothing else is public.

#![forbid(unsafe_code)]

mod program;
mod rule;
mod simulate;
mod ticket;

pub use program::{Place, Program};
pub use rule::{
    Carried, Cause, Journey, Refusal, State, Verdict, check, complete, count, counts, is_expired,
    is_strike, is_success, readable,
};
pub use simulate::{Event, MAX_EVENTS, Outcome, simulate};
pub use ticket::{Fault, Mac, TICKET_CHARS, Ticket, open, pin_tag, seal, subject_tag, value_tag};

/// The limits of the compiler are the ones that the structures here hold. A
/// change on either side fails the build.
const _: () = {
    use arkgate_engine::ir::Flow;

    // `State::done` and `Ticket::done` hold one bit for each step.
    assert!(Flow::MAX_STEPS == u32::BITS as usize);
    // `Place` names a flow in 16 bits and a step in 8.
    assert!(Flow::MAX_FLOWS <= u16::MAX as usize);
    assert!(Flow::MAX_STEPS <= u8::MAX as usize);
    // `State::tries` has one byte for each step that counts.
    assert!(Flow::MAX_TRIES_STEPS == 4);
    // A script of the longest waits that a journey can outlive does not
    // reach the end of the clock of the simulator.
    assert!((Flow::MAX_EXPIRES_S as u64) * (MAX_EVENTS as u64) < u32::MAX as u64);
};
