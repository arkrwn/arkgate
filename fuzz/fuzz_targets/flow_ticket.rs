#![no_main]

// The ticket and the rule of a sequence flow. The input builds a
// flow that no compiler would write, with a pin, strikes, gaps and values,
// then a text for `open`, the bytes of a ticket that the target signs
// itself, a ticket for `seal` and a script for `simulate`. Nothing may
// panic, what `open` takes is exactly what `seal` writes, and `open`
// answers as a model of its five checks does. Without the signature no
// input would ever get past the tag.

use arkgate_engine::Mode;
use arkgate_engine::ir::{Flow, FlowBind, FlowCarrier, FlowStep, FlowValue, KeyPart};
use arkgate_flow::{
    Carried, Cause, Event, Fault, Journey, MAX_EVENTS, Mac, State, TICKET_CHARS, Ticket, Verdict,
    check, complete, is_expired, is_success, open, pin_tag, readable, seal, simulate, subject_tag,
    value_tag,
};
use libfuzzer_sys::fuzz_target;

/// Stands in for the HMAC of the proxy, which lives in the proxy. It is not
/// a MAC. It gives the same bytes for the same key and parts, and other
/// bytes when the key or one byte of a part changes, because every step of
/// the mixing is a bijection of the state.
struct Mix(u64);

impl Mac for Mix {
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut state = self.0 ^ 0x6a09_e667_f3bc_c908;
        let mut absorb = |byte: u8| {
            state = (state ^ u64::from(byte))
                .wrapping_mul(0x0000_0100_0000_01b3)
                .rotate_left(29);
        };
        for part in parts {
            for byte in (part.len() as u64).to_be_bytes() {
                absorb(byte);
            }
            for &byte in *part {
                absorb(byte);
            }
        }
        let mut out = [0u8; 32];
        for (word, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut z = state.wrapping_add(word as u64);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *chunk = (z ^ (z >> 31)).to_be_bytes();
        }
        out
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding of a whole number of groups of 3 bytes.
fn text_of(raw: &[u8]) -> Vec<u8> {
    raw.as_chunks::<3>()
        .0
        .iter()
        .flat_map(|&[first, second, third]| {
            let bits = u32::from_be_bytes([0, first, second, third]);
            [18, 12, 6, 0].map(|shift| ALPHABET[(bits >> shift) as usize & 63])
        })
        .collect()
}

/// The bytes of a ticket that its tag covers, see the layout in
/// `arkgate_flow::ticket`.
const BODY: usize = 68;

/// The 4 bytes at this place of the signed part of a ticket, big endian.
fn field(body: &[u8; BODY], at: usize) -> u32 {
    u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]])
}

/// The two ids of a flow here. They are one byte apart, so the stand-in
/// for the MAC is sure to tell them apart.
const IDS: [&str; 2] = ["flow-a", "flow-b"];

/// The 8 bytes at this place of the signed part of a ticket.
fn tag_at(body: &[u8; BODY], at: usize) -> [u8; 8] {
    std::array::from_fn(|index| body[at + index])
}

/// A flow from the input: up to 40 steps, lines without a step, steps that
/// the flow does not have, any life and any shape, gaps in any order,
/// values in slots that the flow may not have, a pin and strikes.
fn flow(bytes: &mut impl Iterator<Item = u8>) -> Flow {
    let mut next = || bytes.next().unwrap_or(0);
    let count = usize::from(next() % 41);
    let mut steps = Vec::with_capacity(count);
    for at in 0..count {
        let kind = next();
        let after = (0..kind >> 6)
            .map(|_| (0..next() % 4).map(|_| next() % 48).collect())
            .collect();
        let success = (0..(kind >> 2) % 4)
            .map(|_| 196 + u16::from(next() % 8))
            .collect();
        let gaps = next();
        let values = (0..gaps >> 6)
            .map(|_| FlowValue {
                slot: next() % 3,
                from: KeyPart::Header { name: "x-v".into() },
            })
            .collect();
        steps.push(FlowStep {
            id: format!("s{at}"),
            route: format!("r{at}"),
            after,
            once: kind & 1 != 0,
            end: kind & 2 != 0,
            success,
            gap_min_s: (gaps & 1 != 0).then(|| u32::from(gaps >> 2 & 7)),
            gap_max_s: (gaps & 2 != 0).then(|| u32::from(gaps >> 3 & 7)),
            values,
            // Also 0 and on more than four steps, which no compiler writes.
            tries: (kind & 0x40 != 0).then_some(kind >> 4 & 3),
        });
    }
    let expires_s = match next() % 4 {
        0 => 0,
        1 => u32::MAX,
        2 => u32::from(next()),
        _ => 900,
    };
    let more = next();
    Flow {
        id: IDS[usize::from(next() % 2)].into(),
        mode: Mode::Enforce,
        bind: FlowBind::Ticket,
        carrier: FlowCarrier::Cookie,
        expires_s,
        status: 403,
        shape: u32::from(next()),
        steps,
        pin: if more & 1 != 0 {
            vec![KeyPart::ClientIp]
        } else {
            Vec::new()
        },
        // Also 0, which no compiler writes: a journey that is locked at
        // its first strike or, read as "at least 0", at once.
        strikes: (more & 2 != 0).then_some(more >> 2 & 7),
        decoy: None,
        values: (0..more >> 5 & 3).map(|at| format!("v{at}")).collect(),
        global: false,
        store_refuses: false,
        budget: (more & 0x80 != 0).then_some(u16::from(more >> 2 & 7)),
        guards: Vec::new(),
    }
}

fuzz_target!(|data: &[u8]| {
    let (head, rest) = data.split_at(data.len().min(192));
    let mut head = head.iter().copied();
    let mac = Mix(u64::from(head.next().unwrap_or(0)));
    let control = head.next().unwrap_or(0);
    let flow = flow(&mut head);
    // The bits of the steps that the flow has and that 32 bits hold.
    let known = (0..flow.steps.len().min(32)).fold(0u32, |all, at| all | 1 << at);

    // The 68 bytes of a ticket from the input, signed here. The control
    // byte says which fields are made right, so that every check of `open`
    // is the first to fail for some input, and none for others.
    let mut body = [0u8; BODY];
    for (slot, byte) in body.iter_mut().zip(rest) {
        *slot = *byte;
    }
    if control & 1 != 0 {
        body[0] = 2;
    }
    if control & 64 != 0 {
        body[66] = 0;
        body[67] = 0;
    }
    if control & 2 != 0 {
        body[1] &= 1;
    }
    if control & 4 != 0 {
        body[2..6].copy_from_slice(&flow.shape.to_be_bytes());
    }
    if control & 8 != 0 {
        let done = field(&body, 22) & known;
        body[22..26].copy_from_slice(&done.to_be_bytes());
    }
    // A ticket of the other flow, or of another key: one of the two, so
    // that the inputs of the stand-in differ in one byte and it is sure to
    // answer other bytes.
    let other_flow = control & 16 != 0;
    let other_key = !other_flow && control & 32 != 0;
    let signer = match (other_flow, flow.id == IDS[0]) {
        (false, _) => flow.id.as_str(),
        (true, true) => IDS[1],
        (true, false) => IDS[0],
    };
    let key = Mix(mac.0 ^ u64::from(other_key));
    let length = (signer.len() as u64).to_be_bytes();
    let tag = key.mac(&[b"arkgate flow ticket v2", &length, signer.as_bytes(), &body]);
    let mut raw = body.to_vec();
    raw.extend_from_slice(&tag[..16]);
    let signed = text_of(&raw);

    let (shape, done) = (field(&body, 2), field(&body, 22));
    let expected = if body[0] != 2 || body[1] & 0xfe != 0 || body[66..] != [0, 0] {
        Err(Fault::Malformed)
    } else if other_flow || other_key {
        Err(Fault::Forged)
    } else if shape != flow.shape || done & !known != 0 {
        Err(Fault::Shape)
    } else {
        let mut journey = [0u8; 16];
        journey.copy_from_slice(&body[6..22]);
        Ok(Ticket {
            journey,
            done,
            ended: body[1] == 1,
            started: field(&body, 26),
            last: field(&body, 30),
            subject: tag_at(&body, 34),
            pin: tag_at(&body, 42),
            values: [tag_at(&body, 50), tag_at(&body, 58)],
        })
    };
    assert_eq!(open(&flow, &signed, &mac), expected);
    if let Ok(ticket) = expected {
        assert_eq!(seal(&flow, &ticket, &mac).as_bytes(), signed);
    }

    // The input as the text of a ticket. What opens has one spelling.
    match open(&flow, rest, &mac) {
        Ok(ticket) => {
            assert_eq!(ticket.done & !known, 0);
            assert_eq!(seal(&flow, &ticket, &mac).as_bytes(), rest);
        }
        Err(fault) => {
            let exact = rest.len() == TICKET_CHARS
                && rest
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
            // A text of another length or alphabet is never anything else.
            assert!(exact || fault == Fault::Malformed);
        }
    }

    // A ticket from the input: sealed, opened, and then changed.
    let mut field = rest.iter().copied().chain(std::iter::repeat(0));
    let mut take = || field.next().unwrap_or(0);
    let ticket = Ticket {
        journey: std::array::from_fn(|_| take()),
        done: u32::from_be_bytes(std::array::from_fn(|_| take())),
        ended: take() & 1 != 0,
        started: u32::from_be_bytes(std::array::from_fn(|_| take())),
        subject: std::array::from_fn(|_| take()),
        last: u32::from_be_bytes(std::array::from_fn(|_| take())),
        pin: std::array::from_fn(|_| take()),
        values: std::array::from_fn(|_| std::array::from_fn(|_| take())),
    };
    let text = seal(&flow, &ticket, &mac);
    assert_eq!(text.len(), TICKET_CHARS);
    let kept = Ticket {
        done: ticket.done & known,
        ..ticket
    };
    assert_eq!(open(&flow, text.as_bytes(), &mac), Ok(kept));

    let (at, to) = (usize::from(take()) % TICKET_CHARS, take());
    let mut changed = text.clone().into_bytes();
    if changed[at] != to {
        changed[at] = to;
        assert!(open(&flow, &changed, &mac).is_err());
    }
    assert_eq!(open(&flow, &changed[..at], &mac), Err(Fault::Malformed));
    assert_eq!(
        open(&flow, text.as_bytes(), &Mix(mac.0 ^ (1 << (to % 64)))),
        Err(Fault::Forged)
    );
    // No tag reads as unbound or not fixed, also for a slot that the flow
    // does not have.
    assert_ne!(subject_tag(&flow, rest, &mac), [0; 8]);
    assert_ne!(pin_tag(&flow, rest, &mac), [0; 8]);
    for slot in 0..3 {
        assert_ne!(value_tag(&flow, slot, rest, &mac), [0; 8]);
    }
    let _ = is_expired(&flow, ticket.started, u64::from(ticket.done) << (to % 33));

    // The rest as the requests of one client.
    // What a request carries for a slot: nothing, something that cannot be
    // read, or one of two values.
    let carried = |bits: u8| match bits & 3 {
        0 => Carried::None,
        1 => Carried::Missing,
        other => Carried::Tag([other; 8]),
    };
    let script: Vec<Event> = rest
        .chunks_exact(4)
        .map(|chunk| Event {
            step: chunk[0] % 48,
            status: 196 + u16::from(chunk[1] % 8),
            wait_s: match chunk[2] % 8 {
                0 => u32::MAX,
                1 => u32::from(chunk[1]),
                2 => u32::from(chunk[1]) << 8,
                3 => u32::from(chunk[1] % 8),
                _ => 0,
            },
            fresh: chunk[2] & 0x80 != 0,
            values: [carried(chunk[3]), carried(chunk[3] >> 2)],
            client: chunk[3] >> 6,
        })
        .collect();
    let outcomes = simulate(&flow, &script);
    assert_eq!(outcomes.len(), script.len().min(MAX_EVENTS));
    let mut before = State::default();
    for (event, outcome) in script.iter().zip(&outcomes) {
        // No step that the flow does not have is ever complete.
        assert_eq!(outcome.state.done & !known, 0);
        let step = flow.steps.get(usize::from(event.step));
        match outcome.verdict {
            Verdict::Reject(_) => {
                assert!(!outcome.completed);
                // A refusal leaves the journey as it was, unless the
                // client lost it before the request. All that it can do
                // is lock the journey by a strike.
                let unlocked = State {
                    locked: before.locked,
                    ..outcome.state
                };
                assert!(event.fresh || unlocked == before);
                assert!(event.fresh || outcome.state.locked || !before.locked);
            }
            Verdict::Start | Verdict::Pass => {
                let step = step.expect("a step that passed is a step of the flow");
                // A value that cannot be read completes nothing.
                let success = is_success(step, event.status) && readable(&event.values);
                assert_eq!(outcome.completed, success);
            }
        }
        assert_eq!(outcome.locked, outcome.state.locked);
        // Two views of one journey merge to the same state in any order,
        // and a view merged twice changes nothing.
        assert_eq!(before.merge(outcome.state), outcome.state.merge(before));
        assert_eq!(before.merge(before), before);
        if outcome.verdict == Verdict::Pass && !event.fresh {
            // In a journey that goes on nothing is taken away.
            assert_eq!(before.done & !outcome.state.done, 0);
        }
        before = outcome.state;

        // The rule on its own, on the state that the client has now and
        // on the same state with every bit set.
        for state in [
            outcome.state,
            State {
                done: u32::MAX,
                ..outcome.state
            },
        ] {
            let now = u64::from(event.wait_s);
            let verdict = check(&flow, event.step, &Journey::Live(state), now, &event.values);
            let after = complete(&flow, event.step, state, now, &event.values);
            assert_eq!(state.done & !after.done, 0);
            assert!(after.ended || !state.ended);
            // The newest completion never goes back, a completion locks
            // and unlocks nothing, and a value that is fixed stays.
            assert!(after.last >= state.last && after.locked == state.locked);
            for (fixed, kept) in state.values.iter().zip(after.values) {
                assert!(*fixed == [0; 8] || *fixed == kept);
            }
            if step.is_none() || event.step >= 32 {
                assert_eq!(verdict, Verdict::Reject(Cause::NoJourney));
                assert_eq!(after, state);
            }
        }
        let refused = check(
            &flow,
            event.step,
            &Journey::None(Cause::Forged),
            u64::from(event.wait_s),
            &event.values,
        );
        assert!(matches!(
            refused,
            Verdict::Start | Verdict::Reject(Cause::Forged | Cause::NoJourney)
        ));
    }
});
