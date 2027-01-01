//! The ticket: what a client carries, how it is written and how it is read.
//!
//! The layout, version 2, 84 bytes:
//!
//! | bytes | field |
//! | --- | --- |
//! | 0 | version, 2 |
//! | 1 | flags: bit 0 is `ended`, the other bits are 0 |
//! | 2..6 | the shape of the flow, big endian |
//! | 6..22 | the id of the journey |
//! | 22..26 | the complete steps, big endian |
//! | 26..30 | the start in seconds, big endian |
//! | 30..34 | `last`, the newest completion in unix seconds, big endian |
//! | 34..42 | the subject tag, zero for a ticket that is not bound |
//! | 42..50 | the pin tag, zero for a flow without a pin |
//! | 50..66 | the two value tags, 8 bytes each, zero for a slot not fixed |
//! | 66..68 | zero |
//! | 68..84 | the first 16 bytes of the MAC over the domain, the id of the flow and bytes 0..68, see [`Mac`] |
//!
//! The text is base64url without padding: 112 characters for 84 bytes, with
//! no spare bit, so a ticket has exactly one spelling. Version 1 is not
//! read any more: it is [`Fault::Malformed`].

use arkgate_engine::ir::Flow;

use crate::rule::mask;

#[cfg(test)]
mod tests;

/// HMAC-SHA-256 with the key of the proxy. The caller owns the key.
///
/// This crate does not leave the framing to the implementation. The parts
/// that it hands over are always these four, and their plain concatenation
/// is already the input of exactly one call:
///
/// 1. the domain, `arkgate flow ticket v2` for the tag of a ticket,
///    `arkgate flow subject v1` for a subject tag, `arkgate flow pin v1`
///    for a pin tag and `arkgate flow value v1` for a value tag. None is
///    the start of another, so the kinds never share an input,
/// 2. the length of the id of the flow in bytes, as 8 bytes big endian,
/// 3. the id of the flow,
/// 4. the value: the 68 bytes of a ticket that the tag covers, the subject
///    or the parts of a pin, which are the rest of the input, or for a
///    value tag the length of the name as 8 bytes big endian, the name of
///    the value and the value.
///
/// An implementation may feed the parts one after the other, or frame each
/// again with its length as the proxy does. Both are safe.
pub trait Mac {
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32];
}

/// What a client carries. Bit i of `done` is step i of the flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    /// The id of the journey, 16 random bytes that the caller drew.
    pub journey: [u8; 16],
    pub done: u32,
    pub ended: bool,
    /// The start of the journey in unix seconds.
    pub started: u32,
    /// [`subject_tag`] of the subject the journey is bound to. All zero
    /// means that it is not bound.
    pub subject: [u8; 8],
    /// The newest completion in unix seconds. 0: none.
    pub last: u32,
    /// [`pin_tag`] of the client that started the journey. All zero: the
    /// flow has no pin.
    pub pin: [u8; 8],
    /// [`value_tag`] of each slot that the journey fixed. All zero: not
    /// fixed.
    pub values: [[u8; 8]; 2],
}

/// The length of the text of a ticket.
pub const TICKET_CHARS: usize = 112;

/// Why a text is not a ticket of this flow. It says nothing about where
/// the text went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Not 112 characters of the alphabet, an unknown version (also 1), a
    /// flag that no version 2 ticket has, or bytes that must be zero.
    Malformed,
    /// The tag is not the one that this key gives for this flow.
    Forged,
    /// A ticket of this proxy for another shape of the flow, or with a step
    /// that the flow does not have.
    Shape,
}

const TICKET_BYTES: usize = 84;
/// The bytes that the tag covers.
const BODY_BYTES: usize = 68;
const TAG_BYTES: usize = 16;
const VERSION: u8 = 2;
const FLAG_ENDED: u8 = 1;
const TICKET_DOMAIN: &[u8] = b"arkgate flow ticket v2";
const SUBJECT_DOMAIN: &[u8] = b"arkgate flow subject v1";
const PIN_DOMAIN: &[u8] = b"arkgate flow pin v1";
const VALUE_DOMAIN: &[u8] = b"arkgate flow value v1";

/// Whether neither domain is the start of the other: they differ at a byte
/// that both have, so an input of one kind is never an input of another.
const fn apart(first: &[u8], second: &[u8]) -> bool {
    let mut at = 0;
    while at < first.len() && at < second.len() && first[at] == second[at] {
        at += 1;
    }
    at < first.len() && at < second.len()
}

const _: () = {
    assert!(apart(TICKET_DOMAIN, SUBJECT_DOMAIN));
    assert!(apart(TICKET_DOMAIN, PIN_DOMAIN));
    assert!(apart(TICKET_DOMAIN, VALUE_DOMAIN));
    assert!(apart(SUBJECT_DOMAIN, PIN_DOMAIN));
    assert!(apart(SUBJECT_DOMAIN, VALUE_DOMAIN));
    assert!(apart(PIN_DOMAIN, VALUE_DOMAIN));
    assert!(BODY_BYTES == 2 + 4 + 16 + 4 + 4 + 4 + 8 + 8 + 16 + 2);
    assert!(TICKET_BYTES == BODY_BYTES + TAG_BYTES);
    // No spare bit: every character carries 6 bits of the ticket.
    assert!(TICKET_BYTES * 8 == TICKET_CHARS * 6);
    // Whole groups of 3 bytes and 4 characters: nothing is left over.
    assert!(TICKET_BYTES.is_multiple_of(3) && TICKET_CHARS.is_multiple_of(4));
};

/// The first bytes of the MAC over the domain, the id of the flow and the
/// value. The length before the id is what keeps the id and the value
/// apart when the parts are put end to end, see [`Mac`].
fn tag<const N: usize>(domain: &[u8], flow: &Flow, value: &[u8], mac: &dyn Mac) -> [u8; N] {
    let id = flow.id.as_bytes();
    let length = u64::try_from(id.len()).unwrap_or(u64::MAX).to_be_bytes();
    let full = mac.mac(&[domain, &length, id, value]);
    let mut tag = [0u8; N];
    for (slot, byte) in tag.iter_mut().zip(full) {
        *slot = byte;
    }
    tag
}

/// Whether two tags are equal, in a time that does not depend on where
/// they differ: every byte is looked at, and nothing returns early.
fn same(a: &[u8; TAG_BYTES], b: &[u8; TAG_BYTES]) -> bool {
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    // Keeps the fold from being turned into a search for the first byte
    // that differs.
    core::hint::black_box(difference) == 0
}

/// The text of a ticket for this flow: always [`TICKET_CHARS`] characters
/// of base64url without padding.
///
/// The shape is the one of the flow. A bit of `done` for a step that the
/// flow does not have is left out, so the text always opens again with
/// [`open`] for the same flow and key.
#[must_use]
pub fn seal(flow: &Flow, ticket: &Ticket, mac: &dyn Mac) -> String {
    let done = ticket.done & mask(flow);
    let flags = if ticket.ended { FLAG_ENDED } else { 0 };
    let body = [VERSION, flags]
        .into_iter()
        .chain(flow.shape.to_be_bytes())
        .chain(ticket.journey)
        .chain(done.to_be_bytes())
        .chain(ticket.started.to_be_bytes())
        .chain(ticket.last.to_be_bytes())
        .chain(ticket.subject)
        .chain(ticket.pin)
        .chain(ticket.values.into_iter().flatten())
        .chain([0u8, 0]);

    let mut raw = [0u8; TICKET_BYTES];
    let (covered, signature) = raw.split_at_mut(BODY_BYTES);
    for (slot, byte) in covered.iter_mut().zip(body) {
        *slot = byte;
    }
    let tag: [u8; TAG_BYTES] = tag(TICKET_DOMAIN, flow, covered, mac);
    for (slot, byte) in signature.iter_mut().zip(tag) {
        *slot = byte;
    }
    encode(&raw)
}

/// Reads the text of a ticket of this flow.
///
/// The checks, in this order:
///
/// 1. exactly [`TICKET_CHARS`] characters of the base64url alphabet, else
///    [`Fault::Malformed`],
/// 2. version 2, no flag but `ended` and the two spare bytes zero, else
///    [`Fault::Malformed`],
/// 3. the tag, compared in constant time, else [`Fault::Forged`],
/// 4. the shape of the flow, else [`Fault::Shape`],
/// 5. no complete step that the flow does not have, else [`Fault::Shape`].
///
/// The time and the subject are checks of the caller. The MAC is not
/// computed for a text that fails check 1 or 2. Does not allocate.
pub fn open(flow: &Flow, text: &[u8], mac: &dyn Mac) -> Result<Ticket, Fault> {
    let raw = decode(text).ok_or(Fault::Malformed)?;
    let fields = Fields::of(&raw).ok_or(Fault::Malformed)?;
    if fields.version != VERSION || fields.flags & !FLAG_ENDED != 0 || fields.spare != [0, 0] {
        return Err(Fault::Malformed);
    }
    let expected: [u8; TAG_BYTES] = tag(TICKET_DOMAIN, flow, fields.body, mac);
    if !same(&expected, &fields.tag) {
        return Err(Fault::Forged);
    }
    if fields.shape != flow.shape {
        return Err(Fault::Shape);
    }
    if fields.done & !mask(flow) != 0 {
        return Err(Fault::Shape);
    }
    Ok(Ticket {
        journey: fields.journey,
        done: fields.done,
        ended: fields.flags & FLAG_ENDED != 0,
        started: fields.started,
        subject: fields.subject,
        last: fields.last,
        pin: fields.pin,
        values: fields.values,
    })
}

/// A tag that is never all zero: zero means unbound or not fixed in a
/// ticket, so the last byte becomes 1 for the one tag in 2^64 that is zero.
fn nonzero(tag: [u8; 8]) -> [u8; 8] {
    if tag == [0u8; 8] {
        [0, 0, 0, 0, 0, 0, 0, 1]
    } else {
        tag
    }
}

/// The 8 bytes that tie a ticket to a subject: the first 8 bytes of the
/// MAC over the domain `arkgate flow subject v1`, the id of the flow and
/// the subject, in the parts that [`Mac`] lists.
///
/// All zero means unbound in a ticket, so this never returns all zero: when
/// the MAC gives 8 zero bytes, the last one becomes 1.
#[must_use]
pub fn subject_tag(flow: &Flow, subject: &[u8], mac: &dyn Mac) -> [u8; 8] {
    nonzero(tag(SUBJECT_DOMAIN, flow, subject, mac))
}

/// The 8 bytes that tie a journey to the client that started it: the MAC
/// over the domain `arkgate flow pin v1`, the id of the flow and `parts`,
/// which the caller framed with the length of each part. Never all zero.
#[must_use]
pub fn pin_tag(flow: &Flow, parts: &[u8], mac: &dyn Mac) -> [u8; 8] {
    nonzero(tag(PIN_DOMAIN, flow, parts, mac))
}

/// The 8 bytes that stand for a value of the slot `slot`: the MAC over the
/// domain `arkgate flow value v1`, the id of the flow, the name of the slot
/// with its length and the value. Never all zero. A slot that the flow does
/// not have has the empty name.
#[must_use]
pub fn value_tag(flow: &Flow, slot: u8, value: &[u8], mac: &dyn Mac) -> [u8; 8] {
    let name = flow
        .values
        .get(usize::from(slot))
        .map_or(&[][..], |name| name.as_bytes());
    let length = u64::try_from(name.len()).unwrap_or(u64::MAX).to_be_bytes();
    let mut input = Vec::with_capacity(8 + name.len() + value.len());
    input.extend_from_slice(&length);
    input.extend_from_slice(name);
    input.extend_from_slice(value);
    nonzero(tag(VALUE_DOMAIN, flow, &input, mac))
}

/// The bytes of a ticket by field.
struct Fields<'a> {
    body: &'a [u8; BODY_BYTES],
    version: u8,
    flags: u8,
    shape: u32,
    journey: [u8; 16],
    done: u32,
    started: u32,
    last: u32,
    subject: [u8; 8],
    pin: [u8; 8],
    values: [[u8; 8]; 2],
    spare: [u8; 2],
    tag: [u8; TAG_BYTES],
}

impl<'a> Fields<'a> {
    /// Never `None` for 84 bytes: the widths add up, see the assertions
    /// above. Written with checked splits so that no index can be wrong.
    fn of(raw: &'a [u8; TICKET_BYTES]) -> Option<Self> {
        let (body, rest) = raw.split_first_chunk::<BODY_BYTES>()?;
        let tag: [u8; TAG_BYTES] = rest.try_into().ok()?;
        let (&[version, flags], rest) = body.split_first_chunk::<2>()?;
        let (&shape, rest) = rest.split_first_chunk::<4>()?;
        let (&journey, rest) = rest.split_first_chunk::<16>()?;
        let (&done, rest) = rest.split_first_chunk::<4>()?;
        let (&started, rest) = rest.split_first_chunk::<4>()?;
        let (&last, rest) = rest.split_first_chunk::<4>()?;
        let (&subject, rest) = rest.split_first_chunk::<8>()?;
        let (&pin, rest) = rest.split_first_chunk::<8>()?;
        let (&first, rest) = rest.split_first_chunk::<8>()?;
        let (&second, rest) = rest.split_first_chunk::<8>()?;
        let spare: [u8; 2] = rest.try_into().ok()?;
        Some(Self {
            body,
            version,
            flags,
            shape: u32::from_be_bytes(shape),
            journey,
            done: u32::from_be_bytes(done),
            started: u32::from_be_bytes(started),
            last: u32::from_be_bytes(last),
            subject,
            pin,
            values: [first, second],
            spare,
            tag,
        })
    }
}

/// The character of 6 bits in the base64url alphabet of RFC 4648.
fn letter(six: u8) -> char {
    let byte = match six & 63 {
        at @ 0..=25 => b'A' + at,
        at @ 26..=51 => b'a' + (at - 26),
        at @ 52..=61 => b'0' + (at - 52),
        62 => b'-',
        _ => b'_',
    };
    char::from(byte)
}

/// The 6 bits of a character of the alphabet. `None` for every other byte:
/// padding, the `+` and `/` of the standard alphabet, white space, control
/// characters and bytes that are not ASCII.
fn sextet(character: u8) -> Option<u8> {
    match character {
        b'A'..=b'Z' => Some(character - b'A'),
        b'a'..=b'z' => Some(character - b'a' + 26),
        b'0'..=b'9' => Some(character - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn encode(raw: &[u8; TICKET_BYTES]) -> String {
    let mut text = String::with_capacity(TICKET_CHARS);
    for &[first, second, third] in raw.as_chunks::<3>().0 {
        let bits = u32::from_be_bytes([0, first, second, third]);
        for shift in [18u32, 12, 6, 0] {
            let [.., six] = (bits >> shift).to_be_bytes();
            text.push(letter(six));
        }
    }
    text
}

/// The bytes of a text of exactly [`TICKET_CHARS`] alphabet characters.
fn decode(text: &[u8]) -> Option<[u8; TICKET_BYTES]> {
    if text.len() != TICKET_CHARS {
        return None;
    }
    let mut raw = [0u8; TICKET_BYTES];
    let (quads, triples) = (text.as_chunks::<4>().0, raw.as_chunks_mut::<3>().0);
    for (&[a, b, c, d], [first, second, third]) in quads.iter().zip(triples) {
        let bits = (u32::from(sextet(a)?) << 18)
            | (u32::from(sextet(b)?) << 12)
            | (u32::from(sextet(c)?) << 6)
            | u32::from(sextet(d)?);
        [_, *first, *second, *third] = bits.to_be_bytes();
    }
    Some(raw)
}
