#![no_main]

// The WebSocket frame parser, fed the same bytes in two different cut patterns.
// The target checks, on every input:
//
// 1. After an error the parser is stopped. The rest of the input and a block of
//    zeros are refused with the same error, nothing is consumed, no event is
//    handed out and the held capacity does not grow.
// 2. `finish` agrees with a state that is computed here from the events alone:
//    it is `Ok` only when the last consumed byte ended a frame, no message is
//    open and no error was reported.
// 3. Both cut patterns give the same events, error, consumed total and finish
//    result. The two patterns are never the same kind.
// 4. The ranges of the frames start at zero, follow each other without a gap or
//    an overlap and stay inside the consumed bytes. Each range is decoded again
//    here from the raw input and compared with the event.
// 5. No payload, message, fragment count or control count is over its limit,
//    and a text message is valid UTF-8 when its end is reported.
//
// The first three bytes choose the cut patterns, the limits and whether the
// rest is the raw stream or a list of frame descriptions that the target
// encodes itself. Without the second form the fuzzer rarely gets past the
// first header.

use arkgate_proxy::ws::{Event, MessageKind, Parser, ProtocolError};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT: usize = 8192;
const ZEROS: [u8; 256] = [0; 256];

#[derive(Clone, Copy)]
struct Limits {
    frame: usize,
    message: u64,
    fragments: u64,
    controls: u64,
}

const LIMITS: [Limits; 4] = [
    Limits {
        frame: 1024,
        message: 4096,
        fragments: 128,
        controls: 4,
    },
    Limits {
        frame: 64,
        message: 128,
        fragments: 4,
        controls: 2,
    },
    Limits {
        frame: 16,
        message: 16,
        fragments: 1,
        controls: 0,
    },
    Limits {
        frame: 8,
        message: 24,
        fragments: 0,
        controls: 1,
    },
];

#[derive(Debug, PartialEq)]
struct Run {
    events: Vec<Event>,
    error: Option<ProtocolError>,
    consumed: usize,
    finish: Result<(), ProtocolError>,
}

/// The width of the next piece: everything, one byte, or a short or long
/// pseudo-random run.
fn width(kind: u8, state: &mut u32, left: usize) -> usize {
    *state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    let random = (*state >> 8) as usize;
    match kind {
        0 => left,
        1 => 1,
        2 => 1 + random % 17,
        _ => 1 + random % 1024,
    }
}

fn refused(parser: &mut Parser, error: &ProtocolError, bytes: &[u8]) {
    let held = parser.held_capacity();
    let mut events = 0usize;
    for block in [bytes, &ZEROS[..], &ZEROS[..1]] {
        let again = parser.feed(block, |_| events += 1);
        assert_eq!(again.consumed, 0, "bytes consumed after {error:?}");
        assert_eq!(again.error.as_ref(), Some(error), "the error changed");
        assert_eq!(events, 0, "an event after {error:?}");
        assert!(
            parser.held_capacity() <= held,
            "the buffer grew after {error:?}"
        );
    }
}

fn run(bytes: &[u8], limits: Limits, kind: u8, seed: u8) -> Run {
    let mut parser = Parser::new(
        limits.frame,
        limits.message,
        limits.fragments,
        limits.controls,
    );
    let mut events = Vec::new();
    let mut consumed = 0;
    let mut error = None;
    let mut state = u32::from(seed) | 0x100;
    while consumed < bytes.len() {
        let end = (consumed + width(kind, &mut state, bytes.len() - consumed)).min(bytes.len());
        let piece = &bytes[consumed..end];
        let result = parser.feed(piece, |event| events.push(event));
        assert!(result.consumed <= piece.len());
        consumed += result.consumed;
        if result.error.is_some() {
            assert!(result.consumed > 0, "an error without a byte");
            error = result.error;
            break;
        }
        assert_eq!(result.consumed, piece.len(), "bytes left without an error");
        assert!(parser.held_capacity() <= limits.frame);
    }
    if let Some(error) = &error {
        refused(&mut parser, error, &bytes[consumed..]);
    }
    let finish = parser.finish();
    assert_eq!(parser.finish(), finish, "finish changed its answer");
    if let Err(error) = &finish {
        refused(&mut parser, error, &bytes[consumed..]);
        assert_eq!(parser.finish().as_ref(), Err(error));
    }
    Run {
        events,
        error,
        consumed,
        finish,
    }
}

/// The length of the frame that starts at the head of `raw`, when the header is
/// there to say it.
fn frame_length(raw: &[u8]) -> Option<u64> {
    let short = u64::from(*raw.get(1)? & 0x7f);
    Some(match short {
        126 => 8 + u64::from(u16::from_be_bytes([*raw.get(2)?, *raw.get(3)?])),
        127 => {
            let wide: [u8; 8] = raw.get(2..10)?.try_into().ok()?;
            (14u64).saturating_add(u64::from_be_bytes(wide))
        }
        n => 6 + n,
    })
}

/// Decodes one frame again from the raw input and compares it with the event.
fn same_frame(raw: &[u8], fin: bool, opcode: u8, payload: &[u8]) {
    assert_eq!(raw[0], (u8::from(fin) << 7) | opcode, "the first byte");
    assert!(raw[1] & 0x80 != 0, "an unmasked frame was accepted");
    let short = raw[1] & 0x7f;
    let head = match payload.len() {
        n @ 0..=125 => {
            assert_eq!(usize::from(short), n);
            2
        }
        n @ 126..=0xffff => {
            assert_eq!(short, 126);
            assert_eq!(usize::from(u16::from_be_bytes([raw[2], raw[3]])), n);
            4
        }
        n => {
            assert_eq!(short, 127);
            let wide: [u8; 8] = raw[2..10].try_into().expect("eight bytes");
            assert_eq!(u64::from_be_bytes(wide), n as u64);
            10
        }
    };
    assert_eq!(raw.len(), head + 4 + payload.len(), "the frame length");
    let mask = &raw[head..head + 4];
    for (index, byte) in payload.iter().enumerate() {
        assert_eq!(*byte, raw[head + 4 + index] ^ mask[index & 3], "unmasking");
    }
}

fn kind_of(opcode: u8) -> MessageKind {
    if opcode == 1 {
        MessageKind::Text
    } else {
        MessageKind::Binary
    }
}

/// Follows the events with a state of its own, checks every limit and range,
/// and says what `finish` has to answer.
fn check(bytes: &[u8], limits: Limits, run: &Run) {
    let mut at = 0u64;
    let mut open: Option<MessageKind> = None;
    let mut ended: Option<MessageKind> = None;
    let mut message: Vec<u8> = Vec::new();
    let mut fragments = 0u64;
    let mut controls = 0u64;
    let mut closed = false;
    for event in &run.events {
        match event {
            Event::Frame {
                start,
                end,
                fin,
                opcode,
                message: kind,
                payload,
            } => {
                assert!(ended.is_none(), "a frame before the message end");
                assert!(!closed, "a frame after close");
                assert_eq!(*start, at, "a gap or an overlap");
                assert!(*end > *start && *end <= run.consumed as u64);
                same_frame(
                    &bytes[*start as usize..*end as usize],
                    *fin,
                    *opcode,
                    payload,
                );
                at = *end;
                assert!(payload.len() <= limits.frame, "a payload over the limit");
                match open {
                    None => {
                        assert!(matches!(*opcode, 1 | 2));
                        assert_eq!(*kind, kind_of(*opcode));
                        message.clear();
                        fragments = 1;
                        controls = 0;
                        if !*fin {
                            assert!(fragments <= limits.fragments, "too many fragments");
                        }
                    }
                    Some(first) => {
                        assert_eq!(*opcode, 0);
                        assert_eq!(*kind, first);
                        fragments += 1;
                        assert!(fragments <= limits.fragments, "too many fragments");
                    }
                }
                message.extend_from_slice(payload);
                assert!(
                    message.len() as u64 <= limits.message,
                    "a message over the limit"
                );
                if *kind == MessageKind::Text
                    && let Err(error) = std::str::from_utf8(&message)
                {
                    assert!(
                        !*fin && error.error_len().is_none(),
                        "invalid text was handed out"
                    );
                }
                if *fin {
                    open = None;
                    ended = Some(*kind);
                } else {
                    open = Some(*kind);
                }
            }
            Event::MessageEnd {
                message: kind,
                len,
                fragments: count,
            } => {
                assert_eq!(ended.take(), Some(*kind), "a message end out of place");
                assert_eq!(*len, message.len() as u64);
                assert_eq!(*count, fragments);
            }
            Event::Control {
                start,
                end,
                opcode,
                payload,
            } => {
                assert!(ended.is_none(), "a control frame before the message end");
                assert!(!closed, "a frame after close");
                assert_eq!(*start, at, "a gap or an overlap");
                assert!(*end > *start && *end <= run.consumed as u64);
                same_frame(
                    &bytes[*start as usize..*end as usize],
                    true,
                    *opcode,
                    payload,
                );
                at = *end;
                assert!(matches!(*opcode, 8..=10));
                assert!(payload.len() <= 125, "a control payload over 125 bytes");
                if open.is_some() {
                    controls += 1;
                    assert!(controls <= limits.controls, "too many controls");
                }
                if *opcode == 8 {
                    closed = true;
                    assert!(payload.len() != 1, "a close payload of one byte");
                    if payload.len() >= 2 {
                        assert!(std::str::from_utf8(&payload[2..]).is_ok());
                    }
                }
            }
        }
    }
    assert!(ended.is_none(), "a final fragment without a message end");
    assert!(at <= run.consumed as u64);
    let expected = match &run.error {
        Some(error) => Err(error.clone()),
        None => {
            assert_eq!(run.consumed, bytes.len());
            // Without an error every whole frame has been reported, so what is
            // left after the last one is a frame that is not whole yet.
            let left = &bytes[at as usize..];
            if let Some(length) = frame_length(left) {
                assert!(length > left.len() as u64, "a whole frame was not reported");
            }
            if at != run.consumed as u64 {
                Err(ProtocolError::TruncatedFrame)
            } else if open.is_some() {
                Err(ProtocolError::TruncatedMessage)
            } else {
                Ok(())
            }
        }
    };
    assert_eq!(run.finish, expected, "finish");
}

/// Encodes frame descriptions of two bytes each. A last odd byte cuts the end
/// of the stream off, so that a stream also ends inside a frame.
fn build(body: &[u8], limits: Limits) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 1 < body.len() && out.len() < MAX_INPUT {
        let (head, size) = (body[at], body[at + 1]);
        at += 2;
        let opcode = [0, 0, 1, 1, 2, 9, 10, 8][usize::from(head & 7)];
        let fin = head & 8 != 0 || opcode >= 8;
        let length = match (head >> 4) & 3 {
            0 => usize::from(size & 7),
            1 => usize::from(size),
            2 => (limits.frame + usize::from(size % 3)).saturating_sub(1),
            _ => usize::from(size) * 5,
        };
        let mut payload = vec![0u8; length];
        if head & 0x40 != 0 {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte = b'a' + (index % 26) as u8;
            }
        } else {
            let taken = length.min(body.len() - at);
            payload[..taken].copy_from_slice(&body[at..at + taken]);
            at += taken;
        }
        let mask = if head & 0x80 != 0 {
            [0; 4]
        } else {
            [size, head, 0x5a, at as u8]
        };
        out.push((u8::from(fin) << 7) | opcode);
        if length < 126 {
            out.push(0x80 | length as u8);
        } else {
            out.push(0xfe);
            out.extend_from_slice(&(length as u16).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
    }
    if at < body.len() {
        out.truncate(out.len().saturating_sub(usize::from(body[at])));
    }
    out.truncate(MAX_INPUT);
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let first = data[0] & 3;
    let second = (first + 1 + (data[0] >> 2) % 3) & 3;
    assert_ne!(first, second);
    let limits = LIMITS[usize::from((data[0] >> 4) & 3)];
    let body = &data[3..];
    let built;
    let bytes = if data[0] & 0x40 != 0 {
        built = build(body, limits);
        &built[..]
    } else {
        &body[..body.len().min(MAX_INPUT)]
    };
    let one = run(bytes, limits, first, data[1]);
    let two = run(bytes, limits, second, data[2]);
    check(bytes, limits, &one);
    check(bytes, limits, &two);
    assert_eq!(one, two, "the cut pattern changed the result");
});
