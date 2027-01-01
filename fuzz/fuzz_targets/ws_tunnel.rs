#![no_main]

// The WebSocket tunnel, fed one stream whole and the same stream cut at
// pseudo-random places. On every input:
//
// 1. Both runs end the same way: the same refusal reason, or none.
// 2. When nothing was refused, both runs forward the same bytes, and a
//    message that is held at the end is not forwarded.
// 3. The forwarded bytes are input bytes: each forwarded data message is a
//    whole frame sequence of the input, in order, and a refused message is
//    never in them. Control frames keep their own order: one that arrives
//    inside a message goes on before the message that is still held.
// 4. Every forwarded data message, read again by an independent parser, is
//    text that the detectors pass: what was inspected is what the upstream
//    unmasks.
//
// 5. A forwarded message that has JSON escapes is clean after the escapes are
//    decoded too (a quote written as `\u0027`).
// 6. The same holds on a route with `on-uninspectable pass`, except that
//    point 4 and 5 are only checked on `block` routes: after the first message
//    that is not inspected the rest passes unseen by design.
//
// The first two bytes choose the cut pattern, the route and whether the rest is
// raw or a list of frame descriptions that the target masks itself. A frame
// description can carry JSON text with escapes: `\u`, `\x`, line
// continuations, single quotes and comments.

use arkgate_engine::{Mode, ir::WsUninspectable, sqli, xss};
use arkgate_proxy::ws::{Event, Parser};
use arkgate_proxy::ws_tunnel::{Limits, Tunnel, decode_escapes};
use libfuzzer_sys::fuzz_target;
use std::time::{Duration, Instant};

const MAX_INPUT: usize = 8192;

fn limits(pass: bool) -> Limits {
    Limits {
        mode: Mode::Enforce,
        max_frame: 512,
        max_message: 2048,
        max_fragments: 8,
        deadline: Duration::from_secs(3600),
        rate: 100_000,
        uninspectable: if pass {
            WsUninspectable::Pass
        } else {
            WsUninspectable::Block
        },
    }
}

fn run(stream: &[u8], seed: u8, kind: u8, pass: bool) -> (Vec<u8>, Option<&'static str>) {
    let mut tunnel = Tunnel::new(limits(pass));
    let now = Instant::now();
    let mut state = u32::from(seed) | 0x100;
    let mut forward = Vec::new();
    let mut at = 0;
    while at < stream.len() {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let random = (state >> 8) as usize;
        let width = match kind & 3 {
            0 => stream.len() - at,
            1 => 1,
            2 => 1 + random % 11,
            _ => 1 + random % 700,
        };
        let end = (at + width).min(stream.len());
        let step = tunnel.feed(&stream[at..end], now);
        at = end;
        if let Some(stop) = step.stop {
            return (forward, Some(stop.reason));
        }
        forward.extend_from_slice(&step.forward);
    }
    (forward, None)
}

fn mask(body: &[u8]) -> Vec<u8> {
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
            _ => usize::from(size) * 2,
        };
        let taken = length.min(body.len() - at);
        let mut payload = body[at..at + taken].to_vec();
        at += taken;
        if head & 0x08 != 0 && opcode == 1 {
            // JSON text with escapes, the kind that hides a quote.
            let text: String = payload
                .iter()
                .map(|b| if b.is_ascii_graphic() && *b != b'"' && *b != b'\\' { *b as char } else { 'x' })
                .collect();
            // The shapes that lenient readers (JSON5, JSONC) take: hex
            // escapes, line continuations, single quotes, comments, and an
            // apostrophe that turns the quote passes around.
            payload = match (head >> 4) & 3 {
                0 => format!("{{\"k\":\"\\u0027 {text}\\u003c\"}}"),
                1 => format!("{{'k':'\\x27 {text}\\x3c'}}"),
                2 => format!("{{// it's\n 'a':'--','k':\"\\x27 {text}\\u003c\"}}"),
                _ => format!("{{\"a\":\"it's \\\n{text}\\\r\\x27\",'k':'\\u0027 {text}'}}"),
            }
            .into_bytes();
            let length = payload.len().min(500);
            payload.truncate(length);
        }
        payload.resize(length.max(payload.len()), b'a');
        let length = payload.len();
        let key = [size, head, 0x5a, at as u8];
        out.push((u8::from(fin) << 7) | opcode);
        if length < 126 {
            out.push(0x80 | length as u8);
        } else {
            out.push(0xfe);
            out.extend_from_slice(&(length as u16).to_be_bytes());
        }
        out.extend_from_slice(&key);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let body = &data[2..];
    let built;
    let stream = if data[0] & 0x80 != 0 {
        built = mask(body);
        &built[..]
    } else {
        &body[..body.len().min(MAX_INPUT)]
    };
    let pass = data[0] & 0x40 != 0;
    let (whole, stop_whole) = run(stream, 0, 0, pass);
    let (cut, stop_cut) = run(stream, data[1], data[0] & 3, pass);
    assert_eq!(stop_whole, stop_cut, "the cut changed the verdict");
    // A refusal drops what the same read held, so only a clean run is compared
    // byte for byte.
    if stop_whole.is_none() {
        assert_eq!(whole, cut, "the cut changed what is forwarded");
        assert!(whole.len() <= stream.len());
    }
    for forwarded in [&whole, &cut] {
        let mut parser = Parser::new(512, 2048, 8, 100_000);
        let mut message: Vec<u8> = Vec::new();
        let mut events = Vec::new();
        let result = parser.feed(forwarded, |event| events.push(event));
        // On a `pass` route a stream that is no longer inspected goes on as it is.
        assert!(pass || result.error.is_none(), "the tunnel forwarded a bad stream");
        for event in events {
            match event {
                Event::Frame { payload, .. } => message.extend_from_slice(&payload),
                Event::MessageEnd { .. } => {
                    if !pass {
                        assert!(sqli::detect(&message).is_none(), "an SQL injection passed");
                        assert!(!xss::is_xss(&message), "a script passed");
                        let mut decoded = Vec::new();
                        decode_escapes(&message, &mut decoded);
                        assert!(decoded.len() <= message.len());
                        assert!(sqli::detect(&decoded).is_none(), "an escaped SQL injection passed");
                        assert!(!xss::is_xss(&decoded), "an escaped script passed");
                    }
                    message.clear();
                }
                Event::Control { .. } => {}
            }
        }
        // Frames are forwarded whole: every forwarded frame is a frame of the
        // input. The data frames keep their order and so do the control
        // frames. A control frame goes on at once while the message around it
        // is still held, so the two orders are checked apart.
        let mut rest_data = stream;
        let mut rest_control = stream;
        let mut again = Parser::new(512, 2048, 8, 100_000);
        let mut ranges = Vec::new();
        let _ = again.feed(forwarded, |event| match event {
            Event::Frame { start, end, .. } => ranges.push((false, start as usize, end as usize)),
            Event::Control { start, end, .. } => ranges.push((true, start as usize, end as usize)),
            Event::MessageEnd { .. } => {}
        });
        for (control, start, end) in ranges {
            let piece = &forwarded[start..end];
            let rest = if control {
                &mut rest_control
            } else {
                &mut rest_data
            };
            let found = rest
                .windows(piece.len())
                .position(|window| window == piece)
                .expect("a forwarded frame is not in the input");
            *rest = &rest[found + 1..];
        }
    }
});
