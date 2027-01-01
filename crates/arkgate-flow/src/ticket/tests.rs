use std::cell::RefCell;

use arkgate_engine::Mode;
use arkgate_engine::ir::{FlowBind, FlowCarrier, FlowStep};

use super::*;

/// A TEST DOUBLE of the MAC of the proxy. It is not a MAC and must never
/// leave the tests: it only has the two properties that these tests need.
/// The same key and parts give the same bytes, and a change of the key or
/// of one byte of a part always gives other bytes, because every step of
/// the mixing is a bijection of the state. Each part is framed with its
/// length, as the real one frames it.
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
            *chunk = finish(state.wrapping_add(word as u64)).to_be_bytes();
        }
        out
    }
}

/// The last step of splitmix64, a bijection of 64 bits.
fn finish(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Keeps what it was asked, to show what the proxy has to sign.
struct Recorder {
    inner: Mix,
    calls: RefCell<Vec<Vec<Vec<u8>>>>,
}

impl Recorder {
    fn new(key: u64) -> Self {
        Self {
            inner: Mix(key),
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl Mac for Recorder {
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        self.calls
            .borrow_mut()
            .push(parts.iter().map(|part| part.to_vec()).collect());
        self.inner.mac(parts)
    }
}

/// A TEST DOUBLE of a MAC that does no framing: it puts the parts end to
/// end and mixes the result as one part. Two lists of parts with the same
/// bytes in a row are the same input to it.
struct Joined(u64);

impl Mac for Joined {
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        Mix(self.0).mac(&[&parts.concat()])
    }
}

/// Keeps every input as the bytes of its parts end to end.
#[derive(Default)]
struct Inputs(RefCell<Vec<Vec<u8>>>);

impl Mac for Inputs {
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        self.0.borrow_mut().push(parts.concat());
        Joined(KEY).mac(parts)
    }
}

/// A MAC that always answers the same bytes.
struct Fixed([u8; 32]);

impl Mac for Fixed {
    fn mac(&self, _: &[&[u8]]) -> [u8; 32] {
        self.0
    }
}

/// splitmix64, for inputs that are the same on every run.
struct Random(u64);

impl Random {
    fn word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        finish(self.0)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.word() % limit
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for slot in &mut out {
            *slot = self.word().to_be_bytes()[0];
        }
        out
    }
}

const KEY: u64 = 0x0123_4567_89ab_cdef;
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn flow(id: &str, shape: u32, steps: usize) -> Flow {
    Flow {
        id: id.into(),
        mode: Mode::Enforce,
        bind: FlowBind::Ticket,
        carrier: FlowCarrier::Cookie,
        expires_s: 900,
        status: 403,
        shape,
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

fn checkout() -> Flow {
    flow("checkout", 0xa1b2_c3d4, 4)
}

fn ticket() -> Ticket {
    Ticket {
        journey: [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ],
        done: 0b0101,
        ended: false,
        started: 0x6950_1a2b,
        subject: [0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7],
        last: 0x6950_1a99,
        pin: [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7],
        values: [
            [0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7],
            [0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7],
        ],
    }
}

/// The bytes of a ticket, written from the layout of the contract and not
/// with the code under test, signed for this flow id with this key.
fn forge(id: &str, key: u64, version: u8, flags: u8, shape: u32, ticket: &Ticket) -> Vec<u8> {
    let mut raw = vec![version, flags];
    raw.extend(shape.to_be_bytes());
    raw.extend(ticket.journey);
    raw.extend(ticket.done.to_be_bytes());
    raw.extend(ticket.started.to_be_bytes());
    raw.extend(ticket.last.to_be_bytes());
    raw.extend(ticket.subject);
    raw.extend(ticket.pin);
    raw.extend(ticket.values.iter().flatten());
    raw.extend([0, 0]);
    sign(id, key, raw)
}

/// Signs 68 bytes for this flow id and key, as the contract says.
fn sign(id: &str, key: u64, mut raw: Vec<u8>) -> Vec<u8> {
    assert_eq!(raw.len(), 68);
    let length = (id.len() as u64).to_be_bytes();
    let tag = Mix(key).mac(&[b"arkgate flow ticket v2", &length, id.as_bytes(), &raw]);
    raw.extend(&tag[..16]);
    assert_eq!(raw.len(), 84);
    raw
}

/// Base64url without padding, bit by bit: another way than the code under
/// test takes.
fn text_of(raw: &[u8]) -> Vec<u8> {
    let bits: Vec<bool> = raw
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |at| byte >> at & 1 == 1))
        .collect();
    assert_eq!(bits.len() % 6, 0);
    bits.chunks(6)
        .map(|six| {
            ALPHABET[six
                .iter()
                .fold(0usize, |all, &bit| all << 1 | usize::from(bit))]
        })
        .collect()
}

fn bytes_of(text: &[u8]) -> Vec<u8> {
    let bits: Vec<bool> = text
        .iter()
        .flat_map(|character| {
            let six = ALPHABET
                .iter()
                .position(|known| known == character)
                .expect("a character of the alphabet");
            (0..6).rev().map(move |at| six >> at & 1 == 1)
        })
        .collect();
    assert_eq!(bits.len() % 8, 0);
    bits.chunks(8)
        .map(|eight| eight.iter().fold(0u8, |all, &bit| all << 1 | u8::from(bit)))
        .collect()
}

#[test]
fn the_alphabet_is_base64url_and_nothing_else() {
    for (six, &character) in ALPHABET.iter().enumerate() {
        let six = u8::try_from(six).unwrap();
        assert_eq!(letter(six), char::from(character));
        assert_eq!(sextet(character), Some(six));
    }
    let outside = (0..=u8::MAX).filter(|byte| !ALPHABET.contains(byte));
    assert_eq!(outside.clone().count(), 192);
    for byte in outside {
        assert_eq!(sextet(byte), None, "byte {byte:#04x}");
    }
}

#[test]
fn seal_writes_the_layout_of_the_contract() {
    let text = seal(&checkout(), &ticket(), &Mix(KEY));
    assert_eq!(text.len(), TICKET_CHARS);
    assert_eq!(
        text.as_bytes(),
        text_of(&forge("checkout", KEY, 2, 0, 0xa1b2_c3d4, &ticket()))
    );

    let raw = bytes_of(text.as_bytes());
    #[rustfmt::skip]
    let body = [
        // version, flags
        0x02, 0x00,
        // shape
        0xa1, 0xb2, 0xc3, 0xd4,
        // journey
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        // done
        0x00, 0x00, 0x00, 0x05,
        // started
        0x69, 0x50, 0x1a, 0x2b,
        // last
        0x69, 0x50, 0x1a, 0x99,
        // subject
        0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        // pin
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        // the two value tags
        0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        // spare
        0x00, 0x00,
    ];
    assert_eq!(raw[..68], body);
    assert_eq!(raw.len(), 84);

    let ended = Ticket {
        ended: true,
        ..ticket()
    };
    let raw = bytes_of(seal(&checkout(), &ended, &Mix(KEY)).as_bytes());
    assert_eq!(raw[..2], [0x02, 0x01]);
}

#[test]
fn the_mac_gets_the_domain_the_flow_and_the_value() {
    let recorder = Recorder::new(KEY);
    let text = seal(&checkout(), &ticket(), &recorder);
    let body = bytes_of(text.as_bytes())[..68].to_vec();
    let signed = vec![
        b"arkgate flow ticket v2".to_vec(),
        vec![0, 0, 0, 0, 0, 0, 0, 8],
        b"checkout".to_vec(),
        body,
    ];
    assert_eq!(*recorder.calls.borrow(), std::slice::from_ref(&signed));

    assert_eq!(open(&checkout(), text.as_bytes(), &recorder), Ok(ticket()));
    assert_eq!(*recorder.calls.borrow(), [signed.clone(), signed]);

    let recorder = Recorder::new(KEY);
    let tag = subject_tag(&checkout(), b"user-7", &recorder);
    let bound = vec![
        b"arkgate flow subject v1".to_vec(),
        vec![0, 0, 0, 0, 0, 0, 0, 8],
        b"checkout".to_vec(),
        b"user-7".to_vec(),
    ];
    assert_eq!(*recorder.calls.borrow(), [bound]);
    let full = Mix(KEY).mac(&[
        b"arkgate flow subject v1",
        &8u64.to_be_bytes(),
        b"checkout",
        b"user-7",
    ]);
    assert_eq!(tag, full[..8]);
}

#[test]
fn the_parts_are_one_input_also_without_framing() {
    let joined = Joined(KEY);
    // The bytes `abc` after the domain, cut at two places.
    assert_ne!(
        subject_tag(&flow("a", 0, 1), b"bc", &joined),
        subject_tag(&flow("ab", 0, 1), b"c", &joined)
    );
    assert_ne!(
        subject_tag(&flow("abc", 0, 1), b"", &joined),
        subject_tag(&flow("a", 0, 1), b"bc", &joined)
    );

    // A ticket works with such a MAC as with every other, and stays the
    // ticket of its flow.
    let text = seal(&flow("a", 7, 4), &ticket(), &joined);
    assert_eq!(
        open(&flow("a", 7, 4), text.as_bytes(), &joined),
        Ok(ticket())
    );
    for other in ["ab", "b", "", "a\0"] {
        assert_eq!(
            open(&flow(other, 7, 4), text.as_bytes(), &joined),
            Err(Fault::Forged),
            "flow {other:?}"
        );
    }

    // Every pair of flow and value gives an input of its own, for the two
    // kinds together. The subjects are picked to look like the other parts:
    // the start of an id, a length, a domain, and the body of a ticket.
    let long = [
        "a".repeat(48),
        "a".repeat(255),
        "a".repeat(256),
        "a".repeat(300),
    ];
    let mut ids = vec!["", "a", "ab", "abc", "b", "bc", "c", "a\0", "\0a", "\0"];
    ids.extend(long.iter().map(String::as_str));
    let body = bytes_of(seal(&flow("a", 7, 4), &ticket(), &joined).as_bytes())[..68].to_vec();
    let subjects: [&[u8]; 16] = [
        b"",
        b"a",
        b"b",
        b"c",
        b"bc",
        b"abc",
        b"\0",
        &[0, 0, 0, 0, 0, 0, 0, 1],
        &[0, 0, 0, 0, 0, 0, 0, 1, b'a'],
        &[0, 0, 0, 0, 0, 0, 0, 1, b'a', b'b'],
        b"arkgate flow ticket v2",
        b"arkgate flow subject v1",
        b"arkgate flow pin v1",
        b"arkgate flow value v1",
        &[b'a'; 68],
        &body,
    ];
    let inputs = Inputs::default();
    let mut calls = 0;
    for id in &ids {
        let flow = flow(id, 7, 4);
        for subject in subjects {
            let _ = subject_tag(&flow, subject, &inputs);
            calls += 1;
        }
        for done in [0, 1] {
            let _ = seal(&flow, &Ticket { done, ..ticket() }, &inputs);
            calls += 1;
        }
    }
    let mut seen = inputs.0.into_inner();
    assert_eq!(seen.len(), calls);
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), calls, "two calls gave the same input");
}

#[test]
fn what_seal_writes_opens_again() {
    let mut random = Random(1);
    let mac = Mix(KEY);
    for round in 0..2000 {
        let steps = match random.below(8) {
            0 => 32,
            1 => 0,
            2 => 33 + random.below(8) as usize,
            _ => random.below(33) as usize,
        };
        let id = format!("f{}", random.below(1000));
        let flow = flow(&id, random.word() as u32, steps);
        let ticket = Ticket {
            journey: random.bytes(),
            done: random.word() as u32 & mask(&flow),
            ended: random.below(2) == 0,
            started: match random.below(4) {
                0 => u32::MAX,
                1 => 0,
                _ => random.word() as u32,
            },
            subject: random.bytes(),
            last: match random.below(4) {
                0 => u32::MAX,
                1 => 0,
                _ => random.word() as u32,
            },
            pin: if random.below(2) == 0 {
                [0; 8]
            } else {
                random.bytes()
            },
            values: [
                if random.below(2) == 0 {
                    [0; 8]
                } else {
                    random.bytes()
                },
                if random.below(2) == 0 {
                    [0; 8]
                } else {
                    random.bytes()
                },
            ],
        };
        let text = seal(&flow, &ticket, &mac);
        assert_eq!(text.len(), TICKET_CHARS, "round {round}");
        assert!(text.bytes().all(|byte| ALPHABET.contains(&byte)));
        assert_eq!(
            open(&flow, text.as_bytes(), &mac),
            Ok(ticket),
            "round {round}"
        );
        // One spelling: what opened is sealed to the same text.
        assert_eq!(seal(&flow, &ticket, &mac), text);
        assert_eq!(text_of(&bytes_of(text.as_bytes())), text.as_bytes());
    }
}

#[test]
fn seal_leaves_out_steps_that_the_flow_does_not_have() {
    let mac = Mix(KEY);
    for (steps, kept) in [
        (0, 0),
        (1, 1),
        (4, 0b1111),
        (31, u32::MAX >> 1),
        (32, u32::MAX),
    ] {
        let flow = flow("checkout", 7, steps);
        let dirty = Ticket {
            done: u32::MAX,
            ..ticket()
        };
        let opened = open(&flow, seal(&flow, &dirty, &mac).as_bytes(), &mac);
        assert_eq!(
            opened,
            Ok(Ticket {
                done: kept,
                ..dirty
            }),
            "{steps} steps"
        );
    }
}

#[test]
fn every_flipped_bit_fails_with_the_fault_of_its_field() {
    let mac = Mix(KEY);
    let flow = checkout();
    for ended in [false, true] {
        let ticket = Ticket { ended, ..ticket() };
        let raw = bytes_of(seal(&flow, &ticket, &mac).as_bytes());
        assert_eq!(raw.len(), 84);
        for bit in 0..84 * 8 {
            let (byte, at) = (bit / 8, 7 - bit % 8);
            let mut changed = raw.clone();
            changed[byte] ^= 1 << at;
            let expected = match byte {
                // The version.
                0 => Fault::Malformed,
                // The two spare bytes have to be zero, which is looked at
                // before the tag.
                66 | 67 => Fault::Malformed,
                // The flag `ended` is a field like every other: the tag
                // covers it. The seven other flags have to be 0.
                1 if at == 0 => Fault::Forged,
                1 => Fault::Malformed,
                // The shape, the journey, the steps, the start, `last`, the
                // subject, the pin and the two value tags are under the tag,
                // and the tag is checked before the shape. Then the tag
                // itself.
                _ => Fault::Forged,
            };
            assert_eq!(
                open(&flow, &text_of(&changed), &mac),
                Err(expected),
                "ended {ended}, byte {byte}, bit {at}"
            );
        }
    }
}

#[test]
fn every_changed_character_fails() {
    let mac = Mix(KEY);
    let flow = checkout();
    let text = seal(&flow, &ticket(), &mac).into_bytes();
    for at in 0..text.len() {
        for &other in ALPHABET.iter().filter(|&&other| other != text[at]) {
            let mut changed = text.clone();
            changed[at] = other;
            let raw = bytes_of(&changed);
            let expected = if raw[0] != 2 || raw[1] & 0xfe != 0 || raw[66..68] != [0, 0] {
                Fault::Malformed
            } else {
                Fault::Forged
            };
            assert_eq!(
                open(&flow, &changed, &mac),
                Err(expected),
                "character {at} as {}",
                char::from(other)
            );
        }
    }
}

#[test]
fn a_ticket_of_another_flow_shape_or_key_fails() {
    let mac = Mix(KEY);
    let text = seal(&checkout(), &ticket(), &mac);
    let text = text.as_bytes();
    assert_eq!(open(&checkout(), text, &mac), Ok(ticket()));

    // Another flow with the same shape and steps: the id is under the tag.
    let other_id = flow("checkouu", 0xa1b2_c3d4, 4);
    assert_eq!(open(&other_id, text, &mac), Err(Fault::Forged));
    let longer_id = flow("checkout-2", 0xa1b2_c3d4, 4);
    assert_eq!(open(&longer_id, text, &mac), Err(Fault::Forged));

    // The same flow after a reload that changed its steps.
    let other_shape = flow("checkout", 0xa1b2_c3d5, 4);
    assert_eq!(open(&other_shape, text, &mac), Err(Fault::Shape));

    // The tag is looked at first.
    let both = flow("checkouu", 0xa1b2_c3d5, 4);
    assert_eq!(open(&both, text, &mac), Err(Fault::Forged));

    // Another key, also one bit away.
    for key in [KEY ^ 1, KEY ^ (1 << 63), 0, u64::MAX] {
        assert_eq!(open(&checkout(), text, &Mix(key)), Err(Fault::Forged));
        assert_eq!(open(&other_shape, text, &Mix(key)), Err(Fault::Forged));
    }
}

#[test]
fn a_text_of_the_wrong_length_is_malformed() {
    let recorder = Recorder::new(KEY);
    let flow = checkout();
    let text = seal(&flow, &ticket(), &Mix(KEY)).into_bytes();

    // 72 is the length of a version 1 ticket.
    for length in [
        0, 1, 36, 54, 70, 71, 72, 73, 74, 96, 110, 111, 113, 114, 144, 4096,
    ] {
        let of_letters = vec![b'A'; length];
        assert_eq!(
            open(&flow, &of_letters, &recorder),
            Err(Fault::Malformed),
            "{length} characters"
        );
        // A real ticket cut short, or with more of itself behind it.
        let of_ticket: Vec<u8> = text.iter().copied().cycle().take(length).collect();
        assert_eq!(
            open(&flow, &of_ticket, &recorder),
            Err(Fault::Malformed),
            "{length} characters of a ticket"
        );
    }
    for extra in [&b"="[..], b"==", b" ", b"\n", b"\r\n", b"\0", b"A"] {
        let after = [&text[..], extra].concat();
        assert_eq!(open(&flow, &after, &recorder), Err(Fault::Malformed));
        let before = [extra, &text[..]].concat();
        assert_eq!(open(&flow, &before, &recorder), Err(Fault::Malformed));
    }
    // Nothing of this was worth a MAC.
    assert!(recorder.calls.borrow().is_empty());
}

#[test]
fn a_character_outside_the_alphabet_is_malformed() {
    let recorder = Recorder::new(KEY);
    let flow = checkout();
    let text = seal(&flow, &ticket(), &Mix(KEY)).into_bytes();

    // Padding, the standard alphabet, white space, control characters,
    // punctuation next to the alphabet in ASCII, and bytes above ASCII.
    let outside = [
        b'=', b'+', b'/', b' ', b'\t', b'\n', b'\r', 0x0b, 0x0c, 0x00, 0x7f, b'.', b',', b'~',
        b'%', b'@', b'[', b'`', b'{', b':', 0x80, 0xa0, 0xc3, 0xa9, 0xfe, 0xff,
    ];
    for at in 0..text.len() {
        for byte in outside {
            let mut changed = text.clone();
            changed[at] = byte;
            assert_eq!(
                open(&flow, &changed, &recorder),
                Err(Fault::Malformed),
                "byte {byte:#04x} at {at}"
            );
        }
    }
    // A character of two bytes keeps the length in bytes and is refused.
    for at in 0..text.len() - 1 {
        let mut changed = text.clone();
        changed[at..at + 2].copy_from_slice("é".as_bytes());
        assert_eq!(open(&flow, &changed, &recorder), Err(Fault::Malformed));
    }
    // The same ticket in the standard alphabet, where it differs.
    let standard: Vec<u8> = text
        .iter()
        .map(|&byte| match byte {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        })
        .collect();
    if standard != text {
        assert_eq!(open(&flow, &standard, &recorder), Err(Fault::Malformed));
    }
    assert!(recorder.calls.borrow().is_empty());
}

#[test]
fn an_unknown_version_or_flag_is_malformed_even_with_a_valid_tag() {
    let recorder = Recorder::new(KEY);
    let flow = checkout();
    let shape = flow.shape;

    let good = text_of(&forge("checkout", KEY, 2, 0, shape, &ticket()));
    assert_eq!(open(&flow, &good, &recorder), Ok(ticket()));
    let ended = text_of(&forge("checkout", KEY, 2, 1, shape, &ticket()));
    let expected = Ticket {
        ended: true,
        ..ticket()
    };
    assert_eq!(open(&flow, &ended, &recorder), Ok(expected));
    recorder.calls.borrow_mut().clear();

    for version in [0, 1, 3, 0x42, 0x82, 0xff] {
        let text = text_of(&forge("checkout", KEY, version, 0, shape, &ticket()));
        assert_eq!(
            open(&flow, &text, &recorder),
            Err(Fault::Malformed),
            "version {version}"
        );
    }
    for flags in 2..=u8::MAX {
        let text = text_of(&forge("checkout", KEY, 2, flags, shape, &ticket()));
        assert_eq!(
            open(&flow, &text, &recorder),
            Err(Fault::Malformed),
            "flags {flags:#010b}"
        );
    }
    assert!(recorder.calls.borrow().is_empty());
}

#[test]
fn a_step_that_the_flow_does_not_have_fails_as_shape() {
    let mac = Mix(KEY);
    for steps in [0usize, 1, 4, 5, 31, 32, 33, 40] {
        let flow = flow("checkout", 9, steps);
        for bit in 0..32 {
            let ticket = Ticket {
                done: 1 << bit,
                ..ticket()
            };
            let text = text_of(&forge("checkout", KEY, 2, 0, 9, &ticket));
            let expected = if bit < steps {
                Ok(ticket)
            } else {
                Err(Fault::Shape)
            };
            assert_eq!(
                open(&flow, &text, &mac),
                expected,
                "{steps} steps, bit {bit}"
            );
        }
        // No step at all is a ticket of every flow, and every step is one
        // of a flow of 32 only.
        let none = Ticket {
            done: 0,
            ..ticket()
        };
        let text = text_of(&forge("checkout", KEY, 2, 0, 9, &none));
        assert_eq!(open(&flow, &text, &mac), Ok(none));
        let all = Ticket {
            done: u32::MAX,
            ..ticket()
        };
        let text = text_of(&forge("checkout", KEY, 2, 0, 9, &all));
        let expected = if steps >= 32 {
            Ok(all)
        } else {
            Err(Fault::Shape)
        };
        assert_eq!(open(&flow, &text, &mac), expected, "{steps} steps");
    }
    // Signed with another key, the same bytes are forged and not a shape.
    let above = Ticket {
        done: 1 << 31,
        ..ticket()
    };
    let text = text_of(&forge("checkout", KEY ^ 2, 2, 0, 9, &above));
    assert_eq!(
        open(&flow("checkout", 9, 4), &text, &mac),
        Err(Fault::Forged)
    );
}

#[test]
fn open_survives_any_bytes() {
    let mut random = Random(2);
    let mac = Mix(KEY);
    let flows = [checkout(), flow("a", 0, 0), flow("b", u32::MAX, 40)];
    for round in 0..20_000 {
        let length = match random.below(4) {
            0 => random.below(200) as usize,
            _ => TICKET_CHARS,
        };
        let text: Vec<u8> = (0..length)
            .map(|_| match round % 3 {
                // Any byte, a character of the alphabet, or mostly one.
                0 => random.word() as u8,
                1 => ALPHABET[random.below(64) as usize],
                _ if random.below(40) == 0 => random.word() as u8,
                _ => ALPHABET[random.below(64) as usize],
            })
            .collect();
        for flow in &flows {
            assert!(open(flow, &text, &mac).is_err(), "round {round}");
        }
    }
    // A valid head with anything behind it reaches the tag and stops there.
    for _ in 0..2000 {
        let mut raw = random.bytes::<84>().to_vec();
        raw[0] = 2;
        raw[1] &= 1;
        raw[66..68].fill(0);
        assert_eq!(open(&checkout(), &text_of(&raw), &mac), Err(Fault::Forged));
    }
}

#[test]
fn the_comparison_of_tags_is_exact() {
    let mut random = Random(3);
    for _ in 0..64 {
        let tag: [u8; 16] = random.bytes();
        assert!(same(&tag, &tag));
        for bit in 0..128 {
            let mut other = tag;
            other[bit / 8] ^= 1 << (bit % 8);
            assert!(!same(&tag, &other));
            assert!(!same(&other, &tag));
        }
        let inverse = tag.map(|byte| !byte);
        assert!(!same(&tag, &inverse));
    }
    assert!(same(&[0; 16], &[0; 16]));
    assert!(same(&[0xff; 16], &[0xff; 16]));
    // Bytes that differ so that a sum or a plain xor of all would cancel.
    let mut left = [0u8; 16];
    let mut right = [0u8; 16];
    (left[0], left[1], right[0], right[1]) = (1, 2, 2, 1);
    assert!(!same(&left, &right));
    (left[0], left[1], right[0], right[1]) = (0x55, 0x55, 0xaa, 0xaa);
    assert!(!same(&left, &right));
}

#[test]
fn a_subject_tag_depends_on_the_flow_the_subject_and_the_key() {
    let mac = Mix(KEY);
    let tag = subject_tag(&checkout(), b"user-7", &mac);
    assert_eq!(tag, subject_tag(&checkout(), b"user-7", &mac));
    // The shape and the steps play no part: a reload keeps the binding.
    assert_eq!(tag, subject_tag(&flow("checkout", 1, 9), b"user-7", &mac));

    let others = [
        subject_tag(&checkout(), b"user-8", &mac),
        subject_tag(&checkout(), b"user-", &mac),
        subject_tag(&checkout(), b"", &mac),
        subject_tag(&flow("checkouu", 0xa1b2_c3d4, 4), b"user-7", &mac),
        subject_tag(&checkout(), b"user-7", &Mix(KEY ^ 1)),
        // The boundary of two parts moved: the framing keeps them apart.
        subject_tag(&flow("checkoutu", 0xa1b2_c3d4, 4), b"ser-7", &mac),
    ];
    for (at, other) in others.iter().enumerate() {
        assert_ne!(*other, tag, "case {at}");
        assert_ne!(*other, [0; 8], "case {at}");
    }
    // A subject of the longest size and of bytes that are no text.
    let long = vec![0xff; 256];
    assert_ne!(subject_tag(&checkout(), &long, &mac), tag);
}

#[test]
fn a_subject_tag_is_never_the_tag_of_an_unbound_ticket() {
    let zero = Fixed([0; 32]);
    assert_eq!(
        subject_tag(&checkout(), b"user-7", &zero),
        [0, 0, 0, 0, 0, 0, 0, 1]
    );
    // Only the first 8 bytes count.
    let mut bytes = [0xffu8; 32];
    bytes[..8].fill(0);
    assert_eq!(
        subject_tag(&checkout(), b"user-7", &Fixed(bytes)),
        [0, 0, 0, 0, 0, 0, 0, 1]
    );
    let mut bytes = [0u8; 32];
    bytes[7] = 0x80;
    assert_eq!(
        subject_tag(&checkout(), b"user-7", &Fixed(bytes)),
        [0, 0, 0, 0, 0, 0, 0, 0x80]
    );
}

#[test]
fn a_ticket_keeps_the_binding_and_the_start_as_they_were_given() {
    let mac = Mix(KEY);
    let flow = checkout();
    let bound = Ticket {
        subject: subject_tag(&flow, b"user-7", &mac),
        started: u32::MAX,
        ..ticket()
    };
    let unbound = Ticket {
        subject: [0; 8],
        started: 0,
        ..ticket()
    };
    for ticket in [bound, unbound] {
        let text = seal(&flow, &ticket, &mac);
        assert_eq!(open(&flow, text.as_bytes(), &mac), Ok(ticket));
    }
    // The subject is under the tag: it cannot be set to unbound.
    let mut raw = bytes_of(seal(&flow, &bound, &mac).as_bytes());
    raw[34..42].fill(0);
    assert_eq!(open(&flow, &text_of(&raw), &mac), Err(Fault::Forged));
}

#[test]
fn a_ticket_of_version_1_is_malformed_whatever_its_length_and_tag() {
    let recorder = Recorder::new(KEY);
    let flow = checkout();
    // The 72 characters of the old ticket, from its 54 bytes with a tag
    // that this key would have made.
    let mut old = vec![1u8, 0];
    old.extend(flow.shape.to_be_bytes());
    old.extend(ticket().journey);
    old.extend(ticket().done.to_be_bytes());
    old.extend(ticket().started.to_be_bytes());
    old.extend(ticket().subject);
    let length = 8u64.to_be_bytes();
    let tag = Mix(KEY).mac(&[b"arkgate flow ticket v1", &length, b"checkout", &old]);
    old.extend(&tag[..16]);
    assert_eq!(old.len(), 54);
    let text = text_of(&old);
    assert_eq!(text.len(), 72);
    assert_eq!(open(&flow, &text, &recorder), Err(Fault::Malformed));
    // A ticket of the new length that says version 1 and is signed as a
    // version 2 ticket is no better.
    let signed = sign("checkout", KEY, {
        let mut body = forge("checkout", KEY, 1, 0, flow.shape, &ticket());
        body.truncate(68);
        body
    });
    assert_eq!(
        open(&flow, &text_of(&signed), &recorder),
        Err(Fault::Malformed)
    );
    // Not even the MAC was worth computing.
    assert!(recorder.calls.borrow().is_empty());
}

#[test]
fn spare_bytes_and_unknown_flag_bits_make_a_ticket_malformed_under_a_valid_tag() {
    let recorder = Recorder::new(KEY);
    let flow = checkout();
    let good = forge("checkout", KEY, 2, 0, flow.shape, &ticket());
    assert_eq!(open(&flow, &text_of(&good), &recorder), Ok(ticket()));
    recorder.calls.borrow_mut().clear();
    for spare in [66usize, 67] {
        for bit in 0..8 {
            let mut body = good[..68].to_vec();
            body[spare] ^= 1 << bit;
            let signed = sign("checkout", KEY, body);
            assert_eq!(
                open(&flow, &text_of(&signed), &recorder),
                Err(Fault::Malformed),
                "byte {spare} bit {bit}"
            );
        }
    }
    assert!(recorder.calls.borrow().is_empty());
}

#[test]
fn the_extremes_of_every_field_round_trip() {
    let mac = Mix(KEY);
    let flow = checkout();
    for ticket in [
        Ticket {
            journey: [0; 16],
            done: 0,
            ended: false,
            started: 0,
            subject: [0; 8],
            last: 0,
            pin: [0; 8],
            values: [[0; 8]; 2],
        },
        Ticket {
            journey: [0xff; 16],
            done: u32::MAX,
            ended: true,
            started: u32::MAX,
            subject: [0xff; 8],
            last: u32::MAX,
            pin: [0xff; 8],
            values: [[0xff; 8]; 2],
        },
    ] {
        let text = seal(&flow, &ticket, &mac);
        let kept = Ticket {
            done: ticket.done & mask(&flow),
            ..ticket
        };
        assert_eq!(open(&flow, text.as_bytes(), &mac), Ok(kept));
    }
}

#[test]
fn the_four_kinds_of_tag_never_agree_for_the_same_bytes() {
    let mac = Mix(KEY);
    let mut flow = checkout();
    flow.values = vec!["order".into(), "cart".into()];
    let same = b"same-bytes";
    let tags = [
        subject_tag(&flow, same, &mac),
        pin_tag(&flow, same, &mac),
        value_tag(&flow, 0, same, &mac),
        value_tag(&flow, 1, same, &mac),
    ];
    for (one, a) in tags.iter().enumerate() {
        for b in &tags[one + 1..] {
            assert_ne!(a, b);
        }
        assert_ne!(*a, [0; 8]);
    }
    // The tag of a ticket is another kind again, over other bytes.
    let text = seal(&flow, &ticket(), &mac);
    let raw = bytes_of(text.as_bytes());
    assert!(tags.iter().all(|tag| raw[68..76] != tag[..]));
}

#[test]
fn a_value_tag_covers_the_name_the_slot_and_the_value() {
    let mac = Mix(KEY);
    let named = |first: &str, second: &str| {
        let mut flow = checkout();
        flow.values = vec![first.into(), second.into()];
        flow
    };
    let one = named("a", "b");
    // The same value under two names, and in two slots.
    assert_ne!(
        value_tag(&one, 0, b"v", &mac),
        value_tag(&one, 1, b"v", &mac)
    );
    assert_ne!(
        value_tag(&named("a", "b"), 0, b"v", &mac),
        value_tag(&named("c", "b"), 0, b"v", &mac)
    );
    // The name `a` with the value `bc` against `ab` with `c`.
    assert_ne!(
        value_tag(&named("a", "b"), 0, b"bc", &mac),
        value_tag(&named("ab", "b"), 0, b"c", &mac)
    );
    assert_ne!(
        value_tag(&named("a", "b"), 0, b"bc", &Joined(KEY)),
        value_tag(&named("ab", "b"), 0, b"c", &Joined(KEY))
    );
    // A slot that the flow does not have has the empty name: it is no
    // slot of the flow with another name, and it is not all zero.
    let empty = value_tag(&one, 5, b"v", &mac);
    assert_ne!(empty, value_tag(&one, 0, b"v", &mac));
    assert_ne!(empty, [0; 8]);
    assert_eq!(empty, value_tag(&checkout(), 0, b"v", &mac));
    // The flow id is under the tag too.
    let mut other = named("a", "b");
    other.id = "checkouu".into();
    assert_ne!(
        value_tag(&one, 0, b"v", &mac),
        value_tag(&other, 0, b"v", &mac)
    );
}

#[test]
fn a_pin_tag_and_a_value_tag_are_never_all_zero_also_from_a_mac_of_zeros() {
    let zero = Fixed([0; 32]);
    let flow = checkout();
    assert_eq!(pin_tag(&flow, b"parts", &zero), [0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(value_tag(&flow, 0, b"v", &zero), [0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(subject_tag(&flow, b"s", &zero), [0, 0, 0, 0, 0, 0, 0, 1]);
}
