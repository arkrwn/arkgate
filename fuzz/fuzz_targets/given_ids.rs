#![no_main]

// The IDs that an answer of the application names. The bytes of
// the input are a few pointers and then the body of an answer, which is
// read as the proxy reads one: in one pass, cut where the policy says.
// Nothing panics and no stack runs out, however deep the body nests. What
// is found is within the bounds: at most 1024 IDs of 1 to 128 bytes, each
// of a kind that a pointer names. A body that is cut gives the start of
// what the whole body gives and nothing else: no number that the cut made
// shorter.

use arkgate_engine::given::{Given, Gives, steps};
use arkgate_proxy::given::ids;
use libfuzzer_sys::fuzz_target;

/// The pointers of the input: up to four lines before the first empty
/// line, each a kind and a pointer. A line that is no pointer is left out.
fn places(head: &[u8]) -> Vec<Gives> {
    let mut gives = Vec::new();
    for line in head.split(|byte| *byte == b'\n').take(Given::MAX_GIVES) {
        let Some((kind, pointer)) = line.split_first() else {
            continue;
        };
        let Ok(pointer) = std::str::from_utf8(pointer) else {
            continue;
        };
        if let Ok(path) = steps(pointer) {
            let kind = kind % Given::MAX_KINDS as u8;
            gives.push(Gives { kind, path });
        }
    }
    gives
}

fn found(body: &[u8], gives: &[Gives]) -> (bool, Vec<(u8, Vec<u8>)>) {
    let mut all = Vec::new();
    let whole = ids(body, gives, &mut |kind, id| all.push((kind, id.to_vec())));
    (whole, all)
}

fuzz_target!(|data: &[u8]| {
    let split = data.windows(2).position(|pair| pair == b"\n\n");
    let (head, body) = match split {
        Some(at) => (&data[..at], &data[at + 2..]),
        None => (&b"\x00/items/*/id\n\x01/*"[..], data),
    };
    let gives = places(head);
    let (whole, all) = found(body, &gives);
    assert!(all.len() <= Given::MAX_IDS);
    for (kind, id) in &all {
        assert!(gives.iter().any(|one| one.kind == *kind));
        assert!((1..=Given::MAX_ID).contains(&id.len()));
    }
    // No pointer, nothing found.
    assert!(found(body, &[]).1.is_empty());
    // Every start of a whole document gives a start of what the document
    // gives. One byte of the input says where the cut is.
    if whole && !body.is_empty() {
        let at = usize::from(data[0]) * body.len() / 256;
        for cut in [
            &body[..at],
            &body[..body.len() / 2],
            &body[..body.len() - 1],
        ] {
            let (_, part) = found(cut, &gives);
            assert!(all.starts_with(&part));
        }
    }
});
