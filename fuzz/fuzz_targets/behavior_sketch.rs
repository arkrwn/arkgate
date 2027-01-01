#![no_main]

use arkgate_behavior::distinct::{ESTIMATE, LIMIT};
use arkgate_behavior::{DistinctSet, Estimate, HashKey, Hashed};
use libfuzzer_sys::fuzz_target;
use std::num::NonZeroU32;

const ONE: NonZeroU32 = NonZeroU32::MIN;

/// The set never claims more than linear counting gives for `inserts` values.
fn check(set: &DistinctSet, now: u32, span: NonZeroU32, inserts: usize) {
    assert!(set.bits(now, span) as usize <= inserts.min(128));
    match set.estimate(now, span) {
        Estimate::Count(count) => assert!(count <= LIMIT && count <= ESTIMATE[inserts.min(128)]),
        Estimate::Saturated => assert!(inserts >= 110),
    }
}

fuzz_target!(|data: &[u8]| {
    let (head, rest) = data.split_at(data.len().min(32));
    let mut key = [0u8; 32];
    key[..head.len()].copy_from_slice(head);
    let key = HashKey::new(key);

    // The same values in any order give the same set.
    let values: Vec<Hashed> = rest
        .chunks(5)
        .map(|chunk| {
            let (tag, field) = chunk.split_first().expect("a chunk is not empty");
            let cut = field.len() / 2;
            key.hash(*tag, &[&field[..cut], &field[cut..]])
        })
        .collect();
    let (mut forward, mut backward) = (DistinctSet::new(), DistinctSet::new());
    values
        .iter()
        .for_each(|value| forward.insert(0, ONE, value));
    values
        .iter()
        .rev()
        .for_each(|value| backward.insert(0, ONE, value));
    assert_eq!(forward, backward);
    check(&forward, 0, ONE, values.len());

    // Raw values and any movement of time, also backwards and far ahead.
    let (mut set, mut inserts) = (DistinctSet::new(), 0);
    for chunk in rest.chunks(21) {
        let (now, value) = chunk.split_at(chunk.len().min(5));
        let mut tick = [0u8; 4];
        let mut raw = [0u8; 16];
        now.iter()
            .skip(1)
            .zip(&mut tick)
            .for_each(|(from, to)| *to = *from);
        value
            .iter()
            .zip(&mut raw)
            .for_each(|(from, to)| *to = *from);
        let lead = now.first().copied().unwrap_or(0);
        let now = u32::from_le_bytes(tick) >> (lead % 32);
        let span = NonZeroU32::new(u32::from(lead) + 1).unwrap_or(ONE);
        set.insert(now, span, &Hashed::from_bytes(raw));
        inserts += 1;
        check(&set, now, span, inserts);
        let mut moved = set;
        moved.advance(now.saturating_add(u32::from(raw[0])), span);
        check(&moved, now.saturating_add(u32::from(raw[0])), span, inserts);
    }
});
