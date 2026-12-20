#![no_main]

use arkgate_behavior::cell::{AUTH, BOT, Level, RECON};
use arkgate_behavior::table::model::Model;
use arkgate_behavior::{Cell, Hashed, Shard};
use libfuzzer_sys::fuzz_target;
use std::num::NonZeroU32;

/// A key from two bytes. `spread` picks the bucket, so few values of it make
/// long chains, and `name` tells the keys of one bucket apart.
fn key(name: u8, spread: u8) -> Hashed {
    let mut bytes = [name; 16];
    bytes[8..].copy_from_slice(&u64::from(spread % 8).to_le_bytes());
    Hashed::from_bytes(bytes)
}

fuzz_target!(|data: &[u8]| {
    let (head, steps) = data.split_at(data.len().min(4));
    let byte = |at: usize| head.get(at).copied().unwrap_or(0);
    let capacity = usize::from(byte(0) % 40);
    let idle =
        NonZeroU32::new(u32::from_le_bytes([byte(1), byte(2), 0, 0])).unwrap_or(NonZeroU32::MIN);
    let (mut shard, mut model) = (Shard::new(capacity, idle), Model::new(capacity, idle));
    let allocated = shard.allocated();
    let capacity = shard.capacity();
    let mut now = 0u32;

    for step in steps.chunks_exact(6) {
        let [op, name, spread, time, level, hold] = *step else {
            return;
        };
        let key = key(name % 48, spread);
        // Small steps, steps of about the idle time, jumps to any tick and
        // ticks from the past.
        let at = match time % 16 {
            0 => {
                now = now.saturating_add(u32::from_le_bytes([name, spread, level, hold]));
                now
            }
            1 => {
                now = now.saturating_add(idle.get() - u32::from(time >> 7));
                now
            }
            2 => now.saturating_sub(u32::from(time) << 3),
            _ => {
                now = now.saturating_add(u32::from(time >> 4));
                now
            }
        };
        let until = at.saturating_add(u32::from(hold) << (level >> 5));
        let change = |cell: &mut Cell| {
            // Stages come and go on two scores. The third field is a count
            // of the observations, which the table never reads.
            let score = if level & 8 == 0 { AUTH } else { BOT };
            if op % 4 == 1 {
                cell.levels[score] = Level {
                    level: level % 3,
                    until,
                    ..Level::default()
                };
            }
            cell.levels[RECON].entered = cell.levels[RECON].entered.saturating_add(1);
            cell.levels[RECON].entered
        };
        match op % 16 {
            15 => {
                let idle = NonZeroU32::new(u32::from(hold) << 2).unwrap_or(NonZeroU32::MIN);
                shard.set_idle(idle);
                model.set_idle(idle);
            }
            14 => {}
            _ => {
                let count = shard.observe(key, at, change);
                assert_eq!(count, model.observe(key, at, change));
                // The cell is there after its observation and counts on.
                let cell = shard.get(&key, at).expect("an observed key is there");
                assert_eq!((cell.key(), cell.levels[RECON].entered), (&key, count));
            }
        }
        // The bounds: never more cells than the cap, the two lists of a
        // quarter, and no allocation after the start.
        let stats = shard.stats();
        assert!(stats.cells() <= capacity);
        assert!(stats.probation <= capacity / 4 && stats.pinned <= capacity / 4);
        assert_eq!(shard.allocated(), allocated);
        // The lists, the heap and the index are whole.
        shard.check();
        // The same cells as the model, for this key and for a neighbour,
        // now and later.
        assert_eq!(stats, model.stats);
        let later = at.saturating_add(u32::from(hold) << 4);
        for (key, tick) in [
            (key, at),
            (key, later),
            (self::key(spread % 48, name), later),
        ] {
            assert_eq!(shard.get(&key, tick), model.get(&key, tick));
        }
    }
});
