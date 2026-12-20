use std::num::NonZeroU32;

use super::model::Model;
use super::*;
use crate::cell::{AUTH, Level, RECON};
use crate::{HashKey, TestRng};

const IDLE: u32 = 1_000;

fn shard(capacity: usize) -> Shard {
    Shard::new(capacity, NonZeroU32::new(IDLE).unwrap())
}

/// Key number `n`, with bytes that spread over the buckets.
fn key(n: u64) -> Hashed {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    bytes[8..].copy_from_slice(&TestRng(n).next().to_le_bytes());
    Hashed::from_bytes(bytes)
}

/// Key number `n` of the keys that all share one bucket.
fn colliding(n: u64) -> Hashed {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    Hashed::from_bytes(bytes)
}

/// Observes a key and returns the number of observations of its cell.
fn see(shard: &mut Shard, key: Hashed, now: Tick) -> u32 {
    shard.observe(key, now, count)
}

fn count(cell: &mut Cell) -> u32 {
    // A field that the table does not read and that starts at zero.
    cell.levels[RECON].entered += 1;
    cell.levels[RECON].entered
}

/// Observes a key and puts its `auth` score into stage 1 until `until`.
fn flag(shard: &mut Shard, key: Hashed, now: Tick, until: Tick) {
    shard.observe(key, now, |cell| {
        cell.levels[AUTH] = Level {
            level: 1,
            until,
            ..Level::default()
        }
    });
}

fn has(shard: &Shard, key: Hashed, now: Tick) -> bool {
    shard.get(&key, now).is_some()
}

#[test]
fn a_shard_is_clamped_and_split_into_quarters() {
    assert_eq!(shard(0).capacity(), MIN_SHARD);
    assert_eq!(shard(usize::MAX).capacity(), MAX_SHARD);
    assert_eq!(shard(usize::MAX).allocated(), [16_384, 16_384, 4_096]);
    assert_eq!(shard(100).allocated(), [100, 128, 25]);
    assert_eq!(shard(100).stats(), Stats::default());
}

#[test]
fn the_probation_list_at_its_cap_and_one_above() {
    let mut shard = shard(16);
    for n in 0..4 {
        assert_eq!(see(&mut shard, key(n), 0), 1);
    }
    assert_eq!((shard.stats().probation, shard.stats().evicted), (4, 0));
    // The fifth key pushes out the least recent one, which is key 0.
    see(&mut shard, key(4), 0);
    assert_eq!((shard.stats().cells(), shard.stats().evicted), (4, 1));
    assert!(!has(&shard, key(0), 0));
    assert!((1..=4).all(|n| has(&shard, key(n), 0)));
    // An observation makes a cell the most recent, a read does not.
    assert_eq!(see(&mut shard, key(1), 0), 2);
    assert!(has(&shard, key(2), 0));
    see(&mut shard, key(5), 0);
    assert!(has(&shard, key(1), 0) && !has(&shard, key(2), 0));
    shard.check();
}

#[test]
fn a_cell_is_protected_at_its_eighth_observation() {
    let mut shard = shard(16);
    for seen in 1..PROMOTE {
        assert_eq!(see(&mut shard, key(0), 0), u32::from(seen));
        assert_eq!((shard.stats().probation, shard.stats().protected), (1, 0));
    }
    assert_eq!(see(&mut shard, key(0), 0), 8);
    assert_eq!((shard.stats().probation, shard.stats().protected), (0, 1));
    assert_eq!(see(&mut shard, key(0), 0), 9);
    assert_eq!((shard.stats().probation, shard.stats().protected), (0, 1));
}

#[test]
fn the_shard_at_its_cap_and_one_above() {
    let mut shard = shard(16);
    // 12 protected cells and 4 on probation fill the shard.
    for n in 0..12 {
        for _ in 0..PROMOTE {
            see(&mut shard, key(n), 0);
        }
    }
    for n in 12..16 {
        see(&mut shard, key(n), 0);
    }
    assert_eq!((shard.stats().cells(), shard.stats().evicted), (16, 0));
    assert_eq!((shard.stats().probation, shard.stats().protected), (4, 12));
    // One more protected cell pushes out the least recent protected one.
    for _ in 0..PROMOTE {
        see(&mut shard, key(15), 0);
    }
    assert_eq!((shard.stats().cells(), shard.stats().evicted), (15, 1));
    assert!(!has(&shard, key(0), 0) && has(&shard, key(1), 0));
    assert_eq!(shard.stats().protected, 12);
    shard.check();
}

#[test]
fn a_flood_of_keys_never_passes_the_cap_and_never_allocates() {
    for capacity in [4, 5, 7, 16, 61, 256] {
        let mut shard = shard(capacity);
        let allocated = shard.allocated();
        let mut rng = TestRng(capacity as u64);
        for n in 0..20_000u64 {
            // New keys, and now and then a burst that reaches the protected
            // list or a pin.
            let times = if rng.below(4) == 0 { PROMOTE } else { 1 };
            for _ in 0..times {
                see(&mut shard, key(n), 0);
            }
            if rng.below(8) == 0 {
                flag(&mut shard, key(n), 0, 1 + rng.below(50) as u32);
            }
            let stats = shard.stats();
            assert!(stats.cells() <= capacity && stats.probation <= capacity / 4);
            assert!(stats.pinned <= capacity / 4);
            assert_eq!(shard.allocated(), allocated);
        }
        assert_eq!(shard.stats().cells(), capacity);
        shard.check();
    }
}

#[test]
fn a_flood_of_new_keys_turns_over_the_probation_list_only() {
    let mut shard = shard(64);
    for _ in 0..PROMOTE {
        see(&mut shard, key(0), 0);
    }
    for _ in 0..3 {
        see(&mut shard, key(1), 0);
    }
    for n in 2..100_000 {
        see(&mut shard, key(n), 0);
    }
    // The protected cell kept its count. The young one is gone, and when its
    // key comes back it starts again: the table does not remember it.
    assert_eq!(see(&mut shard, key(0), 0), 9);
    assert_eq!(see(&mut shard, key(1), 0), 1);
    assert_eq!((shard.stats().probation, shard.stats().protected), (16, 1));
    // A key that keeps coming back within a quarter of a shard of new keys
    // is counted through the flood and reaches the protected list.
    let mut seen = 0;
    for n in 200_000..200_200 {
        see(&mut shard, key(n), 0);
        if n % 15 == 0 {
            seen = see(&mut shard, key(7), 0);
        }
    }
    assert_eq!(seen, 13);
    assert_eq!(shard.stats().protected, 2);
}

#[test]
fn a_flood_cannot_push_out_a_pinned_cell() {
    let mut shard = shard(64);
    see(&mut shard, key(0), 0);
    flag(&mut shard, key(0), 0, 500);
    assert_eq!((shard.stats().pinned, shard.stats().probation), (1, 0));
    // Keys that are seen once, and keys that reach the protected list.
    for n in 1..50_000 {
        see(&mut shard, key(n), 0);
    }
    for n in 50_000..55_000 {
        for _ in 0..PROMOTE {
            see(&mut shard, key(n), 0);
        }
    }
    assert_eq!(shard.get(&key(0), 499).unwrap().levels[AUTH].level, 1);
    assert_eq!(see(&mut shard, key(0), 499), 2);
    assert_eq!((shard.stats().pinned, shard.stats().protected), (1, 47));
    // At its end the pin is over and the cell is a protected one.
    see(&mut shard, key(0), 500);
    assert_eq!((shard.stats().pinned, shard.stats().pin_full), (0, 0));
    shard.check();
}

#[test]
fn the_pinned_list_at_its_cap_and_one_above() {
    let mut shard = shard(16);
    // Four pins fill the list. Key n ends at 100 + n.
    for n in 0..4 {
        flag(&mut shard, key(n), 0, 100 + n as u32);
    }
    assert_eq!((shard.stats().pinned, shard.stats().pin_full), (4, 0));
    // A fifth with a later end takes the place of the nearest, key 0, which
    // stays in the shard as the most recent protected cell.
    flag(&mut shard, key(4), 0, 200);
    assert_eq!((shard.stats().pinned, shard.stats().pin_full), (4, 1));
    assert_eq!((shard.stats().protected, shard.stats().evicted), (1, 0));
    assert_eq!(shard.get(&key(0), 0).unwrap().levels[AUTH].until, 100);
    // A sixth that ends before all the pinned ones is not pinned itself.
    flag(&mut shard, key(5), 0, 50);
    assert_eq!((shard.stats().pinned, shard.stats().pin_full), (4, 2));
    assert_eq!((shard.stats().probation, shard.stats().protected), (1, 1));
    // A flood then turns over key 5 and not the four pins.
    for n in 10..5_000 {
        see(&mut shard, key(n), 0);
    }
    assert!(!has(&shard, key(5), 0) && has(&shard, key(0), 0));
    assert!((1..=4).all(|n| has(&shard, key(n), 0)));
    // A later end of a pinned cell moves it in the order: key 1 now ends
    // last, so key 2 is the nearest and gives way to key 6.
    flag(&mut shard, key(1), 0, 900);
    flag(&mut shard, key(6), 0, 300);
    let pinned = |n| shard.slots[shard.find(&key(n)).unwrap()].list == PINNED;
    assert!(pinned(1) && !pinned(2) && pinned(3) && pinned(4) && pinned(6));
    // A stage that falls to zero ends the pin at once.
    shard.observe(key(1), 0, |cell| cell.levels[AUTH].level = 0);
    assert_eq!((shard.stats().pinned, shard.stats().pin_full), (3, 3));
    shard.check();
}

#[test]
fn many_pins_cannot_starve_the_other_lists() {
    // Every key asks for a pin. The pinned list stays at a quarter.
    let mut shard = shard(32);
    for n in 0..10_000u64 {
        flag(&mut shard, key(n), 0, 1 + (n % 97) as u32);
        assert!(shard.stats().pinned <= 8 && shard.stats().cells() <= 32);
    }
    assert_eq!(shard.stats().pinned, 8);
    assert_eq!(shard.stats().pin_full, 10_000 - 8);
    shard.check();
}

#[test]
fn the_shard_and_the_bucket_come_from_the_key_only() {
    // Keys that share one bucket still give a correct shard.
    let mut shard = shard(64);
    for n in 0..64 {
        for _ in 0..PROMOTE {
            see(&mut shard, colliding(n), 0);
        }
        shard.check();
    }
    // All 64 were protected in turn, and three quarters of them fit.
    assert_eq!(shard.stats().cells(), 48);
    assert!((0..16).all(|n| !has(&shard, colliding(n), 0)));
    for n in 16..64 {
        assert_eq!(see(&mut shard, colliding(n), 0), 9);
    }
    for n in (16..64).rev() {
        see(&mut shard, colliding(n), IDLE);
        shard.check();
    }
    // The same key gives the same shard and bucket in any shard.
    let other = super::Shard::new(64, NonZeroU32::MIN);
    assert_eq!(shard.bucket(&key(5)), other.bucket(&key(5)));
    assert_eq!(Table::shard_of(&key(5)), Table::shard_of(&key(5)));
    // Under a secret key, a client cannot aim: values spread evenly.
    let secret = HashKey::new([9; 32]);
    let (mut shards, mut buckets) = ([0u32; SHARDS], [0u32; 64]);
    for n in 0..64_000u32 {
        let hashed = secret.hash(1, &[&n.to_be_bytes()]);
        shards[Table::shard_of(&hashed)] += 1;
        buckets[shard.bucket(&hashed)] += 1;
    }
    // 1,000 on average with a deviation of 31.
    assert!(shards.iter().all(|count| (800..1_200).contains(count)));
    assert!(buckets.iter().all(|count| (800..1_200).contains(count)));
}

#[test]
fn an_idle_cell_is_gone_at_the_exact_tick() {
    let mut shard = shard(16);
    see(&mut shard, key(0), 10);
    assert!(has(&shard, key(0), 10 + IDLE - 1));
    assert!(!has(&shard, key(0), 10 + IDLE));
    assert_eq!(see(&mut shard, key(0), 10 + IDLE - 1), 2);
    assert_eq!(see(&mut shard, key(0), 10 + 2 * IDLE - 1), 1);
    assert_eq!(shard.stats().expired, 1);
    // A pinned cell outlives the idle time, up to the tick of its end.
    flag(&mut shard, key(1), 0, 5_000);
    assert!(has(&shard, key(1), 4_999) && !has(&shard, key(1), 5_000));
    assert_eq!(see(&mut shard, key(1), 4_999), 1);
    assert_eq!(shard.stats().pinned, 1);
    // A shorter idle time counts from the next call.
    shard.set_idle(NonZeroU32::MIN);
    assert!(!has(&shard, key(0), 0));
}

#[test]
fn a_smaller_tick_is_no_movement() {
    let mut shard = shard(16);
    see(&mut shard, key(0), 5_000);
    // The cell is touched at 5,000 and not at 0, so it is alive at 5,999.
    assert_eq!(see(&mut shard, key(0), 0), 2);
    assert_eq!(shard.get(&key(0), 0).unwrap().touched(), 5_000);
    assert!(has(&shard, key(0), 5_999) && !has(&shard, key(0), 6_000));
    // After the wrap of the clock every tick is a smaller one.
    see(&mut shard, key(1), u32::MAX);
    assert_eq!(see(&mut shard, key(1), 0), 2);
    assert_eq!(see(&mut shard, key(1), 1 << 31), 3);
    shard.check();
}

#[test]
fn a_jump_expires_everything_at_once_and_frees_it_in_steps() {
    let mut shard = shard(64);
    for n in 0..48 {
        for _ in 0..PROMOTE {
            see(&mut shard, key(n), 0);
        }
    }
    for n in 48..64 {
        see(&mut shard, key(n), 0);
    }
    (0..16).for_each(|n| flag(&mut shard, key(n), 0, 77));
    assert_eq!((shard.stats().cells(), shard.stats().pinned), (64, 16));
    // No cell is there for a lookup after the jump.
    assert!((0..64).all(|n| !has(&shard, key(n), u32::MAX)));
    // Each call frees at most SWEEP cells per list and SWEEP pins, and adds
    // one cell.
    let mut cells = 64;
    for n in 100..140 {
        see(&mut shard, key(n), u32::MAX);
        let now = shard.stats().cells();
        assert!(now + 3 * SWEEP > cells && now <= cells);
        cells = now;
        shard.check();
    }
    // All 64 old cells expired. The 40 new keys turned over the probation
    // list of 16 among themselves.
    assert_eq!((shard.stats().expired, shard.stats().evicted), (64, 24));
    assert_eq!((shard.stats().cells(), shard.stats().pinned), (16, 0));
}

#[test]
fn the_table_splits_its_cap_over_the_shards() {
    let idle = NonZeroU32::new(IDLE).unwrap();
    assert_eq!(Table::new(0, idle).capacity(), 1_024);
    assert_eq!(Table::new(1_024, idle).capacity(), 1_024);
    // A cap that 64 does not divide is rounded down, never up.
    assert_eq!(Table::new(1_087, idle).capacity(), 1_024);
    assert_eq!(Table::new(1_088, idle).capacity(), 1_088);
    let mut table = Table::new(DEFAULT_CELLS, idle);
    assert_eq!(table.capacity(), 65_536);
    // More keys than the cap: no shard passes its part.
    let secret = HashKey::new([3; 32]);
    for n in 0..150_000u32 {
        let hashed = secret.hash(1, &[&n.to_be_bytes()]);
        table.shard(&hashed).observe(hashed, 0, |_| ());
    }
    let shards = table.into_shards();
    assert_eq!(shards.len(), SHARDS);
    for shard in &shards {
        assert_eq!(shard.stats().cells(), 256);
        assert_eq!(shard.allocated(), [1_024, 1_024, 256]);
    }
}

/// One random step on a shard and its model, which must then agree.
fn step(rng: &mut TestRng, shard: &mut Shard, model: &mut Model, now: &mut Tick, keys: u64) {
    let key = match rng.below(8) {
        0 => colliding(rng.below(keys)),
        _ => key(rng.below(keys)),
    };
    match rng.below(40) {
        0 => *now = now.saturating_add(rng.next() as u32 >> rng.below(32)),
        1 => *now = now.saturating_add(IDLE),
        _ => *now = now.saturating_add(rng.below(40) as u32),
    }
    // A tick from the past now and then.
    let at = match rng.below(10) {
        0 => now.saturating_sub(rng.below(2_000) as u32),
        _ => *now,
    };
    let (level, until) = (
        rng.below(3) as u8,
        at.saturating_add(rng.below(3_000) as u32),
    );
    let change = |cell: &mut Cell| {
        if level < 2 {
            cell.levels[AUTH] = Level {
                level,
                until,
                ..Level::default()
            };
        }
        count(cell)
    };
    match rng.below(8) {
        0 => {
            let idle = NonZeroU32::new(1 + rng.below(2_000) as u32).unwrap();
            shard.set_idle(idle);
            model.set_idle(idle);
        }
        1..=3 => assert_eq!(
            shard.observe(key, at, change),
            model.observe(key, at, change)
        ),
        _ => assert_eq!(shard.observe(key, at, count), model.observe(key, at, count)),
    }
    assert_eq!(shard.stats(), model.stats);
    assert_eq!(shard.get(&key, at), model.get(&key, at));
    let other = self::key(rng.below(keys));
    let later = at.saturating_add(rng.below(2_000) as u32);
    assert_eq!(shard.get(&other, later), model.get(&other, later));
}

#[test]
fn random_steps_agree_with_the_model_and_keep_the_bounds() {
    let mut rng = TestRng(51);
    for round in 0..120 {
        let capacity = 4 + rng.below(60) as usize;
        let idle = NonZeroU32::new(1 + rng.below(2_000) as u32).unwrap();
        let (mut shard, mut model) = (Shard::new(capacity, idle), Model::new(capacity, idle));
        let allocated = shard.allocated();
        // Few keys make cells live long, many make them turn over.
        let keys = if round % 2 == 0 { 24 } else { 400 };
        let mut now = 0;
        for _ in 0..1_500 {
            step(&mut rng, &mut shard, &mut model, &mut now, keys);
            assert!(shard.stats().cells() <= capacity);
            shard.check();
        }
        assert_eq!(shard.allocated(), allocated);
    }
}

#[test]
fn pinned_cells_survive_random_floods_until_their_end() {
    let mut rng = TestRng(52);
    for _ in 0..200 {
        let capacity = 8 + rng.below(56) as usize;
        let mut shard = shard(capacity);
        // As many pins as fit, all with the same end.
        let pins = (capacity / 4) as u64;
        let end = 1 + rng.below(5_000) as u32;
        (0..pins).for_each(|n| flag(&mut shard, key(n), 0, end));
        let mut now = 0;
        while now < end {
            let n = pins + rng.below(1 << 40);
            let times = 1 + rng.below(u64::from(PROMOTE));
            for _ in 0..times {
                see(&mut shard, key(n), now);
            }
            assert!((0..pins).all(|n| has(&shard, key(n), now)));
            now += rng.below(200) as u32;
        }
        assert_eq!(shard.stats().pin_full, 0);
        shard.check();
    }
}

#[test]
fn a_shard_without_a_free_slot_refuses_the_key_and_does_not_panic() {
    let mut shard = shard(8);
    assert_eq!(see(&mut shard, key(1), 0), 1);
    // A fault that the lists rule out: the free list is lost while the
    // probation list is not full and the protected list is empty.
    shard.free = NIL;
    let before = shard.stats();
    // The closure still runs, on a cell that is not kept.
    assert_eq!(see(&mut shard, key(2), 1), 1);
    assert_eq!(see(&mut shard, key(2), 2), 1);
    assert!(shard.get(&key(2), 2).is_none());
    let after = shard.stats();
    assert_eq!(after.refused, 2);
    assert_eq!((after.cells(), after.evicted), (before.cells(), 0));
    // A key that has a cell is still served.
    assert_eq!(see(&mut shard, key(1), 3), 2);
}

#[test]
fn the_bytes_of_a_table_follow_from_the_constants() {
    // What the documents say: 232 bytes a slot, 14.7 MiB by default and 234.5
    // MiB at the most.
    assert_eq!(SLOT_BYTES, 232);
    assert_eq!(Table::bytes(DEFAULT_CELLS), 15_376_896);
    assert_eq!(Table::bytes(MAX_CELLS), 245_899_776);
    assert_eq!(Table::bytes(0), Table::bytes(MIN_CELLS));
    assert_eq!(Table::bytes(u32::MAX), Table::bytes(MAX_CELLS));
}
