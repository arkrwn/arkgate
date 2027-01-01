//! The objects that the application gave to its clients.
//!
//! An application tells a client which objects are its own: it lists them.
//! This table remembers, for an object, up to [`HOLDERS`] clients that an
//! answer gave it to. A client that then asks for an object is one of
//! three things: it *holds* the object, the object is *foreign* to it,
//! because the application gave it to somebody else and not to this
//! client, or the object is *unknown*, because no answer that the table
//! remembers gave it to anybody.
//!
//! **What is kept.** A slot has 16 bytes: 64 bits of the keyed hash of an
//! object, 31 bits of the keyed hash of a holder, and a tick. No ID and no
//! name is here, and neither can be told from a slot without the key of
//! its caller.
//!
//! **One object is in one bucket**, with all of its holders. So a client
//! that asks reads one bucket under one lock, and what it learns is of one
//! moment.
//!
//! **The holders of an object stay and go together.** Giving an object to
//! one of them starts the time of all of them again, and when the table is
//! full and takes the place of one, it takes the places of all. So the
//! table never forgets one holder of an object and keeps another: when it
//! forgets, the object is unknown, which says nothing against anybody.
//! What this costs is that a client which the application gave an object
//! once holds it for as long as the application goes on giving it to
//! another. An object that was forgotten begins anew: the client that an
//! answer gives it to next holds it, and a holder from before reads as
//! foreign until an answer gives it to that client again.
//!
//! **A mark** is a slot that says that a client asked for an object that
//! it does not hold, so that the same question is counted once and not
//! with every request. A mark never takes the place of a slot that says
//! who holds an object, and a bucket has at most [`MARKS`] of them: a
//! client that asks for many objects fills no table.
//!
//! **Everybody.** An object that more than [`HOLDERS`] clients were given
//! is one that many may see. It is then held by everybody, in one slot,
//! and foreign to nobody.
//!
//! The module is pure, as the crate is: no clock, no key and no I/O.

use std::sync::Mutex;

use crate::{Hashed, Tick};

/// The number of shards of a [`Table`].
pub const SHARDS: usize = 64;
/// The slots of one bucket: two lines of the cache.
pub const WAYS: usize = 8;
/// The most clients that are remembered as the holders of one object.
/// With one more the object is held by everybody.
pub const HOLDERS: usize = 4;
/// The most marks in one bucket.
pub const MARKS: usize = 3;
/// The bytes of one slot.
pub const SLOT_BYTES: usize = 16;
/// The fewest slots of a table: one bucket in each shard.
pub const MIN_SLOTS: usize = SHARDS * WAYS;

/// The holder of an object that everybody holds.
const EVERYBODY: u32 = 0;
/// The bit of a mark. The other 31 bits of a holder are of its hash.
const MARK: u32 = 1 << 31;

const _: () = assert!(size_of::<Slot>() == SLOT_BYTES);
const _: () = assert!(HOLDERS + MARKS < WAYS);
const _: () = {
    use arkgate_engine::given::Given as Limits;

    assert!(Limits::SLOT_BYTES == SLOT_BYTES as u64);
    assert!(Limits::MIN_MEMORY_MIB as usize * 1024 * 1024 / SLOT_BYTES >= MIN_SLOTS);
    // The longest time that a slot is kept is far below the wrap of a tick.
    assert!(Limits::MAX_KEEP_TICKS <= Tick::MAX / 4);
};

/// An object and a client, as the table knows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    /// 64 bits of the keyed hash of the object. Never zero.
    pub id: u64,
    /// 31 bits of the keyed hash of the client. Never zero.
    pub who: u32,
}

impl Pair {
    /// The pair of two keyed hashes. The object takes the second half of
    /// its hash and the holder the first of its own, so the two are not
    /// the same bits even when one value is hashed as both.
    pub fn new(object: &Hashed, holder: &Hashed) -> Self {
        Self {
            id: object_of(object),
            who: holder_of(holder),
        }
    }

    /// A pair that another replica told of, when it can be one: neither
    /// part is zero and the holder has no bit of a mark.
    pub fn told(id: u64, who: u32) -> Option<Self> {
        (id != 0 && who != EVERYBODY && who & MARK == 0).then_some(Self { id, who })
    }
}

fn object_of(object: &Hashed) -> u64 {
    let bytes = object.as_bytes();
    let mut half = [0; 8];
    half.copy_from_slice(&bytes[8..]);
    u64::from_le_bytes(half).max(1)
}

fn holder_of(holder: &Hashed) -> u32 {
    let bytes = holder.as_bytes();
    let who = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & !MARK;
    who.max(1)
}

/// What giving an object to a client did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gave {
    /// The client holds it from now on.
    New,
    /// The client held it already. Its time starts again.
    Again,
    /// As `Again`, after more than a quarter of the time that a slot is
    /// kept: another replica that was told of the first time would forget
    /// the object soon, so it is worth telling again.
    Stale,
    /// Everybody holds it.
    Everybody,
}

/// What the table says of a client that asks for an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// An answer gave the object to this client, or to everybody.
    Own,
    /// An answer gave it to another client and none to this one. `again`
    /// says that this client asked for it before, within the time that
    /// the table keeps.
    Foreign { again: bool },
    /// No answer that the table remembers gave it to anybody.
    Unknown { again: bool },
}

/// One place of a bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    /// Zero is an empty slot.
    id: u64,
    /// The holder, [`EVERYBODY`], or a client with the bit of a [`MARK`].
    who: u32,
    /// The tick at which it was written or given again.
    at: Tick,
}

impl Slot {
    const EMPTY: Self = Self {
        id: 0,
        who: 0,
        at: 0,
    };

    /// Whether the slot still says something at `now`. A tick that is
    /// older than the one of the slot counts as no movement.
    fn live(&self, now: Tick, keep: Tick) -> bool {
        self.id != 0 && now.saturating_sub(self.at) <= keep
    }

    fn mark(&self) -> bool {
        self.who & MARK != 0
    }
}

/// The counters of a [`Table`]. They only rise, except `used`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Slots that are not empty, those that are too old to say anything
    /// included.
    pub used: u64,
    /// Objects that lost their holders while those still said something,
    /// because the bucket was full.
    pub evicted: u64,
    /// Objects that came to be held by everybody.
    pub everybody: u64,
    /// Marks that found no place.
    pub unmarked: u64,
}

struct Shard {
    buckets: Box<[[Slot; WAYS]]>,
    stats: Stats,
}

/// What the clients of one process were given.
pub struct Table {
    shards: Box<[Mutex<Shard>]>,
    /// The buckets of one shard less one: a power of two less one.
    mask: usize,
}

fn mix(id: u64) -> u64 {
    id.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

impl Table {
    /// An empty table of at most `slots` slots, and of [`MIN_SLOTS`] at
    /// the least. Each shard has a power of two of buckets, so a number
    /// between two of them is taken as the lower. Everything that the
    /// table will ever hold is allocated here.
    pub fn new(slots: usize) -> Self {
        let buckets = Self::slots_of(slots) / (SHARDS * WAYS);
        let shard = || {
            Mutex::new(Shard {
                buckets: vec![[Slot::EMPTY; WAYS]; buckets].into_boxed_slice(),
                stats: Stats::default(),
            })
        };
        Self {
            shards: (0..SHARDS).map(|_| shard()).collect(),
            mask: buckets - 1,
        }
    }

    /// The slots of a table that is made for `slots` of them.
    pub fn slots_of(slots: usize) -> usize {
        let wanted = (slots / (SHARDS * WAYS)).max(1);
        // The highest power of two that is not above what was asked for.
        let buckets = 1usize << (usize::BITS - 1 - wanted.leading_zeros());
        SHARDS * WAYS * buckets
    }

    /// The slots of the table.
    pub fn slots(&self) -> usize {
        SHARDS * WAYS * (self.mask + 1)
    }

    /// The counters, summed over the shards. A shard whose lock is
    /// poisoned counts as empty.
    pub fn stats(&self) -> Stats {
        let mut all = Stats::default();
        for shard in self.shards.iter() {
            if let Ok(shard) = shard.lock() {
                all.used += shard.stats.used;
                all.evicted += shard.stats.evicted;
                all.everybody += shard.stats.everybody;
                all.unmarked += shard.stats.unmarked;
            }
        }
        all
    }

    /// Runs `with` on the bucket of `id` under the lock of its shard.
    /// `None` when the lock is poisoned.
    fn bucket<T>(
        &self,
        id: u64,
        with: impl FnOnce(&mut [Slot; WAYS], &mut Stats) -> T,
    ) -> Option<T> {
        let h = mix(id);
        let shard = self.shards.get((h >> 58) as usize)?;
        let mut shard = shard.lock().ok()?;
        let shard = &mut *shard;
        let bucket = shard.buckets.get_mut((h >> 20) as usize & self.mask)?;
        Some(with(bucket, &mut shard.stats))
    }

    /// Notes that an answer gave the object of `pair` to its client. A
    /// slot is kept for `keep` ticks after the last time. `None` when the
    /// lock of the shard is poisoned: nothing was noted.
    pub fn give(&self, pair: Pair, now: Tick, keep: Tick) -> Option<Gave> {
        self.bucket(pair.id, |bucket, stats| {
            give(bucket, stats, pair, now, keep)
        })
    }

    /// What the table says of the client of `pair` asking for its object.
    /// A client that asks for a foreign object for the first time is
    /// marked, so that the next time says `again`. `None` when the lock of
    /// the shard is poisoned.
    pub fn ask(&self, pair: Pair, now: Tick, keep: Tick) -> Option<Asked> {
        self.bucket(pair.id, |bucket, stats| {
            let asked = read(bucket, pair, now, keep);
            if asked == (Asked::Foreign { again: false }) {
                mark(bucket, stats, pair, now, keep);
            }
            asked
        })
    }

    /// Marks that the client of `pair` asked for its object, as
    /// [`Table::ask`] does by itself for a foreign one. For an object that
    /// is unknown, when the caller counts that.
    pub fn mark(&self, pair: Pair, now: Tick, keep: Tick) {
        self.bucket(pair.id, |bucket, stats| {
            if read(bucket, pair, now, keep) == (Asked::Unknown { again: false }) {
                mark(bucket, stats, pair, now, keep);
            }
        });
    }

    /// The clients that hold the object `id`, as [`Pair::who`] has them,
    /// and zero in every place that is left. An object that everybody
    /// holds has none here. Nothing is written.
    pub fn holders(&self, id: u64, now: Tick, keep: Tick) -> [u32; HOLDERS] {
        let read = |bucket: &mut [Slot; WAYS], _: &mut Stats| {
            let mut all = [0; HOLDERS];
            let held = bucket.iter().filter(|slot| held(slot, id, now, keep));
            let named = held.filter(|slot| slot.who != EVERYBODY);
            for (place, slot) in all.iter_mut().zip(named) {
                *place = slot.who;
            }
            all
        };
        self.bucket(id, read).unwrap_or([0; HOLDERS])
    }

    /// Whether the client of `pair` holds its object, and nothing else:
    /// no mark is written.
    pub fn holds(&self, pair: Pair, now: Tick, keep: Tick) -> bool {
        self.bucket(pair.id, |bucket, _| {
            read(bucket, pair, now, keep) == Asked::Own
        })
        .unwrap_or(false)
    }
}

/// The slots of `id` that say who holds it.
fn held(slot: &Slot, id: u64, now: Tick, keep: Tick) -> bool {
    slot.id == id && !slot.mark() && slot.live(now, keep)
}

fn read(bucket: &[Slot; WAYS], pair: Pair, now: Tick, keep: Tick) -> Asked {
    let (mut others, mut again) = (false, false);
    for slot in bucket.iter().filter(|slot| slot.id == pair.id) {
        if !slot.live(now, keep) {
            continue;
        }
        if slot.mark() {
            again |= slot.who == pair.who | MARK;
        } else if slot.who == pair.who || slot.who == EVERYBODY {
            return Asked::Own;
        } else {
            others = true;
        }
    }
    match others {
        true => Asked::Foreign { again },
        false => Asked::Unknown { again },
    }
}

/// Writes `slot` at `at`, and counts a place that was empty before.
fn put(bucket: &mut [Slot; WAYS], stats: &mut Stats, at: usize, slot: Slot) {
    if bucket[at].id == 0 {
        stats.used += 1;
    }
    bucket[at] = slot;
}

fn clear(bucket: &mut [Slot; WAYS], stats: &mut Stats, at: usize) {
    if bucket[at].id != 0 {
        stats.used = stats.used.saturating_sub(1);
    }
    bucket[at] = Slot::EMPTY;
}

/// A place that nothing is lost by taking: an empty slot, or one that is
/// too old to say anything.
fn free(bucket: &[Slot; WAYS], now: Tick, keep: Tick) -> Option<usize> {
    bucket.iter().position(|slot| !slot.live(now, keep))
}

/// The oldest slot that `of` holds for.
fn oldest(bucket: &[Slot; WAYS], of: impl Fn(&Slot) -> bool) -> Option<usize> {
    let slots = bucket.iter().enumerate().filter(|(_, slot)| of(slot));
    slots.min_by_key(|(_, slot)| slot.at).map(|(at, _)| at)
}

fn give(bucket: &mut [Slot; WAYS], stats: &mut Stats, pair: Pair, now: Tick, keep: Tick) -> Gave {
    let (mut others, mut known) = (0, None);
    for slot in bucket.iter_mut() {
        if !held(slot, pair.id, now, keep) {
            continue;
        }
        // The time of every holder starts again: they go together.
        let stale = now.saturating_sub(slot.at) > keep / 4;
        slot.at = now;
        match slot.who {
            EVERYBODY => known = Some(Gave::Everybody),
            who if who == pair.who && stale => known = Some(Gave::Stale),
            who if who == pair.who => known = Some(Gave::Again),
            _ => others += 1,
        }
    }
    if let Some(gave) = known {
        return gave;
    }
    // The client holds it now, so its mark says nothing any more.
    let own_mark = |slot: &Slot| slot.id == pair.id && slot.who == pair.who | MARK;
    if let Some(at) = bucket.iter().position(own_mark) {
        clear(bucket, stats, at);
    }
    if others >= HOLDERS {
        // One slot for everybody, in the place of the first holder, and
        // the places of the others are free again.
        let mut first = true;
        for at in 0..WAYS {
            if !held(&bucket[at], pair.id, now, keep) {
                continue;
            }
            match std::mem::take(&mut first) {
                true => {
                    bucket[at].who = EVERYBODY;
                    bucket[at].at = now;
                }
                false => clear(bucket, stats, at),
            }
        }
        stats.everybody += 1;
        return Gave::Everybody;
    }
    // A free place, then the oldest mark, then the object that was given
    // longest ago: what the application says now is worth more. Such an
    // object loses all of its holders, and is unknown after that.
    let at = free(bucket, now, keep)
        .or_else(|| oldest(bucket, Slot::mark))
        .or_else(|| {
            let at = oldest(bucket, |slot| slot.id != pair.id)?;
            let lost = bucket[at].id;
            for other in 0..WAYS {
                if bucket[other].id == lost && !bucket[other].mark() {
                    clear(bucket, stats, other);
                }
            }
            stats.evicted += 1;
            Some(at)
        });
    let slot = Slot {
        id: pair.id,
        who: pair.who,
        at: now,
    };
    // An object has at most four holders and a bucket at most three
    // marks, so a full bucket has a slot of another object.
    if let Some(at) = at {
        put(bucket, stats, at, slot);
    }
    Gave::New
}

/// Writes the mark of `pair`, in a free place or in the place of the
/// oldest mark. It never takes the place of a holder.
fn mark(bucket: &mut [Slot; WAYS], stats: &mut Stats, pair: Pair, now: Tick, keep: Tick) {
    let marks = |slot: &Slot| slot.mark() && slot.live(now, keep);
    let full = bucket.iter().filter(|slot| marks(slot)).count() >= MARKS;
    let at = match full {
        true => oldest(bucket, marks),
        false => free(bucket, now, keep).or_else(|| oldest(bucket, marks)),
    };
    let Some(at) = at else {
        stats.unmarked += 1;
        return;
    };
    let slot = Slot {
        id: pair.id,
        who: pair.who | MARK,
        at: now,
    };
    put(bucket, stats, at, slot);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;

    const KEEP: Tick = 1_000;

    fn pair(id: u64, who: u32) -> Pair {
        Pair::told(id, who).unwrap()
    }

    /// IDs that all fall into the bucket and the shard of `1`.
    fn same_bucket(table: &Table, count: usize) -> Vec<u64> {
        let place = |id: u64| {
            let h = mix(id);
            (h >> 58, (h >> 20) as usize & table.mask)
        };
        let home = place(1);
        (1u64..)
            .filter(|id| place(*id) == home)
            .take(count)
            .collect()
    }

    #[test]
    fn the_holders_of_an_object_can_be_read() {
        let table = Table::new(MIN_SLOTS);
        assert_eq!(table.holders(42, 0, KEEP), [0; HOLDERS]);
        table.give(pair(42, 7), 0, KEEP);
        table.give(pair(42, 8), 0, KEEP);
        table.ask(pair(42, 9), 0, KEEP);
        let mut holders = table.holders(42, 1, KEEP);
        holders.sort_unstable();
        assert_eq!(holders, [0, 0, pair(42, 7).who, pair(42, 8).who]);
        assert_eq!(table.holders(42, 2 + KEEP, KEEP), [0; HOLDERS]);
        for who in 10..14 {
            table.give(pair(42, who), 1, KEEP);
        }
        assert_eq!(table.holders(42, 1, KEEP), [0; HOLDERS]);
        assert!(table.holds(pair(42, 99), 1, KEEP));
    }

    #[test]
    fn a_give_after_a_quarter_of_the_time_is_stale() {
        let table = Table::new(MIN_SLOTS);
        let a = pair(42, 7);
        assert_eq!(table.give(a, 0, KEEP), Some(Gave::New));
        assert_eq!(table.give(a, KEEP / 4, KEEP), Some(Gave::Again));
        // The time started again with the give before.
        assert_eq!(table.give(a, KEEP / 2, KEEP), Some(Gave::Again));
        assert_eq!(table.give(a, KEEP, KEEP), Some(Gave::Stale));
        assert_eq!(Table::slots_of(0), MIN_SLOTS);
        assert_eq!(Table::slots_of(3 * MIN_SLOTS), 2 * MIN_SLOTS);
        assert_eq!(Table::new(3 * MIN_SLOTS).slots(), 2 * MIN_SLOTS);
    }

    #[test]
    fn a_client_holds_what_it_was_given_and_nothing_else() {
        let table = Table::new(MIN_SLOTS);
        let (a, b) = (pair(42, 7), pair(42, 8));
        assert_eq!(table.ask(a, 0, KEEP), Some(Asked::Unknown { again: false }));
        assert_eq!(table.give(a, 0, KEEP), Some(Gave::New));
        assert_eq!(table.give(a, 5, KEEP), Some(Gave::Again));
        assert_eq!(table.ask(a, 6, KEEP), Some(Asked::Own));
        assert!(table.holds(a, 6, KEEP));
        // The other client was given nothing: the object is foreign to
        // it, and the second time says that it asked before.
        assert!(!table.holds(b, 6, KEEP));
        assert_eq!(table.ask(b, 6, KEEP), Some(Asked::Foreign { again: false }));
        assert_eq!(table.ask(b, 7, KEEP), Some(Asked::Foreign { again: true }));
        // Another object is unknown, and asking for it marks nothing.
        let c = pair(43, 8);
        assert_eq!(table.ask(c, 7, KEEP), Some(Asked::Unknown { again: false }));
        assert_eq!(table.ask(c, 8, KEEP), Some(Asked::Unknown { again: false }));
        table.mark(c, 8, KEEP);
        assert_eq!(table.ask(c, 9, KEEP), Some(Asked::Unknown { again: true }));
        // The mark of one client is not the mark of another.
        assert_eq!(
            table.ask(pair(43, 9), 9, KEEP),
            Some(Asked::Unknown { again: false })
        );
        // Once the application gives it, the mark is gone.
        assert_eq!(table.give(b, 10, KEEP), Some(Gave::New));
        assert_eq!(table.ask(b, 11, KEEP), Some(Asked::Own));
        assert_eq!(table.stats().used, 3);
    }

    #[test]
    fn what_was_given_is_forgotten_after_the_time_that_is_kept() {
        let table = Table::new(MIN_SLOTS);
        let (a, b) = (pair(42, 7), pair(42, 8));
        table.give(a, 100, KEEP);
        assert_eq!(
            table.ask(b, 100 + KEEP, KEEP),
            Some(Asked::Foreign { again: false })
        );
        assert_eq!(table.ask(a, 100 + KEEP, KEEP), Some(Asked::Own));
        // One tick later nobody holds it, and the mark of then is old too.
        let late = 101 + 2 * KEEP;
        assert_eq!(
            table.ask(a, 101 + KEEP, KEEP),
            Some(Asked::Unknown { again: false })
        );
        assert_eq!(
            table.ask(b, late, KEEP),
            Some(Asked::Unknown { again: false })
        );
        // Giving again starts the time again.
        table.give(a, 100, KEEP);
        table.give(a, 600, KEEP);
        assert_eq!(table.ask(a, 600 + KEEP, KEEP), Some(Asked::Own));
        // A clock that goes back is no movement.
        assert_eq!(table.ask(a, 0, KEEP), Some(Asked::Own));
    }

    #[test]
    fn an_object_of_many_is_held_by_everybody() {
        let table = Table::new(MIN_SLOTS);
        for who in 1..=HOLDERS as u32 {
            assert_eq!(table.give(pair(42, who), 0, KEEP), Some(Gave::New));
        }
        assert_eq!(table.stats().used, HOLDERS as u64);
        let stranger = pair(42, 99);
        assert_eq!(
            table.ask(stranger, 1, KEEP),
            Some(Asked::Foreign { again: false })
        );
        // One more holder, and the object is of everybody: one slot.
        assert_eq!(table.give(pair(42, 50), 2, KEEP), Some(Gave::Everybody));
        assert_eq!(table.stats().everybody, 1);
        assert_eq!(table.ask(stranger, 3, KEEP), Some(Asked::Own));
        assert_eq!(table.give(stranger, 3, KEEP), Some(Gave::Everybody));
        // The slot of everybody, and the mark of the stranger, which is
        // old news and goes with its time.
        assert_eq!(table.stats().used, 2);
    }

    #[test]
    fn a_full_bucket_never_makes_an_object_foreign_to_its_holder() {
        let table = Table::new(MIN_SLOTS);
        let ids = same_bucket(&table, WAYS + 3);
        // Each object has one holder of its own.
        for (at, id) in ids.iter().enumerate() {
            table.give(pair(*id, 100 + at as u32), at as Tick, KEEP);
        }
        assert_eq!(table.stats().evicted, 3);
        for (at, id) in ids.iter().enumerate() {
            let asked = table.ask(pair(*id, 100 + at as u32), 50, KEEP).unwrap();
            // The three oldest lost their place: unknown, and never foreign.
            let expected = match at < 3 {
                true => Asked::Unknown { again: false },
                false => Asked::Own,
            };
            assert_eq!(asked, expected, "{at}");
        }
    }

    #[test]
    fn marks_never_take_the_place_of_a_holder() {
        let table = Table::new(MIN_SLOTS);
        let ids = same_bucket(&table, WAYS);
        // Five holders of five objects, and many clients that ask for each.
        for id in &ids[..5] {
            table.give(pair(*id, 7), 0, KEEP);
        }
        for who in 1_000..1_200u32 {
            for id in &ids[..5] {
                let asked = table.ask(pair(*id, who), 1, KEEP);
                assert_eq!(asked, Some(Asked::Foreign { again: false }));
            }
        }
        for id in &ids[..5] {
            assert_eq!(table.ask(pair(*id, 7), 2, KEEP), Some(Asked::Own));
        }
        // Three places were left, and the marks took those and no more.
        let stats = table.stats();
        assert_eq!((stats.used, stats.evicted), (WAYS as u64, 0));
        // A bucket of holders alone has no place for a mark.
        let full = Table::new(MIN_SLOTS);
        for id in &ids {
            full.give(pair(*id, 7), 0, KEEP);
        }
        assert_eq!(
            full.ask(pair(ids[0], 9), 1, KEEP),
            Some(Asked::Foreign { again: false })
        );
        assert_eq!(
            full.ask(pair(ids[0], 9), 2, KEEP),
            Some(Asked::Foreign { again: false })
        );
        assert_eq!(full.stats().unmarked, 2);
        // What the application gives takes the place of a mark first.
        table.give(pair(ids[5], 7), 3, KEEP);
        assert_eq!(table.stats().evicted, 0);
        assert_eq!(table.ask(pair(ids[5], 7), 3, KEEP), Some(Asked::Own));
    }

    #[test]
    fn the_holders_of_an_object_stay_and_go_together() {
        let table = Table::new(MIN_SLOTS);
        let ids = same_bucket(&table, WAYS);
        let (a, b) = (pair(ids[0], 7), pair(ids[0], 8));
        table.give(a, 0, KEEP);
        // The second holder comes late, and the time of the first starts
        // again with it.
        table.give(b, 900, KEEP);
        assert_eq!(table.ask(a, 1_900, KEEP), Some(Asked::Own));
        assert_eq!(
            table.ask(b, 1_901, KEEP),
            Some(Asked::Unknown { again: false })
        );
        assert_eq!(
            table.ask(a, 1_901, KEEP),
            Some(Asked::Unknown { again: false })
        );
        // A bucket that fills takes both places of the object at once:
        // neither holder finds it foreign.
        let table = Table::new(MIN_SLOTS);
        table.give(a, 0, KEEP);
        table.give(b, 0, KEEP);
        for (at, id) in ids[1..].iter().enumerate() {
            table.give(pair(*id, 7), 1 + at as Tick, KEEP);
        }
        assert_eq!(table.stats().evicted, 1);
        assert_eq!(
            table.ask(a, 10, KEEP),
            Some(Asked::Unknown { again: false })
        );
        assert_eq!(
            table.ask(b, 10, KEEP),
            Some(Asked::Unknown { again: false })
        );
        // And a new holder of an object never pushes out another holder of
        // the same object, however old the others in the bucket are not.
        let table = Table::new(MIN_SLOTS);
        for id in &ids[..5] {
            table.give(pair(*id, 7), 5, KEEP);
        }
        for who in 1..=3 {
            table.give(pair(ids[5], who), 5, KEEP);
        }
        table.give(pair(ids[5], 4), 5, KEEP);
        for who in 1..=4 {
            assert_eq!(
                table.ask(pair(ids[5], who), 5, KEEP),
                Some(Asked::Own),
                "{who}"
            );
        }
    }

    #[test]
    fn a_pair_is_made_of_two_halves_and_is_never_zero() {
        let zero = Hashed::from_bytes([0; 16]);
        let made = Pair::new(&zero, &zero);
        assert_eq!((made.id, made.who), (1, 1));
        let ones = Hashed::from_bytes([0xff; 16]);
        let made = Pair::new(&ones, &ones);
        assert_eq!((made.id, made.who), (u64::MAX, u32::MAX >> 1));
        assert_eq!(Pair::told(made.id, made.who), Some(made));
        assert_eq!(Pair::told(0, 5), None);
        assert_eq!(Pair::told(5, 0), None);
        assert_eq!(Pair::told(5, MARK | 5), None);
    }

    #[test]
    fn the_table_has_the_slots_that_it_was_asked_for_or_fewer() {
        assert_eq!(Table::new(0).slots(), MIN_SLOTS);
        assert_eq!(Table::new(MIN_SLOTS * 2 - 1).slots(), MIN_SLOTS);
        assert_eq!(Table::new(MIN_SLOTS * 2).slots(), MIN_SLOTS * 2);
        assert_eq!(Table::new(MIN_SLOTS * 5).slots(), MIN_SLOTS * 4);
    }

    /// Against a model of what the answers said: the table says of a client
    /// and an object exactly what the model says, for as long as it
    /// remembers the object. What it forgot it forgot whole, with every
    /// holder, and the model is told so.
    #[test]
    fn the_table_never_says_what_the_application_did_not() {
        use std::collections::{BTreeSet, HashMap};

        /// Who the answers gave an object to. `None` is everybody.
        type Holders = Option<BTreeSet<u32>>;
        // A client that no answer gives anything.
        const NOBODY: u32 = 1_000;
        let mut rng = TestRng(41);
        let table = Table::new(MIN_SLOTS * 4);
        let keep = Tick::MAX / 4;
        let place = |id: u64| {
            let h = mix(id);
            (h >> 58, (h >> 20) as usize & table.mask)
        };
        let mut given: HashMap<u64, Holders> = HashMap::new();
        let (mut own, mut foreign, mut forgotten) = (0u32, 0u32, 0u32);
        for now in 0..40_000u32 {
            let made = pair(1 + rng.below(3_000), 1 + rng.below(40) as u32);
            if rng.below(3) == 0 {
                let before = table.stats().evicted;
                table.give(made, now, keep);
                match given
                    .entry(made.id)
                    .or_insert_with(|| Some(BTreeSet::new()))
                {
                    Some(holders) if holders.len() == HOLDERS && !holders.contains(&made.who) => {
                        given.insert(made.id, None);
                    }
                    Some(holders) => {
                        holders.insert(made.who);
                    }
                    None => {}
                }
                if table.stats().evicted != before {
                    // An object of this bucket made room. It has no holder
                    // any more, and is not held by everybody.
                    let home = place(made.id);
                    let gone = |id: &u64| {
                        *id != made.id
                            && place(*id) == home
                            && table.holders(*id, now, keep) == [0; HOLDERS]
                            && !table.holds(pair(*id, NOBODY), now, keep)
                    };
                    let lost: Vec<u64> = given.keys().copied().filter(gone).collect();
                    assert_eq!(lost.len(), 1, "one object makes room");
                    given.remove(&lost[0]);
                    forgotten += 1;
                }
                continue;
            }
            let asked = table.ask(made, now, keep).unwrap();
            match given.get(&made.id) {
                None => assert!(matches!(asked, Asked::Unknown { .. }), "{asked:?}"),
                Some(None) => assert_eq!(asked, Asked::Own),
                Some(Some(holders)) if holders.contains(&made.who) => {
                    assert_eq!(asked, Asked::Own, "its own became foreign");
                    own += 1;
                }
                Some(Some(_)) => {
                    assert!(matches!(asked, Asked::Foreign { .. }), "{asked:?}");
                    foreign += 1;
                }
            }
        }
        // Every case came up.
        assert!(own > 100 && foreign > 100 && forgotten > 100);
        let stats = table.stats();
        assert!(stats.used <= table.slots() as u64);
        assert!(stats.evicted > 0 && stats.everybody > 0);
    }
}
