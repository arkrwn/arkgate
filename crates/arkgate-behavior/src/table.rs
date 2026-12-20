//! The bounded table of entity cells.
//!
//! A [`Shard`] holds a fixed number of cells and three lists, as section 3 of
//! the ADR describes them:
//!
//! - **probation**, at most a quarter of the shard: every new key enters it.
//!   A key that is new while it is full pushes out its least recent cell.
//! - **protected**: a cell moves there at its observation number
//!   [`PROMOTE`]. Protected and pinned cells together have the other three
//!   quarters. One more pushes out the least recent protected cell.
//! - **pinned**, at most a quarter of the shard: a cell whose
//!   [`Cell::pin_until`] is set. No new key can push it out. It goes back to
//!   the protected list at that tick. When the list is full, the cell with
//!   the nearest end, the new one included, is not pinned, and
//!   [`Stats::pin_full`] counts it.
//!
//! **Memory.** [`Shard::new`] allocates the cells, the index and the pinned
//! list once. Nothing allocates after that, whatever the keys are.
//!
//! **Cost.** A cell is found through a chained index over bytes 8 to 16 of
//! the key, with at most one cell per bucket on average. The two lists are
//! linked by slot number, so the least recent cell is known in O(1). The
//! pinned list is a binary heap by end, O(log n) for a change. An
//! observation therefore costs O(1) expected, plus O(log n) when a pin
//! changes, and no call walks a shard. A key is trusted to be a keyed hash:
//! keys that a caller builds to share one bucket make a lookup linear in
//! that bucket, and nothing worse.
//!
//! **Time.** A shard keeps the largest tick that it has seen and takes a
//! smaller one as no movement. That also holds when the `u32` of ticks wraps
//! after 13 years of one process: the clock of the shard then stands still,
//! nothing expires any more, and nothing panics. A cell that was not touched
//! for `idle` ticks is gone for every lookup at that exact tick. Its slot is
//! freed lazily: each call frees at most [`SWEEP`] idle cells from the end of
//! each list and ends at most [`SWEEP`] pins, so a jump of any size costs
//! the next calls a constant each.
//!
//! No operation needs two shards, so each can sit behind its own lock.

use std::num::NonZeroU32;

use crate::{Cell, Hashed, Tick};

#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub mod model;
#[cfg(test)]
mod tests;

/// The number of shards of a [`Table`].
pub const SHARDS: usize = 64;
/// The smallest cap of a [`Table`], in cells.
pub const MIN_CELLS: u32 = 1_024;
/// The cap of a [`Table`] when the process file names none.
pub const DEFAULT_CELLS: u32 = 65_536;
/// The largest cap of a [`Table`].
pub const MAX_CELLS: u32 = 1_048_576;
/// The fewest cells of a [`Shard`].
pub const MIN_SHARD: usize = 4;
/// The most cells of a [`Shard`].
pub const MAX_SHARD: usize = MAX_CELLS as usize / SHARDS;
/// The observation at which a cell leaves the probation list.
pub const PROMOTE: u8 = 8;
/// The most idle cells per list, and the most pins, that one call clears.
pub const SWEEP: usize = 2;

/// No slot. It is past the end of every shard, so `get` on it gives `None`.
const NIL: usize = u16::MAX as usize;
const PROBATION: u8 = 0;
const PROTECTED: u8 = 1;
const PINNED: u8 = 2;
const FREE: u8 = 3;

const _: () = assert!(MAX_SHARD < NIL && MIN_CELLS as usize / SHARDS >= MIN_SHARD);
/// The ADR budgets a cell with its entry at 640 bytes.
const _: () = assert!(size_of::<Slot>() <= 640);

/// The bytes of one cell with its place in a shard.
pub const SLOT_BYTES: usize = size_of::<Slot>();

/// A cell and its place in the shard. Slot numbers fit a `u16`.
#[derive(Clone)]
struct Slot {
    cell: Cell,
    /// The end of the pin, while the slot is pinned.
    until: Tick,
    /// The neighbours in a list. `next` also links the free slots.
    prev: u16,
    next: u16,
    /// The next slot in the same bucket of the index.
    chain: u16,
    /// The place in the heap, while the slot is pinned.
    at: u16,
    list: u8,
    /// The observations, up to [`PROMOTE`].
    seen: u8,
}

/// A list from the most to the least recent slot.
#[derive(Clone, Copy)]
struct Lru {
    head: u16,
    tail: u16,
    len: u16,
}

/// What a shard holds and what it has dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The cells on the probation list.
    pub probation: usize,
    /// The cells on the protected list.
    pub protected: usize,
    /// The pinned cells.
    pub pinned: usize,
    /// The cells that a newer one pushed out.
    pub evicted: u64,
    /// The cells that were dropped as idle.
    pub expired: u64,
    /// The times a cell was not pinned because the pinned list was full.
    pub pin_full: u64,
    /// The observations that got no cell because no slot was free. The
    /// lists are bounded so that this stays zero. Anything else is a fault
    /// in the table.
    pub refused: u64,
}

impl Stats {
    /// All cells of the shard.
    pub const fn cells(&self) -> usize {
        self.probation + self.protected + self.pinned
    }
}

/// One part of the table: a fixed number of cells behind one lock.
pub struct Shard {
    slots: Vec<Slot>,
    /// The first slot of each bucket. The length is a power of two.
    buckets: Vec<u16>,
    /// The pinned slots as a binary heap, the nearest end first.
    pins: Vec<u16>,
    lru: [Lru; 2],
    free: usize,
    now: Tick,
    idle: NonZeroU32,
    evicted: u64,
    expired: u64,
    pin_full: u64,
    refused: u64,
}

impl Shard {
    /// A shard of `capacity` cells, within [`MIN_SHARD`] and [`MAX_SHARD`],
    /// that drops a cell after `idle` ticks without an observation. This is
    /// the only place that allocates.
    pub fn new(capacity: usize, idle: NonZeroU32) -> Self {
        let capacity = capacity.clamp(MIN_SHARD, MAX_SHARD);
        let empty = Slot {
            cell: Cell::new(Hashed::from_bytes([0; 16]), 0),
            until: 0,
            prev: NIL as u16,
            next: NIL as u16,
            chain: NIL as u16,
            at: 0,
            list: FREE,
            seen: 0,
        };
        let mut slots = vec![empty; capacity];
        for (i, slot) in slots.iter_mut().enumerate().take(capacity - 1) {
            slot.next = (i + 1) as u16;
        }
        let empty = Lru {
            head: NIL as u16,
            tail: NIL as u16,
            len: 0,
        };
        Self {
            slots,
            buckets: vec![NIL as u16; capacity.next_power_of_two()],
            pins: Vec::with_capacity(capacity / 4),
            lru: [empty; 2],
            free: 0,
            now: 0,
            idle,
            evicted: 0,
            expired: 0,
            pin_full: 0,
            refused: 0,
        }
    }

    /// The number of cells that the shard can hold.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// The size of the probation list and of the pinned list.
    fn quarter(&self) -> usize {
        self.slots.len() / 4
    }

    /// Sets the idle time, for a policy with other windows.
    pub fn set_idle(&mut self, idle: NonZeroU32) {
        self.idle = idle;
    }

    /// The counts of the shard.
    pub fn stats(&self) -> Stats {
        Stats {
            probation: usize::from(self.lru[PROBATION as usize].len),
            protected: usize::from(self.lru[PROTECTED as usize].len),
            pinned: self.pins.len(),
            evicted: self.evicted,
            expired: self.expired,
            pin_full: self.pin_full,
            refused: self.refused,
        }
    }

    /// The cell of `key` at `now`, if there is one. It changes nothing: a
    /// read is no observation.
    pub fn get(&self, key: &Hashed, now: Tick) -> Option<&Cell> {
        let slot = self.slots.get(self.find(key)?)?;
        self.alive(slot, self.now.max(now)).then_some(&slot.cell)
    }

    /// Counts one observation of `key` at `now` and lets `f` change its
    /// cell, which is new when the key was not there. It never fails: when
    /// there is no room, another cell leaves by the rules of the lists. If
    /// a fault in the lists leaves no slot even then, `f` runs on a cell
    /// that is not kept, and [`Stats::refused`] counts it.
    pub fn observe<R>(&mut self, key: Hashed, now: Tick, f: impl FnOnce(&mut Cell) -> R) -> R {
        let now = self.advance(now);
        let mut found = self.find(&key);
        if let Some(i) = found
            && !self.alive(&self.slots[i], now)
        {
            self.remove(i);
            self.expired += 1;
            found = None;
        }
        let i = match found {
            Some(i) => {
                self.touch(i);
                i
            }
            None => match self.insert(key, now) {
                Some(i) => i,
                None => {
                    self.refused = self.refused.saturating_add(1);
                    return f(&mut Cell::new(key, now));
                }
            },
        };
        let cell = &mut self.slots[i].cell;
        cell.touch(now);
        let out = f(cell);
        self.repin(i, now);
        out
    }

    /// Moves the clock and clears a constant number of ended pins and idle
    /// cells. Each list has its least recent cell at the end.
    fn advance(&mut self, now: Tick) -> Tick {
        self.now = self.now.max(now);
        for _ in 0..SWEEP {
            if let Some(&top) = self.pins.first()
                && self.slots[usize::from(top)].until <= self.now
            {
                self.unpin(usize::from(top));
            }
            for list in [PROBATION, PROTECTED] {
                let tail = usize::from(self.lru[list as usize].tail);
                if let Some(slot) = self.slots.get(tail)
                    && !self.alive(slot, self.now)
                {
                    self.remove(tail);
                    self.expired += 1;
                }
            }
        }
        self.now
    }

    /// A pinned cell lives until its end, any other until it is idle.
    fn alive(&self, slot: &Slot, now: Tick) -> bool {
        (slot.list == PINNED && slot.until > now)
            || now.saturating_sub(slot.cell.touched()) < self.idle.get()
    }

    /// The bucket of a key. The mask keeps it inside the index.
    fn bucket(&self, key: &Hashed) -> usize {
        let b = key.as_bytes();
        let word = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        word as usize & (self.buckets.len() - 1)
    }

    fn find(&self, key: &Hashed) -> Option<usize> {
        let mut i = usize::from(self.buckets[self.bucket(key)]);
        while let Some(slot) = self.slots.get(i) {
            if slot.cell.key() == key {
                return Some(i);
            }
            i = usize::from(slot.chain);
        }
        None
    }

    /// Counts an observation of a cell that is there and makes it the most
    /// recent of its list, or of the protected list at [`PROMOTE`].
    fn touch(&mut self, i: usize) {
        let slot = &mut self.slots[i];
        if slot.list == PINNED {
            return;
        }
        slot.seen = slot.seen.saturating_add(1);
        let list = if slot.seen >= PROMOTE {
            PROTECTED
        } else {
            slot.list
        };
        self.unlink(i);
        self.link(list, i);
        self.trim();
    }

    /// Takes a free slot for a new key and puts it on the probation list.
    /// `None` when no slot is free and none could be freed.
    fn insert(&mut self, key: Hashed, now: Tick) -> Option<usize> {
        if usize::from(self.lru[PROBATION as usize].len) >= self.quarter() {
            self.evict(PROBATION);
        }
        // The lists are bounded so that a slot is free here. The rest only
        // keeps a mistake in them from becoming a panic.
        if self.free == NIL {
            self.evict(PROTECTED);
        }
        let i = self.free;
        let bucket = self.bucket(&key);
        let slot = self.slots.get_mut(i)?;
        self.free = usize::from(slot.next);
        slot.cell = Cell::new(key, now);
        slot.seen = 1;
        slot.chain = self.buckets[bucket];
        self.buckets[bucket] = i as u16;
        self.link(PROBATION, i);
        Some(i)
    }

    /// Brings the pinned list in line with the cell after a change.
    fn repin(&mut self, i: usize, now: Tick) {
        let want = self.slots[i].cell.pin_until(now);
        let pinned = self.slots[i].list == PINNED;
        match (pinned, want) {
            (true, Some(until)) => {
                self.slots[i].until = until;
                self.sift(usize::from(self.slots[i].at));
            }
            (true, None) => self.unpin(i),
            (false, Some(until)) => {
                if self.pins.len() >= self.quarter() {
                    self.pin_full += 1;
                    let Some(&top) = self.pins.first() else {
                        return;
                    };
                    let top = usize::from(top);
                    let nearest = &self.slots[top];
                    let key = self.slots[i].cell.key().as_bytes();
                    if (until, key) <= (nearest.until, nearest.cell.key().as_bytes()) {
                        return;
                    }
                    self.unpin(top);
                }
                self.unlink(i);
                let slot = &mut self.slots[i];
                (slot.list, slot.until, slot.at) = (PINNED, until, self.pins.len() as u16);
                self.pins.push(i as u16);
                self.sift(self.pins.len() - 1);
                self.trim();
            }
            (false, None) => {}
        }
    }

    /// Takes a cell off the pinned list: onto the protected list as its most
    /// recent cell, or out of the shard when it is idle.
    fn unpin(&mut self, i: usize) {
        self.unlink(i);
        self.slots[i].list = FREE;
        if self.alive(&self.slots[i], self.now) {
            self.link(PROTECTED, i);
        } else {
            self.unchain(i);
            self.expired += 1;
        }
    }

    /// Keeps the protected and pinned cells within three quarters.
    fn trim(&mut self) {
        let held = usize::from(self.lru[PROTECTED as usize].len) + self.pins.len();
        if held > self.slots.len() - self.quarter() {
            self.evict(PROTECTED);
        }
    }

    /// Drops the least recent cell of a list.
    fn evict(&mut self, list: u8) {
        let tail = usize::from(self.lru[list as usize].tail);
        if tail != NIL {
            self.remove(tail);
            self.evicted += 1;
        }
    }

    /// Takes a cell out of its list and out of the shard.
    fn remove(&mut self, i: usize) {
        self.unlink(i);
        self.unchain(i);
    }

    /// Takes a slot out of the index and frees it.
    fn unchain(&mut self, i: usize) {
        let bucket = self.bucket(self.slots[i].cell.key());
        let chain = self.slots[i].chain;
        let mut at = usize::from(self.buckets[bucket]);
        if at == i {
            self.buckets[bucket] = chain;
        }
        while let Some(slot) = self.slots.get_mut(at) {
            at = usize::from(slot.chain);
            if at == i {
                slot.chain = chain;
                break;
            }
        }
        let slot = &mut self.slots[i];
        (slot.list, slot.next) = (FREE, self.free as u16);
        self.free = i;
    }

    /// Puts a slot at the front of a list.
    fn link(&mut self, list: u8, i: usize) {
        let lru = &mut self.lru[list as usize];
        let head = usize::from(lru.head);
        lru.head = i as u16;
        lru.len += 1;
        if head == NIL {
            lru.tail = i as u16;
        }
        if let Some(old) = self.slots.get_mut(head) {
            old.prev = i as u16;
        }
        let slot = &mut self.slots[i];
        (slot.list, slot.prev, slot.next) = (list, NIL as u16, head as u16);
    }

    /// Takes a slot out of its list or out of the heap.
    fn unlink(&mut self, i: usize) {
        let (list, prev, next) = (self.slots[i].list, self.slots[i].prev, self.slots[i].next);
        if list == PINNED {
            let (at, last) = (usize::from(self.slots[i].at), self.pins.len() - 1);
            self.swap(at, last);
            self.pins.pop();
            if at < last {
                self.sift(at);
            }
            return;
        }
        let lru = &mut self.lru[list as usize];
        lru.len -= 1;
        if usize::from(prev) == NIL {
            lru.head = next;
        }
        if usize::from(next) == NIL {
            lru.tail = prev;
        }
        if let Some(before) = self.slots.get_mut(usize::from(prev)) {
            before.next = next;
        }
        if let Some(after) = self.slots.get_mut(usize::from(next)) {
            after.prev = prev;
        }
    }

    /// Whether the pin at heap place `a` ends before the one at `b`. The key
    /// breaks a tie, so the order is total.
    fn before(&self, a: usize, b: usize) -> bool {
        let (a, b) = (
            &self.slots[usize::from(self.pins[a])],
            &self.slots[usize::from(self.pins[b])],
        );
        (a.until, a.cell.key().as_bytes()) < (b.until, b.cell.key().as_bytes())
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.pins.swap(a, b);
        for at in [a, b] {
            self.slots[usize::from(self.pins[at])].at = at as u16;
        }
    }

    /// Restores the heap around place `at`, upwards and then downwards.
    fn sift(&mut self, mut at: usize) {
        while at > 0 && self.before(at, (at - 1) / 2) {
            self.swap(at, (at - 1) / 2);
            at = (at - 1) / 2;
        }
        loop {
            let mut least = at;
            for child in [2 * at + 1, 2 * at + 2] {
                if child < self.pins.len() && self.before(child, least) {
                    least = child;
                }
            }
            if least == at {
                return;
            }
            self.swap(at, least);
            at = least;
        }
    }
}

/// The table for `ip`, `prefix`, `subject` and `cert`: [`SHARDS`] shards.
///
/// It has no lock. The caller takes it apart with [`Table::into_shards`] and
/// puts each shard behind its own, and finds the shard of a key with
/// [`Table::shard_of`].
pub struct Table {
    shards: Vec<Shard>,
}

impl Table {
    /// A table of at most `cells` cells, within [`MIN_CELLS`] and
    /// [`MAX_CELLS`]. A number that [`SHARDS`] does not divide is rounded
    /// down, so the table never holds more than was asked for.
    pub fn new(cells: u32, idle: NonZeroU32) -> Self {
        let each = cells.clamp(MIN_CELLS, MAX_CELLS) as usize / SHARDS;
        Self {
            shards: (0..SHARDS).map(|_| Shard::new(each, idle)).collect(),
        }
    }

    /// The shard of a key: its first byte. The bucket inside the shard
    /// comes from other bytes of the key, see [`Shard`].
    pub fn shard_of(key: &Hashed) -> usize {
        usize::from(key.as_bytes()[0]) % SHARDS
    }

    /// The shard that holds `key`.
    pub fn shard(&mut self, key: &Hashed) -> &mut Shard {
        &mut self.shards[Self::shard_of(key)]
    }

    /// The number of cells that the table can hold.
    pub fn capacity(&self) -> usize {
        self.shards.iter().map(Shard::capacity).sum()
    }

    /// The bytes that a table of `cells` cells allocates, all of them in
    /// [`Table::new`]: per cell the slot, the index entry and a quarter of
    /// an entry of the pinned list.
    pub const fn bytes(cells: u32) -> usize {
        let cells = if cells < MIN_CELLS {
            MIN_CELLS
        } else if cells > MAX_CELLS {
            MAX_CELLS
        } else {
            cells
        };
        let each = cells as usize / SHARDS;
        let index = each.next_power_of_two() * size_of::<u16>();
        SHARDS * (each * SLOT_BYTES + index + each / 4 * size_of::<u16>() + size_of::<Shard>())
    }

    /// The shards, in the order of [`Table::shard_of`].
    pub fn into_shards(self) -> Vec<Shard> {
        self.shards
    }
}

#[cfg(any(test, fuzzing))]
impl Shard {
    /// Breaks the shard as no sequence of calls can: the free list is
    /// lost, so a new key finds no slot.
    #[doc(hidden)]
    pub fn lose_free_list(&mut self) {
        self.free = NIL;
    }

    /// The capacities of the three allocations.
    #[doc(hidden)]
    pub fn allocated(&self) -> [usize; 3] {
        [
            self.slots.capacity(),
            self.buckets.capacity(),
            self.pins.capacity(),
        ]
    }

    /// Panics when the lists, the heap, the index or a bound is broken.
    #[doc(hidden)]
    pub fn check(&self) {
        let (cap, quarter) = (self.slots.len(), self.quarter());
        let stats = self.stats();
        assert!(stats.probation <= quarter && stats.pinned <= quarter);
        assert!(stats.protected + stats.pinned <= cap - quarter);
        for list in [PROBATION, PROTECTED] {
            let lru = self.lru[list as usize];
            let (mut i, mut prev, mut len) = (usize::from(lru.head), NIL, 0);
            while let Some(slot) = self.slots.get(i) {
                assert!(slot.list == list && usize::from(slot.prev) == prev);
                len += 1;
                assert!(len <= cap, "a list has a cycle");
                (prev, i) = (i, usize::from(slot.next));
            }
            assert!(i == NIL && usize::from(lru.tail) == prev && usize::from(lru.len) == len);
        }
        for (at, &i) in self.pins.iter().enumerate() {
            let slot = &self.slots[usize::from(i)];
            assert!(slot.list == PINNED && usize::from(slot.at) == at);
            assert!(at == 0 || !self.before(at, (at - 1) / 2));
        }
        let (mut i, mut free) = (self.free, 0);
        while let Some(slot) = self.slots.get(i) {
            assert!(slot.list == FREE);
            free += 1;
            assert!(free <= cap, "the free list has a cycle");
            i = usize::from(slot.next);
        }
        assert_eq!(free + stats.cells(), cap);
        let mut chained = 0;
        for &first in &self.buckets {
            let mut i = usize::from(first);
            while let Some(slot) = self.slots.get(i) {
                assert!(slot.list != FREE && self.find(slot.cell.key()) == Some(i));
                chained += 1;
                assert!(chained <= cap, "a chain has a cycle");
                i = usize::from(slot.chain);
            }
        }
        assert_eq!(chained, stats.cells());
    }
}
