//! The reference model of a [`Shard`](super::Shard): the same rules over a
//! `HashMap` and plain vectors, with a scan wherever the shard has a list or
//! a heap. The tests and the fuzz target compare the two after every step.

use std::collections::HashMap;
use std::num::NonZeroU32;

use super::{PROMOTE, SWEEP, Stats};
use crate::{Cell, Hashed, Tick};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Probation,
    Protected,
    Pinned(Tick),
}

struct Entry {
    cell: Cell,
    place: Place,
    seen: u8,
}

/// The model. Its lists hold keys, the most recent first.
pub struct Model {
    capacity: usize,
    idle: u32,
    now: Tick,
    cells: HashMap<Hashed, Entry>,
    probation: Vec<Hashed>,
    protected: Vec<Hashed>,
    /// The same counts as the shard gives.
    pub stats: Stats,
}

impl Model {
    /// A model of a shard that was built with the same two values.
    pub fn new(capacity: usize, idle: NonZeroU32) -> Self {
        Self {
            capacity: capacity.clamp(super::MIN_SHARD, super::MAX_SHARD),
            idle: idle.get(),
            now: 0,
            cells: HashMap::new(),
            probation: Vec::new(),
            protected: Vec::new(),
            stats: Stats::default(),
        }
    }

    /// As [`Shard::set_idle`](super::Shard::set_idle).
    pub fn set_idle(&mut self, idle: NonZeroU32) {
        self.idle = idle.get();
    }

    fn alive(&self, entry: &Entry, now: Tick) -> bool {
        matches!(entry.place, Place::Pinned(until) if until > now)
            || now.saturating_sub(entry.cell.touched()) < self.idle
    }

    /// As [`Shard::get`](super::Shard::get).
    pub fn get(&self, key: &Hashed, now: Tick) -> Option<&Cell> {
        let entry = self.cells.get(key)?;
        self.alive(entry, self.now.max(now)).then_some(&entry.cell)
    }

    /// The pinned key with the nearest end, ties by key.
    fn nearest(&self) -> Option<(Tick, Hashed)> {
        let pins = self
            .cells
            .iter()
            .filter_map(|(key, entry)| match entry.place {
                Place::Pinned(until) => Some((until, *key)),
                _ => None,
            });
        pins.min_by_key(|(until, key)| (*until, *key.as_bytes()))
    }

    /// Takes a key out of the list that it is on, if any.
    fn unlist(&mut self, key: &Hashed) {
        self.probation.retain(|other| other != key);
        self.protected.retain(|other| other != key);
    }

    fn drop_cell(&mut self, key: &Hashed) {
        self.unlist(key);
        self.cells.remove(key);
    }

    fn unpin(&mut self, key: Hashed) {
        let entry = self.cells.get_mut(&key).expect("the key is pinned");
        entry.place = Place::Protected;
        if now_idle(entry, self.now, self.idle) {
            self.cells.remove(&key);
            self.stats.expired += 1;
        } else {
            self.protected.insert(0, key);
        }
    }

    fn trim(&mut self) {
        let pinned = self.cells.len() - self.probation.len() - self.protected.len();
        if self.protected.len() + pinned > self.capacity - self.capacity / 4
            && let Some(last) = self.protected.pop()
        {
            self.cells.remove(&last);
            self.stats.evicted += 1;
        }
    }

    /// As [`Shard::observe`](super::Shard::observe).
    pub fn observe<R>(&mut self, key: Hashed, now: Tick, f: impl FnOnce(&mut Cell) -> R) -> R {
        self.now = self.now.max(now);
        let now = self.now;
        for _ in 0..SWEEP {
            if let Some((until, nearest)) = self.nearest()
                && until <= now
            {
                self.unpin(nearest);
            }
            for protected in [false, true] {
                let list = if protected {
                    &self.protected
                } else {
                    &self.probation
                };
                if let Some(last) = list.last().copied()
                    && !self.alive(&self.cells[&last], now)
                {
                    self.drop_cell(&last);
                    self.stats.expired += 1;
                }
            }
        }
        if let Some(entry) = self.cells.get(&key)
            && !self.alive(entry, now)
        {
            self.drop_cell(&key);
            self.stats.expired += 1;
        }
        match self.cells.get_mut(&key) {
            Some(entry) if matches!(entry.place, Place::Pinned(_)) => {}
            Some(entry) => {
                entry.seen = entry.seen.saturating_add(1);
                if entry.seen >= PROMOTE {
                    entry.place = Place::Protected;
                }
                let protected = entry.place == Place::Protected;
                self.unlist(&key);
                if protected {
                    self.protected.insert(0, key);
                } else {
                    self.probation.insert(0, key);
                }
                self.trim();
            }
            None => {
                if self.probation.len() >= self.capacity / 4
                    && let Some(last) = self.probation.pop()
                {
                    self.cells.remove(&last);
                    self.stats.evicted += 1;
                }
                let entry = Entry {
                    cell: Cell::new(key, now),
                    place: Place::Probation,
                    seen: 1,
                };
                self.cells.insert(key, entry);
                self.probation.insert(0, key);
            }
        }
        let entry = self.cells.get_mut(&key).expect("the key was just put in");
        entry.cell.touch(now);
        let out = f(&mut entry.cell);
        let (want, place) = (entry.cell.pin_until(now), entry.place);
        match (place, want) {
            (Place::Pinned(_), Some(until)) => entry.place = Place::Pinned(until),
            (Place::Pinned(_), None) => self.unpin(key),
            (_, Some(until)) => self.pin(key, until),
            (_, None) => {}
        }
        self.stats.probation = self.probation.len();
        self.stats.protected = self.protected.len();
        self.stats.pinned = self.cells.len() - self.probation.len() - self.protected.len();
        out
    }

    fn pin(&mut self, key: Hashed, until: Tick) {
        let pinned = self.cells.len() - self.probation.len() - self.protected.len();
        if pinned >= self.capacity / 4 {
            self.stats.pin_full += 1;
            let Some((end, nearest)) = self.nearest() else {
                return;
            };
            if (until, key.as_bytes()) <= (end, nearest.as_bytes()) {
                return;
            }
            self.unpin(nearest);
        }
        self.unlist(&key);
        self.cells.get_mut(&key).expect("the key is there").place = Place::Pinned(until);
        self.trim();
    }
}

fn now_idle(entry: &Entry, now: Tick, idle: u32) -> bool {
    now.saturating_sub(entry.cell.touched()) >= idle
}
