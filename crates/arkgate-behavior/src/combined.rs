//! Combined scoring of a client: one score from several inputs.
//!
//! The crate stays pure: no I/O, no thread and no clock. The caller passes
//! the tick.
//!
//! **Two structures.**
//!
//! - [`Table`] keeps the state of a client: score, stage, the inputs that fed
//!   it. It is [`SHARDS`] mutexes over fixed arrays of buckets with [`WAYS`]
//!   slots, allocated once. It is only touched after the answer of a request.
//! - [`Board`] is what a request reads before it is forwarded: an array of
//!   `AtomicU64`, one entry per index, each holding a tag of the client, the
//!   stage and the tick at which it ends. A lookup is one hash, one atomic
//!   load and two comparisons. It takes no lock, allocates nothing and cannot
//!   fail.
//!
//! **Memory.** A slot is 32 bytes and a board entry 8. Nothing grows after
//! [`Table::new`], whatever the clients do.
//!
//! **A full table.** A new client takes an empty or idle slot of its bucket,
//! else the unpinned slot with the lowest score, least recent first. A slot
//! whose stage enforces is pinned until its stage ends and is never taken. A
//! bucket whose slots are all pinned has no place for a new client: that
//! client is not scored, [`Stats::refused`] counts it, and nothing is
//! blocked. A client whose slot was taken has lost its score and, at the
//! next [`Board`] update, its stage. Nobody is ever blocked because the table
//! is full.
//!
//! **Keys.** A client is a 64 bit keyed hash ([`Keyer`], SipHash with random
//! keys drawn at the start of the process, or with the keys that the
//! replicas of a proxy share). A board entry matches on 28 bits
//! of it besides its place, so two clients that share an entry are taken for
//! one with a chance of about 2^-28 per request on an occupied entry.
//!
//! **Three kinds of client.** An address, the network of an
//! address and the subject of a verified token each have a key of their own
//! in the one table, and the first byte that is hashed says which kind it
//! is, so no two kinds share a key. A network is never on the [`Board`]: its
//! stage holds an address only once that address had an input itself, and
//! that hold is written for the address with [`Board::hold_as`].

use std::{
    hash::{BuildHasher, Hasher},
    net::IpAddr,
    num::NonZeroU32,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{Score, Tick};

/// The number of shards of a [`Table`].
pub const SHARDS: usize = 64;
/// The slots of one bucket.
pub const WAYS: usize = 4;
/// The most stages, as the compiler allows.
pub const MAX_STAGES: usize = 4;
/// The number of inputs, as the compiled policy has them.
pub const INPUTS: usize = 40;
/// The inputs of a request, or of a score: one bit for each, in the order
/// of the compiled policy.
pub type Inputs = u64;
/// The most inputs that a slot remembers: 32 bits and 8 more beside them.
pub const MAX_INPUTS: usize = 40;
/// The longest that a stage without a hold lasts: one hour.
pub const MAX_HOLD: Tick = 36_000;
/// A slot that was not touched for this many half-lives is idle.
const IDLE_HALF_LIVES: u32 = 10;

const _: () = assert!(arkgate_engine::scoring::ScoringInputId::ALL.len() == INPUTS);
const _: () = assert!(INPUTS <= MAX_INPUTS);
const _: () = assert!(arkgate_engine::scoring::Scoring::MAX_STAGES == MAX_STAGES);
const _: () = assert!(arkgate_engine::scoring::Scoring::MAX_SCORE == Score::MAX as u32);
const _: () = assert!(arkgate_engine::scoring::Scoring::MIN_HALF_LIFE_TICKS >= 16);
const _: () = assert!(size_of::<Slot>() == 32);

/// The keys of the hash. Build one per process.
pub struct Keyer(Keys);

enum Keys {
    /// Drawn at the start of the process.
    Drawn(std::collections::hash_map::RandomState),
    /// The two halves of a key that the replicas of a proxy share.
    Shared(u64, u64),
}

impl Default for Keyer {
    fn default() -> Self {
        Self::new()
    }
}

impl Keyer {
    /// Draws the keys. No other process has them.
    pub fn new() -> Self {
        Self(Keys::Drawn(std::collections::hash_map::RandomState::new()))
    }

    /// The keys of a proxy whose replicas share their scores:
    /// every replica with these 16 bytes gives a client the same key. The
    /// bytes are a secret, as the drawn keys are: who knows them can choose
    /// clients that share a slot.
    pub fn shared(key: [u8; 16]) -> Self {
        let (low, high) = key.split_at(8);
        let half = |bytes: &[u8]| {
            let mut word = [0u8; 8];
            word.copy_from_slice(bytes);
            u64::from_le_bytes(word)
        };
        Self(Keys::Shared(half(low), half(high)))
    }

    /// The key of a client: an IPv4 address whole and an IPv6 address as its
    /// `/64`. An IPv4-mapped address counts as its IPv4 address. Never zero.
    pub fn key(&self, client: IpAddr) -> u64 {
        match client.to_canonical() {
            IpAddr::V4(ip) => self.of(1, &ip.octets()),
            IpAddr::V6(ip) => self.of(2, &ip.octets()[..8]),
        }
    }

    /// The key of the network of a client: the `/24` of an IPv4 address and
    /// the `/48` of an IPv6 address. Never zero, and never the key of an
    /// address.
    pub fn network(&self, client: IpAddr) -> u64 {
        match client.to_canonical() {
            IpAddr::V4(ip) => self.of(3, &ip.octets()[..3]),
            IpAddr::V6(ip) => self.of(4, &ip.octets()[..6]),
        }
    }

    /// The key of the subject of a verified token, from the bytes that name
    /// it under its issuer. Never zero, and never the key of an address or
    /// of a network.
    pub fn subject(&self, subject: &[u8]) -> u64 {
        self.of(5, subject)
    }

    /// The key of a signature: what the program of a request
    /// looks like, as bytes that the caller put together. Never zero, and
    /// never the key of a client.
    pub fn signature(&self, bytes: &[u8]) -> u64 {
        self.of(6, bytes)
    }

    /// The first byte is the kind of client, so two kinds never hash the
    /// same bytes.
    fn of(&self, kind: u8, bytes: &[u8]) -> u64 {
        match &self.0 {
            Keys::Drawn(state) => {
                let mut hasher = state.build_hasher();
                hasher.write_u8(kind);
                hasher.write(bytes);
                hasher.finish().max(1)
            }
            Keys::Shared(low, high) => {
                // SipHash-2-4 with the keys given. The type is deprecated
                // in favour of a hasher whose algorithm may change, and a
                // key that replicas share needs one that does not.
                #[allow(deprecated)]
                let mut hasher = std::hash::SipHasher::new_with_keys(*low, *high);
                hasher.write_u8(kind);
                hasher.write(bytes);
                hasher.finish().max(1)
            }
        }
    }
}

/// What a stage does to the table: the numbers that it reads, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagePlan {
    pub enter: u16,
    pub leave: u16,
    /// Whether the stage refuses or diverts a request in the mode `enforce`.
    pub enforces: bool,
    /// How long the stage lasts at the most.
    pub hold: Tick,
}

/// The compiled values that an observation reads, built once per table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub half_life: NonZeroU32,
    /// By the order of the inputs. Zero is off.
    pub weights: [u8; INPUTS],
    pub stages: Vec<StagePlan>,
}

impl Plan {
    /// Whether the two plans differ at most in how long their stages hold.
    /// A table built for one is right for the other: a slot keeps the end
    /// that it was given and the new length applies from its next change of
    /// stage.
    pub fn same_but_holds(&self, other: &Plan) -> bool {
        self.half_life == other.half_life
            && self.weights == other.weights
            && self.stages.len() == other.stages.len()
            && self
                .stages
                .iter()
                .zip(&other.stages)
                .all(|(a, b)| a.enter == b.enter && a.leave == b.leave && a.enforces == b.enforces)
    }

    fn idle(&self) -> u32 {
        self.half_life.get().saturating_mul(IDLE_HALF_LIVES)
    }

    /// The bits of `inputs` that the policy gives a weight: what a request
    /// adds to a score at all.
    pub fn counted(&self, inputs: Inputs) -> Inputs {
        let on = |(index, weight): (usize, &u8)| (*weight > 0).then_some(1u64 << index);
        let mask: Inputs = self.weights.iter().enumerate().filter_map(on).sum();
        inputs & mask
    }
}

/// The state of one client.
#[derive(Clone, Copy, Debug)]
struct Slot {
    /// Zero is an empty slot.
    key: u64,
    touched: Tick,
    /// The tick up to which the score is decayed.
    decayed: Tick,
    until: Tick,
    entered: Tick,
    score: Score,
    /// The inputs that fed the score since it was last zero, one bit each:
    /// the first 32 here, and the others in `fed_more`. Two parts keep a
    /// slot at 32 bytes.
    fed: u32,
    fed_more: u8,
    level: u8,
}

impl Slot {
    const EMPTY: Self = Self {
        key: 0,
        touched: 0,
        decayed: 0,
        until: 0,
        entered: 0,
        score: Score::new(0),
        fed: 0,
        fed_more: 0,
        level: 0,
    };

    /// The inputs that fed the score since it was last zero.
    fn fed(&self) -> Inputs {
        Inputs::from(self.fed) | Inputs::from(self.fed_more) << 32
    }

    /// Notes that the input at `index` fed the score. There are at most
    /// [`MAX_INPUTS`], so the shift of the second part is below 8.
    fn feed(&mut self, index: usize) {
        match index.checked_sub(32) {
            None => self.fed |= 1 << index,
            Some(more) => self.fed_more |= 1u8.checked_shl(more as u32).unwrap_or(0),
        }
    }

    fn pinned(&self, plan: &Plan, now: Tick) -> bool {
        let Some(stage) = usize::from(self.level)
            .checked_sub(1)
            .and_then(|i| plan.stages.get(i))
        else {
            return false;
        };
        stage.enforces && ahead(self.until, now)
    }
}

/// Whether `until` is after `now` on the wrapping clock. A distance of more
/// than half the range counts as the past.
fn ahead(until: Tick, now: Tick) -> bool {
    let distance = until.wrapping_sub(now);
    distance != 0 && distance < 1 << 31
}

/// What one observation did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The score after this request, 0 to 1000.
    pub score: u16,
    /// The stage after this request. Zero is none.
    pub level: u8,
    /// The stage before it.
    pub previous: u8,
    /// The inputs that fed the score since it was last zero.
    pub fed: Inputs,
    /// The tick at which the stage ends at the latest, for a stage above 0.
    pub until: Tick,
    /// There was no place for the client: nothing was kept.
    pub refused: bool,
    /// A slot of another client was taken for this one.
    pub evicted: bool,
}

/// The counters of a [`Table`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Slots that hold a client, idle ones included.
    pub used: u64,
    /// Slots of another client that a new one took.
    pub evicted: u64,
    /// Clients that found no place.
    pub refused: u64,
}

struct Shard {
    buckets: Vec<[Slot; WAYS]>,
    mask: usize,
    stats: Stats,
}

/// The clients of one process.
pub struct Table {
    shards: Vec<Mutex<Shard>>,
}

fn mix(key: u64) -> u64 {
    key.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

impl Table {
    /// A table for about `cells` clients. The size is rounded to a power of
    /// two per shard and is at least [`WAYS`] slots per shard.
    pub fn new(cells: u32) -> Self {
        let wanted = (cells as usize / (SHARDS * WAYS)).max(1);
        let buckets = wanted.next_power_of_two();
        let shards = (0..SHARDS)
            .map(|_| {
                Mutex::new(Shard {
                    buckets: vec![[Slot::EMPTY; WAYS]; buckets],
                    mask: buckets - 1,
                    stats: Stats::default(),
                })
            })
            .collect();
        Self { shards }
    }

    /// The slots that the table has.
    pub fn capacity(&self) -> usize {
        let per = self
            .shards
            .first()
            .and_then(|shard| shard.lock().ok().map(|shard| shard.buckets.len()))
            .unwrap_or(0);
        per * WAYS * SHARDS
    }

    /// The sum of the counters of all shards. A shard behind a poisoned lock
    /// is left out.
    pub fn stats(&self) -> Stats {
        let mut sum = Stats::default();
        for shard in &self.shards {
            let Ok(shard) = shard.lock() else {
                continue;
            };
            sum.used += shard.stats.used;
            sum.evicted += shard.stats.evicted;
            sum.refused += shard.stats.refused;
        }
        sum
    }

    /// Counts one finished request of the client `key`. `inputs` has one bit
    /// for each input that the request had, and the weights of those bits add
    /// to the score. Returns `None` when the lock of the shard is poisoned.
    pub fn observe(&self, key: u64, now: Tick, inputs: Inputs, plan: &Plan) -> Option<Outcome> {
        self.observe_with(key, now, inputs, plan, |_| {})
    }

    /// As [`Table::observe`], and runs `under_lock` with the outcome while
    /// the lock of the shard is still held. The caller writes the [`Board`]
    /// there, so that two observations of one client reach the board in the
    /// order that they reached the table. It must not block or take another
    /// lock. It does not run for a client that found no place.
    pub fn observe_with(
        &self,
        key: u64,
        now: Tick,
        inputs: Inputs,
        plan: &Plan,
        under_lock: impl FnOnce(&Outcome),
    ) -> Option<Outcome> {
        self.observe_as(key, now, inputs, plan, true, under_lock)
    }

    /// As [`Table::observe_with`] for a client that only gets a slot once
    /// something feeds its score: a network and a subject. With
    /// `place` false, a client without a slot is left without one, the
    /// outcome is the empty one and `under_lock` does not run. A table of
    /// addresses is then not filled with the networks and the subjects of
    /// requests that did nothing.
    pub fn observe_as(
        &self,
        key: u64,
        now: Tick,
        inputs: Inputs,
        plan: &Plan,
        place: bool,
        under_lock: impl FnOnce(&Outcome),
    ) -> Option<Outcome> {
        let h = mix(key);
        let shard = self.shards.get((h >> 58) as usize)?;
        let mut shard = shard.lock().ok()?;
        let shard = &mut *shard;
        let index = ((h >> 20) as usize) & shard.mask;
        let bucket = shard.buckets.get_mut(index)?;

        let found = bucket.iter().position(|slot| slot.key == key);
        if found.is_none() && !place {
            return Some(Outcome::default());
        }
        let (at, evicted, refused) = match found {
            Some(at) => (at, false, false),
            None => match victim(bucket, plan, now) {
                Some((at, was_used)) => {
                    if was_used {
                        shard.stats.evicted += 1;
                    } else {
                        shard.stats.used += 1;
                    }
                    bucket[at] = Slot {
                        key,
                        touched: now,
                        decayed: now,
                        ..Slot::EMPTY
                    };
                    (at, was_used, false)
                }
                None => {
                    shard.stats.refused += 1;
                    (0, false, true)
                }
            },
        };
        if refused {
            return Some(Outcome {
                refused: true,
                ..Outcome::default()
            });
        }
        let slot = bucket.get_mut(at)?;
        let previous = slot.level;
        update(slot, now, inputs, plan);
        let outcome = Outcome {
            score: slot.score.get(),
            level: slot.level,
            previous,
            fed: slot.fed(),
            until: slot.until,
            refused: false,
            evicted,
        };
        under_lock(&outcome);
        Some(outcome)
    }
}

/// The slot that a new client takes, and whether it held another client.
fn victim(bucket: &[Slot; WAYS], plan: &Plan, now: Tick) -> Option<(usize, bool)> {
    if let Some(at) = bucket.iter().position(|slot| slot.key == 0) {
        return Some((at, false));
    }
    let idle = plan.idle();
    let free = |slot: &Slot| !slot.pinned(plan, now);
    // An idle slot first: its score has decayed to nothing.
    let stale = bucket
        .iter()
        .position(|slot| free(slot) && now.saturating_sub(slot.touched) >= idle);
    if let Some(at) = stale {
        return Some((at, true));
    }
    let lowest = bucket
        .iter()
        .enumerate()
        .filter(|(_, slot)| free(slot))
        .min_by_key(|(_, slot)| (slot.score, slot.touched));
    lowest.map(|(at, _)| (at, true))
}

/// Decays the score, adds the inputs and moves the stage.
fn update(slot: &mut Slot, now: Tick, inputs: Inputs, plan: &Plan) {
    // A tick that is older than one seen counts as no movement.
    let now = if ahead(slot.touched, now) {
        slot.touched
    } else {
        now
    };
    let elapsed = now.saturating_sub(slot.decayed);
    let (mut score, used) = slot.score.decay(elapsed, plan.half_life);
    slot.decayed = slot.decayed.saturating_add(used);
    if score.get() == 0 {
        slot.fed = 0;
        slot.fed_more = 0;
    }
    let mut added = 0u16;
    for (index, weight) in plan.weights.iter().enumerate() {
        if inputs & (1 << index) != 0 && *weight > 0 {
            added = added.saturating_add(u16::from(*weight));
            slot.feed(index);
        }
    }
    score = score.add(added);

    let stages = &plan.stages;
    let before = usize::from(slot.level).min(stages.len());
    let mut at = before;
    // The stage has lasted its longest: one down, whatever the score.
    if at > 0 && !ahead(slot.until, now) {
        score = Score::new(score.get().min(stages[at - 1].leave));
        at -= 1;
    }
    while at > 0 && score.get() <= stages[at - 1].leave {
        at -= 1;
    }
    while at < stages.len() && score.get() >= stages[at].enter.max(1) {
        at += 1;
    }
    if at != before || usize::from(slot.level) != before {
        let hold = at
            .checked_sub(1)
            .and_then(|i| stages.get(i))
            .map_or(MAX_HOLD, |stage| stage.hold);
        slot.entered = now;
        slot.until = now.saturating_add(hold);
    }
    // At most 4.
    slot.level = at as u8;
    slot.score = score;
    slot.touched = now;
}

/// The stages that a request is refused or diverted for, read before the
/// request goes on. See the module text for the cost.
pub struct Board {
    entries: Vec<AtomicU64>,
    mask: usize,
}

const LEVEL_SHIFT: u32 = 32;
/// One bit between the stage and the tag: the hold came from the stage of
/// the network of the address.
const NETWORK_BIT: u64 = 1 << 35;
const TAG_SHIFT: u32 = 36;
const LEVEL_MASK: u64 = 0b111;

/// What the [`Board`] holds a client by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// The stage, 1 to 4.
    pub level: u8,
    /// The stage is the one of the network of the address, which holds the
    /// address since it had an input itself.
    pub network: bool,
}

fn tag(key: u64) -> u64 {
    (key >> 32) & 0x0fff_ffff
}

impl Board {
    /// A board of at least `cells` entries.
    pub fn new(cells: u32) -> Self {
        let len = (cells as usize).max(2).next_power_of_two();
        Self {
            entries: (0..len).map(|_| AtomicU64::new(0)).collect(),
            mask: len - 1,
        }
    }

    fn entry(&self, key: u64) -> Option<&AtomicU64> {
        self.entries.get((key as usize) & self.mask)
    }

    /// The stage that holds the client at `now`, 1 to 4, if one does.
    pub fn check(&self, key: u64, now: Tick) -> Option<u8> {
        self.held(key, now).map(|held| held.level)
    }

    /// As [`Board::check`], with whose stage it is.
    pub fn held(&self, key: u64, now: Tick) -> Option<Held> {
        let word = self.entry(key)?.load(Ordering::Relaxed);
        let level = ((word >> LEVEL_SHIFT) & LEVEL_MASK) as u8;
        if level == 0 || word >> TAG_SHIFT != tag(key) {
            return None;
        }
        ahead(word as Tick, now).then_some(Held {
            level,
            network: word & NETWORK_BIT != 0,
        })
    }

    /// Holds the client in `level` until `until`. A client that shares the
    /// entry loses its hold until its next observation writes it again.
    pub fn hold(&self, key: u64, level: u8, until: Tick) {
        self.hold_as(key, level, until, false);
    }

    /// As [`Board::hold`]. With `network`, the stage is the one of the
    /// network of the address.
    pub fn hold_as(&self, key: u64, level: u8, until: Tick, network: bool) {
        if let Some(entry) = self.entry(key) {
            let word = tag(key) << TAG_SHIFT
                | if network { NETWORK_BIT } else { 0 }
                | (u64::from(level) & LEVEL_MASK) << LEVEL_SHIFT
                | u64::from(until);
            entry.store(word, Ordering::Relaxed);
        }
    }

    /// Frees the entry when it is this client's.
    pub fn release(&self, key: u64) {
        if let Some(entry) = self.entry(key)
            && entry.load(Ordering::Relaxed) >> TAG_SHIFT == tag(key)
        {
            entry.store(0, Ordering::Relaxed);
        }
    }

    /// As [`Board::release`] for the stage of the address itself: a hold
    /// that came from the stage of its network stays until its end. The
    /// stage of an address that falls must not end what its network holds
    /// it for.
    pub fn release_own(&self, key: u64) {
        if let Some(entry) = self.entry(key) {
            let word = entry.load(Ordering::Relaxed);
            if word >> TAG_SHIFT == tag(key) && word & NETWORK_BIT == 0 {
                entry.store(0, Ordering::Relaxed);
            }
        }
    }

    /// The entries, for the memory figure of a doc or a gauge.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, atomic::AtomicBool};

    fn plan() -> Plan {
        let mut weights = [0u8; INPUTS];
        weights[0] = 60;
        Plan {
            half_life: NonZeroU32::new(6_000).unwrap(),
            weights,
            stages: vec![StagePlan {
                enter: 100,
                leave: 10,
                enforces: true,
                hold: 600,
            }],
        }
    }

    #[test]
    fn the_callback_runs_under_the_lock_of_the_shard() {
        let table = Arc::new(Table::new(1_024));
        let plan = Arc::new(plan());
        let other_done = Arc::new(AtomicBool::new(false));
        let outcome = table
            .observe_with(7, 10, 1, &plan, |_| {
                let (table, plan, done) = (table.clone(), plan.clone(), other_done.clone());
                std::thread::spawn(move || {
                    table.observe(7, 11, 1, &plan);
                    done.store(true, Ordering::SeqCst);
                });
                // Another observation of the same client waits for this one.
                std::thread::sleep(std::time::Duration::from_millis(100));
                assert!(!other_done.load(Ordering::SeqCst));
            })
            .unwrap();
        assert_eq!(outcome.score, 60);
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(other_done.load(Ordering::SeqCst));
    }

    #[test]
    fn a_client_without_a_place_is_left_without_one() {
        let (table, plan) = (Table::new(1_024), plan());
        // A network or a subject whose request did nothing takes no slot,
        // and the callback that writes the board does not run.
        for now in 0..50 {
            let outcome = table
                .observe_as(9, now, 0, &plan, false, |_| panic!("no slot, no board"))
                .unwrap();
            assert_eq!(
                (
                    outcome.score,
                    outcome.level,
                    outcome.refused,
                    outcome.evicted
                ),
                (0, 0, false, false)
            );
        }
        assert_eq!(table.stats().used, 0);
        // With a place it is counted, and from then on also without one:
        // its score has to fall.
        let ran = AtomicBool::new(false);
        let mark = |_: &Outcome| ran.store(true, Ordering::SeqCst);
        let outcome = table.observe_as(9, 50, 1, &plan, true, mark).unwrap();
        assert_eq!((outcome.score, table.stats().used), (60, 1));
        assert!(ran.swap(false, Ordering::SeqCst));
        let outcome = table.observe_as(9, 51, 0, &plan, false, mark).unwrap();
        assert_eq!((outcome.score, outcome.fed), (60, 1));
        assert!(ran.load(Ordering::SeqCst));
        // `counted` is what gives a place: an input with a weight.
        assert_eq!((plan.counted(0b11), plan.counted(0b10)), (1, 0));
    }

    #[test]
    fn replicas_with_one_key_give_a_client_one_key() {
        let client: IpAddr = "192.0.2.7".parse().unwrap();
        let (one, other) = (Keyer::shared([7; 16]), Keyer::shared([7; 16]));
        assert_eq!(one.key(client), other.key(client));
        assert_eq!(one.network(client), other.network(client));
        assert_eq!(
            one.subject(b"issuer\0alice"),
            other.subject(b"issuer\0alice")
        );
        // The three kinds stay apart under a shared key too.
        assert_ne!(one.key(client), one.network(client));
        // Another key is another hash, and so is a key that was drawn.
        let mut bytes = [7; 16];
        bytes[15] = 8;
        assert_ne!(one.key(client), Keyer::shared(bytes).key(client));
        bytes = [7; 16];
        bytes[0] = 8;
        assert_ne!(one.key(client), Keyer::shared(bytes).key(client));
        assert_ne!(one.key(client), Keyer::new().key(client));
    }

    /// The hash of a shared key is SipHash-2-4, with the vector of its
    /// paper: the key `00..0f` and the 15 bytes `00..0e`. A toolchain that
    /// gave the type another algorithm would make two versions of the proxy
    /// disagree about every client, and this fails first.
    #[test]
    fn the_hash_of_a_shared_key_is_the_one_of_the_paper() {
        #[allow(deprecated)]
        let mut hasher =
            std::hash::SipHasher::new_with_keys(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
        let bytes: Vec<u8> = (0..15).collect();
        hasher.write(&bytes);
        assert_eq!(hasher.finish(), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn an_address_a_network_and_a_subject_never_share_a_key() {
        let keyer = Keyer::new();
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let v6: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        // The network of an address is the same for its neighbours and
        // another one a network further.
        assert_eq!(
            keyer.network(v4),
            keyer.network("192.0.2.200".parse().unwrap())
        );
        assert_ne!(
            keyer.network(v4),
            keyer.network("192.0.3.7".parse().unwrap())
        );
        assert_eq!(
            keyer.network(v6),
            keyer.network("2001:db8:1:ffff::1".parse().unwrap())
        );
        assert_ne!(
            keyer.network(v6),
            keyer.network("2001:db8:2:2::1".parse().unwrap())
        );
        // An IPv4-mapped address is its IPv4 address.
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(keyer.network(mapped), keyer.network(v4));
        assert_eq!(keyer.key(mapped), keyer.key(v4));
        // The same bytes under each kind are three keys: a subject whose
        // name is the bytes of an address is not that address.
        let bytes = [192, 0, 2];
        let subject = keyer.subject(&bytes);
        let network = keyer.network(v4);
        assert_ne!(subject, network);
        assert_ne!(keyer.subject(&[192, 0, 2, 7]), keyer.key(v4));
        assert_ne!(keyer.key(v4), network);
        // Two processes do not share a key.
        assert_ne!(Keyer::new().subject(&bytes), subject);
        assert!(keyer.subject(&[]) != 0);
    }

    #[test]
    fn the_board_says_whose_stage_holds_an_address() {
        let board = Board::new(1_024);
        let key = 0x0123_4567_89ab_cdef;
        assert_eq!(board.held(key, 10), None);
        board.hold(key, 2, 100);
        let own = Held {
            level: 2,
            network: false,
        };
        assert_eq!(board.held(key, 10), Some(own));
        assert_eq!(board.check(key, 10), Some(2));
        // Until its end and not after it.
        assert_eq!(board.held(key, 100), None);
        // The stage of its network, with the bit.
        board.hold_as(key, 3, 200, true);
        let by_network = Held {
            level: 3,
            network: true,
        };
        assert_eq!(board.held(key, 150), Some(by_network));
        // The stage of the address that falls does not end that hold.
        board.release_own(key);
        assert_eq!(board.held(key, 150), Some(by_network));
        assert_eq!(board.held(key, 200), None);
        // Its own hold is ended by it, and `release` ends either.
        board.hold(key, 1, 300);
        board.release_own(key);
        assert_eq!(board.held(key, 250), None);
        board.hold_as(key, 3, 400, true);
        board.release(key);
        assert_eq!(board.held(key, 350), None);
        // Another client with the same entry is not held by the bit of this
        // one, and does not free it.
        let other = key ^ (1 << 40);
        board.hold_as(key, 4, 500, true);
        assert_eq!(board.held(other, 450), None);
        board.release_own(other);
        board.release(other);
        assert_eq!(board.held(key, 450).map(|held| held.level), Some(4));
    }

    #[test]
    fn plans_that_differ_only_in_a_hold_are_the_same_table() {
        let mut longer = plan();
        longer.stages[0].hold = 6_000;
        assert!(plan().same_but_holds(&longer));
        longer.stages[0].enter = 101;
        assert!(!plan().same_but_holds(&longer));
    }
}
