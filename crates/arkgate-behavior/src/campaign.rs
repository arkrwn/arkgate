//! Campaigns: clients of many addresses that are one program.
//!
//! A client that changes its address after a few requests stays below
//! every count that is kept for an address. What it does not change so
//! easily is the program that sends the requests. The caller gives each
//! request a *signature*, a keyed hash of what its program looks like, and
//! this table counts for each signature, within a window:
//!
//! - the requests,
//! - those of them that had an input of the combined score,
//! - the different addresses that such requests came from.
//!
//! The clients with one signature are a campaign while all three tests of
//! [`Test`] hold: enough requests with an input, from enough addresses,
//! and those requests are a large enough part of all requests with the
//! signature. The last test is what keeps a browser that millions use out:
//! its requests with an input are few among all of its requests.
//!
//! **Only a request with an input is told that it is of a campaign.** The
//! table never says anything of a request that did nothing itself.
//!
//! **Memory.** [`CELLS`] slots of [`SLOT_BYTES`] bytes, allocated once.
//! Nothing grows, whatever the clients send.
//!
//! **A place is taken by a request with an input and by no other.** A
//! signature whose clients did nothing has no slot, so a flood of
//! signatures that do nothing fills nothing. A flood of signatures with an
//! input each pushes out the slot with the fewest such requests of its
//! bucket, so a campaign that is counted is the last to go.
//!
//! The crate stays pure: no I/O, no thread and no clock. The caller passes
//! the tick.

use std::{num::NonZeroU32, sync::Mutex};

use crate::{
    Tick,
    distinct::{DistinctSet, Estimate, LIMIT},
};

/// The slots of a table.
pub const CELLS: usize = 8_192;
/// The bytes of one slot.
pub const SLOT_BYTES: usize = 104;
/// The parts of a window.
pub const PARTS: usize = 6;
const SHARDS: usize = 64;
const WAYS: usize = 4;
const BUCKETS: usize = CELLS / (SHARDS * WAYS);

const _: () = assert!(size_of::<Slot>() == SLOT_BYTES);
const _: () = assert!(BUCKETS.is_power_of_two());

/// When the clients with one signature are a campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Test {
    /// The ticks of one part of the window.
    width: NonZeroU32,
    /// The ticks of one generation of the set of addresses: half a window,
    /// so the set covers between half a window and a whole one and never
    /// more than the counts do.
    span: NonZeroU32,
    clients: u16,
    min: u32,
    share: u8,
}

impl Test {
    /// A window of `window` ticks in which at least `min` requests with an
    /// input came from at least `clients` different addresses and were at
    /// least `share` percent of all requests with the signature.
    pub fn new(window: u32, clients: u16, min: u32, share: u8) -> Self {
        let part = NonZeroU32::new(window / PARTS as u32).unwrap_or(NonZeroU32::MIN);
        let half = NonZeroU32::new(window / 2).unwrap_or(NonZeroU32::MIN);
        Self {
            width: part,
            span: half,
            clients: clients.max(1),
            min: min.max(1),
            share: share.clamp(1, 100),
        }
    }

    /// The test of one of `replicas` proxies that each see a part of the
    /// requests: the addresses and the requests divided and rounded up,
    /// two addresses at the least. The share is a part of what a proxy
    /// sees and stays.
    pub fn divided(self, replicas: u32) -> Self {
        let by = replicas.max(1);
        let clients = u32::from(self.clients).div_ceil(by).max(2) as u16;
        Self {
            clients,
            min: self.min.div_ceil(by).max(u32::from(clients)),
            ..self
        }
    }
}

/// What a campaign looked like at a request that was told of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// About this many different addresses, at most 250.
    pub clients: u16,
    /// The requests with an input in the window.
    pub samples: u32,
    /// The part of all requests with the signature that they are, in
    /// percent.
    pub share: u8,
}

/// The counters of a table. No field names a client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The slots in use.
    pub used: usize,
    /// The slots that a newer signature pushed out.
    pub evicted: u64,
}

/// The state of one signature.
#[derive(Clone, Copy, Debug)]
struct Slot {
    /// Zero is an empty slot.
    key: u64,
    /// The number of the newest part.
    newest: u32,
    /// The tick of the last request with an input.
    touched: Tick,
    /// All requests, for each part of the window. 32 bits: a browser that
    /// many use sends more than 65,535 requests in a part, and a count that
    /// stopped there would make the others look like a large share.
    all: [u32; PARTS],
    /// The requests with an input.
    scored: [u32; PARTS],
    /// The addresses of the requests with an input.
    clients: DistinctSet,
}

impl Slot {
    const EMPTY: Self = Self {
        key: 0,
        newest: 0,
        touched: 0,
        all: [0; PARTS],
        scored: [0; PARTS],
        clients: DistinctSet::new(),
    };

    /// Moves the window to the part `part`. Time does not go back: an
    /// older part counts in the newest.
    fn advance(&mut self, part: u32) {
        let ahead = part.saturating_sub(self.newest);
        if ahead == 0 {
            return;
        }
        if ahead as usize >= PARTS {
            (self.all, self.scored) = ([0; PARTS], [0; PARTS]);
        } else {
            for step in 1..=ahead {
                let at = ((self.newest + step) as usize) % PARTS;
                (self.all[at], self.scored[at]) = (0, 0);
            }
        }
        self.newest = part;
    }

    fn sums(&self) -> (u64, u64) {
        let sum = |parts: &[u32; PARTS]| parts.iter().map(|part| u64::from(*part)).sum();
        (sum(&self.all), sum(&self.scored))
    }
}

struct Shard {
    buckets: Box<[[Slot; WAYS]]>,
    stats: Stats,
}

/// The signatures of one process.
pub struct Table {
    shards: Box<[Mutex<Shard>]>,
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

fn mix(key: u64) -> u64 {
    key.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

impl Table {
    /// An empty table. Everything that it will ever hold is allocated
    /// here.
    pub fn new() -> Self {
        let shard = || {
            Mutex::new(Shard {
                buckets: vec![[Slot::EMPTY; WAYS]; BUCKETS].into_boxed_slice(),
                stats: Stats::default(),
            })
        };
        Self {
            shards: (0..SHARDS).map(|_| shard()).collect(),
        }
    }

    /// The bytes that a table allocates.
    pub const fn bytes() -> usize {
        CELLS * SLOT_BYTES + SHARDS * size_of::<Mutex<Shard>>()
    }

    /// The sum of the counters of all shards. A shard behind a poisoned
    /// lock is left out.
    pub fn stats(&self) -> Stats {
        let mut sum = Stats::default();
        for shard in self.shards.iter().filter_map(|shard| shard.lock().ok()) {
            sum.used += shard.stats.used;
            sum.evicted += shard.stats.evicted;
        }
        sum
    }

    /// Counts one finished request with the signature `key`, from the
    /// address with the key `client`. `scored` says whether the request had
    /// an input of the score that counts for a campaign.
    ///
    /// Returns what the campaign looks like when the request had such an
    /// input and the clients with its signature are a campaign with it.
    /// `None` for every other request, for the key zero, and when the lock
    /// of the shard is poisoned.
    pub fn observe(
        &self,
        key: u64,
        client: u64,
        scored: bool,
        now: Tick,
        test: &Test,
    ) -> Option<Seen> {
        if key == 0 {
            return None;
        }
        let mixed = mix(key);
        let shard = self.shards.get((mixed >> 58) as usize % SHARDS)?;
        let mut shard = shard.lock().ok()?;
        let Shard { buckets, stats } = &mut *shard;
        let bucket = buckets.get_mut((mixed >> 32) as usize & (BUCKETS - 1))?;
        let at = match bucket.iter().position(|slot| slot.key == key) {
            Some(at) => at,
            // A signature whose clients did nothing has no place.
            None if !scored => return None,
            None => {
                let (at, taken) = victim(bucket, now, test);
                match taken {
                    true => stats.evicted += 1,
                    false => stats.used += 1,
                }
                bucket[at] = Slot {
                    key,
                    newest: now / test.width,
                    ..Slot::EMPTY
                };
                at
            }
        };
        let slot = &mut bucket[at];
        slot.advance(now / test.width);
        let part = slot.newest as usize % PARTS;
        slot.all[part] = slot.all[part].saturating_add(1);
        if !scored {
            return None;
        }
        slot.scored[part] = slot.scored[part].saturating_add(1);
        slot.touched = now;
        // Seven bits of the keyed hash of the address, which a client
        // cannot choose.
        let bit = (mix(client) >> 57) as u8;
        slot.clients.insert_bit(now, test.span, bit);
        let (all, scored) = slot.sums();
        let clients = match slot.clients.estimate(now, test.span) {
            Estimate::Count(count) => count,
            Estimate::Saturated => LIMIT,
        };
        let enough = scored >= u64::from(test.min) && clients >= test.clients;
        // `all` is at least `scored`, which is at least one here.
        let fires = enough && scored * 100 >= u64::from(test.share) * all;
        fires.then(|| Seen {
            clients,
            samples: u32::try_from(scored).unwrap_or(u32::MAX),
            share: (scored * 100 / all.max(1)).min(100) as u8,
        })
    }
}

/// The slot that a new signature takes, and whether it held another: an
/// empty one, else one without a request with an input for two windows,
/// else the one with the fewest such requests, the least recent first.
fn victim(bucket: &[Slot; WAYS], now: Tick, test: &Test) -> (usize, bool) {
    if let Some(at) = bucket.iter().position(|slot| slot.key == 0) {
        return (at, false);
    }
    let idle = test.span.get().saturating_mul(4);
    let stale = |slot: &Slot| now.saturating_sub(slot.touched) >= idle;
    if let Some(at) = bucket.iter().position(stale) {
        return (at, true);
    }
    let fewest = bucket
        .iter()
        .enumerate()
        .min_by_key(|(_, slot)| (slot.sums().1, slot.touched));
    (fewest.map_or(0, |(at, _)| at), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ten minutes, five addresses, 20 requests, half of all.
    fn test() -> Test {
        Test::new(6_000, 5, 20, 50)
    }

    /// `count` requests with the signature `key`, one from each of
    /// `addresses` in turn, and what the last one was told.
    fn send(
        table: &Table,
        key: u64,
        addresses: std::ops::Range<u64>,
        count: usize,
        scored: bool,
        now: Tick,
    ) -> Option<Seen> {
        let mut from = addresses.clone().cycle();
        let mut last = None;
        for _ in 0..count {
            let client = from.next().unwrap_or(1).wrapping_mul(0x0123_4567_89ab_cdef) | 1;
            last = table.observe(key, client, scored, now, &test());
        }
        last
    }

    #[test]
    fn a_program_from_many_addresses_is_a_campaign_at_all_three_tests() {
        let table = Table::new();
        // 19 requests with an input from eight addresses: one short.
        assert_eq!(send(&table, 7, 1..9, 19, true, 100), None);
        let seen = send(&table, 7, 1..9, 1, true, 100).unwrap();
        assert_eq!((seen.samples, seen.share), (20, 100));
        assert!((5..=8).contains(&seen.clients), "{seen:?}");
        // Another signature knows nothing of it.
        assert_eq!(send(&table, 8, 1..9, 1, true, 100), None);
        assert_eq!(table.stats().used, 2);
    }

    #[test]
    fn one_address_is_a_client_and_no_campaign() {
        let table = Table::new();
        assert_eq!(send(&table, 7, 1..2, 500, true, 100), None);
        // Four addresses are one short too.
        assert_eq!(send(&table, 9, 1..5, 500, true, 100), None);
    }

    #[test]
    fn a_program_that_many_use_well_is_no_campaign() {
        let table = Table::new();
        // The first request with an input gives the signature its place.
        assert_eq!(send(&table, 7, 1..2, 1, true, 100), None);
        // Then 60 requests that did nothing and 30 with an input, from 30
        // addresses: a third of all, and not the half that the test asks.
        assert_eq!(send(&table, 7, 100..160, 60, false, 100), None);
        assert_eq!(send(&table, 7, 1..31, 29, true, 100), None);
        // At 60 of 120 it is half.
        let seen = send(&table, 7, 1..31, 30, true, 100).unwrap();
        assert_eq!((seen.samples, seen.share), (60, 50));
        // A request that did nothing is told nothing even then.
        assert_eq!(send(&table, 7, 1..31, 1, false, 100), None);
    }

    #[test]
    fn a_signature_whose_clients_did_nothing_takes_no_place() {
        let table = Table::new();
        for key in 1..=10_000u64 {
            assert_eq!(table.observe(key, key, false, 100, &test()), None);
        }
        assert_eq!(table.stats(), Stats::default());
        assert_eq!(table.observe(0, 1, true, 100, &test()), None);
        assert_eq!(table.stats(), Stats::default());
    }

    #[test]
    fn what_is_older_than_the_window_does_not_count() {
        let table = Table::new();
        assert!(send(&table, 7, 1..9, 20, true, 100).is_some());
        // One part later it still counts, and a window later nothing does.
        assert!(send(&table, 7, 1..9, 1, true, 1_100).is_some());
        assert_eq!(send(&table, 7, 1..9, 19, true, 100 + 6_000 + 1_000), None);
        // The addresses age with it: the same count from one address, a
        // window after the eight, is of one address.
        assert_eq!(send(&table, 7, 1..2, 40, true, 100 + 12_000 + 1_000), None);
        // A clock that goes back counts in the newest part and never
        // panics.
        assert_eq!(send(&table, 7, 1..2, 1, true, 0), None);
    }

    #[test]
    fn a_flood_of_signatures_pushes_out_the_weakest_and_not_a_campaign() {
        let table = Table::new();
        assert!(send(&table, 7, 1..9, 20, true, 100).is_some());
        // Many times the table in signatures with one request each.
        for key in 1_000..(1_000 + 20 * CELLS as u64) {
            table.observe(key, key, true, 100, &test());
        }
        let stats = table.stats();
        assert!(stats.used <= CELLS, "{stats:?}");
        assert!(stats.evicted > 0, "{stats:?}");
        // The campaign is still counted.
        let seen = send(&table, 7, 1..9, 1, true, 100).unwrap();
        assert_eq!(seen.samples, 21);
    }

    #[test]
    fn a_proxy_that_sees_a_part_tests_for_a_part() {
        let whole = test();
        let quarter = whole.divided(4);
        assert_eq!((quarter.clients, quarter.min, quarter.share), (2, 5, 50));
        // Never fewer than two addresses, and never fewer requests than
        // addresses.
        let many = whole.divided(64);
        assert_eq!((many.clients, many.min), (2, 2));
        assert_eq!(whole.divided(1), whole);
        assert_eq!(whole.divided(0), whole);
        // A window of less than six ticks still has parts of one tick.
        let short = Test::new(3, 5, 20, 50);
        assert_eq!((short.width.get(), short.span.get()), (1, 1));
    }

    #[test]
    fn the_memory_is_what_the_documents_say() {
        assert_eq!(size_of::<Slot>(), 104);
        assert_eq!(CELLS * SLOT_BYTES, 851_968);
        assert!(Table::bytes() < 900_000);
    }
}
