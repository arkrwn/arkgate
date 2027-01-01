//! Rhythm: a client that sends one request at a time and thinks
//! between them.
//!
//! A browser asks for many things at once. A script in a loop asks again
//! the moment that it has an answer, or after the same sleep every time. A
//! program that plans each request from the last answer does neither: it
//! waits for the answer, takes a while over it that is never quite the
//! same, and then sends one request. This table counts, for each client,
//! how many requests in a row came like that.
//!
//! A *pause* is the time from the end of one answer to the start of the
//! next request of the client. A pause counts when it is between the
//! least and the longest of [`Test`]:
//!
//! - a request that begins before the last answer ended is not one at a
//!   time, and halves the count,
//! - a pause below the least is too short to have read the answer, and
//!   halves the count,
//! - a pause above the longest ends the sitting, and the count starts
//!   anew.
//!
//! A timer is no thinker. A pause is *varied* when it differs from the one
//! before it by the spread of the test, and a client has the rhythm only
//! while one pause in [`VARIED_IN`] was. A monitor that asks every five
//! seconds has pauses that are all alike.
//!
//! **The table says how a client sends, and nothing about what.** The
//! caller decides what to do with it. A person who clicks through a list
//! has the rhythm too.
//!
//! **Memory.** [`CELLS`] slots of [`SLOT_BYTES`] bytes, allocated once.
//! Nothing grows, whatever the clients send. A new client takes an empty
//! slot of its bucket, else one whose sitting is over, else the one with
//! the shortest count, so a client that has the rhythm is the last to go.
//!
//! The crate stays pure: no I/O, no thread and no clock. The caller passes
//! the times, in milliseconds of a clock that does not go back.

use std::sync::Mutex;

/// The slots of a table.
pub const CELLS: usize = 16_384;
/// The bytes of one slot.
pub const SLOT_BYTES: usize = 24;
/// One pause in this many has to differ from the one before it.
pub const VARIED_IN: u16 = 4;
/// The least count that a test asks for, also for one of several proxies.
pub const MIN_RUN: u16 = 4;
/// The count is halved when it reaches this, so that it says what a client
/// did lately and the share of its varied pauses stays.
const CAP: u16 = 1_024;
const SHARDS: usize = 64;
const WAYS: usize = 4;
const BUCKETS: usize = CELLS / (SHARDS * WAYS);

const _: () = assert!(size_of::<Slot>() == SLOT_BYTES);
const _: () = assert!(BUCKETS.is_power_of_two());

/// When a client has the rhythm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Test {
    run: u16,
    pause: u32,
    idle: u32,
    spread: u16,
}

impl Test {
    /// At least `run` pauses in a row of `pause` to `idle` milliseconds,
    /// of which one in [`VARIED_IN`] differs from the one before it by
    /// `spread` percent. A spread of zero counts every pause as varied, so
    /// a timer has the rhythm too.
    pub fn new(run: u16, pause: u32, idle: u32, spread: u16) -> Self {
        let pause = pause.max(1);
        Self {
            run: run.clamp(MIN_RUN, CAP / 2),
            pause,
            idle: idle.max(pause),
            spread,
        }
    }

    /// The test of one of `replicas` proxies that each see a part of the
    /// requests of a client: the count divided and rounded up,
    /// [`MIN_RUN`] at the least. Between two requests that one proxy sees
    /// are those that the others saw, so its pauses are longer and the
    /// longest is multiplied.
    pub fn divided(self, replicas: u32) -> Self {
        let by = replicas.max(1);
        Self {
            run: (u32::from(self.run).div_ceil(by) as u16).max(MIN_RUN),
            idle: self.idle.saturating_mul(by),
            ..self
        }
    }

    /// Whether `gap` differs from `before` by the spread.
    fn varied(&self, gap: u32, before: u32) -> bool {
        let (small, large) = (u64::from(gap.min(before)), u64::from(gap.max(before)));
        large * 100 >= small * (100 + u64::from(self.spread))
    }
}

/// What the rhythm of a client looked like at a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The pauses in a row, halved by what did not fit.
    pub run: u16,
    /// Those of them that differed from the one before.
    pub varied: u16,
    /// The pause before this request, in milliseconds.
    pub pause_ms: u32,
}

/// The counters of a table. No field names a client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The slots in use.
    pub used: usize,
    /// The slots that a newer client pushed out.
    pub evicted: u64,
}

/// The state of one client.
#[derive(Clone, Copy, Debug)]
struct Slot {
    /// Zero is an empty slot.
    key: u64,
    /// When the last answer to the client ended.
    end: u64,
    /// The last pause that counted, zero for none.
    pause: u32,
    run: u16,
    varied: u16,
}

impl Slot {
    const EMPTY: Self = Self {
        key: 0,
        end: 0,
        pause: 0,
        run: 0,
        varied: 0,
    };

    fn halve(&mut self) {
        self.run /= 2;
        self.varied /= 2;
    }

    /// Counts a request that began at `start` and was answered by `end`.
    fn count(&mut self, start: u64, end: u64, test: &Test) {
        let last = self.end;
        self.end = last.max(end);
        // Before the last answer ended: two at a time.
        let Some(gap) = start.checked_sub(last) else {
            self.halve();
            return;
        };
        if gap > u64::from(test.idle) {
            (self.run, self.varied, self.pause) = (0, 0, 0);
            return;
        }
        // Within the longest, which is 32 bits.
        let gap = gap as u32;
        if gap < test.pause {
            self.halve();
            return;
        }
        if self.pause != 0 && test.varied(gap, self.pause) {
            self.varied += 1;
        }
        self.run += 1;
        self.pause = gap;
        if self.run >= CAP {
            self.halve();
        }
    }
}

struct Shard {
    buckets: Box<[[Slot; WAYS]]>,
    stats: Stats,
}

/// The clients of one process.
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

    /// The counters, summed over the shards. A shard whose lock is
    /// poisoned counts as empty.
    pub fn stats(&self) -> Stats {
        let mut all = Stats::default();
        for shard in self.shards.iter() {
            if let Ok(shard) = shard.lock() {
                all.used += shard.stats.used;
                all.evicted += shard.stats.evicted;
            }
        }
        all
    }

    /// Counts a request of the client `key` that began at `start` and was
    /// answered by `end`, in milliseconds, and says what the rhythm of the
    /// client looks like when it has one by `test`. `None` also when the
    /// lock of the shard is poisoned, and for a key of zero.
    pub fn observe(&self, key: u64, start: u64, end: u64, test: &Test) -> Option<Seen> {
        if key == 0 {
            return None;
        }
        let h = mix(key);
        let shard = self.shards.get((h >> 58) as usize)?;
        let mut shard = shard.lock().ok()?;
        let shard = &mut *shard;
        let bucket = shard
            .buckets
            .get_mut(((h >> 20) as usize) & (BUCKETS - 1))?;
        let at = match bucket.iter().position(|slot| slot.key == key) {
            Some(at) => at,
            None => {
                let at = victim(bucket, start, test);
                if bucket[at].key == 0 {
                    shard.stats.used += 1;
                } else {
                    shard.stats.evicted += 1;
                }
                // The first request of a client has no pause before it.
                bucket[at] = Slot {
                    key,
                    end: end.max(start),
                    ..Slot::EMPTY
                };
                return None;
            }
        };
        let slot = &mut bucket[at];
        slot.count(start, end.max(start), test);
        let has = slot.run >= test.run
            && u32::from(slot.varied) * u32::from(VARIED_IN) >= u32::from(slot.run);
        has.then_some(Seen {
            run: slot.run,
            varied: slot.varied,
            pause_ms: slot.pause,
        })
    }
}

/// The slot that a new client takes: an empty one, else one whose sitting
/// is over, else the one with the shortest count, the oldest among equals.
fn victim(bucket: &[Slot; WAYS], now: u64, test: &Test) -> usize {
    if let Some(at) = bucket.iter().position(|slot| slot.key == 0) {
        return at;
    }
    let over = |slot: &Slot| now.saturating_sub(slot.end) > u64::from(test.idle);
    if let Some(at) = bucket.iter().position(over) {
        return at;
    }
    let shortest = bucket
        .iter()
        .enumerate()
        .min_by_key(|(_, slot)| (slot.run, slot.end));
    shortest.map_or(0, |(at, _)| at)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Twelve pauses of half a second to a minute, a spread of 30 percent.
    fn test() -> Test {
        Test::new(12, 500, 60_000, 30)
    }

    /// Sends requests of 100 ms each, one at a time, with these pauses
    /// between the end of one answer and the start of the next request.
    /// The first request has no pause. What the table said at each request
    /// after the first.
    fn serial(
        table: &Table,
        key: u64,
        from: u64,
        pauses: &[u64],
        test: &Test,
    ) -> Vec<Option<Seen>> {
        let mut at = from;
        assert_eq!(table.observe(key, at, at + 100, test), None);
        at += 100;
        let step = |pause: &u64| {
            at += pause;
            let seen = table.observe(key, at, at + 100, test);
            at += 100;
            seen
        };
        pauses.iter().map(step).collect()
    }

    /// Pauses as of something that reads an answer before it goes on:
    /// between two and nine seconds, and never two alike in a row.
    fn thinking(count: usize) -> Vec<u64> {
        (0..count)
            .map(|n| 2_000 + (n as u64 * 3_700) % 7_000)
            .collect()
    }

    #[test]
    fn one_request_at_a_time_with_pauses_that_differ_is_a_rhythm_at_its_count_and_not_before() {
        let table = Table::new();
        let said = serial(&table, 7, 1_000, &thinking(14), &test());
        assert!(said[..11].iter().all(Option::is_none), "{said:?}");
        let seen = said[11].expect("at the twelfth pause");
        assert_eq!((seen.run, seen.varied), (12, 11));
        assert_eq!(u64::from(seen.pause_ms), thinking(12)[11]);
        assert_eq!(said[13].unwrap().run, 14);
        // Another client was not counted with it.
        assert_eq!(table.observe(8, 500_000, 500_100, &test()), None);
        assert_eq!(table.stats().used, 2);
    }

    #[test]
    fn requests_at_once_as_a_browser_sends_them_are_no_rhythm() {
        let (table, test) = (Table::new(), test());
        // Forty pages: one request, then five more that begin while it is
        // answered, then a pause to read.
        let mut at = 1_000;
        for _ in 0..40 {
            assert_eq!(table.observe(7, at, at + 300, &test), None);
            for more in 1..=5 {
                assert_eq!(table.observe(7, at + 50 * more, at + 400, &test), None);
            }
            at += 4_000 + (at % 3_000);
        }
    }

    #[test]
    fn a_loop_that_asks_again_at_once_is_no_rhythm() {
        let table = Table::new();
        let pauses: Vec<u64> = (0..200).map(|n| 5 + n % 40).collect();
        assert!(
            serial(&table, 7, 1_000, &pauses, &test())
                .iter()
                .all(Option::is_none)
        );
        // Nor is one that sleeps a little too short every time.
        let pauses: Vec<u64> = (0..200).map(|n| 300 + (n * 37) % 199).collect();
        assert!(
            serial(&table, 8, 1_000, &pauses, &test())
                .iter()
                .all(Option::is_none)
        );
    }

    #[test]
    fn a_timer_is_no_rhythm_unless_the_test_asks_for_no_spread() {
        let table = Table::new();
        // Every five seconds, a few milliseconds early or late, with a
        // delay of the network once in a while.
        let pauses: Vec<u64> = (0..300)
            .map(|n| match n % 50 {
                49 => 7_500,
                _ => 4_990 + (n * 7) % 20,
            })
            .collect();
        let said = serial(&table, 7, 1_000, &pauses, &test());
        assert!(said.iter().all(Option::is_none));
        // The same timer under a test that counts every pause.
        let any = Test::new(12, 500, 60_000, 0);
        let said = serial(&table, 8, 1_000, &pauses, &any);
        assert!(said[..11].iter().all(Option::is_none));
        assert!(said[11..].iter().all(Option::is_some));
    }

    #[test]
    fn a_long_silence_starts_anew_and_what_does_not_fit_halves() {
        let (table, test) = (Table::new(), test());
        let said = serial(&table, 7, 1_000, &thinking(20), &test);
        let before = said[19].unwrap();
        assert_eq!(before.run, 20);
        // A request while another is answered: half of it is left, and
        // that is below the twelve.
        let now = 1_000 + 100 + thinking(20).iter().map(|p| p + 100).sum::<u64>();
        assert_eq!(table.observe(7, now - 50, now + 100, &test), None);
        // Two more pauses and the count is twelve again: ten and two.
        let said = serial_on(&table, 7, now + 3_100, &[5_500], &test);
        assert_eq!(said[0], None);
        assert_eq!(said[1].map(|seen| seen.run), Some(12));
        // A silence of more than the longest pause: nothing is left. The
        // request after the silence starts the count, so the twelfth
        // pause after it is the first that has the rhythm again.
        let later = now + 3_200 + 5_600 + 60_001;
        let said = serial_on(&table, 7, later, &thinking(12), &test);
        assert!(said[..12].iter().all(Option::is_none), "{said:?}");
        assert_eq!(said[12].map(|seen| seen.run), Some(12));
    }

    /// As [`serial`] for a client that the table knows: the first request
    /// begins at `from`, with whatever pause that is, and what the table
    /// said at it comes first.
    fn serial_on(
        table: &Table,
        key: u64,
        from: u64,
        pauses: &[u64],
        test: &Test,
    ) -> Vec<Option<Seen>> {
        let mut at = from;
        let mut said = vec![table.observe(key, at, at + 100, test)];
        at += 100;
        for pause in pauses {
            at += pause;
            said.push(table.observe(key, at, at + 100, test));
            at += 100;
        }
        said
    }

    #[test]
    fn the_count_stays_within_its_cap_and_keeps_the_share_of_its_varied_pauses() {
        let (table, test) = (Table::new(), test());
        let said = serial(&table, 7, 1_000, &thinking(5_000), &test);
        let runs: Vec<u16> = said.iter().flatten().map(|seen| seen.run).collect();
        assert!(runs.iter().all(|run| *run < CAP), "{:?}", runs.iter().max());
        assert_eq!(said.iter().filter(|seen| seen.is_none()).count(), 11);
        assert!(said.iter().flatten().all(|seen| seen.varied <= seen.run));
    }

    #[test]
    fn a_flood_of_clients_takes_no_more_than_the_table_and_leaves_a_client_with_a_rhythm() {
        let (table, test) = (Table::new(), test());
        let said = serial(&table, 7, 1_000, &thinking(12), &test);
        assert!(said[11].is_some());
        let now = 1_000 + 100 + thinking(12).iter().map(|p| p + 100).sum::<u64>();
        // Eight clients for every slot, each with one request, all within
        // the time of one sitting.
        for key in 0..(CELLS as u64 * 8) {
            table.observe(1_000_000 + key, now, now + 10, &test);
        }
        let stats = table.stats();
        assert_eq!(stats.used, CELLS);
        assert!(stats.evicted >= CELLS as u64 * 6, "{stats:?}");
        // The client with the rhythm is still counted on.
        let seen = table.observe(7, now + 3_000, now + 3_100, &test);
        assert_eq!(seen.map(|seen| seen.run), Some(13));
    }

    #[test]
    fn a_proxy_of_a_fleet_asks_for_its_part_and_a_test_has_its_least() {
        let whole = Test::new(12, 500, 60_000, 30);
        assert_eq!(whole.divided(1), whole);
        assert_eq!(whole.divided(2), Test::new(6, 500, 120_000, 30));
        assert_eq!(whole.divided(8).run, MIN_RUN);
        assert_eq!(Test::new(1, 0, 0, 30), Test::new(MIN_RUN, 1, 1, 30));
        // A key of zero is nobody.
        assert_eq!(Table::new().observe(0, 1, 2, &whole), None);
        // An answer that ends before its request began counts as ended
        // then: the clock of the caller is trusted for nothing more.
        let table = Table::new();
        assert_eq!(table.observe(7, 1_000, 10, &whole), None);
        assert_eq!(table.observe(7, 900, 950, &whole), None);
    }
}
