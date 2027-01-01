//! The distinct set: how many different values an entity sent.

use std::num::NonZeroU32;

use crate::{Hashed, Tick};

/// The highest count that a [`DistinctSet`] reports.
pub const LIMIT: u16 = 250;

/// The highest threshold that a policy may put on a [`DistinctSet`]. Up to
/// this many distinct values a set does not read as saturated, so a
/// threshold up to here is met by a count and never by a full map. The
/// compiler refuses a higher one.
pub const MAX_THRESHOLD: u16 = 150;

/// The linear counting estimate for each number of set bits, 0 to 128.
///
/// Entry `n` is `128 * ln(128 / (128 - n))`, rounded to the nearest integer.
/// The last entry has no finite value and holds `u16::MAX`.
pub const ESTIMATE: [u16; 129] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 27, 28,
    29, 30, 32, 33, 34, 35, 37, 38, 40, 41, 42, 44, 45, 47, 48, 49, 51, 52, 54, 55, 57, 59, 60, 62,
    63, 65, 67, 68, 70, 72, 74, 75, 77, 79, 81, 83, 85, 87, 89, 91, 93, 95, 97, 99, 101, 104, 106,
    108, 110, 113, 115, 118, 120, 123, 126, 128, 131, 134, 137, 140, 143, 146, 149, 152, 155, 159,
    162, 166, 170, 174, 177, 182, 186, 190, 195, 199, 204, 209, 214, 220, 225, 231, 238, 244, 251,
    258, 266, 274, 283, 293, 303, 314, 326, 340, 355, 372, 392, 415, 444, 480, 532, 621, 65_535,
];

/// What a [`DistinctSet`] knows about the number of distinct values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Estimate {
    /// About this many, and at most [`LIMIT`].
    Count(u16),
    /// More than the set can tell apart. Treat it as "above [`LIMIT`]".
    Saturated,
}

/// Two generations of a 128 bit map and the number of the newest one.
///
/// A generation is `span` ticks long and has the number `tick / span`. A value
/// sets one bit in the newest generation. The estimate reads both, so it
/// covers between one and two spans. As with a window, time never goes back,
/// and the span is not stored and must stay the same.
///
/// The estimate is [`Estimate::Saturated`] from 110 set bits, where the table
/// passes [`LIMIT`], and so also when every bit is set. Below that the
/// standard error is under 10 percent of the true count. Near 250 distinct
/// values about half of all sets are saturated, and from 400 nearly all are.
/// The estimate of `n` values is never above `ESTIMATE[n]`, but it can be
/// above `n` itself: 20 values on 20 bits read as 22.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DistinctSet {
    maps: [[u8; 16]; 2],
    newest: u32,
}

const _: () = assert!(size_of::<DistinctSet>() == 36);

impl DistinctSet {
    /// An empty set.
    pub const fn new() -> Self {
        Self {
            maps: [[0; 16]; 2],
            newest: 0,
        }
    }

    /// Moves the set to `now`. One generation on, the older map is cleared
    /// and becomes the newest. Two or more on, both are cleared.
    pub fn advance(&mut self, now: Tick, span: NonZeroU32) {
        let generation = now / span;
        if generation <= self.newest {
            return;
        }
        if generation - self.newest > 1 {
            self.maps = [[0; 16]; 2];
        } else {
            self.maps[(generation % 2) as usize] = [0; 16];
        }
        self.newest = generation;
    }

    /// Moves the set to `now` and records one hashed value.
    pub fn insert(&mut self, now: Tick, span: NonZeroU32, value: &Hashed) {
        // Seven bits of a keyed hash, which a client cannot aim.
        self.insert_bit(now, span, value.as_bytes()[15]);
    }

    /// Moves the set to `now` and sets the bit `bit` of 128: the low seven
    /// bits count. For a value that its caller has given a bit already:
    /// seven bits of a keyed hash, or a small number that is counted
    /// exactly, one bit each, and then read with [`DistinctSet::bits`].
    pub fn insert_bit(&mut self, now: Tick, span: NonZeroU32, bit: u8) {
        self.advance(now, span);
        let bit = bit & 0x7f;
        self.maps[(self.newest % 2) as usize][usize::from(bit >> 3)] |= 1 << (bit & 7);
    }

    /// The number of set bits that are still valid at `now`, 0 to 128.
    pub fn bits(&self, now: Tick, span: NonZeroU32) -> u32 {
        let newest = &self.maps[(self.newest % 2) as usize];
        let older = &self.maps[((self.newest ^ 1) % 2) as usize];
        match (now / span).saturating_sub(self.newest) {
            0 => (newest.iter().zip(older))
                .map(|(a, b)| (a | b).count_ones())
                .sum(),
            1 => newest.iter().map(|a| a.count_ones()).sum(),
            _ => 0,
        }
    }

    /// The estimate at `now`, without changing the set.
    pub fn estimate(&self, now: Tick, span: NonZeroU32) -> Estimate {
        match ESTIMATE.get(self.bits(now, span) as usize) {
            Some(&count) if count <= LIMIT => Estimate::Count(count),
            _ => Estimate::Saturated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;

    const SPAN: NonZeroU32 = NonZeroU32::new(10).unwrap();

    fn bit(index: u8) -> Hashed {
        let mut bytes = [0xff; 16];
        bytes[15] = index;
        Hashed::from_bytes(bytes)
    }

    fn filled(bits: u8) -> DistinctSet {
        let mut set = DistinctSet::new();
        (0..bits).for_each(|index| set.insert(0, SPAN, &bit(index)));
        set
    }

    #[test]
    fn the_table_is_linear_counting() {
        for (n, entry) in ESTIMATE.iter().take(128).enumerate() {
            let exact = 128.0 * (128.0 / (128.0 - n as f64)).ln();
            assert_eq!(*entry, exact.round() as u16);
        }
        assert_eq!(ESTIMATE[128], u16::MAX);
        assert_eq!((ESTIMATE[109], ESTIMATE[110]), (244, 251));
    }

    #[test]
    fn the_estimate_at_each_bound() {
        assert_eq!(filled(0).estimate(0, SPAN), Estimate::Count(0));
        assert_eq!(filled(1).estimate(0, SPAN), Estimate::Count(1));
        assert_eq!(filled(20).estimate(0, SPAN), Estimate::Count(22));
        assert_eq!(filled(109).estimate(0, SPAN), Estimate::Count(244));
        assert_eq!(filled(110).estimate(0, SPAN), Estimate::Saturated);
        assert_eq!(filled(127).estimate(0, SPAN), Estimate::Saturated);
        // Every bit set, and then every value again.
        let mut full = filled(128);
        assert_eq!(
            (full.bits(0, SPAN), full.estimate(0, SPAN)),
            (128, Estimate::Saturated)
        );
        (0..=255).for_each(|index| full.insert(0, SPAN, &bit(index)));
        assert_eq!(
            (full.bits(0, SPAN), full.estimate(0, SPAN)),
            (128, Estimate::Saturated)
        );
        // The same value twice is one value, and only seven bits choose the place.
        let mut same = filled(1);
        same.insert(0, SPAN, &bit(128));
        assert_eq!(same.bits(0, SPAN), 1);
    }

    #[test]
    fn a_value_lives_for_two_generations() {
        let mut set = filled(3);
        set.insert(10, SPAN, &bit(3));
        set.insert(19, SPAN, &bit(0));
        assert_eq!(set.bits(19, SPAN), 4);
        assert_eq!(set.bits(20, SPAN), 2);
        assert_eq!(set.bits(30, SPAN), 0);
        // Time that goes back is no movement, and the value is kept.
        let before = set;
        set.advance(0, SPAN);
        assert_eq!(set, before);
        set.insert(0, SPAN, &bit(9));
        assert_eq!(set.bits(0, SPAN), 5);
        set.advance(20, SPAN);
        assert_eq!(set.bits(20, SPAN), 3);
        for far in [40, u32::MAX] {
            let mut jumped = set;
            jumped.advance(far, SPAN);
            assert_eq!((jumped.bits(far, SPAN), set.bits(far, SPAN)), (0, 0));
            jumped.insert(far, NonZeroU32::MAX, &bit(1));
            assert_eq!(jumped.estimate(far, SPAN), Estimate::Count(1));
        }
    }

    #[test]
    fn the_result_does_not_depend_on_how_a_span_is_split() {
        let mut rng = TestRng(29);
        for _ in 0..2_000 {
            let (mut split, mut now) = (DistinctSet::new(), rng.below(100) as u32);
            for _ in 0..rng.below(20) {
                now += rng.below(8) as u32;
                split.insert(now, SPAN, &bit(rng.next() as u8));
            }
            let (mut whole, end) = (split, now + rng.below(40) as u32);
            for _ in 0..rng.below(5) {
                now += rng.below(u64::from(end - now) + 1) as u32;
                split.advance(now, SPAN);
            }
            split.advance(end, SPAN);
            assert_eq!(whole.bits(end, SPAN), split.bits(end, SPAN));
            whole.advance(end, SPAN);
            assert_eq!(split, whole);
        }
    }

    #[test]
    fn the_estimate_is_within_the_stated_error_and_saturates_above() {
        let mut rng = TestRng(31);
        for distinct in [1u32, 2, 5, 10, 25, 50, 100, 150, 200, 250, 400, 1_000] {
            let (mut square, mut counted, rounds) = (0u64, 0u64, 400);
            for _ in 0..rounds {
                let mut set = DistinctSet::new();
                for _ in 0..distinct {
                    let value = Hashed::from_bytes(std::array::from_fn(|_| rng.next() as u8));
                    set.insert(0, SPAN, &value);
                    set.insert(0, SPAN, &value);
                }
                assert!(set.bits(0, SPAN) <= distinct);
                match set.estimate(0, SPAN) {
                    Estimate::Count(count) => {
                        assert!(count <= LIMIT && count <= ESTIMATE[distinct.min(128) as usize]);
                        square += u64::from(u32::from(count).abs_diff(distinct).pow(2));
                        counted += 1;
                    }
                    Estimate::Saturated => assert!(distinct > u32::from(MAX_THRESHOLD)),
                }
            }
            if distinct <= u32::from(MAX_THRESHOLD) {
                assert_eq!(counted, rounds);
            } else if distinct >= 400 {
                assert_eq!(counted, 0);
            }
            // The root of the mean squared error is under 10 percent, or under 1.
            let allowed = u64::from((distinct / 10).max(1).pow(2));
            assert!(
                square <= allowed * counted,
                "{distinct}: {square} / {counted}"
            );
        }
    }
}
