//! The score of a cell and its decay.

use std::num::NonZeroU32;

/// The factors of the decay within one half-life, as parts of 65,536.
///
/// Entry `i` is `2^(-i/16)`, rounded to the nearest integer.
pub const DECAY: [u32; 16] = [
    65_536, 62_757, 60_097, 57_549, 55_109, 52_773, 50_535, 48_393, 46_341, 44_376, 42_495, 40_693,
    38_968, 37_316, 35_734, 34_219,
];

/// A score from 0 to [`Score::MAX`]. Nothing in it is a float.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Score(u16);

const _: () = assert!(size_of::<Score>() == 2);

impl Score {
    /// The highest score.
    pub const MAX: u16 = 1000;

    /// A score of `value`, or of [`Score::MAX`] when `value` is above it.
    pub const fn new(value: u16) -> Self {
        Self(if value > Self::MAX { Self::MAX } else { value })
    }

    /// The number, from 0 to [`Score::MAX`].
    pub const fn get(self) -> u16 {
        self.0
    }

    /// `min(1000, score + contribution)`. Decay the score first.
    #[must_use]
    pub const fn add(self, contribution: u16) -> Self {
        Self::new(self.0.saturating_add(contribution))
    }

    /// Decays the score for `elapsed` ticks and says how many ticks that used.
    ///
    /// Time is counted in steps of a sixteenth of the half-life, which is
    /// `half_life / 16` ticks rounded down and at least one tick. Sixteen
    /// steps are one right shift, and the steps that remain are one factor of
    /// [`DECAY`]. A half-life that is not a multiple of 16 ticks is therefore
    /// shortened to the multiple below it, and one under 16 ticks acts as 16.
    ///
    /// The second value is the ticks of the whole steps. The caller must move
    /// its time of the last decay forward by that much and no further, so
    /// that the rest is counted by the next call. Done so, the number of
    /// steps over a span is the same however the span is split into calls,
    /// and a score that is touched often still decays. The scores of a split
    /// and an unsplit span can differ by rounding, by under 2 per call.
    ///
    /// The result is never above the score, never grows with `elapsed`, and
    /// is zero after ten half-lives.
    #[must_use]
    pub fn decay(self, elapsed: u32, half_life: NonZeroU32) -> (Self, u32) {
        let step = (half_life.get() / 16).max(1);
        let steps = elapsed / step;
        let halved = u32::from(self.0).checked_shr(steps / 16).unwrap_or(0);
        // At most 1000 * 65,536, which fits. The index is below 16.
        let value = (halved * DECAY[(steps % 16) as usize]) >> 16;
        (Self(value as u16), steps * step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;

    fn ticks(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    #[test]
    fn a_score_is_bounded_and_adds_saturate() {
        assert_eq!(Score::default().get(), 0);
        assert_eq!(Score::new(1000).get(), 1000);
        assert_eq!(Score::new(1001).get(), 1000);
        assert_eq!(Score::new(u16::MAX).get(), 1000);
        assert_eq!(Score::new(999).add(1).get(), 1000);
        assert_eq!(Score::new(999).add(2).get(), 1000);
        assert_eq!(Score::new(1000).add(u16::MAX).get(), 1000);
        assert_eq!(Score::new(0).add(u16::MAX).get(), 1000);
        assert_eq!(Score::new(40).add(2).get(), 42);
    }

    #[test]
    fn the_table_holds_the_sixteenth_roots() {
        for (i, factor) in DECAY.iter().enumerate() {
            let exact = 65_536.0 * 2f64.powf(-(i as f64) / 16.0);
            assert_eq!(*factor, exact.round() as u32);
        }
    }

    #[test]
    fn decay_at_each_bound() {
        let half_life = ticks(600 * 16);
        let full = Score::new(1000);
        assert_eq!(full.decay(0, half_life), (full, 0));
        assert_eq!(full.decay(599, half_life), (full, 0));
        assert_eq!(full.decay(600, half_life), (Score(957), 600));
        assert_eq!(full.decay(9_599, half_life), (Score(522), 9_000));
        assert_eq!(full.decay(9_600, half_life), (Score(500), 9_600));
        assert_eq!(full.decay(19_200, half_life), (Score(250), 19_200));
        assert_eq!(full.decay(9 * 9_600, half_life), (Score(1), 86_400));
        assert_eq!(full.decay(10 * 9_600, half_life), (Score(0), 96_000));
        assert_eq!(Score(0).decay(600, half_life), (Score(0), 600));
    }

    #[test]
    fn the_extremes_of_time_and_half_life_do_not_panic() {
        let full = Score::new(1000);
        // A half-life under 16 ticks acts as 16 ticks.
        assert_eq!(full.decay(16, ticks(1)), (Score(500), 16));
        assert_eq!(full.decay(u32::MAX, ticks(1)), (Score(0), u32::MAX));
        assert_eq!(full.decay(u32::MAX, ticks(864_000)).0, Score(0));
        assert_eq!(full.decay(u32::MAX, NonZeroU32::MAX).0, Score(500));
        // One minute is 600 ticks, which is shortened to 16 * 37.
        assert_eq!(full.decay(592, ticks(600)), (Score(500), 592));
    }

    #[test]
    fn decay_never_raises_never_grows_with_time_and_reaches_zero() {
        let mut rng = TestRng(7);
        for _ in 0..20_000 {
            let half_life = ticks(1 + rng.below(900_000) as u32);
            let step = (half_life.get() / 16).max(1);
            let score = Score::new(rng.below(1001) as u16);
            let early = rng.below(12 * u64::from(half_life.get())) as u32;
            let late = early + rng.below(u64::from(half_life.get())) as u32;
            let (first, used) = score.decay(early, half_life);
            let (second, _) = score.decay(late, half_life);
            assert!(second <= first && first <= score);
            assert!(used <= early && early - used < step);
            assert_eq!(score.decay(160 * step, half_life).0, Score(0));
            assert_eq!(score.decay(rng.next() as u32, half_life).1 % step, 0);
        }
    }

    #[test]
    fn a_split_span_uses_the_same_time_and_differs_only_by_rounding() {
        let mut rng = TestRng(11);
        for _ in 0..20_000 {
            let half_life = ticks(1 + rng.below(100_000) as u32);
            let start = Score::new(rng.below(1001) as u16);
            let (mut score, mut pending, mut used, mut span) = (start, 0u32, 0u32, 0u32);
            let calls = 1 + rng.below(8) as u32;
            for _ in 0..calls {
                let part = rng.below(u64::from(half_life.get())) as u32;
                span += part;
                pending += part;
                let (next, took) = score.decay(pending, half_life);
                assert!(next <= score);
                score = next;
                pending -= took;
                used += took;
            }
            let (whole, whole_used) = start.decay(span, half_life);
            assert_eq!(used, whole_used);
            assert!(score.get().abs_diff(whole.get()) < 2 * calls as u16);
        }
    }
}
