//! The tumbling window: every count over time.

use std::num::NonZeroU32;

use crate::Tick;

/// The number of buckets in a [`Window`].
pub const BUCKETS: usize = 6;

/// Six tumbling buckets and the number of the newest one.
///
/// A bucket is `width` ticks long and has the number `tick / width`. The value
/// of the window is the sum of the buckets that are at most five numbers older
/// than the current one, so it covers between five and six widths. Each bucket
/// saturates at `u16::MAX`.
///
/// The width is not stored. A window must be used with one width for its whole
/// life. Another width misplaces counts but cannot panic or grow anything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    buckets: [u16; BUCKETS],
    newest: u32,
}

const _: () = assert!(size_of::<Window>() == 16);

/// The place of a bucket number in the array.
fn slot(bucket: u32) -> usize {
    (bucket % BUCKETS as u32) as usize
}

impl Window {
    /// An empty window.
    pub const fn new() -> Self {
        Self {
            buckets: [0; BUCKETS],
            newest: 0,
        }
    }

    /// Moves the window to `now` and clears the buckets that it leaves behind.
    ///
    /// A `now` in a bucket that is not newer than the newest one changes
    /// nothing, so time that stands still or goes back is no movement. A jump
    /// of six buckets or more clears the window in one step.
    pub fn advance(&mut self, now: Tick, width: NonZeroU32) {
        let bucket = now / width;
        if bucket <= self.newest {
            return;
        }
        let gap = bucket - self.newest;
        if gap >= BUCKETS as u32 {
            self.buckets = [0; BUCKETS];
        } else {
            for step in 1..=gap {
                // `newest + step` is at most `bucket`, so it cannot overflow.
                self.buckets[slot(self.newest + step)] = 0;
            }
        }
        self.newest = bucket;
    }

    /// The number of the newest bucket that the window has moved to.
    pub const fn newest(&self) -> u32 {
        self.newest
    }

    /// Moves the window to `now` and adds `count` to the newest bucket.
    ///
    /// A count that arrives with an older tick lands in the newest bucket.
    pub fn add(&mut self, now: Tick, width: NonZeroU32, count: u16) {
        self.advance(now, width);
        let newest = &mut self.buckets[slot(self.newest)];
        *newest = newest.saturating_add(count);
    }

    /// The value of the window at `now`, without changing it.
    ///
    /// It is what [`Window::advance`] to `now` would leave. The most is
    /// `6 * u16::MAX`.
    pub fn sum(&self, now: Tick, width: NonZeroU32) -> u32 {
        let gap = (now / width).saturating_sub(self.newest);
        let live = (BUCKETS as u32).saturating_sub(gap);
        let newest = slot(self.newest);
        (0..live as usize)
            .map(|age| u32::from(self.buckets[(newest + BUCKETS - age) % BUCKETS]))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;

    const ONE: NonZeroU32 = NonZeroU32::new(1).unwrap();
    const TEN: NonZeroU32 = NonZeroU32::new(10).unwrap();

    #[test]
    fn counts_stay_for_six_buckets_and_then_leave() {
        let mut window = Window::new();
        window.add(0, TEN, 3);
        window.add(9, TEN, 4);
        window.add(10, TEN, 5);
        assert_eq!(window.sum(10, TEN), 12);
        // The bucket of ticks 0 to 9 is still inside at tick 59, not at 60.
        assert_eq!(window.sum(59, TEN), 12);
        assert_eq!(window.sum(60, TEN), 5);
        assert_eq!(window.sum(69, TEN), 5);
        assert_eq!(window.sum(70, TEN), 0);
        window.advance(60, TEN);
        assert_eq!(window.sum(60, TEN), 5);
    }

    #[test]
    fn a_bucket_saturates_and_the_sum_has_a_fixed_most() {
        let mut window = Window::new();
        for bucket in 0..BUCKETS as u32 {
            window.add(bucket, ONE, u16::MAX - 1);
            window.add(bucket, ONE, 1);
            assert_eq!(window.sum(bucket, ONE), (bucket + 1) * 65_535);
            window.add(bucket, ONE, 1);
            window.add(bucket, ONE, u16::MAX);
        }
        assert_eq!(window.sum(5, ONE), 6 * 65_535);
    }

    #[test]
    fn time_that_stands_still_or_goes_back_is_no_movement() {
        let mut window = Window::new();
        window.add(100, TEN, 1);
        let before = window;
        window.advance(100, TEN);
        window.advance(109, TEN);
        window.advance(0, TEN);
        assert_eq!(window, before);
        // A late count is kept, in the newest bucket.
        window.add(5, TEN, 2);
        assert_eq!(window.sum(5, TEN), 3);
        assert_eq!(window.sum(100, TEN), 3);
        assert_eq!(window.sum(159, TEN), 3);
        assert_eq!(window.sum(160, TEN), 0);
    }

    #[test]
    fn a_jump_of_any_size_clears_and_does_not_panic() {
        for target in [5, 6, 7, u32::MAX - 1, u32::MAX] {
            let mut window = Window::new();
            window.add(0, ONE, 9);
            assert_eq!(window.sum(target, ONE), if target == 5 { 9 } else { 0 });
            window.add(target, ONE, 1);
            assert_eq!(window.sum(target, ONE), if target == 5 { 10 } else { 1 });
            window.add(u32::MAX, ONE, 1);
            window.advance(u32::MAX, ONE);
            assert!(window.sum(u32::MAX, ONE) <= 11);
        }
        let mut wide = Window::new();
        wide.add(u32::MAX, NonZeroU32::MAX, 1);
        assert_eq!(wide.sum(u32::MAX, NonZeroU32::MAX), 1);
    }

    #[test]
    fn the_sum_never_exceeds_what_was_added() {
        let mut rng = TestRng(51);
        for _ in 0..500 {
            let width = NonZeroU32::new(1 + rng.below(40) as u32).unwrap();
            let mut window = Window::new();
            let (mut now, mut added) = (rng.below(1_000) as u32, 0u64);
            for _ in 0..200 {
                now = match rng.below(8) {
                    0 => now.saturating_sub(rng.below(300) as u32),
                    1 => now.saturating_add(rng.next() as u32),
                    _ => now.saturating_add(rng.below(60) as u32),
                };
                let count = if rng.below(4) == 0 {
                    u16::MAX
                } else {
                    rng.below(50) as u16
                };
                window.add(now, width, count);
                added += u64::from(count);
                let sum = window.sum(now, width);
                assert!(u64::from(sum) <= added && sum <= 6 * 65_535);
            }
        }
    }

    #[test]
    fn the_result_does_not_depend_on_how_a_span_is_split() {
        let mut rng = TestRng(3);
        for _ in 0..2_000 {
            let width = NonZeroU32::new(1 + rng.below(20) as u32).unwrap();
            let mut split = Window::new();
            let mut now = rng.below(500) as u32;
            for _ in 0..rng.below(12) {
                now += rng.below(30) as u32;
                split.add(now, width, rng.below(9) as u16);
            }
            let mut whole = split;
            let end = now + rng.below(200) as u32;
            assert_eq!(split.sum(end, width), {
                let mut moved = split;
                moved.advance(end, width);
                moved.sum(end, width)
            });
            for _ in 0..rng.below(6) {
                now += rng.below(u64::from(end - now) + 1) as u32;
                split.advance(now, width);
            }
            split.advance(end, width);
            whole.advance(end, width);
            assert_eq!(split, whole);
        }
    }
}
