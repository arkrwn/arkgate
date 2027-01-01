//! Arkgate behavior analysis across requests.
//!
//! This crate is pure. It has no I/O, no thread and no clock of its own: the
//! caller passes the time as a [`Tick`]. Every structure has a fixed size and
//! every counter saturates, so no input can make one grow or wrap. The
//! [`Table`] holds a fixed number of cells that it allocates once. See

pub mod campaign;
pub mod cell;
pub mod combined;
pub mod distinct;
pub mod given;
pub mod hash;
pub mod prompt;
pub mod replay;
pub mod rhythm;
pub mod score;
pub mod shape;
pub mod share;
pub mod signal;
pub mod table;
pub mod window;

pub use cell::{Cell, Level};
pub use distinct::{DistinctSet, Estimate};
pub use hash::{HashKey, Hashed};
pub use score::Score;
pub use signal::{Analyzer, Explored, Fired, Login, Names, Object, Observation, Verdict};
pub use table::{Shard, Stats, Table};
pub use window::Window;

/// A point on the monotonic clock of the process, in units of [`TICK_MS`].
///
/// A `u32` of such ticks wraps after about 13.6 years of one process. The
/// longest time in a compiled policy is 48 hours. The structures here never go
/// back in time: a tick that is smaller than one they have seen is treated as
/// no movement.
pub type Tick = u32;

/// The length of one [`Tick`] in milliseconds.
pub const TICK_MS: u32 = 100;

/// The limits that the policy compiler enforces are the ones that the
/// structures here can hold. A change on either side fails the build.
const _: () = {
    use arkgate_engine::ir::Behavior as Limits;

    assert!(Limits::TICK_MS == TICK_MS as u64);
    // A bucket is a sixth of a window and has at least one tick.
    assert!(Limits::MIN_WINDOW_TICKS as usize / window::BUCKETS >= 1);
    // A cell is idle after twice the longest window, far below the wrap.
    assert!(Limits::MAX_WINDOW_TICKS <= Tick::MAX / 4);
    // One bucket of a window is a `u16` that saturates.
    assert!(Limits::MAX_SAMPLES == u16::MAX as u32);
    assert!(Limits::MAX_DISTINCT == distinct::MAX_THRESHOLD as u32);
    assert!(distinct::MAX_THRESHOLD < distinct::LIMIT);
    assert!(Limits::MAX_SCORE == Score::MAX as u32);
    // A sixteenth of the shortest half-life is a step of at least one tick,
    // and the product in `Score::decay` fits a `u32`.
    assert!(Limits::MIN_HALF_LIFE_TICKS >= 16);
    assert!(Limits::MAX_HALF_LIFE_TICKS <= Limits::MAX_WINDOW_TICKS);
    assert!((Score::MAX as u64) * (score::DECAY[0] as u64) <= u32::MAX as u64);
    // The most that one firing adds is a `u16` below the top of a score.
    assert!(Limits::MAX_WEIGHT <= Score::MAX as u32);
    assert!(Limits::MAX_STAGES <= u8::MAX as usize);
    assert!(arkgate_engine::ir::BehaviorSignalId::ALL.len() == cell::SIGNALS);
    assert!(arkgate_engine::ir::BehaviorScoreId::ALL.len() == cell::SCORES);
};

/// SplitMix64, the seeded generator of the property tests.
#[cfg(test)]
pub(crate) struct TestRng(pub u64);

#[cfg(test)]
impl TestRng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value below `bound`, which must not be zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}
