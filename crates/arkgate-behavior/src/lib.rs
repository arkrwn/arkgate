//! Arkgate behavior analysis across requests.
//!
//! This crate is pure. It has no I/O, no thread and no clock of its own: the
//! caller passes the time as a [`Tick`]. Every structure has a fixed size and
//! every counter saturates, so no input can make one grow or wrap. The
//! [`Table`] holds a fixed number of cells that it allocates once. See
//! `docs/adr/0051-behavior-analysis.md`.

pub mod cell;
pub mod distinct;
pub mod hash;
pub mod score;
pub mod table;
pub mod window;

pub use cell::{Cell, Level};
pub use distinct::{DistinctSet, Estimate};
pub use hash::{HashKey, Hashed};
pub use score::Score;
pub use table::{Shard, Stats, Table};
pub use window::Window;

/// A point on the monotonic clock of the process, in units of [`TICK_MS`].
///
/// A `u32` of such ticks lasts about 13 years. The structures here never go
/// back in time: a tick that is smaller than one they have seen is treated as
/// no movement.
pub type Tick = u32;

/// The length of one [`Tick`] in milliseconds.
pub const TICK_MS: u32 = 100;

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
