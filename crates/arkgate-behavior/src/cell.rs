//! The entity cell: the state of one key.

use crate::{DistinctSet, Hashed, Score, Tick, Window};

/// The bytes of one entity cell, with every signal of this stage in it.
pub const CELL_BYTES: usize = 672;

/// The number of scores that the signals of this stage feed.
pub const SCORES: usize = 3;

/// The index of the `auth` score in the arrays of a [`Cell`].
pub const AUTH: usize = 0;
/// The index of the `bot` score.
pub const BOT: usize = 1;
/// The index of the `recon` score.
pub const RECON: usize = 2;

/// The number of signals: `auth-failure-burst`, `credential-stuffing`,
/// `enumeration`, `sequential-id`, `object-probing`, `object-spread`,
/// `identity-change`, `unusual-order`, `route-sweep`, `input-probing`,
/// `access-probing` and `parameter-probing`, in this order.
pub const SIGNALS: usize = 12;

/// The different routes of a visit that a cell remembers.
pub const TRAIL: usize = 4;

/// The stage of one score.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Level {
    /// The stage. Zero is no stage.
    pub level: u8,
    /// The entries into the same stage within the probation of the policy.
    pub strikes: u8,
    /// The tick at which the stage ends at the latest. The table keeps a
    /// cell with a stage above zero until this tick, see
    /// [`Cell::pin_until`].
    pub until: Tick,
    /// The tick at which the stage was entered.
    pub entered: Tick,
}

/// The state of one entity. Its size is fixed and nothing in it is allocated.
///
/// The key and the time of the last touch belong to the table, so a caller
/// can read them but not change them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    key: Hashed,
    touched: Tick,
    /// Failed logins over 5 minutes, for `auth-failure-burst`.
    pub failures: Window,
    /// Successful logins over 5 minutes, for `auth-failure-burst`.
    pub successes: Window,
    /// Failed logins over 10 minutes, for `credential-stuffing`.
    pub stuffing: Window,
    /// Answers `404` and `405` over 5 minutes, for `enumeration`.
    pub not_found: Window,
    /// The accounts of the failed logins, for `credential-stuffing`.
    pub accounts: DistinctSet,
    /// The paths of the answers `404` and `405`, for `enumeration`.
    pub paths: DistinctSet,
    /// Requests with an object ID that is a number, for `sequential-id`.
    pub numbered: Window,
    /// Those of them that were one above or one below the number before.
    pub steps: Window,
    /// Answers that refused an object or did not find it, for
    /// `object-probing`.
    pub denied: Window,
    /// Requests with an object ID, for `object-spread`.
    pub objects: Window,
    /// The IDs of the refused and missing objects, for `object-probing`.
    pub denied_ids: DistinctSet,
    /// The IDs of the requests, for `object-spread`.
    pub object_ids: DistinctSet,
    /// Requests of a subject, for `identity-change`. Only the cell of a
    /// subject counts them.
    pub sightings: Window,
    /// The networks that those requests came from.
    pub networks: DistinctSet,
    /// The number of the last object ID, as its high and its low half. Two
    /// halves keep the cell at the alignment of its windows.
    pub last_id: [u32; 2],
    /// The route of that number plus one. Zero: there was none yet.
    pub last_route: u16,
    /// Requests on a route of the order, for `unusual-order`.
    pub hops: Window,
    /// Those of them that were out of order.
    pub strays: Window,
    /// The last different routes of the order that the client asked for,
    /// newest first, each as its place plus one. Zero: none.
    pub trail: [u8; TRAIL],
    /// The tick of the newest of them.
    pub trail_at: Tick,
    /// The mark of the order that the places of `trail` belong to. Zero:
    /// none yet.
    pub trail_mark: u16,
    /// Requests on a route that the block counts, for `route-sweep`. The cell of a network does not count them.
    pub visits: Window,
    /// The routes of those requests, one bit for each.
    pub visited: DistinctSet,
    /// Answers that refuse what the request sent, for `input-probing`.
    pub refusals: Window,
    /// The routes of those answers, one bit for each.
    pub refused_on: DistinctSet,
    /// Answers `403` on a route with the role `api`, for `access-probing`.
    pub forbidden: Window,
    /// The paths of those answers.
    pub forbidden_paths: DistinctSet,
    /// Names of query parameters, for `parameter-probing`.
    pub names: Window,
    /// Those names.
    pub name_set: DistinctSet,
    /// The scores, by [`AUTH`], [`BOT`] and [`RECON`].
    pub scores: [Score; SCORES],
    /// The tick up to which each score is decayed. [`Score::decay`] says by
    /// how much to move it.
    pub decayed: [Tick; SCORES],
    /// The stage of each score.
    pub levels: [Level; SCORES],
    /// One byte per signal: 1 when it has fired in the newest bucket of
    /// its window, which is its cooldown.
    pub fired: [u8; SIGNALS],
}

const _: () = assert!(size_of::<Level>() == 12);
const _: () = assert!(size_of::<Cell>() == CELL_BYTES);

impl Cell {
    /// An empty cell for `key` that is touched at `now`.
    pub const fn new(key: Hashed, now: Tick) -> Self {
        Self {
            key,
            touched: now,
            failures: Window::new(),
            successes: Window::new(),
            stuffing: Window::new(),
            not_found: Window::new(),
            accounts: DistinctSet::new(),
            paths: DistinctSet::new(),
            numbered: Window::new(),
            steps: Window::new(),
            denied: Window::new(),
            objects: Window::new(),
            denied_ids: DistinctSet::new(),
            object_ids: DistinctSet::new(),
            sightings: Window::new(),
            networks: DistinctSet::new(),
            last_id: [0; 2],
            last_route: 0,
            hops: Window::new(),
            strays: Window::new(),
            trail: [0; TRAIL],
            trail_at: 0,
            trail_mark: 0,
            visits: Window::new(),
            visited: DistinctSet::new(),
            refusals: Window::new(),
            refused_on: DistinctSet::new(),
            forbidden: Window::new(),
            forbidden_paths: DistinctSet::new(),
            names: Window::new(),
            name_set: DistinctSet::new(),
            scores: [Score::new(0); SCORES],
            decayed: [now; SCORES],
            levels: [Level {
                level: 0,
                strikes: 0,
                until: 0,
                entered: 0,
            }; SCORES],
            fired: [0; SIGNALS],
        }
    }

    /// The keyed hash of the entity kind and value.
    pub const fn key(&self) -> &Hashed {
        &self.key
    }

    /// The tick of the last observation.
    pub const fn touched(&self) -> Tick {
        self.touched
    }

    pub(crate) const fn touch(&mut self, now: Tick) {
        self.touched = now;
    }

    /// The tick up to which the table must keep the cell: the latest end of
    /// a stage above zero that has not ended at `now`.
    pub fn pin_until(&self, now: Tick) -> Option<Tick> {
        let held = |level: &&Level| level.level > 0 && level.until > now;
        self.levels.iter().filter(held).map(|l| l.until).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_cell_is_empty_and_not_pinned() {
        let cell = Cell::new(Hashed::from_bytes([7; 16]), 40);
        assert_eq!((cell.key().as_bytes(), cell.touched()), (&[7; 16], 40));
        assert_eq!(cell.decayed, [40; SCORES]);
        assert_eq!(cell.pin_until(0), None);
    }

    #[test]
    fn the_pin_is_the_latest_end_of_a_running_stage() {
        let mut cell = Cell::new(Hashed::from_bytes([7; 16]), 0);
        // A stage of zero pins nothing, whatever its end is.
        cell.levels[AUTH].until = 900;
        assert_eq!(cell.pin_until(0), None);
        cell.levels[BOT] = Level {
            level: 1,
            until: 50,
            ..Level::default()
        };
        cell.levels[RECON] = Level {
            level: 3,
            until: 70,
            ..Level::default()
        };
        assert_eq!(cell.pin_until(0), Some(70));
        assert_eq!(cell.pin_until(49), Some(70));
        assert_eq!(cell.pin_until(69), Some(70));
        // A stage has ended at its own tick.
        assert_eq!(cell.pin_until(70), None);
        assert_eq!(cell.pin_until(u32::MAX), None);
    }
}
