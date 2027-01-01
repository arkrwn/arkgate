//! Per endpoint outlier detection, section 5 and stage 4.
//!
//! A pool with an `outlier` line keeps one record per endpoint: failures in
//! a row, the end of an ejection and how many ejections in a row it had.
//! Time is passed in by the caller, so the state machine is driven by a
//! test with its own clock. The state is one mutex per pool and exists only
//! for a pool whose file asks for it.
use super::model::Pool;
use std::{net::SocketAddr, sync::Mutex, sync::MutexGuard};

/// Most ejected addresses a pool remembers.
pub const REMEMBERED: usize = 32;
const STATUSES: [u16; 3] = [502, 503, 504];

/// A change of an endpoint's state, for the log and the ejection counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// The endpoint was ejected after its failures in a row.
    Ejected,
    /// An ejection was refused by the share cap.
    Capped,
    /// A half-open trial succeeded and the endpoint is usable again.
    Closed,
}

impl Change {
    /// The `cause` label of the ejection metric, when this change counts one.
    pub fn metric_cause(self) -> Option<&'static str> {
        match self {
            Self::Ejected => Some("outlier"),
            Self::Capped => Some("capped"),
            Self::Closed => None,
        }
    }

    /// The state named in the log, when this change is one.
    pub fn log_state(self) -> Option<&'static str> {
        match self {
            Self::Ejected => Some("ejected"),
            Self::Capped => None,
            Self::Closed => Some("usable"),
        }
    }
}

/// What the selection may do with an endpoint now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Usable,
    HalfOpen,
    Ejected,
    TrialBusy,
}

#[derive(Clone, Copy, Debug)]
struct Policy {
    failures: u32,
    eject_ms: u64,
    max_eject_ms: u64,
    max_share: u32,
    timeouts: bool,
    statuses: [bool; 3],
}

impl Policy {
    fn of(pool: &Pool) -> Option<Self> {
        let o = pool.outlier.as_ref()?;
        let statuses = STATUSES.map(|status| pool.outlier_status.contains(&status));
        Some(Self {
            failures: o.failures,
            eject_ms: u64::from(o.eject) * 1000,
            max_eject_ms: u64::from(o.max_eject) * 1000,
            max_share: o.max_share,
            timeouts: o.timeouts,
            statuses,
        })
    }

    /// Whether a status counts as a failure.
    fn status_failure(&self, status: u16) -> bool {
        STATUSES
            .iter()
            .position(|value| *value == status)
            .is_some_and(|at| self.statuses[at])
    }

    /// The most endpoints that may be ejected at one time. Rounded down,
    /// and never the last endpoint of the pool.
    fn cap(&self, places: usize) -> usize {
        if places == 0 {
            return 0;
        }
        (places.saturating_mul(self.max_share as usize) / 100).min(places - 1)
    }

    /// Seconds of an ejection round, capped by `max-eject`.
    fn eject_for(&self, round: u32) -> u64 {
        self.eject_ms
            .saturating_mul(u64::from(round.max(1)))
            .min(self.max_eject_ms)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Endpoint {
    failures: u32,
    ejected_until: u64,
    rounds: u32,
    trial: bool,
}

impl Endpoint {
    fn availability(&self, now: u64) -> Availability {
        if self.ejected_until == 0 {
            Availability::Usable
        } else if now < self.ejected_until {
            Availability::Ejected
        } else if self.trial {
            Availability::TrialBusy
        } else {
            Availability::HalfOpen
        }
    }

    fn state(&self, now: u64) -> EndpointState {
        if self.ejected_until == 0 {
            EndpointState::Usable
        } else if now < self.ejected_until {
            EndpointState::Ejected
        } else {
            EndpointState::HalfOpen
        }
    }
}

/// The three states that stage 4 can show. `Unhealthy` belongs to health
/// checks in a later stage and is always zero here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub usable: usize,
    pub ejected: usize,
    pub half_open: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndpointState {
    Usable,
    Ejected,
    HalfOpen,
}

#[derive(Clone, Copy, Debug)]
struct Remembered {
    address: SocketAddr,
    until: u64,
    rounds: u32,
}

pub(super) struct Inner {
    places: Box<[Endpoint]>,
    addresses: Box<[SocketAddr]>,
    /// One bit for each place without an endpoint. Only a pool with a `dns`
    /// line has such places.
    vacant: u32,
    remembered: [Option<Remembered>; REMEMBERED],
}

impl Inner {
    fn new(addresses: Box<[SocketAddr]>) -> Self {
        let places = vec![Endpoint::default(); addresses.len()].into_boxed_slice();
        Self {
            places,
            addresses,
            vacant: 0,
            remembered: [None; REMEMBERED],
        }
    }

    fn is_vacant(&self, at: usize) -> bool {
        self.vacant & super::retry::bit(at) != 0
    }

    /// The places that have an endpoint.
    fn seated(&self) -> usize {
        self.places.len() - self.vacant.count_ones() as usize
    }

    pub(super) fn availability(&self, at: usize, now: u64) -> Availability {
        self.places
            .get(at)
            .map_or(Availability::Ejected, |place| place.availability(now))
    }

    /// Claims a half-open trial for endpoint `at` when it is free. Returns
    /// whether this request holds a trial.
    pub(super) fn acquire(&mut self, at: usize, now: u64) -> Option<bool> {
        let place = self.places.get_mut(at)?;
        match place.availability(now) {
            Availability::Usable => Some(false),
            Availability::HalfOpen => {
                place.trial = true;
                Some(true)
            }
            Availability::Ejected | Availability::TrialBusy => None,
        }
    }

    fn release_trial(&mut self, at: usize) {
        if let Some(place) = self.places.get_mut(at) {
            place.trial = false;
        }
    }

    fn remember(&mut self, address: SocketAddr, until: u64, rounds: u32, now: u64) {
        if let Some(entry) = self
            .remembered
            .iter_mut()
            .flatten()
            .find(|e| e.address == address)
        {
            entry.until = until;
            entry.rounds = rounds;
            return;
        }
        if let Some(entry) = self
            .remembered
            .iter_mut()
            .flatten()
            .find(|e| e.until <= now)
        {
            *entry = Remembered {
                address,
                until,
                rounds,
            };
            return;
        }
        if let Some(slot) = self.remembered.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(Remembered {
                address,
                until,
                rounds,
            });
            return;
        }
        // The table is full. Replace the address whose ejection ends first.
        if let Some(slot) = self
            .remembered
            .iter_mut()
            .min_by_key(|slot| slot.map_or(u64::MAX, |entry| entry.until))
        {
            *slot = Some(Remembered {
                address,
                until,
                rounds,
            });
        }
    }

    fn forget(&mut self, address: SocketAddr) {
        for slot in &mut self.remembered {
            if slot.is_some_and(|entry| entry.address == address) {
                *slot = None;
            }
        }
    }

    #[cfg(test)]
    fn remembered(&self) -> usize {
        self.remembered.iter().flatten().count()
    }
}

/// The outlier state of one pool.
pub struct Tracker {
    policy: Policy,
    inner: Mutex<Inner>,
}

impl Tracker {
    /// Reads the line of a pool that has one. A pool without `outlier` has
    /// no tracker and takes the path without outlier state.
    pub fn of(pool: &Pool) -> Option<Self> {
        let policy = Policy::of(pool)?;
        let addresses = pool
            .endpoints
            .iter()
            .map(|endpoint| endpoint.address)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let mut inner = Inner::new(addresses);
        if let Some(dns) = &pool.dns {
            // As many places as an answer may bring, all without an
            // endpoint until the first answer.
            let places = dns.max as usize;
            let nowhere = SocketAddr::from(([0, 0, 0, 0], 0));
            inner = Inner::new(vec![nowhere; places].into_boxed_slice());
            inner.vacant = super::retry::bits(places);
        }
        Some(Self {
            policy,
            inner: Mutex::new(inner),
        })
    }

    /// Gives place `at` to another address, or to none. The state of the
    /// endpoint before is dropped. An ejection of the new address that is
    /// still running goes on, with its rounds, so that an address that
    /// leaves an answer and comes back is not usable sooner for it.
    pub fn seat(&self, at: usize, address: Option<SocketAddr>, now: u64) {
        let mut inner = self.lock();
        let known = address.and_then(|address| {
            let same = |entry: &&Remembered| entry.address == address && entry.until > now;
            inner.remembered.iter().flatten().find(same).copied()
        });
        let Some(place) = inner.places.get_mut(at) else {
            return;
        };
        *place = known.map_or_else(Endpoint::default, |entry| Endpoint {
            failures: 0,
            ejected_until: entry.until,
            rounds: entry.rounds,
            trial: false,
        });
        let bit = super::retry::bit(at);
        match address {
            Some(address) => {
                if let Some(slot) = inner.addresses.get_mut(at) {
                    *slot = address;
                }
                inner.vacant &= !bit;
            }
            None => inner.vacant |= bit,
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub fn timeouts(&self) -> bool {
        self.policy.timeouts
    }

    /// Records a response from the endpoint. A named status is a failure;
    /// any other response is a success.
    pub fn response(&self, at: usize, now: u64, status: u16, trial: bool) -> Option<Change> {
        if self.policy.status_failure(status) {
            self.failure(at, now, trial)
        } else {
            self.success(at, now, trial)
        }
    }

    /// A failed or timed out connection attempt.
    pub fn connect_failed(&self, at: usize, now: u64, trial: bool) -> Option<Change> {
        self.failure(at, now, trial)
    }

    /// A closed or reset connection before an answer on a new connection.
    pub fn closed(&self, at: usize, now: u64, trial: bool) -> Option<Change> {
        self.failure(at, now, trial)
    }

    /// A read timeout, counted only when `timeouts=#true`.
    pub fn timed_out(&self, at: usize, now: u64, trial: bool) -> Option<Change> {
        if self.policy.timeouts {
            self.failure(at, now, trial)
        } else {
            None
        }
    }

    /// Releases a half-open trial that ended without a counted outcome.
    pub fn release_trial(&self, at: usize) {
        self.lock().release_trial(at);
    }

    /// The state of each endpoint in the order of the pool, as the word of
    /// the gauge of endpoints.
    pub fn words(&self, now: u64) -> Vec<&'static str> {
        let inner = self.lock();
        inner
            .places
            .iter()
            .map(|place| match place.state(now) {
                EndpointState::Usable => "usable",
                EndpointState::Ejected => "ejected",
                EndpointState::HalfOpen => "half_open",
            })
            .collect()
    }

    pub fn counts(&self, now: u64) -> Counts {
        let inner = self.lock();
        let mut counts = Counts {
            usable: 0,
            ejected: 0,
            half_open: 0,
        };
        for (at, place) in inner.places.iter().enumerate() {
            if inner.is_vacant(at) {
                continue;
            }
            match place.state(now) {
                EndpointState::Usable => counts.usable += 1,
                EndpointState::Ejected => counts.ejected += 1,
                EndpointState::HalfOpen => counts.half_open += 1,
            }
        }
        counts
    }

    fn success(&self, at: usize, now: u64, trial: bool) -> Option<Change> {
        let mut inner = self.lock();
        if trial && let Some(place) = inner.places.get_mut(at) {
            place.trial = false;
        }
        let address;
        let changed;
        {
            let place = inner.places.get_mut(at)?;
            if place.ejected_until == 0 {
                place.failures = 0;
                place.rounds = 0;
                place.trial = false;
                return None;
            }
            if now < place.ejected_until {
                // A request that started before the ejection finished after
                // it. It does not undo the ejection.
                return None;
            }
            if !trial {
                // Only the one half-open trial can close an ejection.
                return None;
            }
            place.ejected_until = 0;
            place.failures = 0;
            place.rounds = 0;
            place.trial = false;
            address = inner.addresses.get(at).copied();
            changed = Change::Closed;
        }
        if let Some(address) = address {
            inner.forget(address);
        }
        Some(changed)
    }

    fn failure(&self, at: usize, now: u64, trial: bool) -> Option<Change> {
        let mut inner = self.lock();
        if trial && let Some(place) = inner.places.get_mut(at) {
            place.trial = false;
        }
        // The share is of the endpoints that the pool has now.
        let places = inner.seated();
        let cap = self.policy.cap(places);
        let (address, candidate, already_ejected, expired, current_rounds, before) = {
            let place = inner.places.get(at)?;
            (
                inner.addresses.get(at).copied(),
                place.ejected_until != 0 && now >= place.ejected_until,
                place.ejected_until != 0 && now < place.ejected_until,
                place.ejected_until != 0 && now >= place.ejected_until,
                place.rounds,
                place.failures,
            )
        };
        if already_ejected {
            return None;
        }
        if candidate && expired {
            if !trial {
                return None;
            }
            let round = current_rounds.saturating_add(1).max(1);
            let until = now.saturating_add(self.policy.eject_for(round));
            let place = inner.places.get_mut(at)?;
            place.rounds = round;
            place.ejected_until = until;
            place.failures = 0;
            place.trial = false;
            if let Some(address) = address {
                inner.remember(address, until, round, now);
            }
            return Some(Change::Ejected);
        }
        let reached;
        {
            let place = inner.places.get_mut(at)?;
            if place.failures < self.policy.failures {
                place.failures += 1;
            }
            reached = place.failures >= self.policy.failures;
        }
        if !reached {
            return None;
        }
        let ejected = inner
            .places
            .iter()
            .filter(|place| place.ejected_until != 0)
            .count();
        if ejected < cap {
            let until = now.saturating_add(self.policy.eject_for(1));
            let place = inner.places.get_mut(at)?;
            place.failures = 0;
            place.rounds = 1;
            place.ejected_until = until;
            place.trial = false;
            if let Some(address) = address {
                inner.remember(address, until, 1, now);
            }
            return Some(Change::Ejected);
        }
        if before < self.policy.failures {
            return Some(Change::Capped);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::model::tests::parse;

    fn setup(outlier: &str, statuses: &str, endpoints: usize) -> (Tracker, Box<[SocketAddr]>) {
        let lines: String = (0..endpoints)
            .map(|at| format!(" endpoint \"10.20.0.{}:80\"\n", at + 1))
            .collect();
        let text = format!("upstream name=\"app\" {{\n{lines} outlier {outlier}\n{statuses} }}");
        let cfg = parse(&text).unwrap();
        let pool = &cfg.pools[0];
        let tracker = Tracker::of(pool).unwrap();
        let addresses = pool
            .endpoints
            .iter()
            .map(|e| e.address)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        (tracker, addresses)
    }

    #[test]
    fn failures_at_the_threshold_eject_for_the_eject_time() {
        let (tracker, _) = setup("failures=3 eject=2 max-eject=5 max-share=50", "", 2);
        for _ in 0..2 {
            assert_eq!(tracker.closed(0, 1_000, false), None);
        }
        assert_eq!(
            tracker.connect_failed(0, 1_000, false),
            Some(Change::Ejected)
        );
        assert_eq!(tracker.counts(1_000).ejected, 1);
        assert_eq!(tracker.lock().availability(0, 2_999), Availability::Ejected);
        assert_eq!(
            tracker.lock().availability(0, 3_000),
            Availability::HalfOpen
        );
        assert_eq!(tracker.counts(3_000).half_open, 1);
    }

    #[test]
    fn a_half_open_trial_is_one_at_a_time_and_closes_or_ejects_longer() {
        let (tracker, _) = setup("failures=1 eject=2 max-eject=5 max-share=50", "", 2);
        assert_eq!(tracker.connect_failed(0, 0, false), Some(Change::Ejected));
        assert_eq!(tracker.lock().acquire(0, 2_000), Some(true));
        assert_eq!(tracker.lock().acquire(0, 2_000), None);
        // A trial that closes is usable again and forgets the rounds.
        assert_eq!(tracker.response(0, 2_000, 200, true), Some(Change::Closed));
        assert_eq!(tracker.lock().acquire(0, 2_000), Some(false));
        assert_eq!(tracker.counts(2_000).usable, 2);
        // A failed trial ejects for longer, up to max-eject.
        assert_eq!(
            tracker.connect_failed(0, 2_000, false),
            Some(Change::Ejected)
        );
        assert_eq!(tracker.lock().acquire(0, 4_000), Some(true));
        assert_eq!(
            tracker.connect_failed(0, 4_000, true),
            Some(Change::Ejected)
        );
        assert_eq!(tracker.lock().availability(0, 7_999), Availability::Ejected);
        assert_eq!(tracker.lock().acquire(0, 8_000), Some(true));
        assert_eq!(
            tracker.connect_failed(0, 8_000, true),
            Some(Change::Ejected)
        );
        // The third ejection would be six seconds, capped at five.
        assert_eq!(
            tracker.lock().availability(0, 12_999),
            Availability::Ejected
        );
        assert_eq!(
            tracker.lock().availability(0, 13_000),
            Availability::HalfOpen
        );
    }

    #[test]
    fn the_share_cap_holds_and_a_pool_of_one_is_never_emptied() {
        let (tracker, _) = setup("failures=1 eject=10 max-eject=30 max-share=50", "", 4);
        for at in 0..2 {
            assert_eq!(tracker.connect_failed(at, 0, false), Some(Change::Ejected));
        }
        // Two of four may be ejected; the third reaches the cap.
        assert_eq!(tracker.connect_failed(2, 0, false), Some(Change::Capped));
        assert_eq!(tracker.counts(0).ejected, 2);
        assert_eq!(tracker.counts(0).usable, 2);
        // The next failure of the same endpoint does not count capped again.
        assert_eq!(tracker.connect_failed(2, 0, false), None);

        let (single, _) = setup("failures=1 eject=10 max-eject=30 max-share=100", "", 1);
        assert_eq!(single.connect_failed(0, 0, false), Some(Change::Capped));
        assert_eq!(single.counts(0).usable, 1);
        assert_eq!(single.counts(0).ejected, 0);
    }

    #[test]
    fn only_named_statuses_and_configured_timeouts_count() {
        let (tracker, _) = setup(
            "failures=1 eject=10 max-eject=30 max-share=50 timeouts=#false",
            "outlier-status 503",
            2,
        );
        assert_eq!(tracker.response(0, 0, 502, false), None);
        assert_eq!(tracker.response(0, 0, 503, false), Some(Change::Ejected));
        // Timeouts are off by default.
        let (tracker, _) = setup("failures=1 eject=10 max-eject=30 max-share=50", "", 2);
        assert_eq!(tracker.timed_out(0, 0, false), None);
        let (tracker, _) = setup(
            "failures=1 eject=10 max-eject=30 max-share=50 timeouts=#true",
            "",
            2,
        );
        assert_eq!(tracker.timed_out(0, 0, false), Some(Change::Ejected));
    }

    #[test]
    fn a_capped_attempt_can_eject_later_when_a_place_frees() {
        let (tracker, _) = setup("failures=1 eject=10 max-eject=30 max-share=50", "", 2);
        assert_eq!(tracker.connect_failed(0, 0, false), Some(Change::Ejected));
        assert_eq!(tracker.connect_failed(1, 0, false), Some(Change::Capped));
        // Endpoint 0 recovers, so endpoint 1's next failure can eject.
        assert_eq!(tracker.lock().acquire(0, 10_000), Some(true));
        assert_eq!(tracker.response(0, 10_000, 200, true), Some(Change::Closed));
        assert_eq!(
            tracker.connect_failed(1, 10_000, false),
            Some(Change::Ejected)
        );
        assert_eq!(tracker.counts(10_000).ejected, 1);
    }

    #[test]
    fn a_success_while_ejected_does_not_undo_the_ejection() {
        let (tracker, _) = setup("failures=1 eject=10 max-eject=30 max-share=50", "", 2);
        assert_eq!(tracker.closed(0, 0, false), Some(Change::Ejected));
        assert_eq!(tracker.response(0, 5_000, 200, false), None);
        assert_eq!(tracker.counts(5_000).ejected, 1);
        // Only the half-open trial closes it.
        assert_eq!(tracker.response(0, 10_000, 200, true), Some(Change::Closed));
        assert_eq!(tracker.counts(10_000).usable, 2);
    }

    #[test]
    fn remembered_ejections_stay_bounded_at_32() {
        let (tracker, addresses) = setup("failures=1 eject=10 max-eject=30 max-share=100", "", 2);
        let mut inner = tracker.lock();
        for index in 0..40 {
            let address = SocketAddr::from(([10, 20, 1, 1], 1000 + index));
            inner.remember(address, 10_000, 1, 0);
        }
        assert_eq!(inner.remembered(), REMEMBERED);
        // An address that comes back inside the time is still remembered.
        inner.remember(addresses[0], 9_000, 2, 0);
        assert!(
            inner
                .remembered
                .iter()
                .flatten()
                .any(|entry| entry.address == addresses[0] && entry.rounds == 2)
        );
        // Once it recovers the address is forgotten.
        inner.forget(addresses[0]);
        assert!(
            !inner
                .remembered
                .iter()
                .flatten()
                .any(|entry| entry.address == addresses[0])
        );
    }

    /// A seeded walk over failures, successes, time and trials: the share
    /// cap holds, a half-open endpoint has at most one trial, and time only
    /// moves forward.
    #[test]
    fn seeded_sequences_keep_the_invariants() {
        let (tracker, _) = setup(
            "failures=2 eject=1 max-eject=4 max-share=50 timeouts=#true",
            "outlier-status 502 503",
            6,
        );
        let mut seed = 0x1234_5678u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut now = 0u64;
        for step in 0..50_000u64 {
            now += next() % 800;
            let at = (next() % 6) as usize;
            let trial = next() & 1 == 0;
            match next() % 5 {
                0 => {
                    tracker.connect_failed(at, now, trial);
                }
                1 => {
                    tracker.closed(at, now, trial);
                }
                2 => {
                    tracker.timed_out(at, now, trial);
                }
                3 => {
                    tracker.response(at, now, [200, 502, 503][(next() % 3) as usize], trial);
                }
                _ => {
                    let mut inner = tracker.lock();
                    let mut trials = 0;
                    let mut ejected = 0;
                    let mut half = 0;
                    for index in 0..6 {
                        match inner.availability(index, now) {
                            Availability::Ejected => ejected += 1,
                            Availability::HalfOpen => {
                                half += 1;
                                if inner.acquire(index, now).is_some() {
                                    trials += 1;
                                }
                            }
                            Availability::TrialBusy => {
                                half += 1;
                                trials += 1;
                                assert!(inner.acquire(index, now).is_none());
                            }
                            Availability::Usable => {
                                assert_eq!(inner.acquire(index, now), Some(false));
                            }
                        }
                    }
                    assert!(trials <= half && half <= 6, "{step}: {trials} {half}");
                    assert!(ejected <= 3, "cap broke at {step}: {ejected}");
                }
            }
            let counts = tracker.counts(now);
            assert_eq!(counts.usable + counts.ejected + counts.half_open, 6);
            assert!(counts.ejected <= 3);
        }
    }
}
