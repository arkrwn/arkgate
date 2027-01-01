//! The circuit breaker of a pool, section 3. Experimental.
//!
//! A pool with a `breaker` line counts its attempts in a window of ten
//! buckets. When the window holds at least `min-requests` attempts and
//! `failures` percent of them failed, the pool opens: for `open` seconds,
//! doubling with each opening in a row up to `max-open`, a request gets the
//! fast local answer and the upstream gets nothing. Then one trial request
//! at a time goes through. A success closes the breaker, a failure opens it
//! again for longer.
//!
//! Time is passed in by the caller. The state is one mutex per pool, a
//! fixed record with no structure that a client value can grow.
use super::{model::Pool, outlier::Change};
use std::sync::{Mutex, MutexGuard};

/// Buckets of the window. The width of one is a tenth of `window`.
const BUCKETS: usize = 10;
/// Trial requests that may be in progress at one time while half open.
pub const TRIALS: u8 = 1;

/// What the breaker says about one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The request may go on. `trial` says that it is the half-open trial.
    Go { trial: bool },
    /// The pool is open. The answer carries `Retry-After` in seconds.
    Refuse { retry_after: u32 },
}

/// How an attempt ended, for the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Failed,
    /// Not counted: an ejection or a trial of the outlier detection already
    /// took the failure, and one failure is never charged twice.
    Ignored,
}

/// The state that metrics and the overview show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    Closed,
    Open,
    HalfOpen,
}

impl Shown {
    /// The value of the gauge: 0 closed, 1 open, 2 half open.
    pub fn gauge(self) -> i64 {
        match self {
            Self::Closed => 0,
            Self::Open => 1,
            Self::HalfOpen => 2,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half-open",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Cfg {
    width_ms: u64,
    min_requests: u32,
    failures: u32,
    open_ms: u64,
    max_open_ms: u64,
    /// Whether a read timeout counts as a failure.
    timeouts: bool,
    /// Which of 502, 503 and 504 count as a failure.
    statuses: [bool; 3],
}

#[derive(Clone, Copy, Debug, Default)]
struct Bucket {
    /// The number of the interval of `width_ms` that this bucket holds.
    at: u64,
    ok: u32,
    failed: u32,
}

#[derive(Clone, Copy, Debug)]
enum State {
    Closed,
    Open { until: u64 },
    Half { trials: u8 },
}

struct Inner {
    state: State,
    buckets: [Bucket; BUCKETS],
    /// Openings in a row, for the doubling.
    streak: u32,
}

pub struct Breaker {
    cfg: Cfg,
    inner: Mutex<Inner>,
}

impl Breaker {
    /// The breaker of a pool that has a `breaker` line.
    pub fn of(pool: &Pool) -> Option<Self> {
        let b = pool.breaker.as_ref()?;
        let named = |status: u16| {
            pool.outlier_status.contains(&status) || pool.retry_status.contains(&status)
        };
        let timeouts = pool.outlier.as_ref().is_some_and(|o| o.timeouts)
            || pool.retry.as_ref().is_some_and(|r| r.timeouts);
        let width = (u64::from(b.window) * 1000 / BUCKETS as u64).max(1);
        Some(Self {
            cfg: Cfg {
                width_ms: width,
                min_requests: b.min_requests,
                failures: b.failures,
                open_ms: u64::from(b.open) * 1000,
                max_open_ms: u64::from(b.max_open) * 1000,
                timeouts,
                statuses: [named(502), named(503), named(504)],
            },
            inner: Mutex::new(Inner {
                state: State::Closed,
                buckets: [Bucket::default(); BUCKETS],
                streak: 0,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Whether a read timeout counts.
    pub fn timeouts(&self) -> bool {
        self.cfg.timeouts
    }

    /// Whether this status counts as a failure of the pool.
    pub fn status_failure(&self, status: u16) -> bool {
        match status {
            502 => self.cfg.statuses[0],
            503 => self.cfg.statuses[1],
            504 => self.cfg.statuses[2],
            _ => false,
        }
    }

    /// Asks before a request takes a place in the pool.
    pub fn admit(&self, now: u64) -> Admit {
        let mut inner = self.lock();
        if let State::Open { until } = inner.state {
            if now < until {
                let left = (until - now).div_ceil(1000).clamp(1, u64::from(u32::MAX));
                return Admit::Refuse {
                    retry_after: left as u32,
                };
            }
            inner.state = State::Half { trials: 0 };
        }
        match &mut inner.state {
            State::Half { trials } => {
                if *trials >= TRIALS {
                    return Admit::Refuse { retry_after: 1 };
                }
                *trials += 1;
                Admit::Go { trial: true }
            }
            _ => Admit::Go { trial: false },
        }
    }

    /// Gives back the place of a trial that ended with no outcome.
    pub fn release_trial(&self) {
        if let State::Half { trials } = &mut self.lock().state {
            *trials = trials.saturating_sub(1);
        }
    }

    /// Counts the end of an attempt. `trial` says that it held the trial.
    /// Returns whether the breaker opened because of it.
    pub fn record(&self, now: u64, outcome: Outcome, trial: bool) -> bool {
        let mut inner = self.lock();
        match inner.state {
            State::Half { .. } => {
                if !trial {
                    // An attempt of before the opening says nothing now.
                    return false;
                }
                match outcome {
                    Outcome::Ok => {
                        inner.state = State::Closed;
                        inner.streak = 0;
                        inner.buckets = [Bucket::default(); BUCKETS];
                        false
                    }
                    Outcome::Failed => {
                        self.open(&mut inner, now);
                        true
                    }
                    Outcome::Ignored => {
                        if let State::Half { trials } = &mut inner.state {
                            *trials = trials.saturating_sub(1);
                        }
                        false
                    }
                }
            }
            State::Open { .. } => false,
            State::Closed => {
                let counted = match outcome {
                    Outcome::Ok => false,
                    Outcome::Failed => true,
                    Outcome::Ignored => return false,
                };
                self.count(&mut inner, now, counted);
                counted && self.tripped(&mut inner, now)
            }
        }
    }

    fn count(&self, inner: &mut Inner, now: u64, failed: bool) {
        let at = now / self.cfg.width_ms;
        let bucket = &mut inner.buckets[(at % BUCKETS as u64) as usize];
        if bucket.at != at {
            *bucket = Bucket {
                at,
                ok: 0,
                failed: 0,
            };
        }
        let slot = if failed {
            &mut bucket.failed
        } else {
            &mut bucket.ok
        };
        *slot = slot.saturating_add(1);
    }

    fn tripped(&self, inner: &mut Inner, now: u64) -> bool {
        let at = now / self.cfg.width_ms;
        let (mut ok, mut failed) = (0u64, 0u64);
        for bucket in &inner.buckets {
            if bucket.at + BUCKETS as u64 > at && bucket.at <= at {
                ok += u64::from(bucket.ok);
                failed += u64::from(bucket.failed);
            }
        }
        let total = ok + failed;
        if total < u64::from(self.cfg.min_requests)
            || failed * 100 < u64::from(self.cfg.failures) * total
        {
            return false;
        }
        self.open(inner, now);
        true
    }

    fn open(&self, inner: &mut Inner, now: u64) {
        let doubled = self
            .cfg
            .open_ms
            .saturating_mul(1u64 << inner.streak.min(20))
            .min(self.cfg.max_open_ms);
        inner.streak = inner.streak.saturating_add(1);
        inner.state = State::Open {
            until: now.saturating_add(doubled),
        };
        inner.buckets = [Bucket::default(); BUCKETS];
    }

    pub fn shown(&self, now: u64) -> Shown {
        match self.lock().state {
            State::Closed => Shown::Closed,
            State::Open { until } if now < until => Shown::Open,
            State::Open { .. } | State::Half { .. } => Shown::HalfOpen,
        }
    }
}

/// Whether the outlier detection took this failure, so that the breaker
/// does not count it again. The failure that ejects an endpoint and the
/// failure of a half-open trial of an endpoint belong to the outlier
/// detection. A failure whose ejection the share cap refused belongs to the
/// breaker, since nothing else acted on it.
pub fn taken_by_outlier(change: Option<Change>, endpoint_trial: bool) -> bool {
    endpoint_trial || matches!(change, Some(Change::Ejected))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn breaker(min: u32, percent: u32) -> Breaker {
        Breaker {
            cfg: Cfg {
                width_ms: 1000,
                min_requests: min,
                failures: percent,
                open_ms: 5000,
                max_open_ms: 20_000,
                timeouts: false,
                statuses: [false; 3],
            },
            inner: Mutex::new(Inner {
                state: State::Closed,
                buckets: [Bucket::default(); BUCKETS],
                streak: 0,
            }),
        }
    }

    #[test]
    fn it_opens_at_the_threshold_and_not_below_the_minimum() {
        let b = breaker(4, 50);
        for _ in 0..3 {
            assert!(!b.record(0, Outcome::Failed, false));
        }
        assert_eq!(b.admit(0), Admit::Go { trial: false });
        assert!(b.record(0, Outcome::Failed, false));
        assert_eq!(b.admit(1000), Admit::Refuse { retry_after: 4 });
        assert_eq!(b.shown(1000), Shown::Open);
    }

    #[test]
    fn one_trial_at_a_time_and_a_success_closes() {
        let b = breaker(2, 50);
        b.record(0, Outcome::Failed, false);
        b.record(0, Outcome::Failed, false);
        assert_eq!(b.admit(5000), Admit::Go { trial: true });
        assert_eq!(b.admit(5000), Admit::Refuse { retry_after: 1 });
        assert!(!b.record(5001, Outcome::Ok, true));
        assert_eq!(b.admit(5002), Admit::Go { trial: false });
    }

    #[test]
    fn a_failed_trial_opens_for_twice_as_long_up_to_the_cap() {
        let b = breaker(1, 100);
        b.record(0, Outcome::Failed, false);
        let mut now = 5000;
        for expected in [10_000, 20_000, 20_000] {
            assert_eq!(b.admit(now), Admit::Go { trial: true });
            assert!(b.record(now, Outcome::Failed, true));
            assert_eq!(
                b.admit(now),
                Admit::Refuse {
                    retry_after: (expected / 1000) as u32
                }
            );
            now += expected;
        }
    }

    #[test]
    fn a_trial_without_an_outcome_gives_its_place_back() {
        let b = breaker(1, 100);
        b.record(0, Outcome::Failed, false);
        assert_eq!(b.admit(5000), Admit::Go { trial: true });
        b.release_trial();
        assert_eq!(b.admit(5000), Admit::Go { trial: true });
    }

    #[test]
    fn old_buckets_leave_the_window_and_ignored_attempts_do_not_count() {
        let b = breaker(2, 50);
        b.record(0, Outcome::Failed, false);
        // The first failure is older than the window by now.
        assert!(!b.record(11_000, Outcome::Failed, false));
        assert!(!b.record(11_000, Outcome::Ignored, false));
        assert!(b.record(11_500, Outcome::Failed, false));
    }

    #[test]
    fn the_outlier_takes_an_ejecting_failure_and_a_trial() {
        assert!(taken_by_outlier(Some(Change::Ejected), false));
        assert!(taken_by_outlier(None, true));
        assert!(!taken_by_outlier(Some(Change::Capped), false));
        assert!(!taken_by_outlier(None, false));
    }
}
