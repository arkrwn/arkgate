//! Workers that run large and CRS inspections away from the I/O threads.
//!
//! A long inspection on an I/O thread delays every other request on that
//! thread. Here it runs on a fixed set of worker threads behind a bounded
//! queue. A full queue refuses new work at once, and a caller stops waiting
//! at its deadline, so overload shows up as a fast and explicit answer.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::Ordering,
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

/// Queued jobs per worker before new work is refused.
const QUEUE_PER_WORKER: usize = 4;

/// Small CRS jobs have already finished buffering. Leave room for short
/// bursts without increasing the number of concurrent body reads.
const SMALL_QUEUE_PER_WORKER: usize = 128;

type Job = Box<dyn FnOnce() + Send>;

/// How a submitted piece of work ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    /// The work finished. The duration is the time it ran, without queueing.
    Done(T, Duration),
    /// The work panicked.
    Failed,
    /// The caller's time ran out. Work that had not started is dropped.
    Timeout,
    /// The queue was full.
    Overload,
}

pub struct Pool {
    queue: SyncSender<Job>,
}

impl Pool {
    /// Starts `workers` threads with a queue of `queued` waiting jobs.
    pub fn new(workers: usize, queued: usize) -> std::io::Result<Self> {
        let (queue, jobs) = sync_channel::<Job>(queued);
        let jobs = Arc::new(Mutex::new(jobs));
        for index in 0..workers.max(1) {
            let jobs = jobs.clone();
            std::thread::Builder::new()
                .name(format!("inspect-{index}"))
                .spawn(move || work(&jobs))?;
        }
        Ok(Self { queue })
    }

    /// Runs `task` on a worker and waits for it for at most `budget`.
    pub async fn run<T: Send + 'static>(
        &self,
        budget: Duration,
        task: impl FnOnce() -> T + Send + 'static,
    ) -> Outcome<T> {
        let (reply, answer) = oneshot::channel();
        let asked = Instant::now();
        let job: Job = Box::new(move || {
            // Nobody waits for this any more, or the time is up and a busy
            // caller has not noticed yet.
            let start = Instant::now();
            if reply.is_closed() || start.duration_since(asked) >= budget {
                return;
            }
            let result = catch_unwind(AssertUnwindSafe(task));
            let _ = reply.send(result.map(|value| (value, start.elapsed())));
        });
        match self.queue.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => return Outcome::Overload,
        }
        match tokio::time::timeout(budget, answer).await {
            Ok(Ok(Ok((value, elapsed)))) => Outcome::Done(value, elapsed),
            Ok(Ok(Err(_))) => Outcome::Failed,
            // A decision that comes a moment late is still complete and
            // counts. No answer means that the work did not start in time.
            Ok(Err(_)) | Err(_) => Outcome::Timeout,
        }
    }
}

fn work(jobs: &Mutex<Receiver<Job>>) {
    loop {
        // The lock is only held while taking a job, not while running it.
        let next = match jobs.lock() {
            Ok(jobs) => jobs.recv(),
            Err(_) => return,
        };
        match next {
            Ok(job) => job(),
            Err(_) => return,
        }
    }
}

/// Inspections in progress per worker thread before new requests are refused.
const INSPECTIONS_PER_WORKER: usize = 32;

/// Limits how many requests are being inspected at one time.
///
/// When requests arrive faster than they can be inspected, the number in
/// progress grows without bound and every one of them gets slower. Past the
/// limit a new request is refused before any work is done for it.
pub struct Admission {
    limit: usize,
    active: std::sync::atomic::AtomicUsize,
}

/// One inspection in progress. Dropping it frees the place.
pub struct Ticket<'a>(&'a Admission);

impl Admission {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            active: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Takes a place, or returns `None` when all are taken.
    pub fn enter(&self) -> Option<Ticket<'_>> {
        // The count never goes above the limit, not even for a moment.
        let mut taken = self.active.load(Ordering::Relaxed);
        while taken < self.limit {
            match self.active.compare_exchange_weak(
                taken,
                taken + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Ticket(self)),
                Err(now) => taken = now,
            }
        }
        None
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

static ADMISSION: OnceLock<Admission> = OnceLock::new();

/// The process wide admission limit, when the pool was started.
pub fn admission() -> Option<&'static Admission> {
    ADMISSION.get()
}

static SHARED: OnceLock<Option<Pool>> = OnceLock::new();
static SMALL_CRS: OnceLock<Option<Pool>> = OnceLock::new();

/// Keep small CRS requests out of the queue behind large bodies.
pub fn start(workers: usize) {
    SHARED.get_or_init(|| Pool::new(workers, workers.max(1) * QUEUE_PER_WORKER).ok());
    SMALL_CRS.get_or_init(|| Pool::new(workers, workers.max(1) * SMALL_QUEUE_PER_WORKER).ok());
    ADMISSION.get_or_init(|| Admission::new(workers.max(1) * INSPECTIONS_PER_WORKER));
}

/// The process wide pool for large requests.
pub fn shared() -> Option<&'static Pool> {
    SHARED.get()?.as_ref()
}

/// A missing pool falls back to inline inspection.
pub(crate) fn select(large: bool, crs: bool) -> Option<&'static Pool> {
    if large {
        shared()
    } else if crs {
        SMALL_CRS.get()?.as_ref()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, mpsc::channel};

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn small_crs_inspections_have_their_own_workers() {
        start(1);
        assert!(select(false, false).is_none());
        let large = select(true, false).unwrap();
        assert!(std::ptr::eq(large, select(true, true).unwrap()));
        let small = select(false, true).unwrap();
        assert!(!std::ptr::eq(small, large));
        let caller = std::thread::current().id();
        let result =
            runtime().block_on(small.run(Duration::from_secs(5), || std::thread::current().id()));
        assert!(matches!(result, Outcome::Done(id, _) if id != caller));
    }

    #[test]
    fn work_runs_on_a_worker_and_reports_its_time() {
        let pool = Pool::new(2, 2).unwrap();
        let outcome = runtime().block_on(pool.run(Duration::from_secs(5), || {
            std::thread::current().name().map(str::to_owned)
        }));
        match outcome {
            Outcome::Done(name, _) => assert!(name.unwrap().starts_with("inspect-")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_panic_is_reported_and_the_worker_survives() {
        let pool = Pool::new(1, 1).unwrap();
        let rt = runtime();
        let failed = rt.block_on(pool.run(Duration::from_secs(5), || -> u8 { panic!("boom") }));
        assert_eq!(failed, Outcome::Failed);
        let next = rt.block_on(pool.run(Duration::from_secs(5), || 7));
        assert!(matches!(next, Outcome::Done(7, _)));
    }

    #[test]
    fn a_caller_stops_waiting_at_its_deadline() {
        let pool = Pool::new(1, 1).unwrap();
        let (release, hold) = channel::<()>();
        let rt = runtime();
        let start = Instant::now();
        let outcome = rt.block_on(pool.run(Duration::from_millis(50), move || {
            let _ = hold.recv();
        }));
        assert_eq!(outcome, Outcome::Timeout);
        assert!(start.elapsed() < Duration::from_secs(2));
        release.send(()).unwrap();
    }

    #[test]
    fn work_does_not_start_after_the_deadline_of_a_busy_caller() {
        let pool = Arc::new(Pool::new(1, 4).unwrap());
        let (release, hold) = channel::<()>();
        let (started, running) = channel::<()>();
        runtime().block_on(async {
            let busy = pool.clone();
            let first = tokio::spawn(async move {
                let wait = move || {
                    started.send(()).unwrap();
                    let _ = hold.recv();
                };
                busy.run(Duration::from_secs(5), wait).await
            });
            tokio::task::spawn_blocking(move || running.recv().unwrap())
                .await
                .unwrap();
            let ran = Arc::new(AtomicBool::new(false));
            let flag = ran.clone();
            let late = pool.run(Duration::from_millis(5), move || {
                flag.store(true, Ordering::Relaxed)
            });
            let (late, ()) = tokio::join!(biased; late, async {
                // The worker is free again only after the deadline, and this
                // thread is too busy to see the deadline pass.
                std::thread::sleep(Duration::from_millis(30));
                release.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(30));
            });
            assert_eq!(late, Outcome::Timeout);
            assert!(!ran.load(Ordering::Relaxed));
            assert!(matches!(first.await.unwrap(), Outcome::Done((), _)));
        });
    }

    #[test]
    fn a_full_queue_refuses_at_once_and_abandoned_work_is_dropped() {
        let pool = Arc::new(Pool::new(1, 1).unwrap());
        let (release, hold) = channel::<()>();
        let (started, running) = channel::<()>();
        let rt = runtime();
        rt.block_on(async {
            // The first job occupies the only worker.
            let busy = pool.clone();
            let first = tokio::spawn(async move {
                busy.run(Duration::from_secs(5), move || {
                    started.send(()).unwrap();
                    let _ = hold.recv();
                })
                .await
            });
            tokio::task::spawn_blocking(move || running.recv().unwrap())
                .await
                .unwrap();
            // The second waits in the queue until its caller gives up.
            let ran = Arc::new(AtomicBool::new(false));
            let flag = ran.clone();
            let second = pool.run(Duration::from_millis(30), move || {
                flag.store(true, Ordering::Relaxed)
            });
            // The third finds the queue full.
            let (second, third) = tokio::join!(second, async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let start = Instant::now();
                let outcome = pool.run(Duration::from_secs(5), || ()).await;
                (outcome, start.elapsed())
            });
            assert_eq!(second, Outcome::Timeout);
            assert_eq!(third.0, Outcome::Overload);
            assert!(third.1 < Duration::from_millis(500));
            release.send(()).unwrap();
            assert!(matches!(first.await.unwrap(), Outcome::Done((), _)));
            // The abandoned job is taken from the queue and skipped. The worker
            // answers the first caller before it takes the next job, so the
            // queue can still be full for a moment.
            let start = Instant::now();
            let last = loop {
                let outcome = pool.run(Duration::from_secs(5), || ()).await;
                if outcome != Outcome::Overload || start.elapsed() > Duration::from_secs(5) {
                    break outcome;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            assert!(matches!(last, Outcome::Done((), _)));
            assert!(!ran.load(Ordering::Relaxed));
        });
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn tickets_are_limited_and_returned_on_drop() {
        let gate = Admission::new(2);
        let first = gate.enter().unwrap();
        let second = gate.enter().unwrap();
        assert!(gate.enter().is_none());
        drop(first);
        let third = gate.enter().unwrap();
        assert!(gate.enter().is_none());
        drop((second, third));
        assert_eq!(gate.active.load(Ordering::Relaxed), 0);
        // Many threads never exceed the limit and never leak a ticket.
        let gate = Arc::new(Admission::new(8));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let workers: Vec<_> = (0..16)
            .map(|_| {
                let (gate, peak) = (gate.clone(), peak.clone());
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        if let Some(_ticket) = gate.enter() {
                            peak.fetch_max(gate.active.load(Ordering::Relaxed), Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        workers.into_iter().for_each(|w| w.join().unwrap());
        assert!(peak.load(Ordering::Relaxed) <= 8);
        assert_eq!(gate.active.load(Ordering::Relaxed), 0);
    }
}
