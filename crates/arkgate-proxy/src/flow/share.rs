//! What the replicas share of the journeys of a flow with `scope "global"`,
//!
//! Two things go through the store of the process file, and each has a
//! thread of its own with a connection of its own, so a request never
//! writes to the store itself:
//!
//! - **Facts.** What a journey did that its ticket may not show: a step
//!   that runs once and is complete, the end, a lock. A replica puts them
//!   into its outbox, the thread `flow-facts` sends them and reads the new
//!   ones of all replicas about 20 times a second, and
//!   [`super::Flows::learn`] merges them into the table. A fact carries a
//!   MAC under the flow key, so a writer of the store without that key can
//!   neither end nor lock a journey.
//! - **Counted steps.** A request on a step that runs once, on a step with
//!   `tries`, or of a flow with a `budget` asks the store before it goes to
//!   the upstream, and waits for the answer for at most [`WAIT`]. The
//!   thread `flow-steps` answers the asks that wait in one round trip, up
//!   to [`BATCH`] of them. The step that runs once is taken with a write
//!   that only one request wins, and a count is one atomic increment.
//!
//! A flow without `scope "global"` uses nothing of this.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use redis::{Connection, RedisResult, cmd};
use tokio::sync::oneshot;

use crate::metrics::Metrics;

/// The bytes of a fact on the wire: 29 of the fact and 16 of its MAC.
pub const FACT_BYTES: usize = 45;
const BODY_BYTES: usize = 29;
/// The label of the MAC of a fact. A ticket has another one, so a ticket is
/// never a fact and a fact never a ticket.
pub const LABEL_FACT: &[u8] = b"arkgate flow fact v1";

/// The sorted set of the facts, by the time of the store at which each was
/// written.
const FACTS: &str = "arkgate:flow:facts";
const ONCE: &str = "arkgate:flow:once:";
const TRIES: &str = "arkgate:flow:tries:";

const BUDGET: &str = "arkgate:flow:spent:";
const GIVE: &str = r#"
if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) end
return 0"#;
const COUNT: &str = r#"
local n=redis.call('INCR',KEYS[1])
if n==1 or redis.call('PTTL',KEYS[1])<0 then redis.call('PEXPIRE',KEYS[1],ARGV[1]) end
return n"#;
/// The asks of one round trip.
const BATCH: usize = 64;

/// The facts that wait for the store. The oldest leaves when it is full.
const OUTBOX: usize = 65_536;
/// The facts of one write and of one read.
const SENT: usize = 256;
const PAGE: usize = 4096;
/// How often the facts are sent and read.
const TICK: Duration = Duration::from_millis(50);
/// The longest that a request waits for the store. The tests of this
/// crate wait longer: they assert what the store answered, on machines
/// where a process next to them can take the 100 ms alone.
pub const WAIT: Duration = Duration::from_millis(if cfg!(test) { 5_000 } else { 100 });
/// The asks that wait for the thread. One more is answered as "away".
const ASKS: usize = 1024;
/// A fact stays in the store for the longest life of a journey and the
/// skew that a start may have.
const KEPT_MS: u64 = (arkgate_engine::ir::Flow::MAX_EXPIRES_S as u64 + 60) * 1000;
/// How far a read goes back behind the newest fact that it has seen, for a
/// clock of the store that stepped back.
const OVERLAP_MS: u64 = 100;

/// What a journey did that its ticket may not show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fact {
    pub journey: [u8; 16],
    pub shape: u32,
    pub started: u32,
    /// The steps that run once and are complete, one bit each.
    pub used: u32,
    pub ended: bool,
    pub locked: bool,
}

impl Fact {
    /// The bytes that the MAC covers.
    pub fn body(&self) -> [u8; BODY_BYTES] {
        let mut out = [0; BODY_BYTES];
        out[..16].copy_from_slice(&self.journey);
        out[16..20].copy_from_slice(&self.shape.to_be_bytes());
        out[20..24].copy_from_slice(&self.started.to_be_bytes());
        out[24..28].copy_from_slice(&self.used.to_be_bytes());
        out[28] = u8::from(self.ended) | u8::from(self.locked) << 1;
        out
    }

    /// The fact with the first 16 bytes of its MAC behind it.
    pub fn sealed(&self, mac: &[u8; 32]) -> [u8; FACT_BYTES] {
        let mut out = [0; FACT_BYTES];
        out[..BODY_BYTES].copy_from_slice(&self.body());
        out[BODY_BYTES..].copy_from_slice(&mac[..16]);
        out
    }

    /// Reads what [`Fact::sealed`] wrote: the fact and the 16 bytes of its
    /// MAC, which the caller has to check. Anything of another length, and
    /// a flag byte with a bit that no fact has, is no fact.
    pub fn open(bytes: &[u8]) -> Option<(Self, [u8; 16])> {
        let bytes: &[u8; FACT_BYTES] = bytes.try_into().ok()?;
        let word = |at: usize| -> Option<u32> {
            Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
        };
        let flags = bytes[28];
        if flags & !0b11 != 0 {
            return None;
        }
        let fact = Self {
            journey: bytes[..16].try_into().ok()?,
            shape: word(16)?,
            started: word(20)?,
            used: word(24)?,
            ended: flags & 1 != 0,
            locked: flags & 2 != 0,
        };
        Some((fact, bytes[BODY_BYTES..].try_into().ok()?))
    }
}

/// What a request asks the store.
#[derive(Debug)]
pub enum Ask {
    /// Take the step that runs once, for the life that the journey has
    /// left. Only the first request gets it.
    Take {
        key: String,
        token: [u8; 16],
        life_ms: u64,
    },
    /// Give a step back that this token took: the upstream said that it
    /// did not run the step.
    Give { key: String, token: [u8; 16] },
    /// Count one more request on a step with `tries`, or of the `budget`
    /// of a journey.
    Try { key: String, life_ms: u64 },
}

/// What the store said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The step is this request's.
    Taken,
    /// Another request has the step, or had it.
    Held,
    /// The requests on the step so far, this one included.
    Count(u64),
}

struct Job {
    ask: Ask,
    /// None for an ask that nobody waits for.
    reply: Option<oneshot::Sender<Answer>>,
    asked: Instant,
}

/// The key of a step of a journey in the store.
fn step_key(prefix: &str, journey: &[u8; 16], step: u8) -> String {
    use std::fmt::Write;
    let mut key = String::with_capacity(prefix.len() + 36);
    key.push_str(prefix);
    for byte in journey {
        let _ = write!(key, "{byte:02x}");
    }
    let _ = write!(key, ":{step}");
    key
}

/// The key of a step that runs once.
pub fn once_key(journey: &[u8; 16], step: u8) -> String {
    step_key(ONCE, journey, step)
}

/// The key of the count of the `budget` of a journey.
pub fn budget_key(journey: &[u8; 16]) -> String {
    use std::fmt::Write;
    let mut key = String::with_capacity(BUDGET.len() + 32);
    key.push_str(BUDGET);
    for byte in journey {
        let _ = write!(key, "{byte:02x}");
    }
    key
}

/// The key of the count of a step with `tries`.
pub fn tries_key(journey: &[u8; 16], step: u8) -> String {
    step_key(TRIES, journey, step)
}

/// A step in the store that a request took and may have to give back.
pub struct Taken {
    jobs: mpsc::SyncSender<Job>,
    key: String,
    token: [u8; 16],
}

impl Taken {
    /// Gives the step back. Nobody waits for it: when the store is away the
    /// step stays taken until the journey expires, which refuses more and
    /// never less.
    pub fn give(self) {
        let ask = Ask::Give {
            key: self.key,
            token: self.token,
        };
        let _ = self.jobs.try_send(Job {
            ask,
            reply: None,
            asked: Instant::now(),
        });
    }
}

/// The side of the request path. Inert until [`start`] ran.
#[derive(Default)]
pub struct Share {
    outbox: Mutex<VecDeque<[u8; FACT_BYTES]>>,
    jobs: OnceLock<mpsc::SyncSender<Job>>,
    online: AtomicBool,
}

impl Share {
    /// The process has a store, so a global flow can use it.
    pub fn running(&self) -> bool {
        self.jobs.get().is_some()
    }

    /// The last exchange of facts with the store worked.
    pub fn online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }

    /// Puts a fact into the outbox. A full outbox loses its oldest fact:
    /// the store has been away for a long time then, and the newest facts
    /// are of the journeys that are still alive.
    pub fn publish(&self, fact: [u8; FACT_BYTES], metrics: &Metrics) {
        if !self.running() {
            return;
        }
        let Ok(mut outbox) = self.outbox.lock() else {
            metrics.flow_store("fact_dropped");
            return;
        };
        if outbox.len() >= OUTBOX {
            outbox.pop_front();
            metrics.flow_store("fact_dropped");
        }
        outbox.push_back(fact);
    }

    /// Asks the store and waits for at most [`WAIT`]. `None`: the store is
    /// away, too slow or has too many asks. While the last exchange of
    /// facts failed nothing is asked and nothing waits: a store that is
    /// down costs a request no time, and the exchange notices within a
    /// tick that it is back.
    pub async fn ask(&self, ask: Ask) -> Option<Answer> {
        let jobs = self.jobs.get()?;
        if !self.online() {
            return None;
        }
        let (reply, answer) = oneshot::channel();
        let job = Job {
            ask,
            reply: Some(reply),
            asked: Instant::now(),
        };
        jobs.try_send(job).ok()?;
        tokio::time::timeout(WAIT, answer).await.ok()?.ok()
    }

    /// What a request needs to give a step back later.
    pub fn taken(&self, key: String, token: [u8; 16]) -> Option<Taken> {
        Some(Taken {
            jobs: self.jobs.get()?.clone(),
            key,
            token,
        })
    }
}

struct Store(Connection);

impl Store {
    fn connect(addr: SocketAddr) -> RedisResult<Self> {
        let c =
            redis::Client::open(format!("redis://{addr}/"))?.get_connection_with_timeout(WAIT)?;
        c.set_read_timeout(Some(WAIT))?;
        c.set_write_timeout(Some(WAIT))?;
        Ok(Self(c))
    }

    /// Answers a batch of asks in one round trip, in their order. `None`:
    /// the store failed or said something that no ask expects, and none of
    /// the asks has an answer.
    fn answer(&mut self, asks: &[&Ask]) -> Option<Vec<Answer>> {
        let mut pipe = redis::pipe();
        for ask in asks {
            match ask {
                Ask::Take {
                    key,
                    token,
                    life_ms,
                } => {
                    pipe.cmd("SET")
                        .arg(key)
                        .arg(token.as_slice())
                        .arg("NX")
                        .arg("PX")
                        .arg((*life_ms).max(1));
                }
                // Only the request that took the step gives it back.
                Ask::Give { key, token } => {
                    pipe.cmd("EVAL")
                        .arg(GIVE)
                        .arg(1)
                        .arg(key)
                        .arg(token.as_slice());
                }
                // The count lives as long as the journey can, from its
                // first request on.
                Ask::Try { key, life_ms } => {
                    pipe.cmd("EVAL")
                        .arg(COUNT)
                        .arg(1)
                        .arg(key)
                        .arg((*life_ms).max(1));
                }
            }
        }
        let values: Vec<redis::Value> = pipe.query(&mut self.0).ok()?;
        if values.len() != asks.len() {
            return None;
        }
        let read = |(ask, value): (&&Ask, redis::Value)| match (ask, value) {
            (Ask::Take { .. }, redis::Value::Nil) => Some(Answer::Held),
            (Ask::Take { .. }, redis::Value::Okay) => Some(Answer::Taken),
            (Ask::Give { .. }, redis::Value::Int(_)) => Some(Answer::Held),
            (Ask::Try { .. }, redis::Value::Int(count)) => {
                Some(Answer::Count(u64::try_from(count).ok()?))
            }
            _ => None,
        };
        asks.iter().zip(values).map(read).collect()
    }

    /// Writes facts with the time of the store as their score, drops the
    /// ones that no journey can need any more, and gives that time.
    fn send(&mut self, facts: &[[u8; FACT_BYTES]]) -> RedisResult<u64> {
        let mut query = cmd("EVAL");
        query
            .arg(
                r#"
            local t=redis.call('TIME')
            local now=t[1]*1000+math.floor(t[2]/1000)
            for i=2,#ARGV do redis.call('ZADD',KEYS[1],now,ARGV[i]) end
            redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-tonumber(ARGV[1]))
            return now"#,
            )
            .arg(1)
            .arg(FACTS)
            .arg(KEPT_MS);
        for fact in facts {
            query.arg(fact.as_slice());
        }
        query.query(&mut self.0)
    }

    /// The facts from `since` on, oldest first, at most [`PAGE`].
    fn read(&mut self, since: u64) -> RedisResult<Vec<(Vec<u8>, u64)>> {
        cmd("ZRANGEBYSCORE")
            .arg(FACTS)
            .arg(since)
            .arg("+inf")
            .arg("WITHSCORES")
            .arg("LIMIT")
            .arg(0)
            .arg(PAGE)
            .query(&mut self.0)
    }
}

/// Where the next read starts after a page whose newest fact has the score
/// `newest`. A page that is full and did not get past its own start moves
/// on by one millisecond, so a read never stands still.
fn next_since(since: u64, newest: u64, full: bool) -> u64 {
    let back = newest.saturating_sub(OVERLAP_MS);
    if full {
        if newest > since {
            newest
        } else {
            since.saturating_add(1)
        }
    } else {
        back.max(since.saturating_sub(OVERLAP_MS))
    }
}

/// Starts the two threads. They end when the flow layer is gone.
pub fn start(
    addr: SocketAddr,
    flows: &Arc<super::Flows>,
    metrics: Metrics,
) -> crate::snapshot::Result<()> {
    let (jobs, asked) = mpsc::sync_channel::<Job>(ASKS);
    flows
        .share
        .jobs
        .set(jobs)
        .map_err(|_| "flow store already running")?;
    let steps = metrics.clone();
    thread::Builder::new()
        .name("flow-steps".into())
        .spawn(move || {
            let mut conn: Option<Store> = None;
            // Ends when the last sender is gone, with the flow layer.
            while let Ok(first) = asked.recv() {
                // What waits with it goes in the same round trip.
                let mut batch = vec![first];
                while batch.len() < BATCH {
                    match asked.try_recv() {
                        Ok(job) => batch.push(job),
                        Err(_) => break,
                    }
                }
                // Nobody waits for these answers any more. A step that
                // would be taken now would be held by no request.
                batch.retain(|job| {
                    let late = job.reply.is_some() && job.asked.elapsed() >= WAIT;
                    if late {
                        steps.flow_store("late");
                    }
                    !late
                });
                if batch.is_empty() {
                    continue;
                }
                let asks: Vec<&Ask> = batch.iter().map(|job| &job.ask).collect();
                let mut store = conn.take().or_else(|| Store::connect(addr).ok());
                match store.as_mut().and_then(|store| store.answer(&asks)) {
                    Some(answers) => {
                        conn = store;
                        for (job, answer) in batch.into_iter().zip(answers) {
                            if let Some(reply) = job.reply {
                                let _ = reply.send(answer);
                            }
                        }
                    }
                    // The replies are dropped, and each request reads that
                    // as a store that is away.
                    None => batch.iter().for_each(|_| steps.flow_store("error")),
                }
            }
        })?;
    let weak: Weak<super::Flows> = Arc::downgrade(flows);
    thread::Builder::new()
        .name("flow-facts".into())
        .spawn(move || {
            let mut conn: Option<Store> = None;
            let mut since = 0u64;
            while let Some(flows) = weak.upgrade() {
                let mut store = conn.take().or_else(|| Store::connect(addr).ok());
                let online = store.as_mut().is_some_and(|s| {
                    let learn = |bytes: &[u8]| flows.learn(bytes, crate::snapshot::now());
                    exchange(s, &flows.share, &mut since, &metrics, learn)
                });
                if online {
                    conn = store;
                }
                flows.share.online.store(online, Ordering::Relaxed);
                drop(flows);
                thread::sleep(TICK);
            }
        })?;
    Ok(())
}

/// One round: send what waits, read what is new.
fn exchange(
    store: &mut Store,
    share: &Share,
    since: &mut u64,
    metrics: &Metrics,
    learn: impl Fn(&[u8]) -> bool,
) -> bool {
    let waiting: Vec<[u8; FACT_BYTES]> = match share.outbox.lock() {
        Ok(mut outbox) => {
            let take = outbox.len().min(SENT);
            outbox.drain(..take).collect()
        }
        Err(_) => Vec::new(),
    };
    if !waiting.is_empty() {
        if store.send(&waiting).is_err() {
            // Back to the front, in their order, for the next round.
            if let Ok(mut outbox) = share.outbox.lock() {
                for fact in waiting.into_iter().rev() {
                    outbox.push_front(fact);
                }
                while outbox.len() > OUTBOX {
                    outbox.pop_front();
                    metrics.flow_store("fact_dropped");
                }
            }
            return false;
        }
        for _ in &waiting {
            metrics.flow_store("fact_sent");
        }
    }
    let Ok(page) = store.read(*since) else {
        return false;
    };
    let newest = page.iter().map(|(_, score)| *score).max();
    for (bytes, _) in &page {
        metrics.flow_store(if learn(bytes) {
            "fact_read"
        } else {
            "fact_refused"
        });
    }
    if let Some(newest) = newest {
        *since = next_since(*since, newest, page.len() >= PAGE);
    }
    true
}

#[cfg(test)]
impl Share {
    /// Starts the share with a store that a test plays: every ask goes to
    /// `answer`, and an ask without an answer is a store that is away.
    pub fn play(&self, answer: impl Fn(&Ask) -> Option<Answer> + Send + 'static) {
        let (jobs, asked) = mpsc::sync_channel::<Job>(ASKS);
        assert!(self.jobs.set(jobs).is_ok(), "the share runs already");
        self.online.store(true, Ordering::Relaxed);
        thread::spawn(move || {
            while let Ok(job) = asked.recv() {
                if let (Some(said), Some(reply)) = (answer(&job.ask), job.reply) {
                    let _ = reply.send(said);
                }
            }
        });
    }

    /// The facts that wait for the store, taken out of the list.
    pub fn waiting(&self) -> Vec<[u8; FACT_BYTES]> {
        self.outbox.lock().unwrap().drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact() -> Fact {
        Fact {
            journey: std::array::from_fn(|at| at as u8 + 1),
            shape: 0x0102_0304,
            started: 1_800_000_000,
            used: 0b1010,
            ended: true,
            locked: false,
        }
    }

    #[test]
    fn a_fact_reads_back_as_it_was_written() {
        for (ended, locked) in [(false, false), (true, false), (false, true), (true, true)] {
            let fact = Fact {
                ended,
                locked,
                ..fact()
            };
            let mac = std::array::from_fn(|at| 200 - at as u8);
            let bytes = fact.sealed(&mac);
            let (read, tag) = Fact::open(&bytes).expect("a fact");
            assert_eq!(read, fact);
            assert_eq!(tag, mac[..16]);
        }
    }

    #[test]
    fn what_is_no_fact_is_not_read() {
        let bytes = fact().sealed(&[7; 32]);
        assert!(Fact::open(&bytes[..FACT_BYTES - 1]).is_none());
        let mut long = bytes.to_vec();
        long.push(0);
        assert!(Fact::open(&long).is_none());
        assert!(Fact::open(&[]).is_none());
        // A flag that no fact has.
        let mut flags = bytes;
        flags[28] |= 4;
        assert!(Fact::open(&flags).is_none());
    }

    #[test]
    fn the_body_changes_with_every_field() {
        let base = fact().body();
        let changed = [
            Fact {
                journey: [9; 16],
                ..fact()
            },
            Fact { shape: 1, ..fact() },
            Fact {
                started: 1,
                ..fact()
            },
            Fact { used: 1, ..fact() },
            Fact {
                ended: false,
                ..fact()
            },
            Fact {
                locked: true,
                ..fact()
            },
        ];
        for other in changed {
            assert_ne!(other.body(), base, "{other:?}");
        }
    }

    #[test]
    fn the_key_of_a_step_names_the_journey_and_the_step() {
        let journey = std::array::from_fn(|at| at as u8);
        assert_eq!(
            once_key(&journey, 3),
            "arkgate:flow:once:000102030405060708090a0b0c0d0e0f:3"
        );
        assert_eq!(
            tries_key(&journey, 31),
            "arkgate:flow:tries:000102030405060708090a0b0c0d0e0f:31"
        );
        assert_ne!(once_key(&journey, 1), once_key(&journey, 11));
        assert_eq!(
            budget_key(&journey),
            "arkgate:flow:spent:000102030405060708090a0b0c0d0e0f"
        );
    }

    #[test]
    fn a_read_always_moves_on_and_goes_back_a_little() {
        // A page that is not full: back by the overlap, never before the
        // start that the read before it had.
        assert_eq!(next_since(0, 5_000, false), 5_000 - OVERLAP_MS);
        assert_eq!(next_since(4_990, 5_000, false), 4_900);
        assert_eq!(next_since(0, 50, false), 0);
        // A full page goes on from its newest fact.
        assert_eq!(next_since(1_000, 5_000, true), 5_000);
        // A full page of one millisecond still moves.
        assert_eq!(next_since(5_000, 5_000, true), 5_001);
    }
}
