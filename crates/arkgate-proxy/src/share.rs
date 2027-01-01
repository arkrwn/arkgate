//! What the replicas of a proxy share of the behavior layer and of
//! combined scoring.
//!
//! **A request never writes to the store and never waits for it.** After
//! its answer a request puts one record of fixed size into a list that is
//! allocated once. The thread `behavior-share` has the only connection: 20
//! times a second it writes the waiting records as signed batches to one
//! stream of the store and reads the batches of the other replicas, and
//! each record that it reads is counted here as if the request had come to
//! this replica.
//!
//! **What a writer of the store cannot do.** A batch carries an
//! HMAC-SHA-256 over all of its bytes under a key that only the replicas
//! have, so nobody else can make a client look worse or better. A batch
//! that is told a second time is refused: within [`SKEW_MS`] by its number,
//! which rises for each replica, and after that by its time, which is then
//! too far from the time at which the store took it. A writer of the store
//! can still delete what is there, and the replicas then count alone.
//!
//! **What a reader of the store learns.** Keyed hashes of clients, paths,
//! accounts and objects, and what kind of request each was. No address, no
//! name and no path is in a record, and without the key a hash cannot be
//! tested against a guess.
//!
//! **Bounds.** Two lists of [`OUTBOX`] records each, one that the requests
//! fill and one that the thread sends from, allocated once and swapped
//! under the lock, so a request waits for the copy of one record at the
//! most. [`SENT`] batches of at most 16 KiB for each write, [`PAGE`]
//! batches for each read and [`PAGES`] reads for each round, [`KEPT`]
//! batches in the stream, and [`ORIGINS`] replicas whose last number is
//! remembered. A record that finds the list full is left out: a count can
//! be missed and is never taken twice.

use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use arkgate_behavior::share::{self, Head, Shared};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    sign::Signer,
};
use redis::{Connection, RedisResult, Value, cmd};

use crate::{metrics::Metrics, upstream::split};

/// The stream of the batches.
const STREAM: &str = "arkgate:behavior:shared";
/// The label of the signature of a batch. Nothing else is signed with the
/// key that it is made with.
const LABEL_BATCH: &[u8] = b"arkgate behavior batch v1";
const LABEL_HASH: &[u8] = b"arkgate behavior hash v1";
const LABEL_SCORE: &[u8] = b"arkgate scoring hash v1";
const LABEL_MAC: &[u8] = b"arkgate behavior share v1";
const LABEL_LURE: &[u8] = b"arkgate lure word v1";
const LABEL_WORK: &[u8] = b"arkgate work token v1";
/// The bytes of the signature at the end of a batch.
const MAC_BYTES: usize = 16;
/// The records that wait for the store. One more is left out.
pub const OUTBOX: usize = 16_384;
/// The most of them that wait when one more note of a given object comes,
/// One answer can give a thousand objects, and the records of
/// requests are not left out for them: the last quarter is theirs.
pub const OUTBOX_NOTES: usize = OUTBOX / 4 * 3;
// Two lists of them are allocated at the start: at most 9 MiB.
const _: () = assert!(size_of::<Shared>() * OUTBOX * 2 <= 9 << 20);
/// The batches of one write.
pub const SENT: usize = 16;
/// The batches of one read, and the reads of one round.
pub const PAGE: usize = 256;
pub const PAGES: usize = 4;
/// The batches that the stream keeps, about: the store cuts it in steps.
pub const KEPT: usize = 4096;
/// How often the records are sent and read.
const TICK: Duration = Duration::from_millis(50);
/// A batch that waited longer than this in the store is not counted: its
/// requests are of another moment than the one at which they would count.
pub const STALE_MS: u64 = 2_000;
/// The most that the time in a batch may differ from the time at which the
/// store took it.
pub const SKEW_MS: u64 = 5_000;
/// The replicas whose last number is remembered, and for how long after
/// their last batch: longer than [`SKEW_MS`], so that a batch is refused by
/// its number for as long as its time would let it through.
const ORIGINS: usize = 256;
const REMEMBERED_MS: u64 = 4 * SKEW_MS;

/// The keys that the replicas have in common, each made from the content
/// of the `behavior-key` file for one use, so that no two uses share a key.
pub struct Keys {
    /// For the hashes of the behavior layer.
    pub hash: [u8; 32],
    /// For the keys of combined scoring.
    pub score: [u8; 16],
    /// For the words of the lures.
    pub lure: [u8; 32],
    /// For the tokens of a stage that asks for work.
    pub work: [u8; 32],
    mac: PKey<Private>,
}

impl Keys {
    /// Reads the file. `None` without one: the process then draws its keys
    /// and shares nothing.
    pub fn load(file: Option<&Path>) -> crate::snapshot::Result<Option<Self>> {
        let Some(path) = file else {
            return Ok(None);
        };
        let bytes = split::key_bytes("behavior-key", path)?;
        Ok(Some(Self::of(&bytes)?))
    }

    /// The keys of these bytes.
    pub fn of(bytes: &[u8]) -> Result<Self, openssl::error::ErrorStack> {
        let root = PKey::hmac(bytes)?;
        let derive = |label: &[u8]| -> Result<[u8; 32], openssl::error::ErrorStack> {
            let mut signer = Signer::new(MessageDigest::sha256(), &root)?;
            signer.update(label)?;
            let mut out = [0; 32];
            let written = signer.sign(&mut out)?;
            if written != out.len() {
                return Err(openssl::error::ErrorStack::get());
            }
            Ok(out)
        };
        let mut score = [0; 16];
        score.copy_from_slice(&derive(LABEL_SCORE)?[..16]);
        Ok(Self {
            hash: derive(LABEL_HASH)?,
            score,
            lure: derive(LABEL_LURE)?,
            work: derive(LABEL_WORK)?,
            mac: PKey::hmac(&derive(LABEL_MAC)?)?,
        })
    }
}

/// The records that wait and the policy that they were made under.
struct Outbox {
    policy: [u8; 8],
    records: Vec<Shared>,
}

/// What the request path and the thread have in common.
pub struct Share {
    mac: PKey<Private>,
    outbox: Mutex<Outbox>,
    /// The thread runs: the process file has a store.
    running: AtomicBool,
    /// The last round reached the store.
    online: AtomicBool,
    metrics: Metrics,
}

impl Share {
    pub fn new(keys: &Keys, metrics: Metrics) -> Self {
        Self {
            mac: keys.mac.clone(),
            outbox: Mutex::new(Outbox {
                policy: [0; 8],
                records: Vec::with_capacity(OUTBOX),
            }),
            running: AtomicBool::new(false),
            online: AtomicBool::new(false),
            metrics,
        }
    }

    /// Whether the last round reached the store. A replica that shares
    /// counts with the thresholds of the policy while it does, and as the
    /// policy says for a store that is away while it does not.
    pub fn online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }

    /// A test says whether the store answers, without a thread.
    #[cfg(test)]
    pub(crate) fn set(&self, running: bool, online: bool) {
        self.running.store(running, Ordering::SeqCst);
        self.online.store(online, Ordering::SeqCst);
    }

    /// Follows a policy that became active: what waits was made under the
    /// one before and is dropped, and what comes is of `policy`.
    pub fn follow(&self, policy: [u8; 8]) {
        let Ok(mut outbox) = self.outbox.lock() else {
            return;
        };
        if outbox.policy != policy {
            let waiting = outbox.records.len() as u64;
            outbox.records.clear();
            outbox.policy = policy;
            drop(outbox);
            if waiting > 0 {
                self.metrics.behavior_shared("dropped", waiting);
            }
        }
    }

    /// Puts the record of a request that ran under `policy` into the list
    /// of the thread. It never waits for more than the copy of another
    /// record and never allocates. A record of another policy than the
    /// active one, and every record of a process without a store, is left
    /// out.
    pub fn tell(&self, policy: &[u8; 8], record: Shared) {
        if !self.running.load(Ordering::Relaxed) || !record.says_something() {
            return;
        }
        let Ok(mut outbox) = self.outbox.lock() else {
            return;
        };
        if outbox.policy != *policy {
            drop(outbox);
            self.metrics.behavior_shared("dropped", 1);
            return;
        }
        let room = match record.given {
            Some(_) => OUTBOX_NOTES,
            None => OUTBOX,
        };
        let full = outbox.records.len() >= room;
        if !full {
            outbox.records.push(record);
        }
        drop(outbox);
        if full {
            self.metrics.behavior_shared("dropped", 1);
        }
    }

    /// Gives the thread the records that wait and takes its empty list for
    /// the next ones: two pointers change places under the lock, and no
    /// record is copied there. Returns the policy that the records are of.
    fn take(&self, empty: &mut Vec<Shared>) -> [u8; 8] {
        empty.clear();
        let Ok(mut outbox) = self.outbox.lock() else {
            return [0; 8];
        };
        std::mem::swap(&mut outbox.records, empty);
        outbox.policy
    }

    /// HMAC-SHA-256 over the label and the bytes of a batch, cut to 16
    /// bytes.
    fn mac(&self, body: &[u8]) -> Option<[u8; MAC_BYTES]> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.mac).ok()?;
        signer.update(LABEL_BATCH).ok()?;
        signer.update(body).ok()?;
        let mut mac = [0; 32];
        if signer.sign(&mut mac).ok()? != mac.len() {
            return None;
        }
        let mut cut = [0; MAC_BYTES];
        cut.copy_from_slice(&mac[..MAC_BYTES]);
        Some(cut)
    }

    /// The bytes of a batch with its signature at the end.
    fn seal(&self, mut body: Vec<u8>) -> Option<Vec<u8>> {
        let mac = self.mac(&body)?;
        body.extend_from_slice(&mac);
        Some(body)
    }

    /// The batch of signed bytes, when the signature is the one of this
    /// key. The comparison takes the same time whatever the bytes are.
    fn open(&self, sealed: &[u8]) -> Option<(Head, Vec<Shared>)> {
        let at = sealed.len().checked_sub(MAC_BYTES)?;
        let (body, tag) = sealed.split_at(at);
        if body.len() > share::MAX_BATCH {
            return None;
        }
        let mac = self.mac(body)?;
        if !openssl::memcmp::eq(&mac, tag) {
            return None;
        }
        share::decode(body)
    }
}

/// The last number of each replica that a batch was taken of.
#[derive(Default)]
struct Origins(Vec<([u8; 8], u64, u64)>);

impl Origins {
    /// Whether the batch `sequence` of `origin`, taken by the store at
    /// `at_ms`, is the newest of that replica so far, and notes it then.
    fn newer(&mut self, origin: [u8; 8], sequence: u64, at_ms: u64) -> bool {
        self.0
            .retain(|(_, _, seen)| at_ms.saturating_sub(*seen) <= REMEMBERED_MS);
        if let Some(known) = self.0.iter_mut().find(|(id, _, _)| *id == origin) {
            if sequence <= known.1 {
                return false;
            }
            (known.1, known.2) = (sequence, at_ms);
            return true;
        }
        if self.0.len() >= ORIGINS {
            // More replicas than the list holds: the one that was silent
            // for the longest leaves. Its batches are still refused by
            // their time once they are older than the skew.
            if let Some(oldest) = (0..self.0.len()).min_by_key(|at| self.0[*at].2) {
                self.0.swap_remove(oldest);
            }
        }
        self.0.push((origin, sequence, at_ms));
        true
    }
}

/// The milliseconds of the id of an entry of a stream, `<ms>-<n>`.
fn id_ms(id: &str) -> Option<u64> {
    id.split_once('-')?.0.parse().ok()
}

struct Store(Connection);

/// What one round trip gave: the time of the store, and the batches after
/// the place of the reader with their ids.
struct Round {
    now_ms: u64,
    entries: Vec<(String, Vec<u8>)>,
}

impl Store {
    fn connect(addr: SocketAddr) -> RedisResult<Self> {
        let wait = Duration::from_millis(200);
        let conn =
            redis::Client::open(format!("redis://{addr}/"))?.get_connection_with_timeout(wait)?;
        conn.set_read_timeout(Some(wait))?;
        conn.set_write_timeout(Some(wait))?;
        Ok(Self(conn))
    }

    /// The time of the store in milliseconds.
    fn now(&mut self) -> RedisResult<u64> {
        let (seconds, micros): (u64, u64) = cmd("TIME").query(&mut self.0)?;
        Ok(seconds.saturating_mul(1000).saturating_add(micros / 1000))
    }

    /// Writes `batches` and reads what came after `cursor`, in one round
    /// trip.
    fn exchange(&mut self, batches: &[Vec<u8>], cursor: &str) -> RedisResult<Round> {
        let mut pipe = redis::pipe();
        pipe.cmd("TIME");
        for batch in batches {
            pipe.cmd("XADD")
                .arg(STREAM)
                .arg("MAXLEN")
                .arg("~")
                .arg(KEPT)
                .arg("*")
                .arg("b")
                .arg(batch.as_slice())
                .ignore();
        }
        pipe.cmd("XREAD")
            .arg("COUNT")
            .arg(PAGE)
            .arg("STREAMS")
            .arg(STREAM)
            .arg(cursor);
        let ((seconds, micros), read): ((u64, u64), Value) = pipe.query(&mut self.0)?;
        Ok(Round {
            now_ms: seconds.saturating_mul(1000).saturating_add(micros / 1000),
            entries: entries(read),
        })
    }
}

/// The entries of the answer of `XREAD` for one stream: the id and the
/// first value of each. Anything of another shape is left out.
fn entries(read: Value) -> Vec<(String, Vec<u8>)> {
    let Value::Array(streams) = read else {
        return Vec::new();
    };
    let Some(Value::Array(stream)) = streams.into_iter().next() else {
        return Vec::new();
    };
    let Some(Value::Array(rows)) = stream.into_iter().nth(1) else {
        return Vec::new();
    };
    let entry = |row: Value| {
        let Value::Array(row) = row else {
            return None;
        };
        let mut row = row.into_iter();
        let id = match row.next()? {
            Value::BulkString(id) => String::from_utf8(id).ok()?,
            Value::SimpleString(id) => id,
            _ => return None,
        };
        let Value::Array(fields) = row.next()? else {
            return None;
        };
        match fields.into_iter().nth(1)? {
            Value::BulkString(bytes) => Some((id, bytes)),
            _ => None,
        }
    };
    rows.into_iter().filter_map(entry).collect()
}

/// The records that the thread sends from, the policy that they are of and
/// how many of them are gone.
struct Waiting {
    policy: [u8; 8],
    records: Vec<Shared>,
    sent: usize,
}

impl Waiting {
    fn left(&self) -> &[Shared] {
        self.records.get(self.sent..).unwrap_or(&[])
    }
}

/// What the thread keeps between two rounds.
struct Reader {
    origin: [u8; 8],
    sequence: u64,
    /// The id of the last entry that was read.
    cursor: String,
    /// The time of the store and when it was read.
    clock: (u64, Instant),
    origins: Origins,
}

impl Reader {
    /// A reader for a new connection, at the time of the store: what was
    /// written while this replica was away is of a moment that has passed.
    /// It reads from the start of that millisecond, because an entry of the
    /// same one can be of after the question for the time. A batch that it
    /// took before is refused by its number.
    fn at(origin: [u8; 8], sequence: u64, origins: Origins, now_ms: u64) -> Self {
        Self {
            origin,
            sequence,
            cursor: format!("{}-{}", now_ms.saturating_sub(1), u64::MAX),
            clock: (now_ms, Instant::now()),
            origins,
        }
    }

    fn store_ms(&self) -> u64 {
        let since = self.clock.1.elapsed().as_millis() as u64;
        self.clock.0.saturating_add(since)
    }
}

/// One round: the waiting records go out and the batches of the others are
/// counted by `learn`, which gets the policy of a batch and its records.
/// `Err` when the store did not answer: what was taken to be sent is then
/// lost.
fn round(
    share: &Share,
    store: &mut Store,
    reader: &mut Reader,
    waiting: &mut Waiting,
    learn: &dyn Fn(&[u8; 8], &[Shared]),
) -> RedisResult<()> {
    // What is left of the round before goes first. Only when all of it is
    // gone are the next records taken.
    if waiting.left().is_empty() {
        waiting.policy = share.take(&mut waiting.records);
        waiting.sent = 0;
    }
    let mut batches = Vec::new();
    let mut told = 0u64;
    while batches.len() < SENT && !waiting.left().is_empty() {
        reader.sequence += 1;
        let head = Head {
            origin: reader.origin,
            sequence: reader.sequence,
            sent_ms: reader.store_ms(),
            policy: waiting.policy,
        };
        let mut body = Vec::with_capacity(share::MAX_BATCH + MAC_BYTES);
        // A batch takes at least one record, so the list always ends.
        let taken = share::encode(&head, waiting.left(), &mut body).max(1);
        waiting.sent += taken;
        match share.seal(body) {
            Some(sealed) => {
                batches.push(sealed);
                told += taken as u64;
            }
            None => share.metrics.behavior_shared("dropped", taken as u64),
        }
    }
    for page in 0..PAGES {
        let sending: &[Vec<u8>] = if page == 0 { &batches } else { &[] };
        let answer = store.exchange(sending, &reader.cursor);
        let answer = match answer {
            Ok(answer) => answer,
            Err(error) => {
                if page == 0 && told > 0 {
                    share.metrics.behavior_shared("lost", told);
                }
                return Err(error);
            }
        };
        if page == 0 && told > 0 {
            share.metrics.behavior_shared("sent", told);
        }
        reader.clock = (answer.now_ms, Instant::now());
        let full = answer.entries.len() >= PAGE;
        for (id, sealed) in answer.entries {
            let taken_ms = id_ms(&id);
            reader.cursor = id;
            let Some(taken_ms) = taken_ms else {
                share.metrics.behavior_shared("refused", 1);
                continue;
            };
            let Some((head, records)) = share.open(&sealed) else {
                share.metrics.behavior_shared("refused", 1);
                continue;
            };
            if head.origin == reader.origin {
                continue;
            }
            let count = (records.len() as u64).max(1);
            if head.sent_ms.abs_diff(taken_ms) > SKEW_MS
                || !reader.origins.newer(head.origin, head.sequence, taken_ms)
            {
                share.metrics.behavior_shared("refused", count);
                continue;
            }
            if answer.now_ms.saturating_sub(taken_ms) > STALE_MS {
                share.metrics.behavior_shared("stale", count);
                continue;
            }
            learn(&head.policy, &records);
        }
        if !full {
            break;
        }
    }
    Ok(())
}

/// Starts the thread. It ends when the last other holder of `share` is
/// gone. `learn` counts the records of a batch of another replica: it gets
/// the policy that the batch was made under and has to leave out a batch
/// of another policy than its own.
pub fn start(
    addr: SocketAddr,
    share: &Arc<Share>,
    learn: impl Fn(&[u8; 8], &[Shared]) + Send + 'static,
) -> crate::snapshot::Result<()> {
    let mut origin = [0; 8];
    openssl::rand::rand_bytes(&mut origin)?;
    if share.running.swap(true, Ordering::SeqCst) {
        return Err("behavior store already running".into());
    }
    let weak: Weak<Share> = Arc::downgrade(share);
    thread::Builder::new()
        .name("behavior-share".into())
        .spawn(move || {
            let mut conn: Option<Store> = None;
            let mut reader: Option<Reader> = None;
            let mut waiting = Waiting {
                policy: [0; 8],
                records: Vec::with_capacity(OUTBOX),
                sent: 0,
            };
            while let Some(share) = weak.upgrade() {
                let began = Instant::now();
                let mut store = conn.take().or_else(|| {
                    let mut store = Store::connect(addr).ok()?;
                    let now_ms = store.now().ok()?;
                    // The numbers go on, its own and the ones it has seen
                    // of the others: a batch of before the break is not
                    // taken a second time after it.
                    let (sequence, origins) = match reader.take() {
                        Some(reader) => (reader.sequence, reader.origins),
                        None => (0, Origins::default()),
                    };
                    reader = Some(Reader::at(origin, sequence, origins, now_ms));
                    Some(store)
                });
                let online = match (store.as_mut(), reader.as_mut()) {
                    (Some(store), Some(reader)) => {
                        round(&share, store, reader, &mut waiting, &learn).is_ok()
                    }
                    _ => {
                        // Nothing waits for a store that is away: a count
                        // of then is not one of the moment it comes back.
                        let left = waiting.left().len();
                        share.take(&mut waiting.records);
                        waiting.sent = 0;
                        let lost = left + waiting.records.len();
                        if lost > 0 {
                            share.metrics.behavior_shared("lost", lost as u64);
                        }
                        waiting.records.clear();
                        false
                    }
                };
                if online {
                    conn = store;
                }
                share.online.store(online, Ordering::Relaxed);
                share.metrics.behavior_shared_up(online);
                drop(share);
                thread::sleep(TICK.saturating_sub(began.elapsed()));
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests;
