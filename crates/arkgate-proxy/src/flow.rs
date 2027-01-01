//! Sequence flows in the proxy: the key of the tickets, the
//! table of journeys, the carrier, and the two moments of a request on a
//! step. The rule itself, the ticket and the simulator are in the crate
//! `arkgate-flow`, which has no key, no clock and no table.
//!
//! **Where it runs.** [`Flows::check`] runs in `request_filter`, after
//! every other decision gave the request an upstream and before anything
//! answers it or reserves a place for it. [`Pending::sent`] marks the
//! request at the last point before its header is written to an upstream:
//! at the end of `upstream_request_filter`, and before the write of the
//! whole fetch. A step completes when the final header of the upstream is
//! read: [`Flows::complete`] in `upstream_response_filter`, and in the whole
//! fetch [`Flows::record`] right after the header, with [`Flows::stamp`] at
//! every header that the client gets after it, an answer of the proxy that
//! refuses the one of the upstream included. Which route is which step is
//! in the [`arkgate_flow::Program`] of the snapshot of the request, so a
//! request never reads the steps of another policy than the one that chose
//! its route.
//!
//! **Cost.** A request on a route that is no step costs one lookup in that
//! program and nothing else. A request on a step with a ticket costs one
//! pass over the `cookie` headers (or one header lookup), one HMAC to open
//! the ticket, one HMAC for the journey name of the audit record, on a flow
//! that binds the subject one HMAC for the subject, and one lock of one of
//! 16 shards for one lookup, in which the verdict is found. It allocates
//! the two ids and the 8 characters of the audit record. A request without
//! a carrier costs no HMAC and no lock. A completion costs one lock of one
//! shard, one HMAC for the ticket and one for the journey name of a new
//! journey, and allocates the text of the ticket and of the header. A
//! request that passes a `once` step writes its reservation in the lock of
//! its check and takes the lock once more when it gives the step back. A
//! request to an upstream costs one pass over its `cookie` headers for the
//! prefix of the flow cookies, and allocates only when it finds one. The
//! table allocates when a journey is recorded for the first time and when
//! it moves from one list of its shard to the other: one node of a list,
//! and none once that list is full, because the node of the journey that
//! leaves is used again. Each HMAC allocates its context in the library.
//!
//! **Once.** A step with `once` that is no entry step is reserved by the
//! request that passes it, in the lock that decides its verdict, so of
//! several requests with one ticket that arrive together one goes on and
//! the others are refused as repeated. A reservation is given back only
//! when it is certain that the upstream did not run the step: the request
//! was never written to an upstream, or the upstream gave a final status
//! that is no success of the step. A success turns it into the completed
//! step. Any other end after the request was written (a client that went
//! away, a timeout, a reset) leaves the step taken for as long as the
//! table has the journey: nobody knows what the upstream did. Such a step
//! is no longer held by a request, so its journey is kept and leaves like
//! any other that the table knows more of than a ticket shows.
//!
//! **What the table keeps.** A ticket shows the state of a journey at the
//! time it was signed, and a client may keep an old one. What an older
//! ticket does not show is in the table alone: a reserved step, a completed
//! `once` step, the end. Journeys with such knowledge are kept in a list of
//! their own in each shard, half of it, so that journeys that only started
//! cannot push them out. When one of them has to leave after all, the shard
//! remembers the latest start of such a journey as its horizon, and a
//! request whose journey is not in the table and started at or before the
//! horizon is refused: the proxy can no longer tell what that journey did.
//!
//! **Carrier.** The ticket is between the client and the proxy. With a flow
//! in the policy, [`strip_request`] takes the header and every flow cookie
//! out of what goes to an upstream, and [`strip_response`] takes them out
//! of what an upstream answers, before the proxy adds its own.
//!
//! **Failure.** Nothing here answers more than the rule allows. A ticket
//! that cannot be verified is no journey. An HMAC that the library fails is
//! no journey and no ticket. A shard behind a lock that a panic poisoned
//! gives no journey and takes no completion until the process restarts. A
//! step that completes while there is no table still gets its ticket, and
//! its `end` is not kept. A `once` step is not passed without a table to
//! reserve it in. Each of these is counted in `arkgate_flow_errors_total`.

use crate::{AuditRecord, FlowRecord, auth::Subject, metrics::Metrics, upstream::split};
use arc_swap::{ArcSwap, ArcSwapOption};
use arkgate_engine::{
    CompiledPolicy, Mode, body,
    ir::{self, FlowBind, FlowCarrier, KeyPart},
};
use arkgate_flow::{Carried as Value, Cause, Fault, Journey, Mac, Place, State, Ticket, Verdict};
use lru::LruCache;
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    sign::Signer,
};
use pingora::http::{RequestHeader, ResponseHeader};
use std::{
    num::NonZeroUsize,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

/// The fewest, the most and the default journeys of `flow-journeys`.
pub const MIN_JOURNEYS: u32 = 1_024;
pub const MAX_JOURNEYS: u32 = 1_048_576;
pub const DEFAULT_JOURNEYS: u32 = 65_536;

/// The shards of the table. A journey is in the shard of its first byte.
const SHARDS: usize = 16;

/// How far ahead of this clock the start of a journey may be. Replicas
/// with one `flow-key` do not have one clock. A ticket that starts later
/// than this was not made by a proxy that keeps time.
const SKEW_S: u64 = 60;

/// How many of the oldest journeys of a full list are passed over because
/// a request that is in flight holds a `once` step of theirs, before one
/// of them leaves anyway. A step that a request left taken is not held.
/// The size of the table is a bound that nothing gets around, and a
/// journey that leaves this way moves the horizon of its shard, so its
/// step is not given back by its leaving.
const SPARED: usize = 8;

/// The header of the `header` carrier, in the request and in the answer.
pub const HEADER: &str = "arkgate-flow";
/// What the name of the cookie of a flow starts with. The id follows. With
/// `__Host-` a browser takes the cookie only over TLS, from this host, with
/// `Path=/` and without `Domain`, so no sibling host can set it.
const COOKIE: &str = "__Host-arkgate-flow-";

const LABEL_JOURNEY: &[u8] = b"arkgate flow journey v1";
/// A step that the store counts was refused because the store is away, for
/// a flow with `on-store-error "refuse"`. It is no cause of the rule.
pub const CAUSE_STORE: &str = "store";
pub const REASON_STORE: &str = "FLOW_STORE";

/// `flow-journeys` of the process file, checked against the table.
pub fn journeys(setting: Option<u32>) -> Result<u32, String> {
    let journeys = setting.unwrap_or(DEFAULT_JOURNEYS);
    if (MIN_JOURNEYS..=MAX_JOURNEYS).contains(&journeys) {
        return Ok(journeys);
    }
    Err(format!(
        "flow-journeys is {MIN_JOURNEYS} to {MAX_JOURNEYS} journeys"
    ))
}

/// An estimate of the bytes of a full table, without what the allocator
/// adds: for each journey one node of a list (the id, the entry and two
/// pointers, with the padding of such a node), and for each bucket of an
/// index two pointers and one byte. A shard has two lists of half its
/// journeys each, and the index of a list has the buckets that `hashbrown`
/// gives a map of that capacity: eight sevenths of it, as the next power
/// of two.
pub fn bytes(journeys: u32) -> u64 {
    let pointer = size_of::<usize>() as u64;
    let node = size_of::<([u8; 16], Entry, [usize; 2])>() as u64;
    let bucket = 2 * pointer + 1;
    let (plain, kept) = halves(journeys as usize / SHARDS);
    let buckets = |held: usize| (held as u64 * 8).div_ceil(7).next_power_of_two();
    let lists = (plain + kept) as u64 * node + (buckets(plain) + buckets(kept)) * bucket;
    SHARDS as u64 * lists
}

/// The places of a shard for journeys that a ticket shows whole, and for
/// journeys that the table knows more of.
fn halves(held: usize) -> (usize, usize) {
    let kept = (held / 2).max(1);
    (held.saturating_sub(kept).max(1), kept)
}

/// The key that tickets are signed with: the content of the `flow-key`
/// file, so that replicas with one file take each other's tickets, or 32
/// random bytes of this process. The raw bytes are dropped once the HMAC
/// key is built, and nothing writes the key anywhere.
pub struct Key(PKey<Private>);

impl Key {
    pub fn load(file: Option<&Path>) -> crate::snapshot::Result<Self> {
        let bytes = match file {
            Some(path) => split::key_bytes("flow-key", path)?,
            None => {
                let mut bytes = vec![0; 32];
                openssl::rand::rand_bytes(&mut bytes)?;
                bytes
            }
        };
        Ok(Self(PKey::hmac(&bytes)?))
    }

    /// HMAC-SHA-256 over the parts, each as 8 bytes of its length, big
    /// endian, and then its bytes, so that no two lists of parts give one
    /// input.
    fn sign(&self, parts: &[&[u8]]) -> Result<[u8; 32], openssl::error::ErrorStack> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.0)?;
        for part in parts {
            signer.update(&(part.len() as u64).to_be_bytes())?;
            signer.update(part)?;
        }
        let mut mac = [0; 32];
        let written = signer.sign(&mut mac)?;
        if written != mac.len() {
            return Err(openssl::error::ErrorStack::get());
        }
        Ok(mac)
    }
}

/// The key for the calls of one request. `arkgate_flow` takes a MAC that
/// cannot fail, and the library can. A failure is kept here, and whoever
/// used the key asks for it before the result counts for anything.
struct Signing<'a> {
    key: &'a Key,
    failed: AtomicBool,
}

impl<'a> Signing<'a> {
    fn new(key: &'a Key) -> Self {
        Self {
            key,
            failed: AtomicBool::new(false),
        }
    }

    fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }
}

impl Mac for Signing<'_> {
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        match self.key.sign(parts) {
            Ok(mac) => mac,
            Err(_) => {
                self.failed.store(true, Ordering::Relaxed);
                // The caller throws the result away. Until it does, the
                // value is one that nobody could have put into a ticket.
                let mut noise = [0; 32];
                let _ = openssl::rand::rand_bytes(&mut noise);
                noise
            }
        }
    }
}

/// What the table knows of one journey. The shape is the one of the flow
/// that the journey belongs to, and it covers the id of that flow, so an
/// entry is never read for another flow or for another form of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    shape: u32,
    state: State,
    started: u32,
    /// The `once` steps that a request in flight holds, one bit for each
    /// step as in `done`. There is one [`Reservation`] for each bit.
    pending: u32,
    /// The `once` steps of requests that were written to an upstream and
    /// ended without a final status. Nobody holds them, and nobody gets
    /// them: the upstream may have run them.
    abandoned: u32,
    /// The refusals of this journey that count as a strike. At the
    /// `strikes` of the flow the journey is locked, in `state`.
    strikes: u8,
    /// The number of this entry in its shard, given when the journey was
    /// put into the table. A journey that left and came back has another.
    born: u64,
}

impl Entry {
    /// Whether the table knows something of the journey that a ticket of
    /// it may not show. `once` has the bits of the steps that run once.
    fn knows(&self, once: u32) -> bool {
        self.pending != 0
            || self.abandoned != 0
            || self.state.ended
            || self.state.locked
            || self.state.done & once != 0
            // A count: a ticket never carries one.
            || self.state.spent != 0
            || self.state.tries != [0; ir::Flow::MAX_TRIES_STEPS]
    }
}

/// The bits of the steps of a flow that run once. An entry step is none of
/// them: the rule passes it always.
fn once(flow: &ir::Flow) -> u32 {
    let steps = flow.steps.iter().take(32).enumerate();
    steps
        .filter(|(_, step)| step.once && !step.after.is_empty())
        .fold(0, |bits, (at, _)| bits | 1u32 << at)
}

type Journeys = LruCache<[u8; 16], Entry>;

/// One shard of the table.
struct Part {
    /// The journeys that a ticket shows whole.
    plain: Journeys,
    /// The journeys that the table knows more of than a ticket may show.
    kept: Journeys,
    /// The latest start of a journey that had to leave `kept`. What a
    /// journey that started by then did is not known any more.
    horizon: Option<u32>,
    /// The number of the last entry that was put into this shard.
    born: u64,
}

type Shard = Mutex<Part>;

impl Part {
    fn new(held: usize) -> Self {
        let (plain, kept) = halves(held);
        let list = |held| LruCache::new(NonZeroUsize::new(held).unwrap_or(NonZeroUsize::MIN));
        Self {
            plain: list(plain),
            kept: list(kept),
            horizon: None,
            born: 0,
        }
    }

    fn len(&self) -> usize {
        self.plain.len() + self.kept.len()
    }

    /// The entry of a journey of this shape and start. An entry of another
    /// shape or start under the same id is not the journey.
    fn peek(&self, journey: &[u8; 16], shape: u32, started: u32) -> Option<Entry> {
        let found = self.kept.peek(journey).or_else(|| self.plain.peek(journey));
        found
            .copied()
            .filter(|entry| entry.shape == shape && entry.started == started)
    }

    /// Whatever is under the id of a journey, in either list.
    #[cfg(test)]
    fn raw(&self, journey: &[u8; 16]) -> Option<Entry> {
        let found = self.kept.peek(journey).or_else(|| self.plain.peek(journey));
        found.copied()
    }

    /// The same, and the journey counts as used.
    fn find(&mut self, journey: &[u8; 16], shape: u32, started: u32) -> Option<Entry> {
        let found = match self.kept.get(journey) {
            Some(entry) => Some(*entry),
            None => self.plain.get(journey).copied(),
        };
        found.filter(|entry| entry.shape == shape && entry.started == started)
    }

    /// Whether a journey with this start that is not in the table may have
    /// done something that the table has forgotten.
    fn forgot(&self, started: u32) -> bool {
        self.horizon.is_some_and(|horizon| started <= horizon)
    }

    /// The number of a new entry.
    fn next(&mut self) -> u64 {
        self.born = self.born.wrapping_add(1);
        self.born
    }

    /// Puts the entry of a journey into the kept list, at the time `keep`,
    /// or into the plain one, takes it out of the other, and says whether
    /// another journey had to leave. A journey with a step that a request
    /// in flight holds is passed over, up to [`SPARED`] of them. A journey
    /// that leaves the kept list moves the horizon to its start, also when
    /// another clock put that start ahead of this one: the journey that
    /// left has to stay forgotten, and what that costs is journeys of the
    /// next seconds, at most the skew that a start may have.
    fn put(&mut self, journey: [u8; 16], entry: Entry, keep: Option<u64>) -> bool {
        let (list, other) = match keep {
            Some(_) => (&mut self.kept, &mut self.plain),
            None => (&mut self.plain, &mut self.kept),
        };
        other.pop(&journey);
        if keep.is_some() && list.len() >= list.cap().get() && !list.contains(&journey) {
            for _ in 0..SPARED {
                let oldest = match list.peek_lru() {
                    Some((oldest, entry)) if entry.pending != 0 => *oldest,
                    _ => break,
                };
                list.promote(&oldest);
            }
        }
        // What comes back is the old entry of this journey, or the journey
        // that had to leave a full list.
        let left = list.push(journey, entry);
        let left = left.filter(|(other, _)| *other != journey);
        if let (Some(_), Some((_, gone))) = (keep, left) {
            let start = gone.started;
            self.horizon = Some(self.horizon.map_or(start, |at| at.max(start)));
        }
        left.is_some()
    }
}

/// The journeys that this process has seen complete a step.
struct Table {
    shards: [Shard; SHARDS],
    metrics: Metrics,
}

impl Table {
    /// A table for `journeys` in all, a sixteenth in each shard. The index
    /// of each list is allocated here, in full.
    fn new(journeys: u32, metrics: Metrics) -> Self {
        let held = (journeys as usize / SHARDS).max(1);
        Self {
            shards: std::array::from_fn(|_| Mutex::new(Part::new(held))),
            metrics,
        }
    }

    fn shard(&self, journey: &[u8; 16]) -> &Shard {
        // A journey id is 16 random bytes of a proxy, so its first byte
        // spreads the journeys evenly. The index is below 16 by the mask.
        &self.shards[usize::from(journey[0]) & (SHARDS - 1)]
    }
}

/// A `once` step that one request holds from its check on. It is given
/// back only when it is certain that the upstream did not run the step:
/// when this is dropped before the request was written to an upstream, or
/// when the upstream gave a final status that is no success. A request
/// that was written and ends any other way leaves the step taken, and no
/// longer held: see [`Reservation::abandon`]. A completion takes the step
/// out of it first.
pub struct Reservation {
    table: Arc<Table>,
    journey: [u8; 16],
    shape: u32,
    started: u32,
    /// The number of the entry that the step was reserved in. Another
    /// entry of the same journey is not this one's to change.
    born: u64,
    /// The bit of the step, and zero once it was completed or given back.
    bit: u32,
    /// The bits of the steps of the flow that run once.
    once: u32,
    /// The request is with an upstream, or was.
    sent: bool,
    /// The flow refuses. A flow in `shadow` changes nothing that a client
    /// gets, so nothing is done differently for its request.
    enforce: bool,
    /// The step in the store, when the flow is global and this request
    /// took it there. Given back with the step, and left with it. In a
    /// box: few requests have one, and every pending step has the place.
    taken: Option<Box<share::Taken>>,
}

impl Reservation {
    /// Gives the step back, once.
    fn release(&mut self) {
        let bit = std::mem::take(&mut self.bit);
        if bit == 0 {
            return;
        }
        // The other replicas get the step back as well, whatever this
        // table still knows of the journey.
        if let Some(taken) = self.taken.take() {
            taken.give();
        }
        // A poisoned shard gives no journey to anybody, so there is nothing
        // to give back to.
        let Ok(mut part) = self.table.shard(&self.journey).lock() else {
            return;
        };
        // Without a change of the order: this is no use of the journey.
        let Some(entry) = part.kept.peek_mut(&self.journey) else {
            return;
        };
        if entry.shape != self.shape || entry.started != self.started || entry.born != self.born {
            return;
        }
        entry.pending &= !bit;
        let entry = *entry;
        // Nothing is known of the journey beyond its ticket any more.
        if !entry.knows(self.once) {
            let left = part.put(self.journey, entry, None);
            drop(part);
            if left {
                self.table.metrics.flow_evicted();
            }
        }
    }

    /// Leaves the step taken without a request that holds it: the request
    /// was written to an upstream and ended without a final status. The
    /// step is refused as before, and its journey is kept as before, but
    /// it is not passed over any more when its list is full. Only a
    /// request that is in flight keeps a journey from leaving in its turn.
    fn abandon(&mut self) {
        let bit = std::mem::take(&mut self.bit);
        if bit == 0 {
            return;
        }
        let Ok(mut part) = self.table.shard(&self.journey).lock() else {
            return;
        };
        // Without a change of the order: this is no use of the journey.
        let Some(entry) = part.kept.peek_mut(&self.journey) else {
            return;
        };
        if entry.shape != self.shape || entry.started != self.started || entry.born != self.born {
            return;
        }
        entry.pending &= !bit;
        entry.abandoned |= bit;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.sent {
            self.abandon();
        } else {
            self.release();
        }
    }
}

/// What a request on a step may do next.
pub enum Decision {
    /// Forward it. When the upstream answers with a success status of the
    /// step, [`Flows::complete`] records the step.
    Go(Pending),
    /// Forward it and complete nothing: a flow in `shadow` recorded what
    /// `enforce` would have refused.
    Shadow,
    /// Refuse it with this status and an empty body. The upstream that an
    /// earlier decision granted is not to be used.
    Refuse(u16),
    /// The flow has a decoy: forward the request there, see
    /// `enforce::decoy`, and refuse with this status when that cannot be
    /// done. No ticket is issued for the answer of a decoy.
    Decoy(u16),
}

/// A request that passed its step, until the answer of its upstream.
pub struct Pending {
    place: Place,
    /// A new journey starts when the step completes.
    start: bool,
    /// Of the journey that goes on. Unused for a new one.
    journey: [u8; 16],
    started: u32,
    state: State,
    /// What ties the ticket to the subject, all zero for a flow that binds
    /// the ticket alone, and none when a flow that binds the subject has
    /// no verified subject to bind.
    subject: Option<[u8; 8]>,
    /// The pin tag of the journey: the one of the ticket that goes on, the
    /// one of this request for a new journey, zero for a flow without pin.
    pin: [u8; 8],
    /// What this request carries for the values of the step.
    carried: [Value; 2],
    /// The step itself, when it runs once.
    held: Option<Reservation>,
}

impl Pending {
    /// The request is about to be written to an upstream. From here on the
    /// upstream may run the step, whatever becomes of the request.
    pub fn sent(&mut self) {
        if let Some(held) = self.held.as_mut() {
            held.sent = true;
        }
    }

    /// Whether the request holds a step that runs once, in a flow that
    /// refuses. Such a request is written to an upstream at most once. In
    /// `shadow` the flow only records, and a request is sent again as it
    /// would be without the flow.
    pub fn holds(&self) -> bool {
        let held = self.held.as_ref();
        held.is_some_and(|held| held.bit != 0 && held.enforce)
    }
}

/// The ticket of a completed step, for the answer that the client gets.
pub struct Issued {
    cookie: bool,
    value: String,
}

/// One pair of a `cookie` line, or the start of a `set-cookie` line, as
/// its name and the rest from the `=` on. A pair that starts with `=` has
/// no name.
fn pair(raw: &[u8]) -> (&[u8], &[u8]) {
    let raw = raw.trim_ascii();
    let at = raw.iter().position(|byte| *byte == b'=');
    raw.split_at_checked(at.unwrap_or(raw.len()))
        .unwrap_or((raw, &[]))
}

/// The name that a pair could come back under. A pair without a name is
/// kept by some clients as its value, which they return as if it were the
/// pair, so the name is read behind every `=` and space that the pair
/// starts with. Only what takes a carrier out uses this, never what reads
/// one: taking out too much costs nothing, reading too much would let
/// another host of the site put a ticket in.
fn returned(raw: &[u8]) -> &[u8] {
    let mut raw = raw.trim_ascii();
    while let Some(rest) = raw.strip_prefix(b"=") {
        raw = rest.trim_ascii_start();
    }
    pair(raw).0.trim_ascii_end()
}

/// Whether the name of a cookie is one of a flow. Browsers match the
/// `__Host-` prefix without regard to case, so this does too.
fn flow_cookie(name: &[u8]) -> bool {
    let prefix = COOKIE.as_bytes();
    name.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// Whether the prefix of the flow cookies is anywhere in a value.
fn names_flow(value: &[u8]) -> bool {
    let prefix = COOKIE.as_bytes();
    value
        .windows(prefix.len())
        .any(|window| window.eq_ignore_ascii_case(prefix))
}

/// Takes the carriers of sequence flows out of a request that goes to an
/// upstream: the header, and every pair of a `cookie` line whose name is
/// one of a flow. The other pairs stay in their order, and a line with
/// nothing left is dropped. Nothing is allocated for a request that names
/// no flow cookie.
pub fn strip_request(request: &mut RequestHeader) {
    request.remove_header(HEADER);
    let lines = request.headers.get_all(http::header::COOKIE);
    if !lines.iter().any(|line| names_flow(line.as_bytes())) {
        return;
    }
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for line in lines {
        let line = line.as_bytes();
        if !names_flow(line) {
            kept.push(line.to_vec());
            continue;
        }
        let mut rest = Vec::with_capacity(line.len());
        for raw in line.split(|byte| *byte == b';') {
            let raw = raw.trim_ascii();
            if raw.is_empty() || flow_cookie(returned(raw)) {
                continue;
            }
            if !rest.is_empty() {
                rest.extend_from_slice(b"; ");
            }
            rest.extend_from_slice(raw);
        }
        if !rest.is_empty() {
            kept.push(rest);
        }
    }
    request.remove_header("cookie");
    for line in kept {
        // Bytes of a header that was read are a header value.
        let _ = request.append_header("cookie", line);
    }
}

/// Takes what only the proxy may say out of an answer of an upstream: the
/// header of the carrier, and every `set-cookie` of a flow cookie name,
/// also one without a name whose value starts with such a name, however
/// many `=` stand before it.
pub fn strip_response(response: &mut ResponseHeader) {
    response.remove_header(HEADER);
    let named = |value: &http::HeaderValue| flow_cookie(returned(value.as_bytes()));
    let lines = response.headers.get_all(http::header::SET_COOKIE);
    if !lines.iter().any(named) {
        return;
    }
    let kept: Vec<http::HeaderValue> = lines.iter().filter(|v| !named(v)).cloned().collect();
    response.remove_header("set-cookie");
    for line in kept {
        let _ = response.append_header("set-cookie", line);
    }
}

/// The same for the trailers of an answer, which no upstream may use to hand
/// out a ticket either.
pub fn strip_trailers(trailers: &mut http::HeaderMap) {
    trailers.remove(HEADER);
    let named = |value: &http::HeaderValue| flow_cookie(returned(value.as_bytes()));
    if !trailers.get_all(http::header::SET_COOKIE).iter().any(named) {
        return;
    }
    let kept: Vec<http::HeaderValue> = trailers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter(|v| !named(v))
        .cloned()
        .collect();
    trailers.remove(http::header::SET_COOKIE);
    for line in kept {
        trailers.append(http::header::SET_COOKIE, line);
    }
}

/// What a request carries under the name of its flow.
#[derive(Debug, PartialEq, Eq)]
enum Carried<'a> {
    Absent,
    Twice,
    Once(&'a [u8]),
}

/// Reads the carrier of `flow` from the headers of a request. A carrier
/// that is there twice, in one line or in several, is no carrier: nothing
/// chooses between two tickets.
fn carried<'a>(flow: &ir::Flow, headers: &'a http::HeaderMap) -> Carried<'a> {
    match flow.carrier {
        FlowCarrier::Header => {
            let mut values = headers.get_all(HEADER).iter();
            match (values.next(), values.next()) {
                (None, _) => Carried::Absent,
                (Some(value), None) => Carried::Once(value.as_bytes()),
                _ => Carried::Twice,
            }
        }
        FlowCarrier::Cookie => {
            let mut found = Carried::Absent;
            for line in headers.get_all(http::header::COOKIE) {
                for raw in line.as_bytes().split(|byte| *byte == b';') {
                    // The space after a `;`, and nothing inside a pair. A
                    // pair without a name is no carrier, whatever its value
                    // says: the proxy never sets one, so it came from
                    // somewhere else.
                    let (name, value) = pair(raw);
                    if value.is_empty() {
                        continue;
                    }
                    // The name as the proxy wrote it, byte for byte.
                    if name.strip_prefix(COOKIE.as_bytes()) != Some(flow.id.as_bytes()) {
                        continue;
                    }
                    if found != Carried::Absent {
                        return Carried::Twice;
                    }
                    found = Carried::Once(value.get(1..).unwrap_or_default());
                }
            }
            found
        }
    }
}

/// The cause of a ticket that did not open. A value under the name of the
/// flow that is no ticket at all was not made by a proxy.
fn fault(fault: Fault) -> Cause {
    match fault {
        Fault::Malformed | Fault::Forged => Cause::Forged,
        Fault::Shape => Cause::Shape,
    }
}

/// 8 hexadecimal characters for 4 bytes.
fn hex(bytes: [u8; 4]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(8);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

fn mode(flow: &ir::Flow) -> &'static str {
    match flow.mode {
        Mode::Enforce => "enforce",
        Mode::Shadow => "shadow",
    }
}

/// What the carrier of a request gave: the journey that its ticket shows,
/// the ticket when it is one that goes on, and the id of a journey that a
/// proxy did sign, for the audit record, also when the journey is of no use
/// any more.
struct Read {
    journey: Journey,
    ticket: Option<Ticket>,
    signed: Option<[u8; 16]>,
}

impl Read {
    fn none(cause: Cause, signed: Option<[u8; 16]>) -> Self {
        Self {
            journey: Journey::None(cause),
            ticket: None,
            signed,
        }
    }
}

/// What a request brings to the table besides its ticket.
#[derive(Clone, Copy)]
struct Asked<'a> {
    now: u64,
    carried: &'a [Value; 2],
    /// Another site can have caused the request, see
    /// [`arkgate_flow::Refusal::cross_site_navigation`].
    cross_site_navigation: bool,
    /// The step reads a value from a body that nobody read, because the
    /// request could not pass without it.
    unread: bool,
}

/// What the table said of a request on a step.
struct Settled {
    journey: Journey,
    verdict: Verdict,
    held: Option<Reservation>,
    /// In `shadow`: the refusal reached the strikes of the flow, so `enforce`
    /// would lock the journey now.
    would_lock: bool,
}

impl Settled {
    fn of(journey: Journey, verdict: Verdict, held: Option<Reservation>) -> Self {
        Self {
            journey,
            verdict,
            held,
            would_lock: false,
        }
    }
}

/// The body of a request that was read in full, with the policy of its
/// route. Only a route with a `body` policy has one, see
/// [`wants_body`].
pub struct Body<'a> {
    pub policy: &'a ir::BodyPolicy,
    pub data: &'a [u8],
}

/// What a request gives a flow besides its route: the client address that
/// the rate limiter sees, the headers, and the body when it was read.
pub struct Request<'a> {
    pub client: std::net::IpAddr,
    pub method: &'a http::Method,
    pub headers: &'a http::HeaderMap,
    pub body: BodyState<'a>,
}

/// What became of the body of a request that a step may read a value from.
pub enum BodyState<'a> {
    /// Read in full.
    Read(Body<'a>),
    /// Read, or there is none, or it cannot be used: values from it are
    /// `Missing`.
    Unusable,
    /// Not read, because `Flows::admits` said that the request cannot pass.
    /// Values from the body take no part in the rule, so that the real cause
    /// of the refusal comes out and not a `mismatch`.
    NotRead,
}

/// Whether the step reads a value from the body of the request.
pub fn wants_body(policy: &CompiledPolicy, place: Place) -> bool {
    let step = policy
        .flows
        .get(usize::from(place.flow))
        .and_then(|flow| flow.steps.get(usize::from(place.step)));
    step.is_some_and(|step| {
        step.values
            .iter()
            .any(|value| matches!(value.from, KeyPart::Json { .. }))
    })
}

/// The bytes of a value that is a string or an integer, as the rate
/// limiter reads a `json` key part. Anything else is no value.
fn json_text(value: &serde_json::Value, lowercase: bool) -> Option<Vec<u8>> {
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) if number.is_i64() || number.is_u64() => {
            number.to_string()
        }
        _ => return None,
    };
    Some(if lowercase {
        text.to_lowercase().into_bytes()
    } else {
        text.into_bytes()
    })
}

/// The pin parts of a request, each framed with its length, as the rate
/// limiter reads the parts of a key. An absent header is an empty value, a
/// header that comes in several lines gives each of them.
fn pin_parts(flow: &ir::Flow, request: &Request<'_>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut put = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    for part in &flow.pin {
        match part {
            KeyPart::ClientIp => put(request.client.to_string().as_bytes()),
            KeyPart::ClientPrefix { v4, v6 } => {
                let ip = request.client;
                let length = if ip.is_ipv4() { *v4 } else { *v6 };
                let net = ipnet::IpNet::new(ip, length).ok()?.trunc();
                put(net.to_string().as_bytes());
            }
            KeyPart::Header { name } => {
                let mut lines = request.headers.get_all(name.as_str()).iter().peekable();
                if lines.peek().is_none() {
                    put(b"");
                }
                for line in lines {
                    put(line.as_bytes());
                }
            }
            // The compiler allows no other part in a pin.
            _ => return None,
        }
    }
    Some(out)
}

/// What reading the body for a value gave.
pub enum BodyRead {
    /// The body, in full. It is still in the replay buffer, so the upstream
    /// gets all of it.
    Data(bytes::Bytes),
    /// No body that can be used: none, an encoded one, a body that is too
    /// large to start with, one that was too slow. The values that need it
    /// are `Missing`.
    Unusable,
    /// The replay buffer is truncated or the size limit was passed while
    /// the body was read. Bytes of the body are gone from what the upstream
    /// would get, so the request must not be forwarded: 413 `REPLAY_LIMIT`,
    /// as the inspection of bodies answers the same condition.
    ReplayLimit,
    /// All the places for bodies are taken. 503 `BUFFER_LIMIT`.
    Busy,
}

/// What Pingora keeps of a request body for a replay. A body that does not
/// fit is no body that the upstream can still get whole.
const REPLAY_BYTES: u64 = 64 * 1024;

/// The body of a request for a step that reads a value from it, in full
/// or not at all. A listener that inspects bodies has read it by now. A
/// gateway listener has not, and the flow reads it here with the limits of
/// the `body` policy of the route: its size, its time, its content
/// encoding, a place in the buffers of inspection and the 64 KiB that
/// Pingora keeps for a replay. The bytes stay in the replay buffer, so the
/// upstream gets the whole body. The place is given back when this returns.
///
/// In `enforce` a declared length above the smaller of the two size limits
/// is refused without reading, and a body without a declared length that
/// passes them is refused when it does. In `shadow` a flow changes nothing
/// for the client: the body is read only when its length is declared and
/// fits, and every other case is a body that cannot be used, which the
/// record shows as a value that cannot be read (so is a request with
/// `Expect`, which only a read would change). Shadow never gives
/// [`BodyRead::ReplayLimit`] or [`BodyRead::Busy`].
pub async fn read_body(
    s: &mut pingora::proxy::Session,
    inspection: &crate::request::Inspection,
    policy: &ir::BodyPolicy,
    enforce: bool,
) -> BodyRead {
    use std::time::Duration;
    let too_big = if enforce {
        BodyRead::ReplayLimit
    } else {
        BodyRead::Unusable
    };
    if s.get_retry_buffer().is_none() {
        let request = s.req_header();
        let encoded = request
            .headers
            .get_all("content-encoding")
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
        let length = request
            .headers
            .get("content-length")
            .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
        if encoded {
            return BodyRead::Unusable;
        }
        if length.is_some_and(|length| length > policy.max_bytes.min(REPLAY_BYTES)) {
            return too_big;
        }
        if !enforce && length.is_none() {
            return BodyRead::Unusable;
        }
        // Reading the body means answering `100 Continue` here and taking
        // `Expect` off the request, so the upstream could no longer refuse
        // before the body is sent. A flow in `shadow` changes nothing.
        if !enforce && s.req_header().headers.contains_key("expect") {
            return BodyRead::Unusable;
        }
        if s.is_body_empty() {
            return BodyRead::Unusable;
        }
        if !s.is_body_done() {
            let Ok(_place) = inspection.borrow() else {
                return if enforce {
                    BodyRead::Busy
                } else {
                    BodyRead::Unusable
                };
            };
            if s.req_header().headers.contains_key("expect")
                && s.write_continue_response().await.is_err()
            {
                return BodyRead::Unusable;
            }
            s.req_header_mut().remove_header("expect");
            s.enable_retry_buffering();
            let max = policy.max_bytes;
            let mut passed = false;
            let read = async {
                let mut size = 0u64;
                while let Some(chunk) = s.read_request_body().await? {
                    size += chunk.len() as u64;
                    if size > max || s.retry_buffer_truncated() {
                        passed = size > max;
                        break;
                    }
                }
                pingora::Result::<()>::Ok(())
            };
            let limit = Duration::from_millis(policy.max_inspect_ms.into());
            let result = tokio::time::timeout(limit, read).await;
            if passed || s.retry_buffer_truncated() {
                return too_big;
            }
            if !matches!(result, Ok(Ok(()))) {
                return BodyRead::Unusable;
            }
        }
    }
    if s.retry_buffer_truncated() {
        return too_big;
    }
    if !s.is_body_done() {
        return BodyRead::Unusable;
    }
    match s.get_retry_buffer() {
        Some(data) if !data.is_empty() && data.len() as u64 <= policy.max_bytes => {
            BodyRead::Data(data)
        }
        _ => BodyRead::Unusable,
    }
}

/// Answers a request whose body the flow could not take, in `enforce`: the
/// audit record gets the reason, a `flow` field that says what happened
/// (verdict `reject`, cause `replay-limit` or `no-buffer`) and the decision
/// is counted like any other of the flow.
pub fn refuse_body(
    policy: &CompiledPolicy,
    flows: &Flows,
    place: Place,
    audit: &mut AuditRecord,
    read: &BodyRead,
) -> Option<u16> {
    let (status, reason, cause) = match read {
        BodyRead::ReplayLimit => (413, "REPLAY_LIMIT", "replay-limit"),
        BodyRead::Busy => (503, "BUFFER_LIMIT", "no-buffer"),
        BodyRead::Data(_) | BodyRead::Unusable => return None,
    };
    audit.decision = "block";
    audit.status = status;
    audit.reasons.push(reason.into());
    let flow = policy.flows.get(usize::from(place.flow))?;
    let step = flow.steps.get(usize::from(place.step))?;
    audit.flow = Some(FlowRecord {
        id: flow.id.clone(),
        step: step.id.clone(),
        mode: mode(flow),
        verdict: "reject",
        cause: Some(cause),
        completed: false,
        journey: None,
        decoy: false,
    });
    flows.metrics.flow_decision(&flow.id, "reject", mode(flow));
    Some(status)
}

/// The sequence flows of one process.
pub struct Flows {
    key: Key,
    journeys: u32,
    table: ArcSwapOption<Table>,
    metrics: Metrics,
    /// What goes to the other replicas and comes from them.
    share: share::Share,
    /// The global flows of the active policy, for a fact of the store.
    global: ArcSwap<Vec<Global>>,
}

/// Whether the store has to answer for a request that passed its step: the
/// flow is global, and it has a `budget`, or the step is one that runs once
/// and that this request holds, or one with `tries`. The request that
/// starts a journey is none of them.
fn asks_store(flow: &ir::Flow, pending: &Pending) -> bool {
    let holds = pending.held.as_ref().is_some_and(|held| held.bit != 0);
    let step = usize::from(pending.place.step);
    let counted = flow.budget.is_some() || flow.tries_of(step).is_some();
    flow.global && !pending.start && (holds || counted)
}

/// What reading a fact needs of a flow with `scope "global"`.
struct Global {
    id: String,
    shape: u32,
    /// The bits of the steps that run once.
    once: u32,
    expires_s: u32,
}

impl Flows {
    pub fn new(journeys: u32, key: Key, metrics: Metrics) -> Self {
        Self {
            key,
            journeys,
            table: ArcSwapOption::empty(),
            metrics,
            share: share::Share::default(),
            global: ArcSwap::from_pointee(Vec::new()),
        }
    }

    /// The process has a store that a flow with `scope "global"` can use.
    pub fn shares(&self) -> bool {
        self.share.running()
    }

    /// Follows a policy that became active. The table is allocated when the
    /// first flow appears and dropped when none is left, with the horizon
    /// of each shard. Any other reload
    /// keeps it and every journey in it: an entry names the shape of its
    /// flow, so a flow whose steps changed no longer reads its old entries,
    /// and a flow that only moved or changed its mode still does. The size
    /// is the one of the process file in every case.
    pub fn retain(&self, policy: &CompiledPolicy) {
        let global = policy.flows.iter().filter(|flow| flow.global);
        let global: Vec<Global> = global
            .map(|flow| Global {
                id: flow.id.clone(),
                shape: flow.shape,
                once: once(flow),
                expires_s: flow.expires_s,
            })
            .collect();
        self.global.store(Arc::new(global));
        let present = self.table.load().is_some();
        match (policy.flows.is_empty(), present) {
            (true, true) => self.table.store(None),
            (false, false) => {
                let table = Table::new(self.journeys, self.metrics.clone());
                self.table.store(Some(Arc::new(table)));
            }
            _ => {}
        }
    }

    /// The journeys in the table. A shard behind a poisoned lock is left
    /// out.
    pub fn held(&self) -> usize {
        let Some(table) = self.table.load_full() else {
            return 0;
        };
        let count = |shard: &Shard| shard.lock().map_or(0, |shard| shard.len());
        table.shards.iter().map(count).sum()
    }

    /// Sends what the table knows of a journey beyond its ticket to the
    /// other replicas, for a flow with `scope "global"`.
    fn tell(&self, flow: &ir::Flow, journey: [u8; 16], started: u32, state: State) {
        if !flow.global || !self.share.running() {
            return;
        }
        let fact = share::Fact {
            journey,
            shape: flow.shape,
            started,
            used: state.done & once(flow),
            ended: state.ended,
            locked: state.locked,
        };
        let parts: [&[u8]; 3] = [share::LABEL_FACT, flow.id.as_bytes(), &fact.body()];
        match self.key.sign(&parts) {
            Ok(mac) => self.share.publish(fact.sealed(&mac), &self.metrics),
            Err(_) => self.metrics.flow_error("mac"),
        }
    }

    /// Merges a fact of the store into the table, and says whether it was
    /// a fact of a global flow of the active policy with a MAC that holds.
    ///
    /// A fact only takes away: a step that ran once elsewhere is left taken
    /// here, and the end and the lock of a journey hold here too. It never
    /// completes a step for the `after` of another one. A fact of a journey
    /// that is past its life changes nothing.
    pub fn learn(&self, bytes: &[u8], now: u64) -> bool {
        let Some((fact, tag)) = share::Fact::open(bytes) else {
            return false;
        };
        let global = self.global.load();
        let Some(flow) = global.iter().find(|flow| flow.shape == fact.shape) else {
            return false;
        };
        let parts: [&[u8]; 3] = [share::LABEL_FACT, flow.id.as_bytes(), &fact.body()];
        let Ok(mac) = self.key.sign(&parts) else {
            self.metrics.flow_error("mac");
            return false;
        };
        if !openssl::memcmp::eq(&mac[..16], &tag) {
            return false;
        }
        // A start that lies further ahead than a ticket may be is no
        // journey of a proxy with this key and a clock that is right.
        let ahead = u64::from(fact.started) > now.saturating_add(SKEW_S);
        let age = now.saturating_sub(u64::from(fact.started));
        if ahead || age >= u64::from(flow.expires_s) {
            return true;
        }
        let table = self.table.load();
        let Some(table) = table.as_ref() else {
            return true;
        };
        let Ok(mut shard) = table.shard(&fact.journey).lock() else {
            self.metrics.flow_error("lock");
            return true;
        };
        let known = shard.peek(&fact.journey, fact.shape, fact.started);
        let mut entry = known.unwrap_or(Entry {
            shape: fact.shape,
            state: State::default(),
            started: fact.started,
            pending: 0,
            abandoned: 0,
            strikes: 0,
            born: 0,
        });
        entry.state.ended |= fact.ended;
        entry.state.locked |= fact.locked;
        // Taken, and not complete: the rule of `after` reads `done`, and a
        // fact opens nothing.
        entry.abandoned |= fact.used & flow.once & !entry.state.done;
        if known == Some(entry) || !entry.knows(flow.once) {
            return true;
        }
        if known.is_none() {
            entry.born = shard.next();
        }
        let left = shard.put(fact.journey, entry, Some(now));
        drop(shard);
        if left {
            self.metrics.flow_evicted();
        }
        true
    }

    /// Takes back what this table counted for a request that it let pass
    /// and that goes to no upstream after all: the store refused it, or the
    /// store is away in a flow that refuses then. So the table counts what
    /// the store counts, and a store that is away costs a journey no try
    /// and nothing of its budget. A count that the store declared used up
    /// stays as it is.
    fn uncount(&self, flow: &ir::Flow, journey: [u8; 16], started: u32, step: u8) {
        let table = self.table.load();
        let Some(table) = table.as_ref() else {
            return;
        };
        let Ok(mut shard) = table.shard(&journey).lock() else {
            self.metrics.flow_error("lock");
            return;
        };
        // Without a change of the order: this is no use of the journey.
        let Some(entry) = shard.kept.peek_mut(&journey) else {
            return;
        };
        if entry.shape != flow.shape || entry.started != started {
            return;
        }
        if flow.budget.is_some() && entry.state.spent != u16::MAX {
            entry.state.spent = entry.state.spent.saturating_sub(1);
        }
        if let Some((slot, _)) = flow.tries_of(usize::from(step))
            && let Some(used) = entry.state.tries.get_mut(slot)
            && *used != u8::MAX
        {
            *used = used.saturating_sub(1);
        }
        let entry = *entry;
        // Nothing is known of the journey beyond its ticket any more.
        if !entry.knows(once(flow)) {
            let left = shard.put(journey, entry, None);
            drop(shard);
            if left {
                self.metrics.flow_evicted();
            }
        }
    }

    /// Writes into the table that the store counted the `budget` of a
    /// journey, or the `tries` of the step at `slot`, as used up. The next
    /// request of the journey is refused by the rule, without the store.
    fn used_up(
        &self,
        flow: &ir::Flow,
        journey: [u8; 16],
        started: u32,
        slot: Option<usize>,
        now: u64,
    ) {
        let table = self.table.load();
        let Some(table) = table.as_ref() else {
            return;
        };
        let Ok(mut shard) = table.shard(&journey).lock() else {
            self.metrics.flow_error("lock");
            return;
        };
        let known = shard.peek(&journey, flow.shape, started);
        let mut entry = known.unwrap_or(Entry {
            shape: flow.shape,
            state: State::default(),
            started,
            pending: 0,
            abandoned: 0,
            strikes: 0,
            born: 0,
        });
        match slot {
            None => entry.state.spent = u16::MAX,
            Some(slot) => {
                if let Some(used) = entry.state.tries.get_mut(slot) {
                    *used = u8::MAX;
                }
            }
        }
        if known == Some(entry) {
            return;
        }
        if known.is_none() {
            entry.born = shard.next();
        }
        let left = shard.put(journey, entry, Some(now));
        drop(shard);
        if left {
            self.metrics.flow_evicted();
        }
    }

    /// Asks the store about a request that passed its step, for a flow with
    /// `scope "global"`: the `budget` of the journey and a step with
    /// `tries` are counted there, and a step that runs once is taken there,
    /// so all three hold for all replicas at once. Every other request comes back as it is, and no request waits
    /// that is not on such a step.
    ///
    /// The store may say that the step is used up or taken: the request is
    /// refused as [`Flows::check`] refuses it, with `exhausted` or
    /// `repeated`. While the store is away the flow decides: it lets the
    /// replica go on with what it knows, or it answers 503 with the reason
    /// `FLOW_STORE`. A flow in `shadow` records and forwards.
    pub async fn shared(
        &self,
        policy: &CompiledPolicy,
        mut pending: Pending,
        now: u64,
        audit: &mut AuditRecord,
    ) -> Decision {
        let Some(flow) = policy.flows.get(usize::from(pending.place.flow)) else {
            return Decision::Go(pending);
        };
        if !asks_store(flow, &pending) {
            return Decision::Go(pending);
        }
        let step = pending.place.step;
        let holds = pending.held.as_ref().is_some_and(|held| held.bit != 0);
        let tries = flow.tries_of(usize::from(step));
        // As long as the journey can live, and the skew of a start on top.
        let age = now.saturating_sub(u64::from(pending.started));
        let left = u64::from(flow.expires_s).saturating_sub(age);
        let life_ms = left.saturating_add(SKEW_S).saturating_mul(1000);
        let journey = pending.journey;
        let enforce = flow.mode == Mode::Enforce;
        let started = pending.started;
        let mut away = false;
        let mut refused = None;
        // In the order of a proxy alone: the step that runs once, the
        // tries of the step and then the budget, each only for a request
        // that the one before let pass. So a request that the store
        // refuses for one of them spends nothing of the next, and what
        // the store counts is what an upstream may see. After an ask
        // without an answer no other is sent: the replica decides alone,
        // and one wait is all that the request pays.
        if holds {
            let mut token = [0; 16];
            if openssl::rand::rand_bytes(&mut token).is_err() {
                self.metrics.flow_error("random");
                away = true;
            } else {
                let key = share::once_key(&journey, step);
                let ask = share::Ask::Take {
                    key: key.clone(),
                    token,
                    life_ms,
                };
                match self.share.ask(ask).await {
                    Some(share::Answer::Taken) => {
                        self.metrics.flow_store("asked");
                        if let Some(held) = pending.held.as_mut() {
                            held.taken = self.share.taken(key, token).map(Box::new);
                        }
                    }
                    Some(share::Answer::Held) => refused = Some(Cause::Repeated),
                    // The ask may have reached the store after all, and
                    // the step may be this request's there. A request that
                    // goes on keeps it as its own, and gives it back when
                    // the upstream did not run the step. One that is
                    // refused gives it back now. Giving back what was
                    // never taken changes nothing.
                    Some(share::Answer::Count(_)) | None => {
                        away = true;
                        let taken = self.share.taken(key, token).map(Box::new);
                        match (flow.store_refuses && enforce, pending.held.as_mut()) {
                            (false, Some(held)) => held.taken = taken,
                            _ => {
                                if let Some(taken) = taken {
                                    taken.give();
                                }
                            }
                        }
                    }
                }
            }
        }
        if let (Some((slot, limit)), None, false) = (tries, refused, away) {
            let key = share::tries_key(&journey, step);
            match self.share.ask(share::Ask::Try { key, life_ms }).await {
                Some(share::Answer::Count(count)) if count > u64::from(limit) => {
                    self.used_up(flow, journey, started, Some(slot), now);
                    refused = Some(Cause::Exhausted);
                }
                Some(share::Answer::Count(_)) => self.metrics.flow_store("asked"),
                Some(share::Answer::Taken | share::Answer::Held) | None => away = true,
            }
        }
        if let (Some(budget), None, false) = (flow.budget, refused, away) {
            let key = share::budget_key(&journey);
            match self.share.ask(share::Ask::Try { key, life_ms }).await {
                Some(share::Answer::Count(count)) if count > u64::from(budget) => {
                    // This replica knows it from now on without asking.
                    self.used_up(flow, journey, started, None, now);
                    let entry = flow.steps.get(usize::from(step));
                    if entry.is_some_and(|step| step.after.is_empty()) {
                        // An entry step leaves a journey whose budget is
                        // used up behind, as the rule says: a new one. The
                        // step that it held of the old journey goes back,
                        // here and in the store.
                        if let Some(record) = audit.flow.as_mut() {
                            record.verdict = "start";
                            record.journey = None;
                        }
                        self.metrics.flow_decision(&flow.id, "start", mode(flow));
                        pending.held = None;
                        pending.start = true;
                        pending.journey = [0; 16];
                        pending.started = 0;
                        pending.state = State::default();
                        return Decision::Go(pending);
                    }
                    refused = Some(Cause::Exhausted);
                }
                Some(share::Answer::Count(_)) => self.metrics.flow_store("asked"),
                Some(share::Answer::Taken | share::Answer::Held) | None => away = true,
            }
        }
        // A request that does not go on was counted by this table when it
        // passed it. That goes back, as the step does.
        let stopped = away && flow.store_refuses && enforce;
        if refused.is_some() || stopped {
            self.uncount(flow, journey, started, step);
        }
        if let Some(cause) = refused {
            // The step goes back: in this table, and in the store when
            // this request had taken it there.
            drop(pending);
            if let Some(record) = audit.flow.as_mut() {
                record.verdict = "reject";
                record.cause = Some(cause.label());
            }
            self.metrics.flow_decision(&flow.id, "reject", mode(flow));
            if !enforce {
                audit.decision = "shadow";
                audit.shadow_reasons.push(cause.reason().into());
                return Decision::Shadow;
            }
            let status = if (400..=499).contains(&flow.status) {
                flow.status
            } else {
                ir::Flow::DEFAULT_STATUS
            };
            audit.reasons.push(cause.reason().into());
            audit.decision = "block";
            if flow.decoy.is_some() {
                return Decision::Decoy(status);
            }
            audit.status = status;
            return Decision::Refuse(status);
        }
        if away {
            if !flow.store_refuses {
                self.metrics.flow_store("fallback");
                self.metrics.flow_decision(&flow.id, "pass", mode(flow));
                return Decision::Go(pending);
            }
            self.metrics.flow_store("refused");
            if !enforce {
                // Nothing changes for the client of a flow in `shadow`.
                audit.shadow_reasons.push(REASON_STORE.into());
                self.metrics.flow_decision(&flow.id, "pass", mode(flow));
                return Decision::Go(pending);
            }
            drop(pending);
            if let Some(record) = audit.flow.as_mut() {
                record.verdict = "reject";
                record.cause = Some(CAUSE_STORE);
            }
            self.metrics.flow_decision(&flow.id, "reject", mode(flow));
            audit.reasons.push(REASON_STORE.into());
            audit.decision = "block";
            audit.status = 503;
            return Decision::Refuse(503);
        }
        self.metrics.flow_decision(&flow.id, "pass", mode(flow));
        Decision::Go(pending)
    }

    /// The name of a journey in an audit record. Without the key nobody
    /// can tell which journey id it stands for.
    fn name(&self, signing: &Signing<'_>, journey: &[u8; 16]) -> Option<String> {
        let mac = signing.mac(&[LABEL_JOURNEY, journey]);
        let [a, b, c, d, ..] = mac;
        (!signing.failed()).then(|| hex([a, b, c, d]))
    }

    /// The pin tag of a request: all zero for a flow without pin, none
    /// when the parts cannot be read or the MAC failed.
    fn pin(
        &self,
        flow: &ir::Flow,
        request: &Request<'_>,
        signing: &Signing<'_>,
    ) -> Option<[u8; 8]> {
        if flow.pin.is_empty() {
            return Some([0; 8]);
        }
        let parts = pin_parts(flow, request)?;
        let tag = arkgate_flow::pin_tag(flow, &parts, signing);
        (!signing.failed()).then_some(tag)
    }

    /// What the request carries for each value of the step. A value that
    /// cannot be read counts as `Missing` and never as a match: a header
    /// that is there twice, a body that was not read or does not parse, a
    /// pointer that finds nothing or a value that is no string or integer,
    /// and a value of no bytes or of more than the limit.
    fn values(
        &self,
        flow: &ir::Flow,
        step: &ir::FlowStep,
        request: &Request<'_>,
        signing: &Signing<'_>,
    ) -> [Value; 2] {
        let mut out = [Value::None, Value::None];
        if step.values.is_empty() {
            return out;
        }
        let parsed = std::cell::LazyCell::new(|| {
            let BodyState::Read(found) = &request.body else {
                return None;
            };
            // Two `content-type` headers are two readings of one body: the
            // proxy and the application may pick another one each.
            let mut kinds = request.headers.get_all(http::header::CONTENT_TYPE).iter();
            let kind = match (kinds.next(), kinds.next()) {
                (_, Some(_)) => return None,
                (kind, None) => kind,
            };
            let kind = kind.and_then(|value| value.to_str().ok()).unwrap_or("");
            // JSON is UTF-8. Another charset is another reading of the same
            // bytes in the application, so the value is not read at all.
            let lower = kind.to_ascii_lowercase();
            let charset = lower.split(';').skip(1).find_map(|part| {
                let (name, value) = part.split_once('=')?;
                (name.trim() == "charset").then(|| value.trim().trim_matches('"').to_owned())
            });
            if charset.is_some_and(|charset| charset != "utf-8") {
                return None;
            }
            body::parse(found.policy, kind, found.data).ok()?.ok()
        });
        for value in &step.values {
            let Some(cell) = out.get_mut(usize::from(value.slot)) else {
                continue;
            };
            let bytes = match &value.from {
                KeyPart::Header { name } => {
                    let mut lines = request.headers.get_all(name.as_str()).iter();
                    match (lines.next(), lines.next()) {
                        (Some(line), None) => Some(line.as_bytes().to_vec()),
                        _ => None,
                    }
                }
                // Nobody read it: no part in the rule.
                KeyPart::Json { .. } if matches!(request.body, BodyState::NotRead) => {
                    continue;
                }
                KeyPart::Json {
                    pointer, lowercase, ..
                } => parsed
                    .as_ref()
                    .and_then(|body| body.pointer(pointer))
                    .and_then(|found| json_text(found, *lowercase)),
                _ => None,
            };
            let usable =
                bytes.filter(|bytes| (1..=ir::Flow::MAX_VALUE_BYTES).contains(&bytes.len()));
            *cell = match usable {
                Some(bytes) => {
                    Value::Tag(arkgate_flow::value_tag(flow, value.slot, &bytes, signing))
                }
                None => Value::Missing,
            };
        }
        if signing.failed() {
            // A tag that the library failed to make is no value.
            for cell in &mut out {
                if !matches!(cell, Value::None) {
                    *cell = Value::Missing;
                }
            }
        }
        out
    }

    /// What ties a ticket of `flow` to the caller of this request.
    fn bound(
        &self,
        flow: &ir::Flow,
        subject: Option<&Subject>,
        signing: &Signing<'_>,
    ) -> Option<[u8; 8]> {
        match flow.bind {
            FlowBind::Ticket => Some([0; 8]),
            FlowBind::Subject => {
                let tag = arkgate_flow::subject_tag(flow, subject?.as_bytes(), signing);
                // All zero is how a ticket says that it is bound to nobody.
                (!signing.failed() && tag != [0; 8]).then_some(tag)
            }
        }
    }

    /// The journey of a request on a step of `flow` as its ticket shows
    /// it, when the ticket is one of this flow, of this time and of this
    /// caller. The table is not asked here.
    fn read(
        &self,
        flow: &ir::Flow,
        headers: &http::HeaderMap,
        bound: &mut impl FnMut() -> Option<[u8; 8]>,
        pin: &mut impl FnMut() -> Option<[u8; 8]>,
        now: u64,
        signing: &Signing<'_>,
    ) -> Read {
        let text = match carried(flow, headers) {
            Carried::Absent | Carried::Twice => return Read::none(Cause::NoJourney, None),
            Carried::Once(text) => text,
        };
        let ticket = match arkgate_flow::open(flow, text, signing) {
            Ok(ticket) => ticket,
            Err(reason) => return Read::none(fault(reason), None),
        };
        if signing.failed() {
            return Read::none(Cause::Forged, None);
        }
        if u64::from(ticket.started) > now.saturating_add(SKEW_S) {
            return Read::none(Cause::Forged, None);
        }
        // From here on the journey is one that a proxy signed.
        let signed = Some(ticket.journey);
        if arkgate_flow::is_expired(flow, ticket.started, now) {
            return Read::none(Cause::Expired, signed);
        }
        match flow.bind {
            // A ticket that names a subject was not made for this flow as
            // it is now.
            FlowBind::Ticket if ticket.subject != [0; 8] => {
                return Read::none(Cause::Forged, signed);
            }
            FlowBind::Ticket => {}
            FlowBind::Subject => {
                // No verified subject on this request, or another one.
                let same = bound().is_some_and(|tag| openssl::memcmp::eq(&tag, &ticket.subject));
                if !same {
                    return Read::none(Cause::Actor, signed);
                }
            }
        }
        // A journey belongs to the client that started it. A flow without
        // pin has nothing to compare.
        if !flow.pin.is_empty() {
            let same = pin().is_some_and(|tag| openssl::memcmp::eq(&tag, &ticket.pin));
            if !same {
                return Read::none(Cause::Actor, signed);
            }
        }
        let state = State {
            done: ticket.done,
            ended: ticket.ended,
            last: ticket.last,
            values: ticket.values,
            ..State::default()
        };
        Read {
            journey: Journey::Live(state),
            ticket: Some(ticket),
            signed,
        }
    }

    /// The verdict for a request whose ticket shows a live journey: the
    /// rule over the union of the ticket and of what the table has of the
    /// same journey, found in the lock of its shard.
    ///
    /// A step that runs once is also reserved there. The journey is put
    /// into the table when it is not in it, so that no ticket gets past
    /// the reservation, and a second request for the step is refused as
    /// repeated while the first is in flight. An entry step is not
    /// reserved: the rule passes it always, and `once` has no effect on it.
    fn settle(
        &self,
        flow: &ir::Flow,
        place: Place,
        ticket: &Ticket,
        state: State,
        asked: Asked<'_>,
    ) -> Settled {
        let Asked {
            now,
            carried,
            cross_site_navigation,
            unread,
        } = asked;
        let none = |cause: Cause| {
            let journey = Journey::None(cause);
            let verdict = arkgate_flow::check(flow, place.step, &journey, now, carried);
            Settled::of(journey, verdict, None)
        };
        let reserve = flow
            .steps
            .get(usize::from(place.step))
            .is_some_and(|step| step.once && !step.after.is_empty());
        let table = self.table.load();
        let Some(table) = table.as_ref() else {
            // A request of a policy with a flow, between the moment that
            // policy became active and the moment the table followed. A
            // step that runs once has nothing to be reserved in, and
            // strikes and tries have nowhere to be counted.
            if reserve || arkgate_flow::counts(flow, place.step) {
                self.metrics.flow_error("table");
                return none(Cause::NoJourney);
            }
            let journey = Journey::Live(state);
            let mut verdict = arkgate_flow::check(flow, place.step, &journey, now, carried);
            // The body was not read and the request would pass: no path
            // skips this, see below.
            if unread && verdict == Verdict::Pass {
                verdict = Verdict::Reject(Cause::Mismatch);
            }
            return Settled::of(journey, verdict, None);
        };
        let Ok(mut shard) = table.shard(&ticket.journey).lock() else {
            // What this shard knew of `once` and `end` cannot be read, so
            // the journey is not taken on the word of its ticket.
            self.metrics.flow_error("lock");
            return none(Cause::NoJourney);
        };
        // The lookup also marks the journey as used.
        let known = shard.find(&ticket.journey, flow.shape, ticket.started);
        if known.is_none() && shard.forgot(ticket.started) {
            // A journey with knowledge beyond its ticket left the table
            // after this one started. This one may be that journey, so its
            // ticket is not taken for the whole truth: the client starts
            // again, which an entry step does right here.
            drop(shard);
            self.metrics.flow_forgotten();
            return none(Cause::NoJourney);
        }
        let mut state = known.map_or(state, |entry| state.merge(entry.state));
        let strikes = known.map_or(0, |entry| entry.strikes);
        let enforce = flow.mode == Mode::Enforce;
        // In `shadow` nothing is ever locked in the table: a lock would
        // outlive the switch to `enforce`, which the shape does not see.
        // A journey that reached the limit is treated as locked for this
        // request only, so the record says what `enforce` would do.
        let limit = flow.strikes;
        let reached = limit.is_some_and(|limit| strikes >= limit);
        if !enforce && reached {
            state.locked = true;
        }
        let journey = Journey::Live(state);
        let mut verdict = arkgate_flow::check(flow, place.step, &journey, now, carried);
        // A step that runs once is held by a request in flight, or was left
        // taken. That is a refusal as repeated, and no strike: the client
        // did nothing that was wrong, the first request is not over.
        let bit = 1u32.checked_shl(place.step.into());
        let pending = known.map_or(0, |entry| entry.pending);
        let abandoned = known.map_or(0, |entry| entry.abandoned);
        let mut held_by_flight = false;
        if reserve && verdict == Verdict::Pass {
            match bit {
                Some(bit) if (pending | abandoned) & bit == 0 => {}
                Some(_) => {
                    verdict = Verdict::Reject(Cause::Repeated);
                    held_by_flight = true;
                }
                // A step of the flow has a bit: at most 32 steps by the
                // compiler.
                None => verdict = Verdict::Reject(Cause::Repeated),
            }
        }
        // The body was not read because the request could not pass without
        // it, and the table changed since: the request would pass now. It
        // is refused, as a value that cannot be read is, and it is no strike
        // and completes nothing.
        if unread && verdict == Verdict::Pass {
            return Settled::of(journey, Verdict::Reject(Cause::Mismatch), None);
        }
        // A refusal of a live journey that counts is a strike, in the lock
        // that decided it. A journey that is not in the table gets its
        // entry now. At the limit of the flow the journey is locked, and
        // the table is the only one that knows.
        if let (Verdict::Reject(cause), Some(limit)) = (verdict, limit) {
            let refusal = arkgate_flow::Refusal {
                cross_site_navigation,
                pending: held_by_flight,
                clock_behind: u64::from(state.last) > now,
            };
            if arkgate_flow::is_strike(cause, refusal) {
                let strikes = strikes.saturating_add(1);
                let at_limit = strikes >= limit;
                let mut after = state;
                after.locked =
                    known.is_some_and(|entry| entry.state.locked) || (enforce && at_limit);
                let born = match known {
                    Some(entry) => entry.born,
                    None => shard.next(),
                };
                let entry = Entry {
                    shape: flow.shape,
                    state: after,
                    started: ticket.started,
                    pending,
                    abandoned,
                    strikes,
                    born,
                };
                // A locked journey is knowledge of the table, one with
                // strikes that is not locked yet is not.
                let keep = entry.knows(once(flow)).then_some(now);
                let left = shard.put(ticket.journey, entry, keep);
                drop(shard);
                if left {
                    self.metrics.flow_evicted();
                }
                if after.locked && !state.locked {
                    self.metrics.flow_locked(&flow.id);
                    self.tell(flow, ticket.journey, ticket.started, after);
                }
                let mut settled = Settled::of(journey, verdict, None);
                settled.would_lock = !enforce && at_limit && cause != Cause::Locked;
                return settled;
            }
        }
        if verdict != Verdict::Pass {
            return Settled::of(journey, verdict, None);
        }
        // The request goes to the upstream from here. A flow with a
        // `budget` and a step with `tries` count it now, under the lock
        // that let it pass, so two requests at once are two counts. A step
        // that runs once is reserved in the same entry.
        let counted = arkgate_flow::counts(flow, place.step);
        let taken = bit.filter(|_| reserve);
        if !counted && taken.is_none() {
            return Settled::of(journey, verdict, None);
        }
        let state = if counted {
            arkgate_flow::count(flow, place.step, state)
        } else {
            state
        };
        let journey = Journey::Live(state);
        let born = match known {
            Some(entry) => entry.born,
            None => shard.next(),
        };
        let entry = Entry {
            shape: flow.shape,
            state,
            started: ticket.started,
            pending: pending | taken.unwrap_or(0),
            abandoned,
            strikes,
            born,
        };
        let left = shard.put(ticket.journey, entry, Some(now));
        drop(shard);
        if left {
            self.metrics.flow_evicted();
        }
        let Some(bit) = taken else {
            return Settled::of(journey, verdict, None);
        };
        let held = Reservation {
            table: Arc::clone(table),
            journey: ticket.journey,
            shape: flow.shape,
            started: ticket.started,
            born,
            bit,
            once: once(flow),
            sent: false,
            enforce: flow.mode == Mode::Enforce,
            taken: None,
        };
        Settled::of(journey, verdict, Some(held))
    }

    /// Whether a request on the step `place` can still pass, from what it
    /// carries besides the body: an entry step, or a ticket that opens, for
    /// this caller, of a journey that every rule but the values lets
    /// through. Only such a request is worth reading its body for. Changes
    /// nothing.
    pub fn admits(
        &self,
        policy: &CompiledPolicy,
        place: Place,
        request: &Request<'_>,
        subject: Option<&Subject>,
        now: u64,
    ) -> bool {
        let flow = policy.flows.get(usize::from(place.flow));
        let step = flow.and_then(|flow| flow.steps.get(usize::from(place.step)));
        let (Some(flow), Some(step)) = (flow, step) else {
            return false;
        };
        if step.after.is_empty() {
            return true;
        }
        let signing = Signing::new(&self.key);
        let mut tag: Option<Option<[u8; 8]>> = None;
        let mut bound = || *tag.get_or_insert_with(|| self.bound(flow, subject, &signing));
        let mut pinned: Option<Option<[u8; 8]>> = None;
        let mut pin = || *pinned.get_or_insert_with(|| self.pin(flow, request, &signing));
        let read = self.read(flow, request.headers, &mut bound, &mut pin, now, &signing);
        let (Journey::Live(mut state), Some(ticket)) = (read.journey, &read.ticket) else {
            return false;
        };
        let open = [Value::None; 2];
        let reserve = step.once;
        let table = self.table.load();
        if let Some(table) = table.as_ref() {
            let Ok(shard) = table.shard(&ticket.journey).lock() else {
                return false;
            };
            let known = shard.peek(&ticket.journey, flow.shape, ticket.started);
            if known.is_none() && shard.forgot(ticket.started) {
                return false;
            }
            if let Some(entry) = known {
                state = state.merge(entry.state);
                let bit = 1u32.checked_shl(place.step.into()).unwrap_or(0);
                if reserve && (entry.pending | entry.abandoned) & bit != 0 {
                    return false;
                }
            }
        } else if reserve {
            return false;
        }
        let journey = Journey::Live(state);
        arkgate_flow::check(flow, place.step, &journey, now, &open) == Verdict::Pass
    }

    /// Decides a request on the step `place`, after every other decision
    /// allowed it. Writes the `flow` field, the reason and the decision
    /// into the audit record, and counts the verdict.
    pub fn check(
        &self,
        policy: &CompiledPolicy,
        place: Place,
        request: &Request<'_>,
        subject: Option<&Subject>,
        now: u64,
        audit: &mut AuditRecord,
    ) -> Decision {
        let flow = policy.flows.get(usize::from(place.flow));
        let step = flow.and_then(|flow| flow.steps.get(usize::from(place.step)));
        let (Some(flow), Some(step)) = (flow, step) else {
            // The program of a snapshot is built from its own policy, so
            // this is not reached. A step that cannot be read is refused.
            self.metrics.flow_error("place");
            audit.decision = "block";
            audit.reasons.push("ENGINE_ERROR".into());
            audit.status = 503;
            return Decision::Refuse(503);
        };
        let signing = Signing::new(&self.key);
        // Computed once, and only for a request that needs it.
        let mut tag: Option<Option<[u8; 8]>> = None;
        let mut bound = || *tag.get_or_insert_with(|| self.bound(flow, subject, &signing));
        let mut pinned: Option<Option<[u8; 8]>> = None;
        let mut pin = || *pinned.get_or_insert_with(|| self.pin(flow, request, &signing));
        let read = self.read(flow, request.headers, &mut bound, &mut pin, now, &signing);
        // What the request carries for the values of the step.
        let carried = self.values(flow, step, request, &signing);
        // Another site can make a browser send the flow cookie only on a
        // top-level navigation with a safe method, and never a ticket that
        // travels in a header.
        let cross_site_navigation = flow.carrier == FlowCarrier::Cookie
            && matches!(*request.method, http::Method::GET | http::Method::HEAD)
            && request
                .headers
                .get_all("sec-fetch-site")
                .iter()
                .any(|value| {
                    value
                        .as_bytes()
                        .trim_ascii()
                        .eq_ignore_ascii_case(b"cross-site")
                });
        let unread = matches!(request.body, BodyState::NotRead)
            && step
                .values
                .iter()
                .any(|value| matches!(value.from, KeyPart::Json { .. }));
        let Settled {
            journey,
            verdict,
            held,
            would_lock,
        } = match (read.journey, &read.ticket) {
            (Journey::Live(state), Some(ticket)) => self.settle(
                flow,
                place,
                ticket,
                state,
                Asked {
                    now,
                    carried: &carried,
                    cross_site_navigation,
                    unread,
                },
            ),
            (journey, _) => Settled::of(
                journey,
                arkgate_flow::check(flow, place.step, &journey, now, &carried),
                None,
            ),
        };
        let mode = mode(flow);
        let mut record = FlowRecord {
            id: flow.id.clone(),
            step: step.id.clone(),
            mode,
            verdict: "reject",
            cause: None,
            completed: false,
            journey: read.signed.and_then(|id| self.name(&signing, &id)),
            decoy: false,
        };
        let decision = match (verdict, read.ticket, journey) {
            (Verdict::Start, ..) => {
                record.verdict = "start";
                // The journey that starts is another one than the ticket
                // of an ended one names. It gets its name when it starts.
                record.journey = None;
                Decision::Go(Pending {
                    place,
                    start: true,
                    journey: [0; 16],
                    started: 0,
                    state: State::default(),
                    subject: bound(),
                    pin: pin().unwrap_or([0; 8]),
                    carried,
                    held: None,
                })
            }
            (Verdict::Pass, Some(ticket), Journey::Live(state)) => {
                record.verdict = "pass";
                Decision::Go(Pending {
                    place,
                    start: false,
                    journey: ticket.journey,
                    started: ticket.started,
                    state,
                    subject: Some(ticket.subject),
                    pin: ticket.pin,
                    carried,
                    held,
                })
            }
            (other, ..) => {
                // A journey that goes on has the ticket that it came with.
                // The rule gives no `Pass` without one, and one that did
                // come would be refused here.
                let cause = match other {
                    Verdict::Reject(cause) => cause,
                    Verdict::Start | Verdict::Pass => Cause::NoJourney,
                };
                record.cause = Some(cause.label());
                if flow.mode == Mode::Enforce {
                    // 400 to 499 by the compiler. A status of any other
                    // kind would not say that the request was refused.
                    let status = if (400..=499).contains(&flow.status) {
                        flow.status
                    } else {
                        ir::Flow::DEFAULT_STATUS
                    };
                    audit.reasons.push(cause.reason().into());
                    if flow.decoy.is_some() {
                        // The decoy decides the rest: where the request
                        // goes, and the status when it cannot go there.
                        audit.decision = "block";
                        Decision::Decoy(status)
                    } else {
                        audit.decision = "block";
                        audit.status = status;
                        Decision::Refuse(status)
                    }
                } else {
                    audit.decision = "shadow";
                    audit.shadow_reasons.push(cause.reason().into());
                    if would_lock {
                        audit.shadow_reasons.push(Cause::Locked.reason().into());
                    }
                    Decision::Shadow
                }
            }
        };
        if signing.failed() {
            self.metrics.flow_error("mac");
        }
        // A step that the store still has to answer for is counted when it
        // has, in [`Flows::shared`], as what it was in the end.
        let open = matches!(&decision, Decision::Go(pending) if asks_store(flow, pending));
        if !open {
            self.metrics.flow_decision(&flow.id, record.verdict, mode);
        }
        audit.flow = Some(record);
        decision
    }

    /// Decides a request that is outside a guard of the flow at `flow`: its path is under the guard and its route is no step of the
    /// flow and none of the open ones. Called where a step is decided, after
    /// every other decision allowed the request. It reads no ticket, counts
    /// no strike and changes no journey. Writes the `flow` field with an
    /// empty step, the reason and the decision into the audit record.
    pub fn outside(
        &self,
        policy: &CompiledPolicy,
        flow: usize,
        audit: &mut AuditRecord,
    ) -> Decision {
        let Some(flow) = policy.flows.get(flow) else {
            return Decision::Shadow;
        };
        let cause = Cause::Outside;
        let mode = mode(flow);
        let decision = if flow.mode == Mode::Enforce {
            let status = if (400..=499).contains(&flow.status) {
                flow.status
            } else {
                ir::Flow::DEFAULT_STATUS
            };
            audit.reasons.push(cause.reason().into());
            audit.decision = "block";
            if flow.decoy.is_some() {
                Decision::Decoy(status)
            } else {
                audit.status = status;
                Decision::Refuse(status)
            }
        } else {
            audit.decision = "shadow";
            audit.shadow_reasons.push(cause.reason().into());
            Decision::Shadow
        };
        self.metrics.flow_decision(&flow.id, "reject", mode);
        audit.flow = Some(FlowRecord {
            id: flow.id.clone(),
            step: String::new(),
            mode,
            verdict: "reject",
            cause: Some(cause.label()),
            completed: false,
            journey: None,
            decoy: false,
        });
        decision
    }

    /// Records the step of a request that passed, at the moment the final
    /// header of the answer of its upstream is read, and only when the
    /// status is a success of the step. The journey gets the step under the
    /// lock of its shard, as the union with what the table has by then, so
    /// two steps of one journey that complete at the same time both stay.
    /// What comes back is the new ticket, for [`Flows::stamp`].
    ///
    /// Takes the pending step, so a second call does nothing. A `once` step
    /// that the request held becomes the completed step, or is given back
    /// when the status is no success: the upstream said that it did not
    /// run the step.
    pub fn record(
        &self,
        policy: &CompiledPolicy,
        pending: &mut Option<Pending>,
        status: u16,
        now: u64,
        record: &mut Option<FlowRecord>,
    ) -> Option<Issued> {
        let mut pending = pending.take()?;
        let flow = policy.flows.get(usize::from(pending.place.flow));
        let step = flow.and_then(|flow| flow.steps.get(usize::from(pending.place.step)));
        let (Some(flow), Some(step)) = (flow, step) else {
            self.metrics.flow_error("place");
            return None;
        };
        if !arkgate_flow::is_success(step, status) || !arkgate_flow::readable(&pending.carried) {
            if let Some(held) = pending.held.as_mut() {
                held.release();
            }
            return None;
        }
        let Some(subject) = pending.subject else {
            // A journey that is bound to a subject cannot start without
            // one. The request went on as an entry step does, and no
            // ticket says so.
            self.metrics.flow_error("subject");
            return None;
        };
        let (journey, started) = if pending.start {
            let mut journey = [0; 16];
            if openssl::rand::rand_bytes(&mut journey).is_err() {
                self.metrics.flow_error("random");
                return None;
            }
            (journey, u32::try_from(now).unwrap_or(u32::MAX))
        } else {
            (pending.journey, pending.started)
        };
        let state = match self.table.load().as_ref() {
            Some(table) => {
                let Ok(mut shard) = table.shard(&journey).lock() else {
                    self.metrics.flow_error("lock");
                    return None;
                };
                let known = shard.peek(&journey, flow.shape, started);
                if !pending.start && known.is_none() && shard.forgot(started) {
                    // The journey left the table while the request was with
                    // the upstream, and a journey with knowledge left with
                    // or after it. Nothing is put back from a ticket.
                    drop(shard);
                    self.metrics.flow_forgotten();
                    return None;
                }
                let before = known.map_or(State::default(), |entry| entry.state);
                let state = arkgate_flow::complete(
                    flow,
                    pending.place.step,
                    pending.state.merge(before),
                    now,
                    &pending.carried,
                );
                // The step that this request held becomes the completed
                // step, in the same lock: no request finds it free between.
                // Only in the entry that it was reserved in.
                let mine = match (pending.held.as_mut(), known) {
                    (Some(held), Some(entry))
                        if Arc::ptr_eq(&held.table, table) && held.born == entry.born =>
                    {
                        std::mem::take(&mut held.bit)
                    }
                    _ => 0,
                };
                let born = match known {
                    Some(entry) => entry.born,
                    None => shard.next(),
                };
                let entry = Entry {
                    shape: flow.shape,
                    state,
                    started,
                    pending: known.map_or(0, |entry| entry.pending) & !mine,
                    abandoned: known.map_or(0, |entry| entry.abandoned),
                    strikes: known.map_or(0, |entry| entry.strikes),
                    born,
                };
                let keep = entry.knows(once(flow)).then_some(now);
                let left = shard.put(journey, entry, keep);
                drop(shard);
                if left {
                    self.metrics.flow_evicted();
                }
                // The end of the journey and a step that ran once are for
                // every replica.
                if state.ended || state.done & once(flow) != 0 {
                    self.tell(flow, journey, started, state);
                }
                state
            }
            // A request of a policy with a flow, between the moment that
            // policy became active and the moment the table followed.
            None => {
                self.metrics.flow_error("table");
                arkgate_flow::complete(
                    flow,
                    pending.place.step,
                    pending.state,
                    now,
                    &pending.carried,
                )
            }
        };
        // The step is complete from here on, whatever the client gets.
        if let Some(record) = record.as_mut() {
            record.completed = true;
        }
        let signing = Signing::new(&self.key);
        let ticket = Ticket {
            journey,
            done: state.done,
            ended: state.ended,
            started,
            subject,
            last: state.last,
            pin: pending.pin,
            values: state.values,
        };
        let text = arkgate_flow::seal(flow, &ticket, &signing);
        let name = self.name(&signing, &journey);
        if signing.failed() {
            // The table has the step and the client has no ticket for it,
            // as when a client loses an answer.
            self.metrics.flow_error("mac");
            return None;
        }
        if let Some(record) = record.as_mut() {
            record.journey = name;
        }
        Some(match flow.carrier {
            FlowCarrier::Cookie => {
                let age = now.saturating_sub(u64::from(started));
                let left = u64::from(flow.expires_s).saturating_sub(age);
                // The id of a flow and a ticket are of letters, digits,
                // `-` and `_` only, so nothing here can end the value.
                let value = format!(
                    "{COOKIE}{}={text}; Path=/; Max-Age={left}; Secure; HttpOnly; SameSite=Lax",
                    flow.id
                );
                Issued {
                    cookie: true,
                    value,
                }
            }
            FlowCarrier::Header => Issued {
                cookie: false,
                value: text,
            },
        })
    }

    /// Writes the ticket of a completed step into a header that goes to
    /// the client, with `cache-control: no-store`: an answer with a ticket
    /// is for one client.
    pub fn stamp(&self, issued: Option<&Issued>, header: &mut ResponseHeader) {
        let Some(issued) = issued else {
            return;
        };
        let written = if issued.cookie {
            // Beside the cookies of the upstream, never in their place.
            let appended = header.append_header("set-cookie", issued.value.as_str());
            appended.map(|_| ())
        } else {
            header.insert_header(HEADER, issued.value.as_str())
        };
        let written = written.and_then(|()| header.insert_header("cache-control", "no-store"));
        if written.is_err() {
            self.metrics.flow_error("header");
        }
    }

    /// [`Flows::record`] and [`Flows::stamp`] in one, where the header of
    /// the upstream is the one that goes on to the client.
    pub fn complete(
        &self,
        policy: &CompiledPolicy,
        pending: &mut Option<Pending>,
        status: u16,
        now: u64,
        header: &mut ResponseHeader,
        record: &mut Option<FlowRecord>,
    ) {
        let issued = self.record(policy, pending, status, now, record);
        self.stamp(issued.as_ref(), header);
    }
}

pub mod share;

#[cfg(test)]
mod tests;
