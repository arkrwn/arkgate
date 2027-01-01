//! The pools that a proxy serves, stages 2 and 3: which
//! endpoint of a pool gets a request, how many requests each endpoint and
//! the pool have in progress, and when one is refused.
//!
//! A pool is of the process file only, so this state is built once at the
//! start and no reload of a policy touches it. A request for a pool reads
//! the counters of its endpoints, draws from the generator of its thread
//! and claims a place with an atomic update. It takes no lock and
//! allocates nothing. A request for a single upstream finds no pool and
//! goes on as before.
//!
//! A pool with a `dns` line has as many places as its answer may bring, and
//! who sits at a place changes with the answers. The counters
//! and the states stay with the place, so a request never waits for a
//! change of the endpoints.
use super::{
    breaker::{self, Admit, Breaker},
    health,
    model::MAX_ENDPOINTS,
    outlier::{Availability, Change, Counts, Tracker},
    retry::{self, Attempts, Facts, Sent},
    select::{self, Rng, Slot},
    split,
    stats::Stats,
};
use crate::{
    AuditRecord,
    config::{Config, Target, one},
    snapshot::Result,
};
use arc_swap::ArcSwapOption;
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use std::{
    cell::RefCell,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
};

/// The name of a pool in an audit record, shared and not copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(pub(super) Arc<str>);

impl Name {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl serde::Serialize for Name {
    fn serialize<S: serde::Serializer>(&self, to: S) -> std::result::Result<S::Ok, S::Error> {
        to.serialize_str(&self.0)
    }
}

/// Why a request got no endpoint of its pool. Overload is an answer the
/// proxy gives: 503 with `Retry-After: 1` and the reason `UPSTREAM_OVERLOAD`.
#[derive(Debug)]
pub enum Refusal {
    Overload(Name),
    /// The pool answers at once, with a reason of its own.
    Denied(Name, Why),
    Internal(&'static str),
}

/// Why a pool refused a request without asking an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The circuit breaker is open. The answer carries `Retry-After`.
    Breaker { retry_after: u32 },
    /// Every endpoint is down by its health check.
    Unavailable,
}

impl Why {
    pub fn metric(self) -> &'static str {
        match self {
            Self::Breaker { .. } => "breaker",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::Breaker { .. } => "UPSTREAM_BREAKER_OPEN",
            Self::Unavailable => "UPSTREAM_UNAVAILABLE",
        }
    }
}

/// What an audit record calls an endpoint: 8 hexadecimal characters of a
/// keyed hash over the name of the pool and the address. It tells the
/// endpoints of a pool apart and is the same for as long as the key is.
/// Without the key nobody can test a guessed address against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id([u8; 8]);

impl Id {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    fn of(key: &PKey<openssl::pkey::Private>, pool: &str, address: SocketAddr) -> Result<Self> {
        let mut signer = Signer::new(MessageDigest::sha256(), key)?;
        // The length keeps a name that ends like an address apart.
        signer.update(&(pool.len() as u64).to_be_bytes())?;
        signer.update(pool.as_bytes())?;
        signer.update(one(address).to_string().as_bytes())?;
        let mac = signer.sign_to_vec()?;
        let mut id = [0; 8];
        for (pair, byte) in id.as_chunks_mut::<2>().0.iter_mut().zip(&mac) {
            *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]];
        }
        Ok(Self(id))
    }
}

impl serde::Serialize for Id {
    fn serialize<S: serde::Serializer>(&self, to: S) -> std::result::Result<S::Ok, S::Error> {
        to.serialize_str(self.as_str())
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// The key of the endpoint names: the `split-key` of the file, so that
/// proxies with one file agree, or a random one for this process. The raw
/// bytes are dropped once the HMAC key is built.
fn key(config: &Config) -> Result<PKey<openssl::pkey::Private>> {
    let bytes = match &config.split_key {
        Some(path) => split::key_bytes("split-key", path)?,
        None => {
            let mut bytes = vec![0; 32];
            openssl::rand::rand_bytes(&mut bytes)?;
            bytes
        }
    };
    Ok(PKey::hmac(&bytes)?)
}

/// Who sits at a place of a pool.
struct Seat {
    address: SocketAddr,
    id: Id,
}

/// One place of a pool. A pool of the file has an endpoint at every place
/// for good. A pool with a `dns` line has an endpoint at a place while an
/// answer names it.
struct Place {
    seat: ArcSwapOption<Seat>,
    weight: u32,
    /// Its requests in progress. Only `choose` adds and only the end of a
    /// `Lease` takes away.
    busy: AtomicU32,
}

/// What a pool with a `dns` line asks, and what it needs to seat an answer.
pub struct Source {
    pub name: String,
    pub port: u16,
    /// Seconds between two questions.
    pub refresh: u32,
    /// Seconds that the last good answer is kept.
    pub keep: u32,
    /// Most addresses of one answer.
    pub max: usize,
    key: PKey<openssl::pkey::Private>,
    /// When the last good answer came, in milliseconds of the clock of the
    /// pools, plus one. Zero: none came yet.
    good_ms: AtomicU64,
    /// Until when the endpoints may be used without a new good answer.
    until_ms: AtomicU64,
}

/// What an answer changed in a pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seated {
    pub added: usize,
    pub removed: usize,
    pub now: usize,
}

/// One pool with the counters of its endpoints.
pub struct Served {
    name: Name,
    /// The place of its `tls` block for `Trust::peer`. It is the one of the
    /// pool for every endpoint.
    tls: Option<usize>,
    /// Most requests in progress on one endpoint. The default is 1024.
    endpoint_limit: u32,
    /// Most requests in progress on the pool, when the file names it.
    pool_limit: Option<u32>,
    /// Requests in progress on all endpoints together.
    busy_total: AtomicU32,
    /// The outlier state of this pool, when the file has an `outlier` line.
    outlier: Option<Tracker>,
    /// Probes of its endpoints, when the file has a `health` line.
    health: Option<health::State>,
    /// The circuit breaker, when the file has a `breaker` line.
    breaker: Option<Breaker>,
    /// Retries to another endpoint, when the file has a `retry` line.
    retry: Option<retry::Plan>,
    stats: Option<Arc<Stats>>,
    places: Box<[Place]>,
    /// One bit for each place that has an endpoint.
    seated: AtomicU32,
    /// The address that stands for the pool in a `Target`: its first
    /// endpoint, or for a pool with a `dns` line an address that is never
    /// dialed.
    stand_in: SocketAddr,
    /// The `dns` line, when the pool has one.
    source: Option<Source>,
}

/// A request in progress on one endpoint. The count of that endpoint goes
/// down when this value is dropped, and nowhere else: at the end of the
/// request, at an error, when the client leaves and the request is
/// cancelled, when Pingora tries again, and when a panic unwinds.
pub struct Lease {
    pool: Arc<Served>,
    at: usize,
    /// The endpoint that sat at the place when this request took it.
    address: SocketAddr,
    id: Id,
    /// Whether this request holds the one half-open trial of its endpoint.
    trial: AtomicBool,
    /// Whether this request holds the half-open trial of the pool breaker.
    breaker_trial: AtomicBool,
    /// The attempts of the request that this lease is one of.
    attempts: Attempts,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(place) = self.pool.places.get(self.at) {
            place.busy.fetch_sub(1, Ordering::Relaxed);
        }
        self.pool.busy_total.fetch_sub(1, Ordering::Relaxed);
        if self.trial.swap(false, Ordering::AcqRel)
            && self.sits()
            && let Some(outlier) = &self.pool.outlier
        {
            outlier.release_trial(self.at);
        }
        if self.breaker_trial.swap(false, Ordering::AcqRel)
            && let Some(breaker) = &self.pool.breaker
        {
            breaker.release_trial();
        }
    }
}

impl Lease {
    /// Writes the pool and the endpoint into the audit record.
    pub fn record(&self, audit: &mut AuditRecord) {
        audit.upstream = Some(self.pool.name.clone());
        audit.endpoint = Some(self.id);
        audit.attempts = (self.attempts.count > 1).then_some(self.attempts.count);
        if self.breaker_trial.load(Ordering::Relaxed) {
            audit.breaker = Some("half-open");
        }
    }

    pub fn pool_name(&self) -> &str {
        self.pool.name()
    }

    pub fn address(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    /// Whether the endpoint of this request still sits at its place. An
    /// answer of the resolver can give the place to another address while
    /// the request runs, and what the request then learns says nothing
    /// about the new one.
    fn sits(&self) -> bool {
        self.pool.source.is_none() || self.pool.address_at(self.at) == Some(self.address)
    }

    fn outcome(
        &self,
        now_ms: u64,
        failed: bool,
        change: impl FnOnce(&Tracker, bool) -> Option<Change>,
    ) -> Option<Change> {
        let mut trial = false;
        let mut result = None;
        if let Some(outlier) = self.pool.outlier.as_ref().filter(|_| self.sits()) {
            trial = self.trial.swap(false, Ordering::AcqRel);
            result = change(outlier, trial);
        }
        self.feed(now_ms, failed, result, trial);
        result
    }

    /// Gives the end of an attempt to the circuit breaker. A failure that
    /// the outlier detection took is not counted a second time.
    fn feed(&self, now_ms: u64, failed: bool, change: Option<Change>, endpoint_trial: bool) {
        let Some(breaker) = self.pool.breaker.as_ref() else {
            return;
        };
        let mine = self.breaker_trial.swap(false, Ordering::AcqRel);
        let outcome = match (failed, breaker::taken_by_outlier(change, endpoint_trial)) {
            (true, true) => breaker::Outcome::Ignored,
            (true, false) => breaker::Outcome::Failed,
            (false, _) => breaker::Outcome::Ok,
        };
        if breaker.record(now_ms, outcome, mine) {
            if let Some(stats) = &self.pool.stats {
                stats.breaker_opened(self.pool.name());
            }
            eprintln!("upstream {}: the circuit breaker is open", self.pool.name());
        }
    }

    /// Records a response from the endpoint. A named status is a failure;
    /// any other response closes a half-open trial or resets its failures.
    pub fn outcome_response(&self, status: u16, now_ms: u64) -> Option<Change> {
        let failed = self
            .pool
            .breaker
            .as_ref()
            .is_some_and(|b| b.status_failure(status));
        self.outcome(now_ms, failed, |outlier, trial| {
            outlier.response(self.at, now_ms, status, trial)
        })
    }

    pub fn outcome_connect_failed(&self, now_ms: u64) -> Option<Change> {
        self.outcome(now_ms, true, |outlier, trial| {
            outlier.connect_failed(self.at, now_ms, trial)
        })
    }

    pub fn outcome_closed(&self, now_ms: u64) -> Option<Change> {
        self.outcome(now_ms, true, |outlier, trial| {
            outlier.closed(self.at, now_ms, trial)
        })
    }

    pub fn outcome_timed_out(&self, now_ms: u64) -> Option<Change> {
        let by_outlier = self
            .pool
            .outlier
            .as_ref()
            .filter(|o| o.timeouts() && self.sits());
        let by_breaker = self.pool.breaker.as_ref().is_some_and(Breaker::timeouts);
        let mut trial = false;
        let mut change = None;
        if let Some(outlier) = by_outlier {
            trial = self.trial.swap(false, Ordering::AcqRel);
            change = outlier.timed_out(self.at, now_ms, trial);
        }
        if by_breaker {
            self.feed(now_ms, true, change, trial);
        }
        change
    }

    /// Whether the request that this lease carries may go to another
    /// endpoint now section 2. The retry budget is spent
    /// when the answer is yes, so the caller must then retry. The place of
    /// this lease is not given back here: the next call of `resolve_retry`
    /// takes the next one and the caller drops this one.
    pub fn retry(&self, sent: Sent, facts: &Facts<'_>, now_ms: u64) -> bool {
        let Some(plan) = self.pool.retry.as_ref() else {
            return false;
        };
        let pool = self.pool.name();
        let note = |result: &'static str| {
            if let Some(stats) = &self.pool.stats {
                stats.retry(pool, result);
            }
        };
        let since = now_ms.saturating_sub(self.attempts.first_ms);
        if !plan.allows(sent, facts, self.attempts.count, since) {
            note(if plan.too_late(since) {
                "too_late"
            } else {
                "not_safe"
            });
            return false;
        }
        if !self.pool.another(self.attempts.tried, now_ms) {
            note("no_endpoint");
            return false;
        }
        if !plan.spend() {
            note("no_budget");
            return false;
        }
        note("sent");
        true
    }

    pub fn pool(&self) -> &Arc<Served> {
        &self.pool
    }

    /// The target that stands for the whole pool, as the route resolves it.
    pub fn pool_target(&self) -> Option<Target> {
        Some(Target {
            address: self.pool.stand_in,
            tls: self.pool.tls,
        })
    }
}

/// Where a request goes, and its place there when that is in a pool.
pub struct Chosen {
    pub target: Target,
    pub lease: Option<Lease>,
}

impl Served {
    /// Takes a place for a request. `prior` is the lease of the attempt
    /// before, for a retry: its endpoints are left out and the attempts go
    /// on counting.
    fn choose(
        self: &Arc<Self>,
        rng: &mut Rng,
        now_ms: u64,
        prior: Option<Attempts>,
    ) -> std::result::Result<Chosen, Refusal> {
        let mut breaker_trial = false;
        if let Some(breaker) = &self.breaker {
            match breaker.admit(now_ms) {
                Admit::Go { trial } => breaker_trial = trial,
                Admit::Refuse { retry_after } => {
                    return Err(Refusal::Denied(
                        self.name.clone(),
                        Why::Breaker { retry_after },
                    ));
                }
            }
        }
        let chosen = self.claim(rng, now_ms, prior, breaker_trial);
        if chosen.is_err()
            && breaker_trial
            && let Some(breaker) = &self.breaker
        {
            breaker.release_trial();
        }
        // A first attempt adds its share to the budget of the retries.
        if chosen.is_ok()
            && prior.is_none()
            && let Some(plan) = &self.retry
        {
            plan.deposit();
        }
        chosen
    }

    fn claim(
        self: &Arc<Self>,
        rng: &mut Rng,
        now_ms: u64,
        prior: Option<Attempts>,
        breaker_trial: bool,
    ) -> std::result::Result<Chosen, Refusal> {
        match self.pool_limit {
            Some(limit) => {
                let taken =
                    self.busy_total
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |busy| {
                            (busy < limit).then_some(busy + 1)
                        });
                if taken.is_err() {
                    return Err(Refusal::Overload(self.name.clone()));
                }
            }
            None => {
                self.busy_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        let avoid = prior.map_or(0, |p| p.tried);
        let (at, trial, seat) = match self.choose_endpoint(rng, now_ms, avoid) {
            Ok(found) => found,
            Err(why) => {
                self.busy_total.fetch_sub(1, Ordering::Relaxed);
                return Err(why);
            }
        };
        let attempts = match prior {
            Some(before) => before.next(at),
            None => Attempts::first(at, now_ms),
        };
        let lease = Lease {
            pool: self.clone(),
            at,
            address: seat.address,
            id: seat.id,
            trial: AtomicBool::new(trial),
            breaker_trial: AtomicBool::new(breaker_trial),
            attempts,
        };
        let target = Target {
            address: seat.address,
            tls: self.tls,
        };
        Ok(Chosen {
            target,
            lease: Some(lease),
        })
    }

    /// Whether the selection may give an endpoint a request now: it is up
    /// by its probes, and the outlier detection allows it. A pool whose
    /// probes all fail and that is set to `use-all` ignores the probes.
    fn available(
        &self,
        outlier: Option<&super::outlier::Inner>,
        index: usize,
        now_ms: u64,
    ) -> bool {
        let healthy = self
            .health
            .as_ref()
            .is_none_or(|h| h.is_up(index) || (h.all_down() && !h.refuses()));
        self.seated.load(Ordering::Relaxed) & retry::bit(index) != 0
            && healthy
            && outlier.is_none_or(|state| {
                matches!(
                    state.availability(index, now_ms),
                    Availability::Usable | Availability::HalfOpen
                )
            })
    }

    /// Claims one endpoint that is below its limit. An endpoint at its
    /// limit is not drawn. A draw that loses a race to another request is
    /// made again; after one round over every endpoint without a place the
    /// pool is full. The endpoints of `avoid`, a mask, are not drawn.
    fn choose_endpoint(
        &self,
        rng: &mut Rng,
        now_ms: u64,
        avoid: u32,
    ) -> std::result::Result<(usize, bool, Arc<Seat>), Refusal> {
        // A pool with a `dns` line before its first answer, after an answer
        // without an address that may be used, or with a last good answer
        // that is too old to trust: no endpoint, and never a guess.
        if self.seated.load(Ordering::Relaxed) == 0 || self.stale(now_ms) {
            return Err(Refusal::Denied(self.name.clone(), Why::Unavailable));
        }
        if let Some(health) = &self.health
            && health.all_down()
            && health.refuses()
        {
            // The configured answer, and never a request in plain or to
            // another upstream.
            return Err(Refusal::Denied(self.name.clone(), Why::Unavailable));
        }
        let idle = Slot {
            weight: 0,
            busy: 0,
            usable: false,
        };
        for _ in 0..=self.places.len().min(MAX_ENDPOINTS) {
            let mut slots = [idle; MAX_ENDPOINTS];
            // An endpoint is usable while it is below its limit and no
            // outlier state or health check takes it out.
            let outlier = self.outlier.as_ref().map(Tracker::lock);
            for (index, (slot, place)) in slots.iter_mut().zip(self.places.iter()).enumerate() {
                let busy = place.busy.load(Ordering::Relaxed);
                let available = self.available(outlier.as_deref(), index, now_ms)
                    && avoid & retry::bit(index) == 0;
                *slot = Slot {
                    weight: place.weight,
                    busy,
                    usable: busy < self.endpoint_limit && available,
                };
            }
            let Some(at) = select::choose(&slots, rng) else {
                return Err(Refusal::Overload(self.name.clone()));
            };
            let Some(place) = self.places.get(at) else {
                return Err(Refusal::Internal("no endpoint of the pool"));
            };
            let taken = place
                .busy
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |busy| {
                    (busy < self.endpoint_limit).then_some(busy + 1)
                });
            if taken.is_err() {
                continue;
            }
            // The place can lose its endpoint between the draw and here.
            let Some(seat) = place.seat.load_full() else {
                place.busy.fetch_sub(1, Ordering::Relaxed);
                continue;
            };
            let trial = match outlier {
                None => false,
                Some(mut state) => match state.acquire(at, now_ms) {
                    Some(trial) => trial,
                    None => {
                        place.busy.fetch_sub(1, Ordering::Relaxed);
                        continue;
                    }
                },
            };
            return Ok((at, trial, seat));
        }
        Err(Refusal::Overload(self.name.clone()))
    }

    /// Whether an endpoint that was not tried yet may take a request.
    fn another(&self, tried: u32, now_ms: u64) -> bool {
        let outlier = self.outlier.as_ref().map(Tracker::lock);
        self.places.iter().enumerate().any(|(index, place)| {
            tried & retry::bit(index) == 0
                && place.busy.load(Ordering::Relaxed) < self.endpoint_limit
                && self.available(outlier.as_deref(), index, now_ms)
        })
    }

    /// Whether any endpoint may take a request now and the breaker is not
    /// open, for a split that looks for the side with a place.
    pub fn has_usable(&self, now_ms: u64) -> bool {
        if self
            .breaker
            .as_ref()
            .is_some_and(|b| b.shown(now_ms) == breaker::Shown::Open)
        {
            return false;
        }
        if let Some(health) = &self.health
            && health.all_down()
            && health.refuses()
        {
            return false;
        }
        !self.stale(now_ms) && self.another(0, now_ms)
    }

    /// Whether the endpoints of a pool with a `dns` line are older than the
    /// file allows. The thread that asks empties such a pool. This is for
    /// the time in which the resolver does not answer the thread at all.
    fn stale(&self, now_ms: u64) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| now_ms > source.until_ms.load(Ordering::Relaxed))
    }

    /// The address at a place, when it has an endpoint.
    fn address_at(&self, at: usize) -> Option<SocketAddr> {
        let place = self.places.get(at)?;
        place.seat.load().as_ref().map(|seat| seat.address)
    }

    pub fn source(&self) -> Option<&Source> {
        self.source.as_ref()
    }

    /// The addresses that have a place now.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        (0..self.places.len())
            .filter_map(|at| self.address_at(at))
            .collect()
    }

    /// Seconds since the last good answer of the resolver, or since the
    /// start when none came.
    pub fn discovery_age(&self, now_ms: u64) -> Option<u64> {
        let source = self.source.as_ref()?;
        let good = source.good_ms.load(Ordering::Relaxed).saturating_sub(1);
        Some(now_ms.saturating_sub(good) / 1000)
    }

    /// Whether the last good answer is young enough to keep its endpoints
    /// after a question without one.
    pub fn keeps(&self, now_ms: u64) -> bool {
        self.source.as_ref().is_some_and(|source| {
            let good = source.good_ms.load(Ordering::Relaxed);
            good != 0 && now_ms.saturating_sub(good - 1) <= u64::from(source.keep) * 1000
        })
    }

    /// Notes a good answer at `now_ms`: its endpoints may be used until the
    /// time that the file keeps an answer, and two questions more for a
    /// resolver that is slow to say that it failed.
    fn fresh(&self, now_ms: u64) {
        let Some(source) = &self.source else { return };
        let grace = (u64::from(source.keep) + 2 * u64::from(source.refresh)) * 1000;
        source.good_ms.store(now_ms + 1, Ordering::Relaxed);
        source
            .until_ms
            .store(now_ms.saturating_add(grace), Ordering::Relaxed);
    }

    /// Gives the places of a pool with a `dns` line to the addresses of an
    /// answer that was checked. An address that stays keeps its place with
    /// its counters and states. One that left frees its place, and the
    /// requests that it still serves end on their own. A new one takes a
    /// free place and starts as an endpoint of the file does, except that
    /// an ejection that is still running for it goes on. `good` says that
    /// this is an answer and not the end of the time to keep one.
    pub fn seat(&self, addresses: &[SocketAddr], now_ms: u64, good: bool) -> Result<Seated> {
        let Some(source) = &self.source else {
            return Err("only a pool with a dns line changes its endpoints".into());
        };
        let wanted: Vec<SocketAddr> = addresses.iter().copied().map(one).collect();
        if wanted.len() > self.places.len() {
            return Err("more addresses than the pool has places".into());
        }
        let mut change = Seated::default();
        let mut held = Vec::with_capacity(self.places.len());
        for (at, place) in self.places.iter().enumerate() {
            let sitting = self.address_at(at);
            match sitting {
                Some(address) if !wanted.contains(&address) => {
                    self.seated.fetch_and(!retry::bit(at), Ordering::Relaxed);
                    place.seat.store(None);
                    if let Some(outlier) = &self.outlier {
                        outlier.seat(at, None, now_ms);
                    }
                    if let Some(health) = &self.health {
                        health.seat(at, false);
                    }
                    change.removed += 1;
                    held.push(None);
                }
                other => held.push(other),
            }
        }
        for address in wanted {
            if held.contains(&Some(address)) {
                continue;
            }
            let Some(at) = held.iter().position(Option::is_none) else {
                return Err("no free place in the pool".into());
            };
            let Some(place) = self.places.get(at) else {
                return Err("no free place in the pool".into());
            };
            let id = Id::of(&source.key, &self.name.0, address)?;
            if let Some(outlier) = &self.outlier {
                outlier.seat(at, Some(address), now_ms);
            }
            if let Some(health) = &self.health {
                health.seat(at, true);
            }
            place.seat.store(Some(Arc::new(Seat { address, id })));
            self.seated.fetch_or(retry::bit(at), Ordering::Relaxed);
            if let Some(slot) = held.get_mut(at) {
                *slot = Some(address);
            }
            change.added += 1;
        }
        change.now = held.iter().flatten().count();
        if good {
            self.fresh(now_ms);
        }
        Ok(change)
    }

    /// The number of places, with or without an endpoint.
    pub fn places(&self) -> usize {
        self.places.len()
    }

    /// The endpoint at a place now, for its probe.
    pub fn target_at(&self, at: usize) -> Option<Target> {
        self.address_at(at).map(|address| Target {
            address,
            tls: self.tls,
        })
    }

    pub fn health(&self) -> Option<&health::State> {
        self.health.as_ref()
    }

    pub fn breaker_state(&self, now_ms: u64) -> Option<breaker::Shown> {
        self.breaker.as_ref().map(|b| b.shown(now_ms))
    }

    /// Each endpoint with its name in the audit record and its state:
    /// `unhealthy` when its probes fail, then what the outlier detection
    /// says, `usable`, `ejected` or `half_open`.
    pub fn endpoint_states(&self, now_ms: u64) -> Vec<(Id, &'static str)> {
        let words = self.outlier.as_ref().map(|o| o.words(now_ms));
        self.places
            .iter()
            .enumerate()
            .filter_map(|(index, place)| {
                let id = place.seat.load().as_ref().map(|seat| seat.id)?;
                let word = if self.health.as_ref().is_some_and(|h| !h.is_up(index)) {
                    "unhealthy"
                } else {
                    words
                        .as_ref()
                        .and_then(|w| w.get(index).copied())
                        .unwrap_or("usable")
                };
                Some((id, word))
            })
            .collect()
    }

    /// The endpoints of the pool by state at `now_ms`. A pool without an
    /// outlier line has every endpoint usable.
    pub fn counts(&self, now_ms: u64) -> Counts {
        match &self.outlier {
            Some(outlier) => outlier.counts(now_ms),
            None => Counts {
                usable: self.endpoints(),
                ejected: 0,
                half_open: 0,
            },
        }
    }

    pub fn name(&self) -> &str {
        &self.name.0
    }

    /// The places that have an endpoint now.
    pub fn endpoints(&self) -> usize {
        self.seated.load(Ordering::Relaxed).count_ones() as usize
    }

    /// The requests in progress on each endpoint, in the order of the file.
    pub fn busy(&self) -> impl Iterator<Item = u32> {
        self.places.iter().map(|p| p.busy.load(Ordering::Relaxed))
    }
}

thread_local! {
    /// The generator of this thread. It decides load, not access.
    static RNG: RefCell<Rng> = RefCell::new(Rng::seeded().unwrap_or_else(|_| {
        static SPARE: AtomicU64 = AtomicU64::new(0);
        Rng::new(SPARE.fetch_add(1, Ordering::Relaxed))
    }));
}

/// The pools of a process file.
#[derive(Default)]
pub struct Pools {
    /// By the address that `Config::peer` gives for a pool, which is its
    /// first endpoint or the address that stands for a `dns` line, in the
    /// order of the addresses. No single upstream
    /// and no upstream of a snapshot has the address of an endpoint: the
    /// file is refused for it, and so is the snapshot.
    by_first: Vec<(SocketAddr, Arc<Served>)>,
}

impl Pools {
    pub fn of(config: &Config) -> Result<Self> {
        let stats = (!config.pools.is_empty())
            .then(|| Stats::new().ok().map(Arc::new))
            .flatten();
        Self::with_stats(config, stats)
    }

    /// As `of`, with the counters that the pools write to.
    pub fn with_stats(config: &Config, stats: Option<Arc<Stats>>) -> Result<Self> {
        if config.pools.is_empty() {
            return Ok(Self::default());
        }
        let key = key(config)?;
        let mut by_first = Vec::new();
        for pool in &config.pools {
            let Some(target) = config.peer(&pool.name, false) else {
                continue;
            };
            let place = |e: &super::model::Endpoint| -> Result<Place> {
                let id = Id::of(&key, &pool.name, e.address)?;
                let seat = Seat {
                    address: e.address,
                    id,
                };
                Ok(Place {
                    seat: ArcSwapOption::from_pointee(seat),
                    weight: e.weight,
                    busy: AtomicU32::new(0),
                })
            };
            let free = || Place {
                seat: ArcSwapOption::empty(),
                weight: 1,
                busy: AtomicU32::new(0),
            };
            // A pool with a `dns` line starts with free places only, as
            // many as an answer may bring.
            let places: Box<[Place]> = match &pool.dns {
                Some(dns) => (0..dns.max.min(MAX_ENDPOINTS as u32))
                    .map(|_| free())
                    .collect(),
                None => pool.endpoints.iter().map(place).collect::<Result<_>>()?,
            };
            let seated = match &pool.dns {
                Some(_) => 0,
                None => retry::bits(places.len()),
            };
            let source = pool.dns.as_ref().map(|dns| Source {
                name: dns.name.clone(),
                port: dns.port,
                refresh: dns.refresh,
                keep: dns.keep,
                max: places.len(),
                key: key.clone(),
                good_ms: AtomicU64::new(0),
                until_ms: AtomicU64::new(0),
            });
            let limit = pool.limit.clone().unwrap_or_default();
            let served = Served {
                name: Name(pool.name.as_str().into()),
                tls: target.tls,
                endpoint_limit: limit.endpoint_requests,
                pool_limit: limit.requests,
                busy_total: AtomicU32::new(0),
                outlier: Tracker::of(pool),
                health: health::State::of(pool),
                breaker: Breaker::of(pool),
                retry: retry::Plan::of(pool),
                stats: stats.clone(),
                places,
                seated: AtomicU32::new(seated),
                stand_in: target.address,
                source,
            };
            by_first.push((target.address, Arc::new(served)));
        }
        by_first.sort_by_key(|(address, _)| *address);
        Ok(Self { by_first })
    }

    /// The endpoint that a request for `target` goes to at `now_ms`. A
    /// target that is no pool is given back as it is.
    pub fn resolve_at(&self, target: Target, now_ms: u64) -> std::result::Result<Chosen, Refusal> {
        match self.find(target)? {
            // The generator of the thread is touched for a pool only.
            Some(pool) => RNG.with(|rng| pool.choose(&mut rng.borrow_mut(), now_ms, None)),
            None => Ok(Chosen {
                target,
                lease: None,
            }),
        }
    }

    /// The next endpoint for a request whose attempt before was `prior`: one
    /// that was not tried, with the attempts counting on.
    pub fn resolve_retry(
        &self,
        target: Target,
        now_ms: u64,
        prior: &Lease,
    ) -> std::result::Result<Chosen, Refusal> {
        match self.find(target)? {
            Some(pool) => {
                RNG.with(|rng| pool.choose(&mut rng.borrow_mut(), now_ms, Some(prior.attempts)))
            }
            None => Err(Refusal::Internal("not a pool")),
        }
    }

    /// Whether a target can take a request now: any target that is no pool,
    /// and a pool with an endpoint that may and a breaker that is not open.
    pub fn usable(&self, target: Target, now_ms: u64) -> bool {
        match self.find(target) {
            Ok(Some(pool)) => pool.has_usable(now_ms),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// As `resolve_at` for a target that is a pool, with the generator
    /// passed in.
    #[cfg(test)]
    fn resolve_with(&self, target: Target, rng: &mut Rng) -> std::result::Result<Chosen, Refusal> {
        self.resolve_with_at(target, rng, 0)
    }

    #[cfg(test)]
    fn resolve_with_at(
        &self,
        target: Target,
        rng: &mut Rng,
        now_ms: u64,
    ) -> std::result::Result<Chosen, Refusal> {
        let pool = self.find(target)?;
        pool.map(|pool| pool.choose(rng, now_ms, None))
            .unwrap_or(Err(Refusal::Internal("not a pool")))
    }

    /// The pool that a target stands for, when it is one.
    fn find(&self, target: Target) -> std::result::Result<Option<&Arc<Served>>, Refusal> {
        let found = self
            .by_first
            .binary_search_by_key(&target.address, |(address, _)| *address);
        let Some((_, pool)) = found.ok().and_then(|at| self.by_first.get(at)) else {
            return Ok(None);
        };
        if pool.tls != target.tls {
            return Err(Refusal::Internal("upstream pool settings"));
        }
        Ok(Some(pool))
    }

    pub fn stats(&self) -> Option<&Arc<Stats>> {
        self.by_first.first().and_then(|(_, p)| p.stats.as_ref())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Served>> {
        self.by_first.iter().map(|(_, pool)| pool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::{
        Trust,
        model::tests::{parse, pool},
    };
    use pingora::upstreams::peer::Peer;
    use std::collections::{BTreeMap, HashSet};
    use std::os::unix::fs::PermissionsExt;

    fn target(config: &Config, name: &str) -> Target {
        config.peer(name, false).unwrap()
    }

    fn busy(trust: &Trust, name: &str) -> Vec<u32> {
        let named = |pool: &&Arc<Served>| pool.name() == name;
        trust.pools().iter().find(named).unwrap().busy().collect()
    }

    fn in_flight(trust: &Trust) -> u32 {
        busy(trust, "app").iter().sum()
    }

    /// How many of `draws` requests each address gets while nothing is in
    /// progress, with the name of each endpoint in the audit record.
    fn spread(pools: &Pools, to: Target, draws: u32, seed: u64) -> BTreeMap<SocketAddr, (u32, Id)> {
        let mut rng = Rng::new(seed);
        let mut seen = BTreeMap::new();
        for _ in 0..draws {
            let chosen = pools.resolve_with(to, &mut rng).unwrap();
            let mut audit =
                AuditRecord::start(crate::ListenerMode::Gateway, [0; 4].into(), "p".into());
            chosen.lease.as_ref().unwrap().record(&mut audit);
            assert_eq!(audit.upstream.unwrap().0.as_ref(), "app");
            let entry = seen
                .entry(chosen.target.address)
                .or_insert((0, audit.endpoint.unwrap()));
            assert_eq!(entry.1, audit.endpoint.unwrap());
            entry.0 += 1;
        }
        seen
    }

    #[test]
    fn the_count_of_an_endpoint_goes_back_on_every_way_out() {
        let cfg = parse(&pool("app", 0, 3)).unwrap();
        let trust = Arc::new(Trust::of(&cfg).unwrap());
        let app = target(&cfg, "app");
        // Each request counts on the endpoint that it goes to.
        let held: Vec<Chosen> = (0..30).map(|_| trust.resolve(app).unwrap()).collect();
        let mut expected = [0u32; 3];
        for chosen in &held {
            let at = |e: &crate::upstream::model::Endpoint| e.address == chosen.target.address;
            expected[cfg.pools[0].endpoints.iter().position(at).unwrap()] += 1;
        }
        assert_eq!(busy(&trust, "app"), expected);
        // Power of two choices keeps the endpoints close to each other.
        assert!(
            expected.iter().all(|&count| (5..=15).contains(&count)),
            "{expected:?}"
        );
        // The end of a request that went well.
        drop(held);
        assert_eq!(busy(&trust, "app"), [0, 0, 0]);
        // An error after the endpoint was chosen.
        let failing = |trust: &Trust| -> std::result::Result<(), Refusal> {
            let _chosen = trust.resolve(app)?;
            assert_eq!(in_flight(trust), 1);
            Err(Refusal::Internal("test"))
        };
        assert!(failing(&trust).is_err());
        assert_eq!(in_flight(&trust), 0);
        // A try that is made again takes a new place and gives the old back.
        let mut lease = None;
        for _ in 0..5 {
            drop(lease.take());
            assert_eq!(in_flight(&trust), 0);
            lease = trust.resolve(app).unwrap().lease;
            assert_eq!(in_flight(&trust), 1);
        }
        drop(lease);
        assert_eq!(in_flight(&trust), 0);
        // A client that leaves: the request is dropped while it waits.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let waiting = trust.clone();
        runtime.block_on(async {
            let mut request = Box::pin(async move {
                let _chosen = waiting.resolve(app).unwrap();
                std::future::pending::<()>().await;
            });
            let once = std::future::poll_fn(|cx| std::task::Poll::Ready(request.as_mut().poll(cx)));
            assert!(once.await.is_pending());
            assert_eq!(in_flight(&trust), 1);
            drop(request);
            assert_eq!(in_flight(&trust), 0);
        });
        // A panic that unwinds, on a thread with a generator of its own.
        let (panicking, entered) = (trust.clone(), Arc::new(AtomicU32::new(0)));
        let seen = entered.clone();
        let ended = std::thread::spawn(move || {
            let _chosen = panicking.resolve(app).unwrap();
            seen.store(in_flight(&panicking), Ordering::SeqCst);
            std::panic::resume_unwind(Box::new("test"));
        })
        .join();
        assert!(ended.is_err());
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        assert_eq!(in_flight(&trust), 0);
    }

    /// Fixed seeds. Each count is within 4 standard deviations of a
    /// binomial count around the share of its weight.
    #[test]
    fn requests_follow_the_weights_and_avoid_a_busy_endpoint() {
        let text = "upstream name=\"app\" { endpoint \"10.20.0.1:80\"; \
                    endpoint \"10.20.0.2:80\" weight=3; endpoint \"10.20.0.3:80\" weight=4 }";
        let cfg = parse(text).unwrap();
        let pools = Pools::of(&cfg).unwrap();
        let app = target(&cfg, "app");
        let draws = 40_000;
        let seen = spread(&pools, app, draws, 7);
        for (endpoint, weight) in cfg.pools[0].endpoints.iter().zip([1.0, 3.0, 4.0]) {
            let share = weight / 8.0;
            let expected = f64::from(draws) * share;
            let deviation = (expected * (1.0 - share)).sqrt();
            let count = f64::from(seen[&endpoint.address].0);
            assert!((count - expected).abs() <= 4.0 * deviation, "{seen:?}");
        }
        // One request in progress on the first endpoint sends the others
        // to the rest, although it is drawn as often as before.
        let mut rng = Rng::new(8);
        let first = cfg.pools[0].endpoints[0].address;
        let held = loop {
            let chosen = pools.resolve_with(app, &mut rng).unwrap();
            if chosen.target.address == first {
                break chosen;
            }
        };
        let loaded = spread(&pools, app, 4_000, 9);
        assert!(!loaded.contains_key(&first), "{loaded:?}");
        assert_eq!(loaded.len(), 2);
        drop(held);
        assert_eq!(spread(&pools, app, 4_000, 9).len(), 3);
    }

    #[test]
    fn every_endpoint_has_the_trust_of_its_pool_and_connections_of_its_own() {
        let text = "upstream name=\"plain\" { endpoint \"10.20.1.1:80\"; endpoint \"10.20.1.2:80\" }\n\
                    upstream name=\"a\" { endpoint \"10.20.2.1:443\"; endpoint \"10.20.2.2:443\"; \
                    tls { server-name \"a.internal\" } }\n\
                    upstream name=\"b\" { endpoint \"10.20.3.1:443\"; endpoint \"10.20.3.2:443\"; \
                    endpoint \"10.20.3.3:443\"; tls { server-name \"b.internal\" } }\n\
                    upstream name=\"lone\" { endpoint \"10.20.4.1:443\"; tls { server-name \"c.internal\" } }";
        let cfg = parse(text).unwrap();
        let trust = Trust::of(&cfg).unwrap();
        let mut rng = Rng::new(3);
        let mut hashes = HashSet::new();
        for (name, sni, endpoints) in [
            ("plain", "", 2),
            ("a", "a.internal", 2),
            ("b", "b.internal", 3),
            ("lone", "c.internal", 1),
        ] {
            let whole = target(&cfg, name);
            // What `main` built for the pool: its trust is the pool's.
            let before = trust.peer(whole).unwrap();
            let mut seen = BTreeMap::new();
            for _ in 0..200 {
                let chosen = trust.pools().resolve_with(whole, &mut rng).unwrap();
                assert!(chosen.lease.is_some());
                let peer = trust.peer(chosen.target).unwrap();
                assert_eq!(peer.sni(), sni, "{name}");
                assert_eq!(peer.tls(), !sni.is_empty());
                assert!(peer.verify_cert() && peer.verify_hostname() || sni.is_empty());
                assert_eq!(peer.verify_cert(), before.verify_cert());
                assert_eq!(peer.verify_hostname(), before.verify_hostname());
                assert_eq!(peer.group_key, before.group_key);
                seen.insert(chosen.target.address, peer.reuse_hash());
            }
            let all: Vec<SocketAddr> = cfg
                .pools
                .iter()
                .find(|p| p.name == name)
                .unwrap()
                .endpoints
                .iter()
                .map(|e| e.address)
                .collect();
            assert_eq!(seen.keys().copied().collect::<Vec<_>>(), all, "{name}");
            assert_eq!(all.len(), endpoints);
            // A pool of one is the peer of before, to the last bit.
            if endpoints == 1 {
                assert_eq!(seen[&whole.address], before.reuse_hash());
            }
            // No endpoint shares a connection with another one.
            assert!(seen.values().all(|hash| hashes.insert(*hash)), "{name}");
        }
        assert_eq!(hashes.len(), 8);
        // A single upstream is no pool: it goes on as it came.
        let old = target(&cfg, "old");
        let chosen = trust.resolve(old).unwrap();
        assert!(chosen.target == old && chosen.lease.is_none());
        let empty = Trust::load(&[]).unwrap();
        assert!(empty.resolve(target(&cfg, "a")).unwrap().lease.is_none());
        // The address of a pool with the settings of another upstream.
        for tls in [None, Some(0), Some(3)] {
            let wrong = Target {
                tls,
                ..target(&cfg, "a")
            };
            assert!(trust.resolve(wrong).is_err());
        }
        assert_eq!(busy(&trust, "a"), [0, 0]);
    }

    #[test]
    fn an_endpoint_at_its_limit_is_not_drawn_and_a_full_pool_refuses() {
        let text = "upstream name=\"app\" { endpoint \"10.20.0.1:80\"; \
                    endpoint \"10.20.0.2:80\"; limit endpoint-requests=1 }";
        let cfg = parse(text).unwrap();
        assert_eq!(cfg.unserved(), None);
        let trust = Trust::of(&cfg).unwrap();
        let app = target(&cfg, "app");
        // One place on each endpoint: the second request must take the
        // endpoint that is still free.
        let first = trust.resolve(app).unwrap();
        let second = trust.resolve(app).unwrap();
        assert_ne!(first.target.address, second.target.address);
        assert_eq!(in_flight(&trust), 2);
        match trust.resolve(app) {
            Err(Refusal::Overload(name)) => assert_eq!(name.as_str(), "app"),
            Err(Refusal::Denied(..)) => panic!("denied"),
            Err(Refusal::Internal(why)) => panic!("internal: {why}"),
            Ok(_) => panic!("a full pool gave a place"),
        }
        // The place comes back when its lease drops.
        drop(first);
        let again = trust.resolve(app).unwrap();
        assert_eq!(in_flight(&trust), 2);
        drop((second, again));
        assert_eq!(in_flight(&trust), 0);
    }

    #[test]
    fn a_pool_limit_refuses_before_an_endpoint_is_drawn() {
        let text = "upstream name=\"app\" { endpoint \"10.20.0.1:80\"; \
                    endpoint \"10.20.0.2:80\"; limit requests=1 endpoint-requests=10 }";
        let cfg = parse(text).unwrap();
        assert_eq!(cfg.unserved(), None);
        let trust = Trust::of(&cfg).unwrap();
        let app = target(&cfg, "app");
        let first = trust.resolve(app).unwrap();
        match trust.resolve(app) {
            Err(Refusal::Overload(name)) => assert_eq!(name.as_str(), "app"),
            Err(Refusal::Denied(..)) => panic!("denied"),
            Err(Refusal::Internal(why)) => panic!("internal: {why}"),
            Ok(_) => panic!("the pool limit gave a second place"),
        }
        assert_eq!(in_flight(&trust), 1);
        drop(first);
        let again = trust.resolve(app).unwrap();
        assert_eq!(in_flight(&trust), 1);
        drop(again);
        assert_eq!(in_flight(&trust), 0);
    }

    #[test]
    fn the_default_endpoint_limit_is_1024() {
        let cfg = parse(&pool("app", 0, 1)).unwrap();
        assert_eq!(cfg.unserved(), None);
        let trust = Trust::of(&cfg).unwrap();
        let app = target(&cfg, "app");
        let held: Vec<_> = (0..1024).map(|_| trust.resolve(app).unwrap()).collect();
        assert_eq!(in_flight(&trust), 1024);
        match trust.resolve(app) {
            Err(Refusal::Overload(name)) => assert_eq!(name.as_str(), "app"),
            Err(Refusal::Denied(..)) => panic!("denied"),
            Err(Refusal::Internal(why)) => panic!("internal: {why}"),
            Ok(_) => panic!("the default endpoint limit is not 1024"),
        }
        drop(held);
        assert_eq!(in_flight(&trust), 0);
        assert!(trust.resolve(app).is_ok());
    }

    #[test]
    fn an_ejected_endpoint_is_not_drawn_until_its_half_open_trial() {
        let text = "upstream name=\"app\" { endpoint \"10.20.0.1:80\"; \
                    endpoint \"10.20.0.2:80\"; \
                    outlier failures=1 eject=1 max-eject=2 max-share=50 }";
        let cfg = parse(text).unwrap();
        assert_eq!(cfg.unserved(), None);
        let trust = Trust::of(&cfg).unwrap();
        let app = target(&cfg, "app");
        let first = trust.resolve_at(app, 0).unwrap();
        let ejected = first.target.address;
        let lease = first.lease.as_ref().unwrap();
        assert_eq!(lease.outcome_connect_failed(0), Some(Change::Ejected));
        assert_eq!(trust.pools().iter().next().unwrap().counts(0).ejected, 1);
        // The first request is over, so its place is free again.
        drop(first);
        // While ejected it is never drawn.
        for _ in 0..40 {
            let chosen = trust.resolve_at(app, 0).unwrap();
            assert_ne!(chosen.target.address, ejected);
        }
        // After the ejection time it may be drawn once as a trial.
        let trial = loop {
            let chosen = trust.resolve_at(app, 1000).unwrap();
            if chosen.target.address == ejected {
                break chosen;
            }
        };
        let trial_lease = trial.lease.as_ref().unwrap();
        assert_eq!(
            trial_lease.outcome_response(200, 1000),
            Some(Change::Closed)
        );
        assert_eq!(trust.pools().iter().next().unwrap().counts(1000).usable, 2);
    }

    #[test]
    fn an_endpoint_is_named_by_a_keyed_hash_and_never_by_its_address() {
        let mut cfg = parse(&pool("app", 0, 2)).unwrap();
        let app = target(&cfg, "app");
        let names = |cfg: &Config| -> Vec<String> {
            let seen = spread(&Pools::of(cfg).unwrap(), app, 200, 1);
            seen.values()
                .map(|(_, id)| id.as_str().to_owned())
                .collect()
        };
        let random = names(&cfg);
        assert_eq!(random.len(), 2);
        assert_ne!(random[0], random[1]);
        let hex = |id: &String| id.len() == 8 && id.bytes().all(|b| HEX.contains(&b));
        assert!(random.iter().all(hex), "{random:?}");
        // Another process has another key, and so other names.
        assert_ne!(names(&cfg), random);
        // With a key file two proxies agree, and a reader of the audit
        // trail who knows the address cannot compute the name without it.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("split.key");
        std::fs::write(&file, [7; 32]).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        cfg.split_key = Some(file.clone());
        // A pool gives the key a use, even without a split.
        assert_eq!(cfg.unserved(), None);
        let keyed = names(&cfg);
        assert_eq!(names(&cfg), keyed);
        use sha2::{Digest, Sha256};
        for (endpoint, name) in cfg.pools[0].endpoints.iter().zip(&keyed) {
            let address = endpoint.address.to_string();
            for guess in [
                Sha256::digest(format!("app{address}")),
                Sha256::digest([&3u64.to_be_bytes()[..], b"app", address.as_bytes()].concat()),
            ] {
                let guess: String = guess.iter().take(4).map(|b| format!("{b:02x}")).collect();
                assert_ne!(&guess, name);
            }
        }
        std::fs::write(&file, [8; 32]).unwrap();
        assert_ne!(names(&cfg), keyed);
        // A key that others can read stops the start, as for a split.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Trust::of(&cfg).is_err());
        std::fs::remove_file(&file).unwrap();
        assert!(Trust::of(&cfg).is_err());
        // A link is not a key file either.
        std::fs::write(&file, [7; 32]).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        cfg.split_key = Some(link);
        assert!(Trust::of(&cfg).is_err());
        cfg.split_key = Some(file);
        // The record has the name of the pool and of the endpoint, and no
        // address of an upstream. Without a pool it has neither field.
        cfg.split_key = None;
        let chosen = Pools::of(&cfg).unwrap().resolve_at(app, 0).unwrap();
        let mut audit = AuditRecord::start(crate::ListenerMode::Gateway, [0; 4].into(), "p".into());
        let single = serde_json::to_string(&audit).unwrap();
        assert!(!single.contains("\"upstream\"") && !single.contains("\"endpoint\""));
        chosen.lease.unwrap().record(&mut audit);
        let pooled = serde_json::to_value(&audit).unwrap();
        assert_eq!(pooled["upstream"], "app");
        assert_eq!(pooled["endpoint"].as_str().unwrap().len(), 8);
        assert!(!pooled.to_string().contains("10.20."));
        let mut without = pooled.clone();
        for field in ["upstream", "endpoint"] {
            without.as_object_mut().unwrap().remove(field);
        }
        assert_eq!(
            without.to_string(),
            serde_json::to_value(serde_json::from_str::<serde_json::Value>(&single).unwrap())
                .unwrap()
                .to_string()
        );
    }
}
