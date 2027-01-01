//! The behavior layer in the proxy. It counts and records, and
//! no verdict of it changes an answer: a stage of it is recorded, and what
//! it found reaches an answer only through combined scoring.
//!
//! **Whom it counts.** The address of the client, and also
//! the network of that address and the subject of a token that the route
//! verified, when the policy names them. Each has a cell of its own in the
//! one table.
//!
//! **Where it runs.** [`Tracker::seen`] runs during inspection and hashes
//! the address and the path, and on a route with the role `object` the ID
//! of the object. [`Tracker::account`] runs where the engine
//! evaluates the request, on a worker of the pool when the request went
//! there, and reads the body that the engine parsed for the rules of the
//! route. The layer never parses a body itself. [`Tracker::observe`] runs
//! in `logging`, after the answer was written, so nothing that it does can
//! change or delay that answer.
//!
//! **Cost.** Before the answer, a request on a route with a `behavior`
//! node costs two SHA-256 over the address and the path, on a route with an
//! `id` node one more over at most 128 bytes of the ID, and on a route
//! with an `account` node one lookup in the parsed body and a third
//! SHA-256 over at most 256 bytes. A request that was stopped before or by
//! its body costs no lookup. After the answer it costs one lock of one of
//! the 64 shards for each kind of client that is counted, one after the
//! other and never two at once, and one SHA-256 for the network and one
//! for the subject. Under a lock is one call of [`Analyzer::observe_as`]:
//! constant work, no allocation, no I/O and no other lock. A request on
//! any other route, and every request of a policy without the block, costs
//! one comparison.
//!
//! **Replicas.** With `scope "global"` in the block, a request
//! that was counted here leaves [`Counted::told`]: its cells and what it
//! was, for the other replicas. [`Tracker::learn`] counts what another
//! replica tells, on the thread of the store and never on a request. While
//! the store is away, the thresholds are the ones of `on-store-error`.
//!
//! **Failure.** Nothing here can fail a request. A panic is caught, a lock
//! that a panic poisoned is left alone, and each is counted in
//! `arkgate_behavior_errors_total`. A shard behind a poisoned lock takes no
//! observation until the process restarts.

use crate::{
    BehaviorAlso, BehaviorEvidence, BehaviorRecord, BehaviorSignalRecord, BehaviorStageRecord,
    metrics::Metrics, share::Share,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use arkgate_behavior::{
    Analyzer, HashKey, Hashed, Names, Observation, Tick, Verdict,
    signal::{TAG_ACCOUNT, TAG_IP, TAG_NAME, TAG_NETWORK, TAG_OBJECT, TAG_PATH, TAG_SUBJECT},
    table::{self, Shard, Table},
};
use arkgate_engine::{CompiledPolicy, body::ParsedBody, ir};
use std::{
    net::IpAddr,
    num::NonZeroU32,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

/// The longest account name that is counted, in bytes.
pub const MAX_ACCOUNT: usize = 256;

/// `behavior-cells` of the process file, checked against the table.
pub fn cells(setting: Option<u32>) -> Result<u32, String> {
    let cells = setting.unwrap_or(table::DEFAULT_CELLS);
    if (table::MIN_CELLS..=table::MAX_CELLS).contains(&cells) {
        return Ok(cells);
    }
    Err(format!(
        "behavior-cells is {} to {} cells",
        table::MIN_CELLS,
        table::MAX_CELLS
    ))
}

/// The block that the cells were filled under and the values of its
/// signals and stages, read once and not on each request.
struct Compiled {
    block: ir::Behavior,
    analyzer: Analyzer,
    /// The same with the thresholds divided by the number of replicas: what
    /// a replica counts with while the store is away, for a block that the
    /// replicas share and that says `on-store-error "local"`.
    away: Option<Analyzer>,
}

impl Compiled {
    fn new(block: ir::Behavior, replicas: u32) -> Self {
        let analyzer = Analyzer::new(&block);
        let divided =
            block.global && replicas > 1 && block.on_store_error == ir::BehaviorStoreError::Local;
        let away = divided.then(|| Analyzer::divided(&block, replicas));
        Self {
            block,
            analyzer,
            away,
        }
    }
}

/// The table, the block that its cells were filled under and its compiled
/// analyzer.
struct Cells {
    compiled: ArcSwap<Compiled>,
    shards: Vec<Mutex<Shard>>,
}

/// Whether two compiled blocks give the cells the same meaning.
///
/// A cell depends on the windows, thresholds, signal definitions, weights,
/// score half-lives, stage thresholds and the idle time. It does not depend
/// on the mode, the error policy, the store policy, the scope or a reason
/// code. The factor of a network is one of its thresholds. An entity that
/// is turned on or off changes no cell: the cells of the other kinds stay
/// right, and the cells of a kind that is no longer counted go idle and
/// leave.
fn same_cells(one: &ir::Behavior, other: &ir::Behavior) -> bool {
    if one.idle_ticks != other.idle_ticks || one.signals != other.signals {
        return false;
    }
    // The bit of a route in a cell is its rank among the routes that the
    // block counts: other routes give the bits another meaning.
    if one.routes != other.routes {
        return false;
    }
    if let (Some(a), Some(b)) = (one.entities.network, other.entities.network)
        && a != b
    {
        return false;
    }
    if one.scores.len() != other.scores.len() {
        return false;
    }
    one.scores.iter().zip(&other.scores).all(|(a, b)| {
        a.id == b.id
            && a.half_life_ticks == b.half_life_ticks
            && a.stages.len() == b.stages.len()
            && a.stages
                .iter()
                .zip(&b.stages)
                .all(|(a, b)| a.enter == b.enter && a.leave == b.leave && a.action == b.action)
    })
}

/// What the layer says about a finished request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counted {
    /// The reason codes of the stages that a client of the request is in.
    pub reasons: Vec<String>,
    /// The field of the audit record, when there is something to record.
    pub record: Option<BehaviorRecord>,
    /// The names of the signals that the request was a failure sample of
    /// in the cell of its network: a failed sign-in, a path that does not
    /// exist, a step to the next number, an object that was refused. Empty
    /// when the policy counts no network. Combined scoring reads it for the
    /// stage of a network, and it is written nowhere.
    pub network_samples: Vec<&'static str>,
    /// The same as one bit for each signal, in the order of the block.
    pub network_mask: u16,
    /// What the other replicas are told of the request: only for
    /// a block with `scope "global"`.
    pub told: Option<Told>,
}

/// The cells that counted a request and what the request was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// By kind: the address, its network and the subject.
    pub cells: [Option<Hashed>; 3],
    pub seen: Observation,
}

/// What a record of another replica did here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Learned {
    /// The signals that fired for the address, its network and the
    /// subject, one bit each in the order of the block.
    pub fired: [u16; 3],
    /// The signals that the request was a failure sample of in the cell of
    /// its network.
    pub samples: u16,
}

/// What a request gave before its answer: keyed hashes and an index.
pub struct Seen {
    entity: Hashed,
    /// The address, for the hash of its network. That hash is only made
    /// after the answer, and only for a policy that counts networks.
    client: IpAddr,
    path: Hashed,
    /// The route in the policy of the snapshot of the request.
    pub route: usize,
    /// The object that the request named on a route with the role
    /// `object`: the keyed hash of the route and the ID, and the ID as a
    /// number when it is one.
    object: Option<(Hashed, Option<u64>)>,
    /// The names of the query parameters, for a policy with the signal
    /// `parameter-probing`: seven bits of a keyed hash each.
    names: Names,
}

/// The text of the object ID of a request, when the route names a place
/// for one and the request has 1 to 128 bytes there. A segment is one of
/// the normalized path, counted from 1 after the first `/`.
fn object_text<'a>(
    place: &ir::BehaviorObjectId,
    path: &'a str,
    query: &'a [(String, String)],
) -> Option<&'a str> {
    let text = match place {
        ir::BehaviorObjectId::Segment(at) => {
            let segments = path.strip_prefix('/').unwrap_or(path).split('/');
            segments
                .take(usize::from(*at))
                .nth(usize::from(*at).checked_sub(1)?)?
        }
        ir::BehaviorObjectId::Query(name) => {
            let found = query.iter().find(|(key, _)| key == name)?;
            found.1.as_str()
        }
    };
    (!text.is_empty() && text.len() <= ir::Behavior::MAX_ID_BYTES).then_some(text)
}

/// An ID of digits as a number: at most 19 of them, so it fits. `007` and
/// `7` are one number and two IDs.
fn object_number(text: &str) -> Option<u64> {
    let digits = text.len() <= 19 && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// The state of the layer in one process.
pub struct Tracker {
    /// Drawn at the start. It is never written anywhere.
    key: HashKey,
    /// The objects that the answers of the application gave,
    /// under the same key: a table of its own, which follows the `given`
    /// node of the block.
    pub given: crate::given::Keeper,
    /// The shapes of the connections of the clients, under the
    /// same key: tables of their own, which follow the `shapes` node.
    pub shapes: crate::shape::Shapes,
    /// The prompts of the clients, under the same key: a table
    /// of its own, which follows the `prompts` node.
    pub prompts: crate::prompt::Prompts,
    cells: u32,
    table: ArcSwapOption<Cells>,
    metrics: Metrics,
    /// What the replicas have in common, and how many of them there are.
    share: Option<Arc<Share>>,
    replicas: u32,
    /// Where the names of the next request with more query parameters than
    /// are counted start.
    turn: AtomicUsize,
    #[cfg(test)]
    pub(crate) fail: std::sync::atomic::AtomicBool,
}

impl Tracker {
    pub fn new(cells: u32, metrics: Metrics) -> Result<Self, openssl::error::ErrorStack> {
        let mut key = [0; 32];
        openssl::rand::rand_bytes(&mut key)?;
        Ok(Self {
            key: HashKey::new(key),
            given: Default::default(),
            shapes: Default::default(),
            prompts: Default::default(),
            cells,
            table: ArcSwapOption::empty(),
            metrics,
            share: None,
            replicas: 1,
            turn: AtomicUsize::new(0),
            #[cfg(test)]
            fail: Default::default(),
        })
    }

    /// As [`Tracker::new`] for a process whose replicas share what they
    /// count. `key` is the one that all of them hash with, so a
    /// client has the same cell on each, and `replicas` is how many there
    /// are, for the thresholds of a replica that counts alone.
    pub fn shared(
        cells: u32,
        metrics: Metrics,
        key: [u8; 32],
        share: Arc<Share>,
        replicas: u32,
    ) -> Self {
        Self {
            key: HashKey::new(key),
            given: Default::default(),
            shapes: Default::default(),
            prompts: Default::default(),
            cells,
            table: ArcSwapOption::empty(),
            metrics,
            share: Some(share),
            replicas: replicas.max(1),
            turn: AtomicUsize::new(0),
            #[cfg(test)]
            fail: Default::default(),
        }
    }

    /// Follows a policy that became active. Without a block there is no
    /// table. A block whose cell meaning changed starts with an empty table,
    /// since a cell is only right for the windows and thresholds it was
    /// filled under. A block that differs only in the mode, the error
    /// policies or a reason code keeps every cell and records the new block.
    /// The size is the one of the process file in every case.
    pub fn retain(&self, policy: &CompiledPolicy) {
        self.given.retain(policy);
        self.shapes.retain(policy);
        self.prompts.retain(policy);
        let old = self.table.load();
        match (&policy.behavior, old.as_ref()) {
            (None, None) => {}
            (None, Some(_)) => self.table.store(None),
            (Some(block), Some(old)) => {
                let previous = old.compiled.load();
                if same_cells(&previous.block, block) {
                    if previous.block != *block {
                        let next = Compiled::new(block.clone(), self.replicas);
                        old.compiled.store(Arc::new(next));
                    }
                    return;
                }
                self.replace(block);
            }
            (Some(block), None) => self.replace(block),
        }
    }

    /// Starts a new empty table for `block`.
    fn replace(&self, block: &ir::Behavior) {
        let idle = NonZeroU32::new(block.idle_ticks).unwrap_or(NonZeroU32::MAX);
        let shards = Table::new(self.cells, idle).into_shards();
        self.table.store(Some(Arc::new(Cells {
            compiled: ArcSwap::from_pointee(Compiled::new(block.clone(), self.replicas)),
            shards: shards.into_iter().map(Mutex::new).collect(),
        })));
    }

    /// Whether a table exists, which is whether the policy has the block.
    pub fn active(&self) -> bool {
        self.table.load().is_some()
    }

    /// What the shape of a request says. `None` without the
    /// `shapes` node.
    pub fn shaped(&self, asked: &crate::shape::Asked<'_>) -> Option<crate::shape::ShapeRecord> {
        self.shapes.judge(&self.key, asked, &self.metrics)
    }

    /// What the prompt of a request says, and whether its
    /// client is within its budget. `forwarded` says whether the request
    /// goes on to the application. `None` without the `prompts` node.
    pub fn prompted(
        &self,
        node: &arkgate_engine::prompts::Prompts,
        who: &crate::prompt::Who<'_>,
        asked: &arkgate_behavior::prompt::Asked,
        (forwarded, now): (bool, arkgate_behavior::Tick),
    ) -> Option<crate::prompt::PromptRecord> {
        let at = (forwarded, now);
        (self.prompts).ask(&self.key, (node, who), asked, at, &self.metrics)
    }

    /// A request on a route that takes a prompt whose body had none to
    /// read.
    pub fn unprompted(&self) {
        self.metrics.prompt_seen("none");
    }

    /// The key that everything of the layer is hashed with.
    pub(crate) fn key(&self) -> &HashKey {
        &self.key
    }

    /// The object that a request asks for, when its route names
    /// the kind of its `id` and the request has an ID there: one SHA-256
    /// over the name of the kind and at most 128 bytes, before the
    /// answer. The ID is kept nowhere as text.
    pub fn asked(
        &self,
        given: &arkgate_engine::given::Given,
        (path, query): (&str, &[(String, String)]),
        route: usize,
        place: Option<&ir::BehaviorObjectId>,
    ) -> Option<Hashed> {
        let kind = given.kind(given.route(route)?.asks?)?;
        let text = object_text(place?, path, query)?;
        Some(crate::given::object(&self.key, kind, text.as_bytes()))
    }

    /// As `seen_at` for a route without an `id` node.
    pub fn seen(&self, client: IpAddr, path: &str, route: usize) -> Seen {
        self.seen_at(client, (path, &[]), route, None)
    }

    /// The keys of a request. An IPv4-mapped address `::ffff:a.b.c.d` is
    /// its IPv4 address, as a dual-stack socket of an ingress writes it.
    /// Every other IPv6 address counts as its `/64`: no other form that
    /// embeds an IPv4 address is read, so the clients of one NAT64 prefix
    /// share a cell, and so do the IPv4-compatible `::a.b.c.d`.
    ///
    /// `place` is the `id` node of the route. The ID is hashed with the
    /// route, so the same ID on two routes is two objects, and it is kept
    /// nowhere as text.
    pub fn seen_at(
        &self,
        client: IpAddr,
        (path, query): (&str, &[(String, String)]),
        route: usize,
        place: Option<&ir::BehaviorObjectId>,
    ) -> Seen {
        let entity = match client.to_canonical() {
            IpAddr::V4(ip) => self.key.hash(TAG_IP, &[&ip.octets()]),
            IpAddr::V6(ip) => self.key.hash(TAG_IP, &[&ip.octets()[..8]]),
        };
        let object = place
            .and_then(|place| object_text(place, path, query))
            .map(|text| {
                let at = (route.min(usize::from(u16::MAX)) as u16).to_be_bytes();
                let hashed = self.key.hash(TAG_OBJECT, &[&at, text.as_bytes()]);
                (hashed, object_number(text))
            });
        Seen {
            entity,
            client,
            path: self.key.hash(TAG_PATH, &[path.as_bytes()]),
            route,
            object,
            names: self.names(query),
        }
    }

    /// The names of the query parameters of a request, for a policy that
    /// names the signal `parameter-probing`. A name is hashed
    /// with the key and kept nowhere as text.
    ///
    /// At most 16 names are counted. Of a request with more, a run of 16
    /// that starts at another place for each request: a client that puts
    /// the names that it tries behind 16 others does not hide them. The
    /// place is a counter of this process and no secret. It only has to
    /// move.
    fn names(&self, query: &[(String, String)]) -> Names {
        const MOST: usize = ir::BehaviorSignalId::MAX_NAMES;
        const BYTES: usize = ir::BehaviorSignalId::MAX_NAME_BYTES;
        if query.is_empty() {
            return Names::NONE;
        }
        let naming = ir::BehaviorSignalId::ParameterProbing;
        let counted = self.table.load().as_ref().is_some_and(|cells| {
            let compiled = cells.compiled.load();
            compiled.block.signals.iter().any(|s| s.id == naming)
        });
        if !counted {
            return Names::NONE;
        }
        let start = match query.len() > MOST {
            true => self.turn.fetch_add(1, Ordering::Relaxed) % query.len(),
            false => 0,
        };
        let run = query.iter().cycle().skip(start).take(query.len().min(MOST));
        Names::of(run.map(|(name, _)| {
            // The start of a long name stands for it: no client of an
            // application has two names that share 64 bytes.
            let bytes = name.as_bytes();
            let bytes = &bytes[..bytes.len().min(BYTES)];
            self.key.hash(TAG_NAME, &[bytes])
        }))
    }

    /// The keyed hash of the account that a parsed body names. Only a
    /// string of 1 to [`MAX_ACCOUNT`] bytes counts. Anything else is
    /// counted as an error, and the request is then no sign-in attempt.
    pub fn account(&self, node: &ir::BehaviorAccount, body: &ParsedBody) -> Option<Hashed> {
        let text = body.pointer(&node.pointer).and_then(|value| value.as_str());
        let text = text.filter(|text| !text.is_empty() && text.len() <= MAX_ACCOUNT);
        let Some(text) = text else {
            self.metrics.behavior_error("account");
            return None;
        };
        Some(if node.lowercase {
            if text.is_ascii() {
                // The common case allocates nothing: a fixed stack buffer
                // holds the lower-case bytes of an ASCII name.
                let mut lower = [0u8; MAX_ACCOUNT];
                let bytes = &mut lower[..text.len()];
                for (to, from) in bytes.iter_mut().zip(text.as_bytes()) {
                    *to = from.to_ascii_lowercase();
                }
                self.key.hash(TAG_ACCOUNT, &[bytes])
            } else {
                self.key
                    .hash(TAG_ACCOUNT, &[text.to_lowercase().as_bytes()])
            }
        } else {
            self.key.hash(TAG_ACCOUNT, &[text.as_bytes()])
        })
    }

    /// The keyed hash of the network of an address: its `/24`, or its `/48`
    /// for IPv6. An IPv4-mapped address is its IPv4 address.
    fn network(&self, client: IpAddr) -> Hashed {
        match client.to_canonical() {
            IpAddr::V4(ip) => self.key.hash(TAG_NETWORK, &[&ip.octets()[..3]]),
            IpAddr::V6(ip) => self.key.hash(TAG_NETWORK, &[&ip.octets()[..6]]),
        }
    }

    /// Counts one finished request and says what to record: the reason
    /// codes of the stages that its client is in, and the field of the
    /// audit record. `None` when nothing was counted.
    pub fn observe(
        &self,
        seen: &Seen,
        node: &ir::RouteBehavior,
        account: Option<Hashed>,
        outcome: (u16, bool, bool),
        now: Tick,
    ) -> Option<(Vec<String>, Option<BehaviorRecord>)> {
        let counted = self.observe_as(seen, node, account, outcome, None, now)?;
        Some((counted.reasons, counted.record))
    }

    /// As [`Tracker::observe`] for a request that may have the subject of a
    /// token that its route verified: `subject` is the bytes that name it.
    /// The request is counted in the cell of each kind of client that the
    /// policy names and the request has, one after the other: never two
    /// locks at once. The network and the subject are hashed here, after
    /// the answer.
    pub fn observe_as(
        &self,
        seen: &Seen,
        node: &ir::RouteBehavior,
        account: Option<Hashed>,
        (status, token_refused, upstream): (u16, bool, bool),
        subject: Option<&[u8]>,
        now: Tick,
    ) -> Option<Counted> {
        let cells = self.table.load_full()?;
        let compiled = cells.compiled.load_full();
        let began = std::time::Instant::now();
        let entities = compiled.block.entities;
        let subject = subject.filter(|_| entities.subject);
        let network =
            (entities.network.is_some() || subject.is_some()).then(|| self.network(seen.client));
        let seen_now = Observation::of(
            now,
            Some(node),
            status,
            token_refused,
            account,
            seen.path,
            upstream,
        );
        let seen_now = match seen.object {
            Some((id, number)) => {
                let route = seen.route.min(usize::from(u16::MAX)) as u16;
                seen_now.with_object(id, number, route, status, upstream)
            }
            None => seen_now,
        };
        let seen_now = match network {
            Some(network) => seen_now.from_network(network),
            None => seen_now,
        };
        // The place of the route in the policy, for the order of the
        // routes, and for the signals that count different
        // routes. A policy with neither does not read it.
        let placed = compiled.block.order.is_some() || !compiled.block.routes.is_empty();
        let seen_now = match u16::try_from(seen.route) {
            Ok(route) if placed => seen_now.on_route(route),
            _ => seen_now,
        };
        let seen_now = seen_now.with_names(seen.names);
        // The cells of this request, in the order of the record.
        let keys = [
            entities.ip.then_some((ir::BehaviorEntity::Ip, seen.entity)),
            (network.filter(|_| entities.network.is_some()))
                .map(|key| (ir::BehaviorEntity::Network, key)),
            subject.map(|bytes| {
                let key = self.key.hash(TAG_SUBJECT, &[bytes]);
                (ir::BehaviorEntity::Subject, key)
            }),
        ];
        // A block that the replicas share counts with its own thresholds
        // while the store answers: each replica then has the requests of
        // all of them. While it is away a replica has its own alone.
        let shares = compiled.block.global && self.share.is_some();
        let alone = shares && !self.share.as_ref().is_some_and(|share| share.online());
        let run = || {
            #[cfg(test)]
            assert!(!self.fail.load(std::sync::atomic::Ordering::Relaxed));
            let analyzer = match &compiled.away {
                Some(away) if alone => away,
                _ => &compiled.analyzer,
            };
            let mut reasons = Vec::new();
            let mut parts = Vec::new();
            let mut refused = false;
            let mut network_samples = Vec::new();
            let mut network_mask = 0;
            for (entity, key) in keys.into_iter().flatten() {
                let shard = cells.shards.get(Table::shard_of(&key))?;
                let mut shard = shard.lock().ok()?;
                let before = shard.stats();
                let verdict = analyzer.observe_as(&mut shard, key, &seen_now, entity);
                let after = shard.stats();
                drop(shard);
                // Everything below is outside the lock.
                self.metrics
                    .behavior_evictions("capacity", after.evicted - before.evicted);
                self.metrics
                    .behavior_evictions("idle", after.expired - before.expired);
                self.metrics
                    .behavior_evictions("pinned", after.pin_full - before.pin_full);
                for (index, name) in SCORES.into_iter().enumerate() {
                    if verdict.levels[index] > verdict.previous[index] {
                        self.metrics.behavior_stage(name, entity.name());
                    }
                }
                for (fired, name) in verdict.fired.iter().zip(SIGNALS) {
                    if fired.is_some() {
                        self.metrics.behavior_signal(name, entity.name());
                    }
                }
                if let Some(usual) = verdict.hop {
                    self.metrics.behavior_hop(entity.name(), usual);
                }
                for reason in self::reasons(analyzer, &verdict) {
                    if !reasons.contains(&reason) {
                        reasons.push(reason);
                    }
                }
                parts.extend(part(&compiled.block, analyzer, &verdict, entity.name()));
                refused |= verdict.refused;
                if entity == ir::BehaviorEntity::Network {
                    let failures = verdict.sampled & arkgate_behavior::signal::FAILURE_SAMPLES;
                    network_mask = failures;
                    let named = SIGNALS.into_iter().enumerate();
                    network_samples.extend(
                        named.filter_map(|(at, name)| (failures & (1 << at) != 0).then_some(name)),
                    );
                }
            }
            let told = shares.then(|| Told {
                cells: keys.map(|cell| cell.map(|(_, key)| key)),
                seen: seen_now,
            });
            let counted = Counted {
                reasons,
                record: record(parts),
                network_samples,
                network_mask,
                told,
            };
            Some((counted, refused))
        };
        let outcome = catch_unwind(AssertUnwindSafe(run));
        self.metrics.behavior_seconds(began.elapsed().as_secs_f64());
        match outcome {
            Ok(Some((counted, refused))) => {
                if refused {
                    self.metrics.behavior_error("refused");
                }
                Some(counted)
            }
            Ok(None) => {
                self.metrics.behavior_error("lock");
                None
            }
            Err(_) => {
                self.metrics.behavior_error("panic");
                None
            }
        }
    }

    /// Counts what another replica tells of a request: the same
    /// observation in the same cells, at the time of this replica. Runs on
    /// the thread of the store. It says which signals fired here, so that
    /// combined scoring of this replica hears of them, and writes no
    /// record: the request has its record where it was answered.
    ///
    /// A policy that does not share, or that does not count a kind of
    /// client, leaves that part of the record out.
    pub fn learn(&self, cells: &[Option<Hashed>; 3], seen: &Observation, now: Tick) -> Learned {
        let mut learned = Learned::default();
        let Some(table) = self.table.load_full() else {
            return learned;
        };
        let compiled = table.compiled.load_full();
        if !compiled.block.global {
            return learned;
        }
        let entities = compiled.block.entities;
        let seen = Observation { now, ..*seen };
        let kinds = [
            (ir::BehaviorEntity::Ip, entities.ip),
            (ir::BehaviorEntity::Network, entities.network.is_some()),
            (ir::BehaviorEntity::Subject, entities.subject),
        ];
        let run = || {
            let mut learned = Learned::default();
            let mut refused = false;
            for (at, (entity, counted)) in kinds.into_iter().enumerate() {
                let Some(key) = cells[at].filter(|_| counted) else {
                    continue;
                };
                let shard = table.shards.get(Table::shard_of(&key))?;
                let mut shard = shard.lock().ok()?;
                let before = shard.stats();
                let verdict = compiled.analyzer.observe_as(&mut shard, key, &seen, entity);
                let after = shard.stats();
                drop(shard);
                self.metrics
                    .behavior_evictions("capacity", after.evicted - before.evicted);
                self.metrics
                    .behavior_evictions("idle", after.expired - before.expired);
                self.metrics
                    .behavior_evictions("pinned", after.pin_full - before.pin_full);
                for (index, name) in SCORES.into_iter().enumerate() {
                    if verdict.levels[index] > verdict.previous[index] {
                        self.metrics.behavior_stage(name, entity.name());
                    }
                }
                for (index, (fired, name)) in verdict.fired.iter().zip(SIGNALS).enumerate() {
                    if fired.is_some() {
                        self.metrics.behavior_signal(name, entity.name());
                        learned.fired[at] |= 1 << index;
                    }
                }
                if let Some(usual) = verdict.hop {
                    self.metrics.behavior_hop(entity.name(), usual);
                }
                if entity == ir::BehaviorEntity::Network {
                    learned.samples = verdict.sampled & arkgate_behavior::signal::FAILURE_SAMPLES;
                }
                refused |= verdict.refused;
            }
            Some((learned, refused))
        };
        match catch_unwind(AssertUnwindSafe(run)) {
            Ok(Some((counted, refused))) => {
                if refused {
                    self.metrics.behavior_error("refused");
                }
                learned = counted;
            }
            Ok(None) => self.metrics.behavior_error("lock"),
            Err(_) => self.metrics.behavior_error("panic"),
        }
        learned
    }

    /// The cells in use and what the shards have dropped, over all shards.
    /// A shard behind a poisoned lock is left out.
    pub fn stats(&self) -> table::Stats {
        let mut sum = table::Stats::default();
        let Some(cells) = self.table.load_full() else {
            return sum;
        };
        for shard in &cells.shards {
            let Ok(one) = shard.lock().map(|shard| shard.stats()) else {
                continue;
            };
            sum.probation += one.probation;
            sum.protected += one.protected;
            sum.pinned += one.pinned;
            sum.evicted += one.evicted;
            sum.expired += one.expired;
            sum.pin_full += one.pin_full;
            sum.refused += one.refused;
        }
        sum
    }
}

/// The names of the signals and the scores, in the order of the verdict.
pub(crate) const SIGNALS: [&str; arkgate_behavior::cell::SIGNALS] = [
    ir::BehaviorSignalId::AuthFailureBurst.name(),
    ir::BehaviorSignalId::CredentialStuffing.name(),
    ir::BehaviorSignalId::Enumeration.name(),
    ir::BehaviorSignalId::SequentialId.name(),
    ir::BehaviorSignalId::ObjectProbing.name(),
    ir::BehaviorSignalId::ObjectSpread.name(),
    ir::BehaviorSignalId::IdentityChange.name(),
    ir::BehaviorSignalId::UnusualOrder.name(),
    ir::BehaviorSignalId::RouteSweep.name(),
    ir::BehaviorSignalId::InputProbing.name(),
    ir::BehaviorSignalId::AccessProbing.name(),
    ir::BehaviorSignalId::ParameterProbing.name(),
];
const _: () = assert!(ir::BehaviorSignalId::ParameterProbing as usize == 11);
const SCORES: [&str; 3] = ["auth", "bot", "recon"];
const _: () = assert!(ir::BehaviorSignalId::Enumeration as usize == 2);
const _: () = assert!(ir::BehaviorScoreId::Recon as usize == 2);

/// The field of the audit record from what each kind of client of the
/// request has to say: the first is the record and the others are in `also`.
fn record(parts: Vec<BehaviorAlso>) -> Option<BehaviorRecord> {
    let mut parts = parts.into_iter();
    let first = parts.next()?;
    Some(BehaviorRecord {
        mode: "shadow",
        entity: first.entity,
        scores: first.scores,
        stage: first.stage,
        signals: first.signals,
        also: parts.collect(),
    })
}

/// What one kind of client has to say, when a signal fired for it or a
/// stage holds it.
fn part(
    block: &ir::Behavior,
    analyzer: &Analyzer,
    verdict: &Verdict,
    entity: &'static str,
) -> Option<BehaviorAlso> {
    let fired = |(index, fired): (usize, &Option<arkgate_behavior::Fired>)| {
        let fired = fired.as_ref()?;
        let signal = block
            .signals
            .iter()
            .find(|signal| signal.id as usize == index)?;
        Some(BehaviorSignalRecord {
            id: SIGNALS[index],
            contribution: fired.contribution,
            confidence: fired.confidence,
            window_s: signal.window_ticks / (1000 / arkgate_behavior::TICK_MS),
            evidence: BehaviorEvidence {
                samples: fired.samples,
            },
        })
    };
    let signals: Vec<_> = verdict.fired.iter().enumerate().filter_map(fired).collect();
    // The highest stage, and of two that are as high the first score.
    let highest = (0..SCORES.len())
        .rev()
        .max_by_key(|index| verdict.levels[*index])?;
    let stage = analyzer
        .reason(highest, verdict.levels[highest])
        .map(|reason| BehaviorStageRecord {
            score: SCORES[highest],
            level: verdict.levels[highest],
            action: "detect",
            reason: reason.as_str().to_owned(),
        });
    if signals.is_empty() && stage.is_none() {
        return None;
    }
    let scores = SCORES.into_iter().zip(verdict.scores);
    Some(BehaviorAlso {
        entity,
        scores: scores.filter(|(_, score)| *score > 0).collect(),
        stage,
        signals,
    })
}

/// The reason code of each stage that the verdict holds, lowest score first.
fn reasons(analyzer: &Analyzer, verdict: &Verdict) -> Vec<String> {
    let stage = |(score, level): (usize, &u8)| analyzer.reason(score, *level);
    let codes = verdict.levels.iter().enumerate().filter_map(stage);
    codes.map(|code| code.as_str().to_owned()).collect()
}

#[cfg(test)]
mod tests;
