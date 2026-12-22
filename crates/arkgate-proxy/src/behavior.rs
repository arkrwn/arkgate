//! The behavior layer of ADR 0051 in the proxy. Stage 1: it counts and
//! records, and no verdict changes an answer.
//!
//! **Where it runs.** [`Tracker::seen`] runs during inspection and hashes
//! the address and the path. [`Tracker::account`] runs where the engine
//! evaluates the request, on a worker of the pool when the request went
//! there, and reads the body that the engine parsed for the rules of the
//! route. The layer never parses a body itself. [`Tracker::observe`] runs
//! in `logging`, after the answer was written, so nothing that it does can
//! change or delay that answer.
//!
//! **Cost.** Before the answer, a request on a route with a `behavior`
//! node costs two SHA-256 over the address and the path, and on a route
//! with an `account` node one lookup in the parsed body and a third
//! SHA-256 over at most 256 bytes. A request that was stopped before or by
//! its body costs no lookup. After the answer it costs one lock of one of
//! the 64 shards. Under the lock is one call of [`Analyzer::observe`]:
//! constant work, no allocation, no I/O and no other lock. A request on
//! any other route, and every request of a policy without the block, costs
//! one comparison.
//!
//! **Failure.** Nothing here can fail a request. A panic is caught, a lock
//! that a panic poisoned is left alone, and each is counted in
//! `arkgate_behavior_errors_total`. A shard behind a poisoned lock takes no
//! observation until the process restarts.

use crate::{
    BehaviorEvidence, BehaviorRecord, BehaviorSignalRecord, BehaviorStageRecord, metrics::Metrics,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use arkgate_behavior::{
    Analyzer, HashKey, Hashed, Observation, Tick, Verdict,
    signal::{TAG_ACCOUNT, TAG_IP, TAG_PATH},
    table::{self, Shard, Table},
};
use arkgate_engine::{CompiledPolicy, body::ParsedBody, ir};
use std::{
    net::IpAddr,
    num::NonZeroU32,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex},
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
}

impl Compiled {
    fn new(block: ir::Behavior) -> Self {
        let analyzer = Analyzer::new(&block);
        Self { block, analyzer }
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
/// on the mode, the error policy, the store policy or a reason code.
fn same_cells(one: &ir::Behavior, other: &ir::Behavior) -> bool {
    if one.idle_ticks != other.idle_ticks || one.signals != other.signals {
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

/// What a request gave before its answer: keyed hashes and an index.
pub struct Seen {
    entity: Hashed,
    path: Hashed,
    /// The route in the policy of the snapshot of the request.
    pub route: usize,
}

/// The state of the layer in one process.
pub struct Tracker {
    /// Drawn at the start. It is never written anywhere.
    key: HashKey,
    cells: u32,
    table: ArcSwapOption<Cells>,
    metrics: Metrics,
    #[cfg(test)]
    pub(crate) fail: std::sync::atomic::AtomicBool,
}

impl Tracker {
    pub fn new(cells: u32, metrics: Metrics) -> Result<Self, openssl::error::ErrorStack> {
        let mut key = [0; 32];
        openssl::rand::rand_bytes(&mut key)?;
        Ok(Self {
            key: HashKey::new(key),
            cells,
            table: ArcSwapOption::empty(),
            metrics,
            #[cfg(test)]
            fail: Default::default(),
        })
    }

    /// Follows a policy that became active. Without a block there is no
    /// table. A block whose cell meaning changed starts with an empty table,
    /// since a cell is only right for the windows and thresholds it was
    /// filled under. A block that differs only in the mode, the error
    /// policies or a reason code keeps every cell and records the new block.
    /// The size is the one of the process file in every case.
    pub fn retain(&self, policy: &CompiledPolicy) {
        let old = self.table.load();
        match (&policy.behavior, old.as_ref()) {
            (None, None) => {}
            (None, Some(_)) => self.table.store(None),
            (Some(block), Some(old)) => {
                let previous = old.compiled.load();
                if same_cells(&previous.block, block) {
                    if previous.block != *block {
                        old.compiled.store(Arc::new(Compiled::new(block.clone())));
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
            compiled: ArcSwap::from_pointee(Compiled::new(block.clone())),
            shards: shards.into_iter().map(Mutex::new).collect(),
        })));
    }

    /// Whether a table exists, which is whether the policy has the block.
    pub fn active(&self) -> bool {
        self.table.load().is_some()
    }

    /// The keys of a request. An IPv4-mapped address `::ffff:a.b.c.d` is
    /// its IPv4 address, as a dual-stack socket of an ingress writes it.
    /// Every other IPv6 address counts as its `/64`: no other form that
    /// embeds an IPv4 address is read, so the clients of one NAT64 prefix
    /// share a cell, and so do the IPv4-compatible `::a.b.c.d`.
    pub fn seen(&self, client: IpAddr, path: &str, route: usize) -> Seen {
        let entity = match client.to_canonical() {
            IpAddr::V4(ip) => self.key.hash(TAG_IP, &[&ip.octets()]),
            IpAddr::V6(ip) => self.key.hash(TAG_IP, &[&ip.octets()[..8]]),
        };
        Seen {
            entity,
            path: self.key.hash(TAG_PATH, &[path.as_bytes()]),
            route,
        }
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

    /// Counts one finished request and says what to record: the reason
    /// codes of the stages that its client is in, and the field of the
    /// audit record. `None` when nothing was counted.
    pub fn observe(
        &self,
        seen: &Seen,
        node: &ir::RouteBehavior,
        account: Option<Hashed>,
        (status, token_refused, upstream): (u16, bool, bool),
        now: Tick,
    ) -> Option<(Vec<String>, Option<BehaviorRecord>)> {
        let cells = self.table.load_full()?;
        let compiled = cells.compiled.load_full();
        let began = std::time::Instant::now();
        let seen_now = Observation::of(
            now,
            Some(node),
            status,
            token_refused,
            account,
            seen.path,
            upstream,
        );
        let run = || {
            #[cfg(test)]
            assert!(!self.fail.load(std::sync::atomic::Ordering::Relaxed));
            let analyzer = &compiled.analyzer;
            let shard = cells.shards.get(Table::shard_of(&seen.entity))?;
            let mut shard = shard.lock().ok()?;
            let before = shard.stats();
            let verdict = analyzer.observe(&mut shard, seen.entity, &seen_now);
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
                    self.metrics.behavior_stage(name);
                }
            }
            for (fired, name) in verdict.fired.iter().zip(SIGNALS) {
                if fired.is_some() {
                    self.metrics.behavior_signal(name);
                }
            }
            let reasons = reasons(analyzer, &verdict);
            Some((
                reasons,
                record(&compiled.block, analyzer, &verdict),
                verdict.refused,
            ))
        };
        let outcome = catch_unwind(AssertUnwindSafe(run));
        self.metrics.behavior_seconds(began.elapsed().as_secs_f64());
        match outcome {
            Ok(Some((reasons, record, refused))) => {
                if refused {
                    self.metrics.behavior_error("refused");
                }
                Some((reasons, record))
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
const SIGNALS: [&str; 3] = ["auth-failure-burst", "credential-stuffing", "enumeration"];
const SCORES: [&str; 3] = ["auth", "bot", "recon"];
const _: () = assert!(ir::BehaviorSignalId::Enumeration as usize == 2);
const _: () = assert!(ir::BehaviorScoreId::Recon as usize == 2);

/// The field of the audit record, when a signal fired or a stage holds.
fn record(block: &ir::Behavior, analyzer: &Analyzer, verdict: &Verdict) -> Option<BehaviorRecord> {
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
    Some(BehaviorRecord {
        mode: "shadow",
        entity: "ip",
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
