//! The behavior layer of ADR 0051 in the proxy. Stage 1: it counts and
//! records, and no verdict changes an answer.
//!
//! **Where it runs.** [`Tracker::seen`] and [`Tracker::account`] run during
//! inspection and only hash. [`Tracker::observe`] runs in `logging`, after
//! the answer was written, so nothing that it does can change or delay that
//! answer.
//!
//! **Cost.** A request on a route with a `behavior` node costs at most three
//! SHA-256 over short inputs and one lock of one of the 64 shards. Under
//! the lock is one call of [`Analyzer::observe`]: constant work, no
//! allocation, no I/O and no other lock. A request on any other route, and
//! every request of a policy without the block, costs one comparison.
//!
//! **Failure.** Nothing here can fail a request. A panic is caught, a lock
//! that a panic poisoned is left alone, and each is counted in
//! `arkgate_behavior_errors_total`. A shard behind a poisoned lock takes no
//! observation until the process restarts.

use crate::metrics::Metrics;
use arc_swap::ArcSwapOption;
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

/// The table and the block that its cells were filled under.
struct Cells {
    block: ir::Behavior,
    shards: Vec<Mutex<Shard>>,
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
    /// table. A block that differs from the one before starts with an empty
    /// table, since a cell is only right for the windows it was filled
    /// under. Any other change of the policy keeps every cell. The size is
    /// the one of the process file in every case.
    pub fn retain(&self, policy: &CompiledPolicy) {
        let old = self.table.load();
        match (&policy.behavior, old.as_ref()) {
            (None, None) => {}
            (None, Some(_)) => self.table.store(None),
            (Some(block), Some(old)) if old.block == *block => {}
            (Some(block), _) => {
                let idle = NonZeroU32::new(block.idle_ticks).unwrap_or(NonZeroU32::MAX);
                let shards = Table::new(self.cells, idle).into_shards();
                self.table.store(Some(Arc::new(Cells {
                    block: block.clone(),
                    shards: shards.into_iter().map(Mutex::new).collect(),
                })));
            }
        }
    }

    /// Whether a table exists, which is whether the policy has the block.
    pub fn active(&self) -> bool {
        self.table.load().is_some()
    }

    /// The keys of a request. An IPv6 address counts as its `/64`.
    pub fn seen(&self, client: IpAddr, path: &str, route: usize) -> Seen {
        let entity = match client {
            IpAddr::V4(ip) => self.key.hash(TAG_IP, &[&ip.octets()]),
            IpAddr::V6(ip) => self.key.hash(TAG_IP, &[&ip.octets()[..8]]),
        };
        Seen {
            entity,
            path: self.key.hash(TAG_PATH, &[path.as_bytes()]),
            route,
        }
    }

    /// The keyed hash of the account that a login names. Only a string of
    /// 1 to [`MAX_ACCOUNT`] bytes counts. Anything else is counted as an
    /// error and the login is observed without an account.
    pub fn account(&self, node: &ir::BehaviorAccount, body: Option<&ParsedBody>) -> Option<Hashed> {
        let text = body
            .and_then(|body| body.pointer(&node.pointer)?.as_str())
            .filter(|text| !text.is_empty() && text.len() <= MAX_ACCOUNT);
        let Some(text) = text else {
            self.metrics.behavior_error("account");
            return None;
        };
        Some(if node.lowercase {
            self.key
                .hash(TAG_ACCOUNT, &[text.to_lowercase().as_bytes()])
        } else {
            self.key.hash(TAG_ACCOUNT, &[text.as_bytes()])
        })
    }

    /// Counts one finished request and gives the reason codes of the stages
    /// that its client is in. `None` when nothing was counted.
    pub fn observe(
        &self,
        seen: &Seen,
        node: &ir::RouteBehavior,
        account: Option<Hashed>,
        (status, token_refused): (u16, bool),
        now: Tick,
    ) -> Option<Vec<String>> {
        let cells = self.table.load_full()?;
        let seen_now = Observation::of(now, Some(node), status, token_refused, account, seen.path);
        let run = || {
            #[cfg(test)]
            assert!(!self.fail.load(std::sync::atomic::Ordering::Relaxed));
            let analyzer = Analyzer::new(&cells.block);
            let shard = cells.shards.get(Table::shard_of(&seen.entity))?;
            let verdict = analyzer.observe(&mut *shard.lock().ok()?, seen.entity, &seen_now);
            Some((reasons(&analyzer, &verdict), verdict.refused))
        };
        match catch_unwind(AssertUnwindSafe(run)) {
            Ok(Some((reasons, refused))) => {
                if refused {
                    self.metrics.behavior_error("refused");
                }
                Some(reasons)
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

/// The reason code of each stage that the verdict holds, lowest score first.
fn reasons(analyzer: &Analyzer<'_>, verdict: &Verdict) -> Vec<String> {
    let stage = |(score, level): (usize, &u8)| analyzer.reason(score, *level);
    let codes = verdict.levels.iter().enumerate().filter_map(stage);
    codes.map(|code| code.as_str().to_owned()).collect()
}

#[cfg(test)]
mod tests;
