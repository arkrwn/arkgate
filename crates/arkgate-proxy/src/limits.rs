//! Per-rule GCRA with a bounded, sharded verdict cache.
//! All timestamps are monotonic microseconds relative to the same process clock.
use arkgate_engine::ir::{LimitScope, RateLimit, StoreErrorPolicy};
use lru::LruCache;
use std::{
    num::NonZeroUsize,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
};

// contract
pub type Key = [u8; 32];
pub const SHARDS: usize = 16;
pub const PER_SHARD: usize = 256;
pub struct StoreHealth {
    pub online: AtomicBool,
    pub replicas: AtomicU32,
    pub evictions: AtomicU64,
}
impl StoreHealth {
    pub fn new(replicas: u32) -> Self {
        Self {
            online: AtomicBool::new(false),
            replicas: AtomicU32::new(replicas.max(1)),
            evictions: AtomicU64::new(0),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Cell {
    arrival: u64,
    denied_until: u64,
    pending: u32,
    period: u64,
    burst: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Delta {
    pub key: Key,
    pub count: u32,
    pub period: u64,
    pub burst: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny { retry_us: u64, fresh: bool },
}

pub struct Counters {
    shards: [Mutex<LruCache<Key, Cell>>; SHARDS],
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                Mutex::new(LruCache::new(NonZeroUsize::new(PER_SHARD).unwrap()))
            }),
        }
    }
}

impl Counters {
    fn shard(&self, key: &Key) -> std::sync::MutexGuard<'_, LruCache<Key, Cell>> {
        self.shards[key[0] as usize % SHARDS]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn admit(&self, rule: &RateLimit, key: Key, now: u64, health: &StoreHealth) -> Verdict {
        let global = rule.scope == LimitScope::Global;
        let offline = global && !health.online.load(Ordering::Relaxed);
        let scale = if offline && rule.on_store_error == StoreErrorPolicy::Local {
            health.replicas.load(Ordering::Relaxed).max(1)
        } else {
            1
        };
        let per = rule.per_ms.saturating_mul(1000);
        let period = per
            .saturating_mul(scale.into())
            .div_ceil(rule.limit.max(1).into())
            .max(1);
        let mut shard = self.shard(&key);
        if !shard.contains(&key) && shard.push(key, Cell::default()).is_some() {
            health.evictions.fetch_add(1, Ordering::Relaxed);
        }
        let cell = shard.get_mut(&key).expect("inserted in nonempty shard");
        if cell.period != period || cell.burst != rule.burst {
            // Preserve outstanding requests across a rate update without carrying
            // a stale denial over to a more permissive configuration.
            if cell.period > 0 {
                let debt = u128::from(cell.arrival.saturating_sub(now)) * u128::from(period);
                let scaled = debt.div_ceil(cell.period.into()).min(u64::MAX.into());
                cell.arrival = now.saturating_add(scaled as u64);
            }
            cell.period = period;
            cell.burst = rule.burst;
            cell.denied_until = 0;
        }
        if cell.denied_until > now {
            return Verdict::Deny {
                retry_us: cell.denied_until - now,
                fresh: false,
            };
        }
        let earliest = cell
            .arrival
            .saturating_sub(period.saturating_mul(rule.burst.into()));
        if earliest > now {
            cell.denied_until = earliest;
            return Verdict::Deny {
                retry_us: earliest - now,
                fresh: true,
            };
        }
        cell.arrival = now.max(cell.arrival).saturating_add(period);
        if global && !offline {
            cell.pending = cell.pending.saturating_add(1)
        }
        Verdict::Allow
    }

    /// Called off the request path by the synchronization worker.
    pub fn drain(&self) -> Vec<Delta> {
        let mut batch = Vec::new();
        for shard in &self.shards {
            let mut guard = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (key, cell) in guard.iter_mut() {
                if cell.pending != 0 {
                    batch.push(Delta {
                        key: *key,
                        count: std::mem::take(&mut cell.pending),
                        period: cell.period,
                        burst: cell.burst,
                    });
                }
            }
        }
        batch
    }

    pub fn merge(&self, key: Key, arrival: u64, denied_until: u64) {
        let mut shard = self.shard(&key);
        if let Some(cell) = shard.peek_mut(&key) {
            cell.arrival = cell
                .arrival
                .max(arrival.saturating_add(cell.period.saturating_mul(cell.pending.into())));
            cell.denied_until = cell.denied_until.max(denied_until);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_engine::{Action, Mode, ReasonCode, ir::KeyPart};
    fn rule() -> RateLimit {
        RateLimit {
            id: "test".into(),
            mode: Mode::Enforce,
            key: vec![KeyPart::ClientIp],
            limit: 2,
            per_ms: 1000,
            burst: 1,
            scope: LimitScope::Global,
            on_store_error: StoreErrorPolicy::Local,
            action: Action::Block { status: 429 },
            reason: ReasonCode::new("LIMIT").unwrap(),
        }
    }

    #[test]
    fn burst_and_verdict_expiry() {
        let health = StoreHealth::new(1);
        let c = Counters::default();
        let mut r = rule();
        r.scope = LimitScope::Local;
        let hit = |time| c.admit(&r, [1; 32], time, &health);
        assert_eq!(hit(0), Verdict::Allow);
        assert_eq!(hit(0), Verdict::Allow);
        assert_eq!(
            hit(0),
            Verdict::Deny {
                retry_us: 500000,
                fresh: true
            }
        );
        assert_eq!(
            hit(1),
            Verdict::Deny {
                retry_us: 499999,
                fresh: false
            }
        );
        assert_eq!(hit(500000), Verdict::Allow);
        assert!(c.drain().is_empty());
    }

    #[test]
    fn store_failure_and_rate_update_preserve_debt() {
        let c = Counters::default();
        let health = StoreHealth::new(2);
        health.online.store(true, Ordering::Relaxed);
        let mut r = rule();
        r.burst = 0;
        assert_eq!(c.admit(&r, [0; 32], 0, &health), Verdict::Allow);
        assert_eq!(c.drain()[0].count, 1);
        health.online.store(false, Ordering::Relaxed);
        assert_eq!(
            c.admit(&r, [0; 32], 0, &health),
            Verdict::Deny {
                retry_us: 1000000,
                fresh: true
            }
        );
        r.on_store_error = StoreErrorPolicy::LocalFull;
        assert_eq!(
            c.admit(&r, [0; 32], 0, &health),
            Verdict::Deny {
                retry_us: 500000,
                fresh: true
            }
        );
        r.limit = 4;
        assert_eq!(
            c.admit(&r, [0; 32], 0, &health),
            Verdict::Deny {
                retry_us: 250000,
                fresh: true
            }
        );
    }

    #[test]
    fn bounded_shards_evict_the_least_recent_key() {
        let c = Counters::default();
        let health = StoreHealth::new(1);
        for i in 0..=PER_SHARD {
            let mut key = [0; 32];
            key[1..3].copy_from_slice(&(i as u16).to_be_bytes());
            c.admit(&rule(), key, 0, &health);
        }
        assert_eq!(health.evictions.load(Ordering::Relaxed), 1);
    }
}
