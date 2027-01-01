//! The counters of health checks, retries, splits and discovery. The labels are the name of a pool or a split, which
//! the operator wrote and of which a file has at most 64 and 32, and values
//! of fixed lists. There is no label with an address. A file without these
//! features never sets a series.
use prometheus::{IntCounterVec, Opts, Registry};

pub struct Stats {
    health_checks: IntCounterVec,
    health_changes: IntCounterVec,
    retries: IntCounterVec,
    breaker_opened: IntCounterVec,
    split: IntCounterVec,
    discovery: IntCounterVec,
}

impl Stats {
    pub fn new() -> prometheus::Result<Self> {
        let counter = |name: &str, help: &str, labels: &[&str]| {
            IntCounterVec::new(Opts::new(name, help), labels)
        };
        Ok(Self {
            health_checks: counter(
                "arkgate_upstream_health_checks_total",
                "Health checks by result: pass, status, connect, timeout, skipped",
                &["upstream", "result"],
            )?,
            health_changes: counter(
                "arkgate_upstream_health_changes_total",
                "Endpoints that went down or came up again by a health check",
                &["upstream", "to"],
            )?,
            retries: counter(
                "arkgate_upstream_retries_total",
                "Retries to another endpoint: sent, no_budget, no_endpoint, not_safe, too_late",
                &["upstream", "result"],
            )?,
            breaker_opened: counter(
                "arkgate_upstream_breaker_opened_total",
                "Times that the circuit breaker of a pool opened",
                &["upstream"],
            )?,
            split: counter(
                "arkgate_split_total",
                "Requests assigned by a split: assigned, fallback",
                &["split", "target", "result"],
            )?,
            discovery: counter(
                "arkgate_upstream_discovery_total",
                "Answers of the resolver for a pool with a dns line: ok, error, empty, cut, and refused_address for each address that was left out",
                &["upstream", "result"],
            )?,
        })
    }

    pub fn register(&self, registry: &Registry) -> prometheus::Result<()> {
        for metric in [
            &self.health_checks,
            &self.health_changes,
            &self.retries,
            &self.breaker_opened,
            &self.split,
            &self.discovery,
        ] {
            registry.register(Box::new(metric.clone()))?;
        }
        Ok(())
    }

    pub fn health_check(&self, pool: &str, result: &'static str) {
        self.health_checks.with_label_values(&[pool, result]).inc();
    }

    pub fn health_change(&self, pool: &str, to: &'static str) {
        self.health_changes.with_label_values(&[pool, to]).inc();
    }

    pub fn retry(&self, pool: &str, result: &'static str) {
        self.retries.with_label_values(&[pool, result]).inc();
    }

    pub fn breaker_opened(&self, pool: &str) {
        self.breaker_opened.with_label_values(&[pool]).inc();
    }

    pub fn discovery(&self, pool: &str, result: &'static str) {
        self.discovery.with_label_values(&[pool, result]).inc();
    }

    pub fn split(&self, split: &str, target: &str, result: &'static str) {
        self.split.with_label_values(&[split, target, result]).inc();
    }
}
