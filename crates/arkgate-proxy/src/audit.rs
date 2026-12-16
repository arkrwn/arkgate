use crate::{AuditRecord, ListenerMode, metrics::Metrics, snapshot::now};
use std::{
    io::{self, Write},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
};

impl AuditRecord {
    pub fn start(mode: ListenerMode, peer: IpAddr, policy: String) -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(1);
        Self {
            timestamp: now(),
            request_id: SEQUENCE.fetch_add(1, Ordering::Relaxed),
            policy,
            mode,
            peer,
            client: peer,
            ingress: None,
            route: None,
            identity_discarded: false,
            decision: "block",
            reasons: vec![],
            shadow_reasons: vec![],
            matched: vec![],
            score: None,
            engine_us: 0,
            total_us: 0,
            status: 0,
        }
    }
}

const CAPACITY: usize = 1024;
#[derive(Clone)]
pub struct Audit {
    queue: SyncSender<AuditRecord>,
    depth: Arc<AtomicUsize>,
    metrics: Metrics,
}

fn write_line(out: &mut impl Write, event: &AuditRecord, metrics: &Metrics) -> io::Result<()> {
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    if event.decision != "allow" {
        metrics.remember(&line);
    }
    out.write_all(line.as_bytes())?;
    out.flush()
}

impl Audit {
    pub fn new(mut out: impl Write + Send + 'static, metrics: Metrics) -> io::Result<Self> {
        let (queue, rx) = mpsc::sync_channel::<AuditRecord>(CAPACITY);
        let depth = Arc::new(AtomicUsize::new(0));
        let audit = Self {
            queue,
            depth: depth.clone(),
            metrics: metrics.clone(),
        };
        std::thread::Builder::new()
            .name("audit".into())
            .spawn(move || {
                for event in rx {
                    if write_line(&mut out, &event, &metrics).is_err() {
                        metrics.dropped(event.decision)
                    }
                    depth.fetch_sub(1, Ordering::Release);
                }
            })?;
        Ok(audit)
    }

    /// Whether every record so far has been written.
    pub fn written(&self) -> bool {
        self.depth.load(Ordering::Acquire) == 0
    }

    pub fn submit(&self, event: AuditRecord) {
        self.metrics.record(&event);
        let decision = event.decision;
        let queued = self.depth.fetch_add(1, Ordering::Relaxed);
        // Keep a quarter of the queue available for enforced outcomes.
        if (matches!(decision, "allow" | "shadow") && queued >= CAPACITY * 3 / 4)
            || self.queue.try_send(event).is_err()
        {
            self.depth.fetch_sub(1, Ordering::Relaxed);
            self.metrics.dropped(decision);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_line_per_event_and_reserved_block_capacity() {
        let metrics = Metrics::new().unwrap();
        metrics.reload("success", "1-example");
        let mut event = AuditRecord::start(
            ListenerMode::Waf,
            "192.0.2.1".parse().unwrap(),
            "1-example".into(),
        );
        event.matched.push("rule\nname".into());
        event.engine_us = 10;
        let mut out = Vec::new();
        write_line(&mut out, &event, &metrics).unwrap();
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        for key in ["headers", "body", "cookie", "authorization", "url", "query"] {
            assert!(value.get(key).is_none())
        }
        let (queue, rx) = mpsc::sync_channel(1);
        let audit = Audit {
            queue,
            depth: Arc::new(AtomicUsize::new(768)),
            metrics: metrics.clone(),
        };
        let mut allow = event.clone();
        allow.decision = "allow";
        audit.submit(allow);
        audit.submit(event.clone());
        audit.submit(event);
        assert_eq!(rx.try_recv().unwrap().decision, "block");
        let text = String::from_utf8(metrics.render().unwrap()).unwrap();
        for line in [
            "arkgate_engine_seconds_count 3",
            "arkgate_request_seconds_count 3",
            "arkgate_decisions_total",
            "arkgate_reload_total",
            "arkgate_policy_info",
            "arkgate_audit_dropped_total{decision=\"allow\"} 1",
            "arkgate_audit_dropped_total{decision=\"block\"} 1",
        ] {
            assert!(text.contains(line), "{line}");
        }
    }
}
