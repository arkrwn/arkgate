use crate::AuditRecord;
use pingora::{apps::http_app::ServeHttp, protocols::http::ServerSession};
use prometheus::{
    Encoder, Histogram, HistogramOpts, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

/// Recent events of each kind kept for the admin role.
const EVENTS: usize = 500;

#[derive(Clone)]
pub struct Metrics {
    /// Audit lines of the latest requests: those a rule had something to say
    /// about, and those that were simply allowed. Apart, so that normal
    /// traffic never pushes an attack out.
    events: Arc<Mutex<[VecDeque<String>; 2]>>,
    registry: Registry,
    age: prometheus::IntGauge,
    store_up: prometheus::IntGauge,
    evicted: prometheus::IntGauge,
    decisions: IntCounterVec,
    cache: IntCounterVec,
    aggregate: IntCounterVec,
    aggregate_backends: IntCounterVec,
    aggregate_reserved: prometheus::IntGauge,
    behavior_errors: IntCounterVec,
    behavior_signals: IntCounterVec,
    behavior_stages: IntCounterVec,
    behavior_evictions: IntCounterVec,
    behavior_cells: IntGaugeVec,
    behavior_seconds: Histogram,
    dropped: IntCounterVec,
    reloads: IntCounterVec,
    abandoned: prometheus::IntCounter,
    active: IntGaugeVec,
    connections: IntGaugeVec,
    refused: IntCounterVec,
    head_timeouts: IntCounterVec,
    upstream_ca: IntGaugeVec,
    upstream_refused: IntCounterVec,
    upstream_ejections: IntCounterVec,
    engine: Histogram,
    total: Histogram,
}

/// The gauges of the pools, see ADR 0052. They are read from the counters
/// of the endpoints when somebody asks for the metrics, so a request does
/// nothing for them. The only label besides a fixed list is the name of a
/// pool, which the operator wrote and of which a file has at most 64.
struct Upstreams {
    trust: Arc<crate::upstream::Trust>,
    in_flight: IntGaugeVec,
    endpoints: IntGaugeVec,
}

/// The states of an endpoint. `unhealthy` belongs to health checks in a
/// later stage and stays zero here.
const ENDPOINT_STATES: [&str; 4] = ["usable", "unhealthy", "ejected", "half_open"];

impl prometheus::core::Collector for Upstreams {
    fn desc(&self) -> Vec<&prometheus::core::Desc> {
        let mut all = self.in_flight.desc();
        all.extend(self.endpoints.desc());
        all
    }

    fn collect(&self) -> Vec<prometheus::proto::MetricFamily> {
        let now = self.trust.now_ms();
        for pool in self.trust.pools().iter() {
            let busy: i64 = pool.busy().map(i64::from).sum();
            self.in_flight.with_label_values(&[pool.name()]).set(busy);
            let counts = pool.counts(now);
            for state in ENDPOINT_STATES {
                let count = match state {
                    "usable" => counts.usable,
                    "ejected" => counts.ejected,
                    "half_open" => counts.half_open,
                    _ => 0,
                };
                self.endpoints
                    .with_label_values(&[pool.name(), state])
                    .set(count as i64);
            }
        }
        let mut all = self.in_flight.collect();
        all.extend(self.endpoints.collect());
        all
    }
}

impl Metrics {
    /// Shows the pools of a process file. A file without a pool gets no
    /// series from this.
    pub fn upstreams(&self, trust: Arc<crate::upstream::Trust>) -> prometheus::Result<()> {
        let in_flight = IntGaugeVec::new(
            Opts::new(
                "arkgate_upstream_in_flight",
                "Requests in progress on the endpoints of a pool",
            ),
            &["upstream"],
        )?;
        let endpoints = IntGaugeVec::new(
            Opts::new("arkgate_upstream_endpoints", "Endpoints of a pool by state"),
            &["upstream", "state"],
        )?;
        self.registry.register(Box::new(Upstreams {
            trust,
            in_flight,
            endpoints,
        }))
    }

    pub fn new() -> prometheus::Result<Self> {
        let registry = Registry::new();
        let decisions = IntCounterVec::new(
            Opts::new("arkgate_decisions_total", "Request outcomes by reason"),
            &["route", "mode", "decision", "reason"],
        )?;
        let dropped = IntCounterVec::new(
            Opts::new("arkgate_audit_dropped_total", "Unwritten events"),
            &["decision"],
        )?;
        let cache = IntCounterVec::new(
            Opts::new(
                "arkgate_cache_total",
                "Requests on routes with a response cache",
            ),
            &["result"],
        )?;
        let aggregate = IntCounterVec::new(
            Opts::new(
                "arkgate_aggregate_total",
                "Requests on routes with aggregation",
            ),
            &["result"],
        )?;
        let aggregate_backends = IntCounterVec::new(
            Opts::new(
                "arkgate_aggregate_backends_total",
                "Backend answers of aggregate routes",
            ),
            &["result"],
        )?;
        let aggregate_reserved = prometheus::IntGauge::new(
            "arkgate_aggregate_reserved_bytes",
            "Bytes of aggregate-memory that fan-outs hold now",
        )?;
        registry.register(Box::new(aggregate_reserved.clone()))?;
        let behavior_errors = IntCounterVec::new(
            Opts::new(
                "arkgate_behavior_errors_total",
                "Requests that the behavior layer could not count in full",
            ),
            &["cause"],
        )?;
        registry.register(Box::new(behavior_errors.clone()))?;
        let behavior_signals = IntCounterVec::new(
            Opts::new("arkgate_behavior_signals_total", "Firings of a signal"),
            &["signal", "mode"],
        )?;
        let behavior_stages = IntCounterVec::new(
            Opts::new(
                "arkgate_behavior_stages_total",
                "Clients that entered a stage",
            ),
            &["score", "action", "mode"],
        )?;
        let behavior_evictions = IntCounterVec::new(
            Opts::new(
                "arkgate_behavior_evictions_total",
                "Cells that left the table, and pins that it gave up",
            ),
            &["kind", "cause"],
        )?;
        let behavior_cells = IntGaugeVec::new(
            Opts::new("arkgate_behavior_cells", "Cells of the table in use"),
            &["kind"],
        )?;
        let behavior_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "arkgate_behavior_seconds",
                "Time to count one request, after its answer",
            )
            .buckets(vec![0.000001, 0.00001, 0.0001, 0.001, 0.01]),
        )?;
        for metric in [&behavior_signals, &behavior_stages, &behavior_evictions] {
            registry.register(Box::new(metric.clone()))?
        }
        registry.register(Box::new(behavior_cells.clone()))?;
        registry.register(Box::new(behavior_seconds.clone()))?;
        let reloads = IntCounterVec::new(
            Opts::new("arkgate_reload_total", "Policy updates"),
            &["result"],
        )?;
        let abandoned = prometheus::IntCounter::new(
            "arkgate_abandoned_requests_total",
            "Requests dropped before inspection because the client had closed the connection",
        )?;
        registry.register(Box::new(abandoned.clone()))?;
        // The admin role sees by this that counters started again from zero.
        let started = prometheus::IntGauge::new(
            "process_start_time_seconds",
            "Start time of the process in seconds since 1970",
        )?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        started.set(now.map_or(0, |since| since.as_secs() as i64));
        registry.register(Box::new(started))?;
        let active = IntGaugeVec::new(
            Opts::new("arkgate_policy_info", "Current policy"),
            &["version"],
        )?;
        let connections = IntGaugeVec::new(
            Opts::new(
                "arkgate_downstream_connections",
                "Downstream connections that are served",
            ),
            &["listener"],
        )?;
        let refused = IntCounterVec::new(
            Opts::new(
                "arkgate_downstream_refused_total",
                "Connections closed because of the connection limit",
            ),
            &["listener"],
        )?;
        let head_timeouts = IntCounterVec::new(
            Opts::new(
                "arkgate_head_timeout_total",
                "Request heads that were not complete in time",
            ),
            &["listener"],
        )?;
        registry.register(Box::new(connections.clone()))?;
        registry.register(Box::new(refused.clone()))?;
        registry.register(Box::new(head_timeouts.clone()))?;
        let upstream_ca = IntGaugeVec::new(
            Opts::new(
                "arkgate_upstream_ca_refused",
                "The CA file of a TLS upstream cannot be used and the last good one is",
            ),
            &["upstream"],
        )?;
        registry.register(Box::new(upstream_ca.clone()))?;
        let upstream_refused = IntCounterVec::new(
            Opts::new(
                "arkgate_upstream_refused_total",
                "Requests refused before a pool endpoint was chosen",
            ),
            &["upstream", "reason"],
        )?;
        let upstream_ejections = IntCounterVec::new(
            Opts::new(
                "arkgate_upstream_ejections_total",
                "Pool endpoint ejections and attempts refused by the share cap",
            ),
            &["upstream", "cause"],
        )?;
        let engine = Histogram::with_opts(
            HistogramOpts::new("arkgate_engine_seconds", "Evaluation time")
                .buckets(vec![0.00001, 0.0001, 0.001, 0.005, 0.05, 0.5]),
        )?;
        let total = Histogram::with_opts(HistogramOpts::new(
            "arkgate_request_seconds",
            "End to end request latency",
        ))?;
        for metric in [
            &decisions,
            &dropped,
            &reloads,
            &cache,
            &aggregate,
            &aggregate_backends,
            &upstream_refused,
            &upstream_ejections,
        ] {
            registry.register(Box::new(metric.clone()))?
        }
        registry.register(Box::new(active.clone()))?;
        registry.register(Box::new(engine.clone()))?;
        registry.register(Box::new(total.clone()))?;
        let store_up = prometheus::IntGauge::new(
            "arkgate_store_up",
            "Last counter synchronization succeeded",
        )?;
        let evicted =
            prometheus::IntGauge::new("arkgate_limit_evictions", "Cumulative counter evictions")?;
        registry.register(Box::new(store_up.clone()))?;
        registry.register(Box::new(evicted.clone()))?;
        let age =
            prometheus::IntGauge::new("arkgate_geo_age_seconds", "Age of oldest active MMDB")?;
        registry.register(Box::new(age.clone()))?;
        Ok(Self {
            events: Arc::default(),
            age,
            store_up,
            evicted,
            registry,
            decisions,
            dropped,
            reloads,
            cache,
            aggregate,
            aggregate_backends,
            aggregate_reserved,
            behavior_errors,
            behavior_signals,
            behavior_stages,
            behavior_evictions,
            behavior_cells,
            behavior_seconds,
            abandoned,
            active,
            connections,
            refused,
            head_timeouts,
            upstream_ca,
            upstream_refused,
            upstream_ejections,
            engine,
            total,
        })
    }
    /// One connection opened (1) or closed (-1) on this listener.
    pub fn connection(&self, listener: &str, delta: i64) {
        self.connections.with_label_values(&[listener]).add(delta);
    }
    /// A connection that the limit turned away.
    pub fn refused(&self, listener: &str) {
        self.refused.with_label_values(&[listener]).inc();
    }
    /// A request head that did not arrive in time.
    pub fn head_timeout(&self, listener: &str) {
        self.head_timeouts.with_label_values(&[listener]).inc();
    }
    /// Whether the CA file of an upstream on disk is refused at this moment.
    pub fn upstream_ca(&self, upstream: &str, refused: bool) {
        let gauge = self.upstream_ca.with_label_values(&[upstream]);
        gauge.set(i64::from(refused));
    }
    /// A request that a pool refused before choosing an endpoint. The only
    /// reason in this release is `overload`.
    pub fn upstream_refused(&self, upstream: &str, reason: &'static str) {
        self.upstream_refused
            .with_label_values(&[upstream, reason])
            .inc();
    }
    /// An endpoint ejection with its cause, `outlier` or `capped`.
    pub fn upstream_ejected(&self, upstream: &str, cause: &'static str) {
        self.upstream_ejections
            .with_label_values(&[upstream, cause])
            .inc();
    }
    /// Keeps an audit line for `/events`. It holds no more than the log does.
    pub fn remember(&self, line: &str, allowed: bool) {
        if let Ok(mut kinds) = self.events.lock() {
            let events = &mut kinds[usize::from(allowed)];
            if events.len() == EVENTS {
                events.pop_front();
            }
            events.push_back(line.trim_end().to_owned());
        }
    }
    /// The remembered lines as a JSON array, each kind oldest first.
    fn recent(&self) -> Vec<u8> {
        let events = match self.events.lock() {
            Ok(events) => events.clone(),
            Err(_) => return b"[]".to_vec(),
        };
        let lines: Vec<&str> = events.iter().flatten().map(String::as_str).collect();
        format!("[{}]", lines.join(",")).into_bytes()
    }
    pub fn geo_age(&self, seconds: u64) {
        self.age.set(seconds as i64);
    }
    pub fn store(&self, online: bool, evicted: u64) {
        self.store_up.set(i64::from(online));
        self.evicted.set(evicted as i64);
    }
    pub fn reload(&self, result: &'static str, version: &str) {
        self.reloads.with_label_values(&[result]).inc();
        self.active.reset();
        self.active.with_label_values(&[version]).set(1);
    }
    /// What an aggregate route did: `applied`, `partial`, `failed` after a
    /// backend was contacted, `refused` before one was, or `abandoned`
    /// when the client went away.
    pub fn aggregate(&self, result: &str) {
        self.aggregate.with_label_values(&[result]).inc();
    }
    /// One backend of an aggregate: `ok`, `error` or `timeout`.
    pub fn aggregate_backend(&self, result: &str) {
        self.aggregate_backends.with_label_values(&[result]).inc();
    }
    /// The bytes that fan-outs have reserved. The holder of a reservation
    /// adds them and takes them away again.
    pub fn aggregate_reserved(&self) -> prometheus::IntGauge {
        self.aggregate_reserved.clone()
    }
    /// Something the behavior layer could not do: `panic`, `lock` for a
    /// lock that a panic poisoned, `refused` for a table without a slot, or
    /// `account` for a login whose account could not be read.
    pub fn behavior_error(&self, cause: &'static str) {
        self.behavior_errors.with_label_values(&[cause]).inc();
    }
    /// One firing of a signal. The layer only records, so the mode is fixed.
    pub fn behavior_signal(&self, signal: &'static str) {
        let labels = [signal, "shadow"];
        self.behavior_signals.with_label_values(&labels).inc();
    }
    /// One client entered a stage of a score.
    pub fn behavior_stage(&self, score: &'static str) {
        let labels = [score, "detect", "shadow"];
        self.behavior_stages.with_label_values(&labels).inc();
    }
    /// Cells that left: `capacity` for a full list, `idle` for a client
    /// that was not seen, `pinned` for a pin that the full list gave up.
    pub fn behavior_evictions(&self, cause: &'static str, count: u64) {
        if count > 0 {
            let labels = ["ip", cause];
            self.behavior_evictions
                .with_label_values(&labels)
                .inc_by(count);
        }
    }
    pub fn behavior_cells(&self, cells: usize) {
        self.behavior_cells
            .with_label_values(&["ip"])
            .set(cells as i64);
    }
    pub fn behavior_seconds(&self, seconds: f64) {
        self.behavior_seconds.observe(seconds);
    }
    pub fn abandoned(&self) {
        self.abandoned.inc();
    }
    pub fn dropped(&self, decision: &'static str) {
        self.dropped.with_label_values(&[decision]).inc();
    }
    pub fn record(&self, event: &AuditRecord) {
        let mode = match event.mode {
            crate::ListenerMode::Combined => "waf+gateway",
            crate::ListenerMode::Gateway => "gateway",
            crate::ListenerMode::Waf => "waf",
        };
        let reason = event
            .reasons
            .first()
            .or(event.shadow_reasons.first())
            .map_or("NONE", String::as_str);
        self.decisions
            .with_label_values(&[
                event.route.as_deref().unwrap_or(""),
                mode,
                event.decision,
                reason,
            ])
            .inc();
        // The cause of a bypass stays in the audit record. As a label it
        // would be one more series per cause.
        if let Some(result) = event.cache.as_deref() {
            let result = result.split(':').next().unwrap_or(result);
            self.cache.with_label_values(&[result]).inc();
        }
        if event.engine_us > 0 {
            self.engine.observe(event.engine_us as f64 / 1e6);
        }
        self.total.observe(event.total_us as f64 / 1e6);
    }
    pub fn render(&self) -> prometheus::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        TextEncoder::new().encode(&self.registry.gather(), &mut bytes)?;
        Ok(bytes)
    }
}

#[async_trait::async_trait]
impl ServeHttp for Metrics {
    async fn response(&self, session: &mut ServerSession) -> http::Response<Vec<u8>> {
        session.set_keepalive(None);
        let req = session.req_header();
        let (status, kind, bytes) = match (req.method.as_str(), req.uri.path()) {
            ("GET", "/metrics") => {
                let kind = "text/plain; version=0.0.4";
                self.render()
                    .map_or((500, kind, vec![]), |body| (200, kind, body))
            }
            ("GET", "/events") => (200, "application/json", self.recent()),
            _ => (404, "text/plain", vec![]),
        };
        http::Response::builder()
            .status(status)
            .header("content-type", kind)
            .header("content-length", bytes.len())
            .body(bytes)
            .expect("static response headers")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The series that the admin role reads from this page. Its parser is
    /// tested against the file, so a change of what the renderer writes for
    /// them fails here first: write the new lines to the file and see that
    /// `crates/arkgate-admin/src/fleet.rs` still reads them.
    #[test]
    fn the_series_that_the_admin_role_reads_are_rendered_as_the_fixture_says() {
        const READ: [&str; 5] = [
            "arkgate_decisions_total",
            "arkgate_engine_seconds_bucket",
            "arkgate_reload_total",
            "arkgate_policy_info",
            "process_start_time_seconds",
        ];
        let metrics = Metrics::new().unwrap();
        let count = |labels: [&str; 4], by: u64| {
            metrics.decisions.with_label_values(&labels).inc_by(by);
        };
        count(["a", "waf", "allow", "NONE"], 4);
        count(["a", "gateway", "allow", "NONE"], 1);
        count(["a", "waf", "block", "R\"1"], 3);
        count(["", "waf+gateway", "allow", "NONE"], 1);
        for seconds in [0.00005, 0.0005, 0.0006, 0.02] {
            metrics.engine.observe(seconds);
        }
        metrics.reload("startup", "6-aaa");
        metrics.reload("failure", "6-aaa");
        metrics.reload("failure", "6-aaa");
        metrics.reload("success", "7-abc");
        let page = String::from_utf8(metrics.render().unwrap()).unwrap();
        let read = |line: &&str| READ.contains(&line.split(['{', ' ']).next().unwrap_or(""));
        let mut lines: Vec<String> = page.lines().filter(read).map(str::to_owned).collect();
        // The start of the process is the one number that differs.
        for line in &mut lines {
            if line.starts_with("process_start_time_seconds ") {
                let value: u64 = line.rsplit(' ').next().unwrap().parse().unwrap();
                assert!(value > 1_700_000_000);
                *line = "process_start_time_seconds 1700000000".into();
            }
        }
        let rendered = lines.join("\n") + "\n";
        if std::env::var_os("ARKGATE_WRITE_FIXTURES").is_some() {
            let file = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/metrics-read.txt"
            );
            std::fs::write(file, &rendered).unwrap();
        }
        assert_eq!(rendered, include_str!("../tests/fixtures/metrics-read.txt"));
    }
}
