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
    compression: crate::compress::Stats,
    aggregate_reserved: prometheus::IntGauge,
    behavior_errors: IntCounterVec,
    behavior_signals: IntCounterVec,
    behavior_hops: IntCounterVec,
    behavior_shared: IntCounterVec,
    behavior_shared_up: prometheus::IntGauge,
    behavior_stages: IntCounterVec,
    behavior_evictions: IntCounterVec,
    behavior_cells: IntGaugeVec,
    behavior_seconds: Histogram,
    flow_decisions: IntCounterVec,
    flow_journeys: prometheus::IntGauge,
    flow_evictions: prometheus::IntCounter,
    flow_forgotten: prometheus::IntCounter,
    flow_locked: IntCounterVec,
    flow_errors: IntCounterVec,
    flow_store: IntCounterVec,
    ws_messages: IntCounterVec,
    otlp_spans: IntCounterVec,
    traps: IntCounterVec,
    agents: IntCounterVec,
    given_answers: IntCounterVec,
    given_objects: IntCounterVec,
    given_asked: IntCounterVec,
    given_entries: prometheus::IntGauge,
    shape_seen: IntCounterVec,
    shape_signs: IntCounterVec,
    shape_evicted: prometheus::IntCounter,
    shape_sessions: prometheus::IntGauge,
    prompt_seen: IntCounterVec,
    prompt_answers: IntCounterVec,
    prompt_signs: IntCounterVec,
    prompt_bytes: IntCounterVec,
    prompt_evicted: prometheus::IntCounter,
    prompt_clients: prometheus::IntGauge,
    answers_held: IntCounterVec,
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

/// The gauges of the pools. They are read from the counters
/// of the endpoints when somebody asks for the metrics, so a request does
/// nothing for them. The only label besides a fixed list is the name of a
/// pool, which the operator wrote and of which a file has at most 64.
struct Upstreams {
    trust: Arc<crate::upstream::Trust>,
    in_flight: IntGaugeVec,
    endpoints: IntGaugeVec,
    /// Per endpoint, by its name in the audit record: 1 up, 0 down.
    endpoint_up: IntGaugeVec,
    /// 0 closed, 1 open, 2 half open. Only pools with a breaker.
    breaker: IntGaugeVec,
    /// The weight of each side of a split.
    split_weight: IntGaugeVec,
    /// Seconds since the last good answer for a pool with a `dns` line.
    discovery_age: IntGaugeVec,
    /// The endpoints of each pool with a `dns` line that have a series of
    /// `endpoint_up`, so that one that left takes its series along.
    shown: std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
}

/// The states of an endpoint. `unhealthy` belongs to health checks in a
/// later stage and stays zero here.
const ENDPOINT_STATES: [&str; 4] = ["usable", "unhealthy", "ejected", "half_open"];

impl prometheus::core::Collector for Upstreams {
    fn desc(&self) -> Vec<&prometheus::core::Desc> {
        let mut all = self.in_flight.desc();
        all.extend(self.endpoints.desc());
        all.extend(self.endpoint_up.desc());
        all.extend(self.breaker.desc());
        all.extend(self.split_weight.desc());
        all.extend(self.discovery_age.desc());
        all
    }

    fn collect(&self) -> Vec<prometheus::proto::MetricFamily> {
        let now = self.trust.now_ms();
        for pool in self.trust.pools().iter() {
            let busy: i64 = pool.busy().map(i64::from).sum();
            self.in_flight.with_label_values(&[pool.name()]).set(busy);
            let states = pool.endpoint_states(now);
            for state in ENDPOINT_STATES {
                let count = states.iter().filter(|(_, word)| *word == state).count();
                self.endpoints
                    .with_label_values(&[pool.name(), state])
                    .set(count as i64);
            }
            for (id, word) in &states {
                let up = i64::from(*word != "unhealthy");
                self.endpoint_up
                    .with_label_values(&[pool.name(), id.as_str()])
                    .set(up);
            }
            if let Some(age) = pool.discovery_age(now) {
                self.discovery_age
                    .with_label_values(&[pool.name()])
                    .set(i64::try_from(age).unwrap_or(i64::MAX));
                // The endpoints of such a pool come and go. A series for
                // each one that ever was would grow without a limit.
                let now_shown: Vec<String> = states
                    .iter()
                    .map(|(id, _)| id.as_str().to_owned())
                    .collect();
                let mut shown = self.shown.lock().unwrap_or_else(|e| e.into_inner());
                let before = shown.insert(pool.name().to_owned(), now_shown.clone());
                for gone in before.into_iter().flatten() {
                    if !now_shown.contains(&gone) {
                        let _ = self
                            .endpoint_up
                            .remove_label_values(&[pool.name(), gone.as_str()]);
                    }
                }
            }
            if let Some(shown) = pool.breaker_state(now) {
                self.breaker
                    .with_label_values(&[pool.name()])
                    .set(shown.gauge());
            }
        }
        for (name, sides) in self.trust.splits().weights() {
            for (target, weight) in sides {
                self.split_weight
                    .with_label_values(&[name, target])
                    .set(i64::from(weight));
            }
        }
        let mut all = self.in_flight.collect();
        all.extend(self.endpoints.collect());
        all.extend(self.endpoint_up.collect());
        all.extend(self.breaker.collect());
        all.extend(self.split_weight.collect());
        all.extend(self.discovery_age.collect());
        all
    }
}

impl Metrics {
    /// Adds a collector of another module of the proxy to the registry.
    pub fn register(
        &self,
        collector: Box<dyn prometheus::core::Collector>,
    ) -> prometheus::Result<()> {
        self.registry.register(collector)
    }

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
        let endpoint_up = IntGaugeVec::new(
            Opts::new(
                "arkgate_upstream_endpoint_up",
                "Whether an endpoint is up by its health checks, by its name in the audit record",
            ),
            &["upstream", "endpoint"],
        )?;
        let breaker = IntGaugeVec::new(
            Opts::new(
                "arkgate_upstream_breaker_open",
                "State of the circuit breaker of a pool: 0 closed, 1 open, 2 half open",
            ),
            &["upstream"],
        )?;
        let split_weight = IntGaugeVec::new(
            Opts::new("arkgate_split_weight", "Weight of each side of a split"),
            &["split", "target"],
        )?;
        let discovery_age = IntGaugeVec::new(
            Opts::new(
                "arkgate_upstream_discovery_age_seconds",
                "Seconds since the last good answer of the resolver for a pool with a dns line, or since the start when none came",
            ),
            &["upstream"],
        )?;
        if let Some(stats) = trust.stats() {
            stats.register(&self.registry)?;
        }
        self.registry.register(Box::new(Upstreams {
            trust,
            in_flight,
            endpoints,
            endpoint_up,
            breaker,
            split_weight,
            discovery_age,
            shown: Default::default(),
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
            &["signal", "mode", "kind"],
        )?;
        // Two kinds of client and two values: four series.
        let behavior_hops = IntCounterVec::new(
            Opts::new(
                "arkgate_behavior_hops_total",
                "Requests on a route of the order of the routes, in order or not",
            ),
            &["kind", "order"],
        )?;
        registry.register(Box::new(behavior_hops.clone()))?;
        // A fixed set of events.
        let behavior_shared = IntCounterVec::new(
            Opts::new(
                "arkgate_behavior_shared_total",
                "Records of requests that the replicas tell each other, by what happened to them",
            ),
            &["event"],
        )?;
        registry.register(Box::new(behavior_shared.clone()))?;
        let behavior_shared_up = prometheus::IntGauge::new(
            "arkgate_behavior_shared_up",
            "Whether the store answered the last exchange of records between replicas",
        )?;
        registry.register(Box::new(behavior_shared_up.clone()))?;
        let behavior_stages = IntCounterVec::new(
            Opts::new(
                "arkgate_behavior_stages_total",
                "Clients that entered a stage",
            ),
            &["score", "action", "mode", "kind"],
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
        // Sequence flows. The label `flow` is an id of the policy,
        // of which a policy has at most 16. Every other label is of a fixed
        // list of the code.
        let flow_decisions = IntCounterVec::new(
            Opts::new(
                "arkgate_flow_decisions_total",
                "Requests on a step of a sequence flow by verdict",
            ),
            &["flow", "verdict", "mode"],
        )?;
        let flow_journeys = prometheus::IntGauge::new(
            "arkgate_flow_journeys",
            "Journeys in the table of sequence flows",
        )?;
        let flow_evictions = prometheus::IntCounter::new(
            "arkgate_flow_evictions_total",
            "Journeys that left the full table of sequence flows",
        )?;
        let flow_forgotten = prometheus::IntCounter::new(
            "arkgate_flow_forgotten_total",
            "Requests whose journey may have done what the table of sequence flows no longer knows",
        )?;
        let flow_locked = IntCounterVec::new(
            Opts::new(
                "arkgate_flow_locked_total",
                "Journeys of a sequence flow that were locked by their strikes",
            ),
            &["flow"],
        )?;
        let flow_errors = IntCounterVec::new(
            Opts::new(
                "arkgate_flow_errors_total",
                "Steps of a sequence flow that could not be checked or completed in full",
            ),
            &["cause"],
        )?;
        registry.register(Box::new(flow_decisions.clone()))?;
        registry.register(Box::new(flow_journeys.clone()))?;
        registry.register(Box::new(flow_evictions.clone()))?;
        registry.register(Box::new(flow_forgotten.clone()))?;
        registry.register(Box::new(flow_locked.clone()))?;
        registry.register(Box::new(flow_errors.clone()))?;
        let flow_store = IntCounterVec::new(
            Opts::new(
                "arkgate_flow_store_total",
                "What a flow with the scope global did with the shared store",
            ),
            &["event"],
        )?;
        registry.register(Box::new(flow_store.clone()))?;
        let ws_messages = IntCounterVec::new(
            Opts::new(
                "arkgate_ws_messages_total",
                "WebSocket messages of routes with message inspection",
            ),
            &["result"],
        )?;
        registry.register(Box::new(ws_messages.clone()))?;
        let otlp_spans = IntCounterVec::new(
            Opts::new(
                "arkgate_otlp_spans_total",
                "Spans of the OTLP exporter by result",
            ),
            &["result"],
        )?;
        registry.register(Box::new(otlp_spans.clone()))?;
        let traps = IntCounterVec::new(
            Opts::new(
                "arkgate_traps_total",
                "Requests that touched a trap of the policy, by kind of trap and mode",
            ),
            &["trap", "mode"],
        )?;
        registry.register(Box::new(traps.clone()))?;
        let agents = IntCounterVec::new(
            Opts::new(
                "arkgate_agents_total",
                "Requests that said they were from an agent, by what the proxy made of it and by the agent of the policy",
            ),
            &["verdict", "agent"],
        )?;
        registry.register(Box::new(agents.clone()))?;
        // Given objects. Every label is of a fixed list of the
        // code.
        let given_answers = IntCounterVec::new(
            Opts::new(
                "arkgate_given_answers_total",
                "Answers of a route that gives objects, by what the proxy did with them",
            ),
            &["result"],
        )?;
        let given_objects = IntCounterVec::new(
            Opts::new(
                "arkgate_given_objects_total",
                "Objects that an answer gave to a client, by what that was to the table",
            ),
            &["event"],
        )?;
        let given_asked = IntCounterVec::new(
            Opts::new(
                "arkgate_given_asked_total",
                "Requests for an object of a kind, by what the object is to the client",
            ),
            &["verdict"],
        )?;
        let given_entries = prometheus::IntGauge::new(
            "arkgate_given_entries",
            "Slots of the table of given objects in use",
        )?;
        for metric in [&given_answers, &given_objects, &given_asked] {
            registry.register(Box::new(metric.clone()))?
        }
        registry.register(Box::new(given_entries.clone()))?;
        // Shapes. Every label is of a fixed list of the code,
        // and no shape is a label.
        let shape_seen = IntCounterVec::new(
            Opts::new(
                "arkgate_shape_requests_total",
                "Requests under a policy with the shapes node, by where their shape came from",
            ),
            &["from"],
        )?;
        let shape_signs = IntCounterVec::new(
            Opts::new(
                "arkgate_shape_signs_total",
                "What the shape of a request said of it",
            ),
            &["sign"],
        )?;
        let shape_evicted = prometheus::IntCounter::new(
            "arkgate_shape_sessions_evicted_total",
            "Sessions that a newer one pushed out of the table of shapes",
        )?;
        let shape_sessions = prometheus::IntGauge::new(
            "arkgate_shape_sessions",
            "Sessions whose shape is followed",
        )?;
        for metric in [&shape_seen, &shape_signs] {
            registry.register(Box::new(metric.clone()))?
        }
        registry.register(Box::new(shape_evicted.clone()))?;
        registry.register(Box::new(shape_sessions.clone()))?;
        // Prompts. Every label is of a fixed list of the code,
        // and nothing of a prompt or of an answer is a label.
        let prompt_seen = IntCounterVec::new(
            Opts::new(
                "arkgate_prompt_requests_total",
                "Requests on a route that takes a prompt, by whether one was read",
            ),
            &["result"],
        )?;
        let prompt_answers = IntCounterVec::new(
            Opts::new(
                "arkgate_prompt_answers_total",
                "Answers on a route that takes a prompt, by what became of them",
            ),
            &["result"],
        )?;
        let prompt_signs = IntCounterVec::new(
            Opts::new(
                "arkgate_prompt_signs_total",
                "What was found in a prompt or in its answer",
            ),
            &["sign"],
        )?;
        let prompt_bytes = IntCounterVec::new(
            Opts::new(
                "arkgate_prompt_bytes_total",
                "Bytes of the prompts that went on to the application and of the answers that came back",
            ),
            &["side"],
        )?;
        let prompt_evicted = prometheus::IntCounter::new(
            "arkgate_prompt_clients_evicted_total",
            "Clients that a newer one pushed out of the table of prompts",
        )?;
        let prompt_clients = prometheus::IntGauge::new(
            "arkgate_prompt_clients",
            "Clients whose prompts are followed",
        )?;
        for metric in [&prompt_seen, &prompt_answers, &prompt_signs, &prompt_bytes] {
            registry.register(Box::new(metric.clone()))?
        }
        registry.register(Box::new(prompt_evicted.clone()))?;
        registry.register(Box::new(prompt_clients.clone()))?;
        let answers_held = IntCounterVec::new(
            Opts::new(
                "arkgate_answers_held_total",
                "Refusals that the answers block holds before they are sent, by result",
            ),
            &["result"],
        )?;
        registry.register(Box::new(answers_held.clone()))?;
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
        let compression = crate::compress::Stats::new(&registry)?;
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
            compression,
            aggregate_reserved,
            behavior_errors,
            behavior_signals,
            behavior_hops,
            behavior_shared,
            behavior_shared_up,
            behavior_stages,
            behavior_evictions,
            behavior_cells,
            behavior_seconds,
            flow_decisions,
            flow_journeys,
            flow_evictions,
            flow_forgotten,
            flow_locked,
            flow_errors,
            flow_store,
            ws_messages,
            otlp_spans,
            traps,
            agents,
            given_answers,
            given_objects,
            given_asked,
            given_entries,
            shape_seen,
            shape_signs,
            shape_evicted,
            shape_sessions,
            prompt_seen,
            prompt_answers,
            prompt_signs,
            prompt_bytes,
            prompt_evicted,
            prompt_clients,
            answers_held,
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
    /// The counters of the compression of routes.
    pub fn compression(&self) -> crate::compress::Stats {
        self.compression.clone()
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
    /// An answer of a route that gives objects: `read`, `cut`,
    /// `invalid`, or why it was not read: `status`, `type`, `encoding`,
    /// `none`.
    pub fn given_answer(&self, result: &'static str) {
        self.given_answers.with_label_values(&[result]).inc();
    }
    /// Objects of one answer: `new`, `again` or `everybody`. And those
    /// that the table let go of while they still said something:
    /// `evicted`.
    pub fn given_objects(&self, event: &'static str, count: u64) {
        if count > 0 {
            self.given_objects.with_label_values(&[event]).inc_by(count);
        }
    }
    /// A request for an object of a kind: `own`, `foreign`, `ungiven` or
    /// `unknown`.
    pub fn given_asked(&self, verdict: &'static str) {
        self.given_asked.with_label_values(&[verdict]).inc();
    }
    /// A request under a policy with the `shapes` node, by
    /// where its shape came from: `connection`, `header` or `none`.
    pub fn shape_seen(&self, from: &'static str) {
        self.shape_seen.with_label_values(&[from]).inc();
    }
    /// What a shape said of a request: `listed`, `http1`, `rare`,
    /// `rare-h2`, `moved` or `carried`.
    pub fn shape_sign(&self, sign: &'static str) {
        self.shape_signs.with_label_values(&[sign]).inc();
    }
    pub fn shape_evicted(&self, count: u64) {
        self.shape_evicted.inc_by(count);
    }
    pub fn shape_sessions(&self, used: u64) {
        self.shape_sessions.set(used.min(i64::MAX as u64) as i64);
    }
    /// A request on a route that takes a prompt: `read` when
    /// its body had text at a place of the route, and `none` when it had
    /// not or was not read.
    pub fn prompt_seen(&self, result: &'static str) {
        self.prompt_seen.with_label_values(&[result]).inc();
    }
    /// An answer on such a route: `counted`, `searched`, `encoded` or
    /// `leaked`.
    pub fn prompt_answer(&self, result: &'static str) {
        self.prompt_answers.with_label_values(&[result]).inc();
    }
    /// What was found: `hidden`, `turn`, `varied`, `over` or `leaked`.
    pub fn prompt_sign(&self, sign: &'static str) {
        self.prompt_signs.with_label_values(&[sign]).inc();
    }
    /// Bytes of one `side`: `asked` or `answered`.
    pub fn prompt_bytes(&self, side: &'static str, bytes: u64) {
        self.prompt_bytes.with_label_values(&[side]).inc_by(bytes);
    }
    pub fn prompt_evicted(&self, count: u64) {
        self.prompt_evicted.inc_by(count);
    }
    pub fn prompt_clients(&self, used: u64) {
        self.prompt_clients.set(used.min(i64::MAX as u64) as i64);
    }
    pub fn given_entries(&self, used: u64) {
        self.given_entries.set(used.min(i64::MAX as u64) as i64);
    }
    /// One firing of a signal for a client of `kind`: `ip`, `network` or
    /// `subject`. The layer only records, so the mode is fixed.
    pub fn behavior_signal(&self, signal: &'static str, kind: &'static str) {
        let labels = [signal, "shadow", kind];
        self.behavior_signals.with_label_values(&labels).inc();
    }
    /// One request of a client of `kind` on a route of the order of the
    /// routes. A rising share of `unusual` over all clients says
    /// that the application has changed and the order is out of date.
    pub fn behavior_hop(&self, kind: &'static str, usual: bool) {
        let order = if usual { "usual" } else { "unusual" };
        self.behavior_hops.with_label_values(&[kind, order]).inc();
    }
    /// What happened to records that the replicas tell each other: `sent`, `read` for a record of another replica that was
    /// counted, `dropped` for one that a full list of waiting records lost,
    /// `lost` for one of a write that failed, `refused` for a record of a
    /// batch that is not signed, not whole, of another time or told twice,
    /// `stale` for one that waited too long in the store, and `policy` for
    /// one of a replica with another policy.
    pub fn behavior_shared(&self, event: &'static str, records: u64) {
        self.behavior_shared
            .with_label_values(&[event])
            .inc_by(records);
    }
    /// Whether the store answered the last exchange. The
    /// series is zero in a process that exchanges nothing.
    pub fn behavior_shared_up(&self, online: bool) {
        self.behavior_shared_up.set(i64::from(online));
    }
    /// One client of `kind` entered a stage of a score.
    pub fn behavior_stage(&self, score: &'static str, kind: &'static str) {
        let labels = [score, "detect", "shadow", kind];
        self.behavior_stages.with_label_values(&labels).inc();
    }
    /// Cells that left: `capacity` for a full list, `idle` for a client
    /// that was not seen, `pinned` for a pin that the full list gave up.
    /// The one table holds the cells of every kind of client, and a cell
    /// that leaves does not say which kind it was, so the kind is `all`.
    pub fn behavior_evictions(&self, cause: &'static str, count: u64) {
        if count > 0 {
            let labels = ["all", cause];
            self.behavior_evictions
                .with_label_values(&labels)
                .inc_by(count);
        }
    }
    pub fn behavior_cells(&self, cells: usize) {
        self.behavior_cells
            .with_label_values(&["all"])
            .set(cells as i64);
    }
    pub fn behavior_seconds(&self, seconds: f64) {
        self.behavior_seconds.observe(seconds);
    }
    /// One request on a step of a flow: `start`, `pass` or `reject`, in
    /// the mode `shadow` or `enforce`.
    pub fn flow_decision(&self, flow: &str, verdict: &'static str, mode: &'static str) {
        let labels = [flow, verdict, mode];
        self.flow_decisions.with_label_values(&labels).inc();
    }
    /// The journeys that the table holds. The reload thread counts them.
    pub fn flow_journeys(&self, journeys: usize) {
        self.flow_journeys.set(journeys as i64);
    }
    /// A journey that left the table because it was full.
    pub fn flow_evicted(&self) {
        self.flow_evictions.inc();
    }
    /// A request whose journey is not in the table and started no later
    /// than a journey that left it with a `once` or `end` that only the
    /// table knew. It has no journey: its client starts again.
    pub fn flow_forgotten(&self) {
        self.flow_forgotten.inc();
    }
    /// A journey of `flow` took its last strike and is locked.
    pub fn flow_locked(&self, flow: &str) {
        self.flow_locked.with_label_values(&[flow]).inc();
    }
    /// Something a flow could not do: `mac` for the HMAC of a ticket,
    /// `random` for a new journey id, `lock` for a lock that a panic
    /// poisoned, `table` for a step that completed while there was no
    /// table, `subject` for a journey that could not be bound, `header`
    /// for a ticket that the answer did not take, or `place` for a step
    /// that the policy does not have.
    pub fn flow_error(&self, cause: &'static str) {
        self.flow_errors.with_label_values(&[cause]).inc();
    }
    /// What a flow with `scope "global"` did with the store:
    /// `fact_sent`, `fact_read`, `fact_refused` for a fact that is none of
    /// this policy or whose MAC does not hold, `fact_dropped` for one that
    /// a full outbox lost, `asked` for a counted step that the store
    /// answered, `fallback` for one that the replica decided alone,
    /// `refused` for one that was answered with 503, `late` for an ask that
    /// nobody waited for any more, and `error` for an ask that failed.
    pub fn flow_store(&self, event: &'static str) {
        self.flow_store.with_label_values(&[event]).inc();
    }
    /// A WebSocket message of a route with `ws-message`: `inspected`,
    /// `shadow_matched`, `blocked`, `malformed`, `over_limit`, `rate_limited`
    /// `close_after_error`, `client_budget` (refused because the client
    /// address holds its whole share) or `uninspected_pass` (the inspection of
    /// a connection ended and the rest goes on unseen).
    pub fn ws_message(&self, result: &'static str) {
        self.ws_messages.with_label_values(&[result]).inc();
    }
    /// A span of the OTLP exporter: `exported`, `dropped` (the queue was
    /// full, or the exporter is pausing after a failure) or `failed`.
    pub fn otlp_spans(&self, result: &'static str) {
        self.otlp_spans.with_label_values(&[result]).inc();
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
        // The traps of the policy. The label is
        // one of a fixed list, whatever the reason says behind its start.
        for (reasons, mode) in [
            (&event.reasons, "enforce"),
            (&event.shadow_reasons, "shadow"),
        ] {
            for reason in reasons {
                let trap = match reason.as_str() {
                    "TRAP_PATH" => "path",
                    "TRAP_PARAMETER" => "parameter",
                    "TRAP_HEADER" => "header",
                    "TRAP_COOKIE" => "cookie",
                    "TRAP_CREDENTIAL" => "credential",
                    "TRAP_DECOY" => "decoy",
                    "TRAP_LURE" => "lure",
                    "TRAP_LURE_SHARED" => "lure-shared",
                    _ => continue,
                };
                self.traps.with_label_values(&[trap, mode]).inc();
            }
        }
        // What a request said it was. The name is one of the
        // policy, at most 64 of them, and never a text of the request.
        if let Some(agent) = &event.agent {
            let name = agent.name.as_deref().unwrap_or("");
            self.agents.with_label_values(&[agent.verdict, name]).inc();
        }
        if let Some(held) = event.held_ms {
            let result = if held > 0 { "held" } else { "at-once" };
            self.answers_held.with_label_values(&[result]).inc();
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
