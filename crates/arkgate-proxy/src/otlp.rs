//! Export of one span for each request, as OTLP over HTTP in the JSON
//! encoding (experimental). It is on only with an `otlp` node in
//! the process file.
//!
//! The request never waits for it. [`Exporter::record`] builds a small value
//! from the audit record and puts it into a bounded queue with `try_send`. A
//! queue that is full drops the span and counts it. One thread takes spans
//! from the queue, makes batches of a bounded size and time, and sends each
//! batch with the HTTP/1.1 client over OpenSSL that the process already uses
//! to fetch snapshots, see `arkgate_state::remote`. A batch that cannot be
//! sent is dropped and counted too, and the sending then pauses for a time that
//! grows to a minute, so that a collector that is down costs nothing.
//!
//! What a span says is what the audit record has and is not secret: the
//! method (a known one, else `_OTHER`), the id of the route, the status, the
//! decision, the reason codes, the name of the upstream and the duration. No
//! path, query, header value, body or address leaves, except the client
//! address when the `addresses` setting says so.

use crate::{AuditRecord, metrics::Metrics};
use arkgate_state::deadline::Deadline;
use http::Uri;
use openssl::{
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::{X509, store::X509StoreBuilder},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{IpAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DEFAULT_QUEUE: u32 = 1024;
const DEFAULT_BATCH: u32 = 64;
const DEFAULT_INTERVAL: u32 = 5;
const DEFAULT_TIMEOUT: u32 = 5;
const DEFAULT_PATH: &str = "/v1/traces";
const DEFAULT_SERVICE: &str = "arkgate";
/// The answer of the collector is read up to this many bytes.
const MAX_ANSWER: usize = 16 << 10;
/// Longest wait for one address to accept the connection.
const CONNECT: Duration = Duration::from_secs(3);
/// Reason codes in a span, and the length of each.
const MAX_REASONS: usize = 4;
const MAX_REASON_BYTES: usize = 64;
/// The pause after a failed batch grows to this.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// The `otlp` node of the process file.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// `https://host[:port][/path]`. `http://` is accepted only for a
    /// loopback host. Without a path, `/v1/traces`.
    pub endpoint: String,
    /// PEM file with the authorities that are trusted in place of the system
    /// roots, relative to the process file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// The `service.name` of the spans: letters, digits, `.`, `_` and `-`,
    /// at most 64. Default `arkgate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Spans that wait for the thread, 16 to 65536. Default 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<u32>,
    /// Spans in one request to the collector, 1 to 512. Default 64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<u32>,
    /// Seconds after which a batch goes even if it is not full, 1 to 60.
    /// Default 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u32>,
    /// Seconds for one request to the collector, 1 to 30. Default 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
    /// Put the address of the client into a span as `network.peer.address`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub addresses: bool,
}

/// Where the collector is, as the settings say.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

fn invalid(text: &str) -> Box<dyn std::error::Error + Send + Sync> {
    text.to_owned().into()
}

/// A host that is this machine: `localhost`, or a loopback address.
fn loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn service_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl Settings {
    fn target(&self) -> Result<Target, Box<dyn std::error::Error + Send + Sync>> {
        let bad = "otlp endpoint must look like https://host:4318/v1/traces";
        let text = self.endpoint.as_str();
        if text.len() > 512 || text.contains(['@', '#', '?']) || text.chars().any(char::is_control)
        {
            return Err(invalid(bad));
        }
        let uri: Uri = text.parse().map_err(|_| invalid(bad))?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(invalid(bad)),
        };
        let host = uri
            .host()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| invalid(bad))?
            .trim_matches(['[', ']'])
            .to_owned();
        if !tls && !loopback_host(&host) {
            return Err(invalid(
                "otlp endpoint must be https unless the host is loopback",
            ));
        }
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        if port == 0 {
            return Err(invalid(bad));
        }
        let path = match uri.path() {
            "" | "/" => DEFAULT_PATH.to_owned(),
            path => path.to_owned(),
        };
        Ok(Target {
            tls,
            host,
            port,
            path,
        })
    }

    /// Whether the settings can be used. It is called once, when the file is
    /// read, and the process does not start with settings that fail it.
    pub fn check(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let target = self.target()?;
        if self.ca.as_ref().is_some_and(|ca| ca.as_os_str().is_empty()) {
            return Err(invalid("the ca of otlp needs a file"));
        }
        if self.ca.is_some() && !target.tls {
            return Err(invalid("a ca for otlp needs an https endpoint"));
        }
        if self
            .service
            .as_deref()
            .is_some_and(|name| !service_name(name))
        {
            return Err(invalid(
                "the otlp service is at most 64 of letters, digits, . _ -",
            ));
        }
        for (value, low, high, name) in [
            (self.queue, 16, 65536, "queue"),
            (self.batch, 1, 512, "batch"),
            (self.interval, 1, 60, "interval"),
            (self.timeout, 1, 30, "timeout"),
        ] {
            if value.is_some_and(|v| !(low..=high).contains(&v)) {
                return Err(invalid(&format!("otlp {name} is {low} to {high}")));
            }
        }
        Ok(())
    }

    fn queue(&self) -> usize {
        self.queue.unwrap_or(DEFAULT_QUEUE) as usize
    }

    fn batch(&self) -> usize {
        self.batch.unwrap_or(DEFAULT_BATCH) as usize
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.interval.unwrap_or(DEFAULT_INTERVAL)))
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.timeout.unwrap_or(DEFAULT_TIMEOUT)))
    }
}

/// What a span keeps of a request. Every text in it is short and from a fixed
/// list, from the policy, or checked here.
#[derive(Debug, PartialEq)]
pub struct Span {
    trace_id: String,
    method: &'static str,
    route: Option<String>,
    status: u16,
    decision: &'static str,
    reasons: Vec<String>,
    upstream: Option<String>,
    address: Option<IpAddr>,
    start_ns: u64,
    end_ns: u64,
}

/// The methods that a span names. Any other is a token that a client chose.
fn method(name: &str) -> &'static str {
    match name {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "_OTHER",
    }
}

/// 32 lower case hexadecimal digits that are not all zero.
fn trace_id_ok(id: &str) -> bool {
    id.len() == 32
        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && id.bytes().any(|b| b != b'0')
}

/// A reason code: capitals, digits and underscores, so a rule that the
/// operator named cannot put anything else into a span.
fn reason_ok(reason: &str) -> bool {
    (1..=MAX_REASON_BYTES).contains(&reason.len())
        && reason
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

impl Span {
    /// The span of a finished request. `addresses` says whether the client
    /// address is kept.
    pub fn of(record: &AuditRecord, addresses: bool) -> Option<Self> {
        let trace_id = match (&record.trace_context, &record.trace) {
            // The trace of the caller, when it sent one in the standard form.
            (Some(context), _) if trace_id_ok(context) => context.clone(),
            // The trace ID of the proxy is 16 digits: it fills the low half.
            (_, Some(own)) if own.len() == 16 && own.bytes().all(|b| b.is_ascii_hexdigit()) => {
                format!("{:0>32}", own.to_ascii_lowercase())
            }
            _ => return None,
        };
        if !trace_id_ok(&trace_id) {
            return None;
        }
        let end_ns = unix_ns();
        let start_ns = end_ns.saturating_sub(record.total_us.saturating_mul(1000));
        Some(Self {
            trace_id,
            method: method(&record.method),
            route: record
                .route
                .clone()
                .filter(|id| id.len() <= 128 && !id.chars().any(char::is_control)),
            status: record.status,
            decision: record.decision,
            reasons: record
                .reasons
                .iter()
                .filter(|reason| reason_ok(reason))
                .take(MAX_REASONS)
                .cloned()
                .collect(),
            upstream: record
                .upstream
                .as_ref()
                .map(|name| name.as_str().to_owned()),
            address: addresses.then_some(record.client),
            start_ns,
            end_ns,
        })
    }

    fn json(&self, span_id: &str) -> Value {
        let mut attributes = vec![
            string("http.request.method", self.method),
            int("http.response.status_code", i64::from(self.status)),
            string("arkgate.decision", self.decision),
        ];
        if let Some(route) = &self.route {
            attributes.push(string("arkgate.route", route));
        }
        if !self.reasons.is_empty() {
            attributes.push(string("arkgate.reason", &self.reasons.join(",")));
        }
        if let Some(upstream) = &self.upstream {
            attributes.push(string("arkgate.upstream", upstream));
        }
        if let Some(address) = &self.address {
            attributes.push(string("network.peer.address", &address.to_string()));
        }
        let name = match &self.route {
            Some(route) => format!("{} {route}", self.method),
            None => self.method.to_owned(),
        };
        json!({
            "traceId": self.trace_id,
            "spanId": span_id,
            "name": name,
            // SPAN_KIND_SERVER
            "kind": 2,
            "startTimeUnixNano": self.start_ns.to_string(),
            "endTimeUnixNano": self.end_ns.to_string(),
            "attributes": attributes,
            // STATUS_CODE_ERROR for a server error, else unset.
            "status": { "code": if self.status >= 500 { 2 } else { 0 } },
        })
    }
}

fn string(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn int(key: &str, value: i64) -> Value {
    json!({ "key": key, "value": { "intValue": value.to_string() } })
}

/// The JSON body of one batch.
fn body(service: &str, spans: &[Span]) -> Vec<u8> {
    let mut ids = Vec::with_capacity(spans.len());
    for _ in spans {
        ids.push(span_id());
    }
    let list: Vec<Value> = spans
        .iter()
        .zip(&ids)
        .map(|(span, id)| span.json(id))
        .collect();
    let document = json!({
        "resourceSpans": [{
            "resource": { "attributes": [string("service.name", service)] },
            "scopeSpans": [{
                "scope": { "name": "arkgate" },
                "spans": list,
            }],
        }],
    });
    serde_json::to_vec(&document).unwrap_or_default()
}

/// 16 lower case hexadecimal digits from the random source, not all zero.
fn span_id() -> String {
    let mut bytes = [0u8; 8];
    for _ in 0..4 {
        if openssl::rand::rand_bytes(&mut bytes).is_err() {
            break;
        }
        if bytes != [0; 8] {
            break;
        }
    }
    if bytes == [0; 8] {
        // The source failed: a value that is valid and means nothing.
        bytes[7] = 1;
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The handle that requests use. Cloning it is cheap.
#[derive(Clone)]
pub struct Exporter {
    queue: SyncSender<Span>,
    addresses: bool,
    metrics: Metrics,
    dropped: Arc<AtomicU64>,
}

impl Exporter {
    /// Starts the thread. The settings are checked first, and the CA file is
    /// read here, so that a file that cannot be used stops the start.
    pub fn start(
        settings: &Settings,
        metrics: Metrics,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        settings.check()?;
        let target = settings.target()?;
        let ca = settings.ca.as_deref().map(read_ca).transpose()?;
        let (queue, spans) = mpsc::sync_channel(settings.queue());
        let sender = Sender {
            target,
            ca,
            service: settings
                .service
                .clone()
                .unwrap_or_else(|| DEFAULT_SERVICE.to_owned()),
            batch: settings.batch(),
            interval: settings.interval(),
            timeout: settings.timeout(),
            metrics: metrics.clone(),
        };
        std::thread::Builder::new()
            .name("otlp".into())
            .spawn(move || sender.run(spans))?;
        Ok(Self {
            queue,
            addresses: settings.addresses,
            metrics,
            dropped: Arc::default(),
        })
    }

    /// Puts the span of a finished request into the queue, without waiting.
    pub fn record(&self, record: &AuditRecord) {
        let Some(span) = Span::of(record, self.addresses) else {
            return;
        };
        match self.queue.try_send(span) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                self.metrics.otlp_spans("dropped");
            }
        }
    }

    /// Spans that were dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// At most 64 KiB of PEM certificates.
fn read_ca(path: &Path) -> Result<Vec<X509>, Box<dyn std::error::Error + Send + Sync>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() || meta.len() > 65536 {
        return Err(invalid(
            "the ca of otlp is not a regular file of at most 65536 bytes",
        ));
    }
    let certs = X509::stack_from_pem(&std::fs::read(path)?)
        .map_err(|_| invalid("the ca of otlp is not PEM"))?;
    if certs.is_empty() || certs.len() > 32 {
        return Err(invalid("the ca of otlp has 1 to 32 certificates"));
    }
    Ok(certs)
}

struct Sender {
    target: Target,
    ca: Option<Vec<X509>>,
    service: String,
    batch: usize,
    interval: Duration,
    timeout: Duration,
    metrics: Metrics,
}

impl Sender {
    fn run(self, spans: mpsc::Receiver<Span>) {
        let mut pause = Duration::ZERO;
        let mut quiet_until: Option<Instant> = None;
        loop {
            let mut batch = Vec::with_capacity(self.batch);
            // The first span starts the clock of the batch.
            match spans.recv() {
                Ok(span) => batch.push(span),
                Err(_) => return,
            }
            let until = Instant::now() + self.interval;
            while batch.len() < self.batch {
                let left = until.saturating_duration_since(Instant::now());
                match spans.recv_timeout(left) {
                    Ok(span) => batch.push(span),
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            let count = batch.len();
            if quiet_until.is_some_and(|until| Instant::now() < until) {
                self.count("dropped", count);
                continue;
            }
            match self.post(&body(&self.service, &batch)) {
                Ok(()) => {
                    self.count("exported", count);
                    pause = Duration::ZERO;
                    quiet_until = None;
                }
                Err(_) => {
                    self.count("failed", count);
                    pause = (pause * 2).clamp(Duration::from_secs(1), LONGEST_PAUSE);
                    quiet_until = Some(Instant::now() + pause);
                }
            }
        }
    }

    fn count(&self, result: &'static str, count: usize) {
        for _ in 0..count {
            self.metrics.otlp_spans(result);
        }
    }

    /// One request and its answer within the timeout. The clock starts before
    /// the connection is made.
    fn post(&self, body: &[u8]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let target = &self.target;
        let deadline = Deadline::new(self.timeout).silence(self.timeout);
        let addresses: Vec<_> = (target.host.as_str(), target.port)
            .to_socket_addrs()?
            // Plain HTTP is for this machine only, whatever the name resolves to.
            .filter(|a| target.tls || a.ip().to_canonical().is_loopback())
            .collect();
        if addresses.is_empty() {
            return Err(invalid("the collector has no usable address"));
        }
        let stream = deadline.connect_any(&addresses, CONNECT)?;
        let host = if target.host.contains(':') {
            format!("[{}]:{}", target.host, target.port)
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: arkgate-otlp\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            target.path,
            body.len()
        )
        .into_bytes();
        head.extend_from_slice(body);
        let status = if target.tls {
            let mut connector = SslConnector::builder(SslMethod::tls())?;
            connector.set_min_proto_version(Some(SslVersion::TLS1_2))?;
            if let Some(certs) = &self.ca {
                // Only the given authorities count, not those of the system.
                let mut store = X509StoreBuilder::new()?;
                for cert in certs {
                    store.add_cert(cert.clone())?;
                }
                connector.set_cert_store(store.build());
            }
            let mut tls = connector
                .build()
                .connect(&target.host, stream)
                .map_err(|error| {
                    invalid(&format!("no trusted connection to the collector: {error}"))
                })?;
            tls.write_all(&head)?;
            status(&mut tls)?
        } else {
            let mut stream = stream;
            stream.write_all(&head)?;
            status(&mut stream)?
        };
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(invalid("the collector refused the spans"))
        }
    }
}

/// The status of the answer. The rest of the answer is not read.
fn status(stream: &mut impl Read) -> Result<u16, Box<dyn std::error::Error + Send + Sync>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = bytes.windows(2).position(|w| w == b"\r\n") {
            let line = std::str::from_utf8(&bytes[..end])?;
            let code = line.split(' ').nth(1).ok_or_else(|| invalid("no status"))?;
            return Ok(code.parse()?);
        }
        if bytes.len() > MAX_ANSWER {
            return Err(invalid("the answer of the collector has no status line"));
        }
        match stream.read(&mut chunk)? {
            0 => return Err(invalid("the answer of the collector is incomplete")),
            count => bytes.extend_from_slice(&chunk[..count]),
        }
    }
}
