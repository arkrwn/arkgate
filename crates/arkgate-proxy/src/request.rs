//! One inspection owns one immutable policy generation until logging.
use crate::{Adapter, AuditRecord, ListenerMode, identity, snapshot::Snapshot, strict};
use arkgate_engine::{
    Action, BodyView, ClientIdentity, Decision, EngineError, ReasonCode, RequestView,
    ir::FailPolicy,
};
use pingora::proxy::Session;
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, SemaphorePermit};

/// Evaluates a request. On a route with an `account` node the account is
/// hashed out of the body that the engine parsed for its own rules, in the
/// same place and within the same time limit, so no body is parsed twice.
/// The name goes no further than the hash.
fn evaluate(
    snapshot: &Snapshot,
    reader: Option<&(Arc<crate::behavior::Tracker>, usize)>,
    view: &RequestView<'_>,
    now: u64,
) -> (
    Result<Decision, EngineError>,
    Option<arkgate_behavior::Hashed>,
) {
    let engine = &snapshot.engine;
    let node = reader.and_then(|(tracker, route)| {
        let node = engine.policy().routes.get(*route)?.behavior.as_ref()?;
        Some((tracker, node.account.as_ref()?))
    });
    let Some((tracker, node)) = node else {
        return (engine.evaluate(view, now), None);
    };
    let mut account = None;
    let result = engine.evaluate_reading(view, now, &mut |body| {
        account = tracker.account(node, body);
    });
    (result, account)
}

// Pingora 0.9.1 retains up to 64 KiB for replay. Never forward a partial copy.
static BUFFERS: Semaphore = Semaphore::const_new(512);

pub struct Inspection {
    pub snapshot: Arc<Snapshot>,
    pub keys: Arc<crate::auth::Keys>,
    pub governor: Option<Arc<crate::limits::Governor>>,
    /// The behavior layer, and what this request gave it.
    pub behavior: Option<Arc<crate::behavior::Tracker>>,
    pub seen: OnceLock<crate::behavior::Seen>,
    pub account: OnceLock<arkgate_behavior::Hashed>,
    pub retry_after: OnceLock<u64>,
    mode: ListenerMode,
    verified: bool,
    permit: OnceLock<SemaphorePermit<'static>>,
}

/// How much of a request body is read before the engine runs.
struct Buffering {
    max_bytes: u64,
    max_inspect_ms: u32,
}

/// Bodies from this size on are inspected on a worker thread.
const LARGE_BODY: usize = 2048;

/// How long a request without an inspection time limit waits for a worker.
const WORKER_BUDGET: Duration = Duration::from_secs(10);

/// A copy of a request that can move to a worker thread.
struct Owned {
    method: String,
    host: String,
    path: String,
    raw_path: String,
    raw_query: Option<String>,
    protocol: &'static str,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    ip: std::net::IpAddr,
    ingress: Option<String>,
    country: Option<String>,
    asn: Option<u32>,
    content_type: String,
    body: Option<Vec<u8>>,
    oversize: bool,
}

impl Owned {
    fn from(view: &RequestView<'_>) -> Self {
        let (content_type, body, oversize) = match view.body {
            BodyView::Bytes { content_type, data } => {
                (content_type.to_owned(), Some(data.to_vec()), false)
            }
            BodyView::Absent => (String::new(), None, false),
            BodyView::Oversize => (String::new(), None, true),
        };
        Self {
            method: view.method.to_owned(),
            host: view.host.to_owned(),
            path: view.path.to_owned(),
            raw_path: view.raw_path.to_owned(),
            raw_query: view.raw_query.map(str::to_owned),
            protocol: match view.protocol {
                "HTTP/1.0" => "HTTP/1.0",
                "HTTP/2.0" => "HTTP/2.0",
                "HTTP/3.0" => "HTTP/3.0",
                _ => "HTTP/1.1",
            },
            query: view.query.to_vec(),
            headers: view.headers.to_vec(),
            ip: view.client.ip,
            ingress: view.client.ingress.map(str::to_owned),
            country: view.client.country.map(str::to_owned),
            asn: view.client.asn,
            content_type,
            body,
            oversize,
        }
    }

    fn view(&self) -> RequestView<'_> {
        RequestView {
            method: &self.method,
            host: &self.host,
            path: &self.path,
            raw_path: &self.raw_path,
            raw_query: self.raw_query.as_deref(),
            protocol: self.protocol,
            query: &self.query,
            headers: &self.headers,
            client: ClientIdentity {
                ip: self.ip,
                ingress: self.ingress.as_deref(),
                country: self.country.as_deref(),
                asn: self.asn,
            },
            body: match &self.body {
                Some(data) => BodyView::Bytes {
                    content_type: &self.content_type,
                    data,
                },
                None if self.oversize => BodyView::Oversize,
                None => BodyView::Absent,
            },
        }
    }
}

fn local(status: u16, reason: &str, route: Option<String>) -> Decision {
    let mut decision = Decision::allow(route);
    decision.action = Action::Block { status };
    decision
        .reasons
        .push(ReasonCode::new(reason).expect("static reason"));
    decision
}

fn failure(policy: FailPolicy, route: Option<String>, reason: &str) -> Decision {
    let mut d = local(503, reason, route);
    if policy == FailPolicy::FailOpen {
        d.action = Action::Allow
    }
    d
}

impl Inspection {
    pub fn new(snapshot: Arc<Snapshot>, mode: ListenerMode, verified: bool) -> Self {
        Self {
            snapshot,
            keys: Arc::default(),
            governor: None,
            behavior: None,
            seen: OnceLock::new(),
            account: OnceLock::new(),
            retry_after: OnceLock::new(),
            mode,
            verified,
            permit: OnceLock::new(),
        }
    }
}

#[async_trait::async_trait]
impl Adapter for Inspection {
    fn evaluate(&self, request: &RequestView<'_>, now: u64) -> Result<Decision, EngineError> {
        self.snapshot.engine.evaluate(request, now)
    }

    async fn inspect(&self, s: &mut Session, audit: &mut AuditRecord) -> pingora::Result<Decision> {
        let began = Instant::now();
        let Some(target) = strict::validate(s.req_header(), &s.to_h1_raw()) else {
            return Ok(local(400, "INVALID_HTTP", None));
        };
        let engine = &self.snapshot.engine;
        let identity = identity::resolve(
            s.req_header_mut(),
            audit.peer,
            self.verified,
            &engine.policy().trust,
        )?;
        audit.client = identity.client;
        audit.ingress = identity.ingress.clone();
        audit.identity_discarded = identity.discarded;
        let req = s.req_header();
        let route = engine.route(req.method.as_str(), &target.host, &target.path);
        let id = route.map(|r| r.id.clone());
        audit.route = id.clone();
        // Only a route with a `behavior` node is observed, and a gateway
        // listener observes nothing.
        if self.mode != ListenerMode::Gateway
            && let Some(tracker) = self.behavior.as_ref().filter(|tracker| tracker.active())
            && let Some(r) = route.filter(|r| r.behavior.is_some())
            && let Some(index) = engine
                .policy()
                .routes
                .iter()
                .position(|x| std::ptr::eq(x, r))
        {
            let _ = self
                .seen
                .set(tracker.seen(identity.client, &target.path, index));
        }
        let preflight =
            crate::cors::preflight(req, self.mode, route.is_some_and(|r| r.cors.is_some()));
        if !preflight && let Some(r) = route {
            match self.keys.verify(&r.id, &req.headers) {
                Err(crate::auth::Failure::Invalid) => return Ok(local(401, "JWT_INVALID", id)),
                Err(crate::auth::Failure::Stale) if r.on_engine_error != FailPolicy::FailOpen => {
                    return Ok(local(503, "JWKS_STALE", id));
                }
                Err(crate::auth::Failure::Stale) => audit.identity_discarded = true,
                Ok(()) => {}
            }
        }
        // A gateway listener does not inspect an ordinary request, so it does
        // not apply the rate limit either. A CORS preflight goes on.
        if self.mode == ListenerMode::Gateway && !preflight {
            return Ok(Decision::allow(id));
        }
        let fail = route.map_or(FailPolicy::FailClosed, |r| r.on_engine_error);
        // Bound concurrent body reads even when inspection has its own queue.
        let ticket = match crate::pool::admission().map(|gate| gate.enter()) {
            Some(None) => {
                if fail != FailPolicy::FailOpen {
                    discard_body(s).await;
                }
                return Ok(failure(fail, id, "INSPECT_OVERLOAD"));
            }
            Some(ticket) => ticket,
            None => None,
        };
        // A route buffers the body for its body policy or for the CRS program.
        let policy = route.and_then(|r| {
            let body = r.body.as_ref().map(|p| (p.max_bytes, p.max_inspect_ms));
            body.or(r.crs.as_ref().map(|c| (c.max_bytes, c.max_inspect_ms)))
        });
        let policy = policy.map(|(max_bytes, max_inspect_ms)| Buffering {
            max_bytes,
            max_inspect_ms,
        });
        let deadline = policy
            .as_ref()
            .map(|p| Duration::from_millis(p.max_inspect_ms.into()));
        let mut oversize = false;
        let mut timed_out = false;
        if let Some(p) = policy {
            if req
                .headers
                .get_all("content-encoding")
                .iter()
                .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Ok(local(415, "BODY_ENCODING", id));
            }
            oversize = req
                .headers
                .get("content-length")
                .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                .is_some_and(|n| n > p.max_bytes);
            if !oversize && !s.is_body_done() {
                let Ok(permit) = BUFFERS.try_acquire() else {
                    return Ok(local(503, "BUFFER_LIMIT", id));
                };
                let _ = self.permit.set(permit);
                if s.req_header().headers.contains_key("expect") {
                    s.write_continue_response().await?;
                }
                s.req_header_mut().remove_header("expect");
                s.enable_retry_buffering();
                let read = async {
                    let mut size = 0u64;
                    while let Some(chunk) = s.read_request_body().await? {
                        size += chunk.len() as u64;
                        if size > p.max_bytes {
                            oversize = true;
                            break;
                        }
                        if s.retry_buffer_truncated() {
                            break;
                        }
                    }
                    pingora::Result::<()>::Ok(())
                };
                let result = tokio::time::timeout(deadline.unwrap(), read).await;
                if s.retry_buffer_truncated() {
                    return Ok(local(413, "REPLAY_LIMIT", id));
                }
                match result {
                    Err(_) if fail == FailPolicy::FailOpen => timed_out = true,
                    Err(_) => return Ok(failure(fail, id, "INSPECT_TIMEOUT")),
                    Ok(Err(_)) => return Ok(local(400, "BODY_READ_ERROR", id)),
                    Ok(Ok(())) => {}
                }
            }
        }
        let req = s.req_header();
        let data = s.get_retry_buffer();
        let body = if timed_out {
            BodyView::Absent
        } else if oversize {
            BodyView::Oversize
        } else if let Some(bytes) = data.as_deref().filter(|b| !b.is_empty()) {
            BodyView::Bytes {
                content_type: req
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(""),
                data: bytes,
            }
        } else {
            BodyView::Absent
        };
        let headers: Vec<_> = req
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    v.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        use crate::geo::GeoSource;
        let (country, asn) = match self.snapshot.geo.lookup(identity.client) {
            Ok(values) => values,
            Err(_) if fail == FailPolicy::FailOpen => (None, None),
            Err(_) => return Ok(local(503, "GEO_LOOKUP_ERROR", id)),
        };
        audit.country = country.map(str::to_owned);
        audit.asn = asn;
        let view = RequestView {
            method: req.method.as_str(),
            host: &target.host,
            path: &target.path,
            raw_path: req.uri.path(),
            raw_query: req.uri.query(),
            protocol: crate::protocol(req.version),
            headers: &headers,
            query: &target.query,
            body,
            client: ClientIdentity {
                ip: identity.client,
                ingress: identity.ingress.as_deref(),
                country,
                asn,
            },
        };
        // In gateway mode only a preflight arrives here, because the branch
        // above returned for every other request. ADR 0028 limits it first.
        if self.mode == ListenerMode::Gateway {
            let mut decision = Decision::allow(id);
            if let (Some(governor), Some(route)) = (&self.governor, route)
                && let Some(seconds) = governor.enforce(route, &view, &mut decision)
            {
                let _ = self.retry_after.set(seconds);
            }
            return Ok(decision);
        }
        // Even a bodyless request can run the imported rules over new
        // query and header values. Keep that work off the I/O thread.
        let large = matches!(view.body, BodyView::Bytes { data, .. } if data.len() >= LARGE_BODY);
        let crs = route.is_some_and(|r| r.crs.is_some());
        let reader = self
            .behavior
            .clone()
            .zip(self.seen.get().map(|seen| seen.route));
        let start = Instant::now();
        let (result, elapsed) = match crate::pool::select(large, crs) {
            Some(pool) => {
                if !large {
                    // The small CRS queue takes over admission after buffering.
                    drop(ticket);
                }
                let budget =
                    deadline.map_or(WORKER_BUDGET, |total| total.saturating_sub(began.elapsed()));
                let owned = Owned::from(&view);
                let snapshot = self.snapshot.clone();
                let now = audit.timestamp;
                let reader = reader.clone();
                let work = move || evaluate(&snapshot, reader.as_ref(), &owned.view(), now);
                match pool.run(budget, work).await {
                    crate::pool::Outcome::Done((result, account), ran) => {
                        if let Some(account) = account {
                            let _ = self.account.set(account);
                        }
                        (Ok(result), ran)
                    }
                    crate::pool::Outcome::Failed => (Err("ENGINE_ERROR"), start.elapsed()),
                    crate::pool::Outcome::Timeout => (Err("INSPECT_TIMEOUT"), start.elapsed()),
                    crate::pool::Outcome::Overload => (Err("INSPECT_OVERLOAD"), start.elapsed()),
                }
            }
            None => {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    evaluate(&self.snapshot, reader.as_ref(), &view, audit.timestamp)
                }));
                let result = result.map(|(result, account)| {
                    if let Some(account) = account {
                        let _ = self.account.set(account);
                    }
                    result
                });
                (result.map_err(|_| "ENGINE_ERROR"), start.elapsed())
            }
        };
        audit.engine_us = (elapsed.as_micros() as u64).max(1);
        let mut decision = match result {
            Ok(Ok(d)) if d.stops_request() => d,
            _ if timed_out || deadline.is_some_and(|t| elapsed > t) => {
                failure(fail, id, "INSPECT_TIMEOUT")
            }
            Ok(Ok(d)) => d,
            Ok(Err(_)) => failure(fail, id, "ENGINE_ERROR"),
            Err(reason) => failure(fail, id, reason),
        };
        if let (Some(governor), Some(route)) = (&self.governor, route)
            && let Some(seconds) = governor.enforce(route, &view, &mut decision)
        {
            let _ = self.retry_after.set(seconds);
        }
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::Live;
    const POLICY: &str = r#"schema-version 1
route "api" {
    match path="/api"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-keys 1
        max-bytes 32
        max-inspect-time "500ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
}
"#;
    #[test]
    fn early_decisions_and_replay() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("policy.kdl");
        std::fs::write(&path, POLICY).unwrap();
        let live = Live::boot(
            crate::snapshot::Source::File(path.clone()),
            d.path(),
            Arc::new(|_, _| Ok(Default::default())),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let check = async {
            use ListenerMode::*;
            for (mode, path, body, status) in [
                (Waf, "/api", "{}", 0),
                (Combined, "/api", "{", 400),
                (Waf, "/api", "012345678901234567890123456789012", 413),
                (Waf, "/api", r#"{"a":1,"b":2}"#, 400),
                (Waf, "/api", "compressed", 415),
                (Gateway, "/api", "{", 0),
                (Gateway, "/%zz", "{}", 400),
            ] {
                let raw = format!(
                    "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let raw = if body == "compressed" {
                    raw.replace(
                        "Content-Length:",
                        "Content-Encoding: gzip\r\nContent-Length:",
                    )
                } else {
                    raw
                };
                let mut s = Session::new_h1(Box::new(std::io::Cursor::new(raw.into_bytes())));
                assert!(s.read_request().await.unwrap());
                let mut audit = AuditRecord::start(
                    mode,
                    "192.0.2.1".parse().unwrap(),
                    live.get().version.clone(),
                );
                let decision = Inspection::new(live.get(), mode, false)
                    .inspect(&mut s, &mut audit)
                    .await
                    .unwrap();
                assert_eq!(
                    decision.action,
                    if status == 0 {
                        Action::Allow
                    } else {
                        Action::Block { status }
                    }
                );
                if status == 0 && mode == Waf {
                    assert_eq!(s.get_retry_buffer().unwrap().as_ref(), body.as_bytes())
                }
                if mode == Gateway {
                    assert_eq!(audit.engine_us, 0)
                }
            }
        };
        runtime.block_on(check);
    }
}

#[test]
fn inspection_deadline_obeys_failure_policy() {
    for (policy, expected) in [
        (FailPolicy::FailClosed, Action::Block { status: 503 }),
        (FailPolicy::FailOpen, Action::Allow),
    ] {
        let decision = failure(policy, None, "INSPECT_TIMEOUT");
        assert_eq!(decision.action, expected);
        assert_eq!(decision.reasons[0].as_str(), "INSPECT_TIMEOUT");
    }
}

/// Largest request body that is read and thrown away before a refusal.
const DISCARD_LIMIT: u64 = 64 * 1024;

/// Longest time spent on reading a body that is thrown away.
const DISCARD_TIME: Duration = Duration::from_millis(200);

/// Reads a small request body and throws it away.
///
/// A refusal that is sent while the client is still writing its body ends
/// in a connection reset on most systems, and the client never sees the
/// answer. Reading the body first costs little and lets the answer arrive.
/// A large or slow body is left alone.
async fn discard_body(s: &mut Session) {
    let small = s
        .req_header()
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|n| n <= DISCARD_LIMIT);
    if !small || s.is_body_done() || s.req_header().headers.contains_key("expect") {
        return;
    }
    let read = async {
        let mut size = 0u64;
        while let Ok(Some(chunk)) = s.read_request_body().await {
            size += chunk.len() as u64;
            if size > DISCARD_LIMIT {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(DISCARD_TIME, read).await;
}
