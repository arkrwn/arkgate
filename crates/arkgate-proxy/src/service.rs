//! Pingora transport for the file-backed data plane.
use crate::upstream::{
    IDLE as UPSTREAM_IDLE,
    outlier::Change,
    pools::{Refusal, Why},
    retry::{self, Sent},
};
use crate::{
    Adapter, AuditRecord,
    audit::Audit,
    config::{Config, Listener, Target},
    enforce,
    metrics::Metrics,
    request::Inspection,
    snapshot::{Live, Result as Startup, Source},
};
use arkgate_state::remote::Remote;
use openssl::ssl::SslVerifyMode;
use pingora::{
    apps::HttpServerOptions,
    prelude::*,
    protocols::http::v2::server::default_h2_options,
    proxy::{FailToProxy, HttpProxy, ProxyWarnLogContext},
    server::{ExecutionPhase, Server},
    services::listening::Service,
};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::broadcast::error::RecvError;

/// How long an answer that the proxy holds whole may take from its upstream.
const FETCH_LIMIT: Duration = Duration::from_secs(60);
/// Interim answers before the final one. An upstream has no use for more.
const MAX_INTERIM: usize = 16;

/// The audit reason of a request that failed at the TLS of its upstream.
const REASON_UPSTREAM_TLS: &str = "UPSTREAM_TLS_ERROR";
/// The audit reason of a request whose pool had no place left.
const REASON_UPSTREAM_OVERLOAD: &str = "UPSTREAM_OVERLOAD";
/// The error that ends an attempt whose answer a pool drops to retry.
const REASON_RETRY_STATUS: &str = "UPSTREAM_RETRY_STATUS";

struct Proxy {
    config: Arc<Config>,
    listener: Listener,
    /// The `Alt-Svc` of this listener, when its line has one.
    alt_svc: Option<http::HeaderValue>,
    live: Arc<Live>,
    audit: Audit,
    metrics: Metrics,
    keys: Arc<crate::auth::Keys>,
    governor: Arc<crate::limits::Governor>,
    behavior: Arc<crate::behavior::Tracker>,
    /// What the replicas share of the two layers that count across
    /// requests, in a process with a `behavior-key`.
    share: Option<Arc<crate::share::Share>>,
    /// Combined scoring of a client.
    scoring: Arc<crate::scoring::Scoring>,
    /// The sequence flows of this process, shared by its listeners.
    flows: Arc<crate::flow::Flows>,
    /// Upstream connections for responses that are fetched whole before
    /// anything is sent to the client.
    connector: Arc<pingora::connectors::http::Connector>,
    /// Whom each TLS upstream is verified against.
    trust: Arc<crate::upstream::Trust>,
    /// The response cache of this process, shared by its listeners.
    cache: Arc<crate::cache::Store>,
    /// Bytes that aggregate answers may hold at one time, shared by the
    /// listeners of this process.
    budget: Arc<tokio::sync::Semaphore>,
    /// The exporter of spans, when the process file has an `otlp` node.
    otlp: Option<crate::otlp::Exporter>,
    open: Open,
}

/// Counts the requests that are not finished. Each one holds a clone.
/// The requests that are open now, counted for a clean stop.
#[derive(Clone, Default)]
struct Open(Arc<AtomicUsize>);

/// One open request. Dropping it ends the request.
struct Request(Open);

impl Open {
    fn enter(&self) -> Request {
        self.0.fetch_add(1, Ordering::AcqRel);
        Request(self.clone())
    }

    fn none(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How long a proxy that has to stop waits for open requests. Together with the
/// five seconds before it in the Helm chart, this is less than the 30 seconds
/// after which Kubernetes kills a container.
const DRAIN: u64 = 20;

/// Ends the process as soon as no request is open after the signal to stop.
/// The framework alone always waits for the whole time.
fn leave_when_done(server: &Server, open: Open, audit: Audit) -> std::io::Result<()> {
    let mut phase = server.watch_execution_phase();
    std::thread::Builder::new()
        .name("drain".into())
        .spawn(move || {
            while !matches!(
                phase.blocking_recv(),
                Ok(ExecutionPhase::GracefulTerminate) | Err(RecvError::Closed)
            ) {}
            // A connection that was accepted just now has no request yet.
            let mut quiet = 0;
            while quiet < 5 {
                std::thread::sleep(Duration::from_millis(100));
                let done = open.none() && audit.written();
                quiet = if done { quiet + 1 } else { 0 };
            }
            std::process::exit(0)
        })?;
    Ok(())
}

struct Context {
    start: Instant,
    inspection: Option<Inspection>,
    audit: Option<AuditRecord>,
    authorized: Option<Target>,
    response: Option<Held>,
    cors_route: Option<std::num::NonZeroUsize>,
    /// The place of this request on an endpoint of a pool. It is given
    /// back when the context is dropped, however the request ends.
    lease: Option<crate::upstream::pools::Lease>,
    /// The endpoint chosen in `request_filter`, before Pingora asks for
    /// its peer. One call of `upstream_peer` uses it; a retry chooses anew.
    chosen: Option<Target>,
    /// The pool that had no place when `upstream_peer` asked for its peer.
    overload: Option<crate::upstream::pools::Name>,
    /// The pool that refused with a reason of its own.
    denied: Option<(crate::upstream::pools::Name, Why)>,
    /// The attempt before failed in a way that may be retried, so that the
    /// next call of `upstream_peer` takes an endpoint that was not tried.
    retrying: bool,
    /// The final answer came from the upstream of the route.
    upstream_answer: bool,
    /// The step of a sequence flow that this request passed. It completes
    /// when the upstream answers with a success status of the step.
    flow: Option<crate::flow::Pending>,
    /// The tunnel of a route with `ws-message`.
    ws: crate::ws_tunnel::State,
    /// The meter of a call on a gRPC route.
    grpc: Option<crate::grpc::Call>,
    /// What the proxy adds behind the body of the answer: the lures of a
    /// page or of `/robots.txt`.
    tail: Option<bytes::Bytes>,
    /// The copy of the answer of a route that gives objects,
    /// which is read after the answer.
    tap: Option<crate::given::Tap>,
    /// What follows the answer of a route that takes a prompt.
    watch: Option<crate::prompt::Watch>,
    _open: Request,
}

/// A response held back before its body reaches the client.
struct Held {
    settings: Option<arkgate_engine::ir::CrsRoute>,
    transform: Option<arkgate_engine::ir::TransformRoute>,
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    /// The body was released, or there is nothing to hold.
    released: bool,
    /// A refusal decided from the status or headers, before the body.
    refused: Option<&'static str>,
}

/// The optional policies that make the proxy hold an upstream answer.
struct ResponseRules<'a> {
    settings: Option<&'a arkgate_engine::ir::CrsRoute>,
    transform: Option<&'a arkgate_engine::ir::TransformRoute>,
    /// The request looked into the cache and found nothing: its answer is
    /// stored under this key when the rules of the cache allow it.
    cache: Option<(&'a arkgate_engine::ir::CacheRoute, crate::cache::Key)>,
    /// The final answer came from the upstream of the route.
    answered: &'a mut bool,
    /// The step of a sequence flow that the request passed. It completes
    /// when the final header of the upstream is read, and its ticket goes
    /// into every header that the client gets after that.
    flow: Option<crate::flow::Pending>,
    /// The place on an endpoint of a pool, when the target is one.
    lease: Option<&'a crate::upstream::pools::Lease>,
    /// The copy of the answer of a route that gives objects.
    tap: Option<&'a mut crate::given::Tap>,
    /// What follows the answer of a route that takes a prompt.
    watch: Option<&'a mut crate::prompt::Watch>,
}

fn stop(reason: &'static str) -> Box<Error> {
    Error::explain(ErrorType::Custom(reason), "response withheld")
}

impl Proxy {
    /// The next endpoint for the held path when the pool allows a retry of
    /// this attempt, with its budget spent.
    fn held_next(
        &self,
        lease: Option<&crate::upstream::pools::Lease>,
        sent: Sent,
        s: &mut Session,
        once: bool,
    ) -> Option<crate::upstream::pools::Chosen> {
        let lease = lease?;
        let target = lease.pool_target()?;
        if !lease.retry(sent, &retry::facts(s, once), self.trust.now_ms()) {
            return None;
        }
        self.trust.resolve_retry(target, lease).ok()
    }

    /// Sends the request to the upstream, reads the whole response, runs the
    /// response rules and only then answers the client.
    async fn fetch(
        &self,
        s: &mut Session,
        audit: &mut AuditRecord,
        target: Target,
        rules: ResponseRules<'_>,
        engine: &arkgate_engine::Engine,
        cors: Option<&arkgate_engine::ir::Cors>,
    ) -> Result<()> {
        use arkgate_engine::eval::{REASON_CRS_RESPONSE_INCOMPLETE, REASON_CRS_RESPONSE_SCORE};
        use arkgate_engine::{Mode, ir::BodyFailure};
        let ResponseRules {
            settings,
            transform,
            mut cache,
            answered: upstream_answer,
            mut flow,
            lease,
            mut tap,
            mut watch,
        } = rules;
        let flows = &self.flows;
        let policy = engine.policy();
        // Another endpoint of the pool gets the request again.
        // Everything that inspected it ran once and does not run again.
        macro_rules! again {
            ($next:expr) => {{
                let next = $next;
                if let Some(held) = &next.lease {
                    held.record(audit);
                }
                let rules = ResponseRules {
                    settings,
                    transform,
                    cache,
                    answered: upstream_answer,
                    flow,
                    lease: next.lease.as_ref(),
                    tap,
                    watch,
                };
                return Box::pin(self.fetch(s, audit, next.target, rules, engine, cors)).await;
            }};
        }
        let peer = self.trust.peer(target)?;
        let (mut upstream, reused) = match self.connector.get_http_session(&peer).await {
            Ok(session) => session,
            Err(e) => {
                if let Some(lease) = lease {
                    let change = lease.outcome_connect_failed(self.trust.now_ms());
                    note_outlier(&self.metrics, lease, change);
                }
                let once = flow.as_ref().is_some_and(crate::flow::Pending::holds);
                if let Some(next) = self.held_next(lease, Sent::Nothing, s, once) {
                    again!(next)
                }
                return Err(e);
            }
        };
        // Before the first byte of the request, as in `connected_to_upstream`.
        self.trust.admit(&peer, upstream.digest())?;
        let mut request = s.req_header().clone();
        // The upstream speaks HTTP/1.1. A request of HTTP/2 names its host
        // in its target and may have no Host field, and a strict upstream
        // refuses a request without one. Pingora does the same on its own
        // way to an upstream.
        if !request.headers.contains_key(http::header::HOST)
            && let Some(authority) = request.uri.authority().map(|a| a.as_str().to_owned())
        {
            request.insert_header(http::header::HOST, authority)?;
        }
        request.set_version(http::Version::HTTP_11);
        let body = s.get_retry_buffer().filter(|body| !body.is_empty());
        // The body is sent in one piece with its length.
        for name in crate::strict::HOP_BY_HOP {
            request.remove_header(name);
        }
        request.remove_header("content-length");
        if let Some(body) = &body {
            request.insert_header("content-length", body.len().to_string())?;
        }
        if let Some(rewrite) = crate::rewrite::route(engine, audit.route.as_deref())
            && audit.decision != "divert"
        {
            crate::rewrite::apply(&mut request, rewrite)?;
        }
        if transform.is_some() {
            // Whole and as it is: a transformed answer is parsed, not streamed.
            request.remove_header("range");
            request.remove_header("if-range");
            request.insert_header("accept-encoding", "identity")?;
        }
        if tap.is_some() || watch.as_ref().is_some_and(|watch| watch.searches()) {
            // An answer that gives objects is read as it is,
            // and so is one that is searched for a mark.
            request.insert_header("accept-encoding", "identity")?;
        }
        if cache.is_some() {
            // Stored as it is and given to clients that asked for no encoding.
            request.insert_header("accept-encoding", "identity")?;
            // An upstream that writes the ID of a request into its answer
            // would have the ID of one client stored for all.
            request.remove_header(crate::trace::HEADER);
        }
        if !policy.flows.is_empty() {
            // The ticket is between the client and the proxy.
            crate::flow::strip_request(&mut request);
        }
        if policy.scoring.as_ref().is_some_and(|b| b.asks_work()) {
            // And so is the proof of a stage that asks for work.
            crate::work::strip_request(&mut request);
        }
        if let Some(agents) = policy.agents.as_ref() {
            // The upstream learns who signed from the proxy alone.
            crate::agent::forward(agents, &mut request, audit.agent.as_ref());
        }
        // The last point before the upstream has the request. From here on
        // it may run the step of a sequence flow, whatever becomes of this
        // request, so a step that runs once is not given back any more
        // unless the upstream itself says that it did not.
        if let Some(flow) = flow.as_mut() {
            flow.sent();
        }
        upstream.write_request_header(Box::new(request)).await?;
        match body {
            Some(body) => upstream.write_request_body(body, true).await?,
            None => upstream.finish_request_body().await?,
        }
        // The whole answer has this long. Each read has its own limit too,
        // and an upstream that sends a byte now and then would pass that one
        // for ever.
        let until = tokio::time::Instant::now() + FETCH_LIMIT;
        let late = || Error::explain(ErrorType::ReadTimedout, "the upstream answer took too long");
        // An interim answer such as 103 is not the answer. 101 is final.
        let mut interim = 0;
        let mut status;
        loop {
            let now_ms = self.trust.now_ms();
            match tokio::time::timeout_at(until, upstream.read_response_header()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let closed = matches!(
                        e.etype(),
                        ErrorType::ConnectionClosed | ErrorType::ReadError
                    ) && !reused;
                    let timed_out = matches!(e.etype(), ErrorType::ReadTimedout);
                    if let Some(lease) = lease {
                        let change = if closed {
                            lease.outcome_closed(now_ms)
                        } else if timed_out {
                            lease.outcome_timed_out(now_ms)
                        } else {
                            None
                        };
                        note_outlier(&self.metrics, lease, change);
                    }
                    if closed || timed_out {
                        let once = flow.as_ref().is_some_and(crate::flow::Pending::holds);
                        let sent = Sent::NoAnswer { timed_out };
                        if let Some(next) = self.held_next(lease, sent, s, once) {
                            drop(upstream);
                            again!(next)
                        }
                    }
                    return Err(e);
                }
                Err(_) => {
                    if let Some(lease) = lease {
                        let change = lease.outcome_timed_out(now_ms);
                        note_outlier(&self.metrics, lease, change);
                    }
                    let once = flow.as_ref().is_some_and(crate::flow::Pending::holds);
                    let sent = Sent::NoAnswer { timed_out: true };
                    if let Some(next) = self.held_next(lease, sent, s, once) {
                        drop(upstream);
                        again!(next)
                    }
                    return Err(late());
                }
            }
            interim += 1;
            if interim > MAX_INTERIM {
                return Error::e_explain(ErrorType::ReadError, "too many interim answers");
            }
            status = upstream
                .response_header()
                .map(|header| header.status.as_u16())
                .unwrap_or(0);
            if !(100..200).contains(&status) || status == 101 {
                break;
            }
        }
        if let Some(lease) = lease {
            let change = lease.outcome_response(status, self.trust.now_ms());
            note_outlier(&self.metrics, lease, change);
            let once = flow.as_ref().is_some_and(crate::flow::Pending::holds);
            if let Some(next) = self.held_next(Some(lease), Sent::Status(status), s, once) {
                drop(upstream);
                again!(next)
            }
        }
        let mut header = upstream
            .response_header()
            .cloned()
            .ok_or_else(|| Error::explain(ErrorType::ReadError, "no response header"))?;
        if !policy.flows.is_empty() {
            // Only the proxy hands out a ticket.
            crate::flow::strip_response(&mut header);
        }
        // An upstream sends no client to another service.
        crate::alt_svc::strip(&mut header);
        // The final header of the upstream: the step of a sequence flow is
        // complete from here on, also when the answer is refused below and
        // the client gets one of the proxy. The ticket goes into whichever
        // header the client gets.
        let issued = {
            let now = crate::snapshot::now();
            flows.record(policy, &mut flow, status, now, &mut audit.flow)
        };
        let issued = issued.as_ref();
        let headers: Vec<(String, Vec<u8>)> = header
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect();
        // What is stored is the answer before it was fitted to the origin
        // of this one request. A hit is fitted to its own.
        let mut plain = cache.is_some().then(|| header.clone());
        // After the copy for the cache: a hit gets the value of the listener
        // that serves it.
        crate::alt_svc::advertise(self.alt_svc.as_ref(), &mut header);
        if let Some(c) = cors {
            crate::cors::decorate(c, &s.req_header().headers, &mut header)?;
            if let Some(plain) = plain.as_mut() {
                let named: Vec<_> = plain
                    .headers
                    .keys()
                    .filter(|name| name.as_str().starts_with("access-control-"))
                    .cloned()
                    .collect();
                for name in named {
                    plain.remove_header(&name);
                }
            }
        }
        let head = s.req_header().method == http::Method::HEAD;
        let declared = header.headers.get("content-length").cloned();
        let status = header.status.as_u16();
        let no_body = head || status == 101 || status == 204 || status == 304;
        // An answer that its head already keeps out of the cache is not
        // held for it. On a route that only caches it goes on as it comes.
        if let (Some((route, _)), Some(head)) = (&cache, &plain)
            && !no_body
            && crate::cache::storable(route, status, &head.headers, 0).is_err()
        {
            // A client of HTTP/1.0 cannot read chunks, so an answer
            // without a length is held for it as before.
            let framed = declared.is_some() || s.req_header().version != http::Version::HTTP_10;
            if settings.is_some() || transform.is_some() {
                (cache, plain) = (None, None);
            } else if framed {
                // The answer keeps the length that the upstream gave it.
                if declared.is_some() {
                    header.remove_header("transfer-encoding");
                } else {
                    header.insert_header("transfer-encoding", "chunked")?;
                    // Chunks are of HTTP/1.1, also when the upstream
                    // answered as HTTP/1.0.
                    header.set_version(http::Version::HTTP_11);
                }
                for name in ["connection", "keep-alive"] {
                    header.remove_header(name);
                }
                crate::trace::stamp(s, &mut header);
                *upstream_answer = true;
                flows.stamp(issued, &mut header);
                s.write_response_header(Box::new(header), false).await?;
                // No limit on the whole: this answer is not held, and a
                // route without a cache has none either. Each read has
                // the limit of the connection.
                while let Some(chunk) = upstream.read_response_body().await? {
                    s.write_response_body(Some(chunk), false).await?;
                }
                s.write_response_body(None, true).await?;
                if upstream.response_done() {
                    self.connector
                        .release_http_session(upstream, &peer, Some(UPSTREAM_IDLE))
                        .await;
                } else {
                    upstream.shutdown().await;
                }
                return Ok(());
            }
        }
        let mut record = |reason: &'static str| {
            let enforce = settings.is_some_and(|settings| settings.mode == Mode::Enforce);
            if enforce {
                audit.decision = "block";
                audit.reasons.push(reason.into());
            } else {
                audit.shadow_reasons.push(reason.into());
            }
            enforce
        };
        // Nothing to transform. The response rules still see the status and
        // the headers, on the path below, as they did before.
        let transform = match transform {
            Some(_) if no_body => {
                audit.transform = Some("skipped".into());
                None
            }
            other => other,
        };
        if no_body && settings.is_none() {
            for name in ["transfer-encoding", "connection", "keep-alive"] {
                header.remove_header(name);
            }
            crate::trace::stamp(s, &mut header);
            *upstream_answer = true;
            flows.stamp(issued, &mut header);
            s.write_response_header(Box::new(header), true).await?;
            return Ok(());
        }
        if transform.is_some() {
            if status == 206 {
                audit.transform = Some("refused:range".into());
                return refuse(s, |header| flows.stamp(issued, header)).await;
            }
            if header
                .headers
                .get("content-encoding")
                .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                audit.transform = Some("refused:encoding".into());
                return refuse(s, |header| flows.stamp(issued, header)).await;
            }
        }
        let limit = [
            settings.map(|s| s.max_bytes),
            transform.map(|t| t.max_bytes),
            cache.as_ref().map(|(c, _)| c.max_bytes),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0);
        let mut held = Vec::new();
        loop {
            let chunk = match tokio::time::timeout_at(until, upstream.read_response_body()).await {
                Ok(result) => result?,
                Err(_) => {
                    if let Some(lease) = lease {
                        let change = lease.outcome_timed_out(self.trust.now_ms());
                        note_outlier(&self.metrics, lease, change);
                    }
                    return Err(late());
                }
            };
            let Some(chunk) = chunk else { break };
            held.extend_from_slice(&chunk);
            if held.len() as u64 > limit {
                break;
            }
        }
        // Too large to store. On a route that only caches, the part that
        // was held and the rest go to the client as they come.
        if cache
            .as_ref()
            .is_some_and(|(c, _)| held.len() as u64 > c.max_bytes)
        {
            cache = None;
            if settings.is_none() && transform.is_none() {
                *upstream_answer = true;
                flows.stamp(issued, &mut header);
                return pass_on(s, header, held, upstream).await;
            }
        }
        if let Some(transform) = transform
            && held.len() as u64 > transform.max_bytes
        {
            audit.transform = Some("refused:too-large".into());
            upstream.shutdown().await;
            return refuse(s, |header| flows.stamp(issued, header)).await;
        }
        let mut crs_oversize = false;
        if let Some(settings) = settings
            && held.len() as u64 > settings.max_bytes
        {
            crs_oversize = true;
            // What the response rules did not see is not kept.
            cache = None;
            let block = matches!(settings.on_incomplete, BodyFailure::Block { .. });
            // A route that blocks what it cannot inspect blocks it with a
            // transformation too.
            if block && record(REASON_CRS_RESPONSE_INCOMPLETE) {
                upstream.shutdown().await;
                return refused(s, |header| flows.stamp(issued, header)).await;
            }
            if transform.is_none() {
                // Pass the held part and the rest without inspection.
                *upstream_answer = true;
                flows.stamp(issued, &mut header);
                return pass_on(s, header, held, upstream).await;
            }
        }
        let done = upstream.response_done();
        if done {
            self.connector
                .release_http_session(upstream, &peer, Some(UPSTREAM_IDLE))
                .await;
        }
        if let Some(settings) = settings
            && !crs_oversize
        {
            let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine.evaluate_response(status, &headers, Some(&held), settings)
            }));
            match verdict {
                Ok(Some(verdict)) => {
                    audit.matched.extend(verdict.matched);
                    if verdict.over_threshold && record(REASON_CRS_RESPONSE_SCORE) {
                        return refused(s, |header| flows.stamp(issued, header)).await;
                    }
                }
                Ok(None) => {}
                // A failing engine never releases a body it did not inspect.
                Err(_) => {
                    audit.decision = "block";
                    audit.reasons.push("ENGINE_ERROR".into());
                    return refused(s, |header| flows.stamp(issued, header)).await;
                }
            }
        }
        if let Some(transform) = transform {
            match crate::transform::apply(&held, transform) {
                Ok(out) => {
                    held = out;
                    audit.transform = Some("applied".into());
                }
                Err(reason) => {
                    audit.transform = Some(format!("refused:{}", reason.as_str()));
                    return refuse(s, |header| flows.stamp(issued, header)).await;
                }
            }
            for name in ["etag", "content-md5", "digest"] {
                header.remove_header(name);
                if let Some(plain) = plain.as_mut() {
                    plain.remove_header(name);
                }
            }
        }
        for name in [
            "content-length",
            "transfer-encoding",
            "connection",
            "keep-alive",
        ] {
            header.remove_header(name);
        }
        // A response to HEAD has no body and keeps the length it declares.
        match declared.filter(|_| head) {
            Some(length) => header.insert_header("content-length", length)?,
            None => header.insert_header("content-length", held.len().to_string())?,
        };
        let body = bytes::Bytes::from(held);
        let now = Instant::now();
        // Only here: the answer passed the response rules and is what the
        // client gets. A blocked or refused answer returned above.
        // An answer with a mark of the policy, is not sent when
        // the policy cuts such an answer: no byte of it has left.
        if let Some(watch) = watch.as_mut() {
            watch.begin(&header.headers);
            if watch.push(&mut Some(body.clone()), true) {
                audit.decision = "block";
                audit.reasons.push(crate::prompt::REASON_LEAK.into());
                return Err(stop(crate::prompt::REASON_LEAK));
            }
        }
        if let Some(tap) = tap.as_mut() {
            tap.begin(status, &header.headers);
            tap.push(&body);
        }
        if let (Some((route, key)), Some(plain)) = (cache, plain)
            && let Ok(life) = crate::cache::storable(route, status, &plain.headers, body.len())
        {
            let stored = crate::cache::Stored {
                headers: crate::cache::kept(&plain.headers),
                // A copy without the spare room of the buffer it grew in.
                body: bytes::Bytes::copy_from_slice(&body),
                since: now
                    .checked_sub(Duration::from_secs(crate::cache::age(&plain.headers)))
                    .unwrap_or(now),
            };
            if self.cache.put(key, stored, life, now) {
                audit.cache = Some("stored".into());
            }
        }
        crate::trace::stamp(s, &mut header);
        *upstream_answer = true;
        flows.stamp(issued, &mut header);
        s.write_response_header(Box::new(header), false).await?;
        s.write_response_body(Some(body), true).await
    }

    /// Answers from the cache.
    async fn hit(
        &self,
        s: &mut Session,
        found: &crate::cache::Stored,
        cors: Option<&arkgate_engine::ir::Cors>,
    ) -> Result<()> {
        let mut header = pingora::http::ResponseHeader::build(200, Some(found.headers.len() + 2))?;
        for (name, value) in &found.headers {
            header.append_header(name.clone(), value.clone())?;
        }
        header.insert_header("age", found.since.elapsed().as_secs().to_string())?;
        header.insert_header("content-length", found.body.len().to_string())?;
        if let Some(c) = cors {
            crate::cors::decorate(c, &s.req_header().headers, &mut header)?;
        }
        crate::alt_svc::advertise(self.alt_svc.as_ref(), &mut header);
        crate::trace::stamp(s, &mut header);
        s.write_response_header(Box::new(header), false).await?;
        s.write_response_body(Some(found.body.clone()), true).await
    }

    /// Runs every backend of an aggregate route and gives the client one
    /// answer.
    async fn aggregate(
        &self,
        s: &mut Session,
        audit: &mut AuditRecord,
        aggregate: &arkgate_engine::ir::AggregateRoute,
        upstreams: &[arkgate_state::Upstream],
        cors: Option<&arkgate_engine::ir::Cors>,
        (flows, work, agents): (bool, bool, Option<&arkgate_engine::agents::Agents>),
    ) -> Result<()> {
        // A header that a backend would get is bounded before anything is
        // reserved or asked. The whole request is refused, not only that
        // backend: an answer made without what the client sent would look
        // like an answer to its request.
        let long = aggregate.backends.iter().any(|backend| {
            backend
                .forward_headers
                .iter()
                .any(|name| forwarded_bytes(&s.req_header().headers, name) > MAX_FORWARDED_VALUE)
        });
        if long {
            audit.aggregate = Some("failed:header".into());
            audit.aggregate_failed = Some(0);
            self.metrics.aggregate("refused");
            return aggregate_error(s, 400, AGGREGATE_LONG_HEADER, cors, None).await;
        }
        // What this fan out can hold, reserved before a backend is
        // contacted. A request that cannot get it is told to come back.
        let kibibytes = crate::aggregate::reserve(aggregate);
        let Ok(permit) = self.budget.clone().try_acquire_many_owned(kibibytes) else {
            // Nothing is held here, so this answer needs no limit of its
            // own: it is one of the fixed answers of the proxy.
            audit.aggregate = Some("failed:memory".into());
            audit.aggregate_failed = Some(0);
            self.metrics.aggregate("refused");
            return aggregate_error(s, 503, AGGREGATE_BUSY, cors, Some("1")).await;
        };
        // Given back before the answer is written, or when the fan out is
        // cancelled, or when this function ends another way.
        let reserved = Reserved::new(permit, self.metrics.aggregate_reserved(), kibibytes);
        let mut client = s.req_header().clone();
        if flows {
            // A backend is an upstream: no header that is forwarded to it
            // carries the ticket of a sequence flow.
            crate::flow::strip_request(&mut client);
        }
        if work {
            // Nor the proof of a stage that asks for work.
            crate::work::strip_request(&mut client);
        }
        if let Some(agents) = agents {
            // And each learns who signed from the proxy alone.
            crate::agent::forward(agents, &mut client, audit.agent.as_ref());
        }
        let client = Arc::new(client);
        let host: Arc<str> = crate::strict::request_host(&client).unwrap_or("").into();
        let trace: Arc<str> = client
            .headers
            .get(crate::trace::HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .into();
        let wait = Duration::from_millis(aggregate.backend_timeout_ms);
        let total = Duration::from_millis(aggregate.timeout_ms);
        let until = tokio::time::Instant::now() + total;
        let mut pending: Vec<BackendFuture> = Vec::with_capacity(aggregate.backends.len());
        for (index, backend) in aggregate.backends.iter().enumerate() {
            // The load check refused an unknown backend already. A policy
            // that reaches this point another way fails closed.
            // A backend with `tls` gets a verified connection or none.
            // A backend that is a pool gets one of its endpoints, and holds
            // its place there until its answer is read or given up.
            let chosen = self
                .config
                .peer_with(upstreams, &backend.upstream, false)
                .and_then(|target| match self.trust.resolve(target) {
                    Ok(chosen) => Some(chosen),
                    Err(Refusal::Overload(pool)) => {
                        self.metrics.upstream_refused(pool.as_str(), "overload");
                        None
                    }
                    Err(Refusal::Denied(pool, why)) => {
                        self.metrics.upstream_refused(pool.as_str(), why.metric());
                        None
                    }
                    Err(Refusal::Internal(_)) => None,
                })
                .and_then(|chosen| Some((self.trust.peer(chosen.target).ok()?, chosen.lease)));
            let Some((peer, lease)) = chosen else {
                // No future was polled yet, so no backend was contacted.
                audit.aggregate = Some("failed:backend".into());
                audit.aggregate_failed = Some(0);
                self.metrics.aggregate("refused");
                drop(pending);
                drop(reserved);
                return aggregate_error(s, 502, AGGREGATE_FAILED, cors, None).await;
            };
            let ask = Ask {
                connector: self.connector.clone(),
                trust: self.trust.clone(),
                client: client.clone(),
                backend: backend.clone(),
                peer,
                lease,
                host: host.clone(),
                trace: trace.clone(),
                max_bytes: aggregate.max_bytes,
                now_ms: self.trust.now_ms(),
                metrics: self.metrics.clone(),
            };
            pending.push(Box::pin(async move {
                // All backends start together, and the load check keeps
                // `backend-timeout` at or below `timeout`. So `until` is
                // never the earlier of the two today. It is kept for the
                // day that a backend can start late, and no test can tell
                // the two apart.
                let limit = until.min(tokio::time::Instant::now() + wait);
                let answer = tokio::time::timeout_at(limit, one(ask))
                    .await
                    .unwrap_or(Err("timeout"));
                (index, answer)
            }));
        }
        // A client that goes away cancels its fan out, and the reservation
        // with it. Pingora tells it on every platform while nothing is read
        // or written: the end of an HTTP/1.1 connection, also of its sending
        // half alone, a byte after the request, or the reset or the end of
        // an HTTP/2 stream. Whatever it reports, nobody waits for the
        // answer.
        let answers = {
            let fanout = all(pending);
            tokio::pin!(fanout);
            tokio::select! {
                biased;
                answers = &mut fanout => Some(answers),
                _ = s.read_body_or_idle(true) => None,
            }
        };
        let Some(mut answers) = answers else {
            drop(reserved);
            audit.aggregate = Some("abandoned".into());
            self.metrics.aggregate("abandoned");
            s.set_keepalive(None);
            return Ok(());
        };
        answers.sort_by_key(|(index, _)| *index);
        // Each body is checked here and not while it is read, one after
        // another, and the runtime gets its turn in between: the check of
        // a body is work without a pause, and this worker has other
        // requests.
        let mut bodies = Vec::with_capacity(answers.len());
        let (mut failed, mut timed_out) = (0u8, false);
        for (_, answer) in answers {
            let answer = match answer {
                Ok(fetched) => {
                    // Checked, not parsed: the text goes into the combined
                    // answer as it came.
                    let checked =
                        crate::aggregate::value(&fetched.body, aggregate.max_bytes).map(|_| ());
                    // A connection that gave a body that was refused is
                    // not used again.
                    fetched.back.settle(checked.is_ok(), wait).await;
                    tokio::task::yield_now().await;
                    checked.map(|()| fetched.body)
                }
                Err(reason) => Err(reason),
            };
            self.metrics.aggregate_backend(match answer {
                Ok(_) => "ok",
                Err("timeout") => "timeout",
                Err(_) => "error",
            });
            failed += u8::from(answer.is_err());
            timed_out |= matches!(answer, Err("timeout"));
            bodies.push(answer.ok());
        }
        audit.aggregate_failed = Some(failed);
        let combined = crate::aggregate::answer(aggregate, bodies);
        // What is left is one body within `max-total-bytes`, or none. The
        // reservation does not wait for a client that reads slowly or not
        // at all, and the write has its own limit.
        drop(reserved);
        let written = match combined {
            Ok(crate::aggregate::Answer::Complete(body)) => {
                audit.aggregate = Some("complete".into());
                self.metrics.aggregate("applied");
                within(total, aggregate_answer(s, body, false, cors)).await
            }
            Ok(crate::aggregate::Answer::Partial(body)) => {
                audit.aggregate = Some("partial".into());
                self.metrics.aggregate("partial");
                within(total, aggregate_answer(s, body, true, cors)).await
            }
            Ok(crate::aggregate::Answer::Failed) if timed_out => {
                audit.aggregate = Some("failed:timeout".into());
                self.metrics.aggregate("failed");
                within(
                    total,
                    aggregate_error(s, 504, AGGREGATE_TIMED_OUT, cors, None),
                )
                .await
            }
            Ok(crate::aggregate::Answer::Failed) => {
                audit.aggregate = Some("failed:backend".into());
                self.metrics.aggregate("failed");
                within(total, aggregate_error(s, 502, AGGREGATE_FAILED, cors, None)).await
            }
            Err(reason) => {
                audit.aggregate = Some(format!("failed:{reason}"));
                self.metrics.aggregate("failed");
                within(total, aggregate_error(s, 502, AGGREGATE_FAILED, cors, None)).await
            }
        };
        if written.is_err() {
            s.set_keepalive(None);
        }
        written
    }
}

/// The write of an answer that is ready, within `limit`. Pingora 0.9.1 has
/// a write timeout for the session, and it covers the body but not the head
/// of an HTTP/1.1 answer. This covers both, for both protocols.
async fn within(limit: Duration, write: impl Future<Output = Result<()>>) -> Result<()> {
    match tokio::time::timeout(limit, write).await {
        Ok(written) => written,
        Err(_) => Error::e_explain(
            ErrorType::WriteTimedout,
            "the client did not take the aggregate answer in time",
        ),
    }
}

/// Sends a held part of an answer and then the rest as it comes.
async fn pass_on(
    s: &mut Session,
    mut header: pingora::http::ResponseHeader,
    held: Vec<u8>,
    mut upstream: pingora::protocols::http::client::HttpSession,
) -> Result<()> {
    header.insert_header("transfer-encoding", "chunked")?;
    for name in ["content-length", "connection", "keep-alive"] {
        header.remove_header(name);
    }
    crate::trace::stamp(s, &mut header);
    s.write_response_header(Box::new(header), false).await?;
    s.write_response_body(Some(held.into()), false).await?;
    while let Some(chunk) = upstream.read_response_body().await? {
        s.write_response_body(Some(chunk), false).await?;
    }
    s.write_response_body(None, true).await?;
    upstream.shutdown().await;
    Ok(())
}

/// The fixed answer to a refused transformation, without upstream detail.
const REFUSED_BODY: &str = r#"{"error":"response transformation refused"}"#;

/// The answer for a response that the response rules refused, with what
/// the proxy owes the client on any answer.
async fn refused(s: &mut Session, more: impl FnOnce(&mut ResponseHeader)) -> Result<()> {
    crate::trace::error_with(s, STATUS_RESPONSE_REFUSED, bytes::Bytes::new(), more).await
}

async fn refuse(s: &mut Session, more: impl FnOnce(&mut ResponseHeader)) -> Result<()> {
    let mut header = ResponseHeader::build(STATUS_RESPONSE_REFUSED, None)?;
    header.insert_header("content-type", "application/json")?;
    header.insert_header("content-length", REFUSED_BODY.len().to_string())?;
    crate::trace::stamp(s, &mut header);
    more(&mut header);
    s.write_response_header(Box::new(header), false).await?;
    s.write_response_body(Some(REFUSED_BODY.into()), true).await
}

const AGGREGATE_FAILED: &str = r#"{"error":"aggregation failed"}"#;
const AGGREGATE_TIMED_OUT: &str = r#"{"error":"aggregation timed out"}"#;
const AGGREGATE_ONLY_GET: &str = r#"{"error":"aggregation takes only GET"}"#;
const AGGREGATE_NO_BODY: &str = r#"{"error":"aggregation takes no request body"}"#;
const AGGREGATE_BUSY: &str = r#"{"error":"aggregation is busy"}"#;
const AGGREGATE_LONG_HEADER: &str = r#"{"error":"aggregation header too long"}"#;

/// A request whose pool has no place left. No backend was asked and the
/// answer has the reason `UPSTREAM_OVERLOAD`. The client connection stays
/// open when the request was read to its end, as for `INSPECT_OVERLOAD`.
async fn upstream_overload(s: &mut Session) -> Result<()> {
    let mut resp = ResponseHeader::build(503, Some(2))?;
    resp.insert_header("content-length", "0")?;
    resp.insert_header("retry-after", "1")?;
    crate::trace::stamp(s, &mut resp);
    if s.is_body_done() {
        s.write_response_header(Box::new(resp), false).await?;
        s.write_response_body(Some(bytes::Bytes::new()), true).await
    } else {
        s.set_keepalive(None);
        s.write_response_header(Box::new(resp), true).await
    }
}

/// Counts an outlier change and writes the line of a state change. Only
/// the pool and the address are logged, and only when an endpoint changes
/// between usable and ejected.
fn note_outlier(metrics: &Metrics, lease: &crate::upstream::pools::Lease, change: Option<Change>) {
    let Some(change) = change else { return };
    if let Some(cause) = change.metric_cause() {
        metrics.upstream_ejected(lease.pool_name(), cause);
    }
    if let (Some(state), Some(address)) = (change.log_state(), lease.address()) {
        eprintln!(
            "upstream {} endpoint {address} is {state}",
            lease.pool_name()
        );
    }
}

/// The most bytes of one client header that a backend gets, all lines of
/// the header together.
const MAX_FORWARDED_VALUE: usize = 8192;

/// The bytes that the client sent under one header name.
fn forwarded_bytes(headers: &http::HeaderMap, name: &str) -> usize {
    headers
        .get_all(name)
        .iter()
        .fold(0usize, |sum, value| sum.saturating_add(value.len()))
}

/// The reservation of one fan out, and its part of the gauge. Both are
/// given back when it is dropped: before the answer is written, at an
/// error, or when the client left and the fan out was cancelled.
struct Reserved {
    _permit: tokio::sync::OwnedSemaphorePermit,
    gauge: prometheus::IntGauge,
    bytes: i64,
}

impl Reserved {
    fn new(
        permit: tokio::sync::OwnedSemaphorePermit,
        gauge: prometheus::IntGauge,
        kibibytes: u32,
    ) -> Self {
        let bytes = i64::from(kibibytes) * 1024;
        gauge.add(bytes);
        Self {
            _permit: permit,
            gauge,
            bytes,
        }
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        self.gauge.sub(self.bytes);
    }
}

/// A fixed answer of an aggregate route. It never has anything of a backend.
/// No cache keeps it: it is about one moment, and on a route with
/// credentials about one client. It is decorated as every answer of a route
/// with `cors` is, so that a page of an allowed origin can read the status.
async fn aggregate_error(
    s: &mut Session,
    status: u16,
    body: &'static str,
    cors: Option<&arkgate_engine::ir::Cors>,
    retry: Option<&'static str>,
) -> Result<()> {
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("content-type", "application/json")?;
    header.insert_header("content-length", body.len().to_string())?;
    header.insert_header("cache-control", "no-store")?;
    if status == 405 {
        header.insert_header("allow", "GET")?;
    }
    if let Some(retry) = retry {
        header.insert_header("retry-after", retry)?;
    }
    if let Some(c) = cors {
        crate::cors::decorate(c, &s.req_header().headers, &mut header)?;
    }
    crate::trace::stamp(s, &mut header);
    s.write_response_header(Box::new(header), false).await?;
    s.write_response_body(Some(body.into()), true).await
}

/// The answer of an aggregate route. No header of a backend is copied: they
/// describe one answer, not this one, and a `Set-Cookie` of one backend
/// under the address of the aggregate would be sent to all of them.
async fn aggregate_answer(
    s: &mut Session,
    body: Vec<u8>,
    partial: bool,
    cors: Option<&arkgate_engine::ir::Cors>,
) -> Result<()> {
    let mut header = ResponseHeader::build(200, None)?;
    header.insert_header("content-type", "application/json")?;
    header.insert_header("content-length", body.len().to_string())?;
    // One answer for several origins may be for one client.
    header.insert_header("cache-control", "no-store")?;
    header.insert_header(
        "x-arkgate-aggregate",
        if partial { "partial" } else { "complete" },
    )?;
    if let Some(c) = cors {
        crate::cors::decorate(c, &s.req_header().headers, &mut header)?;
    }
    crate::trace::stamp(s, &mut header);
    s.write_response_header(Box::new(header), false).await?;
    s.write_response_body(Some(bytes::Bytes::from(body)), true)
        .await
}

/// The body of one backend as it came, not checked yet, and the connection
/// that it came over.
struct Fetched {
    body: Vec<u8>,
    back: Back,
}

/// A connection to a backend whose answer was read to its end.
struct Back {
    connector: Arc<pingora::connectors::http::Connector>,
    upstream: pingora::protocols::http::client::HttpSession,
    peer: HttpPeer,
}

impl Back {
    /// Goes back into the pool when the body was taken, and is closed when
    /// it was refused.
    async fn settle(mut self, taken: bool, limit: Duration) {
        if taken {
            self.connector
                .release_http_session(self.upstream, &self.peer, Some(UPSTREAM_IDLE))
                .await;
        } else {
            // The end of a TLS connection is a write. One that does not
            // get through in time is dropped, which closes it too.
            let _ = tokio::time::timeout(limit, self.upstream.shutdown()).await;
        }
    }
}

/// What one backend request is made from.
struct Ask {
    connector: Arc<pingora::connectors::http::Connector>,
    trust: Arc<crate::upstream::Trust>,
    client: Arc<pingora::http::RequestHeader>,
    backend: arkgate_engine::ir::AggregateBackend,
    peer: HttpPeer,
    /// The place on an endpoint of a pool, for as long as this request
    /// runs.
    lease: Option<crate::upstream::pools::Lease>,
    host: Arc<str>,
    trace: Arc<str>,
    max_bytes: u64,
    /// The clock of the request, for the outlier state of the pool.
    now_ms: u64,
    metrics: Metrics,
}

/// One backend answer, before it is checked and combined.
type BackendAnswer = std::result::Result<Fetched, &'static str>;
type BackendFuture = Pin<Box<dyn Future<Output = (usize, BackendAnswer)> + Send>>;

/// Waits for every future at once in this task. There is no `futures`
/// dependency, and work of the same runtime needs no spawn.
async fn all(mut pending: Vec<BackendFuture>) -> Vec<(usize, BackendAnswer)> {
    let mut done = Vec::new();
    while !pending.is_empty() {
        std::future::poll_fn(|cx| {
            let mut waiting = Vec::with_capacity(pending.len());
            for mut future in std::mem::take(&mut pending) {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => done.push(value),
                    std::task::Poll::Pending => waiting.push(future),
                }
            }
            pending = waiting;
            if pending.is_empty() {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;
    }
    done
}

/// One backend request of an aggregate route: a GET of the target, made from
/// the policy and the listed headers alone, read within the limits.
async fn one(ask: Ask) -> BackendAnswer {
    let Ask {
        connector,
        trust,
        client,
        backend,
        peer,
        lease,
        host,
        trace,
        max_bytes,
        now_ms,
        metrics,
    } = ask;
    let (mut upstream, _) = match connector.get_http_session(&peer).await {
        Ok(session) => session,
        Err(_) => {
            if let Some(lease) = lease.as_ref() {
                let change = lease.outcome_connect_failed(now_ms);
                note_outlier(&metrics, lease, change);
            }
            return Err("backend");
        }
    };
    // No byte goes to a TLS upstream over less than TLS 1.2.
    trust
        .admit(&peer, upstream.digest())
        .map_err(|_| "backend")?;
    let mut request = pingora::http::RequestHeader::build("GET", backend.path.as_bytes(), None)
        .map_err(|_| "backend")?;
    request.set_version(http::Version::HTTP_11);
    if !host.is_empty() {
        request
            .insert_header("host", &*host)
            .map_err(|_| "backend")?;
    }
    // Only what a public fetch carries, and nothing about who the client is
    // beyond the address that the proxy already trusts.
    for name in ["accept", "accept-language", "user-agent"] {
        for value in client.headers.get_all(name) {
            request
                .append_header(name, value.clone())
                .map_err(|_| "backend")?;
        }
    }
    if let Some(value) = client.headers.get("x-arkgate-client-ip") {
        request
            .insert_header("x-arkgate-client-ip", value.clone())
            .map_err(|_| "backend")?;
    }
    request
        .insert_header("accept-encoding", "identity")
        .map_err(|_| "backend")?;
    // One ID for every backend and for the client answer.
    if !trace.is_empty() {
        request
            .insert_header(crate::trace::HEADER, &*trace)
            .map_err(|_| "backend")?;
    }
    for name in &backend.forward_headers {
        let header = http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| "backend")?;
        for value in client.headers.get_all(&header) {
            request
                .append_header(header.clone(), value.clone())
                .map_err(|_| "backend")?;
        }
    }
    upstream
        .write_request_header(Box::new(request))
        .await
        .map_err(|_| "backend")?;
    upstream
        .finish_request_body()
        .await
        .map_err(|_| "backend")?;
    match read_answer(&mut upstream, max_bytes).await {
        // `response_done` cannot be false here with Pingora 0.9.1: the
        // body was read until `read_response_body` gave `None`, which is
        // when its reader is done, and `HttpSession::reuse` of the HTTP/1
        // client refuses on its own a connection whose body is not whole
        // or that has bytes after it. So no test tells this check from its
        // absence. It stays, because the pool must not depend on that.
        Ok(body) if upstream.response_done() => {
            if let Some(lease) = lease.as_ref() {
                let change = lease.outcome_response(200, now_ms);
                note_outlier(&metrics, lease, change);
            }
            Ok(Fetched {
                body,
                back: Back {
                    connector,
                    upstream,
                    peer,
                },
            })
        }
        answer => {
            // A half read answer must not go back into the pool.
            upstream.shutdown().await;
            Err(answer.err().unwrap_or("backend"))
        }
    }
}

/// Reads one answer of a backend: the head, then the body within the limit.
async fn read_answer(
    upstream: &mut pingora::protocols::http::client::HttpSession,
    max_bytes: u64,
) -> std::result::Result<Vec<u8>, &'static str> {
    // An interim answer such as 103 is not the answer. 101 is final.
    let mut interim = 0;
    loop {
        upstream
            .read_response_header()
            .await
            .map_err(|_| "backend")?;
        let status = upstream
            .response_header()
            .map(|header| header.status.as_u16())
            .unwrap_or(0);
        if !(100..200).contains(&status) || status == 101 {
            break;
        }
        // The design allows 16 interim answers. The answer itself is not
        // one of them.
        interim += 1;
        if interim > MAX_INTERIM {
            return Err("backend");
        }
    }
    let header = upstream.response_header().cloned().ok_or("backend")?;
    if header.status.as_u16() != 200 {
        return Err("status");
    }
    let mut kinds = header.headers.get_all("content-type").iter();
    let kind = match (kinds.next(), kinds.next()) {
        (Some(kind), None) => kind.to_str().ok(),
        _ => None,
    }
    .ok_or("type")?;
    let kind = kind.split(';').next().unwrap_or("").trim();
    if !(kind.eq_ignore_ascii_case("application/json")
        || kind.to_ascii_lowercase().ends_with("+json"))
    {
        return Err("type");
    }
    if header
        .headers
        .get("content-encoding")
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err("encoding");
    }
    let declared = framing(&header.headers)?;
    // A body that cannot fit is refused before a byte of it is read: an
    // upstream that never sends it must not hold the request.
    if declared.is_some_and(|length| length > max_bytes) {
        return Err("size");
    }
    let mut body = Vec::new();
    while let Some(chunk) = upstream.read_response_body().await.map_err(|_| "backend")? {
        body.extend_from_slice(&chunk);
        if body.len() as u64 > max_bytes {
            return Err("size");
        }
    }
    // With Pingora 0.9.1 this cannot differ. `framing` takes a length of
    // ASCII digits only, and Pingora reads the same header as the same
    // number, gives exactly that many bytes, and reports an error when the
    // connection ends before them (`v1/body.rs`, "prematurely closed"). So
    // no answer of a backend reaches this line with another length, and no
    // test tells the check from its absence. It stays for a reader that
    // would ever count another way.
    if declared.is_some_and(|length| length != body.len() as u64) {
        return Err("framing");
    }
    Ok(body)
}

/// The length that an answer declares, or `None` for chunks. An end that is
/// not sure is refused: the end of a connection is not the end of a body.
fn framing(headers: &http::HeaderMap) -> std::result::Result<Option<u64>, &'static str> {
    let encodings = headers.get_all("transfer-encoding").iter().next_back();
    let last = match encodings.map(|line| line.to_str()) {
        Some(line) => Some(
            line.map_err(|_| "framing")?
                .rsplit(',')
                .next()
                .unwrap_or(""),
        ),
        None => None,
    };
    let mut lengths = headers.get_all("content-length").iter();
    match (last, lengths.next(), lengths.next()) {
        (Some(last), None, _) if last.trim().eq_ignore_ascii_case("chunked") => Ok(None),
        (None, Some(length), None) => {
            let length = length.to_str().map_err(|_| "framing")?;
            if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
                return Err("framing");
            }
            length.parse().map(Some).map_err(|_| "framing")
        }
        _ => Err("framing"),
    }
}

/// Status sent to the client in place of a response that the response rules
/// refuse, or that was too large to inspect on a route that blocks those.
const STATUS_RESPONSE_REFUSED: u16 = 502;

#[async_trait::async_trait]
impl ProxyHttp for Proxy {
    type CTX = Context;
    fn new_ctx(&self) -> Context {
        Context {
            start: Instant::now(),
            inspection: None,
            audit: None,
            authorized: None,
            response: None,
            cors_route: None,
            lease: None,
            chosen: None,
            overload: None,
            denied: None,
            retrying: false,
            upstream_answer: false,
            flow: None,
            ws: Default::default(),
            grpc: None,
            tail: None,
            tap: None,
            watch: None,
            _open: self.open.enter(),
        }
    }

    /// The deadline of the request head ends as soon as the head is parsed.
    fn init_downstream_modules(&self, modules: &mut pingora::modules::http::HttpModules) {
        // What Pingora adds by default, and the compression of routes.
        modules
            .add_module(pingora::modules::http::compression::ResponseCompressionBuilder::enable(0));
        crate::compress::register(modules, self.metrics.compression());
    }

    async fn early_request_filter(&self, _: &mut Session, _: &mut Context) -> Result<()> {
        crate::head::head_done();
        Ok(())
    }

    async fn request_filter(&self, s: &mut Session, ctx: &mut Context) -> Result<bool> {
        if client_gone(s) {
            self.metrics.abandoned();
            s.set_keepalive(None);
            return Ok(true);
        }
        let trace = crate::trace::begin(s);
        let Some(peer) = s.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()) else {
            crate::trace::error(s, 400, bytes::Bytes::new()).await?;
            return Ok(true);
        };
        let snapshot = self.live.get();
        let mode = self.listener.mode;
        let a = ctx
            .audit
            .insert(AuditRecord::start(mode, peer, snapshot.version.clone()));
        a.trace = trace;
        a.trace_context = crate::trace::context(s);
        a.describe(
            s.req_header(),
            self.config.log_details,
            &self.config.log_headers,
        );
        // A listener with a client CA requires successful verification at handshake.
        let inspection =
            ctx.inspection
                .insert(Inspection::new(snapshot, mode, self.listener.ca.is_some()));
        inspection.keys = self.keys.clone();
        inspection.governor = Some(self.governor.clone());
        inspection.behavior = Some(self.behavior.clone());
        inspection.scoring = Some(self.scoring.clone());
        // What the connection of the request looks like, when
        // this proxy accepted it with TLS.
        let noted = s.digest().and_then(|digest| digest.ssl_digest.as_ref());
        let noted = noted.and_then(|digest| crate::shape::Connection::of(digest));
        inspection.connection = noted.map(crate::shape::Connection::shapes);
        inspection.offers_h2 = self.listener.http2 && self.listener.cert.is_some();
        let decision = inspection.inspect(s, a).await?;
        // A request that a lure caught: the word of its path
        // says whether it was made for this client. The rule has run in
        // either mode, so the reason goes where the rule put its own.
        let lured = |reason: &arkgate_engine::ReasonCode| reason.as_str() == crate::lure::REASON;
        let caught = decision.reasons.iter().any(lured);
        let noted = decision.shadow_reasons.iter().any(lured);
        let shared = (caught || noted) && {
            let lures = &inspection.snapshot.engine.policy().lures;
            let (path, now) = (s.req_header().uri.path(), crate::snapshot::now());
            crate::lure::read(lures, path, a.client, now) == crate::lure::Word::Other
        };
        ctx.authorized = enforce::apply(
            s,
            decision,
            a,
            &self.config,
            &self.listener,
            &inspection.snapshot,
            enforce::Extra {
                // A limit of the route, or a budget of prompts.
                retry_after: (inspection.retry_after.get().copied())
                    .or(a.prompt.as_ref().and_then(|record| record.retry)),
                headers: inspection.answer_headers.get().cloned().unwrap_or_default(),
            },
        )
        .await?;
        if shared {
            let list = if caught {
                &mut a.reasons
            } else {
                &mut a.shadow_reasons
            };
            list.push(crate::lure::REASON_SHARED.into());
        }
        // The side of a split is chosen here, after every inspection and
        // rule, so it never changes what is inspected.
        crate::upstream::assign::settle(
            &self.trust,
            &self.config,
            &inspection.snapshot.upstreams,
            a,
            &mut ctx.authorized,
            inspection.subject.get().map(crate::auth::Subject::as_bytes),
        );
        // An allowed request on a route that inspects responses holds the
        // response back. A diverted request goes to a decoy and is not held.
        if let Some(peer) = ctx.authorized
            && a.decision != "divert"
        {
            let policy = inspection.snapshot.engine.policy();
            // A request under a guard of a flow that is on no step. It is decided here, where a step is: every other
            // decision has allowed the request, and nothing has answered
            // it or taken a place for it yet. This also covers a request
            // that matches no route on a listener with a fixed upstream.
            if let Some(&flow) = inspection.outside.get() {
                match self.flows.outside(policy, flow, a) {
                    crate::flow::Decision::Go(_) | crate::flow::Decision::Shadow => {}
                    crate::flow::Decision::Refuse(status) => {
                        ctx.authorized = None;
                        let grpc = policy
                            .routes
                            .iter()
                            .find(|r| Some(&r.id) == a.route.as_ref())
                            .is_some_and(|r| r.grpc.is_some());
                        if grpc && crate::grpc::is_call(s.req_header()) {
                            crate::grpc::refuse(s, status).await?;
                        } else {
                            let refusal = crate::face::Refusal::status(status);
                            crate::face::refuse(s, policy, a, refusal).await?;
                        }
                        return Ok(true);
                    }
                    crate::flow::Decision::Decoy(status) => {
                        let decoy = policy
                            .flows
                            .get(flow)
                            .and_then(|flow| flow.decoy.as_deref())
                            .unwrap_or("");
                        ctx.authorized =
                            enforce::decoy(s, a, &self.config, &inspection.snapshot, decoy, status)
                                .await?;
                        return Ok(ctx.authorized.is_none());
                    }
                }
            }
            let Some((index, route)) = policy
                .routes
                .iter()
                .enumerate()
                .find(|(_, r)| Some(&r.id) == a.route.as_ref())
            else {
                // A fixed listener can reach an upstream on a path that the
                // policy has no route for. It still takes a place in a pool.
                if self
                    .reserve_pool(s, a, &mut ctx.lease, &mut ctx.chosen, peer)
                    .await?
                    .is_none()
                {
                    return Ok(true);
                }
                return Ok(false);
            };
            // A step of a sequence flow. Every other decision has
            // allowed the request by now, and nothing has answered it or
            // taken a place for it yet. The step is read from the program
            // of the snapshot that chose the route, in every listener mode.
            if let Some(place) = inspection.snapshot.flows.place(index) {
                let subject = inspection.subject.get();
                let now = crate::snapshot::now();
                // The body, for a step that reads a value from it, and only
                // for a request that can still pass: nobody holds a place
                // for a body that the rule would refuse anyway.
                let body = route
                    .body
                    .as_ref()
                    .filter(|_| crate::flow::wants_body(policy, place));
                let mut data = None;
                let mut admitted = false;
                let mut local = None;
                if let Some(body) = body {
                    let headers = &s.req_header().headers;
                    let probe = crate::flow::Request {
                        client: a.client,
                        method: &s.req_header().method,
                        headers,
                        body: crate::flow::BodyState::NotRead,
                    };
                    if self.flows.admits(policy, place, &probe, subject, now) {
                        admitted = true;
                        let enforce = policy
                            .flows
                            .get(usize::from(place.flow))
                            .is_some_and(|flow| flow.mode == arkgate_engine::Mode::Enforce);
                        match crate::flow::read_body(s, inspection, body, enforce).await {
                            crate::flow::BodyRead::Data(bytes) => data = Some(bytes),
                            // Bytes of the body may be gone from what the
                            // upstream would get, or no place is free:
                            // answered below, never forwarded, no strike.
                            read @ (crate::flow::BodyRead::ReplayLimit
                            | crate::flow::BodyRead::Busy) => local = Some(read),
                            crate::flow::BodyRead::Unusable => {}
                        }
                    }
                }
                if let Some(read) = local
                    && let Some(status) =
                        crate::flow::refuse_body(policy, &self.flows, place, a, &read)
                {
                    ctx.authorized = None;
                    if route.grpc.is_some() && crate::grpc::is_call(s.req_header()) {
                        crate::grpc::refuse(s, status).await?;
                    } else {
                        let refusal = crate::face::Refusal::status(status);
                        crate::face::refuse(s, policy, a, refusal).await?;
                    }
                    return Ok(true);
                }
                let request = crate::flow::Request {
                    client: a.client,
                    method: &s.req_header().method,
                    headers: &s.req_header().headers,
                    body: match (body, data.as_deref()) {
                        (Some(policy), Some(data)) => {
                            crate::flow::BodyState::Read(crate::flow::Body { policy, data })
                        }
                        // The step asked for a body and the rule would have
                        // refused the request without it: nobody read it.
                        (Some(_), None) if !admitted => crate::flow::BodyState::NotRead,
                        _ => crate::flow::BodyState::Unusable,
                    },
                };
                let mut decision = self.flows.check(policy, place, &request, subject, now, a);
                // A step that all replicas count or run once asks the store
                // of a global flow. No other request waits here.
                if let crate::flow::Decision::Go(pending) = decision {
                    decision = self.flows.shared(policy, pending, now, a).await;
                }
                match decision {
                    crate::flow::Decision::Go(pending) => ctx.flow = Some(pending),
                    crate::flow::Decision::Shadow => {}
                    crate::flow::Decision::Refuse(status) => {
                        // The grant of `enforce::apply` ends here: nothing
                        // after this line may reach the upstream.
                        ctx.authorized = None;
                        if route.grpc.is_some() && crate::grpc::is_call(s.req_header()) {
                            crate::grpc::refuse(s, status).await?;
                        } else {
                            let refusal = crate::face::Refusal::status(status);
                            crate::face::refuse(s, policy, a, refusal).await?;
                        }
                        return Ok(true);
                    }
                    crate::flow::Decision::Decoy(status) => {
                        // A refused request goes to the honeypot of the
                        // flow, as a diverted one does. No ticket is
                        // issued from its answer: `ctx.flow` stays empty.
                        let decoy = policy
                            .flows
                            .get(usize::from(place.flow))
                            .and_then(|flow| flow.decoy.as_deref())
                            .unwrap_or("");
                        ctx.authorized =
                            enforce::decoy(s, a, &self.config, &inspection.snapshot, decoy, status)
                                .await?;
                        return Ok(ctx.authorized.is_none());
                    }
                }
            }
            // An answer of a route that gives objects is copied as the
            // client gets it and read after that. A gateway
            // listener counts nothing, and an answer to HEAD has no body.
            let gives = policy.given.as_ref().and_then(|given| given.route(index));
            if let Some(given) = policy.given.as_ref()
                && gives.is_some_and(|node| !node.gives.is_empty())
                && mode != crate::ListenerMode::Gateway
                && s.req_header().method != http::Method::HEAD
                && self.behavior.given.active()
            {
                ctx.tap = Some(crate::given::Tap::new(given.max_bytes));
            }
            // The answer of a route that takes a prompt is counted for
            // its client and searched for the marks of the policy, under the same conditions.
            if let Some(node) = policy.prompts.as_ref()
                && let Some(taken) = node.route(index)
                && mode != crate::ListenerMode::Gateway
                && s.req_header().method != http::Method::HEAD
                && self.behavior.prompts.active()
            {
                let listed = self.behavior.prompts.listed();
                ctx.watch = Some(crate::prompt::Watch::new(node, taken, listed));
            }
            // Retain only an index into this request's immutable snapshot.
            let cors = route
                .cors
                .as_deref()
                .filter(|_| mode != crate::ListenerMode::Waf);
            if cors.is_some() {
                ctx.cors_route = std::num::NonZeroUsize::new(index + 1);
            }
            if let Some(compress) = route
                .compress
                .as_ref()
                .filter(|_| mode != crate::ListenerMode::Waf)
            {
                crate::compress::plan(s, compress);
            }
            let transform = route
                .transform
                .clone()
                .filter(|_| mode != crate::ListenerMode::Waf);
            let settings = route
                .crs
                .as_ref()
                .filter(|settings| settings.inspect_responses)
                .cloned();
            // With the whole request in hand the response is fetched here,
            // so that a refused response gets a status of its own. A request
            // body that is still arriving goes through the proxy flow, where
            // a refused response can only be cut off. So does a request for
            // another protocol on a route that only transforms: the fetch
            // cannot carry what follows a 101.
            // The cache, after everything that can refuse the request.
            let mut store = None;
            if let Some(cache) = route
                .cache
                .as_ref()
                .filter(|_| mode != crate::ListenerMode::Waf)
            {
                // A body that was read for inspection goes to the upstream
                // and is not in the key. Over HTTP/2 it needs no header
                // that would say so.
                let read = s.get_retry_buffer().is_some_and(|body| !body.is_empty());
                let whole = !read && (s.is_body_done() || s.is_body_empty());
                let req = s.req_header();
                match crate::cache::bypass(req, &cache.vary, cors.is_some()) {
                    Some(cause) => a.cache = Some(format!("bypass:{cause}")),
                    None if !whole => {
                        a.cache = Some("bypass:body".into());
                    }
                    None => {
                        let host = crate::strict::request_host(req).unwrap_or("");
                        let version = inspection.snapshot.version.as_bytes();
                        let key = crate::cache::key(version, &route.id, host, req, &cache.vary);
                        if let Some(found) = self.cache.get(&key, Instant::now()) {
                            a.cache = Some("hit".into());
                            self.hit(s, &found, cors).await?;
                            return Ok(true);
                        }
                        a.cache = Some("miss".into());
                        store = Some((cache, key));
                    }
                }
            }
            // The aggregate, after everything that can refuse the request.
            if let Some(aggregate) = route
                .aggregate
                .as_ref()
                .filter(|_| mode != crate::ListenerMode::Waf)
            {
                if s.req_header().method != http::Method::GET {
                    a.aggregate = Some("failed:method".into());
                    a.aggregate_failed = Some(0);
                    self.metrics.aggregate("refused");
                    aggregate_error(s, 405, AGGREGATE_ONLY_GET, cors, None).await?;
                    return Ok(true);
                }
                // A body is in no sub-request, and some upstreams answer
                // from it.
                let read = s.get_retry_buffer().is_some_and(|body| !body.is_empty());
                if read || !(s.is_body_done() || s.is_body_empty()) {
                    a.aggregate = Some("failed:body".into());
                    a.aggregate_failed = Some(0);
                    self.metrics.aggregate("refused");
                    aggregate_error(s, 400, AGGREGATE_NO_BODY, cors, None).await?;
                    return Ok(true);
                }
                let carried = (
                    !policy.flows.is_empty(),
                    policy.scoring.as_ref().is_some_and(|b| b.asks_work()),
                    policy.agents.as_ref(),
                );
                self.aggregate(
                    s,
                    a,
                    aggregate,
                    &inspection.snapshot.upstreams,
                    cors,
                    carried,
                )
                .await?;
                return Ok(true);
            }
            let tunnel = settings.is_none() && s.is_upgrade_req();
            let whole = s.is_body_done() || s.is_body_empty();
            // The place on an endpoint of a pool is taken here, before
            // Pingora chooses the upstream, so that a pool at its limit
            // answers 503 and keeps the connection when the request was
            // read to its end. It is held until the answer is with the
            // client, the fetch ends another way, or the context drops.
            let Some(target) = self
                .reserve_pool(s, a, &mut ctx.lease, &mut ctx.chosen, peer)
                .await?
            else {
                return Ok(true);
            };
            if (settings.is_some() || transform.is_some() || store.is_some()) && !tunnel && whole {
                self.fetch(
                    s,
                    a,
                    target,
                    ResponseRules {
                        settings: settings.as_ref(),
                        transform: transform.as_ref(),
                        cache: store,
                        answered: &mut ctx.upstream_answer,
                        flow: ctx.flow.take(),
                        lease: ctx.lease.as_ref(),
                        tap: ctx.tap.as_mut(),
                        watch: ctx.watch.as_mut(),
                    },
                    &inspection.snapshot.engine,
                    cors,
                )
                .await?;
                return Ok(true);
            }
            if settings.is_some() || transform.is_some() {
                ctx.response = Some(Held {
                    settings,
                    transform,
                    status: 0,
                    headers: vec![],
                    body: vec![],
                    released: false,
                    refused: None,
                });
            }
        }
        Ok(ctx.authorized.is_none())
    }

    async fn request_body_filter(
        &self,
        s: &mut Session,
        body: &mut Option<bytes::Bytes>,
        _: bool,
        ctx: &mut Context,
    ) -> Result<()> {
        if let (Some(call), Some(data)) = (ctx.grpc.as_mut(), body.as_ref())
            && let Err(fault) = call.request(data)
        {
            if let Some(audit) = ctx.audit.as_mut() {
                audit.decision = "block";
                audit.reasons.push(fault.reason().into());
            }
            return Err(crate::grpc::stop(s, fault).await);
        }
        let route = ctx.inspection.as_ref().and_then(|inspection| {
            let id = ctx.audit.as_ref().and_then(|audit| audit.route.as_deref());
            crate::ws_tunnel::route(&inspection.snapshot.engine, id)
        });
        crate::ws_tunnel::filter(
            &mut ctx.ws,
            s,
            body,
            route,
            &self.metrics,
            ctx.audit.as_mut(),
        )
        .await
    }

    async fn upstream_request_filter(
        &self,
        _: &mut Session,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        // The upstream sees the rewrite, but the WAF, JWT and the audit
        // record saw the request as the client sent it. A diverted request
        // is isolated for the decoy and is not rewritten.
        if let Some(audit) = &ctx.audit
            && audit.decision != "divert"
            && let Some(inspection) = &ctx.inspection
            && let Some(rewrite) =
                crate::rewrite::route(&inspection.snapshot.engine, audit.route.as_deref())
        {
            crate::rewrite::apply(upstream_request, rewrite)?;
        }
        // A call on a gRPC route: the meter starts, and the upstream gets the
        // `te: trailers` that the protocol asks of every call.
        if let Some(inspection) = &ctx.inspection
            && let Some(limits) = crate::grpc::route(
                &inspection.snapshot.engine,
                ctx.audit.as_ref().and_then(|audit| audit.route.as_deref()),
            )
        {
            ctx.grpc = Some(crate::grpc::Call::new(limits));
            upstream_request.insert_header("te", "trailers")?;
        }
        // A route that inspects WebSocket messages does not offer extensions
        // to its upstream, so that no compression is negotiated. After the
        // rewrite, so that no rule of the route puts it back.
        if let Some(inspection) = &ctx.inspection
            && crate::ws_tunnel::route(
                &inspection.snapshot.engine,
                ctx.audit.as_ref().and_then(|audit| audit.route.as_deref()),
            )
            .is_some()
        {
            crate::ws_tunnel::strip_extensions(upstream_request);
        }
        // A body that will be transformed is asked for whole and as it is.
        // After the rewrite, so that no rule of the route puts these back.
        if ctx
            .response
            .as_ref()
            .is_some_and(|held| held.transform.is_some())
        {
            upstream_request.remove_header("range");
            upstream_request.remove_header("if-range");
            upstream_request.insert_header("accept-encoding", "identity")?;
        }
        // An answer that gives objects is read as it is, so the
        // upstream is asked for no encoding. A route with
        // `compress-response` still gives the client one.
        if ctx.tap.is_some() {
            upstream_request.insert_header("accept-encoding", "identity")?;
        }
        // The ticket of a sequence flow is between the client and the
        // proxy: no upstream gets it, on any route, a decoy included.
        if ctx
            .inspection
            .as_ref()
            .is_some_and(|i| !i.snapshot.engine.policy().flows.is_empty())
        {
            crate::flow::strip_request(upstream_request);
        }
        // Nor the proof of a stage that asks for work.
        if ctx.inspection.as_ref().is_some_and(|i| {
            let block = i.snapshot.engine.policy().scoring.as_ref();
            block.is_some_and(|b| b.asks_work())
        }) {
            crate::work::strip_request(upstream_request);
        }
        // Who signed the request: the upstream learns it from
        // the proxy alone, a decoy included.
        if let Some(inspection) = &ctx.inspection
            && let Some(agents) = inspection.snapshot.engine.policy().agents.as_ref()
        {
            let record = ctx.audit.as_ref().and_then(|audit| audit.agent.as_ref());
            crate::agent::forward(agents, upstream_request, record);
        }
        // An answer that is searched for a mark, is asked for
        // without an encoding.
        if ctx.watch.as_ref().is_some_and(|watch| watch.searches()) {
            upstream_request.remove_header("accept-encoding");
        }
        // The last filter before Pingora writes the request header. From
        // here on the request counts as sent, as in `fetch`. Pingora still
        // runs steps of its own between this filter and the write, and one
        // of them can fail, so a request can count as sent that never was.
        // That can only keep a step taken that the upstream never got,
        // never give back one that it did get.
        if let Some(flow) = ctx.flow.as_mut() {
            flow.sent();
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        // An answer with a status that the pool retries is dropped unread,
        // before anything of it reaches the client. The attempt ends with an
        // error that `error_while_proxy` marks for a retry.
        if !response.status.is_informational()
            && let Some(lease) = ctx.lease.as_ref()
        {
            let status = response.status.as_u16();
            let once = ctx.flow.as_ref().is_some_and(crate::flow::Pending::holds);
            let facts = retry::facts(session, once);
            let now = self.trust.now_ms();
            if !ctx.upstream_answer && lease.retry(Sent::Status(status), &facts, now) {
                let change = lease.outcome_response(status, now);
                note_outlier(&self.metrics, lease, change);
                return Error::e_explain(ErrorType::Custom(REASON_RETRY_STATUS), "retry status");
            }
        }
        // An upstream sends no client to another service: its `Alt-Svc` is
        // removed from every answer, an interim one too.
        crate::alt_svc::strip(response);
        // Only the proxy hands out a ticket: on every answer of an upstream,
        // an interim one and one of a decoy too.
        if ctx
            .inspection
            .as_ref()
            .is_some_and(|i| !i.snapshot.engine.policy().flows.is_empty())
        {
            crate::flow::strip_response(response);
        }
        if response.status == 101
            && let Some(inspection) = &ctx.inspection
            && crate::ws_tunnel::route(
                &inspection.snapshot.engine,
                ctx.audit.as_ref().and_then(|audit| audit.route.as_deref()),
            )
            .is_some()
        {
            crate::ws_tunnel::check_handshake(response, ctx.audit.as_mut())?;
        }
        if !response.status.is_informational() || response.status == 101 {
            let diverted = ctx
                .audit
                .as_ref()
                .is_some_and(|audit| audit.decision == "divert");
            if !diverted {
                ctx.upstream_answer = true;
                if let Some(tap) = ctx.tap.as_mut() {
                    tap.begin(response.status.as_u16(), &response.headers);
                }
                if let Some(watch) = ctx.watch.as_mut() {
                    watch.begin(&response.headers);
                }
                // The header of an answer of the upstream: the step of a
                // sequence flow completes here, before the client has it.
                if let (Some(inspection), Some(audit)) = (&ctx.inspection, ctx.audit.as_mut()) {
                    self.flows.complete(
                        inspection.snapshot.engine.policy(),
                        &mut ctx.flow,
                        response.status.as_u16(),
                        crate::snapshot::now(),
                        response,
                        &mut audit.flow,
                    );
                }
            }
            if let Some(lease) = ctx.lease.as_ref() {
                let change = lease.outcome_response(response.status.as_u16(), self.trust.now_ms());
                note_outlier(&self.metrics, lease, change);
            }
        }
        Ok(())
    }

    fn upstream_response_trailer_filter(
        &self,
        _: &mut Session,
        trailers: &mut http::HeaderMap,
        ctx: &mut Context,
    ) -> Result<()> {
        // The ticket of a sequence flow is the proxy's alone, in a header and
        // in the trailers of a call as well.
        if ctx
            .inspection
            .as_ref()
            .is_some_and(|i| !i.snapshot.engine.policy().flows.is_empty())
        {
            crate::flow::strip_trailers(trailers);
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        s: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        crate::trace::stamp(s, response);
        if !response.status.is_informational() {
            crate::alt_svc::advertise(self.alt_svc.as_ref(), response);
        }
        // An interim answer such as 103 is not the answer. It must not
        // decide anything about the one that follows.
        if let Some(held) = ctx
            .response
            .as_mut()
            .filter(|_| !response.status.is_informational() || response.status == 101)
        {
            held.status = response.status.as_u16();
            held.headers = response
                .headers
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
                .collect();
            let no_body = held.status == 101 || held.status == 204 || held.status == 304;
            if held.transform.is_some() && (no_body || s.req_header().method == http::Method::HEAD)
            {
                // Nothing to transform. The response rules still see the
                // status and the headers when the route has them.
                held.transform = None;
                if let Some(audit) = ctx.audit.as_mut() {
                    audit.transform = Some("skipped".into());
                }
            }
            if held.transform.is_none() && held.settings.is_none() {
                held.released = true;
            } else {
                if held.transform.is_some() {
                    if held.status == 206 {
                        held.refused = Some("range");
                    } else if response
                        .headers
                        .get("content-encoding")
                        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
                    {
                        held.refused = Some("encoding");
                    }
                    for name in ["etag", "content-md5", "digest"] {
                        response.remove_header(name);
                    }
                }
                // The body may end early, so its length cannot be promised.
                response.remove_header("content-length");
                response.insert_header("transfer-encoding", "chunked")?;
            }
        }
        if let Some(index) = ctx.cors_route
            && let Some(inspection) = &ctx.inspection
            && let Some(c) = inspection.snapshot.engine.policy().routes[index.get() - 1]
                .cors
                .as_deref()
        {
            crate::cors::decorate(c, &s.req_header().headers, response)?;
        }
        // The lures of the policy, in the final answer of the
        // upstream of the route. A honeypot answers as it answers, and an
        // answer that changes the protocol has no body to add to.
        if let (Some(inspection), Some(audit)) = (&ctx.inspection, &ctx.audit)
            && !response.status.is_informational()
            && audit.decision != "divert"
        {
            let lures = &inspection.snapshot.engine.policy().lures;
            if !lures.is_empty() {
                let (client, now) = (audit.client, crate::snapshot::now());
                crate::lure::stamp(lures, response, client, now);
                // A body that is held for its rules or a transformation
                // is sent with no length, which the plan leaves as it is.
                ctx.tail = crate::lure::plan(lures, s.req_header(), response, client, now);
            }
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Context,
    ) -> Result<Option<Duration>> {
        let wait = self.held_body_filter(session, body, end_of_stream, ctx)?;
        // The answer of a route that takes a prompt, before the
        // client has this part of it: with a mark of the policy in it the
        // answer ends here, when the policy says so.
        if let Some(watch) = ctx.watch.as_mut()
            && watch.push(body, end_of_stream)
        {
            if let Some(audit) = ctx.audit.as_mut() {
                audit.decision = "block";
                audit.reasons.push(crate::prompt::REASON_LEAK.into());
            }
            return Err(stop(crate::prompt::REASON_LEAK));
        }
        // What the client gets of an answer that gives objects:
        // one copy here, and everything else after the answer.
        if let (Some(tap), Some(chunk)) = (ctx.tap.as_mut(), body.as_ref()) {
            tap.push(chunk);
        }
        // The lures go behind the last byte that the client gets, after
        // every rule and transformation has had the body as it came.
        if end_of_stream && let Some(tail) = ctx.tail.take() {
            let mut whole = bytes::BytesMut::from(body.take().unwrap_or_default());
            whole.extend_from_slice(&tail);
            *body = Some(whole.freeze());
        }
        Ok(wait)
    }

    async fn upstream_peer(&self, _: &mut Session, ctx: &mut Context) -> Result<Box<HttpPeer>> {
        let Some(target) = ctx.authorized else {
            return Error::e_explain(ErrorType::HTTPStatus(403), "no forwarding decision");
        };
        // The first try uses the endpoint that `request_filter` chose. A
        // call for a retry gives the place of the try before back and
        // chooses a new endpoint.
        let target = if let Some(target) = ctx.chosen.take() {
            target
        } else {
            // An attempt that may be retried leaves its endpoints out. The
            // place of the attempt before is given back after the choice.
            let prior = ctx.lease.take();
            let resolved = match prior.as_ref().filter(|_| std::mem::take(&mut ctx.retrying)) {
                Some(before) => self.trust.resolve_retry(target, before),
                None => self.trust.resolve(target),
            };
            drop(prior);
            match resolved {
                Ok(chosen) => {
                    if let (Some(lease), Some(audit)) = (&chosen.lease, ctx.audit.as_mut()) {
                        lease.record(audit);
                    }
                    ctx.lease = chosen.lease;
                    chosen.target
                }
                Err(Refusal::Overload(pool)) => {
                    ctx.overload = Some(pool);
                    return Error::e_explain(
                        ErrorType::Custom(REASON_UPSTREAM_OVERLOAD),
                        "upstream pool is at its limit",
                    );
                }
                Err(Refusal::Denied(pool, why)) => {
                    ctx.denied = Some((pool, why));
                    return Error::e_explain(
                        ErrorType::Custom(why.reason()),
                        "upstream pool refuses at once",
                    );
                }
                Err(Refusal::Internal(why)) => {
                    return Error::e_explain(ErrorType::InternalError, why);
                }
            }
        };
        let call = ctx.inspection.as_ref().and_then(|inspection| {
            let id = ctx.audit.as_ref().and_then(|audit| audit.route.as_deref());
            crate::grpc::route(&inspection.snapshot.engine, id)
        });
        Ok(Box::new(self.trust.peer_for(target, call)?))
    }

    async fn connected_to_upstream(
        &self,
        _: &mut Session,
        _: bool,
        peer: &HttpPeer,
        _: std::os::unix::io::RawFd,
        digest: Option<&pingora::protocols::Digest>,
        _: &mut Context,
    ) -> Result<()> {
        // Before the first byte of the request, as in `fetch`.
        self.trust.admit(peer, digest)
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _: &HttpPeer,
        ctx: &mut Context,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if let Some(lease) = ctx.lease.as_ref() {
            let now = self.trust.now_ms();
            let change = lease.outcome_connect_failed(now);
            note_outlier(&self.metrics, lease, change);
            // Nothing was written to this endpoint: another one may get the
            // request, as long as the rules of the pool and its budget say so.
            let once = ctx.flow.as_ref().is_some_and(crate::flow::Pending::holds);
            if lease.retry(Sent::Nothing, &retry::facts(session, once), now) {
                ctx.retrying = true;
                e.set_retry(true);
            }
        }
        e
    }

    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<Error>,
        ctx: &mut Context,
        client_reused: bool,
    ) -> Box<Error> {
        if let Some(lease) = ctx.lease.as_ref() {
            let now = self.trust.now_ms();
            let change = if matches!(e.etype(), ErrorType::ReadTimedout) {
                lease.outcome_timed_out(now)
            } else if !ctx.upstream_answer
                && !client_reused
                && matches!(
                    e.etype(),
                    ErrorType::ConnectionClosed | ErrorType::ReadError
                )
            {
                lease.outcome_closed(now)
            } else {
                None
            };
            note_outlier(&self.metrics, lease, change);
        }
        let mut e = e.more_context(format!("Peer: {}", peer));
        // A request that holds a step that runs once, of a sequence flow
        // that refuses, is written to an upstream at most once, whatever
        // its method. A flow in `shadow` changes nothing here.
        let once = ctx.flow.as_ref().is_some_and(crate::flow::Pending::holds);
        if once
            || !session.req_header().method.is_idempotent()
            || session.as_ref().retry_buffer_truncated()
        {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        // A pool with a `retry` line may try another endpoint.
        if matches!(e.etype(), ErrorType::Custom(REASON_RETRY_STATUS)) {
            // The decision was made, and the budget spent, where the answer
            // was read.
            e.set_retry(true);
            ctx.retrying = true;
        } else if let Some(lease) = ctx.lease.as_ref().filter(|_| !e.retry()) {
            let upstream = matches!(e.esource(), pingora::ErrorSource::Upstream);
            let sent = match e.etype() {
                ErrorType::ReadTimedout | ErrorType::WriteTimedout
                    if upstream && !ctx.upstream_answer =>
                {
                    Some(Sent::NoAnswer { timed_out: true })
                }
                ErrorType::ConnectionClosed | ErrorType::ReadError | ErrorType::WriteError
                    if upstream && !ctx.upstream_answer =>
                {
                    Some(Sent::NoAnswer { timed_out: false })
                }
                _ => None,
            };
            let facts = retry::facts(session, once);
            if let Some(sent) = sent
                && lease.retry(sent, &facts, self.trust.now_ms())
            {
                e.set_retry(true);
                ctx.retrying = true;
            }
        }
        e
    }

    async fn fail_to_proxy(&self, s: &mut Session, e: &Error, ctx: &mut Context) -> FailToProxy {
        // A handshake that takes too long is `ConnectTimedout` in Pingora
        // and so a `PROXY_ERROR`, like a connect that takes too long.
        let tls = matches!(
            e.etype(),
            ErrorType::InvalidCert | ErrorType::TLSHandshakeFailure
        );
        ctx.upstream_answer = false;
        if let Some((pool, why)) = ctx.denied.take() {
            crate::upstream::deny::note(ctx.audit.as_mut(), &self.metrics, &pool, why);
            let _ = crate::upstream::deny::answer(s, why).await;
            return FailToProxy {
                error_code: 503,
                can_reuse_downstream: false,
            };
        }
        // A tunnel of a route with `ws-message` that ended after the 101: the
        // answer is written, there is no status left to give. The audit has
        // the reason.
        if ctx.ws.open() && s.was_upgraded() {
            if ctx.ws.arriving()
                && !ctx.ws.stopped()
                && matches!(e.etype(), ErrorType::ReadTimedout)
                && let Some(a) = ctx.audit.as_mut()
                && !a
                    .reasons
                    .iter()
                    .any(|r| r == crate::ws_tunnel::REASON_DEADLINE)
            {
                a.reasons.push(crate::ws_tunnel::REASON_DEADLINE.into());
                self.metrics.ws_message("over_limit");
            }
            return FailToProxy {
                error_code: 0,
                can_reuse_downstream: false,
            };
        }
        if let Some(pool) = ctx.overload.take() {
            self.metrics.upstream_refused(pool.as_str(), "overload");
            if let Some(a) = ctx.audit.as_mut() {
                if !a.reasons.iter().any(|r| r == REASON_UPSTREAM_OVERLOAD) {
                    a.reasons.push(REASON_UPSTREAM_OVERLOAD.into());
                }
                a.status = 503;
            }
            let _ = upstream_overload(s).await;
            return FailToProxy {
                error_code: 503,
                can_reuse_downstream: false,
            };
        }
        let mut status = 502;
        if let Some(a) = ctx.audit.as_mut() {
            if a.decision == "divert" {
                status = 403;
                a.decision = "block";
                a.reasons.push("DIVERT_FALLBACK_BLOCK".into());
                if tls {
                    // For the operator. The client sees the same 403.
                    a.reasons.push(REASON_UPSTREAM_TLS.into());
                }
            } else if a.reasons.iter().any(|r| r == crate::prompt::REASON_LEAK) {
                // An answer that ended at a mark of the policy:
                // the proxy ended it, and nothing failed.
            } else if ctx.response.is_none() || a.decision != "block" {
                let reason = if tls {
                    REASON_UPSTREAM_TLS
                } else {
                    "PROXY_ERROR"
                };
                a.reasons.push(reason.into());
            }
        } else {
            // The request failed before it got an ID.
            status = 400;
            crate::trace::forget(s);
        }
        // A call that was refused by a limit has its answer already.
        let call = ctx.inspection.as_ref().is_some_and(|inspection| {
            let id = ctx.audit.as_ref().and_then(|audit| audit.route.as_deref());
            crate::grpc::answers_as_call(s, &inspection.snapshot.engine, id)
        });
        if s.response_written().is_some() {
            // Nothing is left to say to the client.
        } else if call {
            let _ = crate::grpc::refuse(s, status).await;
        } else {
            let _ = crate::trace::error(s, status, bytes::Bytes::new()).await;
        }
        FailToProxy {
            error_code: status,
            can_reuse_downstream: false,
        }
    }

    fn suppress_error_log(&self, _: &Session, _: &Context, _: &Error) -> bool {
        true
    }
    fn suppress_proxy_warn_log(
        &self,
        _: &Session,
        _: &Context,
        _: &Error,
        _: ProxyWarnLogContext,
    ) -> bool {
        true
    }

    async fn logging(&self, s: &mut Session, _: Option<&Error>, ctx: &mut Context) {
        // Every request ends here, whatever ended it. A step of a sequence
        // flow that the request passed and did not complete is let go. A
        // `once` step that it held is given back only when the request was
        // never written to an upstream: after that nobody knows what the
        // upstream did, and the step stays reserved.
        drop(ctx.flow.take());
        if let Some(mut event) = ctx.audit.take() {
            if let Some(resp) = s.response_written() {
                event.status = resp.status.as_u16();
            }
            event.total_us = ctx.start.elapsed().as_micros() as u64;
            let upstream = ctx.upstream_answer && matches!(event.decision, "allow" | "shadow");
            let tap = ctx.tap.take();
            let request = (&s.req_header().headers, tap.as_ref());
            self.observe_given(ctx.inspection.as_ref(), request, upstream, &mut event);
            let watch = ctx.watch.take();
            let answer = (&s.req_header().headers, watch.as_ref());
            self.observe_prompt(ctx.inspection.as_ref(), answer, &mut event);
            self.observe(ctx.inspection.as_ref(), upstream, &mut event);
            if let Some(otlp) = &self.otlp {
                otlp.record(&event);
            }
            self.audit.submit(event);
        }
    }
}

impl Proxy {
    /// Holds the body of an answer for the response rules and for a
    /// transformation of its route, and releases it when both have had it.
    fn held_body_filter(
        &self,
        _: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Context,
    ) -> Result<Option<Duration>> {
        use arkgate_engine::eval::{REASON_CRS_RESPONSE_INCOMPLETE, REASON_CRS_RESPONSE_SCORE};
        use arkgate_engine::{Mode, ir::BodyFailure};
        if let (Some(call), Some(data)) = (ctx.grpc.as_mut(), body.as_ref())
            && let Err(fault) = call.response(data)
        {
            if let Some(audit) = ctx.audit.as_mut() {
                audit.reasons.push(fault.reason().into());
            }
            return Err(Error::explain(
                ErrorType::Custom(fault.reason()),
                "gRPC call over its limits",
            ));
        }
        let inspection = ctx.inspection.as_ref();
        let (Some(held), Some(audit)) = (ctx.response.as_mut(), ctx.audit.as_mut()) else {
            return Ok(None);
        };
        if held.released {
            return Ok(None);
        }
        if let Some(chunk) = body.take() {
            held.body.extend_from_slice(&chunk);
        }
        // A refusal from the status or headers: keep no byte of the body and
        // cut the stream at its end, as a blocked response does.
        if let Some(reason) = held.refused {
            held.body.clear();
            audit.transform = Some(format!("refused:{reason}"));
            return Err(stop("TRANSFORM_REFUSED"));
        }
        if let Some(transform) = &held.transform
            && held.body.len() as u64 > transform.max_bytes
        {
            audit.transform = Some("refused:too-large".into());
            return Err(stop("TRANSFORM_TOO_LARGE"));
        }
        if let Some(settings) = &held.settings
            && held.body.len() as u64 > settings.max_bytes
        {
            if matches!(settings.on_incomplete, BodyFailure::Block { .. }) {
                if settings.mode == Mode::Enforce {
                    audit.decision = "block";
                    audit.reasons.push(REASON_CRS_RESPONSE_INCOMPLETE.into());
                    return Err(stop(REASON_CRS_RESPONSE_INCOMPLETE));
                }
                audit
                    .shadow_reasons
                    .push(REASON_CRS_RESPONSE_INCOMPLETE.into());
            }
            // The response rules pass a body this large unseen. A
            // transformation still holds it, up to its own limit.
            held.settings = None;
            if held.transform.is_none() {
                held.released = true;
                *body = Some(std::mem::take(&mut held.body).into());
                return Ok(None);
            }
        }
        if let Some(settings) = &held.settings {
            let enforce = settings.mode == Mode::Enforce;
            let mut record = |reason: &'static str| {
                if enforce {
                    audit.decision = "block";
                    audit.reasons.push(reason.into());
                } else {
                    audit.shadow_reasons.push(reason.into());
                }
                enforce
            };
            if !end_of_stream {
                return Ok(None);
            }
            let Some(inspection) = inspection else {
                audit.decision = "block";
                audit.reasons.push("ENGINE_ERROR".into());
                return Err(stop("ENGINE_ERROR"));
            };
            let engine = &inspection.snapshot.engine;
            let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine.evaluate_response(held.status, &held.headers, Some(&held.body), settings)
            }));
            match verdict {
                Ok(Some(verdict)) => {
                    audit.matched.extend(verdict.matched);
                    if verdict.over_threshold && record(REASON_CRS_RESPONSE_SCORE) {
                        return Err(stop(REASON_CRS_RESPONSE_SCORE));
                    }
                }
                Ok(None) => {}
                // A failing engine never releases a body it did not inspect.
                Err(_) => {
                    audit.decision = "block";
                    audit.reasons.push("ENGINE_ERROR".into());
                    return Err(stop("ENGINE_ERROR"));
                }
            }
        } else if !end_of_stream {
            return Ok(None);
        }
        if let Some(transform) = &held.transform {
            match crate::transform::apply(&held.body, transform) {
                Ok(out) => {
                    held.body = out;
                    audit.transform = Some("applied".into());
                }
                Err(reason) => {
                    audit.transform = Some(format!("refused:{}", reason.as_str()));
                    return Err(stop("TRANSFORM_REFUSED"));
                }
            }
        }
        held.released = true;
        *body = Some(std::mem::take(&mut held.body).into());
        Ok(None)
    }

    /// Takes a place on an endpoint of the pool that `target` stands for,
    /// or answers 503 when no place is free. The place is stored in
    /// `lease`; the endpoint is returned and stored in `chosen` for the
    /// first call of `upstream_peer`. A target that is no pool is returned
    /// as it is with no lease.
    async fn reserve_pool(
        &self,
        s: &mut Session,
        a: &mut AuditRecord,
        lease: &mut Option<crate::upstream::pools::Lease>,
        chosen: &mut Option<Target>,
        target: Target,
    ) -> Result<Option<Target>> {
        match self.trust.resolve(target) {
            Ok(choice) => {
                if let Some(held) = &choice.lease {
                    held.record(a);
                }
                let endpoint = choice.target;
                *lease = choice.lease;
                *chosen = Some(endpoint);
                Ok(Some(endpoint))
            }
            Err(Refusal::Overload(pool)) => {
                self.metrics.upstream_refused(pool.as_str(), "overload");
                if !a.reasons.iter().any(|r| r == REASON_UPSTREAM_OVERLOAD) {
                    a.reasons.push(REASON_UPSTREAM_OVERLOAD.into());
                }
                a.status = 503;
                upstream_overload(s).await?;
                Ok(None)
            }
            Err(Refusal::Denied(pool, why)) => {
                crate::upstream::deny::note(Some(a), &self.metrics, &pool, why);
                crate::upstream::deny::answer(s, why).await?;
                Ok(None)
            }
            Err(Refusal::Internal(why)) => Error::e_explain(ErrorType::InternalError, why),
        }
    }

    /// Gives a finished request to combined scoring, after the answer. It
    /// runs after the behavior layer of the same request has written its
    /// signals into the record, so `observe` calls it last.
    ///
    /// `samples` is what the behavior layer says the request was a failure
    /// sample of for its network.
    fn score(
        &self,
        inspection: Option<&Inspection>,
        event: &mut AuditRecord,
        samples: &[&'static str],
    ) -> Option<crate::scoring::Scored> {
        let inspection = inspection?;
        let block = inspection.snapshot.engine.policy().scoring.as_ref()?;
        if event.mode == crate::ListenerMode::Gateway {
            return None;
        }
        // A verified agent that the policy keeps the score away from,
        if event.agent.as_ref().is_some_and(|agent| agent.unscored) {
            return None;
        }
        let limited = inspection.retry_after.get().is_some();
        let trust = &inspection.snapshot.engine.policy().trust;
        // A request that the stage of its subject held was not evaluated
        // and has its subject from there.
        let subject = inspection.subject.get().or(inspection.held_subject.get());
        let subject = subject.map(crate::auth::Subject::as_bytes);
        let signature = inspection.signature.get().copied().unwrap_or(0);
        // The request began `total_us` before now, on the clock of the
        // scores: a rhythm is counted in milliseconds, which a tick is
        // too long for.
        let end = self.governor.micros();
        let span = (end.saturating_sub(event.total_us) / 1_000, end / 1_000);
        let also = crate::scoring::Also {
            signature,
            subject,
            samples,
            span: Some(span),
        };
        let now = (end / 100_000) as u32;
        self.scoring
            .observe_as(block, trust, event, limited, also, now)
    }

    /// Gives a finished request to the behavior layer and then to combined
    /// scoring, which reads the signals that the first one recorded, and
    /// tells the other replicas of it when the policy shares one of them.
    fn observe(&self, inspection: Option<&Inspection>, upstream: bool, event: &mut AuditRecord) {
        let counted = self.observe_behavior(inspection, upstream, event);
        let scored = self.score(inspection, event, &counted.network_samples);
        let (Some(share), Some(inspection)) = (&self.share, inspection) else {
            return;
        };
        let policy = inspection.snapshot.engine.policy();
        let record = told(policy, counted.told, counted.network_mask, scored);
        share.tell(&inspection.snapshot.mark, record);
    }

    /// Counts the answer of a route that takes a prompt for its client,
    /// Before the scores read the record, and notes a mark that
    /// the answer carried. An answer that was cut at a mark has its
    /// reason already. One that was only recorded gets it here, among the
    /// reasons of shadow mode.
    fn observe_prompt(
        &self,
        inspection: Option<&Inspection>,
        (headers, watch): (&http::HeaderMap, Option<&crate::prompt::Watch>),
        event: &mut AuditRecord,
    ) {
        let (Some(inspection), Some(watch)) = (inspection, watch) else {
            return;
        };
        let Some(node) = inspection.snapshot.engine.policy().prompts.as_ref() else {
            return;
        };
        if !watch.begun() {
            return;
        }
        if watch.leaked && !node.cut {
            event.shadow_reasons.push(crate::prompt::REASON_LEAK.into());
        }
        let who = crate::prompt::Who {
            headers,
            subject: inspection.subject.get().map(crate::auth::Subject::as_bytes),
            client: event.client,
        };
        // The clock of the limiter, in ticks of 100 ms.
        let now = (self.governor.micros() / 100_000) as u32;
        let key = self.behavior.key();
        let into = (&mut event.prompt, &self.metrics);
        (self.behavior.prompts).answered(key, (node, &who), watch, now, into);
    }

    /// Gives a finished request to the table of given objects,
    /// before the scores read the record: what the request asked for, and
    /// then what its answer gave. The answer is with the client by now.
    /// The other replicas are told what the answer gave when the behavior
    /// block is shared.
    fn observe_given(
        &self,
        inspection: Option<&Inspection>,
        (headers, tap): (&http::HeaderMap, Option<&crate::given::Tap>),
        upstream: bool,
        event: &mut AuditRecord,
    ) {
        use arkgate_behavior::share::Shared;
        let Some((inspection, seen)) = inspection.and_then(|i| Some((i, i.seen.get()?))) else {
            return;
        };
        let policy = inspection.snapshot.engine.policy();
        let Some(block) = policy.given.as_ref() else {
            return;
        };
        let Some(route) = block.route(seen.route) else {
            return;
        };
        // A request that a stage of combined scoring stopped is counted by
        // no layer.
        if event.scoring.as_ref().is_some_and(|record| record.enforced) {
            return;
        }
        let key = self.behavior.key();
        let subject = inspection.subject.get().map(crate::auth::Subject::as_bytes);
        let holder = block.holder.as_ref();
        let done = crate::given::Finished {
            block,
            route,
            asked: inspection.asked.get().copied(),
            who: crate::given::Who::of(key, holder, subject, headers, event.client),
            upstream,
            status: event.status,
            tap,
            // The clock of the limiter, in ticks of 100 ms.
            now: (self.governor.micros() / 100_000) as u32,
        };
        let shared = policy.behavior.as_ref().is_some_and(|block| block.global);
        let share = self.share.as_ref().filter(|_| shared);
        let mut tell = |pair| {
            if let Some(share) = share {
                let record = Shared {
                    given: Some(pair),
                    ..Shared::EMPTY
                };
                share.tell(&inspection.snapshot.mark, record);
            }
        };
        let given = &self.behavior.given;
        let run = || given.observe(key, &done, &self.metrics, &mut tell);
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
            Ok(record) => event.given = record,
            Err(_) => self.metrics.behavior_error("panic"),
        }
    }

    /// Gives a finished request to the behavior layer. The answer is with
    /// the client by now. A stage of the client is recorded as a reason in
    /// shadow mode and changes nothing else. Returns what the request was
    /// a failure sample of for its network, for combined scoring, and what
    /// the other replicas are told of it.
    fn observe_behavior(
        &self,
        inspection: Option<&Inspection>,
        upstream: bool,
        event: &mut AuditRecord,
    ) -> crate::behavior::Counted {
        use crate::behavior::Counted;
        let Some((inspection, seen)) = inspection.and_then(|i| Some((i, i.seen.get()?))) else {
            return Counted::default();
        };
        // A request that a stage of combined scoring stopped is counted by
        // neither layer. With `spares`, the stage is asked after
        // the place of the request was noted, so it is said here.
        if event.scoring.as_ref().is_some_and(|record| record.enforced) {
            return Counted::default();
        }
        let routes = &inspection.snapshot.engine.policy().routes;
        let Some(node) = routes.get(seen.route).and_then(|r| r.behavior.as_ref()) else {
            return Counted::default();
        };
        let refused = event.reasons.iter().any(|reason| reason == "JWT_INVALID");
        // The clock of the limiter, in ticks of 100 ms.
        let now = (self.governor.micros() / 100_000) as u32;
        let account = inspection.account.get().copied();
        let outcome = (event.status, refused, upstream);
        let subject = inspection.subject.get().map(crate::auth::Subject::as_bytes);
        let counted = self
            .behavior
            .observe_as(seen, node, account, outcome, subject, now);
        let Some(mut counted) = counted else {
            return Counted::default();
        };
        event.behavior = counted.record.take();
        for reason in std::mem::take(&mut counted.reasons) {
            if !event.shadow_reasons.contains(&reason) {
                event.shadow_reasons.push(reason);
            }
        }
        counted
    }
}

/// What the other replicas are told of a finished request.
///
/// The cells and the observation are told when the behavior block is
/// shared. The keys of combined scoring are told with them, so that a
/// signal that fires on another replica feeds the score there. The inputs
/// are told when the scoring block is shared: without the signals of the
/// behavior block when that block is shared too, because each replica then
/// counts them itself and a signal that was told as well would feed a score
/// twice.
fn told(
    policy: &arkgate_engine::CompiledPolicy,
    behavior: Option<crate::behavior::Told>,
    network_mask: u16,
    scored: Option<crate::scoring::Scored>,
) -> arkgate_behavior::share::Shared {
    let mut record = arkgate_behavior::share::Shared::EMPTY;
    let shared = behavior.is_some();
    if let Some(told) = behavior {
        record.cells = told.cells;
        record.seen = told.seen;
    }
    let scoring = policy.scoring.as_ref().is_some_and(|block| block.global);
    let Some(scored) = scored.filter(|_| scoring || shared) else {
        return record;
    };
    record.keys = scored.keys;
    if scoring && shared {
        record.inputs = scored.inputs.map(crate::scoring::without_signals);
    } else if scoring {
        record.inputs = scored.inputs;
        record.samples = network_mask;
    }
    record
}

/// Counts the records of a batch of another replica, on the
/// thread of the store. A batch of another policy is left out: a route, a
/// place in the order and an input mean something under one policy only.
fn learn(
    snapshot: &crate::snapshot::Snapshot,
    behavior: &crate::behavior::Tracker,
    scoring: &crate::scoring::Scoring,
    metrics: &Metrics,
    (mark, records): (&[u8; 8], &[arkgate_behavior::share::Shared]),
    now: u32,
) {
    use crate::scoring::{Scored, inputs_of_signals};
    let count = records.len() as u64;
    if snapshot.mark != *mark {
        metrics.behavior_shared("policy", count);
        return;
    }
    let policy = snapshot.engine.policy();
    let shared = policy.behavior.as_ref().is_some_and(|block| block.global);
    let keep = policy.given.as_ref().map(|block| block.keep_ticks);
    for record in records {
        // What an answer on the other replica gave to a client.
        if let (true, Some(pair), Some(keep)) = (shared, record.given, keep) {
            behavior.given.learn(pair, now, keep);
        }
        let learned = match shared && record.cells.iter().any(Option::is_some) {
            true => behavior.learn(&record.cells, &record.seen, now),
            false => crate::behavior::Learned::default(),
        };
        let Some(block) = &policy.scoring else {
            continue;
        };
        // What the other replica told of, when this policy shares scores,
        // and what fired here at its request.
        let (mut inputs, mut samples) = match block.global {
            true => (record.inputs, record.samples),
            false => ([0; 3], 0),
        };
        for (bits, fired) in inputs.iter_mut().zip(learned.fired) {
            *bits |= inputs_of_signals(fired);
        }
        samples |= learned.samples;
        let scored = Scored {
            keys: record.keys,
            inputs,
            again: inputs_of_signals(samples),
        };
        scoring.learn(block, &scored, now);
    }
    metrics.behavior_shared("read", count);
}

/// Time between two questions to the admin role. It doubles with each
/// failure up to the second value.
const ASK: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(30));

/// Asks the admin role once. The log names the first failure of a series.
fn fetch(remote: &mut Remote, reached: bool) -> bool {
    match remote.refresh() {
        Ok(_) => {
            if !reached {
                eprintln!("policy: the admin role answers again");
            }
            true
        }
        Err(error) => {
            if reached {
                eprintln!("policy: {error}");
            }
            false
        }
    }
}

/// Keeps the local copy current. The reload thread picks up what changes.
fn follow(
    mut remote: Remote,
    mut reached: bool,
    live: Arc<Live>,
    metrics: Metrics,
) -> std::io::Result<()> {
    let run = move || {
        let mut pause = ASK.0;
        loop {
            std::thread::sleep(pause);
            reached = fetch(&mut remote, reached);
            pause = if reached {
                ASK.0
            } else {
                metrics.reload("unreachable", &live.get().version);
                ASK.1.min(pause * 2)
            };
        }
    };
    let thread = std::thread::Builder::new().name("policy-fetch".into());
    thread.spawn(run).map(|_| ())
}

/// Whether the client has closed its side of the connection. Under overload
/// a request can wait until its client gave up, and work on it only delays
/// the requests that somebody still waits for.
#[cfg(target_os = "linux")]
fn client_gone(s: &Session) -> bool {
    const ESTABLISHED: u8 = 1;
    let socket = s.digest().and_then(|d| d.socket_digest.as_ref());
    socket
        .and_then(|socket| socket.tcp_info())
        .is_some_and(|info| info.tcpi_state != ESTABLISHED)
}

/// The state of a connection is only read on Linux.
#[cfg(not(target_os = "linux"))]
fn client_gone(_: &Session) -> bool {
    false
}

/// The reason of a policy that was refused, when it is one of the three
/// that are shown: a route that reserves more than `aggregate-memory`, a
/// flow that binds the subject on a route without a `jwt`, or a flow for
/// all replicas in a process without a store or a `flow-key`. Each has
/// nothing of the policy in it but an id of a route or a flow.
fn shown<'a>(
    error: &'a (dyn std::error::Error + Send + Sync + 'static),
) -> Option<&'a dyn std::fmt::Display> {
    if let Some(reason) = error.downcast_ref::<crate::config::OverBudget>() {
        return Some(reason);
    }
    if let Some(reason) = error.downcast_ref::<crate::config::Unshared>() {
        return Some(reason);
    }
    let reason = error.downcast_ref::<crate::config::Unverified>()?;
    Some(reason)
}

pub fn serve(config: Config) -> Startup<()> {
    if let Some(reason) = config.unserved() {
        return Err(Box::new(crate::config::Unserved::new(reason)));
    }
    // The lists and the choice for compressed bodies. Before any
    // listener is open, so the first request finds them.
    let mut lists = crate::lists::Loader::start(&config.address_lists)
        .inspect_err(|error| eprintln!("error: {error}"))?;
    crate::inflate::set_mode(config.compressed_bodies);
    crate::inflate::set_budget(
        config
            .inflate_budget
            .map_or(crate::inflate::DEFAULT_BUDGET, u64::from),
    );
    let cfg = Arc::new(config);
    let check = cfg.clone();
    let geo = std::sync::Mutex::new(crate::geo::Geo::default());
    let mut remote = None;
    let source = match (&cfg.policy, &cfg.managed) {
        (Some(file), None) => Source::File(file.clone()),
        (None, Some(m)) => {
            let store = match &m.url {
                None => m.store.clone().ok_or("managed requires a store")?,
                Some(url) => {
                    let store = cfg.state.join("fetched");
                    let (ca, token) =
                        m.ca.as_ref()
                            .zip(m.token.as_ref())
                            .ok_or("no ca or token")?;
                    remote = Some(Remote::open(url, ca, token, &store)?);
                    store
                }
            };
            Source::Managed(arkgate_state::Reader::open(&store, &m.key)?)
        }
        _ => return Err("exactly one policy source is required".into()),
    };
    // Without an answer the proxy starts with the last policy it had.
    let reached = remote.as_mut().is_none_or(|remote| fetch(remote, true));
    let booted = Live::boot(
        source,
        &cfg.state,
        Arc::new(move |p, added| {
            check.check_policy(p, added)?;
            geo.lock()
                .map_err(|_| "database loader failed")?
                .load(check.geo.as_ref(), p)
        }),
    );
    // The reasons that are shown: each has no part of the policy but the
    // name of a route or a flow.
    if let Some(reason) = booted
        .as_ref()
        .err()
        .and_then(|error| shown(error.as_ref()))
    {
        eprintln!("policy: {reason}");
    }
    let live = Arc::new(booted?);
    let keys = Arc::new(crate::auth::Keys::load(&cfg.jwt)?);
    let governor = Arc::new(crate::limits::Governor::new(cfg.replicas.unwrap_or(1)));
    let connector = Arc::new(pingora::connectors::http::Connector::new(None));
    let trust = Arc::new(crate::upstream::Trust::of(&cfg)?);
    let waf = cfg
        .listeners
        .iter()
        .any(|l| l.mode == crate::ListenerMode::Waf);
    let gateway = cfg
        .listeners
        .iter()
        .any(|l| l.mode == crate::ListenerMode::Gateway);
    let warn_cors = move |p: &arkgate_engine::CompiledPolicy| {
        if waf && p.routes.iter().any(|r| r.cors.is_some()) {
            eprintln!("policy: listeners in waf mode ignore experimental CORS");
        }
        // The WAF engine is off there. A policy that asks for more must not
        // leave its operator thinking that it is applied.
        let inspects = |r: &arkgate_engine::ir::Route| {
            !r.rules.is_empty() || !r.rate_limits.is_empty() || r.crs.is_some() || r.body.is_some()
        };
        if gateway && (!p.rules.is_empty() || p.routes.iter().any(inspects)) {
            eprintln!(
                "policy: listeners in gateway mode do not apply rules, rate limits, body checks or CRS"
            );
        }
    };
    warn_cors(live.get().engine.policy());
    governor.retain(live.get().engine.policy());
    let metrics = Metrics::new()?;
    // As for `behavior-cells`: the reason names the setting and nothing of
    // the file, so it is shown. The key is read here and never again.
    let journeys = crate::flow::journeys(cfg.flow_journeys)
        .inspect_err(|reason| eprintln!("error: {reason}"))?;
    let key = crate::flow::Key::load(cfg.flow_key.as_deref())?;
    let flows = Arc::new(crate::flow::Flows::new(journeys, key, metrics.clone()));
    // Before a listener is open, so the first request of a flow finds
    // the table.
    flows.retain(live.get().engine.policy());
    metrics.upstreams(trust.clone())?;
    let (names, published) = crate::declared::collectors(&cfg)?;
    metrics.register(Box::new(names))?;
    metrics.register(Box::new(published))?;
    if let Some(collector) = lists.collector() {
        metrics.register(Box::new(collector))?;
    }
    crate::upstream::health::start(trust.clone())?;
    {
        // The upstreams of the snapshot in use, which no `dns` line takes.
        let live = live.clone();
        let snapshot = move || live.get().upstreams.iter().map(|u| u.address).collect();
        crate::upstream::discovery::start(trust.clone(), &cfg, snapshot)?;
    }
    // The table is built here, before a listener is open, and again only
    // by a reload that changes the block.
    // The reason has nothing of the file but the name of the setting, so
    // it is shown, with or without a block in the policy.
    let behavior = crate::behavior::cells(cfg.behavior_cells)
        .inspect_err(|reason| eprintln!("error: {reason}"))?;
    // With a `behavior-key` every replica hashes a client to the same
    // cell and the same key, whether the policy shares or not.
    // The reason of a key that is refused names the setting and a rule for
    // the file, and nothing of the file.
    let shared = crate::share::Keys::load(cfg.behavior_key.as_deref())
        .inspect_err(|reason| eprintln!("error: {reason}"))?;
    let share = shared
        .as_ref()
        .map(|keys| Arc::new(crate::share::Share::new(keys, metrics.clone())));
    // The same word for a client on every replica.
    if let Some(keys) = &shared {
        crate::lure::share(keys.lure);
        // And the same token to work on.
        crate::work::share(keys.work);
    }
    // The same cap as the behavior table: one setting sizes both.
    let cells = behavior;
    let (behavior, scoring) = match (&shared, &share) {
        (Some(keys), Some(share)) => {
            let replicas = cfg.replicas.unwrap_or(1);
            let (counters, share) = (metrics.clone(), share.clone());
            (
                crate::behavior::Tracker::shared(cells, counters, keys.hash, share, replicas),
                crate::scoring::Scoring::shared(cells, &metrics, keys.score)?
                    .with_replicas(replicas),
            )
        }
        _ => (
            crate::behavior::Tracker::new(cells, metrics.clone())?,
            crate::scoring::Scoring::new(cells, &metrics)?,
        ),
    };
    let (behavior, scoring) = (Arc::new(behavior), Arc::new(scoring));
    behavior.retain(live.get().engine.policy());
    scoring.retain(live.get().engine.policy());
    if let Some(share) = &share {
        share.follow(live.get().mark);
    }
    if let Some(addr) = cfg.store {
        crate::sync::start(addr, &governor, metrics.clone())?;
        crate::flow::share::start(addr, &flows, metrics.clone())?;
        if let Some(share) = &share {
            let (live, behavior, scoring) = (live.clone(), behavior.clone(), scoring.clone());
            let (governor, metrics) = (governor.clone(), metrics.clone());
            crate::share::start(addr, share, move |mark, records| {
                // The clock of the limiter, in ticks of 100 ms.
                let now = (governor.micros() / 100_000) as u32;
                let batch = (mark, records);
                learn(&live.get(), &behavior, &scoring, &metrics, batch, now);
            })?;
        }
    }
    if live.recovered {
        eprintln!("using last known good policy");
    }
    metrics.reload(
        if live.recovered {
            "recovered"
        } else {
            "startup"
        },
        &live.get().version,
    );
    let audit = Audit::new(std::io::stdout(), metrics.clone())?;
    let otlp = cfg
        .otlp
        .as_ref()
        .map(|settings| crate::otlp::Exporter::start(settings, metrics.clone()))
        .transpose()
        .inspect_err(|reason| eprintln!("error: {reason}"))?;
    // The framework default is one worker thread per listener, which caps a
    // process at one CPU however many it has.
    let conf = pingora::server::configuration::ServerConf {
        threads: match cfg.threads {
            Some(threads) => threads as usize,
            None => std::thread::available_parallelism().map_or(1, usize::from),
        },
        grace_period_seconds: Some(DRAIN),
        graceful_shutdown_timeout_seconds: Some(1),
        ..Default::default()
    };
    crate::pool::start(conf.threads);
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();
    let mut exporter = Service::new("metrics".into(), metrics.clone());
    exporter.add_tcp(&cfg.metrics.to_string());
    server.add_service(exporter);
    let open = Open::default();
    let cache = Arc::new(crate::cache::Store::new(
        cfg.cache_memory.unwrap_or(64) as usize * (1 << 20),
    ));
    // In KiB, so that the largest setting fits the permits of a semaphore.
    let budget = Arc::new(tokio::sync::Semaphore::new(cfg.aggregate_budget() as usize));
    for l in &cfg.listeners {
        // The file was checked at its load, so a value that is here reads.
        let alt_svc = match l.alt_svc.as_deref().map(crate::alt_svc::value) {
            Some(Ok(value)) => Some(value),
            Some(Err(why)) => return Err(why.into()),
            None => None,
        };
        let proxy = Proxy {
            config: cfg.clone(),
            listener: l.clone(),
            alt_svc,
            live: live.clone(),
            audit: audit.clone(),
            metrics: metrics.clone(),
            keys: keys.clone(),
            governor: governor.clone(),
            behavior: behavior.clone(),
            share: share.clone(),
            scoring: scoring.clone(),
            flows: flows.clone(),
            connector: connector.clone(),
            trust: trust.clone(),
            cache: cache.clone(),
            budget: budget.clone(),
            otlp: otlp.clone(),
            open: open.clone(),
        };
        let bind = l.bind.to_string();
        let mut http = HttpProxy::new(proxy, server.configuration.clone());
        http.handle_init_modules();
        if l.http2 {
            let mut options = default_h2_options();
            options.max_concurrent_streams(l.http2_max_streams());
            options.max_pending_accept_reset_streams(l.http2_max_resets() as usize);
            options.max_header_list_size(l.http2_max_header_bytes());
            http.h2_options = Some(options);
            let mut server = HttpServerOptions::default();
            server.h2_idle_timeout = Some(Duration::from_secs(u64::from(l.http2_idle_timeout())));
            http.server_options = Some(server);
        }
        let app = crate::head::HeadLimit::new(
            Arc::new(http),
            bind.clone(),
            Duration::from_secs(u64::from(l.head_timeout.unwrap_or(10))),
            l.max_connections.unwrap_or(0) as usize,
            metrics.clone(),
        );
        let mut service = Service::new(bind.clone(), app);
        if let (Some(cert), Some(key)) = (&l.cert, &l.key) {
            // The settings of `TlsSettings::intermediate`, and each
            // connection gets the shape of its ClientHello.
            let mut tls = crate::shape::settings(cert, key)?;
            tls.check_private_key()?;
            if l.http2 {
                tls.enable_h2();
            }
            if let Some(ca) = &l.ca {
                tls.set_ca_file(ca)?;
                tls.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
            }
            service.add_tls_with_settings(&bind, None, tls);
        } else {
            service.add_tcp(&bind);
        }
        server.add_service(service);
    }
    leave_when_done(&server, open, audit)?;
    if let Some(remote) = remote {
        follow(remote, reached, live.clone(), metrics.clone())?;
    }
    std::thread::Builder::new()
        .name("policy-reload".into())
        .spawn(move || {
            let mut refused = false;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                metrics.geo_age(live.get().geo.age());
                metrics.behavior_cells(behavior.stats().cells());
                behavior.given.publish(&metrics);
                behavior.shapes.publish(&metrics);
                behavior.prompts.publish(&metrics);
                scoring.publish();
                metrics.flow_journeys(flows.held());
                keys.refresh();
                lists.refresh();
                trust.refresh(|upstream, refused, news| {
                    metrics.upstream_ca(upstream, refused);
                    if news && refused {
                        eprintln!(
                            "upstream {upstream}: the CA file is refused and the last good one \
                             stays in use"
                        );
                    } else if news {
                        eprintln!("upstream {upstream}: the CA file is in use again");
                    }
                });
                let result = match live.reload() {
                    Ok(false) => {
                        refused = false;
                        continue;
                    }
                    Ok(true) => {
                        // First, so the table is there for the requests of
                        // a policy that brings the first flow.
                        flows.retain(live.get().engine.policy());
                        warn_cors(live.get().engine.policy());
                        governor.retain(live.get().engine.policy());
                        behavior.retain(live.get().engine.policy());
                        scoring.retain(live.get().engine.policy());
                        if let Some(share) = &share {
                            share.follow(live.get().mark);
                        }
                        refused = false;
                        eprintln!("policy: {} is active", live.get().version);
                        "success"
                    }
                    Err(error) => {
                        // The reason can contain parts of the policy, so it
                        // stays out of the log, but for the ones that name
                        // only a route or a flow. Once for a series is enough.
                        if let Some(reason) = shown(error.as_ref()).filter(|_| !refused) {
                            eprintln!(
                                "policy: the new version is refused and the old one stays \
                                 active: {reason}"
                            );
                        } else if !refused {
                            eprintln!(
                                "policy: the new version is refused and the old one stays active, \
                                 `arkgate test` on the policy file shows the reason"
                            );
                        }
                        refused = true;
                        "failure"
                    }
                };
                metrics.reload(result, &live.get().version);
            }
        })?;
    server.run_forever()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::{FLOOR, Trust, Version, tests::server, tests::upstream};
    use std::{net::IpAddr, path::Path};

    /// A proxy as `run` makes one, for one upstream and a named floor.
    fn proxy(dir: &Path, app: crate::config::Upstream, floor: Version) -> Proxy {
        let text = "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"127.0.0.1:9000\"\n\
                    listener bind=\"127.0.0.1:8080\" mode=\"waf\" fixed=\"app\"\n\
                    upstream name=\"app\" address=\"192.0.2.1:80\"\n";
        let mut config = Config::parse(arkgate_config::Format::Kdl, text).unwrap();
        config.upstreams = vec![app];
        std::fs::create_dir_all(dir).unwrap();
        let policy = dir.join("policy.kdl");
        std::fs::write(&policy, "schema-version 1\n").unwrap();
        let check: crate::snapshot::Check = Arc::new(|_, _| Ok(Default::default()));
        let live = Live::boot(Source::File(policy), &dir.join("state"), check).unwrap();
        let metrics = Metrics::new().unwrap();
        let scoring_metrics = metrics.clone();
        let behavior = crate::behavior::Tracker::new(1_024, metrics.clone());
        let behavior = Arc::new(behavior.unwrap());
        let key = crate::flow::Key::load(None).unwrap();
        let flows = crate::flow::Flows::new(1_024, key, metrics.clone());
        Proxy {
            listener: config.listeners[0].clone(),
            alt_svc: None,
            trust: Arc::new(Trust::above(&config.upstreams, floor).unwrap()),
            config: Arc::new(config),
            live: Arc::new(live),
            audit: Audit::new(std::io::sink(), metrics.clone()).unwrap(),
            metrics,
            keys: Default::default(),
            governor: Arc::new(crate::limits::Governor::new(1)),
            behavior,
            share: None,
            scoring: Arc::new(crate::scoring::Scoring::new(1_024, &scoring_metrics).unwrap()),
            flows: Arc::new(flows),
            connector: Arc::new(pingora::connectors::http::Connector::new(None)),
            cache: Arc::new(crate::cache::Store::new(1 << 20)),
            budget: Arc::new(tokio::sync::Semaphore::new(1024)),
            otlp: None,
            open: Open::default(),
        }
    }

    /// The floor of TLS has two places that ask for it: the flow of Pingora
    /// and the fetch of a held answer. OpenSSL refuses TLS 1.1 on its own,
    /// so here the floor is TLS 1.3 and the upstream speaks TLS 1.2. Without
    /// either question this test fails.
    #[test]
    fn both_ways_to_an_upstream_refuse_a_connection_below_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let version = openssl::ssl::SslVersion::TLS1_2;
        let (address, ca, requests) = server(dir.path(), "app.internal", version);
        let mut app = upstream("app", "app.internal", Some(&ca));
        app.address = address;
        let target = Target {
            address,
            tls: Some(0),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for (floor, ok) in [(Version::Tls13, false), (Version::Tls12, true)] {
                let place = dir.path().join(format!("{floor:?}"));
                let proxy = proxy(&place, app.clone(), floor);
                let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
                let mut session = Session::new_h1(Box::new(std::io::Cursor::new(raw.to_vec())));
                assert!(session.read_request().await.unwrap());
                let mut ctx = proxy.new_ctx();
                // A real connection, as Pingora hands it to the flow.
                let peer = proxy.trust.peer(target).unwrap();
                let (connection, _) = proxy.connector.get_http_session(&peer).await.unwrap();
                let digest = connection.digest().cloned();
                let spoken = digest.as_ref().and_then(|d| d.ssl_digest.clone()).unwrap();
                assert_eq!(spoken.version, "TLSv1.2");
                let flow = proxy
                    .connected_to_upstream(&mut session, false, &peer, 0, digest.as_ref(), &mut ctx)
                    .await;
                assert_eq!(flow.is_ok(), ok, "{floor:?}");
                drop(connection);
                // The fetch opens its own connection.
                let before = requests.load(Ordering::SeqCst);
                let ip = "192.0.2.7".parse().unwrap();
                let mut audit = AuditRecord::start(crate::ListenerMode::Waf, ip, "test".into());
                let rules = ResponseRules {
                    settings: None,
                    transform: None,
                    cache: None,
                    answered: &mut ctx.upstream_answer,
                    flow: None,
                    lease: None,
                    tap: None,
                    watch: None,
                };
                let engine = &proxy.live.get().engine;
                let fetched = proxy
                    .fetch(&mut session, &mut audit, target, rules, engine, None)
                    .await;
                assert_eq!(fetched.is_ok(), ok, "{floor:?}");
                for refused in [flow.err(), fetched.err()].into_iter().flatten() {
                    assert_eq!(refused.etype(), &ErrorType::TLSHandshakeFailure);
                }
                let sent = requests.load(Ordering::SeqCst) - before;
                assert_eq!(sent, usize::from(ok), "{floor:?}");
            }
        });
    }

    /// The flow of Pingora asks `upstream_peer` once for each try. A pool
    /// counts the request once, on the endpoint of the last try, until the
    /// context of the request is dropped.
    #[test]
    fn a_request_holds_one_place_in_its_pool_until_its_context_is_dropped() {
        use crate::upstream::model::tests::{parse, pool};
        use pingora::upstreams::peer::Peer;
        let dir = tempfile::tempdir().unwrap();
        let cfg = parse(&pool("pool", 0, 4)).unwrap();
        let mut proxy = proxy(dir.path(), upstream("app", "app.internal", None), FLOOR);
        proxy.trust = Arc::new(Trust::of(&cfg).unwrap());
        let trust = proxy.trust.clone();
        let busy = || -> u32 { trust.pools().iter().flat_map(|pool| pool.busy()).sum() };
        let endpoints: Vec<_> = cfg.pools[0].endpoints.iter().map(|e| e.address).collect();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
            let mut session = Session::new_h1(Box::new(std::io::Cursor::new(raw.to_vec())));
            assert!(session.read_request().await.unwrap());
            for (name, pooled) in [("pool", true), ("old", false)] {
                let mut ctx = proxy.new_ctx();
                ctx.authorized = cfg.peer(name, false);
                let ip = "192.0.2.7".parse().unwrap();
                let mode = crate::ListenerMode::Gateway;
                ctx.audit = Some(AuditRecord::start(mode, ip, "test".into()));
                let mut tried = std::collections::HashSet::new();
                for _ in 0..40 {
                    let peer = proxy.upstream_peer(&mut session, &mut ctx).await.unwrap();
                    let address = *peer.address().as_inet().unwrap();
                    assert_eq!(endpoints.contains(&address), pooled);
                    tried.insert(address);
                    assert_eq!(busy(), u32::from(pooled));
                    let audit = ctx.audit.as_ref().unwrap();
                    assert_eq!(audit.upstream.is_some(), pooled);
                    assert_eq!(audit.endpoint.is_some(), pooled);
                }
                // A try can go to another endpoint: nothing pins it.
                assert_eq!(tried.len() > 1, pooled);
                proxy.logging(&mut session, None, &mut ctx).await;
                assert_eq!(busy(), u32::from(pooled));
                drop(ctx);
                assert_eq!(busy(), 0);
            }
            // A request that is refused before it has an upstream.
            let mut ctx = proxy.new_ctx();
            assert!(proxy.upstream_peer(&mut session, &mut ctx).await.is_err());
            assert_eq!(busy(), 0);
        });
    }

    /// The two blocks, each for one replica or for all.
    const SHARED: &str = r#"schema-version 1
behavior {
    BEHAVIOR
    signal "enumeration" window="1m" min-samples=4 distinct=2 weight=100
}
scoring {
    mode "enforce"
    SCORING
    input "enumeration" weight=100
    stage enter=100 leave=10 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
}
route "api" {
    match path-prefix="/api"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
"#;

    /// What a replica of a fleet counts with: the policy, the two tables
    /// under the key of the fleet and its counters.
    struct Replica {
        snapshot: crate::snapshot::Snapshot,
        behavior: crate::behavior::Tracker,
        scoring: crate::scoring::Scoring,
        metrics: Metrics,
    }

    impl Replica {
        fn start(policy: &str) -> Self {
            let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, policy);
            let compiled =
                arkgate_policy::compile::compile(&source.unwrap(), Path::new(".")).unwrap();
            let check: crate::snapshot::Check = Arc::new(|_, _| Ok(Default::default()));
            let snapshot = crate::snapshot::Snapshot::new(compiled, Vec::new(), 1, &check).unwrap();
            let metrics = Metrics::new().unwrap();
            let key = b"synthetic key of a fleet of proxies, 48 bytes...";
            let keys = crate::share::Keys::of(key).unwrap();
            let share = Arc::new(crate::share::Share::new(&keys, metrics.clone()));
            share.set(true, true);
            let behavior =
                crate::behavior::Tracker::shared(1_024, metrics.clone(), keys.hash, share, 2);
            let scoring = crate::scoring::Scoring::shared(1_024, &metrics, keys.score).unwrap();
            behavior.retain(snapshot.engine.policy());
            scoring.retain(snapshot.engine.policy());
            Self {
                snapshot,
                behavior,
                scoring,
                metrics,
            }
        }

        /// One request of the client for a path that is not there, as
        /// `observe` counts it, and what the other replicas are told.
        fn misses(&self, client: IpAddr, path: &str, now: u32) -> arkgate_behavior::share::Shared {
            let policy = self.snapshot.engine.policy();
            let node = policy.routes[0].behavior.as_ref().unwrap();
            let seen = self.behavior.seen(client, path, 0);
            let outcome = (404, false, true);
            let counted = self
                .behavior
                .observe_as(&seen, node, None, outcome, None, now)
                .unwrap();
            let mut event = AuditRecord::start(crate::ListenerMode::Waf, client, "p".into());
            event.client = client;
            event.behavior = counted.record.clone();
            let also = crate::scoring::Also {
                signature: 0,
                subject: None,
                samples: &counted.network_samples,
                span: None,
            };
            let block = policy.scoring.as_ref().unwrap();
            let scored =
                self.scoring
                    .observe_as(block, &policy.trust, &mut event, false, also, now);
            told(policy, counted.told, counted.network_mask, scored)
        }

        fn learns(&self, from: &Self, record: arkgate_behavior::share::Shared, now: u32) {
            let batch = (&from.snapshot.mark, &[record][..]);
            learn(
                &self.snapshot,
                &self.behavior,
                &self.scoring,
                &self.metrics,
                batch,
                now,
            );
        }

        fn holds(&self, client: IpAddr, now: u32) -> bool {
            let block = self.snapshot.engine.policy().scoring.as_ref().unwrap();
            let mut audit = AuditRecord::start(crate::ListenerMode::Waf, client, "p".into());
            self.scoring
                .gate(client, block, now, None, &mut audit)
                .is_some()
        }

        fn shared(&self, event: &str) -> u64 {
            let text = String::from_utf8(self.metrics.render().unwrap()).unwrap();
            let line = format!("arkgate_behavior_shared_total{{event=\"{event}\"}} ");
            let found = text.lines().find_map(|l| l.strip_prefix(line.as_str()));
            found.map_or(0, |count| count.parse().unwrap())
        }
    }

    /// A scan of eight paths that takes turns on two replicas, under each
    /// way to share the two blocks: the request after which each replica
    /// holds the client, or none of the eight.
    fn scanned(behavior: &str, scoring: &str) -> ([Option<u32>; 2], Vec<[bool; 4]>) {
        let policy = SHARED
            .replace("BEHAVIOR", behavior)
            .replace("SCORING", scoring);
        let replicas = [Replica::start(&policy), Replica::start(&policy)];
        assert_eq!(replicas[0].snapshot.mark, replicas[1].snapshot.mark);
        let client: IpAddr = "198.51.100.5".parse().unwrap();
        let mut held = [None; 2];
        let mut said = Vec::new();
        for at in 1..=8u32 {
            let (here, there) = (&replicas[(at as usize + 1) % 2], &replicas[at as usize % 2]);
            let record = here.misses(client, &format!("/api/missing-{at}"), at);
            let signals = record.inputs[0] & crate::scoring::inputs_of_signals(u16::MAX);
            said.push([
                record.says_something(),
                record.cells[0].is_some(),
                record.keys[0] != 0,
                signals != 0,
            ]);
            if record.says_something() {
                there.learns(here, record, at);
            }
            for (replica, held) in replicas.iter().zip(&mut held) {
                if held.is_none() && replica.holds(client, at) {
                    *held = Some(at);
                }
            }
        }
        // Another client is held nowhere.
        for replica in &replicas {
            assert!(!replica.holds("198.51.100.6".parse().unwrap(), 9));
        }
        (held, said)
    }

    #[test]
    fn two_replicas_count_a_spread_scan_as_the_policy_shares_it() {
        let global = "scope \"global\"";
        // Everything for all replicas: the fourth request fires on the one
        // that answered it and on the one that heard of it, and each holds
        // the client from its own score. The cells are told, the keys of
        // the scores too, and never a signal: each replica has its own.
        let (held, said) = scanned(global, global);
        assert_eq!(held, [Some(4), Some(4)]);
        assert!(said.iter().all(|said| *said == [true, true, true, false]));
        // The same with scores of one replica each: a signal that fires
        // everywhere feeds the score everywhere.
        let (held, said) = scanned(global, "");
        assert_eq!(held, [Some(4), Some(4)]);
        assert!(said.iter().all(|said| *said == [true, true, true, false]));
        // Cells of one replica each and scores for all: the first replica
        // has four of the eight requests at the seventh, fires alone and
        // tells of the signal, and both hold the client from there. Before
        // that there is nothing to tell.
        let (held, said) = scanned("", global);
        assert_eq!(held, [Some(7), Some(7)]);
        let told: Vec<bool> = said.iter().map(|said| said[0]).collect();
        assert_eq!(told[..7], [false, false, false, false, false, false, true]);
        assert_eq!(said[6], [true, false, true, true]);
        // Nothing for all replicas: each one counts and holds alone, and
        // no request is told of.
        let (held, said) = scanned("", "");
        assert_eq!(held, [Some(7), Some(8)]);
        assert!(
            said.iter()
                .all(|said| *said == [false, false, false, false])
        );
    }

    #[test]
    fn a_batch_of_another_policy_is_counted_nowhere() {
        let global = "scope \"global\"";
        let policy = SHARED
            .replace("BEHAVIOR", global)
            .replace("SCORING", global);
        let (a, b) = (Replica::start(&policy), Replica::start(&policy));
        // The same policy with another window: a reload that one replica
        // has and the other one has not yet.
        let next = Replica::start(&policy.replace("window=\"1m\"", "window=\"2m\""));
        assert_ne!(a.snapshot.mark, next.snapshot.mark);
        let client: IpAddr = "198.51.100.5".parse().unwrap();
        for at in 1..=8u32 {
            let record = a.misses(client, &format!("/api/missing-{at}"), at);
            next.learns(&a, record, at);
            b.learns(&a, record, at);
        }
        assert!(a.holds(client, 9) && b.holds(client, 9));
        assert!(!next.holds(client, 9));
        assert_eq!(next.behavior.stats().cells(), 0);
        assert_eq!((next.shared("policy"), next.shared("read")), (8, 0));
        assert_eq!((b.shared("policy"), b.shared("read")), (0, 8));
    }
}
