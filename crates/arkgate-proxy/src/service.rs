//! Pingora transport for the file-backed data plane.
use crate::upstream::{IDLE as UPSTREAM_IDLE, outlier::Change, pools::Refusal};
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
    listeners::tls::TlsSettings,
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

struct Proxy {
    config: Arc<Config>,
    listener: Listener,
    live: Arc<Live>,
    audit: Audit,
    metrics: Metrics,
    keys: Arc<crate::auth::Keys>,
    governor: Arc<crate::limits::Governor>,
    behavior: Arc<crate::behavior::Tracker>,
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
    /// The final answer came from the upstream of the route.
    upstream_answer: bool,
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
    /// The place on an endpoint of a pool, when the target is one.
    lease: Option<&'a crate::upstream::pools::Lease>,
}

fn stop(reason: &'static str) -> Box<Error> {
    Error::explain(ErrorType::Custom(reason), "response withheld")
}

impl Proxy {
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
            lease,
        } = rules;
        let peer = self.trust.peer(target)?;
        let (mut upstream, reused) = match self.connector.get_http_session(&peer).await {
            Ok(session) => session,
            Err(e) => {
                if let Some(lease) = lease {
                    let change = lease.outcome_connect_failed(self.trust.now_ms());
                    note_outlier(&self.metrics, lease, change);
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
        if cache.is_some() {
            // Stored as it is and given to clients that asked for no encoding.
            request.insert_header("accept-encoding", "identity")?;
            // An upstream that writes the ID of a request into its answer
            // would have the ID of one client stored for all.
            request.remove_header(crate::trace::HEADER);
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
                    if let Some(lease) = lease {
                        let change = if matches!(
                            e.etype(),
                            ErrorType::ConnectionClosed | ErrorType::ReadError
                        ) && !reused
                        {
                            lease.outcome_closed(now_ms)
                        } else if matches!(e.etype(), ErrorType::ReadTimedout) {
                            lease.outcome_timed_out(now_ms)
                        } else {
                            None
                        };
                        note_outlier(&self.metrics, lease, change);
                    }
                    return Err(e);
                }
                Err(_) => {
                    if let Some(lease) = lease {
                        let change = lease.outcome_timed_out(now_ms);
                        note_outlier(&self.metrics, lease, change);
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
        }
        let mut header = upstream
            .response_header()
            .cloned()
            .ok_or_else(|| Error::explain(ErrorType::ReadError, "no response header"))?;
        let headers: Vec<(String, Vec<u8>)> = header
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect();
        // What is stored is the answer before it was fitted to the origin
        // of this one request. A hit is fitted to its own.
        let mut plain = cache.is_some().then(|| header.clone());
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
            s.write_response_header(Box::new(header), true).await?;
            return Ok(());
        }
        if transform.is_some() {
            if status == 206 {
                audit.transform = Some("refused:range".into());
                return refuse(s).await;
            }
            if header
                .headers
                .get("content-encoding")
                .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                audit.transform = Some("refused:encoding".into());
                return refuse(s).await;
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
                return pass_on(s, header, held, upstream).await;
            }
        }
        if let Some(transform) = transform
            && held.len() as u64 > transform.max_bytes
        {
            audit.transform = Some("refused:too-large".into());
            upstream.shutdown().await;
            return refuse(s).await;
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
                return crate::trace::error(s, STATUS_RESPONSE_REFUSED, bytes::Bytes::new()).await;
            }
            if transform.is_none() {
                // Pass the held part and the rest without inspection.
                *upstream_answer = true;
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
                        return crate::trace::error(
                            s,
                            STATUS_RESPONSE_REFUSED,
                            bytes::Bytes::new(),
                        )
                        .await;
                    }
                }
                Ok(None) => {}
                // A failing engine never releases a body it did not inspect.
                Err(_) => {
                    audit.decision = "block";
                    audit.reasons.push("ENGINE_ERROR".into());
                    return crate::trace::error(s, STATUS_RESPONSE_REFUSED, bytes::Bytes::new())
                        .await;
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
                    return refuse(s).await;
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
        crate::trace::stamp(s, &mut header);
        s.write_response_header(Box::new(header), false).await?;
        s.write_response_body(Some(found.body.clone()), true).await
    }

    /// Runs every backend of an aggregate route and gives the client one
    /// answer. See ADR 0049.
    async fn aggregate(
        &self,
        s: &mut Session,
        audit: &mut AuditRecord,
        aggregate: &arkgate_engine::ir::AggregateRoute,
        upstreams: &[arkgate_state::Upstream],
        cors: Option<&arkgate_engine::ir::Cors>,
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
        let client = Arc::new(s.req_header().clone());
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

async fn refuse(s: &mut Session) -> Result<()> {
    let mut header = ResponseHeader::build(STATUS_RESPONSE_REFUSED, None)?;
    header.insert_header("content-type", "application/json")?;
    header.insert_header("content-length", REFUSED_BODY.len().to_string())?;
    crate::trace::stamp(s, &mut header);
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
/// the header together. See ADR 0049.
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
        // ADR 0049 allows 16 interim answers. The answer itself is not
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
            upstream_answer: false,
            _open: self.open.enter(),
        }
    }

    /// The deadline of the request head ends as soon as the head is parsed.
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
        let decision = inspection.inspect(s, a).await?;
        ctx.authorized = enforce::apply(
            s,
            decision,
            a,
            &self.config,
            &self.listener,
            &inspection.snapshot,
            inspection.retry_after.get().copied(),
        )
        .await?;
        // An allowed request on a route that inspects responses holds the
        // response back. A diverted request goes to a decoy and is not held.
        if let Some(peer) = ctx.authorized
            && a.decision != "divert"
        {
            let policy = inspection.snapshot.engine.policy();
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
            // Retain only an index into this request's immutable snapshot.
            let cors = route
                .cors
                .as_deref()
                .filter(|_| mode != crate::ListenerMode::Waf);
            if cors.is_some() {
                ctx.cors_route = std::num::NonZeroUsize::new(index + 1);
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
                self.aggregate(s, a, aggregate, &inspection.snapshot.upstreams, cors)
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
                        lease: ctx.lease.as_ref(),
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
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        _: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        if !response.status.is_informational() || response.status == 101 {
            let diverted = ctx
                .audit
                .as_ref()
                .is_some_and(|audit| audit.decision == "divert");
            if !diverted {
                ctx.upstream_answer = true;
            }
            if let Some(lease) = ctx.lease.as_ref() {
                let change = lease.outcome_response(response.status.as_u16(), self.trust.now_ms());
                note_outlier(&self.metrics, lease, change);
            }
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
        Ok(())
    }

    fn response_body_filter(
        &self,
        _: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Context,
    ) -> Result<Option<Duration>> {
        use arkgate_engine::eval::{REASON_CRS_RESPONSE_INCOMPLETE, REASON_CRS_RESPONSE_SCORE};
        use arkgate_engine::{Mode, ir::BodyFailure};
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
            ctx.lease = None;
            match self.trust.resolve(target) {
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
                Err(Refusal::Internal(why)) => {
                    return Error::e_explain(ErrorType::InternalError, why);
                }
            }
        };
        Ok(Box::new(self.trust.peer(target)?))
    }

    async fn connected_to_upstream(
        &self,
        _: &mut Session,
        _: bool,
        peer: &HttpPeer,
        #[cfg(unix)] _: std::os::unix::io::RawFd,
        #[cfg(windows)] _: std::os::windows::io::RawSocket,
        digest: Option<&pingora::protocols::Digest>,
        _: &mut Context,
    ) -> Result<()> {
        // Before the first byte of the request, as in `fetch`.
        self.trust.admit(peer, digest)
    }

    fn fail_to_connect(
        &self,
        _: &mut Session,
        _: &HttpPeer,
        ctx: &mut Context,
        e: Box<Error>,
    ) -> Box<Error> {
        if let Some(lease) = ctx.lease.as_ref() {
            let change = lease.outcome_connect_failed(self.trust.now_ms());
            note_outlier(&self.metrics, lease, change);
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
        if !session.req_header().method.is_idempotent() || session.as_ref().retry_buffer_truncated()
        {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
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
        let _ = crate::trace::error(s, status, bytes::Bytes::new()).await;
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
        if let Some(mut event) = ctx.audit.take() {
            if let Some(resp) = s.response_written() {
                event.status = resp.status.as_u16();
            }
            event.total_us = ctx.start.elapsed().as_micros() as u64;
            let upstream = ctx.upstream_answer && matches!(event.decision, "allow" | "shadow");
            self.observe(ctx.inspection.as_ref(), upstream, &mut event);
            self.audit.submit(event);
        }
    }
}

impl Proxy {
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
            Err(Refusal::Internal(why)) => Error::e_explain(ErrorType::InternalError, why),
        }
    }

    /// Gives a finished request to the behavior layer. The answer is with
    /// the client by now. A stage of the client is recorded as a reason in
    /// shadow mode and changes nothing else.
    fn observe(&self, inspection: Option<&Inspection>, upstream: bool, event: &mut AuditRecord) {
        let Some((inspection, seen)) = inspection.and_then(|i| Some((i, i.seen.get()?))) else {
            return;
        };
        let routes = &inspection.snapshot.engine.policy().routes;
        let Some(node) = routes.get(seen.route).and_then(|r| r.behavior.as_ref()) else {
            return;
        };
        let refused = event.reasons.iter().any(|reason| reason == "JWT_INVALID");
        // The clock of the limiter, in ticks of 100 ms.
        let now = (self.governor.micros() / 100_000) as u32;
        let account = inspection.account.get().copied();
        let outcome = (event.status, refused, upstream);
        let counted = self.behavior.observe(seen, node, account, outcome, now);
        let Some((reasons, record)) = counted else {
            return;
        };
        event.behavior = record;
        for reason in reasons {
            if !event.shadow_reasons.contains(&reason) {
                event.shadow_reasons.push(reason);
            }
        }
    }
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

/// The reason of a policy that was refused, when it is a route that
/// reserves more than `aggregate-memory`.
fn over_budget<'a>(
    error: &'a (dyn std::error::Error + Send + Sync + 'static),
) -> Option<&'a crate::config::OverBudget> {
    error.downcast_ref()
}

pub fn serve(config: Config) -> Startup<()> {
    if let Some(reason) = config.unserved() {
        return Err(Box::new(crate::config::Unserved::new(reason)));
    }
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
    // The one reason that is shown: it has no part of the policy but the
    // name of a route.
    if let Some(reason) = booted
        .as_ref()
        .err()
        .and_then(|error| over_budget(error.as_ref()))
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
    metrics.upstreams(trust.clone())?;
    // The table is built here, before a listener is open, and again only
    // by a reload that changes the block.
    // The reason has nothing of the file but the name of the setting, so
    // it is shown, with or without a block in the policy.
    let behavior = crate::behavior::cells(cfg.behavior_cells)
        .inspect_err(|reason| eprintln!("error: {reason}"))?;
    let behavior = Arc::new(crate::behavior::Tracker::new(behavior, metrics.clone())?);
    behavior.retain(live.get().engine.policy());
    if let Some(addr) = cfg.store {
        crate::sync::start(addr, &governor, metrics.clone())?;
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
        let proxy = Proxy {
            config: cfg.clone(),
            listener: l.clone(),
            live: live.clone(),
            audit: audit.clone(),
            metrics: metrics.clone(),
            keys: keys.clone(),
            governor: governor.clone(),
            behavior: behavior.clone(),
            connector: connector.clone(),
            trust: trust.clone(),
            cache: cache.clone(),
            budget: budget.clone(),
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
            let mut tls = TlsSettings::intermediate(cert, key)?;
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
                keys.refresh();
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
                        warn_cors(live.get().engine.policy());
                        governor.retain(live.get().engine.policy());
                        behavior.retain(live.get().engine.policy());
                        refused = false;
                        eprintln!("policy: {} is active", live.get().version);
                        "success"
                    }
                    Err(error) => {
                        // The reason can contain parts of the policy, so it
                        // stays out of the log, but for the one that names
                        // only a route. Once for a series is enough.
                        if let Some(reason) = over_budget(error.as_ref()).filter(|_| !refused) {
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
    use std::path::Path;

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
        let behavior = crate::behavior::Tracker::new(1_024, metrics.clone());
        let behavior = Arc::new(behavior.unwrap());
        Proxy {
            listener: config.listeners[0].clone(),
            trust: Arc::new(Trust::above(&config.upstreams, floor).unwrap()),
            config: Arc::new(config),
            live: Arc::new(live),
            audit: Audit::new(std::io::sink(), metrics.clone()).unwrap(),
            metrics,
            keys: Default::default(),
            governor: Arc::new(crate::limits::Governor::new(1)),
            behavior,
            connector: Arc::new(pingora::connectors::http::Connector::new(None)),
            cache: Arc::new(crate::cache::Store::new(1 << 20)),
            budget: Arc::new(tokio::sync::Semaphore::new(1024)),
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
                    lease: None,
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
}
