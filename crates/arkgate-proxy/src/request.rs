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
///
/// On a route with a `prompt` node, the text for the model is
/// read there too. What is left of it is a count, a sketch and a hash.
fn evaluate(
    snapshot: &Snapshot,
    reader: Option<&(Arc<crate::behavior::Tracker>, usize)>,
    view: &RequestView<'_>,
    now: u64,
) -> (Result<Decision, EngineError>, Read) {
    let engine = &snapshot.engine;
    let policy = engine.policy();
    let Some((tracker, route)) = reader else {
        return (engine.evaluate(view, now), Read::default());
    };
    let account = policy.routes.get(*route);
    let account = account.and_then(|route| route.behavior.as_ref()?.account.as_ref());
    let takes = policy.prompts.as_ref().and_then(|node| node.route(*route));
    if account.is_none() && takes.is_none() {
        return (engine.evaluate(view, now), Read::default());
    }
    let mut read = Read::default();
    let result = engine.evaluate_reading(view, now, &mut |body| {
        read.account = account.and_then(|node| tracker.account(node, body));
        read.prompt = takes.and_then(|route| crate::prompt::read(route, body));
    });
    if takes.is_some() && read.prompt.is_none() {
        tracker.unprompted();
    }
    (result, read)
}

/// What was read from the body of a request while the engine had it.
#[derive(Default)]
struct Read {
    account: Option<arkgate_behavior::Hashed>,
    prompt: Option<arkgate_behavior::prompt::Asked>,
}

// Pingora 0.9.1 retains up to 64 KiB for replay. Never forward a partial copy.
static BUFFERS: Semaphore = Semaphore::const_new(512);

pub struct Inspection {
    pub snapshot: Arc<Snapshot>,
    pub keys: Arc<crate::auth::Keys>,
    pub governor: Option<Arc<crate::limits::Governor>>,
    /// The behavior layer, and what this request gave it.
    pub behavior: Option<Arc<crate::behavior::Tracker>>,
    /// Combined scoring, which can stop a request of a client before it is
    /// forwarded.
    pub scoring: Option<Arc<crate::scoring::Scoring>>,
    pub seen: OnceLock<crate::behavior::Seen>,
    /// The object that the request asks for, on a route whose
    /// `id` has a `kind`.
    pub asked: OnceLock<arkgate_behavior::Hashed>,
    /// The signature of the request, when the policy looks for
    /// campaigns.
    pub signature: OnceLock<u64>,
    /// The shapes of the connection of the request, when the
    /// proxy accepted it with TLS, and whether its listener offers
    /// HTTP/2.
    pub connection: Option<(u64, u64)>,
    pub offers_h2: bool,
    pub account: OnceLock<arkgate_behavior::Hashed>,
    /// What the request has a model read, on a route with a
    /// `prompt` node.
    pub prompt: OnceLock<arkgate_behavior::prompt::Asked>,
    pub retry_after: OnceLock<u64>,
    /// The subject of the token that the route verified. Only a flow that
    /// binds the subject reads it, and it goes into no record.
    pub subject: OnceLock<crate::auth::Subject>,
    /// The subject whose stage of combined scoring held the request. Such a request is not evaluated, so `subject` stays empty: only
    /// the score reads this, for the input `persistence`.
    pub held_subject: OnceLock<crate::auth::Subject>,
    /// The headers of the answer of a stage that asks for work,
    /// beside what the decision says.
    pub answer_headers: OnceLock<crate::scoring::AnswerHeaders>,
    /// The flow whose guard the request is outside of: an index
    /// into the flows of the policy. Decided where the route is chosen, and
    /// acted on where a step of a flow is.
    pub outside: OnceLock<usize>,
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

/// Inflates a compressed request body for inspection. The bytes that the
/// inflation may produce are taken from the process budget first (and from
/// the share of one client), and the inflation runs on the inspection workers
/// like the CRS does, not on an async worker. The reservation goes into the
/// work and comes back with its answer: when the request gives up first, the
/// worker still holds the bytes and frees them when it ends. The answer is the
/// inflated body with its reservation, to keep until the decision is made, or
/// a status and a reason code.
pub(crate) async fn inflate_body(
    coding: crate::inflate::Coding,
    input: bytes::Bytes,
    limit: u64,
    client: crate::ws_tunnel::ClientKey,
    budget: Duration,
) -> Result<(bytes::Bytes, crate::inflate::Reservation), (u16, &'static str)> {
    let refusal = crate::inflate::Refusal::Budget;
    // What is used is reserved, not the most that is possible: the work starts
    // with one step (or less, for a small limit) and grows it with its output.
    let first = crate::inflate::first_step(input.len(), limit);
    let Some(held) = crate::inflate::Reservation::take(client, first) else {
        return Err((refusal.status(), refusal.reason()));
    };
    let work = move || {
        let mut held = held;
        let out = crate::inflate::inflate_with(coding, &input, limit, Some(&mut held));
        (out, held)
    };
    let (result, mut held) = match crate::pool::shared() {
        Some(pool) => match pool.run(budget, work).await {
            crate::pool::Outcome::Done(done, _) => done,
            crate::pool::Outcome::Failed => return Err((503, "ENGINE_ERROR")),
            crate::pool::Outcome::Timeout => return Err((503, "INSPECT_TIMEOUT")),
            crate::pool::Outcome::Overload => return Err((503, "INSPECT_OVERLOAD")),
        },
        None => work(),
    };
    match result {
        Ok(out) => {
            held.shrink(out.len() as u64);
            Ok((bytes::Bytes::from(out), held))
        }
        Err(refusal) => Err((refusal.status(), refusal.reason())),
    }
}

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
    /// A place for a body that a sequence flow reads itself. `Ok(None)`
    /// when inspection holds one for this request already, `Ok(Some(..))`
    /// with a place that the caller gives back as soon as the body is read,
    /// and an error when all places are taken.
    pub(crate) fn borrow(&self) -> Result<Option<SemaphorePermit<'static>>, ()> {
        if self.permit.get().is_some() {
            return Ok(None);
        }
        BUFFERS.try_acquire().map(Some).map_err(|_| ())
    }

    pub fn new(snapshot: Arc<Snapshot>, mode: ListenerMode, verified: bool) -> Self {
        Self {
            snapshot,
            keys: Arc::default(),
            governor: None,
            behavior: None,
            scoring: None,
            seen: OnceLock::new(),
            asked: OnceLock::new(),
            signature: OnceLock::new(),
            connection: None,
            offers_h2: false,
            account: OnceLock::new(),
            prompt: OnceLock::new(),
            retry_after: OnceLock::new(),
            subject: OnceLock::new(),
            held_subject: OnceLock::new(),
            answer_headers: OnceLock::new(),
            outside: OnceLock::new(),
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
        let engine = &self.snapshot.engine;
        // The signature of the request, from the headers as they
        // came: before the check that can refuse it, so that a program
        // that sends what is no HTTP is counted too, and before the
        // identity is resolved, which removes headers.
        let campaigns = engine.policy().scoring.as_ref();
        let signed = (self.mode != ListenerMode::Gateway
            && campaigns.is_some_and(|block| block.campaign.is_some()))
        .then_some(self.scoring.as_ref())
        .flatten()
        .map(|scoring| (scoring, scoring.signature(s.req_header())));
        // The shape of the connection is a part of the signature, when the connection is the one of the client: one program
        // has one shape, whatever it writes into its headers.
        let sign = |shapes: Option<(u64, u64)>| {
            if let Some((scoring, signature)) = signed {
                let (tls, h2) = shapes.unwrap_or((0, 0));
                let _ = self.signature.set(scoring.shaped(signature, tls, h2));
            }
        };
        let Some(target) = strict::validate(s.req_header(), &s.to_h1_raw()) else {
            // Combined scoring counts this refusal for its client, so the
            // client is resolved first. The peer of a connection that comes
            // through a trusted ingress is the ingress itself.
            if let Ok(identity) = identity::resolve(
                s.req_header_mut(),
                audit.peer,
                self.verified,
                &engine.policy().trust,
            ) {
                audit.client = identity.client;
                audit.ingress = identity.ingress;
                audit.identity_discarded = identity.discarded;
            }
            sign(self.connection.filter(|_| audit.ingress.is_none()));
            return Ok(local(400, "INVALID_HTTP", None));
        };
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
        if let Some(flow) = engine.outside(route, &target.host, &target.path) {
            let _ = self.outside.set(flow);
        }
        // Who the request says it is: the signature of an agent
        // that the policy knows, or the word of one in its `User-Agent`.
        if let Some(block) = engine.policy().agents.as_ref() {
            if self.mode != ListenerMode::Gateway
                && let Some(host) = strict::request_host(req)
            {
                audit.agent = crate::agent::judge(block, req, host, crate::snapshot::now());
            }
            // The header that tells an upstream who signed is written
            // here, before anything reads the request for a cache or for
            // an upstream: a client never writes it.
            crate::agent::forward(block, s.req_header_mut(), audit.agent.as_ref());
            let refused = audit
                .agent
                .as_ref()
                .and_then(|record| crate::agent::refusal(record, id.clone()));
            if let Some(refused) = refused {
                sign(self.connection.filter(|_| audit.ingress.is_none()));
                return Ok(refused);
            }
        }
        // What the connection of the request looks like. The
        // header in which an ingress names a shape is taken off a request
        // that came through none, on every listener, before anything
        // reads it.
        let direct = audit.ingress.is_none();
        if let Some(node) = engine.policy().shapes.as_ref() {
            crate::shape::strip(node, s.req_header_mut(), direct);
            let req = s.req_header();
            let now = self
                .governor
                .as_ref()
                .map(|g| (g.micros() / 100_000) as u32);
            if self.mode != ListenerMode::Gateway
                && let (Some(behavior), Some(now)) = (self.behavior.as_ref(), now)
            {
                audit.shape = behavior.shaped(&crate::shape::Asked {
                    node,
                    headers: &req.headers,
                    version: req.version,
                    client: identity.client,
                    direct,
                    connection: self.connection,
                    offers_h2: self.offers_h2,
                    vouched: audit.agent.as_ref().is_some_and(|agent| agent.verified()),
                    now,
                });
            }
        }
        let known = audit.shape.as_ref().map(|record| record.shapes);
        sign(known.or(self.connection.filter(|_| direct)));
        let req = s.req_header();
        // An agent that the policy keeps the client score away from is
        // neither held nor asked by a stage.
        let spared = audit.agent.as_ref().is_some_and(|agent| agent.unscored);
        let preflight =
            crate::cors::preflight(req, self.mode, route.is_some_and(|r| r.cors.is_some()));
        // A client that a stage of combined scoring holds is stopped here,
        // before its body is read. One lookup, see `scoring.rs`.
        let scoring = (self.mode != ListenerMode::Gateway && !spared)
            .then(|| {
                let scoring = self.scoring.as_ref()?;
                let now = (self.governor.as_ref()?.micros() / 100_000) as u32;
                Some((scoring, engine.policy().scoring.as_ref()?, now))
            })
            .flatten();
        // With `spares`, a request whose token a route is about to
        // verify is not asked here: its subject decides, below. A request
        // that turns out to have no subject is asked there.
        let spares = scoring.is_some_and(|(_, block, _)| block.subject.is_some_and(|s| s.spares));
        let later = spares && !preflight && route.is_some();
        // What a stage that slows held this request for, so that the stage
        // of its subject does not hold it a second time.
        let mut waited = None;
        // And for how long: the time that the proxy made the request wait
        // is no time that its inspection took, so the limit of the
        // inspection does not count it.
        let mut idle = Duration::ZERO;
        // And whether it had the work that the stage of its address asks
        // for: the stage of its subject then reads the same proof.
        let mut worked = None;
        if !later && let Some((scoring, block, now)) = scoring {
            if let Some(held) = scoring.gate(identity.client, block, now, id.clone(), audit) {
                return Ok(held);
            }
            // A stage that asks for work: a request without the proof is
            // answered here, with the token to work on.
            let client = identity.client;
            let asked = scoring.work(client, None, s.req_header(), &mut worked, id.clone(), audit);
            if let Some((asked, headers)) = asked {
                let _ = self.answer_headers.set(headers);
                return Ok(asked);
            }
            // A stage that slows: the request waits here, before its body
            // is read, and then goes on.
            let before = Instant::now();
            let slow = scoring.slow(identity.client, None, &mut waited, id.clone(), audit);
            if let Some(full) = slow.await {
                return Ok(full);
            }
            idle += before.elapsed();
        }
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
            let place = r.behavior.as_ref().and_then(|node| node.object.as_ref());
            let asked = (target.path.as_str(), target.query.as_slice());
            let _ = self
                .seen
                .set(tracker.seen_at(identity.client, asked, index, place));
            let given = engine.policy().given.as_ref();
            if let Some(object) = given.and_then(|g| tracker.asked(g, asked, index, place)) {
                let _ = self.asked.set(object);
            }
        }
        if !preflight && let Some(r) = route {
            let verified = self.keys.verify(&r.id, &req.headers);
            // The subject of a verified token has a score of its own, and a
            // stage of it holds the request from any address. A request
            // without one is asked by its address, if that was put off.
            let subject = verified.as_ref().ok().and_then(|v| v.subject.as_ref());
            if let Some((scoring, block, now)) = scoring {
                let held = match subject {
                    Some(subject) => {
                        let (client, bytes) = (identity.client, subject.as_bytes());
                        scoring.gate_subject(client, bytes, block, now, id.clone(), audit)
                    }
                    None if later => scoring.gate(identity.client, block, now, id.clone(), audit),
                    None => None,
                };
                // Whose stage acted, for the input `persistence`: a request
                // that it refuses, here or because no place to wait in was
                // left, is counted for that subject.
                let of_subject = |audit: &AuditRecord| {
                    let by = audit.scoring.as_ref().and_then(|record| record.by);
                    subject.filter(|_| by == Some("subject")).cloned()
                };
                if let Some(held) = held {
                    if let Some(subject) = of_subject(audit) {
                        let _ = self.held_subject.set(subject);
                    }
                    return Ok(held);
                }
                let bytes = subject.map(crate::auth::Subject::as_bytes);
                let (client, header) = (identity.client, s.req_header());
                let asked = scoring.work(client, bytes, header, &mut worked, id.clone(), audit);
                if let Some((asked, headers)) = asked {
                    if let Some(subject) = of_subject(audit) {
                        let _ = self.held_subject.set(subject);
                    }
                    let _ = self.answer_headers.set(headers);
                    return Ok(asked);
                }
                let before = Instant::now();
                let slow = scoring.slow(identity.client, bytes, &mut waited, id.clone(), audit);
                if let Some(full) = slow.await {
                    if let Some(subject) = of_subject(audit) {
                        let _ = self.held_subject.set(subject);
                    }
                    return Ok(full);
                }
                idle += before.elapsed();
            }
            match verified {
                Err(crate::auth::Failure::Invalid) => return Ok(local(401, "JWT_INVALID", id)),
                Err(crate::auth::Failure::Stale) if r.on_engine_error != FailPolicy::FailOpen => {
                    return Ok(local(503, "JWKS_STALE", id));
                }
                Err(crate::auth::Failure::Stale) => audit.identity_discarded = true,
                Ok(verified) => {
                    if let Some(subject) = verified.subject {
                        let _ = self.subject.set(subject);
                    }
                }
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
        let mut compressed = crate::inflate::Coding::Identity;
        let inflate_limit = policy.as_ref().map_or(0, |p| p.max_bytes);
        if let Some(p) = policy {
            // A compressed body is refused unless the process file chose to
            // inflate it for inspection or to pass it.
            compressed = crate::inflate::coding(
                req.headers
                    .get_all("content-encoding")
                    .iter()
                    .map(|v| v.as_bytes()),
            );
            if compressed != crate::inflate::Coding::Identity
                && (compressed == crate::inflate::Coding::Other
                    || crate::inflate::mode() == crate::inflate::Mode::Refuse)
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
        // The copy for inspection. The upstream gets the bytes as they came.
        let mut data = data;
        // Holds the share of the inflation budget until the decision is made.
        let mut inflated = None;
        if compressed != crate::inflate::Coding::Identity && !oversize && !timed_out {
            if crate::inflate::mode() == crate::inflate::Mode::Pass {
                // The operator chose to pass it without inspection.
                data = None;
            } else {
                let input = data.clone().filter(|bytes| !bytes.is_empty());
                if let Some(input) = input {
                    let budget = deadline.map_or(WORKER_BUDGET, |total| {
                        total.saturating_sub(began.elapsed().saturating_sub(idle))
                    });
                    match inflate_body(
                        compressed,
                        input,
                        inflate_limit,
                        crate::ws_tunnel::client_key(Some(audit), None)
                            .unwrap_or(crate::ws_tunnel::ClientKey::of(identity.client)),
                        budget,
                    )
                    .await
                    {
                        Ok((out, held)) => {
                            data = Some(out);
                            inflated = Some(held);
                        }
                        Err((status, reason)) => return Ok(local(status, reason, id)),
                    }
                }
            }
        }
        let _inflated = inflated;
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
        audit.lists = crate::lists::reported(identity.client);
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
        let subject = self.subject.get().map(crate::auth::Subject::as_bytes);
        // In gateway mode only a preflight arrives here, because the branch
        // above returned for every other request. The design limits it first.
        if self.mode == ListenerMode::Gateway {
            let mut decision = Decision::allow(id);
            if let (Some(governor), Some(route)) = (&self.governor, route)
                && let Some(seconds) =
                    governor.enforce(&self.snapshot.engine, route, &view, subject, &mut decision)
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
                let budget = deadline.map_or(WORKER_BUDGET, |total| {
                    total.saturating_sub(began.elapsed().saturating_sub(idle))
                });
                let owned = Owned::from(&view);
                let snapshot = self.snapshot.clone();
                let now = audit.timestamp;
                let reader = reader.clone();
                let work = move || evaluate(&snapshot, reader.as_ref(), &owned.view(), now);
                match pool.run(budget, work).await {
                    crate::pool::Outcome::Done((result, read), ran) => {
                        self.keep(read);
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
                let result = result.map(|(result, read)| {
                    self.keep(read);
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
            && let Some(seconds) =
                governor.enforce(&self.snapshot.engine, route, &view, subject, &mut decision)
        {
            let _ = self.retry_after.set(seconds);
        }
        // What the request has a model read. A request that
        // something stopped is noted and not counted for a budget. One
        // that is over a budget is refused when the policy says so, with
        // the time that is left of the window.
        if let (Some(asked), Some(behavior), Some(governor)) =
            (self.prompt.get(), &self.behavior, &self.governor)
            && let Some(node) = self.snapshot.engine.policy().prompts.as_ref()
        {
            let who = crate::prompt::Who {
                headers: &req.headers,
                subject,
                client: identity.client,
            };
            let now = (governor.micros() / 100_000) as u32;
            let forwarded = !decision.stops_request();
            if let Some(record) = behavior.prompted(node, &who, asked, (forwarded, now)) {
                if forwarded && record.retry.is_some() {
                    decision.action = Action::Block { status: 429 };
                    let reason = ReasonCode::new(crate::prompt::REASON_BUDGET);
                    decision.reasons.push(reason.expect("static reason"));
                }
                audit.prompt = Some(record);
            }
        }
        Ok(decision)
    }
}

impl Inspection {
    /// Keeps what was read from the body for the rest of the request.
    fn keep(&self, read: Read) {
        if let Some(account) = read.account {
            let _ = self.account.set(account);
        }
        if let Some(prompt) = read.prompt {
            let _ = self.prompt.set(prompt);
        }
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

    /// The tests of the inflation share the one pool of the process.
    static POOL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn gzip(data: &[u8]) -> bytes::Bytes {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        bytes::Bytes::from(encoder.finish().unwrap())
    }

    fn client(n: u8) -> crate::ws_tunnel::ClientKey {
        crate::ws_tunnel::ClientKey::of(std::net::IpAddr::from([203, 0, 113, n]))
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn an_inflated_body_holds_its_reservation_until_it_is_dropped() {
        let _alone = POOL.lock().unwrap_or_else(|p| p.into_inner());
        let key = client(1);
        let (out, held) = runtime()
            .block_on(inflate_body(
                crate::inflate::Coding::Gzip,
                gzip(b"{\"a\":1}"),
                1 << 20,
                key,
                Duration::from_secs(5),
            ))
            .unwrap();
        assert_eq!(&out[..], b"{\"a\":1}");
        assert_eq!(crate::inflate::client_held(key), 7);
        drop(held);
        assert_eq!(crate::inflate::client_held(key), 0);
    }

    #[test]
    fn a_client_over_its_share_gets_503_and_a_bad_body_gives_it_back() {
        let _alone = POOL.lock().unwrap_or_else(|p| p.into_inner());
        let key = client(2);
        let share = crate::inflate::DEFAULT_BUDGET / crate::inflate::CLIENT_SHARE;
        let all = crate::inflate::Reservation::take(key, share).expect("the share");
        let refused = runtime().block_on(inflate_body(
            crate::inflate::Coding::Gzip,
            gzip(b"{}"),
            1 << 20,
            key,
            Duration::from_secs(5),
        ));
        assert_eq!(refused.unwrap_err(), (503, "BODY_INFLATE_BUDGET"));
        drop(all);
        let bad = runtime().block_on(inflate_body(
            crate::inflate::Coding::Gzip,
            bytes::Bytes::from_static(b"not gzip at all"),
            1 << 20,
            key,
            Duration::from_secs(5),
        ));
        assert_eq!(bad.unwrap_err(), (400, "BODY_INFLATE_INVALID"));
        assert_eq!(crate::inflate::client_held(key), 0);
    }

    #[test]
    fn a_request_that_gives_up_leaves_the_bytes_with_the_work() {
        let _alone = POOL.lock().unwrap_or_else(|p| p.into_inner());
        crate::pool::start(1);
        let key = client(3);
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
        // Busy workers, so that the inflation waits in the queue.
        let blockers: Vec<_> = (0..2)
            .map(|_| {
                let wait = wait.clone();
                std::thread::spawn(move || {
                    runtime().block_on(crate::pool::shared().unwrap().run(
                        Duration::from_secs(30),
                        move || {
                            let _ = wait.lock().unwrap().recv();
                        },
                    ))
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        let gave_up = runtime().block_on(inflate_body(
            crate::inflate::Coding::Gzip,
            gzip(b"{}"),
            1 << 20,
            key,
            Duration::from_millis(50),
        ));
        assert_eq!(gave_up.unwrap_err(), (503, "INSPECT_TIMEOUT"));
        assert!(
            crate::inflate::client_held(key) > 0,
            "the work still holds the bytes after the request left"
        );
        for _ in 0..2 {
            let _ = release.send(());
        }
        for blocker in blockers {
            let _ = blocker.join();
        }
        let start = Instant::now();
        while crate::inflate::client_held(key) > 0 {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "never given back"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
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
