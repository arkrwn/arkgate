//! Policy evaluation.

use std::borrow::Cow;
use std::collections::HashMap;

use ipnet::IpNet;
use serde_json::Value;

use crate::body::{self, BodyError, CompiledSchema, ParsedBody};
use crate::decision::{Action, Decision, Mode, ReasonCode};
use crate::error::EngineError;
use crate::ir::{self, CompiledPolicy};
use crate::matcher::Matcher;
use crate::request::{BodyView, RequestView};

/// Reason recorded when a body exceeds the route limit and the route blocks it.
pub const REASON_BODY_OVERSIZE: &str = "BODY_OVERSIZE";
/// Reason recorded when a body cannot be parsed and the route blocks it.
pub const REASON_BODY_UNPARSEABLE: &str = "BODY_UNPARSEABLE";
/// Reason recorded when the media type differs from the one the route declares.
pub const REASON_BODY_CONTENT_TYPE: &str = "BODY_CONTENT_TYPE";
/// Reason recorded when a body violates the route schema.
pub const REASON_BODY_SCHEMA: &str = "BODY_SCHEMA";

/// Runs the imported CRS program on a request and records the outcome.
///
/// A shadow route records what would have happened and changes nothing.
fn apply_crs(
    program: &crate::crs::Prepared,
    settings: &ir::CrsRoute,
    request: &RequestView<'_>,
    decision: &mut Decision,
) {
    let mut target = request.raw_path.as_bytes().to_vec();
    if let Some(query) = request.raw_query {
        target.push(b'?');
        target.extend_from_slice(query.as_bytes());
    }
    let headers: Vec<(String, Vec<u8>)> = request
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), value.as_bytes().to_vec()))
        .collect();
    let (body, oversize) = match request.body {
        BodyView::Bytes { data, .. } => (Some(data), false),
        BodyView::Absent => (None, false),
        BodyView::Oversize => (None, true),
    };
    let tx = crate::crs::Transaction::request(
        request.method,
        &target,
        request.protocol,
        &headers,
        body,
        crate::xml::Limits::default(),
    );
    let score = program.evaluate_at(&tx, settings.levels());
    decision.score = Some(score.points);
    decision
        .matched
        .extend(score.matched.iter().map(|id| format!("crs-{id}")));
    let enforce = settings.mode == Mode::Enforce;
    let record = |code: &'static str, status: u16, decision: &mut Decision| {
        let reason = reason_code(code);
        if enforce && !decision.stops_request() {
            decision.action = Action::Block { status };
            decision.reasons.push(reason);
        } else if !enforce {
            decision.shadow_reasons.push(reason);
        }
    };
    if score.blocked {
        record(REASON_CRS_SCORE, STATUS_CRS, decision);
    }
    if (oversize || tx.incomplete().is_some())
        && let ir::BodyFailure::Block { status } = settings.on_incomplete
    {
        record(REASON_CRS_INCOMPLETE, status, decision);
    }
}

/// Reason recorded when the CRS anomaly score reaches the request threshold.
pub const REASON_CRS_SCORE: &str = "CRS_ANOMALY_SCORE";
/// Reason recorded when the CRS program could not inspect the whole request.
pub const REASON_CRS_INCOMPLETE: &str = "CRS_INCOMPLETE";
/// Reason recorded when the CRS anomaly score reaches the response threshold.
pub const REASON_CRS_RESPONSE_SCORE: &str = "CRS_RESPONSE_SCORE";
/// Reason recorded when a response body was too large to inspect.
pub const REASON_CRS_RESPONSE_INCOMPLETE: &str = "CRS_RESPONSE_INCOMPLETE";
/// Status returned when the CRS anomaly score reaches the request threshold.
pub const STATUS_CRS: u16 = 403;

/// Status returned when the media type differs from the one the route declares.
pub const STATUS_CONTENT_TYPE: u16 = 415;
/// Status returned when a body violates the route schema.
pub const STATUS_SCHEMA: u16 = 400;

/// The outcome of the response rules for one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseVerdict {
    pub score: u32,
    pub matched: Vec<String>,
    /// The anomaly score reached the response threshold of the program.
    pub over_threshold: bool,
}

/// A compiled policy prepared for evaluation.
///
/// Building an engine compiles every pattern once. Evaluation takes `&self`,
/// allocates as little as possible, and never blocks.
pub struct Engine {
    policy: CompiledPolicy,
    rules: Vec<Rule>,
    routes: Vec<Route>,
    /// Exceptions grouped by the rule they apply to.
    exceptions: HashMap<String, Vec<Exception>>,
    crs: Option<crate::crs::Prepared>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("routes", &self.routes.len())
            .field("rules", &self.rules.len())
            .field("crs", &self.crs.is_some())
            .finish()
    }
}

#[derive(Debug)]
struct Route {
    rules: Vec<Rule>,
    /// The condition of each rate limit of the route, in their order.
    limits: Vec<Option<Cond>>,
    schema: Option<CompiledSchema>,
}

#[derive(Debug)]
struct Rule {
    id: String,
    mode: Mode,
    when: Cond,
    action: Action,
    reason: ReasonCode,
}

#[derive(Debug)]
struct Exception {
    id: String,
    when: Cond,
    expires_at: u64,
}

#[derive(Debug)]
enum Cond {
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    Ip(Vec<IpNet>),
    Country(Vec<String>),
    Asn(Vec<u32>),
    Host(Matcher),
    Path(Matcher),
    Method(Vec<String>),
    Header { name: String, matcher: ValueTest },
    Query { name: String, matcher: ValueTest },
    Json { pointer: String, matcher: Json },
    JsonKeyAnywhere(Vec<String>),
    AddressList(String),
    Bot(crate::bot::Signal),
    Ssrf(crate::ssrf::Source),
    Canary(crate::canary::Canary),
}

/// A prepared [`ir::ValueMatch`].
#[derive(Debug)]
enum ValueTest {
    Absent,
    Present,
    Value(Matcher),
}

/// A prepared [`ir::JsonMatch`].
#[derive(Debug)]
enum Json {
    Absent,
    Present,
    In(Vec<ir::JsonScalar>),
    Gt(f64),
    Lt(f64),
    Str(Matcher),
}

impl Engine {
    /// Prepares a policy for evaluation.
    pub fn new(policy: CompiledPolicy) -> Result<Self, EngineError> {
        let rules = policy
            .rules
            .iter()
            .map(prepare_rule)
            .collect::<Result<_, _>>()?;
        let routes = policy
            .routes
            .iter()
            .map(|route| {
                Ok(Route {
                    rules: route
                        .rules
                        .iter()
                        .map(prepare_rule)
                        .collect::<Result<_, _>>()?,
                    limits: route
                        .rate_limits
                        .iter()
                        .map(|limit| limit.when.as_ref().map(prepare).transpose())
                        .collect::<Result<_, _>>()?,
                    schema: match route.body.as_ref().and_then(|body| body.schema.as_ref()) {
                        Some(schema) => Some(CompiledSchema::new(schema)?),
                        None => None,
                    },
                })
            })
            .collect::<Result<_, EngineError>>()?;
        let mut exceptions: HashMap<String, Vec<Exception>> = HashMap::new();
        for exception in &policy.exceptions {
            exceptions
                .entry(exception.rule.clone())
                .or_default()
                .push(Exception {
                    id: exception.id.clone(),
                    when: prepare(&exception.when)?,
                    expires_at: exception.expires_at,
                });
        }
        let uses_crs = policy.routes.iter().any(|route| route.crs.is_some());
        // A level outside the range would leave a route with fewer rules
        // than its policy says, so such a policy does not load.
        let mut settings = policy.routes.iter().filter_map(|route| route.crs.as_ref());
        if settings.any(|crs| !crs.levels().valid()) {
            return Err(EngineError::Rejected("CRS paranoia level of a route"));
        }
        let crs = match policy.crs.clone() {
            Some(program) => Some(program.prepare()?),
            None if uses_crs => {
                return Err(EngineError::Rejected("route uses CRS without a program"));
            }
            None => None,
        };
        Ok(Self {
            policy,
            rules,
            routes,
            exceptions,
            crs,
        })
    }

    /// The policy this engine was built from.
    pub fn policy(&self) -> &CompiledPolicy {
        &self.policy
    }

    /// Returns the first route that matches, without evaluating any rule.
    ///
    /// The proxy adapter uses this to learn the body limits and the upstream
    /// before it reads the body. `path` must already be normalized.
    pub fn route(&self, method: &str, host: &str, path: &str) -> Option<&ir::Route> {
        self.route_index(method, &normalize_host(host), path)
            .map(|index| &self.policy.routes[index])
    }

    /// The flow whose guard a request is outside of: the first
    /// flow in `enforce`, or without one the first in `shadow`, with a
    /// guard whose prefix the path is under, on the host of the
    /// guard when it names one, while `route` is neither a step of a flow
    /// nor one of the routes that the guard leaves open. `route` is the
    /// route that [`Engine::route`] gave for the same request, and `None`
    /// for a request that matches no route. The index is into
    /// `CompiledPolicy::flows`.
    ///
    /// The host and the path are read by the code that picks a route, so a
    /// request cannot be under a route and beside the guard over it. `path`
    /// must already be normalized.
    pub fn outside(&self, route: Option<&ir::Route>, host: &str, path: &str) -> Option<usize> {
        if self.policy.flows.iter().all(|flow| flow.guards.is_empty()) {
            return None;
        }
        let host = normalize_host(host);
        let outside =
            |flow: &ir::Flow| {
                flow.guards.iter().any(|guard| {
                    guard
                        .host
                        .as_deref()
                        .is_none_or(|expected| expected == host)
                        && crate::matcher::path_under(&guard.prefix, path)
                        && route.is_none_or(|route| {
                            // A step of any flow has the rule of its own flow.
                            !guard.open.contains(&route.id)
                                && !self.policy.flows.iter().any(|other| {
                                    other.steps.iter().any(|step| step.route == route.id)
                                })
                        })
                })
            };
        // A flow that refuses goes before one that only records, wherever
        // the two stand in the policy: a guard in `shadow` never opens
        // what a guard in `enforce` closes.
        let mut recorded = None;
        for (index, flow) in self.policy.flows.iter().enumerate() {
            if !outside(flow) {
                continue;
            }
            if flow.mode == crate::Mode::Enforce {
                return Some(index);
            }
            recorded.get_or_insert(index);
        }
        recorded
    }

    fn route_index(&self, method: &str, host: &str, path: &str) -> Option<usize> {
        self.policy.routes.iter().position(|route| {
            let matcher = &route.matcher;
            matcher
                .host
                .as_deref()
                .is_none_or(|expected| expected == host)
                && (matcher.methods.is_empty()
                    || matcher
                        .methods
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(method)))
                && match &matcher.path {
                    ir::PathMatch::Any => true,
                    ir::PathMatch::Exact(expected) => crate::matcher::path_is(expected, path),
                    ir::PathMatch::Prefix(prefix) => crate::matcher::path_under(prefix, path),
                }
        })
    }

    /// Evaluates one request.
    ///
    /// `now` is Unix time in seconds and is used for exception expiry. Rate
    /// limits are not evaluated here until the limiter task lands.
    ///
    /// Order: global rules, then the first matching route's body policy,
    /// then its rules, in declaration order. The first enforced match that
    /// stops the request ends evaluation. Shadow matches are recorded and
    /// evaluation continues. An exception that matches and has not expired
    /// removes its rule from consideration for this request, and its
    /// identifier is recorded in `matched`.
    ///
    /// Global rules and exceptions never see the body. A request without a
    /// body skips schema validation, and body conditions see no value.
    pub fn evaluate(&self, request: &RequestView<'_>, now: u64) -> Result<Decision, EngineError> {
        self.evaluate_reading(request, now, &mut |_| {})
    }

    /// As [`Self::evaluate`]. `read` gets the body that the route parsed
    /// for its own rules, so that a caller that needs a field of it does
    /// not parse it again. It is called at most once, and never for a
    /// request that was stopped before or by its body.
    pub fn evaluate_reading(
        &self,
        request: &RequestView<'_>,
        now: u64,
        read: &mut dyn FnMut(&ParsedBody),
    ) -> Result<Decision, EngineError> {
        let host = normalize_host(request.host);
        let route_index = self.route_index(request.method, &host, request.path);
        let mut decision =
            Decision::allow(route_index.map(|index| self.policy.routes[index].id.clone()));
        let mut ctx = Ctx {
            request,
            host: &host,
            body: None,
        };

        if self.apply_rules(&self.rules, &ctx, now, &mut decision) {
            return Ok(decision);
        }
        let Some(index) = route_index else {
            return Ok(decision);
        };
        let (route, prepared) = (&self.policy.routes[index], &self.routes[index]);

        let parsed;
        if let Some(policy) = &route.body {
            match self.read_body(policy, prepared.schema.as_ref(), request)? {
                BodyOutcome::Stop { status, reason } => {
                    decision.action = Action::Block { status };
                    decision.reasons.push(reason_code(reason));
                    return Ok(decision);
                }
                BodyOutcome::Continue(body) => {
                    parsed = body;
                    ctx.body = parsed.as_ref();
                    if let Some(body) = &parsed {
                        read(body);
                    }
                }
            }
        }

        if self.apply_rules(&prepared.rules, &ctx, now, &mut decision) {
            return Ok(decision);
        }
        if let (Some(program), Some(settings)) = (&self.crs, &route.crs) {
            apply_crs(program, settings, request, &mut decision);
        }
        Ok(decision)
    }

    /// Whether the rate limit at `limit` of a route of this policy counts
    /// the request. A limit without a `when` counts every request, and so
    /// does one that this engine does not know: the stricter answer.
    ///
    /// `body` is the body as the route parsed it, for a condition on a JSON
    /// value. Without it such a condition sees no value.
    pub fn limit_counts(
        &self,
        route: &ir::Route,
        limit: usize,
        request: &RequestView<'_>,
        body: Option<&ParsedBody>,
    ) -> bool {
        let index = self
            .policy
            .routes
            .iter()
            .position(|one| std::ptr::eq(one, route))
            .or_else(|| self.policy.routes.iter().position(|one| one.id == route.id));
        let Some(Some(when)) = index.and_then(|index| self.routes[index].limits.get(limit)) else {
            return true;
        };
        let host = normalize_host(request.host);
        when.test(&Ctx {
            request,
            host: &host,
            body,
        })
    }

    /// Runs the response rules of the CRS program on one complete response,
    /// at the paranoia levels of the route. Returns `None` when the policy
    /// has no program.
    pub fn evaluate_response(
        &self,
        status: u16,
        headers: &[(String, Vec<u8>)],
        body: Option<&[u8]>,
        settings: &ir::CrsRoute,
    ) -> Option<ResponseVerdict> {
        let program = self.crs.as_ref()?;
        let tx = crate::crs::Transaction::response(status, headers, body);
        let score = program.evaluate_at(&tx, settings.levels());
        Some(ResponseVerdict {
            score: score.points,
            matched: score.matched.iter().map(|id| format!("crs-{id}")).collect(),
            over_threshold: score.blocked,
        })
    }

    /// Applies rules in order. Returns true when an enforced rule stopped the request.
    fn apply_rules(
        &self,
        rules: &[Rule],
        ctx: &Ctx<'_>,
        now: u64,
        decision: &mut Decision,
    ) -> bool {
        for rule in rules {
            if !rule.when.test(ctx) {
                continue;
            }
            // Exceptions are checked without the body, like global rules.
            let exempt_ctx = Ctx { body: None, ..*ctx };
            let exception = self.exceptions.get(&rule.id).and_then(|list| {
                list.iter()
                    .find(|e| now < e.expires_at && e.when.test(&exempt_ctx))
            });
            if let Some(exception) = exception {
                decision.matched.push(exception.id.clone());
                continue;
            }
            decision.matched.push(rule.id.clone());
            match rule.mode {
                Mode::Shadow => decision.shadow_reasons.push(rule.reason.clone()),
                Mode::Enforce => {
                    decision.reasons.push(rule.reason.clone());
                    decision.action = rule.action.clone();
                    return true;
                }
            }
        }
        false
    }

    fn read_body(
        &self,
        policy: &ir::BodyPolicy,
        schema: Option<&CompiledSchema>,
        request: &RequestView<'_>,
    ) -> Result<BodyOutcome, EngineError> {
        let failure = |failure: ir::BodyFailure, reason: &'static str| match failure {
            ir::BodyFailure::Block { status } => BodyOutcome::Stop { status, reason },
            ir::BodyFailure::Pass => BodyOutcome::Continue(None),
        };
        let (content_type, data) = match request.body {
            BodyView::Absent => return Ok(BodyOutcome::Continue(None)),
            BodyView::Oversize => return Ok(failure(policy.on_oversize, REASON_BODY_OVERSIZE)),
            BodyView::Bytes { content_type, data } => (content_type, data),
        };
        // The adapter should report an oversized body itself. Check again here
        // so a mistake there cannot widen what the engine inspects.
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > policy.max_bytes {
            return Ok(failure(policy.on_oversize, REASON_BODY_OVERSIZE));
        }
        let parsed = match body::parse(policy, content_type, data)? {
            Ok(parsed) => parsed,
            Err(BodyError::ContentTypeMismatch) => {
                return Ok(BodyOutcome::Stop {
                    status: STATUS_CONTENT_TYPE,
                    reason: REASON_BODY_CONTENT_TYPE,
                });
            }
            Err(BodyError::Unparseable) => {
                return Ok(failure(policy.on_unparseable, REASON_BODY_UNPARSEABLE));
            }
        };
        if let Some(schema) = schema
            && parsed.validate(schema).is_err()
        {
            return Ok(BodyOutcome::Stop {
                status: STATUS_SCHEMA,
                reason: REASON_BODY_SCHEMA,
            });
        }
        Ok(BodyOutcome::Continue(Some(parsed)))
    }
}

enum BodyOutcome {
    Stop { status: u16, reason: &'static str },
    Continue(Option<ParsedBody>),
}

/// What a condition can look at.
#[derive(Clone, Copy)]
struct Ctx<'a> {
    request: &'a RequestView<'a>,
    /// Lowercase host without a port.
    host: &'a str,
    body: Option<&'a ParsedBody>,
}

fn reason_code(code: &'static str) -> ReasonCode {
    ReasonCode::new(code).expect("built-in reason codes are valid")
}

/// Lowercases a host and removes a trailing port and the dot at the end of
/// a full name: `example.com.` is `example.com` to DNS and to servers, so a
/// route for a host must not be passed by that dot.
fn normalize_host(host: &str) -> Cow<'_, str> {
    let without_port = match host.rfind(':') {
        Some(index) => {
            let (name, port) = (&host[..index], &host[index + 1..]);
            let numeric_port = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
            // A colon inside the name means an IPv6 literal, which only has a
            // port when the literal is closed by a bracket first.
            if numeric_port && (!name.contains(':') || name.ends_with(']')) {
                name
            } else {
                host
            }
        }
        None => host,
    };
    let without_port = without_port.strip_suffix('.').unwrap_or(without_port);
    if without_port.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(without_port.to_ascii_lowercase())
    } else {
        Cow::Borrowed(without_port)
    }
}

fn prepare_rule(rule: &ir::Rule) -> Result<Rule, EngineError> {
    Ok(Rule {
        id: rule.id.clone(),
        mode: rule.mode,
        when: prepare(&rule.when)?,
        action: rule.action.clone(),
        reason: rule.reason.clone(),
    })
}

fn prepare(condition: &ir::Condition) -> Result<Cond, EngineError> {
    use ir::Predicate as P;
    let many =
        |children: &[ir::Condition]| children.iter().map(prepare).collect::<Result<Vec<_>, _>>();
    let value = |matcher: &ir::ValueMatch| -> Result<ValueTest, EngineError> {
        Ok(match matcher {
            ir::ValueMatch::Absent => ValueTest::Absent,
            ir::ValueMatch::Present => ValueTest::Present,
            ir::ValueMatch::Value(spec) => ValueTest::Value(Matcher::new(spec)?),
        })
    };
    Ok(match condition {
        ir::Condition::All(children) => Cond::All(many(children)?),
        ir::Condition::Any(children) => Cond::Any(many(children)?),
        ir::Condition::Not(child) => Cond::Not(Box::new(prepare(child)?)),
        ir::Condition::Test(predicate) => match predicate {
            P::Ip { cidrs } => Cond::Ip(cidrs.clone()),
            P::Country { codes } => Cond::Country(codes.clone()),
            P::Asn { numbers } => Cond::Asn(numbers.clone()),
            P::Host { matcher } => Cond::Host(Matcher::new(matcher)?),
            P::Path { matcher } => Cond::Path(Matcher::new(matcher)?),
            P::Method { methods } => Cond::Method(methods.clone()),
            P::Header { name, matcher } => Cond::Header {
                name: name.clone(),
                matcher: value(matcher)?,
            },
            P::Query { name, matcher } => Cond::Query {
                name: name.clone(),
                matcher: value(matcher)?,
            },
            P::Json { pointer, matcher } => Cond::Json {
                pointer: pointer.clone(),
                matcher: match matcher {
                    ir::JsonMatch::Absent => Json::Absent,
                    ir::JsonMatch::Present => Json::Present,
                    ir::JsonMatch::In(values) => Json::In(values.clone()),
                    ir::JsonMatch::Gt(value) => Json::Gt(*value),
                    ir::JsonMatch::Lt(value) => Json::Lt(*value),
                    ir::JsonMatch::Str(spec) => Json::Str(Matcher::new(spec)?),
                },
            },
            P::JsonKeyAnywhere { keys } => Cond::JsonKeyAnywhere(keys.clone()),
            P::AddressList { name } => Cond::AddressList(name.clone()),
            P::Bot { signal } => Cond::Bot(*signal),
            P::SsrfTarget { source } => Cond::Ssrf(source.clone()),
            P::Canary { values } => Cond::Canary(crate::canary::Canary::new(values)?),
        },
    })
}

impl Cond {
    fn test(&self, ctx: &Ctx<'_>) -> bool {
        let request = ctx.request;
        match self {
            Cond::All(children) => children.iter().all(|child| child.test(ctx)),
            Cond::Any(children) => children.iter().any(|child| child.test(ctx)),
            Cond::Not(child) => !child.test(ctx),
            Cond::Ip(cidrs) => cidrs.iter().any(|net| net.contains(&request.client.ip)),
            Cond::Country(codes) => request
                .client
                .country
                .is_some_and(|country| codes.iter().any(|code| code.eq_ignore_ascii_case(country))),
            Cond::Asn(numbers) => request.client.asn.is_some_and(|asn| numbers.contains(&asn)),
            Cond::Host(matcher) => matcher.is_match(ctx.host),
            Cond::Path(matcher) => matcher.is_path_match(request.path),
            Cond::Method(methods) => methods
                .iter()
                .any(|method| method.eq_ignore_ascii_case(request.method)),
            Cond::Header { name, matcher } => test_values(request.headers, name, matcher),
            Cond::Query { name, matcher } => test_values(request.query, name, matcher),
            Cond::Json { pointer, matcher } => {
                let value = ctx.body.and_then(|body| body.pointer(pointer));
                match (matcher, value) {
                    (Json::Absent, value) => value.is_none(),
                    (Json::Present, value) => value.is_some(),
                    (_, None) => false,
                    (Json::In(allowed), Some(value)) => {
                        allowed.iter().any(|scalar| match (scalar, value) {
                            (ir::JsonScalar::Bool(a), Value::Bool(b)) => a == b,
                            (ir::JsonScalar::Number(a), Value::Number(b)) => b.as_f64() == Some(*a),
                            (ir::JsonScalar::String(a), Value::String(b)) => a == b,
                            _ => false,
                        })
                    }
                    (Json::Gt(limit), Some(value)) => value.as_f64().is_some_and(|n| n > *limit),
                    (Json::Lt(limit), Some(value)) => value.as_f64().is_some_and(|n| n < *limit),
                    (Json::Str(matcher), Some(value)) => {
                        value.as_str().is_some_and(|text| matcher.is_match(text))
                    }
                }
            }
            Cond::JsonKeyAnywhere(keys) => ctx.body.is_some_and(|body| body.has_key_anywhere(keys)),
            Cond::AddressList(name) => crate::lists::contains(name, request.client.ip),
            Cond::Bot(signal) => crate::bot::test(*signal, request),
            Cond::Ssrf(crate::ssrf::Source::Query(name)) => request
                .query
                .iter()
                .filter(|(key, _)| crate::ssrf::name_matches(key, name))
                .any(|(_, value)| crate::ssrf::is_target(value)),
            Cond::Ssrf(crate::ssrf::Source::Json(pointer)) => ctx
                .body
                .is_some_and(|body| crate::ssrf::json_is_target(body.root(), pointer)),
            Cond::Canary(canary) => canary.found(request),
        }
    }
}

fn test_values(pairs: &[(String, String)], name: &str, matcher: &ValueTest) -> bool {
    let mut values = pairs.iter().filter(|(key, _)| key == name).map(|(_, v)| v);
    match matcher {
        ValueTest::Absent => values.next().is_none(),
        ValueTest::Present => values.next().is_some(),
        ValueTest::Value(matcher) => values.any(|value| matcher.is_match(value)),
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_host;

    #[test]
    fn host_is_lowercased_and_loses_its_port() {
        for (raw, expected) in [
            ("api.example.com", "api.example.com"),
            ("API.Example.com", "api.example.com"),
            ("api.example.com:8443", "api.example.com"),
            ("api.example.com.", "api.example.com"),
            ("API.example.com.:8443", "api.example.com"),
            ("api.example.com:", "api.example.com:"),
            ("[2001:db8::1]:443", "[2001:db8::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
            ("", ""),
        ] {
            assert_eq!(normalize_host(raw), expected, "{raw}");
        }
    }
}
