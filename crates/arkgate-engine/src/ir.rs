// contract

//! The compiled policy representation.
//!
//! This is the contract between the policy compiler and the engine. It is
//! plain data: every value is already validated and in its final form, and
//! nothing here is parsed per request. Its canonical JSON serialization is
//! what the policy hash is computed over.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::decision::{Action, Mode, ReasonCode};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledPolicy {
    /// Version of the configuration schema this policy was compiled from.
    pub schema_version: u32,
    pub trust: Vec<Ingress>,
    /// Routes in match order. The first matching route wins.
    pub routes: Vec<Route>,
    /// Rules that apply to every request, evaluated before route rules.
    pub rules: Vec<Rule>,
    pub exceptions: Vec<Exception>,
    /// An imported CRS program that routes can turn on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs: Option<crate::crs::Program>,
    /// Behavior analysis across requests. Left out when the policy has no
    /// such block, so that policy serializes and hashes as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<Behavior>,
}

/// A peer that is allowed to state the client address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ingress {
    pub id: String,
    pub peer_cidrs: Vec<IpNet>,
    pub mtls_required: bool,
    pub client_ip: ClientIpSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum ClientIpSource {
    /// A single-value header such as `cf-connecting-ip`. Lowercase.
    Header { name: String },
    /// `x-forwarded-for`, read from the right, skipping this many trusted hops.
    ForwardedFor { trusted_hops: u8 },
}

/// Experimental browser sharing policy for a gateway route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Cors {
    pub origins: Vec<String>,
    pub methods: Vec<String>,
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub expose: Vec<String>,
    #[serde(default)]
    pub credentials: bool,
    #[serde(default)]
    pub max_age: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub id: String,
    pub matcher: RouteMatch,
    pub upstream: String,
    pub on_engine_error: FailPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<Box<Cors>>,
    pub body: Option<BodyPolicy>,
    pub rules: Vec<Rule>,
    pub rate_limits: Vec<RateLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs: Option<CrsRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<RewriteRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<TransformRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate: Option<AggregateRoute>,
    /// What this route is to the behavior analysis. Left out when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<RouteBehavior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<WsRoute>,
}

/// Inspects the WebSocket messages of a route. See ADR 0050.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsRoute {
    pub mode: Mode,
    pub max_frame_bytes: u64,
    pub max_message_bytes: u64,
    pub max_fragments: u32,
    /// From the first fragment to the last, in milliseconds.
    pub deadline_ms: u64,
    /// Messages per second on one connection.
    pub rate: u32,
    pub on_uninspectable: WsUninspectable,
}

/// What happens to a message that cannot be inspected within the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WsUninspectable {
    Block,
    Pass,
}

/// Stores answers of the upstream and serves them again. See ADR 0045.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheRoute {
    /// Longest life of an entry in seconds.
    pub ttl: u64,
    pub max_bytes: u64,
    /// Media types in lower case, without parameters.
    pub content_types: Vec<String>,
    /// Request headers in lower case whose values are part of the key.
    pub vary: Vec<String>,
}

/// Fans out to several upstreams and combines their JSON answers.
/// See ADR 0049.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateRoute {
    /// The whole fan-out, in milliseconds.
    pub timeout_ms: u64,
    /// One backend exchange, in milliseconds.
    pub backend_timeout_ms: u64,
    /// Largest body of one backend.
    pub max_bytes: u64,
    /// Largest combined body.
    pub max_total_bytes: u64,
    pub on_failure: AggregateFailure,
    pub backends: Vec<AggregateBackend>,
}

/// One upstream of an aggregate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateBackend {
    pub upstream: String,
    /// The request target of this sub-request.
    pub path: String,
    /// The member name of this answer in the combined object.
    pub key: String,
    /// Client headers that this backend gets, and no other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_headers: Vec<String>,
}

/// What a failed backend does to an aggregate answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AggregateFailure {
    All,
    Partial,
}

/// Reshapes a JSON response after inspection and before the client sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformRoute {
    pub max_bytes: u64,
    pub operations: Vec<TransformOp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum TransformOp {
    Remove { pointer: String },
    Rename { pointer: String, to: String },
    Keep { pointers: Vec<String> },
}

/// Changes the request after inspection and before the upstream sees it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RewriteRoute {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<HeaderEdit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepend_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "action")]
pub enum HeaderEdit {
    Set { name: String, value: String },
    Remove { name: String },
}

/// How a route applies the imported CRS program to requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrsRoute {
    pub mode: Mode,
    /// Largest body that is buffered for inspection.
    pub max_bytes: u64,
    pub max_inspect_ms: u32,
    /// What to do when a body is too large or cannot be parsed, so that
    /// the request was not fully inspected.
    pub on_incomplete: BodyFailure,
    /// Hold back response bodies up to `max_bytes` and run the response rules.
    #[serde(default)]
    pub inspect_responses: bool,
    /// Rules of the program up to this paranoia level run. Level 1 is not
    /// written, so a policy at level 1 keeps the hash it had before levels.
    #[serde(
        default = "crate::crs::first_level",
        skip_serializing_if = "crate::crs::is_first_level"
    )]
    pub detection_level: u8,
    /// The scores up to this paranoia level are compared with the threshold.
    #[serde(
        default = "crate::crs::first_level",
        skip_serializing_if = "crate::crs::is_first_level"
    )]
    pub blocking_level: u8,
}

impl CrsRoute {
    pub fn levels(&self) -> crate::crs::Levels {
        crate::crs::Levels {
            detection: self.detection_level,
            blocking: self.blocking_level,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMatch {
    /// Lowercase host, or `None` for any host.
    pub host: Option<String>,
    /// Uppercase methods, or empty for any method.
    pub methods: Vec<String>,
    pub path: PathMatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "value")]
pub enum PathMatch {
    Any,
    Exact(String),
    Prefix(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailPolicy {
    FailOpen,
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BodyPolicy {
    /// Media type without parameters, lowercase.
    pub content_type: String,
    pub max_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_keys: Option<u32>,
    pub max_depth: u16,
    pub max_inspect_ms: u32,
    pub on_oversize: BodyFailure,
    pub on_unparseable: BodyFailure,
    pub schema: Option<Schema>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum BodyFailure {
    Block {
        status: u16,
    },
    /// Forward without body inspection.
    Pass,
}

/// The supported subset of JSON Schema, already resolved and bounded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum Schema {
    Any,
    Null,
    Boolean,
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
        integer: bool,
    },
    String {
        min_length: Option<u32>,
        max_length: Option<u32>,
        pattern: Option<Pattern>,
        one_of: Vec<String>,
    },
    Array {
        items: Box<Schema>,
        max_items: Option<u32>,
    },
    Object {
        properties: Vec<(String, Schema)>,
        required: Vec<String>,
        additional_properties: bool,
    },
}

/// A regular expression source. The engine compiles it once when it is built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pattern {
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub mode: Mode,
    pub when: Condition,
    pub action: Action,
    pub reason: ReasonCode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "value")]
pub enum Condition {
    /// True when every child is true. An empty list is true.
    All(Vec<Condition>),
    /// True when at least one child is true. An empty list is false.
    Any(Vec<Condition>),
    Not(Box<Condition>),
    Test(Predicate),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "field")]
pub enum Predicate {
    Ip {
        cidrs: Vec<IpNet>,
    },
    /// Uppercase ISO 3166-1 alpha-2 codes. Unknown country never matches.
    Country {
        codes: Vec<String>,
    },
    /// Unknown ASN never matches.
    Asn {
        numbers: Vec<u32>,
    },
    Host {
        matcher: StrMatch,
    },
    Path {
        matcher: StrMatch,
    },
    /// Uppercase methods.
    Method {
        methods: Vec<String>,
    },
    /// Lowercase header name.
    Header {
        name: String,
        matcher: ValueMatch,
    },
    Query {
        name: String,
        matcher: ValueMatch,
    },
    /// A value addressed by an RFC 6901 JSON Pointer in a JSON body.
    Json {
        pointer: String,
        matcher: JsonMatch,
    },
    /// True when any of these keys appears at any depth of a JSON body.
    JsonKeyAnywhere {
        keys: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "op", content = "value")]
pub enum StrMatch {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    Regex(Pattern),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "op", content = "value")]
pub enum ValueMatch {
    Absent,
    Present,
    /// True when any value of the header or parameter matches.
    Value(StrMatch),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "op", content = "value")]
pub enum JsonMatch {
    Absent,
    Present,
    /// True when the value is a string or number equal to one of these.
    In(Vec<JsonScalar>),
    Gt(f64),
    Lt(f64),
    /// True when the value is a string that matches.
    Str(StrMatch),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonScalar {
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RateLimit {
    pub id: String,
    pub mode: Mode,
    /// Parts joined to form the counter key. Never empty.
    pub key: Vec<KeyPart>,
    pub limit: u32,
    pub per_ms: u64,
    pub burst: u32,
    pub scope: LimitScope,
    pub on_store_error: StoreErrorPolicy,
    pub action: Action,
    pub reason: ReasonCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum KeyPart {
    ClientIp,
    /// The client address truncated to a prefix length for its family.
    ClientPrefix {
        v4: u8,
        v6: u8,
    },
    Host,
    Method,
    Header {
        name: String,
    },
    /// A JSON body value addressed by a JSON Pointer.
    Json {
        pointer: String,
        lowercase: bool,
        hash: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LimitScope {
    Local,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StoreErrorPolicy {
    /// Keep limiting locally with the limit divided by the last known replica count.
    Local,
    /// Keep limiting locally with the full limit on each replica.
    LocalFull,
}

/// Behavior analysis across requests, see ADR 0051. Every value is checked
/// against the limits below, every time is in ticks, and every test that
/// will run on it is a comparison of integers.
///
/// Nothing here can ask for a raw identifier to be kept: a client address,
/// a subject and an account name are only ever counted as a keyed hash of
/// 16 bytes, and no field turns that off. State lives in the memory of a
/// proxy for at most `idle_ticks` after the last request of a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Behavior {
    /// `Shadow` records what a stage would have done and changes no request.
    pub mode: Mode,
    pub on_store_error: BehaviorStoreError,
    pub on_error: BehaviorError,
    /// The signals that are on, at most one of each, in the order of
    /// [`BehaviorSignalId`].
    pub signals: Vec<BehaviorSignal>,
    /// Every score that a signal feeds, in the order of [`BehaviorScoreId`].
    pub scores: Vec<BehaviorScore>,
    /// Twice the longest window. A cell that was not touched for this long
    /// is dropped, so this is also the longest that anything is retained.
    pub idle_ticks: u32,
}

impl Behavior {
    /// One tick of the behavior clock in milliseconds. A proxy counts ticks
    /// in a `u32`, which wraps after 2^32 ticks: about 13.6 years of one
    /// process. The clock of a table then stands still and nothing panics.
    /// No time in a compiled policy is above `2 * MAX_WINDOW_TICKS`.
    pub const TICK_MS: u64 = 100;
    /// One second. A window has six buckets of `window_ticks / 6` ticks,
    /// rounded down, so the smallest window still has buckets of one tick.
    pub const MIN_WINDOW_TICKS: u32 = 10;
    /// 24 hours.
    pub const MAX_WINDOW_TICKS: u32 = 864_000;
    /// One minute. A shorter half-life would decay in steps of under 3 ticks.
    pub const MIN_HALF_LIFE_TICKS: u32 = 600;
    /// 24 hours.
    pub const MAX_HALF_LIFE_TICKS: u32 = 864_000;
    /// The half-life of a score that the policy does not set: 10 minutes.
    pub const DEFAULT_HALF_LIFE_TICKS: u32 = 6_000;
    /// One bucket of a window saturates here, so a higher count of samples
    /// could be out of reach.
    pub const MAX_SAMPLES: u32 = 65_535;
    /// The highest threshold on a count of distinct values. A set of 128
    /// bits reports "saturated" in place of a number once it is too full,
    /// and up to this many values it never does.
    pub const MAX_DISTINCT: u32 = 150;
    /// One firing adds `weight * confidence / 100`, at most this much.
    pub const MAX_WEIGHT: u32 = 100;
    /// The highest score. Sums saturate here.
    pub const MAX_SCORE: u32 = 1_000;
    /// The bounds of section 10 of the ADR.
    pub const MAX_SIGNALS: usize = 13;
    pub const MAX_SCORES: usize = 5;
    pub const MAX_STAGES: usize = 4;
    pub const MAX_ROUTES: usize = 64;
    pub const MAX_FAILURE_STATUSES: usize = 8;
    /// The most bytes of the JSON Pointer of an account.
    pub const MAX_POINTER_BYTES: usize = 256;
}

/// What a replica does while the shared store is away. No value blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorStoreError {
    /// Local counts, with thresholds divided by the last known number of
    /// replicas: more sensitive.
    Local,
    /// Local counts with the full thresholds on each replica.
    LocalFull,
    /// Every stage only records until the store is back.
    Detect,
}

/// What happens to a request when the layer itself fails. A full table is
/// not a failure: the least recent cell leaves and the request goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorError {
    /// The request goes on and the failure is counted.
    Allow,
    /// The request follows `on_engine_error` of its route.
    Route,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorSignalId {
    AuthFailureBurst,
    CredentialStuffing,
    Enumeration,
}

impl BehaviorSignalId {
    pub const ALL: [Self; 3] = [
        Self::AuthFailureBurst,
        Self::CredentialStuffing,
        Self::Enumeration,
    ];

    /// The scores that a firing adds to. The policy cannot change this.
    pub const fn scores(self) -> &'static [BehaviorScoreId] {
        match self {
            Self::AuthFailureBurst => &[BehaviorScoreId::Auth],
            Self::CredentialStuffing => &[BehaviorScoreId::Auth, BehaviorScoreId::Bot],
            Self::Enumeration => &[BehaviorScoreId::Bot, BehaviorScoreId::Recon],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorSignal {
    pub id: BehaviorSignalId,
    pub window_ticks: u32,
    /// The fewest events in the window at which the signal can fire.
    pub min_samples: u16,
    /// The fewest distinct accounts or paths. `None` for a signal that
    /// counts none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<u16>,
    /// 0 to [`Behavior::MAX_WEIGHT`].
    pub weight: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorScoreId {
    Auth,
    Bot,
    Recon,
}

impl BehaviorScoreId {
    pub const ALL: [Self; 3] = [Self::Auth, Self::Bot, Self::Recon];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorScore {
    pub id: BehaviorScoreId,
    pub half_life_ticks: u32,
    /// At most [`Behavior::MAX_STAGES`], each entering and leaving above
    /// the one before.
    pub stages: Vec<BehaviorStage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorStage {
    /// 1 to [`Behavior::MAX_SCORE`].
    pub enter: u16,
    /// At most half of `enter`.
    pub leave: u16,
    pub action: BehaviorAction,
    pub reason: ReasonCode,
}

/// What a stage does. Nothing but recording exists so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorAction {
    Detect,
}

/// The `behavior` node of a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteBehavior {
    pub role: BehaviorRole,
    /// Where a `login` route carries the account name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<BehaviorAccount>,
    /// The statuses that mean a failed login, sorted. Empty unless the role
    /// is `login`.
    pub failure_status: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorRole {
    Login,
    Api,
}

/// The account name of a login. It is counted as a keyed hash and never
/// kept or written anywhere as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorAccount {
    /// A JSON Pointer into the body that the route buffers.
    pub pointer: String,
    pub lowercase: bool,
}

/// A narrow, expiring exemption from one rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exception {
    pub id: String,
    /// Identifier of the rule this exception applies to.
    pub rule: String,
    pub when: Condition,
    /// Unix time in seconds after which the exception no longer applies.
    pub expires_at: u64,
    pub owner: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_round_trips_through_json() {
        let policy = CompiledPolicy {
            schema_version: 1,
            trust: vec![Ingress {
                id: "edge".into(),
                peer_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
                mtls_required: true,
                client_ip: ClientIpSource::Header {
                    name: "cf-connecting-ip".into(),
                },
            }],
            routes: vec![Route {
                id: "login".into(),
                matcher: RouteMatch {
                    host: Some("api.example.com".into()),
                    methods: vec!["POST".into()],
                    path: PathMatch::Exact("/v1/auth/login".into()),
                },
                upstream: "krakend".into(),
                on_engine_error: FailPolicy::FailClosed,
                body: None,
                rules: vec![Rule {
                    id: "no-script".into(),
                    mode: Mode::Enforce,
                    when: Condition::Any(vec![
                        Condition::Test(Predicate::JsonKeyAnywhere {
                            keys: vec!["script".into()],
                        }),
                        Condition::Not(Box::new(Condition::Test(Predicate::Json {
                            pointer: "/query/type".into(),
                            matcher: JsonMatch::In(vec![JsonScalar::String("match".into())]),
                        }))),
                    ]),
                    action: Action::Block { status: 422 },
                    reason: ReasonCode::new("ES_FORBIDDEN_KEY").unwrap(),
                }],
                rate_limits: vec![RateLimit {
                    id: "login-per-ip".into(),
                    mode: Mode::Enforce,
                    key: vec![KeyPart::ClientIp],
                    limit: 10,
                    per_ms: 60_000,
                    burst: 5,
                    scope: LimitScope::Global,
                    on_store_error: StoreErrorPolicy::Local,
                    action: Action::Block { status: 429 },
                    reason: ReasonCode::new("RL_LOGIN_IP").unwrap(),
                }],
                cors: None,
                crs: None,
                rewrite: None,
                transform: None,
                cache: None,
                aggregate: None,
                ws: None,
                behavior: None,
            }],
            rules: Vec::new(),
            exceptions: Vec::new(),
            crs: None,
            behavior: None,
        };

        let json = serde_json::to_string(&policy).unwrap();
        let back: CompiledPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(policy, back);
    }
}
