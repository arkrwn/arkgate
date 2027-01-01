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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    /// Combined scoring. Left out when the policy has no such
    /// block, so that policy serializes and hashes as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoring: Option<crate::scoring::Scoring>,
    /// Sequence flows. Left out when the policy has none, so that
    /// policy serializes and hashes as it always did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<Flow>,
    /// What the proxy plants in its answers for a reader that is no
    /// person. The rules that catch who follows one are in
    /// `rules`. Left out when the policy has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lures: Vec<Lure>,
    /// One face for the refusals of the proxy. Left out when
    /// the policy has no such block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Answers>,
    /// The programs that sign their requests. Left out when the
    /// policy has no such block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<crate::agents::Agents>,
    /// The objects that the answers of the application give to its
    /// clients. Left out when the `behavior` block has no
    /// `given` node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given: Option<crate::given::Given>,
    /// What a client looks like below HTTP. Left out when the
    /// `behavior` block has no `shapes` node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shapes: Option<crate::shapes::Shapes>,
    /// What a client has a model read. Left out when the
    /// `behavior` block has no `prompts` node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompts: Option<crate::prompts::Prompts>,
}

/// A lure: a path that the proxy names where a person does not
/// look, and that nothing else names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Lure {
    pub kind: LureKind,
    /// The paths of the lure start with this text. It starts and ends
    /// with a slash.
    pub path: String,
    /// The name of the header, in lowercase, for a lure in a header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The words before the path, for a lure in a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LureKind {
    /// A header of every answer.
    Header,
    /// A comment at the end of a page.
    Html,
    /// A `Disallow` line at the end of `/robots.txt`.
    Robots,
}

impl LureKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Html => "html",
            Self::Robots => "robots",
        }
    }
}

/// One face for the refusals of the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Answers {
    /// The status of every refusal whose own status is not in `keep`.
    /// Without it each refusal keeps its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The statuses that a refusal keeps, in rising order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keep: Vec<u16>,
    /// The body of a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The media type of `body`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Headers of a refusal, names in lowercase.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    /// A refusal is held for this long at the least, in milliseconds.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub delay_ms: u32,
    /// And for up to this much longer, chosen for each refusal.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub jitter_ms: u32,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(value: &u32) -> bool {
    *value == 0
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
    pub compress: Option<CompressRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate: Option<AggregateRoute>,
    /// What this route is to the behavior analysis. Left out when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<RouteBehavior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<WsRoute>,
    /// A gRPC route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcRoute>,
}

/// The limits of a gRPC route. A message is never read: its length prefix is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcRoute {
    /// Largest message in either direction.
    pub max_message_bytes: u64,
    /// Largest sum of messages of one side in one call.
    pub max_stream_bytes: u64,
    /// How long one call may take, in milliseconds.
    pub deadline_ms: u64,
}

/// Inspects the WebSocket messages of a route.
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

/// Stores answers of the upstream and serves them again.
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

/// Compresses the answers of a route, per client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressRoute {
    /// `br`, `zstd` or `gzip`, in the order of preference.
    pub codings: Vec<String>,
    /// 1 to 9.
    pub level: u32,
    pub min_bytes: u64,
    pub max_bytes: u64,
    /// Media types in lower case, without parameters. `type/*` and
    /// `*/*+suffix` are patterns.
    pub content_types: Vec<String>,
}

/// Fans out to several upstreams and combines their JSON answers.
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
    /// The client address is in a list that the process file names.
    AddressList {
        name: String,
    },
    /// A signal from the request head.
    Bot {
        signal: crate::bot::Signal,
    },
    /// A value that names a place a server must not fetch.
    SsrfTarget {
        source: crate::ssrf::Source,
    },
    /// The request carries one of these canary credentials, anywhere,
    Canary {
        values: Vec<String>,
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
    /// Which requests of the route the limit counts. `None` counts all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Condition>,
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
    /// The issuer and subject of the token that the route verified, or the
    /// client address for a request without one.
    JwtSubject,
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

/// Behavior analysis across requests. Every value is checked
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
    /// Whom the layer counts. A policy that names no entity counts
    /// the address alone and serializes as it did before.
    #[serde(default, skip_serializing_if = "BehaviorEntities::is_default")]
    pub entities: BehaviorEntities,
    /// The usual order of the routes. A policy without one
    /// serializes as it did before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<BehaviorOrder>,
    /// The replicas of the proxy share what they count, through
    /// the store of the process file. A policy without it serializes as it
    /// did before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub global: bool,
    /// The routes that the block counts, by their position in the policy,
    /// ascending: at most [`Behavior::MAX_ROUTES`]. Only a block with a
    /// signal that counts different routes has them, and any
    /// other block serializes as it did before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<u16>,
}

/// The usual order of the routes of an application: which route a
/// visit starts with and which route follows which. It is part of the
/// policy, so a person has read and approved it, and the proxy learns
/// nothing by itself.
///
/// A route has a place, its index in `routes`, and a set of places is one
/// bit each in a `u64`. A request on a route with a place is in order when
/// a visit starts with the route, or when the route follows one of the last
/// [`Behavior::ORDER_TRAIL`] different routes with a place that the client
/// asked for within `gap_ticks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorOrder {
    /// The longest time between two requests of one visit.
    pub gap_ticks: u32,
    /// The routes of the order by their position in the policy, ascending:
    /// at most [`Behavior::MAX_ORDER_ROUTES`].
    pub routes: Vec<u16>,
    /// The places that a visit starts with.
    pub first: u64,
    /// For each place the places that follow it.
    pub after: Vec<u64>,
    /// A fingerprint of the names of `routes`, never zero. A cell keeps it
    /// beside the places that it remembers, so the places of another list
    /// of routes are not read as places of this one.
    pub mark: u16,
}

impl BehaviorOrder {
    /// The place of the route at `route` of the policy.
    pub fn place(&self, route: u16) -> Option<u8> {
        let at = self.routes.binary_search(&route).ok()?;
        u8::try_from(at).ok()
    }
}

/// The kinds of client that get a cell. A request is counted in
/// the cell of each kind that it has: every request has an address and a
/// network, and only one with a verified token has a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorEntities {
    /// The resolved client address, an IPv6 address as its `/64`.
    pub ip: bool,
    /// The `/24` of an IPv4 address and the `/48` of an IPv6 address, with
    /// the factor that its thresholds are multiplied by, 1 to
    /// [`Behavior::MAX_NETWORK_FACTOR`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<u8>,
    /// The subject of a token that the route verified.
    pub subject: bool,
}

impl Default for BehaviorEntities {
    fn default() -> Self {
        Self {
            ip: true,
            network: None,
            subject: false,
        }
    }
}

impl BehaviorEntities {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// One kind of client of the behavior layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BehaviorEntity {
    Ip,
    Network,
    Subject,
}

impl BehaviorEntity {
    pub const ALL: [Self; 3] = [Self::Ip, Self::Network, Self::Subject];

    /// The name that the policy, the audit record and the metrics use.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Network => "network",
            Self::Subject => "subject",
        }
    }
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
    /// The bounds of section 10 of the design.
    pub const MAX_SIGNALS: usize = 13;
    pub const MAX_SCORES: usize = 5;
    pub const MAX_STAGES: usize = 4;
    pub const MAX_ROUTES: usize = 64;
    pub const MAX_FAILURE_STATUSES: usize = 8;
    /// The most bytes of the JSON Pointer of an account.
    pub const MAX_POINTER_BYTES: usize = 256;
    /// The last segment of a path that can carry an object ID.
    pub const MAX_ID_SEGMENT: u32 = 16;
    /// The most bytes of the name of a query parameter with an object ID.
    pub const MAX_ID_QUERY_BYTES: usize = 64;
    /// The most bytes of an object ID that is counted.
    pub const MAX_ID_BYTES: usize = 128;
    /// The factor of a network that names none: a network needs four times
    /// the samples of one address.
    pub const DEFAULT_NETWORK_FACTOR: u32 = 4;
    pub const MAX_NETWORK_FACTOR: u32 = 16;
    /// The most routes of an order: one bit each in a `u64`.
    pub const MAX_ORDER_ROUTES: usize = 64;
    /// The different routes that a cell remembers of a visit.
    pub const ORDER_TRAIL: usize = 4;
    /// The gap of an order that names none: 10 minutes.
    pub const DEFAULT_ORDER_GAP_TICKS: u32 = 6_000;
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
    /// Object IDs in steps of one on a route with the role `object`, see
    SequentialId,
    /// Answers that refuse an object or do not find it, over many IDs.
    ObjectProbing,
    /// Many different object IDs, whatever the answers were.
    ObjectSpread,
    /// One subject seen from many networks. It counts in the
    /// cell of a subject and nowhere else.
    IdentityChange,
    /// Requests that leave the usual order of the routes. It
    /// counts in the cell of an address and of a subject, and never in the
    /// cell of a network: the visits of many clients are no order.
    UnusualOrder,
    /// Requests on many of the routes that the block counts. It
    /// counts in the cell of an address and of a subject, and never in the
    /// cell of a network: its clients together use every route.
    RouteSweep,
    /// Answers of the upstream that refuse what the request sent, such as
    /// `400` and `422`, over several routes.
    InputProbing,
    /// Answers `403` of the upstream over many paths on routes with the
    /// role `api`.
    AccessProbing,
    /// Many different names of query parameters.
    ParameterProbing,
}

impl BehaviorSignalId {
    pub const ALL: [Self; 12] = [
        Self::AuthFailureBurst,
        Self::CredentialStuffing,
        Self::Enumeration,
        Self::SequentialId,
        Self::ObjectProbing,
        Self::ObjectSpread,
        Self::IdentityChange,
        Self::UnusualOrder,
        Self::RouteSweep,
        Self::InputProbing,
        Self::AccessProbing,
        Self::ParameterProbing,
    ];

    /// The statuses of an answer of the upstream that refuse what a request
    /// sent, for `input-probing`: its syntax, its media type, its length,
    /// its range or its content. `404` and `405` are of `enumeration`, and
    /// `401` and `403` say who may ask and not what was sent.
    pub const INPUT_REFUSALS: [u16; 10] = [400, 406, 411, 413, 414, 415, 416, 417, 422, 431];
    /// The most names of query parameters of one request that
    /// `parameter-probing` counts.
    pub const MAX_NAMES: usize = 16;
    /// The most bytes of a name of a query parameter that are hashed.
    pub const MAX_NAME_BYTES: usize = 64;

    /// The signals that the cell of a network does not count: an order and
    /// a sweep are of one client, and the clients of a network are mixed.
    pub const fn one_client(self) -> bool {
        matches!(self, Self::UnusualOrder | Self::RouteSweep)
    }

    /// The signals that count different routes exactly, one bit for each
    /// route, and not as an estimate over keyed hashes.
    pub const fn counts_routes(self) -> bool {
        matches!(self, Self::RouteSweep | Self::InputProbing)
    }

    /// The scores that a firing adds to. The policy cannot change this.
    pub const fn scores(self) -> &'static [BehaviorScoreId] {
        match self {
            Self::AuthFailureBurst => &[BehaviorScoreId::Auth],
            Self::CredentialStuffing => &[BehaviorScoreId::Auth, BehaviorScoreId::Bot],
            Self::Enumeration => &[BehaviorScoreId::Bot, BehaviorScoreId::Recon],
            Self::SequentialId => &[BehaviorScoreId::Bot, BehaviorScoreId::Recon],
            Self::ObjectProbing => &[BehaviorScoreId::Recon],
            Self::ObjectSpread => &[BehaviorScoreId::Bot],
            Self::IdentityChange => &[BehaviorScoreId::Auth],
            Self::UnusualOrder => &[BehaviorScoreId::Bot],
            Self::RouteSweep => &[BehaviorScoreId::Bot, BehaviorScoreId::Recon],
            Self::InputProbing => &[BehaviorScoreId::Recon],
            Self::AccessProbing => &[BehaviorScoreId::Recon],
            Self::ParameterProbing => &[BehaviorScoreId::Bot, BehaviorScoreId::Recon],
        }
    }

    /// The name that the policy, the audit record and the metrics use.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuthFailureBurst => "auth-failure-burst",
            Self::CredentialStuffing => "credential-stuffing",
            Self::Enumeration => "enumeration",
            Self::SequentialId => "sequential-id",
            Self::ObjectProbing => "object-probing",
            Self::ObjectSpread => "object-spread",
            Self::IdentityChange => "identity-change",
            Self::UnusualOrder => "unusual-order",
            Self::RouteSweep => "route-sweep",
            Self::InputProbing => "input-probing",
            Self::AccessProbing => "access-probing",
            Self::ParameterProbing => "parameter-probing",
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
    /// Where a route with the role `object` carries the ID of the object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<BehaviorObjectId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorRole {
    Login,
    Api,
    /// The route serves one object that the request names by an ID, see
    Object,
}

/// The place of an object ID in a request. The ID is counted as a keyed
/// hash, and as a number when it is one. It is never kept or written
/// anywhere as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorObjectId {
    /// A segment of the normalized path, counted from 1.
    Segment(u8),
    /// The first value of a query parameter with this name.
    Query(String),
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

/// An order of steps that a client has to follow.
///
/// A step is one route. A request on a step is forwarded only when the
/// steps it names in `after` are complete in the journey of the client,
/// and a step is complete only when the upstream answered it with one of
/// its `success` statuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Flow {
    /// 1 to [`Flow::MAX_ID_BYTES`] characters of `a-z`, `0-9` and `-`,
    /// starting with a letter. Part of a cookie name and a metric label.
    pub id: String,
    /// `Shadow` records a refusal and forwards the request.
    pub mode: Mode,
    pub bind: FlowBind,
    pub carrier: FlowCarrier,
    /// The life of a journey from its start, in seconds.
    pub expires_s: u32,
    /// The status of a refused request, 400 to 499.
    pub status: u16,
    /// The first 4 bytes, big endian, of the SHA-256 over the id and the
    /// steps. A ticket of another shape belongs to no journey of this flow.
    pub shape: u32,
    /// At most [`Flow::MAX_STEPS`], in the order of the policy. The index
    /// of a step is its bit in the set of complete steps.
    pub steps: Vec<FlowStep>,
    /// What ties a journey to the client that started it: 0 to
    /// [`Flow::MAX_PIN_PARTS`] parts, only `ClientIp`, `ClientPrefix` and
    /// `Header`. Empty: no pin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin: Vec<KeyPart>,
    /// The refusals of a live journey after which it is locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strikes: Option<u8>,
    /// The upstream that answers a refused request instead of the proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<String>,
    /// The names of the values that a journey carries. The index is the
    /// slot of the value, see [`FlowValue::slot`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// The replicas share what a journey did through the store.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub global: bool,
    /// A step that the store counts is refused while the store is away.
    /// Only with `global`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub store_refuses: bool,
    /// The requests of one journey that the flow forwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<u16>,
    /// The paths around the steps that the flow closes, at most
    /// [`Flow::MAX_GUARDS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guards: Vec<FlowGuard>,
}

/// A prefix of paths that a flow closes: a request under it whose route is
/// no step of the flow and none of `open` is outside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowGuard {
    /// Starts with `/`. Read as the prefix of a route is.
    pub prefix: String,
    /// Lower case, as the host of a route. Every host when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The ids of the routes that stay open.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<String>,
}

impl Flow {
    pub const MAX_GUARDS: usize = 4;
    pub const MAX_GUARD_OPEN: usize = 8;
    pub const MAX_GUARD_PREFIX_BYTES: usize = 256;
    /// The steps of a flow that count their requests. The table keeps one
    /// byte for each.
    pub const MAX_TRIES_STEPS: usize = 4;

    /// The place of the count of `step` in [`Flow::MAX_TRIES_STEPS`] and
    /// its limit: the steps with `tries` in the order of the flow. `None`
    /// for a step without it, and for one beyond the places.
    #[must_use]
    pub fn tries_of(&self, step: usize) -> Option<(usize, u8)> {
        let limit = self.steps.get(step)?.tries?;
        let slot = self
            .steps
            .iter()
            .take(step)
            .filter(|s| s.tries.is_some())
            .count();
        (slot < Self::MAX_TRIES_STEPS).then_some((slot, limit))
    }

    pub const MAX_PIN_PARTS: usize = 3;
    pub const MAX_VALUES: usize = 2;
    pub const MAX_STRIKES: u8 = 16;
    pub const MAX_VALUE_BYTES: usize = 256;
    pub const MAX_GAP_MIN_S: u32 = 3600;
    pub const MAX_FLOWS: usize = 16;
    /// A journey keeps its complete steps in 32 bits.
    pub const MAX_STEPS: usize = 32;
    /// `after` lines of one step. One of them has to hold.
    pub const MAX_ALTERNATIVES: usize = 4;
    /// Steps in one `after` line. All of them have to be complete.
    pub const MAX_REQUIRED: usize = 8;
    pub const MAX_SUCCESS: usize = 8;
    pub const MAX_ID_BYTES: usize = 48;
    pub const MIN_EXPIRES_S: u32 = 10;
    pub const MAX_EXPIRES_S: u32 = 86_400;
    pub const DEFAULT_STATUS: u16 = 403;
}

/// What a journey is tied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowBind {
    /// The ticket alone.
    Ticket,
    /// The ticket and the subject of the verified token of the route.
    Subject,
}

/// How the client carries the ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowCarrier {
    Cookie,
    Header,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowStep {
    /// Unique in its flow, same form as the id of a flow.
    pub id: String,
    /// The id of the route. A route is a step of at most one flow.
    pub route: String,
    /// Alternatives. Each is a list of indices into `Flow::steps` that all
    /// have to be complete. Empty: an entry step, which always passes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<Vec<u8>>,
    /// The step completes at most once in a journey.
    #[serde(default)]
    pub once: bool,
    /// Completing the step ends the journey.
    #[serde(default)]
    pub end: bool,
    /// The statuses of the upstream that complete the step. Empty: every
    /// status of 200 to 299.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub success: Vec<u16>,
    /// The least time in seconds from the newest completed step of the
    /// journey to a request on this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap_min_s: Option<u32>,
    /// The most time in seconds, same measure as `gap_min_s`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap_max_s: Option<u32>,
    /// The values that a request on this step carries, at most one for each
    /// slot of the flow.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<FlowValue>,
    /// The requests of one journey that the flow forwards on this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tries: Option<u8>,
}

/// Where a request on a step carries the value of a slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowValue {
    /// Index into `Flow::values`.
    pub slot: u8,
    /// `Header` or `Json` only.
    pub from: KeyPart,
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
                    when: None,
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
                compress: None,
                aggregate: None,
                ws: None,
                grpc: None,
                behavior: None,
            }],
            rules: Vec::new(),
            exceptions: Vec::new(),
            crs: None,
            behavior: None,
            scoring: None,
            flows: Vec::new(),
            lures: vec![Lure {
                kind: LureKind::Header,
                path: "/debug/session/".into(),
                name: Some("x-debug-endpoint".into()),
                text: None,
            }],
            answers: Some(Answers {
                status: Some(404),
                keep: vec![401, 429],
                body: Some("{}".into()),
                content_type: Some("application/json".into()),
                headers: vec![("cache-control".into(), "no-store".into())],
                delay_ms: 40,
                jitter_ms: 60,
            }),
            agents: Some(crate::agents::Agents {
                agents: vec![crate::agents::Agent {
                    name: "example-crawler".into(),
                    keys: vec![crate::agents::AgentKey {
                        id: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k".into(),
                        x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
                    }],
                    claims: vec!["examplecrawler/".into()],
                    refuse: None,
                    scored: false,
                }],
                impostor: Some(403),
                https: true,
                skew_secs: 60,
                max_age_secs: 86_400,
                forward: Some("x-verified-agent".into()),
            }),
            given: Some(crate::given::Given {
                keep_ticks: crate::given::Given::DEFAULT_KEEP_TICKS,
                slots: 65_536,
                max_bytes: crate::given::Given::DEFAULT_BYTES,
                kinds: vec!["order".into()],
                holder: Some(crate::given::Holder::Cookie("session".into())),
                routes: vec![
                    crate::given::GivenRoute {
                        route: 0,
                        asks: None,
                        gives: vec![crate::given::Gives {
                            kind: 0,
                            path: vec![
                                crate::given::Step::Key("items".into()),
                                crate::given::Step::Any,
                                crate::given::Step::Key("id".into()),
                            ],
                        }],
                    },
                    crate::given::GivenRoute {
                        route: 1,
                        asks: Some(0),
                        gives: Vec::new(),
                    },
                ],
            }),
            shapes: Some(crate::shapes::Shapes {
                keep_ticks: crate::shapes::Shapes::DEFAULT_KEEP_TICKS,
                many: 50,
                share: 5,
                holder: Some(crate::given::Holder::Cookie("session".into())),
                header: Some("x-client-shape".into()),
                listed: vec!["3f9a0c1d22b4e6f8".into()],
            }),
            prompts: Some(crate::prompts::Prompts {
                keep_ticks: crate::prompts::Prompts::DEFAULT_KEEP_TICKS,
                tries: 8,
                window_ticks: crate::prompts::Prompts::DEFAULT_WINDOW_TICKS,
                asked: 200_000,
                answered: 0,
                refuse: true,
                cut: true,
                holder: Some(crate::given::Holder::Header("x-session".into())),
                marks: vec!["kept-apart-7f3a9c41d2e8".into()],
                routes: vec![crate::prompts::PromptRoute {
                    route: 0,
                    prompt: vec![vec![
                        crate::given::Step::Key("messages".into()),
                        crate::given::Step::Any,
                        crate::given::Step::Key("content".into()),
                    ]],
                    answer: vec![vec![crate::given::Step::Key("delta".into())]],
                }],
            }),
        };

        let json = serde_json::to_string(&policy).unwrap();
        let back: CompiledPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(policy, back);
    }
}
