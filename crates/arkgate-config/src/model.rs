// contract

//! The single configuration model.
//!
//! This is what operators write. Values are still in their human form:
//! durations are strings such as `"5ms"` or `"1m"`, networks are strings,
//! and schemas are file references. The policy compiler validates all of it
//! and produces the engine representation.
//!
//! JSON and TOML use the serde representation of these types directly. KDL
//! maps to the same types through `crate::kdl`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Policy {
    /// Must equal [`crate::SCHEMA_VERSION`].
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust: Vec<Ingress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidr_lists: Vec<CidrList>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Route>,
    /// Rules that apply to every request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
    /// Path to an `arkgate import-crs` report, relative to the policy file.
    /// Routes turn the imported rules on with their own `crs` setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs: Option<String>,
    /// The CRS setting of every route that does not set its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs_default: Option<Crs>,
    /// Behavior analysis across requests. See ADR 0051.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<Behavior>,
    /// Tests that must pass before the policy can become active.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<TestCase>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CidrList {
    pub id: String,
    pub networks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum PeerCidrs {
    Inline(Vec<String>),
    Named { list: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Ingress {
    pub id: String,
    /// CIDR strings such as `"192.0.2.0/24"`.
    pub peer_cidrs: PeerCidrs,
    #[serde(default)]
    pub mtls_required: bool,
    pub client_ip: ClientIpSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum ClientIpSource {
    Header(String),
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
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Route {
    pub id: String,
    #[serde(rename = "match")]
    pub matcher: RouteMatch,
    pub upstream: String,
    pub on_engine_error: FailPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<Box<Cors>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rate_limits: Vec<RateLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs: Option<Crs>,
    /// Do not apply the policy wide CRS setting to this route.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crs_off: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<Rewrite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform_response: Option<TransformResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_response: Option<CacheResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_response: Option<AggregateResponse>,
    /// What this route is to the behavior analysis of the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<RouteBehavior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_message: Option<WsMessage>,
}

/// Inspects the WebSocket messages of a route. See ADR 0050.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WsMessage {
    #[serde(default)]
    pub mode: Mode,
    /// Largest frame payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_frame_bytes: Option<u64>,
    /// Largest assembled message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_message_bytes: Option<u64>,
    /// Fragments in one message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fragments: Option<u32>,
    /// From the first fragment to the last, as `"10s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// Messages per second on one connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<u32>,
    /// What a message outside the limits does.
    #[serde(default)]
    pub on_uninspectable: WsUninspectable,
}

/// What happens to a message that cannot be inspected within the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WsUninspectable {
    /// The message is not forwarded, and the connection is closed.
    #[default]
    Block,
    /// The message goes on, and the audit says it was not inspected.
    Pass,
}

/// Behavior analysis across requests: signals over counters of one client,
/// scores that decay, and stages. Every test is a fixed comparison of
/// integers. See ADR 0051.
///
/// Planned, not active yet: the proxy does not read this block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Behavior {
    /// `shadow` when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// What a replica does while the shared store is away.
    #[serde(default)]
    pub on_store_error: BehaviorStoreError,
    /// What happens to a request when the layer itself fails.
    #[serde(default)]
    pub on_error: BehaviorError,
    /// A signal that is not named is off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<BehaviorSignal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scores: Vec<BehaviorScore>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorStoreError {
    /// Local counts, with thresholds divided by the number of replicas.
    #[default]
    Local,
    /// Local counts with the full thresholds on each replica.
    LocalFull,
    /// Every stage only records until the store is back.
    Detect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorError {
    /// The request goes on and the failure is counted.
    #[default]
    Allow,
    /// The request follows `on-engine-error` of its route.
    Route,
}

/// The signals of the first stage of ADR 0051.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorSignalId {
    AuthFailureBurst,
    CredentialStuffing,
    Enumeration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorSignal {
    pub id: BehaviorSignalId,
    /// A duration such as `"5m"`. Defaults to the window of the signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// The fewest events in the window at which the signal can fire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_samples: Option<u32>,
    /// The fewest distinct accounts or paths, for a signal that counts them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<u32>,
    /// What one firing adds to each score of the signal, 0 to 100.
    pub weight: u32,
}

/// The scores that the signals of the first stage feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorScoreId {
    Auth,
    Bot,
    Recon,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorScore {
    pub id: BehaviorScoreId,
    /// A duration such as `"10m"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub half_life: Option<String>,
    /// A score without a stage is computed and recorded only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<BehaviorStage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorStage {
    /// The score at which a client enters the stage, up to 1000.
    pub enter: u32,
    /// The score at which it leaves again, at most half of `enter`.
    pub leave: u32,
    pub action: BehaviorAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorAction {
    pub kind: BehaviorActionKind,
    /// A reason code such as `BHV_AUTH_SEEN`.
    pub reason: String,
}

/// What a stage does. Nothing but recording exists so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorActionKind {
    Detect,
}

/// The `behavior` node of a route.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteBehavior {
    #[serde(default)]
    pub role: BehaviorRole,
    /// Where a `login` route carries the account name. It is only ever
    /// counted as a keyed hash, and nothing here can turn that off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<BehaviorAccount>,
    /// The statuses that mean a failed login. Defaults to 401 and 403.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failure_status: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorRole {
    Login,
    #[default]
    Api,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorAccount {
    /// A JSON Pointer into the body that the route buffers.
    pub json: String,
    #[serde(default)]
    pub lowercase: bool,
}

/// Stores answers of the upstream and serves them again. See ADR 0045.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CacheResponse {
    /// Longest life of an entry in seconds.
    pub ttl: u64,
    /// Largest body that is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Media types of the answers that are stored.
    pub content_types: Vec<String>,
    /// Request headers whose values are part of the key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vary: Vec<String>,
}

/// Fans out to several upstreams and combines their JSON answers.
/// See ADR 0049.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AggregateResponse {
    /// The whole fan-out, as a duration such as `"2s"`.
    pub timeout: String,
    /// One backend exchange. Defaults to `timeout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_timeout: Option<String>,
    /// Largest body of one backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Largest combined body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_bytes: Option<u64>,
    /// What a failed backend does to the answer.
    #[serde(default)]
    pub on_failure: AggregateFailure,
    /// Two to eight.
    pub backends: Vec<AggregateBackend>,
}

/// What a failed backend does to an aggregate answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AggregateFailure {
    /// Any failed backend fails the answer.
    #[default]
    All,
    /// The answer keeps what succeeded and says what failed.
    Partial,
}

/// One upstream of an aggregate, with its target and the key of its answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AggregateBackend {
    /// The name of an upstream that the process file or the snapshot declares.
    pub upstream: String,
    /// The request target of this sub-request.
    pub path: String,
    /// The member name of this answer in the combined object.
    pub key: String,
    /// Client headers that this backend gets, and no other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_headers: Vec<String>,
}

/// Reshapes a JSON response before the client sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TransformResponse {
    /// Largest upstream body that is transformed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    pub json: TransformJson,
}

/// The operations of a JSON transformation, applied in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TransformJson {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<TransformOp>,
}

/// One declarative change to a JSON body. There is no scripting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum TransformOp {
    Remove { pointer: String },
    Rename { pointer: String, to: String },
    Keep { pointers: Vec<String> },
}

/// Changes the request before it reaches the upstream.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Rewrite {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<HeaderEdit>,
    /// Replaces the Host header when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepend_prefix: Option<String>,
}

/// One request header change. Exactly one of `set` and `remove` applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct HeaderEdit {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remove: bool,
}

/// Applies the imported CRS rules to requests on a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Crs {
    #[serde(default)]
    pub mode: Mode,
    pub max_bytes: u64,
    /// A duration such as `"20ms"`.
    pub max_inspect_time: String,
    /// What to do with a request that could not be inspected in full.
    pub on_incomplete: BodyFailure,
    /// Also hold back each response body and run the response rules on it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inspect_responses: bool,
    /// Rules up to this paranoia level run and are logged, 1 to 4.
    #[serde(default = "first_level", skip_serializing_if = "is_first_level")]
    pub detection_level: u8,
    /// Only the scores up to this paranoia level can block. It may not
    /// exceed the detection level.
    #[serde(default = "first_level", skip_serializing_if = "is_first_level")]
    pub blocking_level: u8,
}

fn first_level() -> u8 {
    1
}

fn is_first_level(level: &u8) -> bool {
    *level == 1
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// One method. Use `methods` for several. Empty means any method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Exact path. At most one of `path` and `path_prefix` may be set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailPolicy {
    FailOpen,
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Body {
    pub content_type: String,
    pub max_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_keys: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u16>,
    /// A duration such as `"5ms"`.
    pub max_inspect_time: String,
    pub on_oversize: BodyFailure,
    pub on_unparseable: BodyFailure,
    /// Path to a JSON Schema file, relative to the policy file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum BodyFailure {
    Block { status: u16 },
    Pass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Enforce,
    Shadow,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub mode: Mode,
    pub when: Condition,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Condition {
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    /// Client address in any of these CIDR strings.
    Ip(Vec<String>),
    /// Client country in any of these ISO 3166-1 alpha-2 codes.
    Country(Vec<String>),
    Asn(Vec<u32>),
    Host(StrMatch),
    Path(StrMatch),
    Method(Vec<String>),
    Header {
        name: String,
        matcher: ValueMatch,
    },
    Query {
        name: String,
        matcher: ValueMatch,
    },
    Json {
        pointer: String,
        matcher: JsonMatch,
    },
    JsonKeyAnywhere(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum StrMatch {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum ValueMatch {
    Absent,
    Present,
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum JsonMatch {
    Absent,
    Present,
    In(Vec<Scalar>),
    Gt(f64),
    Lt(f64),
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Action {
    pub kind: ActionKind,
    /// Required for `block` and `respond`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Name of a response body, for `respond`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Upstream name, for `divert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// For `divert`. Defaults to true when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_credentials: Option<bool>,
    /// A reason code such as `RL_LOGIN_IP`.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionKind {
    Block,
    Respond,
    Divert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RateLimit {
    pub id: String,
    #[serde(default)]
    pub mode: Mode,
    /// Key parts joined to form the counter key. Must not be empty.
    pub key: Vec<KeyPart>,
    pub limit: u32,
    /// A duration such as `"1m"`.
    pub per: String,
    #[serde(default)]
    pub burst: u32,
    pub scope: LimitScope,
    pub on_store_error: StoreErrorPolicy,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum KeyPart {
    ClientIp,
    ClientPrefix {
        v4: u8,
        v6: u8,
    },
    Host,
    Method,
    Header(String),
    Json {
        pointer: String,
        #[serde(default)]
        lowercase: bool,
        #[serde(default)]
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
    Local,
    LocalFull,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Exception {
    pub id: String,
    /// Identifier of the rule this exception applies to.
    pub rule: String,
    pub when: Condition,
    /// A calendar date in UTC, `YYYY-MM-DD`. The exception ends at the end of that day.
    pub expires: String,
    pub owner: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TestCase {
    pub name: String,
    pub request: TestRequest,
    pub expect: Expect,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TestRequest {
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Raw path with an optional query string.
    pub path: String,
    /// Client address. Defaults to `192.0.2.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Expect {
    pub action: ExpectAction,
    /// When set, this reason code must be among the enforced reasons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpectAction {
    Allow,
    Block,
    Respond,
    Divert,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Policy {
        Policy {
            schema_version: crate::SCHEMA_VERSION,
            routes: vec![Route {
                id: "search".into(),
                matcher: RouteMatch {
                    host: Some("api.example.com".into()),
                    methods: vec!["POST".into()],
                    path: Some("/v1/search".into()),
                    path_prefix: None,
                },
                upstream: "krakend".into(),
                on_engine_error: FailPolicy::FailOpen,
                body: Some(Body {
                    content_type: "application/json".into(),
                    max_bytes: 65536,
                    max_keys: None,
                    max_depth: Some(8),
                    max_inspect_time: "5ms".into(),
                    on_oversize: BodyFailure::Block { status: 413 },
                    on_unparseable: BodyFailure::Block { status: 400 },
                    schema: None,
                }),
                rules: vec![Rule {
                    id: "es-query-allowlist".into(),
                    mode: Mode::Enforce,
                    when: Condition::Not(Box::new(Condition::Json {
                        pointer: "/query/type".into(),
                        matcher: JsonMatch::In(vec![
                            Scalar::String("match".into()),
                            Scalar::String("term".into()),
                        ]),
                    })),
                    action: Action {
                        kind: ActionKind::Block,
                        status: Some(422),
                        body: None,
                        to: None,
                        strip_credentials: None,
                        reason: "ES_QUERY_TYPE".into(),
                    },
                }],
                rate_limits: Vec::new(),
                cors: None,
                crs: None,
                crs_off: false,
                rewrite: None,
                transform_response: None,
                cache_response: None,
                aggregate_response: None,
                ws_message: None,
                behavior: None,
            }],
            ..Policy::default()
        }
    }

    #[test]
    fn model_round_trips_through_json() {
        let policy = sample();
        let text = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&text).unwrap(), policy);
    }

    #[test]
    fn model_round_trips_through_toml() {
        let policy = sample();
        let text = toml::to_string(&policy).unwrap();
        assert_eq!(toml::from_str::<Policy>(&text).unwrap(), policy);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text = r#"{"schema-version":1,"surprise":true}"#;
        assert!(serde_json::from_str::<Policy>(text).is_err());
    }
}
