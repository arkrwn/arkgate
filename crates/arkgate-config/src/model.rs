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

pub use crate::grpc::Grpc;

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
    /// Rules from the packs that ship with Arkgate. They run
    /// after the rules above and before the rules of a route.
    #[serde(default, skip_serializing_if = "crate::pack::Packs::is_empty")]
    pub packs: crate::pack::Packs,
    /// Things that no client of the application asks for, and what the
    /// proxy plants for a reader that is no person. Experimental.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traps: Option<crate::trap::Traps>,
    /// One face for the refusals of the proxy. Experimental.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<crate::trap::Answers>,
    /// The programs that sign their requests. Experimental.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<crate::agent::Agents>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
    /// Path to an `arkgate import-crs` report, relative to the policy file.
    /// Routes turn the imported rules on with their own `crs` setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs: Option<String>,
    /// The CRS setting of every route that does not set its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs_default: Option<Crs>,
    /// Behavior analysis across requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<Behavior>,
    /// Combined scoring of a client. Experimental.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoring: Option<crate::scoring::Scoring>,
    /// Sequence flows: an order of steps over routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<Flow>,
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
    pub compress_response: Option<CompressResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_response: Option<AggregateResponse>,
    /// What this route is to the behavior analysis of the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<RouteBehavior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_message: Option<WsMessage>,
    /// Makes this a gRPC route. Experimental.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<Grpc>,
}

/// Inspects the WebSocket messages of a route.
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
/// integers.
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
    /// Whom the layer counts. Without one it is the address
    /// alone, as in the first stage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entities: Vec<BehaviorEntity>,
    /// Whether the replicas of the proxy share what they count.
    #[serde(default, skip_serializing_if = "FlowScope::is_local")]
    pub scope: FlowScope,
    /// A signal that is not named is off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<BehaviorSignal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scores: Vec<BehaviorScore>,
    /// The usual order of the routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<BehaviorOrder>,
    /// The objects that the answers of the application give to its
    /// clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given: Option<BehaviorGiven>,
    /// What a client looks like below HTTP, beside what it says that it
    /// is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shapes: Option<BehaviorShapes>,
    /// What a client has a model read, on the routes of an application
    /// that passes it on to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompts: Option<BehaviorPrompts>,
}

/// The prompts of the clients. A route says with `prompt` where
/// its requests carry the text that the application gives to a language
/// model. The proxy looks in that text for what a person who types does
/// not send, follows a client that sends one prompt again and again with
/// a part of it changed, counts how much each client has the model read
/// and write, and looks in the answers for the texts of `marks`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorPrompts {
    /// How long the last prompt of a client is remembered, a duration
    /// such as `"30m"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<String>,
    /// How many times a client sends a prompt that is the one before with
    /// a part of it changed before that is a sign, 8 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tries: Option<u32>,
    /// The time that the two budgets are counted over, a duration such as
    /// `"1m"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// The most bytes of prompts that one client sends within the window.
    /// Without it nothing is counted against the prompts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<u32>,
    /// The most bytes of answers that one client gets within the window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered: Option<u32>,
    /// What a client that is over a budget gets: `detect` records it,
    /// which is the default, and `refuse` answers 429 until the window
    /// ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over: Option<PromptsOver>,
    /// What happens to an answer that carries a mark: `detect` records
    /// it, which is the default, and `cut` ends the answer there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leak: Option<PromptsLeak>,
    /// What tells one client from another when a request has no subject
    /// of a verified token. Without it that is the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<BehaviorHolder>,
    /// The texts that no answer may carry: words that the application
    /// wrote into the instructions of its model for this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marks: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptsOver {
    #[default]
    Detect,
    Refuse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptsLeak {
    #[default]
    Detect,
    Cut,
}

/// One place of a JSON document that holds text: `json` is the pointer to
/// it, in which a step of `*` means every element, as in
/// `/messages/*/content`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorText {
    pub json: String,
}

/// The shapes of the connections of the clients: the order of
/// the ciphers that a program offers and the settings with which it opens
/// HTTP/2, each kept as 16 hex digits. The proxy learns which shapes the
/// clients that name a browser come with, follows the shape of a session,
/// and knows the shapes that the policy lists.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorShapes {
    /// How long a client counts for the shape that it came with, and how
    /// long the shape of a session is remembered, a duration such as
    /// `"1h"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<String>,
    /// The least clients that the usual shape of a browser has before any
    /// other shape of it is called rare, 50 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub many: Option<u32>,
    /// A shape is rare when its clients are fewer than this many percent
    /// of those of the usual one, 5 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<u32>,
    /// The header in which a trusted ingress names the shape of its
    /// client. Without it a request that came through an ingress has no
    /// shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Where a request says which session it is of. Without it no session
    /// is followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<BehaviorHolder>,
    /// The shapes that the policy knows, each as the 16 hex digits of a
    /// record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listed: Vec<String>,
}

/// What the proxy remembers of the objects that the answers of the
/// application named: which client was given which object. A
/// route says with `gives` where its answers name objects, and a route
/// with the role `object` says with `kind` which objects its `id` names.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorGiven {
    /// How long an object stays with its holders after an answer last
    /// gave it, a duration such as `"24h"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<String>,
    /// The memory of the table in mebibytes, 16 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<u32>,
    /// The most bytes of one answer that are read, 262144 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
    /// What tells one client from another when a request has no subject
    /// of a verified token. Without it that is the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<BehaviorHolder>,
}

/// Where a request says which session it is of: one of the two. The value
/// is only ever counted as a keyed hash.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorHolder {
    /// The name of a cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<String>,
    /// The name of a request header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
}

/// One place of the answers of a route that names objects: `kind` is the
/// name of what they are, and `json` the pointer to an ID, in which a step
/// of `*` means every element, as in `/items/*/id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorGives {
    pub kind: String,
    pub json: String,
}

/// The usual order of the routes of an application: which routes
/// a visit starts with and which routes follow which. The web UI proposes
/// one from the traffic of the gateway itself, and it takes effect as every
/// other part of a policy does.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorOrder {
    /// The longest time between two requests of one visit, a duration such
    /// as `"10m"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
    /// The names of the routes that a visit starts with.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first: Vec<String>,
    /// What follows a route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<BehaviorOrderStep>,
}

/// One route of an order and the routes that follow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorOrderStep {
    pub route: String,
    /// The names of the routes that follow it. A route may follow itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next: Vec<String>,
}

/// One kind of client that the behavior layer counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorEntity {
    pub kind: BehaviorEntityKind,
    /// Only for `network`: how many times the samples of one address a
    /// network needs before a signal fires for it. 1 to 16, 4 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorEntityKind {
    /// The resolved client address, an IPv6 address as its `/64`.
    Ip,
    /// The network of that address: `/24` for IPv4 and `/48` for IPv6.
    Network,
    /// The subject of a token that the route verified.
    Subject,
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

/// The signals of the first stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorSignalId {
    AuthFailureBurst,
    CredentialStuffing,
    Enumeration,
    /// Object IDs in steps of one on a route with the role `object`.
    SequentialId,
    /// Answers that refuse an object or do not find it, over many IDs.
    ObjectProbing,
    /// Many different object IDs, whatever the answers were.
    ObjectSpread,
    /// One subject from many networks.
    IdentityChange,
    /// Requests that leave the usual order of the routes.
    UnusualOrder,
    /// Requests on many of the routes that the block counts.
    RouteSweep,
    /// Answers that refuse what a request sent, over several routes.
    InputProbing,
    /// Answers `403` over many paths.
    AccessProbing,
    /// Many different names of query parameters.
    ParameterProbing,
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
    /// Where a route with the role `object` carries the ID of the object.
    /// It is only ever counted as a keyed hash and as a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<BehaviorObjectId>,
    /// Where the answers of the route name objects that the client which
    /// asked may ask for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gives: Vec<BehaviorGives>,
    /// Where the body of a request of the route carries the text that
    /// the application gives to a language model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompt: Vec<BehaviorText>,
    /// Where one line of a stream that the route answers with carries a
    /// piece of the answer of the model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answer: Vec<BehaviorText>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorRole {
    Login,
    #[default]
    Api,
    /// The route serves one object that the request names by an ID.
    Object,
}

/// The place of an object ID: one of the two.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorObjectId {
    /// A segment of the path, counted from 1: `3` for `42` in
    /// `/api/orders/42`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<u32>,
    /// The name of a query parameter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// The kind of object that the ID names, as a `gives` node of a route
    /// names it. Without it nothing asks who was given the
    /// object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BehaviorAccount {
    /// A JSON Pointer into the body that the route buffers.
    pub json: String,
    #[serde(default)]
    pub lowercase: bool,
}

/// An order of steps that a client has to follow: a request on a step is
/// forwarded only when the steps before it are complete in the journey of
/// that client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Flow {
    /// 1 to 48 characters of `a-z`, `0-9` and `-`, starting with a letter.
    pub id: String,
    /// `shadow` records a refusal and forwards, `enforce` refuses. A flow
    /// is new state on the request path, so there is no default.
    pub mode: Mode,
    #[serde(default)]
    pub bind: FlowBind,
    #[serde(default)]
    pub carrier: FlowCarrier,
    /// The life of a journey from its start, a duration such as `"15m"`,
    /// 10 seconds to 24 hours.
    pub expires: String,
    /// The answer to a refused request. Status 403 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject: Option<FlowReject>,
    /// What a journey is tied to besides its ticket: the parts of the
    /// client that started it, 0 to 3, only `client-ip`, `client-prefix`
    /// and `header`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin: Vec<KeyPart>,
    /// The refusals of a live journey after which it is locked, 1 to 16.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strikes: Option<u8>,
    /// The name of an upstream that answers a refused request instead of
    /// the proxy. Not together with `reject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<String>,
    /// Whether the replicas of the proxy share what a journey did. See
    #[serde(default, skip_serializing_if = "FlowScope::is_local")]
    pub scope: FlowScope,
    /// What a replica does with a counted step while the shared store is
    /// away. Only with `scope "global"`, and `local` when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_store_error: Option<FlowStoreError>,
    /// The requests of one journey that the flow forwards, 1 to 65535.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<u16>,
    /// The paths around the steps that the flow closes, 0 to 4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guards: Vec<FlowGuard>,
    /// At most 32, in the order of the policy.
    pub steps: Vec<FlowStep>,
}

/// Whether the replicas share what a journey did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowScope {
    /// Each replica knows its own journeys.
    #[default]
    Local,
    /// The replicas share the end of a journey, a lock and the steps that
    /// run once, through the store of the process file.
    Global,
}

impl FlowScope {
    pub(crate) fn is_local(&self) -> bool {
        *self == Self::Local
    }
}

/// What a replica does with a step that the store counts while the store
/// is away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowStoreError {
    /// Decide from what this replica knows.
    Local,
    /// Answer the request with 503.
    Refuse,
}

/// A prefix of paths that the flow closes: a request under it whose route
/// is no step of the flow and none of `open` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowGuard {
    /// Starts with `/`, at most 256 bytes.
    pub path_prefix: String,
    /// Only requests of this host. Every host when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The ids of routes under the prefix that stay open, 0 to 8.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<String>,
}

/// What a journey is tied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowBind {
    /// The ticket alone.
    #[default]
    Ticket,
    /// The ticket and the subject of the verified token of the route.
    Subject,
}

/// How the client carries the ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowCarrier {
    #[default]
    Cookie,
    Header,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowReject {
    /// 400 to 499.
    pub status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowStep {
    /// Unique in its flow, same form as the id of a flow.
    pub id: String,
    /// The id of a route. A route is a step of at most one flow.
    pub route: String,
    /// Alternatives: the step may run when every step of one line is
    /// complete. A step without a line is an entry step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<Vec<String>>,
    /// The step completes at most once in a journey.
    #[serde(default)]
    pub once: bool,
    /// Completing the step ends the journey.
    #[serde(default)]
    pub end: bool,
    /// The statuses of the upstream that complete the step. Every status
    /// of 200 to 299 when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub success: Vec<u16>,
    /// Where the editor drew the step, 0 to 10000 each. Not compiled, so
    /// moving a card changes no hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<[u16; 2]>,
    /// The time from the newest completed step of the journey to a request
    /// on this step. Not on an entry step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<FlowGap>,
    /// The values that a request on this step carries, 0 to 2.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<FlowValue>,
    /// The requests of one journey that the flow forwards on this step, 1
    /// to 255. Not on an entry step, and on at most 4 steps of a flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tries: Option<u8>,
}

/// A least and a most time, durations such as `"2s"`. At least one is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowGap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,
}

/// A value that a journey fixes and that later steps have to repeat. Exactly
/// one of `header` and `json` is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowValue {
    pub name: String,
    /// The name of a request header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// A JSON Pointer into the body of the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<String>,
}

/// Stores answers of the upstream and serves them again.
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

/// Experimental compression of the answers of a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CompressResponse {
    /// The codings that may be used, in the order of preference. Empty means
    /// `br`, `zstd` and `gzip`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codings: Vec<String>,
    /// The level of every coding, 1 to 9.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u32>,
    /// Smallest declared body that is compressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bytes: Option<u64>,
    /// Largest declared body that is compressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Media types of the answers that are compressed. Empty means text,
    /// JSON, JavaScript and XML.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_types: Vec<String>,
}

/// Fans out to several upstreams and combines their JSON answers.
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
    /// Client address is in the address list of this name.
    AddressList(String),
    /// A bot signal of the request head by name.
    Bot(String),
    /// A value that names a place a server must not fetch.
    SsrfTarget(SsrfSource),
}

/// Where the value of an `ssrf-target` condition comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum SsrfSource {
    /// A query parameter.
    Query(String),
    /// A value of a JSON body by JSON Pointer.
    Json(String),
    /// A field of a form body.
    Form(String),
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RateLimit {
    pub id: String,
    #[serde(default)]
    pub mode: Mode,
    /// Which requests of the route the limit counts. Every request when it
    /// is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Condition>,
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
    /// The issuer and subject of the token that the route verified.
    JwtSubject,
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
                compress_response: None,
                ws_message: None,
                grpc: None,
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
