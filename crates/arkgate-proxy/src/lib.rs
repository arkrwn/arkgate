pub mod agent;
pub mod aggregate;
pub mod alt_svc;
pub mod audit;
pub mod auth;
pub mod behavior;
pub mod cache;
mod compress;
pub mod config;
mod cors;
pub mod declared;
pub mod enforce;
pub mod face;
pub mod flow;
pub mod geo;
pub mod given;
pub mod grpc;
pub mod head;
pub mod identity;
pub mod inflate;
pub mod limits;
pub mod lists;
pub mod lure;
pub mod metrics;
pub mod otlp;
pub mod pool;
pub mod prompt;
pub mod request;
pub mod rewrite;
pub mod scoring;
pub mod service;
pub mod shape;
pub mod share;
pub mod slow;
pub mod snapshot;
pub mod strict;
pub mod sync;
pub mod trace;
pub mod transform;
pub mod upstream;
pub mod work;
pub mod ws;
pub mod ws_tunnel;

// contract
use arkgate_engine::{Decision, EngineError, RequestView};
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Strict HTTP validation and identity resolution are mandatory in all modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListenerMode {
    #[serde(rename = "waf")]
    Waf,
    #[serde(rename = "waf+gateway")]
    Combined,
    #[serde(rename = "gateway")]
    Gateway,
}

/// The caller holds one snapshot for the entire request.
/// Implementations must finish inspection before selecting a peer.
#[async_trait::async_trait]
pub trait Adapter: Send + Sync {
    async fn inspect(
        &self,
        session: &mut Session,
        audit: &mut AuditRecord,
    ) -> pingora::Result<Decision>;

    fn evaluate(&self, request: &RequestView<'_>, now: u64) -> Result<Decision, EngineError>;
}

/// The name of a protocol version, as rules and the audit log write it.
pub(crate) fn protocol(version: pingora::http::Version) -> &'static str {
    match version {
        pingora::http::Version::HTTP_10 => "HTTP/1.0",
        pingora::http::Version::HTTP_2 => "HTTP/2.0",
        pingora::http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// Addresses, policy metadata and the request line without its query cross the
/// audit boundary. Of the headers only the host name and the user agent do. No
/// query, body, error string or response content.
#[derive(Clone, Debug, Serialize)]
pub struct AuditRecord {
    pub timestamp: u64,
    pub request_id: u64,
    /// The ID that the client and the upstream got for this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<String>,
    /// The trace ID of the W3C trace context that the caller sent, when it
    /// was in the form of the standard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_context: Option<String>,
    pub policy: String,
    pub mode: ListenerMode,
    pub method: String,
    pub protocol: &'static str,
    /// Request details are absent when `log_details` is off.
    pub host: Option<String>,
    /// Without the query.
    pub path: Option<String>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub origin: Option<String>,
    /// The outcome of a response transformation, never a body or a pointer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transform: Option<String>,
    /// What the response cache did: `hit`, `stored`, `miss` or
    /// `bypass:<cause>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<String>,
    /// What an aggregate route did: `complete`, `partial` or
    /// `failed:<cause>`. Never a backend name, a path or a body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregate: Option<String>,
    /// How many backends of an aggregate route failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregate_failed: Option<u8>,
    /// The pool that served the request. A single upstream has no such
    /// field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<upstream::pools::Name>,
    /// The endpoint of that pool, as a keyed hash and never as an address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<upstream::pools::Id>,
    /// Attempts at endpoints of the pool, present when there was more than
    /// one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u8>,
    /// `open` or `half-open` when the circuit breaker of the pool decided
    /// the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaker: Option<&'static str>,
    /// The split that chose the pool, and the side that got the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split: Option<upstream::assign::SplitRecord>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub headers: std::collections::BTreeMap<String, String>,
    /// From the operator's databases, when the process file names them.
    pub country: Option<String>,
    pub asn: Option<u32>,
    /// The address lists with `report` in the process file that hold the
    /// client address, by name. Absent when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<String>,
    pub route: Option<String>,
    pub peer: IpAddr,
    pub ingress: Option<String>,
    pub client: IpAddr,
    pub identity_discarded: bool,
    pub decision: &'static str,
    pub reasons: Vec<String>,
    pub shadow_reasons: Vec<String>,
    pub matched: Vec<String>,
    pub score: Option<u32>,
    pub engine_us: u64,
    pub total_us: u64,
    pub status: u16,
    /// How long the proxy held its refusal before it sent it, in
    /// milliseconds. Zero when too many were held already.
    /// Absent when the policy holds none, and for every other answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_ms: Option<u16>,
    /// What the behavior layer saw at this request. Absent when no signal
    /// fired and the client is in no stage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior: Option<BehaviorRecord>,
    /// What a sequence flow decided for this request. Absent on a route
    /// that is no step of a flow, and for a request that was stopped or
    /// diverted before the flow ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<FlowRecord>,
    /// What combined scoring knows about the client of this request. Absent when the policy has no such block, or when the client
    /// has no score and the request had no input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scoring: Option<scoring::ScoringRecord>,
    /// What the proxy made of a request that says it is from an agent,
    /// By a signature, or by a word of an agent of the policy
    /// in its `User-Agent`. Absent for a request that says nothing of the
    /// kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<agent::AgentRecord>,
    /// A request for an object that the application gave to another
    /// client, or to nobody. Absent for every other request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given: Option<given::GivenRecord>,
    /// The shape of the connection of the request and what it says. Absent without the `shapes` node, and for a request without
    /// a shape that nothing is said of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shape: Option<shape::ShapeRecord>,
    /// What the proxy made of the prompt of the request and of its
    /// answer, on a route that takes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<prompt::PromptRecord>,
}

/// The `flow` field of an audit record, see section 6. Its
/// texts are ids of the policy, fixed names of the code and 8 hexadecimal
/// characters of a keyed hash. No ticket, no subject and no value of a
/// cookie or a header is in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FlowRecord {
    /// The id of the flow.
    pub id: String,
    /// The id of the step that the route of the request is. Empty for a
    /// request that is on no step and was refused as `outside`.
    pub step: String,
    /// `shadow` or `enforce`.
    pub mode: &'static str,
    /// `start`, `pass` or `reject`.
    pub verdict: &'static str,
    /// Why a request was rejected: `no-journey`, `forged`, `shape`,
    /// `expired`, `actor`, `ended`, `repeated`, `out-of-sequence`,
    /// `too-early`, `too-late`, `mismatch`, `locked`, `exhausted` or
    /// `outside`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<&'static str>,
    /// The upstream answered with a success status of the step, and the
    /// journey has the step from then on.
    pub completed: bool,
    /// What tells the journeys of a flow apart: 8 hexadecimal characters
    /// of a keyed hash of the journey id, never the id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journey: Option<String>,
    /// The refused request was forwarded to the decoy of the flow, and no
    /// step completed there.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub decoy: bool,
}

/// The `behavior` field of an audit record, see section 12.
/// Every text in it is a fixed name of the code or a reason code of the
/// policy. No address, account, subject, path or hash is in it. It
/// serializes to at most 1,600 bytes for each kind of client that it
/// names, and there are three kinds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BehaviorRecord {
    /// `shadow`: the layer records and does nothing.
    pub mode: &'static str,
    /// The kind of client that the fields below are of: `ip`, whose address
    /// is `client`, `network` or `subject`. It is the first of the three
    /// that has something to say.
    pub entity: &'static str,
    /// The scores above zero, each up to 1000.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub scores: std::collections::BTreeMap<&'static str, u16>,
    /// The highest stage that the client is in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<BehaviorStageRecord>,
    /// The signals that fired at this request.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<BehaviorSignalRecord>,
    /// The same for the other kinds of client of this request that have
    /// something to say. At most two.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<BehaviorAlso>,
}

/// What the behavior layer says about another kind of client of the same
/// request: its network or the subject of its token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BehaviorAlso {
    /// `network` or `subject`.
    pub entity: &'static str,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub scores: std::collections::BTreeMap<&'static str, u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<BehaviorStageRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<BehaviorSignalRecord>,
}

impl BehaviorRecord {
    /// The signals that fired at this request for the client of the kind
    /// `entity`.
    pub fn fired(&self, entity: &str) -> &[BehaviorSignalRecord] {
        if self.entity == entity {
            return &self.signals;
        }
        let other = self.also.iter().find(|other| other.entity == entity);
        other.map_or(&[], |other| &other.signals)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BehaviorStageRecord {
    pub score: &'static str,
    pub level: u8,
    pub action: &'static str,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BehaviorSignalRecord {
    pub id: &'static str,
    pub contribution: u8,
    pub confidence: u8,
    pub window_s: u32,
    pub evidence: BehaviorEvidence,
}

/// The numbers that a signal fired on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BehaviorEvidence {
    /// The events in the window of the signal.
    pub samples: u32,
}

#[test]
fn modes_use_the_listener_contract() {
    for (name, mode) in [
        ("waf", ListenerMode::Waf),
        ("waf+gateway", ListenerMode::Combined),
        ("gateway", ListenerMode::Gateway),
    ] {
        let value = serde_json::json!(name);
        assert_eq!(serde_json::to_value(mode).unwrap(), value);
        assert_eq!(serde_json::from_value::<ListenerMode>(value).unwrap(), mode);
    }
    assert!(serde_json::from_str::<ListenerMode>(r#""off""#).is_err());
}
