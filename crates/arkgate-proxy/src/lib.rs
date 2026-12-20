pub mod aggregate;
pub mod audit;
pub mod auth;
pub mod behavior;
pub mod cache;
pub mod config;
mod cors;
pub mod enforce;
pub mod geo;
pub mod head;
pub mod identity;
pub mod limits;
pub mod metrics;
pub mod pool;
pub mod request;
pub mod rewrite;
pub mod service;
pub mod snapshot;
pub mod strict;
pub mod sync;
pub mod trace;
pub mod transform;
pub mod upstream;
pub mod ws;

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
/// query, body, error string or response content. See ADR 0030.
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
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub headers: std::collections::BTreeMap<String, String>,
    /// From the operator's databases, when the process file names them.
    pub country: Option<String>,
    pub asn: Option<u32>,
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
