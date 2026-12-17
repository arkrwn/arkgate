pub mod audit;
pub mod auth;
pub mod config;
pub mod enforce;
pub mod geo;
pub mod head;
pub mod identity;
pub mod limits;
pub mod metrics;
pub mod pool;
pub mod request;
pub mod service;
pub mod snapshot;
pub mod strict;
pub mod sync;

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

/// Only typed addresses and policy metadata cross the audit boundary.
/// No HTTP headers, URLs, bodies, error strings or response content.
#[derive(Clone, Debug, Serialize)]
pub struct AuditRecord {
    pub timestamp: u64,
    pub request_id: u64,
    pub policy: String,
    pub mode: ListenerMode,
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
