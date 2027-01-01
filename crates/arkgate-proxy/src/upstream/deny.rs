//! The local answers of a pool: an open circuit breaker and a
//! pool with no healthy endpoint. Each is a `503` from the proxy with a
//! reason code and a metric, and no byte reaches an upstream.
use super::pools::{Name, Why};
use crate::{AuditRecord, metrics::Metrics};
use pingora::{http::ResponseHeader, proxy::Session};

/// Writes the reasons of a refusal into the audit record and counts it.
pub fn note(audit: Option<&mut AuditRecord>, metrics: &Metrics, pool: &Name, why: Why) {
    metrics.upstream_refused(pool.as_str(), why.metric());
    let Some(audit) = audit else { return };
    if !audit.reasons.iter().any(|r| r == why.reason()) {
        audit.reasons.push(why.reason().into());
    }
    if matches!(why, Why::Breaker { .. }) {
        audit.breaker = Some("open");
    }
    audit.status = 503;
}

/// The `503`. The client connection stays open when the request was read to
/// its end, as for `UPSTREAM_OVERLOAD`.
pub async fn answer(s: &mut Session, why: Why) -> pingora::Result<()> {
    let mut resp = ResponseHeader::build(503, Some(2))?;
    resp.insert_header("content-length", "0")?;
    let seconds = match why {
        Why::Breaker { retry_after } => retry_after,
        Why::Unavailable => 1,
    };
    resp.insert_header("retry-after", seconds.to_string())?;
    crate::trace::stamp(s, &mut resp);
    if s.is_body_done() {
        s.write_response_header(Box::new(resp), false).await?;
        s.write_response_body(Some(bytes::Bytes::new()), true).await
    } else {
        s.set_keepalive(None);
        s.write_response_header(Box::new(resp), true).await
    }
}
