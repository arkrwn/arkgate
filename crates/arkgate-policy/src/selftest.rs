//! Runs the tests embedded in a policy against its compiled form.

use std::net::IpAddr;

use arkgate_config::model::{ExpectAction, TestCase};
use arkgate_engine::decision::Action;
use arkgate_engine::{BodyView, ClientIdentity, CompiledPolicy, Engine, RequestView, normalize};

use crate::error::{Diagnostic, PolicyError};

/// Client address used when a test does not set one.
pub const DEFAULT_TEST_IP: &str = "192.0.2.1";

/// Media type used for a test body when the test sets no `content-type` header.
pub const DEFAULT_TEST_CONTENT_TYPE: &str = "application/json";

/// Runs every test case. Returns `PolicyError::TestsFailed` listing each failure.
///
/// `now` is Unix time in seconds, used for exception expiry.
///
/// Each request goes through the same normalization as a real request. Rate
/// limits are not exercised.
pub fn run(policy: &CompiledPolicy, tests: &[TestCase], now: u64) -> Result<(), PolicyError> {
    let engine = Engine::new(policy.clone()).map_err(|error| {
        PolicyError::Invalid(vec![Diagnostic {
            location: String::new(),
            message: format!("the policy cannot be prepared for evaluation: {error}"),
        }])
    })?;
    let failures: Vec<Diagnostic> = tests
        .iter()
        .filter_map(|test| {
            run_one(&engine, test, now).err().map(|message| Diagnostic {
                location: format!("tests[{}]", test.name),
                message,
            })
        })
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::TestsFailed(failures))
    }
}

fn run_one(engine: &Engine, test: &TestCase, now: u64) -> Result<(), String> {
    let request = &test.request;
    let (raw_path, sent_query) = match request.path.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (request.path.as_str(), None),
    };
    let raw_query = sent_query.unwrap_or("");
    let path =
        normalize::path(raw_path).map_err(|error| format!("invalid request path: {error}"))?;
    let query =
        normalize::query(raw_query).map_err(|error| format!("invalid request query: {error}"))?;
    let ip: IpAddr = request
        .ip
        .as_deref()
        .unwrap_or(DEFAULT_TEST_IP)
        .parse()
        .map_err(|_| {
            format!(
                "invalid request ip `{}`",
                request.ip.as_deref().unwrap_or("")
            )
        })?;
    let headers: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    let country = request
        .country
        .as_ref()
        .map(|code| code.to_ascii_uppercase());
    let content_type = headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map_or(DEFAULT_TEST_CONTENT_TYPE, |(_, value)| value.as_str());

    let view = RequestView {
        method: &request.method,
        host: request.host.as_deref().unwrap_or(""),
        path: &path,
        raw_path,
        raw_query: sent_query,
        protocol: "HTTP/1.1",
        query: &query,
        headers: &headers,
        client: ClientIdentity {
            ip,
            ingress: None,
            country: country.as_deref(),
            asn: request.asn,
        },
        body: match &request.body {
            Some(body) => BodyView::Bytes {
                content_type,
                data: body.as_bytes(),
            },
            None => BodyView::Absent,
        },
    };
    let decision = engine
        .evaluate(&view, now)
        .map_err(|error| format!("the engine failed: {error}"))?;

    let actual = match decision.action {
        Action::Allow => ExpectAction::Allow,
        Action::Block { .. } => ExpectAction::Block,
        Action::Respond { .. } => ExpectAction::Respond,
        Action::Divert { .. } => ExpectAction::Divert,
    };
    let reasons = || {
        if decision.reasons.is_empty() {
            "no reason".to_string()
        } else {
            decision
                .reasons
                .iter()
                .map(|reason| reason.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    if actual != test.expect.action {
        return Err(format!(
            "expected {}, got {} ({})",
            name(test.expect.action),
            name(actual),
            reasons()
        ));
    }
    if let Some(expected) = &test.expect.reason
        && !decision
            .reasons
            .iter()
            .any(|reason| reason.as_str() == expected)
    {
        return Err(format!("expected reason {expected}, got {}", reasons()));
    }
    Ok(())
}

fn name(action: ExpectAction) -> &'static str {
    match action {
        ExpectAction::Allow => "allow",
        ExpectAction::Block => "block",
        ExpectAction::Respond => "respond",
        ExpectAction::Divert => "divert",
    }
}
