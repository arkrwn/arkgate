//! The only path that can grant a request an upstream address.
use crate::{
    AuditRecord,
    config::{Config, Listener, Target},
};
use arkgate_engine::{Action, Decision};
use pingora::{http::RequestHeader, proxy::Session};

fn isolate(req: &mut RequestHeader) -> pingora::Result<()> {
    // Do not send arbitrary credentials, query parameters or identity to a decoy.
    let path = req.uri.path().to_owned();
    let mut clean = RequestHeader::build(req.method.clone(), path.as_bytes(), None)?;
    clean.insert_header("host", "honeypot.invalid")?;
    // The trace ID stays: it is the proxy's own, and an answer without
    // one would tell the client that it came from a decoy.
    if let Some(trace) = req.headers.get(crate::trace::HEADER).cloned() {
        clean.insert_header(crate::trace::HEADER, trace)?;
    }
    *req = clean;
    Ok(())
}

pub async fn apply(
    s: &mut Session,
    d: Decision,
    a: &mut AuditRecord,
    cfg: &Config,
    listener: &Listener,
    snapshot: &crate::snapshot::Snapshot,
    retry_after: Option<u64>,
) -> pingora::Result<Option<Target>> {
    let (policy, added) = (snapshot.engine.policy(), &snapshot.upstreams[..]);
    a.reasons = d.reasons.iter().map(|v| v.as_str().to_owned()).collect();
    a.shadow_reasons = d
        .shadow_reasons
        .iter()
        .map(|v| v.as_str().to_owned())
        .collect();
    a.matched = d.matched;
    a.score = d.score;
    // The same route and request that determined the JWT exception also
    // determine the local answer. Neither the app nor a decoy may receive it.
    if s.req_header().method == http::Method::OPTIONS
        && let Some(c) = policy
            .routes
            .iter()
            .find(|r| Some(&r.id) == a.route.as_ref())
            .and_then(|r| r.cors.as_deref())
        && crate::cors::preflight(s.req_header(), listener.mode, true)
    {
        match d.action {
            Action::Allow => {
                let mut response = crate::cors::answer(c, &s.req_header().headers)?;
                a.status = response.status.as_u16();
                if a.status == 204 {
                    a.decision = "respond";
                } else {
                    a.reasons.push("CORS_DENIED".into());
                }
                crate::trace::stamp(s, &mut response);
                s.write_response_header(Box::new(response), true).await?;
                return Ok(None);
            }
            Action::Divert { .. } => {
                a.reasons.push("DIVERT_FALLBACK_BLOCK".into());
                crate::trace::error(s, 403, bytes::Bytes::new()).await?;
                return Ok(None);
            }
            _ => {}
        }
    }
    let (status, body) = match d.action {
        Action::Block { status } => (status, String::new()),
        Action::Respond { status, body } => {
            a.decision = "respond";
            (status, body)
        }
        Action::Divert { upstream, .. } => {
            if let Some(peer) = cfg.peer_with(added, &upstream, true)
                && s.is_body_empty()
            {
                isolate(s.req_header_mut())?;
                a.decision = "divert";
                return Ok(Some(peer));
            }
            a.reasons.push("DIVERT_FALLBACK_BLOCK".into());
            (403, String::new())
        }
        Action::Allow => {
            if let Some(peer) = listener
                .fixed
                .as_deref()
                .or_else(|| {
                    policy
                        .routes
                        .iter()
                        .find(|r| Some(&r.id) == d.route.as_ref())
                        .map(|r| r.upstream.as_str())
                })
                .and_then(|name| cfg.peer_with(added, name, false))
            {
                a.decision = if a.shadow_reasons.is_empty() {
                    "allow"
                } else {
                    "shadow"
                };
                return Ok(Some(peer));
            }
            a.reasons.push("NO_ROUTE".into());
            (404, String::new())
        }
    };
    a.status = status;
    // A refusal for overload keeps the connection when the request was read
    // to its end. Closing it would make every refused client connect again,
    // which is the most expensive thing it can do to a proxy that is busy.
    if a.reasons.iter().any(|r| r == "INSPECT_OVERLOAD") && s.is_body_done() {
        let mut resp = pingora::http::ResponseHeader::build(status, Some(2))?;
        resp.insert_header("content-length", body.len().to_string())?;
        resp.insert_header("retry-after", "1")?;
        crate::trace::stamp(s, &mut resp);
        s.write_response_header(Box::new(resp), false).await?;
        s.write_response_body(Some(body.into()), true).await?;
        return Ok(None);
    }
    if let Some(seconds) = retry_after {
        let mut resp = pingora::protocols::http::ServerSession::generate_error(status);
        resp.set_content_length(body.len())?;
        resp.insert_header("Retry-After", seconds.to_string())?;
        crate::trace::stamp(s, &mut resp);
        s.write_error_response(resp, body.into()).await?;
    } else {
        crate::trace::error(s, status, body.into()).await?;
    }
    Ok(None)
}

#[test]
fn divert_rebuilds_headers_without_credentials() {
    let mut req = RequestHeader::build("GET", b"/example?q=private", None).unwrap();
    for name in ["authorization", "cookie", "x-custom", "proxy-authorization"] {
        req.insert_header(name, "private").unwrap();
    }
    req.insert_header(crate::trace::HEADER, "a00000000000002b")
        .unwrap();
    isolate(&mut req).unwrap();
    assert_eq!(req.headers.len(), 2);
    assert_eq!(req.headers["host"], "honeypot.invalid");
    assert_eq!(req.headers[crate::trace::HEADER], "a00000000000002b");
    assert_eq!(req.uri, "/example");
}

#[test]
fn local_decisions_never_grant_a_peer_even_with_a_fixed_target() {
    use crate::ListenerMode;
    let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let cfg = Config::parse(
        arkgate_config::Format::Kdl,
        r#"policy "test.kdl"
state "state"
metrics "127.0.0.1:9999"
listener bind="127.0.0.1:8080" mode="waf" fixed="app"
upstream name="app" address="192.0.2.1:80"
"#,
    )
    .unwrap();
    let policy = arkgate_policy::compile::compile(
        &arkgate_config::kdl::from_str("schema-version 1\n").unwrap(),
        std::path::Path::new("."),
    )
    .unwrap();
    let check: crate::snapshot::Check = std::sync::Arc::new(|_, _| Ok(Default::default()));
    let snapshot = |upstreams| crate::snapshot::Snapshot::new(policy.clone(), upstreams, 1, &check);
    let plain = snapshot(Vec::new()).unwrap();
    let moved = snapshot(vec![crate::config::Added {
        name: "app".into(),
        address: "10.0.0.9:80".parse().unwrap(),
        honeypot: false,
    }])
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // An upstream of the snapshot goes before the one of the file.
        for (snapshot, address) in [(&plain, "192.0.2.1:80"), (&moved, "10.0.0.9:80")] {
            let mut session = Session::new_h1(Box::new(std::io::Cursor::new(raw.to_vec())));
            assert!(session.read_request().await.unwrap());
            let peer = "192.0.2.1".parse().unwrap();
            let mut audit = AuditRecord::start(ListenerMode::Waf, peer, "test".into());
            let decision = Decision::allow(None);
            let listener = &cfg.listeners[0];
            let peer = apply(
                &mut session,
                decision,
                &mut audit,
                &cfg,
                listener,
                snapshot,
                None,
            );
            let target = peer.await.unwrap().unwrap();
            assert_eq!(
                (target.address, target.tls),
                (address.parse().unwrap(), None)
            );
        }
        for action in [
            Action::Block { status: 403 },
            Action::Respond {
                status: 429,
                body: "slow".into(),
            },
            Action::Allow,
        ] {
            let mut session = Session::new_h1(Box::new(std::io::Cursor::new(raw.to_vec())));
            assert!(session.read_request().await.unwrap());
            let mut audit = AuditRecord::start(
                ListenerMode::Waf,
                "192.0.2.1".parse().unwrap(),
                "test".into(),
            );
            let mut decision = Decision::allow(None);
            let forwards = matches!(action, Action::Allow);
            decision.action = action;
            let peer = apply(
                &mut session,
                decision,
                &mut audit,
                &cfg,
                &cfg.listeners[0],
                &plain,
                None,
            )
            .await
            .unwrap();
            assert_eq!(peer.is_some(), forwards);
            assert_eq!(session.response_written().is_none(), forwards);
        }
    });
}
