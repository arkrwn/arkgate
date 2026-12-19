//! The TLS listener in front of the API and the web UI.

use crate::{
    Result,
    api::{Api, Reply, Request},
    config::Config,
    fleet::Fleet,
    tls,
};
use arkgate_state::{Reader, remote};
use pingora::{
    apps::http_app::ServeHttp,
    listeners::tls::TlsSettings,
    protocols::http::ServerSession,
    server::{Server, configuration::ServerConf},
    services::listening::Service,
};
use std::{fs, os::unix::fs::MetadataExt, path::PathBuf, sync::Arc, time::Duration};

/// A policy of the largest size, with every character escaped in JSON.
const MAX_BODY: usize = 2 * crate::policies::MAX_TEXT + 4096;
const READ_TIME: Duration = Duration::from_secs(15);

/// The files of the web UI are part of the binary.
const PAGES: [(&str, &str, &str); 11] = [
    (
        "/",
        "text/html; charset=utf-8",
        include_str!("../ui/index.html"),
    ),
    (
        "/app.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/app.js"),
    ),
    (
        "/api.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/api.js"),
    ),
    (
        "/views.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/views.js"),
    ),
    (
        "/traffic.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/traffic.js"),
    ),
    (
        "/charts.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/charts.js"),
    ),
    (
        "/parts.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/parts.js"),
    ),
    (
        "/style.css",
        "text/css; charset=utf-8",
        include_str!("../ui/style.css"),
    ),
    (
        "/query.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/query.js"),
    ),
    (
        "/builder.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/builder.js"),
    ),
    ("/mark.svg", "image/svg+xml", include_str!("../ui/mark.svg")),
];

const HEADERS: [(&str, &str); 7] = [
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("cache-control", "no-store"),
];

/// Whether answers carry `Strict-Transport-Security`. Set once at start
/// from the `tls` setting.
static HSTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct App {
    api: Arc<Api>,
    snapshots: Option<Arc<Snapshots>>,
}

/// What proxies on other hosts may read.
struct Snapshots {
    reader: Reader,
    api: Arc<Api>,
    token: PathBuf,
}

impl Snapshots {
    fn answer(&self, authorization: &str, known: &str) -> http::Response<Vec<u8>> {
        let plain = |status, text: &str| respond(status, "text/plain", None, text.into());
        let expected = match remote::token(&self.token) {
            Ok(token) => format!("Bearer {token}"),
            Err(error) => {
                eprintln!("admin: {error}");
                return plain(500, "The snapshot token is not usable.\n");
            }
        };
        let given = authorization.as_bytes();
        if given.len() != expected.len() || !openssl::memcmp::eq(given, expected.as_bytes()) {
            return plain(401, "The snapshot token is not valid.\n");
        }
        match self.read(known) {
            Ok((tag, bytes)) => {
                let status = if bytes.is_some() { 200 } else { 304 };
                let body = bytes.unwrap_or_default();
                let mut response = respond(status, "application/json", None, body);
                response.headers_mut().insert("etag", tag);
                response
            }
            Err(error) => {
                eprintln!("admin: cannot serve the snapshot: {error}");
                plain(500, "The snapshot cannot be read.\n")
            }
        }
    }

    /// The tag of the active snapshot, and its bytes unless the tag is known.
    /// A proxy without a cache has nothing to compare a snapshot with, so one
    /// that is older than the last published version is not handed out.
    fn read(&self, known: &str) -> Result<(http::HeaderValue, Option<Vec<u8>>)> {
        let meta = fs::metadata(self.reader.path())?;
        let changed = (meta.mtime(), meta.mtime_nsec());
        let tag = format!(
            "\"{:x}-{:x}-{:x}-{:x}\"",
            meta.ino(),
            changed.0,
            changed.1,
            meta.len()
        );
        if tag == known {
            return Ok((tag.parse()?, None));
        }
        // A publication after the question above only means that the proxy
        // asks once more than needed.
        let active = self.api.active_sequence();
        let bytes = arkgate_state::load(self.reader.path())?;
        let found = self.reader.verify(&bytes)?.sequence;
        if found < active {
            return Err(format!("the store holds version {found}, but {active} is active").into());
        }
        Ok((tag.parse()?, Some(bytes)))
    }
}

fn respond(
    status: u16,
    kind: &str,
    cookie: Option<String>,
    body: Vec<u8>,
) -> http::Response<Vec<u8>> {
    let mut response = http::Response::builder()
        .status(status)
        .header("content-type", kind)
        .header("content-length", body.len());
    for (name, value) in HEADERS {
        response = response.header(name, value);
    }
    if HSTS.load(std::sync::atomic::Ordering::Relaxed) {
        response = response.header("strict-transport-security", "max-age=31536000");
    }
    if let Some(cookie) = cookie {
        response = response.header("set-cookie", cookie);
    }
    response.body(body).expect("valid response headers")
}

fn send(reply: Reply) -> http::Response<Vec<u8>> {
    let body = if reply.status == 202 && reply.body.is_null() {
        Vec::new()
    } else {
        reply.body.to_string().into_bytes()
    };
    respond(reply.status, "application/json", reply.cookie, body)
}

async fn read_body(session: &mut ServerSession) -> std::result::Result<Vec<u8>, Reply> {
    let mut body = Vec::new();
    let read = async {
        while let Ok(Some(chunk)) = session.read_request_body().await {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(Reply::error(413, "The request is too large."));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(())
    };
    match tokio::time::timeout(READ_TIME, read).await {
        Ok(result) => result.map(|()| body),
        Err(_) => Err(Reply::error(408, "The request took too long to arrive.")),
    }
}

#[async_trait::async_trait]
impl ServeHttp for App {
    async fn response(&self, session: &mut ServerSession) -> http::Response<Vec<u8>> {
        let head = session.req_header();
        let path = head.uri.path().to_owned();
        if let (remote::PATH, "GET", Some(snapshots)) =
            (path.as_str(), head.method.as_str(), &self.snapshots)
        {
            let text = |name: &str| {
                let value = head.headers.get(name).and_then(|v| v.to_str().ok());
                value.unwrap_or("").to_owned()
            };
            let (given, known) = (text("authorization"), text("if-none-match"));
            let snapshots = snapshots.clone();
            let work = tokio::task::spawn_blocking(move || snapshots.answer(&given, &known));
            return work
                .await
                .unwrap_or_else(|_| respond(500, "text/plain", None, Vec::new()));
        }
        if self.api.oidc.is_some() && head.method == "GET" {
            if path == "/" {
                let (_, kind, text) = PAGES[0];
                return respond(
                    200,
                    kind,
                    None,
                    text.replace("<body>", "<body data-oidc>").into_bytes(),
                );
            }
            if matches!(path.as_str(), "/oidc/start" | "/oidc/callback") {
                let api = self.api.clone();
                let query = head.uri.query().unwrap_or_default().to_owned();
                let cookies = head
                    .headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                let peer = session
                    .client_addr()
                    .and_then(|a| a.as_inet())
                    .map(|a| a.ip().to_canonical());
                let work = tokio::task::spawn_blocking(move || -> Result<_> {
                    let (location, cookie) = if path == "/oidc/start" {
                        api.oidc
                            .as_ref()
                            .ok_or("disabled")?
                            .begin(peer.ok_or("missing peer")?)?
                    } else {
                        (
                            "/".into(),
                            api.oidc_return(&query, &cookies, peer.ok_or("missing peer")?)?,
                        )
                    };
                    let mut response = respond(303, "text/plain", Some(cookie), Vec::new());
                    response.headers_mut().insert("location", location.parse()?);
                    Ok(response)
                });
                return work.await.ok().and_then(Result::ok).unwrap_or_else(|| {
                    respond(
                        401,
                        "text/plain",
                        None,
                        b"Sign-in failed. Return to the admin page and try again.".to_vec(),
                    )
                });
            }
        }
        let mcp = path == "/mcp";
        if mcp {
            let headers = &head.headers;
            if headers.get_all("origin").iter().count() > 1
                || headers.get("origin").is_some_and(|o| {
                    headers
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .is_none_or(|h| o.as_bytes() != format!("https://{h}").as_bytes())
                })
            {
                return send(Reply::error(403, "Invalid origin."));
            }
            if head.method != http::Method::POST {
                let mut response = send(Reply::error(405, "Use POST."));
                response
                    .headers_mut()
                    .insert("allow", http::HeaderValue::from_static("POST"));
                return response;
            }
            if headers
                .get("mcp-protocol-version")
                .is_some_and(|v| v != crate::api::mcp::VERSION)
            {
                return send(Reply::error(400, "Unsupported protocol version."));
            }
            let accepts = |mime: &str| {
                headers
                    .get_all("accept")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .flat_map(|v| v.split(','))
                    .any(|v| {
                        v.split(';')
                            .next()
                            .is_some_and(|s| s.trim().eq_ignore_ascii_case(mime))
                    })
            };
            if !accepts("application/json") || !accepts("text/event-stream") {
                return send(Reply::error(
                    406,
                    "Accept application/json and text/event-stream.",
                ));
            }
            if !headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(';').next() == Some("application/json"))
            {
                return send(Reply::error(415, "Send application/json."));
            }
        } else if !path.starts_with("/api/") {
            let page = PAGES.iter().find(|(name, _, _)| *name == path);
            return match (head.method.as_str(), page) {
                ("GET", Some((_, kind, text))) => respond(200, kind, None, text.as_bytes().into()),
                _ => respond(404, "text/plain", None, b"Not found.\n".into()),
            };
        }
        let text = |name: &str| {
            let value = head.headers.get(name).and_then(|v| v.to_str().ok());
            value.unwrap_or("").to_owned()
        };
        let mut request = Request {
            method: head.method.as_str().into(),
            path,
            peer: None,
            host: text("host"),
            origin: head.headers.contains_key("origin").then(|| text("origin")),
            content_type: text("content-type"),
            authorization: head.headers.contains_key("authorization").then(|| {
                if head.headers.get_all("authorization").iter().count() == 1 {
                    text("authorization")
                } else {
                    String::new()
                }
            }),
            cookie: text("cookie"),
            csrf: text("x-arkgate-token"),
            background: head.headers.contains_key("x-arkgate-background"),
            body: Vec::new(),
        };
        let peer = session.client_addr().and_then(|a| a.as_inet());
        request.peer = peer.map(|a| a.ip().to_canonical());
        request.body = match read_body(session).await {
            Ok(body) => body,
            Err(reply) => {
                session.set_keepalive(None);
                return send(reply);
            }
        };
        let api = self.api.clone();
        // Passwords and policies take time on the CPU and files on the disk.
        let work = tokio::task::spawn_blocking(move || {
            if mcp {
                api.mcp(request)
            } else {
                api.handle(&request)
            }
        });
        send(work.await.unwrap_or_else(|_| {
            Reply::error(
                500,
                "The request failed. The log of the admin role says why.",
            )
        }))
    }
}

pub fn serve(config: Config) -> Result<()> {
    HSTS.store(
        config.tls.as_ref().is_some_and(|tls| tls.hsts),
        std::sync::atomic::Ordering::Relaxed,
    );
    // The server would retry a busy address without a word.
    drop(
        std::net::TcpListener::bind(config.bind)
            .map_err(|error| format!("cannot listen on {}: {error}", config.bind))?,
    );
    // Two processes with the same state would overwrite each other's versions.
    // The lock ends with the process, also after a crash.
    std::fs::create_dir_all(&config.state)?;
    let lock = std::fs::File::create(config.state.join("lock"))?;
    lock.try_lock()
        .map_err(|_| "another admin process uses this state directory")?;
    let certificate = tls::certificate(&config)?;
    let fleet = Fleet::new(&config.proxies);
    let api = Arc::new(Api::open(&config, fleet.clone())?);
    let snapshots = match &config.snapshot_token {
        Some(token) => {
            remote::token(token)?;
            Some(Arc::new(Snapshots {
                reader: Reader::open(&config.store, &config.state.join("signing.pub"))?,
                api: api.clone(),
                token: token.clone(),
            }))
        }
        None => None,
    };
    let settings = TlsSettings::intermediate(
        certificate.cert.to_str().ok_or("invalid TLS path")?,
        certificate.key.to_str().ok_or("invalid TLS path")?,
    )?;
    settings.check_private_key()?;
    fleet.watch(
        config.proxies.clone(),
        api.history.clone(),
        api.clickhouse_queue(),
    )?;
    api.hooks
        .clone()
        .watch(fleet.clone(), api.history.clone())?;
    let kind = if certificate.self_signed {
        "self-signed"
    } else {
        "supplied"
    };
    eprintln!("admin: https://{}/", config.bind);
    eprintln!(
        "admin: {kind} certificate, SHA-256 {}",
        certificate.fingerprint
    );
    if !api.has_accounts()? {
        eprintln!("admin: no accounts yet, create them with `arkgate account set`");
    }
    let conf = ServerConf {
        threads: 2,
        // No request here runs for long, so a stop need not wait for one.
        grace_period_seconds: Some(0),
        graceful_shutdown_timeout_seconds: Some(5),
        ..Default::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();
    let app = App { api, snapshots };
    let mut service = Service::new("admin".into(), app);
    service.add_tls_with_settings(&config.bind.to_string(), None, settings);
    server.add_service(service);
    server.run_forever()
}

#[test]
fn only_notifications_have_an_empty_accepted_response() {
    let accepted = |body| {
        send(Reply {
            status: 202,
            body,
            cookie: None,
        })
    };
    assert!(accepted(serde_json::Value::Null).body().is_empty());
    assert_eq!(accepted(serde_json::json!({})).body(), b"{}");
}
