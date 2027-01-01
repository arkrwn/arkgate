//! HTTP/2 wire tests use synthetic certificates and ephemeral loopback sockets.
mod h2wire;
mod ports;

use h2wire::{Client, Event, RawClient, read};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(10);
const POLICY: &str = r#"schema-version 1
rule "deny" {
    when { path exact="/deny" }
    action "block" status=403 reason="DENY"
}
route "tiny" {
    match path-prefix="/tiny"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 4
        json { remove "/secret" }
    }
}
route "transform" {
    match path-prefix="/transform"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 1024
        json { remove "/secret" }
    }
}
route "cache" {
    match path-prefix="/cache"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 1024
        max-inspect-time "2s"
        on-oversize "block" status=413
        on-unparseable "pass"
    }
    cache-response {
        ttl 60
        content-type "application/json"
        vary "content-type"
    }
}
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

fn bind() -> TcpListener {
    ports::bind()
}

#[track_caller]
fn eventually(ok: impl FnMut() -> bool) {
    eventually_with(LIMIT, ok)
}

#[track_caller]
fn eventually_with(limit: Duration, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < limit,
            "local service did not reach expected state"
        );
        thread::sleep(Duration::from_millis(30));
    }
}

fn tls_to(addr: SocketAddr) -> openssl::ssl::SslStream<TcpStream> {
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_alpn_protos(b"\x02h2").unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    tls.build().connect("localhost", stream).unwrap()
}

struct Mock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    done: Arc<AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}

impl Mock {
    fn start() -> Self {
        let listener = bind();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let thread_seen = seen.clone();
        let thread_done = done.clone();
        let task = thread::spawn(move || {
            for connection in listener.incoming() {
                if thread_done.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut socket) = connection else {
                    break;
                };
                let seen = thread_seen.clone();
                thread::spawn(move || {
                    socket.set_read_timeout(Some(LIMIT)).unwrap();
                    let mut reader = BufReader::new(socket.try_clone().unwrap());
                    let mut raw = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let end = line == "\r\n";
                        raw.push_str(&line);
                        if end {
                            break;
                        }
                    }
                    let length = raw
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    // A body without a length comes in chunks.
                    let chunked = raw.lines().any(|line| {
                        let line = line.to_ascii_lowercase();
                        line.starts_with("transfer-encoding:") && line.contains("chunked")
                    });
                    if chunked {
                        loop {
                            let mut line = String::new();
                            reader.read_line(&mut line).unwrap();
                            let size = line.trim().split(';').next().unwrap();
                            let size = usize::from_str_radix(size, 16).unwrap();
                            let mut chunk = vec![0; size + 2];
                            reader.read_exact(&mut chunk).unwrap();
                            body.extend_from_slice(&chunk[..size]);
                            if size == 0 {
                                break;
                            }
                        }
                    }
                    raw.push_str(std::str::from_utf8(&body).unwrap());
                    seen.lock().unwrap().push(raw.clone());
                    if raw.starts_with("GET /slow") {
                        thread::sleep(Duration::from_millis(300));
                    }
                    if raw.starts_with("GET /agg/slow") {
                        thread::sleep(Duration::from_millis(200));
                    }
                    let transformed = raw.starts_with("GET /tiny")
                        || raw.starts_with("POST /tiny")
                        || ((raw.starts_with("GET /transform")
                            || raw.starts_with("POST /transform"))
                            && !raw.contains("/text"));
                    let aggregate = raw.starts_with("GET /agg/");
                    let broken = raw.starts_with("GET /agg/broken");
                    let body = if broken {
                        r#"{"error":"db password is secret"}"#
                    } else if raw.starts_with("GET /agg/slow") {
                        r#"{"who":"slow"}"#
                    } else if raw.starts_with("GET /agg/fast") {
                        r#"{"who":"fast"}"#
                    } else if transformed {
                        r#"{"a":1,"secret":2}"#
                    } else {
                        "ok"
                    };
                    // As a strict server: a request line of HTTP/1.1 and
                    // exactly one Host field, or no answer worth having.
                    let first = raw.lines().next().unwrap_or("");
                    let hosts = raw
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
                        .count();
                    if !first.ends_with(" HTTP/1.1") || hosts != 1 {
                        let _ = write!(
                            socket,
                            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        return;
                    }
                    // Only an answer with a media type can be stored.
                    let kind = if raw.starts_with("GET /cache") || aggregate {
                        "Content-Type: application/json\r\n"
                    } else {
                        ""
                    };
                    let status = if broken {
                        "500 Internal Server Error"
                    } else {
                        "200 OK"
                    };
                    // An upstream that sends clients elsewhere, in two
                    // spellings and with an interim answer before it.
                    let elsewhere = first.contains("altsvc");
                    let alt = if elsewhere {
                        "Alt-Svc: h3=\"elsewhere.example:443\"; ma=86400\r\nalt-svc: h2=\":9\"\r\n"
                    } else {
                        ""
                    };
                    if elsewhere && first.contains("interim") {
                        let _ = write!(
                            socket,
                            "HTTP/1.1 103 Early Hints\r\nAlt-Svc: h3=\":9\"\r\nLink: </x>\r\n\r\n"
                        );
                    }
                    write!(
                        socket,
                        "HTTP/1.1 {status}\r\n{kind}{alt}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                });
            }
        });
        Self {
            addr,
            seen,
            done,
            task: Some(task),
        }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        let _ = self.task.take().unwrap().join();
    }
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fixture {
    _process: Process,
    mock: Mock,
    dir: tempfile::TempDir,
    addr: SocketAddr,
    metrics: SocketAddr,
}

impl Fixture {
    fn seen(&self) -> Vec<String> {
        self.mock.seen()
    }

    fn audit(&self) -> Vec<serde_json::Value> {
        fs::read_to_string(self.dir.path().join("audit.log"))
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn metric(&self, name: &str) -> u64 {
        let mut stream = TcpStream::connect(self.metrics).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            stream,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        let prefix = format!("{name}{{listener=\"{}\"}}", self.addr);
        text.lines()
            .find(|line| line.starts_with(&prefix))
            .map_or(0, |line| line.rsplit(' ').next().unwrap().parse().unwrap())
    }

    fn head_timeouts(&self) -> u64 {
        self.metric("arkgate_head_timeout_total")
    }

    fn downstream_connections(&self) -> u64 {
        self.metric("arkgate_downstream_connections")
    }

    fn refused(&self) -> u64 {
        self.metric("arkgate_downstream_refused_total")
    }
}

fn start(settings: &str) -> Fixture {
    start_mode(settings, "waf")
}

fn start_mode(settings: &str, mode: &str) -> Fixture {
    start_policy(settings, mode, "", POLICY)
}

/// As `start_mode`, with `process` lines added to the process file and
/// another policy.
fn start_policy(settings: &str, mode: &str, process: &str, policy: &str) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let mock = Mock::start();
    let sockets = [bind(), bind()];
    let [addr, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    drop(sockets);
    fs::write(base.join("policy.kdl"), policy).unwrap();
    let cert = base.join("cert.pem");
    let key = base.join("key.pem");
    let made = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let fixed = if mode == "waf" { " fixed=\"app\"" } else { "" };
    fs::write(
        base.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n{process}\
             listener bind=\"{addr}\" mode=\"{mode}\"{fixed} cert=\"cert.pem\" key=\"key.pem\" {settings}\n\
             upstream name=\"app\" address=\"{}\"\n",
            mock.addr
        ),
    )
    .unwrap();
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "arkgate.kdl"])
            .current_dir(base)
            .stdout(File::create(base.join("audit.log")).unwrap())
            .stderr(File::create(base.join("error.log")).unwrap())
            .spawn()
            .unwrap(),
    );
    // The metrics listener can answer before the proxy listener serves, and
    // a first connection right after the start was seen to end inside the
    // TLS handshake. A whole handshake says that the listener is ready.
    let started = Instant::now();
    loop {
        let alive = process.0.try_wait().unwrap().is_none();
        let metrics_ok = TcpStream::connect(metrics).is_ok();
        let tls_ok = TcpStream::connect(addr).ok().is_some_and(|stream| {
            stream.set_read_timeout(Some(LIMIT)).unwrap();
            let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
            tls.set_verify(SslVerifyMode::NONE);
            tls.build().connect("localhost", stream).is_ok()
        });
        if !alive {
            panic!("{}", fs::read_to_string(base.join("error.log")).unwrap());
        }
        if metrics_ok && tls_ok {
            break;
        }
        if started.elapsed() >= Duration::from_secs(30) {
            let error = fs::read_to_string(base.join("error.log")).unwrap_or_default();
            let load = fs::read_to_string("/proc/loadavg").unwrap_or_default();
            let count = Command::new("pgrep")
                .args(["-c", "arkgate"])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
                .unwrap_or_default();
            panic!(
                "fixture not ready after 30 s: metrics_ok={metrics_ok} tls_ok={tls_ok} arkgate_processes={count} load={load} stderr={error}"
            );
        }
        thread::sleep(Duration::from_millis(30));
    }
    Fixture {
        _process: process,
        mock,
        dir,
        addr,
        metrics,
    }
}

fn alpn(fixture: &Fixture, protocols: &[u8]) -> Option<Vec<u8>> {
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_alpn_protos(protocols).unwrap();
    let stream = TcpStream::connect(fixture.addr).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let stream = tls.build().connect("localhost", stream).unwrap();
    stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec)
}

fn http1_status(fixture: &Fixture, path: &str) -> u16 {
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_alpn_protos(b"\x08http/1.1").unwrap();
    let stream = TcpStream::connect(fixture.addr).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let mut stream = tls.build().connect("localhost", stream).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// A probe that returns false while the listener refuses or cannot answer.
fn http1_serves(fixture: &Fixture, path: &str) -> bool {
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_alpn_protos(b"\x08http/1.1").unwrap();
    let Ok(stream) = TcpStream::connect(fixture.addr) else {
        return false;
    };
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let Ok(mut stream) = tls.build().connect("localhost", stream) else {
        return false;
    };
    if write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .is_err()
    {
        return false;
    }
    let mut response = String::new();
    if stream.read_to_string(&mut response).is_err() {
        return false;
    }
    response.split_whitespace().nth(1) == Some("200")
}

/// One request over HTTP/1.1 and the whole answer, its head included.
fn http1_answer(fixture: &Fixture, path: &str) -> String {
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_alpn_protos(b"\x08http/1.1").unwrap();
    let stream = TcpStream::connect(fixture.addr).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let mut stream = tls.build().connect("localhost", stream).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

/// What the response cache did with each request for `path`, in their order.
fn cached(fixture: &Fixture, path: &str) -> Vec<String> {
    let events = fixture.audit();
    let mine = events.iter().filter(|event| event["path"] == path);
    mine.filter_map(|event| event["cache"].as_str().map(str::to_owned))
        .collect()
}

/// Waits until the cache has done `expected` with the requests for `path`.
/// The record of a request is written after its answer.
fn cached_is(fixture: &Fixture, path: &str, expected: &[&str]) {
    let started = Instant::now();
    while cached(fixture, path) != expected && started.elapsed() < LIMIT {
        thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(cached(fixture, path), expected, "{:#?}", fixture.audit());
}

/// The media type that the cache route of the fixture stores for.
const AS_JSON: &[(&str, &str)] = &[("content-type", "application/json")];

/// The values of every `Alt-Svc` line of an answer over HTTP/1.1, of its
/// interim answers too.
fn alt_svc_of(response: &str) -> Vec<String> {
    let head = response
        .rsplit_once("\r\n\r\n")
        .map_or(response, |(head, _)| head);
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("alt-svc"))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}

/// The places where an answer of an upstream passes: as it comes, with an
/// interim answer before it, through a transform, and into and out of the
/// response cache.
const ALT_SVC_PATHS: [&str; 5] = [
    "/altsvc",
    "/altsvc/interim",
    "/transform/altsvc",
    "/cache/altsvc",
    "/cache/altsvc",
];

#[tokio::test(flavor = "multi_thread")]
async fn the_alt_svc_of_an_upstream_reaches_no_client() {
    // A listener that is also a gateway: there the routes transform and store.
    let fixture = start_mode("http2=#true", "waf+gateway");
    for path in ALT_SVC_PATHS {
        let response = http1_answer(&fixture, path);
        assert!(response.contains(" 200 "), "{path}: {response}");
        assert_eq!(alt_svc_of(&response), Vec::<String>::new(), "{path}");
        assert!(
            !response.to_ascii_lowercase().contains("elsewhere"),
            "{path}"
        );
    }
    // The upstream did send it, and the second answer of the cache route
    // came from the cache.
    let seen = fixture.seen();
    let asked = |path: &str| {
        let line = format!("GET {path} HTTP/1.1");
        seen.iter().filter(|raw| raw.starts_with(&line)).count()
    };
    assert_eq!(asked("/altsvc"), 1, "{seen:#?}");
    assert_eq!(asked("/transform/altsvc"), 1);
    assert_eq!(asked("/cache/altsvc"), 1, "{seen:#?}");
    cached_is(&fixture, "/cache/altsvc", &["stored", "hit"]);
    // The same over HTTP/2.
    let mut client = Client::connect(fixture.addr).await;
    for path in ["/altsvc/h2", "/transform/altsvc/h2", "/cache/altsvc"] {
        let answer = client.get_with_body(path, AS_JSON, b"").await;
        assert_eq!(answer.status, 200, "{path}");
        assert!(answer.headers.get("alt-svc").is_none(), "{path}");
    }
    // The authority of this client names the port, so its answer is another
    // entry of the cache. The second one is a hit.
    let hit = client.get_with_body("/cache/altsvc", AS_JSON, b"").await;
    assert!(hit.headers.contains_key("age") && !hit.headers.contains_key("alt-svc"));
    cached_is(
        &fixture,
        "/cache/altsvc",
        &["stored", "hit", "stored", "hit"],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listener_sends_its_own_alt_svc_and_never_the_one_of_an_upstream() {
    let own = "h3=\":8443\"; ma=60";
    let settings = "http2=#true alt-svc=\"h3=\\\":8443\\\"; ma=60\"";
    let fixture = start_mode(settings, "waf+gateway");
    for path in ALT_SVC_PATHS {
        let response = http1_answer(&fixture, path);
        assert!(response.contains(" 200 "), "{path}: {response}");
        // Once, on the final answer, and no interim answer carries one.
        assert_eq!(alt_svc_of(&response), [own], "{path}");
        let last = response.rfind("HTTP/1.1 ").unwrap();
        assert_eq!(alt_svc_of(&response[last..]), [own], "{path}");
        assert!(
            !response.to_ascii_lowercase().contains("elsewhere"),
            "{path}"
        );
    }
    let mut client = Client::connect(fixture.addr).await;
    for path in [
        "/altsvc/h2",
        "/transform/altsvc/h2",
        "/cache/altsvc",
        "/plain",
    ] {
        let answer = client.get_with_body(path, AS_JSON, b"").await;
        assert_eq!(answer.status, 200, "{path}");
        let all: Vec<_> = answer.headers.get_all("alt-svc").iter().collect();
        assert_eq!(all, [own], "{path}");
    }
    // The cache keeps the answer without the header, and the listener adds
    // its own to an answer from the cache as well.
    let hit = client.get_with_body("/cache/altsvc", AS_JSON, b"").await;
    assert!(hit.headers.contains_key("age"));
    let all: Vec<_> = hit.headers.get_all("alt-svc").iter().collect();
    assert_eq!(all, [own]);
    cached_is(
        &fixture,
        "/cache/altsvc",
        &["stored", "hit", "stored", "hit"],
    );
    // An answer that the proxy writes itself has none.
    let blocked = http1_answer(&fixture, "/deny");
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    assert_eq!(alt_svc_of(&blocked), Vec::<String>::new());
    let blocked = client.get_with_body("/deny", &[], b"").await;
    assert_eq!(blocked.status, 403);
    assert!(blocked.headers.get("alt-svc").is_none());
}

/// A file that the parser refuses: the process says that it does not load
/// and nothing of what the file holds.
#[test]
fn a_process_file_that_cannot_be_read_says_nothing_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    fs::write(base.join("policy.kdl"), POLICY).unwrap();
    for text in [
        "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"127.0.0.1:9\"\nthreads \"synthetic-secret-value\"\n",
        "policy \"policy.kdl\"\nsynthetic-secret-value {\n",
        "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"127.0.0.1:9\"\nlistener bind=\"synthetic-secret-value\" mode=\"waf\" fixed=\"app\"\n",
    ] {
        fs::write(base.join("arkgate.kdl"), text).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "arkgate.kdl"])
            .current_dir(base)
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{text}: {stderr}");
        assert_eq!(
            stderr.trim(),
            "error: cannot load process configuration",
            "{text}"
        );
        assert!(String::from_utf8(out.stdout).unwrap().is_empty());
    }
}

#[test]
fn a_listener_without_tls_or_with_another_host_in_its_alt_svc_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    fs::write(base.join("policy.kdl"), POLICY).unwrap();
    for (listener, error) in [
        (
            "alt-svc=\"h3=\\\":443\\\"\"",
            "alt-svc requires a listener with a certificate and key",
        ),
        (
            "cert=\"cert.pem\" key=\"key.pem\" alt-svc=\"h3=\\\"elsewhere.example:443\\\"\"",
            "alt-svc is \"clear\" or up to 4 services",
        ),
    ] {
        fs::write(
            base.join("arkgate.kdl"),
            format!(
                "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"127.0.0.1:9\"\n\
                 listener bind=\"127.0.0.1:8\" mode=\"waf\" fixed=\"app\" {listener}\n\
                 upstream name=\"app\" address=\"127.0.0.1:7\"\n"
            ),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "arkgate.kdl"])
            .current_dir(base)
            .output()
            .unwrap();
        // The process says which rule of its checks refused the file. A
        // message of the parser is not shown: it could hold a part of the
        // file.
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{listener}: {stderr}");
        let said = format!("error: cannot load process configuration: {error}");
        assert!(stderr.starts_with(&said), "{listener}: {stderr}");
        assert_eq!(stderr.trim().lines().count(), 1, "{stderr}");
        // The reason is the one of the check of the file.
        let text = fs::read_to_string(base.join("arkgate.kdl")).unwrap();
        let why = arkgate_proxy::config::Config::parse(arkgate_config::Format::Kdl, &text)
            .unwrap_err()
            .to_string();
        assert!(why.contains(error), "{listener}: {why}");
    }
}

fn get<'a>(authority: &'a str, path: &'a str) -> [(&'a str, &'a str); 4] {
    [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", path),
    ]
}

async fn assert_rejected(addr: SocketAddr, fields: &[(&str, &str)]) {
    let mut client = RawClient::connect(addr).await;
    client.request(fields).await;
    let event = client.read_event().await;
    assert!(
        matches!(
            event,
            Event::Status(400) | Event::Reset(1) | Event::GoAway(1)
        ),
        "{event:?} for {fields:?}"
    );
}

#[test]
fn alpn_is_opt_in_and_keeps_http1_fallback() {
    let plain = start("");
    assert_ne!(
        alpn(&plain, b"\x02h2\x08http/1.1").as_deref(),
        Some(b"h2".as_slice())
    );
    drop(plain);

    let h2 = start("http2=#true");
    assert_eq!(
        alpn(&h2, b"\x02h2\x08http/1.1").as_deref(),
        Some(b"h2".as_slice())
    );
    assert_eq!(
        alpn(&h2, b"\x08http/1.1").as_deref(),
        Some(b"http/1.1".as_slice())
    );
    assert_eq!(http1_status(&h2, "/deny"), 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_requests_on_one_connection_have_independent_decisions_and_audit() {
    let fixture = start("http2=#true");
    let mut client = Client::connect(fixture.addr).await;
    assert_eq!(client.status("/safe", &[]).await, 200);
    assert_eq!(client.status("/deny", &[]).await, 403);
    assert_eq!(client.status("/safe-again", &[]).await, 200);

    let seen = fixture.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.iter().all(|request| !request.starts_with("GET /deny")));
    eventually(|| fixture.audit().len() >= 3);
    let events = fixture.audit();
    assert_eq!(events.len(), 3, "{events:?}");
    let ids: std::collections::HashSet<u64> = events
        .iter()
        .map(|event| event["request_id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids.len(), 3);
    let host = format!("localhost:{}", fixture.addr.port());
    for event in &events {
        assert_eq!(event["protocol"], "HTTP/2.0");
        assert_eq!(event["host"], host);
    }
    let deny = events
        .iter()
        .find(|event| event["path"] == "/deny")
        .unwrap();
    assert_eq!(deny["decision"], "block");
    assert_eq!(deny["status"], 403);
    assert_eq!(deny["reasons"], serde_json::json!(["DENY"]));
    for path in ["/safe", "/safe-again"] {
        let event = events.iter().find(|event| event["path"] == path).unwrap();
        assert_eq!(event["decision"], "allow");
        assert_eq!(event["status"], 200);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_only_uses_the_same_value_for_routing_and_audit() {
    let fixture = start("http2=#true");
    let authority = format!("localhost:{}", fixture.addr.port());
    let mut client = RawClient::connect(fixture.addr).await;
    client
        .request(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/safe"),
            ("host", &authority),
        ])
        .await;
    assert_eq!(client.read_event().await, Event::Status(200));
    eventually(|| !fixture.seen().is_empty() && !fixture.audit().is_empty());
    let seen = fixture.seen();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0]
            .to_ascii_lowercase()
            .contains(&format!("host: {authority}"))
    );
    let events = fixture.audit();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["host"], authority);
    assert_eq!(events[0]["path"], "/safe");
    assert_eq!(events[0]["decision"], "allow");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_pseudo_headers_and_authorities_are_rejected_on_wire() {
    let fixture = start("http2=#true");
    let authority = format!("localhost:{}", fixture.addr.port());
    let valid = get(&authority, "/safe");

    let mut client = RawClient::connect(fixture.addr).await;
    client.request(&valid).await;
    assert_eq!(client.read_event().await, Event::Status(200));
    drop(client);

    assert_rejected(
        fixture.addr,
        &[
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/safe"),
        ],
    )
    .await;
    // The listener speaks TLS, so no other scheme is true.
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", &authority),
            (":path", "/safe"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/safe"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":authority", &authority),
            (":path", "/safe"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/safe"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/safe"),
            (":path", "/safe"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            ("x-first", "1"),
            (":path", "/safe"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/safe"),
            (":unknown", "x"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[(":method", "GET"), (":scheme", "https"), (":path", "/safe")],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/safe"),
            ("host", "other.example"),
        ],
    )
    .await;
    assert_rejected(
        fixture.addr,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/safe"),
            ("host", &authority),
            ("host", &authority),
        ],
    )
    .await;
    assert_eq!(
        fixture.seen().len(),
        1,
        "an invalid request reached upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_specific_fields_are_rejected_on_wire() {
    let fixture = start("http2=#true");
    let authority = format!("localhost:{}", fixture.addr.port());
    for name in [
        "connection",
        "http2-settings",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        let mut fields = get(&authority, "/safe").to_vec();
        fields.push((name, "value"));
        assert_rejected(fixture.addr, &fields).await;
    }
    assert!(fixture.seen().is_empty());

    let mut client = RawClient::connect(fixture.addr).await;
    let mut fields = get(&authority, "/safe").to_vec();
    fields.push(("te", "trailers"));
    client.request(&fields).await;
    assert_eq!(client.read_event().await, Event::Status(200));
    assert_eq!(fixture.seen().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_streams_are_bounded() {
    let fixture = start("http2=#true http2-max-streams=2");
    let authority = format!("localhost:{}", fixture.addr.port());
    let mut client = RawClient::connect(fixture.addr).await;
    for _ in 0..3 {
        client.request(&get(&authority, "/slow")).await;
    }
    let mut events = Vec::new();
    for _ in 0..3 {
        events.push(client.read_event().await);
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == Event::Status(200))
            .count(),
        2,
        "{events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == Event::Reset(7))
            .count(),
        1,
        "{events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_list_size_is_bounded() {
    let fixture = start("http2=#true http2-max-header-bytes=1024");
    let mut client = Client::connect(fixture.addr).await;
    let large = "x".repeat(2048);
    let response = client.request("/safe", &[("x-large", &large)]).unwrap();
    let response = timeout(LIMIT, response).await.unwrap().unwrap();
    assert_eq!(response.status(), 431);
    assert!(fixture.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rapid_reset_is_bounded_per_connection() {
    let fixture = start("http2=#true http2-max-resets=2");
    let authority = format!("localhost:{}", fixture.addr.port());
    let mut client = RawClient::connect(fixture.addr).await;
    for _ in 0..12 {
        let stream = client.request(&get(&authority, "/safe")).await;
        client.reset(stream, 8).await;
    }
    let reason = loop {
        match client.read_event().await {
            Event::GoAway(reason) => break reason,
            Event::Closed => panic!("connection closed without GOAWAY"),
            _ => {}
        }
    };
    assert_eq!(reason, 11, "expected ENHANCE_YOUR_CALM");

    let mut healthy = RawClient::connect(fixture.addr).await;
    healthy.request(&get(&authority, "/safe")).await;
    assert_eq!(healthy.read_event().await, Event::Status(200));
}

#[test]
fn a_client_without_a_preface_is_cut_and_frees_its_place() {
    let fixture = start("http2=#true head-timeout=1 max-connections=1");
    for sent in [&b""[..], &b"PRI * HTTP/2.0\r\n"[..]] {
        // The readiness handshake and the connection of the previous round
        // must have freed the only place, or the listener refuses this one
        // at once and the test would measure that instead of the deadline.
        eventually(|| http1_serves(&fixture, "/safe"));
        let before = fixture.head_timeouts();
        let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        tls.set_alpn_protos(b"\x02h2").unwrap();
        let stream = TcpStream::connect(fixture.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut stream = tls.build().connect("localhost", stream).unwrap();
        eventually(|| fixture.downstream_connections() == 1);
        stream.write_all(sent).unwrap();
        let started = Instant::now();
        // The end of the connection ends this read. A connection that stays
        // open ends it only after the four seconds.
        let _ = stream.read_to_end(&mut Vec::new());
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(900), "{took:?}");
        assert!(took < Duration::from_secs(3), "{took:?}");
        eventually(|| http1_serves(&fixture, "/safe"));
        eventually(|| fixture.head_timeouts() == before + 1);
    }
    // The only place of the listener is free again.
    assert_eq!(http1_status(&fixture, "/safe"), 200);
}

#[test]
fn a_second_connection_over_the_limit_is_refused_at_once() {
    let fixture = start("http2=#true head-timeout=60 max-connections=1");
    let held = tls_to(fixture.addr);
    eventually(|| fixture.downstream_connections() == 1);
    let before = fixture.refused();
    let started = Instant::now();
    let mut second = tls_to(fixture.addr);
    let mut got = Vec::new();
    let _ = second.read_to_end(&mut got);
    let took = started.elapsed();
    let after = fixture.refused();
    // The refusal must be quick, but a busy machine can be slow. Ten
    // seconds is still far below the 60 s head-timeout of this fixture.
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(after, before + 1);
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_connection_closes() {
    let fixture = start("http2=#true http2-idle-timeout=1");
    let mut client = RawClient::connect(fixture.addr).await;
    let started = Instant::now();
    assert_eq!(client.read_event().await, Event::Closed);
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_deadline_preserves_a_sibling_that_was_already_accepted() {
    let fixture = start("http2=#true head-timeout=1");
    let authority = format!("localhost:{}", fixture.addr.port());
    let mut client = RawClient::connect(fixture.addr).await;
    client.request(&get(&authority, "/slow")).await;
    let started = Instant::now();
    client.begin_head(&get(&authority, "/safe"), 16).await;

    assert_eq!(client.read_event().await, Event::Status(200));
    assert_eq!(client.read_event().await, Event::GoAway(11));
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_deadline_restarts_for_each_stream() {
    let fixture = start("http2=#true head-timeout=1");
    let authority = format!("localhost:{}", fixture.addr.port());
    let mut client = RawClient::connect(fixture.addr).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    client.request(&get(&authority, "/safe")).await;
    assert_eq!(client.read_event().await, Event::Status(200));

    tokio::time::sleep(Duration::from_millis(700)).await;
    let started = Instant::now();
    client.begin_head(&get(&authority, "/safe"), 16).await;
    assert_eq!(client.read_event().await, Event::GoAway(11));
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_deadline_goes_away_and_the_next_connection_is_healthy() {
    let fixture = start("http2=#true head-timeout=1");
    let authority = format!("localhost:{}", fixture.addr.port());
    let before = fixture.head_timeouts();
    let mut client = RawClient::connect(fixture.addr).await;
    client.begin_head(&get(&authority, "/safe"), 0).await;
    assert_eq!(client.read_event().await, Event::GoAway(11));
    assert_eq!(client.read_event().await, Event::Closed);
    assert_eq!(fixture.head_timeouts(), before + 1);

    let mut healthy = RawClient::connect(fixture.addr).await;
    healthy.request(&get(&authority, "/safe")).await;
    assert_eq!(healthy.read_event().await, Event::Status(200));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_deadline_handles_a_fragmented_head() {
    let fixture = start("http2=#true head-timeout=1");
    let authority = format!("localhost:{}", fixture.addr.port());
    let mut client = RawClient::connect(fixture.addr).await;
    let started = Instant::now();
    client.begin_head(&get(&authority, "/safe"), 64).await;
    for byte in 0..64 {
        if !client.write_byte(byte).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(client.read_event().await, Event::GoAway(11));
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_head_allows_a_slow_response() {
    let fixture = start("http2=#true head-timeout=1");
    let mut client = Client::connect(fixture.addr).await;
    let started = Instant::now();
    assert_eq!(client.status("/slow", &[]).await, 200);
    assert!(started.elapsed() >= Duration::from_millis(250));
}

#[tokio::test]
async fn a_transformation_over_http2() {
    let fixture = start_mode("http2=#true", "waf+gateway");
    let mut client = Client::connect(fixture.addr).await;

    let clean = client.get_answer("/transform/json").await;
    assert_eq!(clean.status, 200);
    assert_eq!(clean.body.unwrap(), br#"{"a":1}"#);

    let tiny = client.get_answer("/tiny/json").await;
    assert_eq!(tiny.status, 502);
    assert_eq!(
        tiny.body.unwrap(),
        br#"{"error":"response transformation refused"}"#
    );

    let text = client.get_answer("/transform/text").await;
    assert_eq!(text.status, 502);
    assert_eq!(
        text.body.unwrap(),
        br#"{"error":"response transformation refused"}"#
    );

    let late = client
        .post_split("/transform/json", b"{}", Duration::from_millis(150))
        .await;
    assert_eq!(late.status, 200);
    assert_eq!(late.body.unwrap(), br#"{"a":1}"#);

    let refused = client
        .post_split("/tiny/json", b"{}", Duration::from_millis(150))
        .await;
    // No byte of the upstream body, whichever way the refusal ends: a 502
    // without a body when the proxy had not answered yet, or the status of
    // the upstream and a stream that ends in an error.
    match refused.body {
        Ok(body) => assert_eq!((refused.status, body.as_slice()), (502, &b""[..])),
        Err(_) => assert_eq!(refused.status, 200),
    }

    let one = client.start_get("/tiny/json").unwrap();
    let two = client.start_get("/transform/json").unwrap();
    let one = h2wire::read(one).await;
    let two = h2wire::read(two).await;
    assert_eq!(one.status, 502);
    assert_eq!(two.status, 200);
    assert_eq!(two.body.unwrap(), br#"{"a":1}"#);
}

/// Over HTTP/2 a body needs no header that says it is there. A GET with
/// one goes to the upstream, and its answer is not kept for the next GET.
///
/// The body policy wants a media type on a body, and the cache takes a
/// request with that header only when it is in `vary`. So all three
/// requests carry the same `content-type` and would share one entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_get_with_a_body_and_no_length_stays_out_of_the_cache() {
    let fixture = start_mode("http2=#true", "waf+gateway");
    let mut client = Client::connect(fixture.addr).await;
    const JSON: &[(&str, &str)] = &[("content-type", "application/json")];
    let last = |count: usize| {
        eventually(|| fixture.audit().len() >= count);
        let events = fixture.audit();
        assert_eq!(events.len(), count, "{events:?}");
        events[count - 1].clone()
    };

    // DATA frames and no content-length.
    let with_body = client
        .get_with_body("/cache/item", JSON, b"{\"a\":1}")
        .await;
    assert_eq!(with_body.status, 200);
    assert!(!with_body.headers.contains_key("age"));
    let seen = fixture.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].starts_with("GET /cache/item "), "{seen:?}");
    assert!(seen[0].ends_with("{\"a\":1}"), "{seen:?}");
    let event = last(1);
    assert_eq!(event["protocol"], "HTTP/2.0");
    assert_eq!(event["cache"], "bypass:body", "{event}");

    // The first answer was not stored, so this one is fetched.
    let plain = client.get_with_body("/cache/item", JSON, b"").await;
    assert_eq!(plain.status, 200);
    assert!(!plain.headers.contains_key("age"));
    assert_eq!(fixture.seen().len(), 2);
    assert_eq!(last(2)["cache"], "stored");

    // And this one comes from the cache.
    let again = client.get_with_body("/cache/item", JSON, b"").await;
    assert_eq!(again.status, 200);
    assert!(again.headers.contains_key("age"), "{:?}", again.headers);
    assert_eq!(again.body, b"ok");
    assert_eq!(fixture.seen().len(), 2);
    assert_eq!(last(3)["cache"], "hit");
}

/// The policy with an aggregate route, before the catch-all one.
fn aggregate_policy() -> String {
    POLICY.replace(
        "route \"all\" {",
        r#"route "agg" {
    match path-prefix="/agg"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "4s"
        backend-timeout "2s"
        on-failure "partial"
        backend "app" path="/agg/slow" key="slow"
        backend "app" path="/agg/fast" key="fast"
        backend "app" path="/agg/broken" key="broken"
    }
}
route "all" {"#,
    )
}

/// A key belongs to its backend also over one HTTP/2 connection, where the
/// streams finish in any order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregate_keeps_a_key_with_its_backend_over_http2() {
    let fixture = start_policy("http2=#true", "waf+gateway", "", &aggregate_policy());
    let mut client = Client::connect(fixture.addr).await;
    for _ in 0..5 {
        let waiting: Vec<_> = (0..3).map(|_| client.start_get("/agg").unwrap()).collect();
        for response in waiting {
            let answer = read(response).await;
            assert_eq!(answer.status, 200, "{:?}", answer.body);
            let body: serde_json::Value = serde_json::from_slice(&answer.body.unwrap()).unwrap();
            assert_eq!(body["slow"]["who"], "slow", "{body}");
            assert_eq!(body["fast"]["who"], "fast", "{body}");
            assert!(body.get("broken").is_none(), "{body}");
            assert_eq!(body["_arkgate"]["partial"], serde_json::json!(["broken"]));
        }
    }
}

/// Many streams of one HTTP/2 connection share the budget of the process:
/// what cannot be reserved is refused before a backend is contacted, and the
/// budget is back when the streams end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregate_budget_bounds_many_http2_streams() {
    // One fan out reserves about 1 MiB here, so the budget holds one.
    let fixture = start_policy(
        "http2=#true",
        "waf+gateway",
        "aggregate-memory 1\n",
        &aggregate_policy(),
    );
    let mut client = Client::connect(fixture.addr).await;
    let held = client.start_get("/agg").unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let refused = client.get_with_body("/agg", &[], b"").await;
    assert_eq!(refused.status, 503);
    assert_eq!(refused.headers["retry-after"], "1");
    let storm: Vec<_> = (0..6).map(|_| client.start_get("/agg").unwrap()).collect();
    let mut refused = 0;
    for response in storm {
        let answer = read(response).await;
        if answer.status == 503 {
            refused += 1;
        } else {
            assert_eq!(answer.status, 200);
        }
    }
    assert!(refused >= 1, "no stream was refused");
    assert_eq!(read(held).await.status, 200);
    // The budget is back.
    let after = client.get_answer("/agg").await;
    assert_eq!(after.status, 200);
}

const SHAPES_POLICY: &str = r#"schema-version 1
behavior {
    shapes header="x-client-shape" {
        holder cookie="session"
    }
    signal "sequential-id" weight=60
}
route "order" {
    match path-prefix="/orders/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="object" {
        id segment=2
    }
}
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// One request over HTTP/1.1 on a connection that offers only these
/// ciphers of TLS 1.2, with these header lines.
fn http1_with(fixture: &Fixture, ciphers: &str, path: &str, lines: &str) -> u16 {
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_alpn_protos(b"\x08http/1.1").unwrap();
    tls.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
        .unwrap();
    tls.set_cipher_list(ciphers).unwrap();
    let stream = TcpStream::connect(fixture.addr).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let mut stream = tls.build().connect("localhost", stream).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\n{lines}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The `shape` field of the record of the request for `path`.
fn shape_of(fixture: &Fixture, path: &str) -> serde_json::Value {
    eventually(|| fixture.audit().iter().any(|event| event["path"] == path));
    let events = fixture.audit();
    let event = events.iter().find(|event| event["path"] == path).unwrap();
    event["shape"].clone()
}

fn is_shape(value: &serde_json::Value) -> bool {
    let digit = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    value
        .as_str()
        .is_some_and(|text| text.len() == 16 && text.bytes().all(digit))
}

/// Shapes, on real connections: the record of a request has the
/// shape of the ciphers that its client offered and of the way in which it
/// opened HTTP/2. One program has one shape on every connection, another
/// program has another, and a client that reaches the proxy itself cannot
/// name its shape in the header of an ingress.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_has_the_shapes_of_its_connection() {
    let fixture = start_policy("http2=#true", "waf", "", SHAPES_POLICY);
    let browser = [("user-agent", BROWSER)];

    // A client over HTTP/2: both shapes, and the same on every request.
    let mut client = Client::connect(fixture.addr).await;
    assert_eq!(client.status("/h2/first", &browser).await, 200);
    assert_eq!(client.status("/h2/second", &browser).await, 200);
    let first = shape_of(&fixture, "/h2/first");
    assert!(is_shape(&first["tls"]), "{first}");
    assert!(is_shape(&first["h2"]), "{first}");
    assert_eq!(first["says"], "chromium");
    // It speaks HTTP/2, and nothing is known yet of what is usual.
    assert!(first.get("signs").is_none(), "{first}");
    assert_eq!(shape_of(&fixture, "/h2/second"), first);

    // The same program on a new connection has the same two.
    let mut again = Client::connect(fixture.addr).await;
    assert_eq!(again.status("/h2/again", &browser).await, 200);
    assert_eq!(shape_of(&fixture, "/h2/again"), first);

    // Another program with the same TLS library that opens HTTP/2 as the
    // first does, with settings that name nothing: the same two shapes,
    // whatever it says that it is.
    let mut raw = RawClient::connect(fixture.addr).await;
    let authority = format!("localhost:{}", fixture.addr.port());
    raw.request(&get(&authority, "/h2/raw")).await;
    let bare = shape_of(&fixture, "/h2/raw");
    assert_eq!(bare["tls"], first["tls"], "{bare}");
    assert_eq!(bare["h2"], first["h2"], "{bare}");
    assert!(bare.get("says").is_none(), "{bare}");

    // A program that opens HTTP/2 in another way: a window of 1 MiB for
    // a stream in its settings, and 15 MiB more for the connection. The
    // same `tls` shape and another `h2` shape. The value of a setting is
    // a part of the shape, and so is the change of the window.
    let large = [0, 4, 0, 0x10, 0, 0];
    let grown = Some(15 << 20);
    let mut tuned = RawClient::connect_opening(fixture.addr, &large, grown).await;
    tuned.request(&get(&authority, "/h2/tuned")).await;
    let other_way = shape_of(&fixture, "/h2/tuned");
    assert_eq!(other_way["tls"], first["tls"], "{other_way}");
    assert!(is_shape(&other_way["h2"]), "{other_way}");
    assert_ne!(other_way["h2"], first["h2"], "{other_way}");
    let mut smaller = RawClient::connect_opening(fixture.addr, &[0, 4, 0, 0x08, 0, 0], grown).await;
    smaller.request(&get(&authority, "/h2/smaller")).await;
    let by_value = shape_of(&fixture, "/h2/smaller");
    assert_ne!(by_value["h2"], other_way["h2"], "{by_value}");
    assert_ne!(by_value["h2"], first["h2"], "{by_value}");
    let mut still = RawClient::connect_opening(fixture.addr, &large, None).await;
    still.request(&get(&authority, "/h2/still")).await;
    let by_window = shape_of(&fixture, "/h2/still");
    assert_ne!(by_window["h2"], other_way["h2"], "{by_window}");
    assert_ne!(by_window["h2"], first["h2"], "{by_window}");

    // Other ciphers are another `tls` shape, and their order is a part
    // of it. HTTP/1 has no `h2` shape. A browser does not speak HTTP/1
    // where it is offered HTTP/2, and a program that names none may.
    let one = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384";
    let other = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256";
    let agent = format!("User-Agent: {BROWSER}\r\n");
    assert_eq!(http1_with(&fixture, one, "/h1/browser", &agent), 200);
    let lying = shape_of(&fixture, "/h1/browser");
    assert!(is_shape(&lying["tls"]), "{lying}");
    assert_ne!(lying["tls"], first["tls"], "{lying}");
    assert!(lying.get("h2").is_none(), "{lying}");
    assert_eq!(lying["signs"], serde_json::json!(["http1"]));
    let curl = "User-Agent: curl/8.5.0\r\n";
    assert_eq!(http1_with(&fixture, one, "/h1/curl", curl), 200);
    let honest = shape_of(&fixture, "/h1/curl");
    assert_eq!(honest["tls"], lying["tls"], "{honest}");
    assert!(honest.get("signs").is_none(), "{honest}");
    assert!(honest.get("says").is_none(), "{honest}");
    assert_eq!(http1_with(&fixture, other, "/h1/order", curl), 200);
    let swapped = shape_of(&fixture, "/h1/order");
    assert!(is_shape(&swapped["tls"]), "{swapped}");
    assert_ne!(swapped["tls"], honest["tls"], "{swapped}");

    // The header of an ingress, from a client that came through none:
    // the shape is still the one of the connection, and the upstream
    // never reads the header.
    let named = "User-Agent: curl/8.5.0\r\nX-Client-Shape: anything\r\n";
    assert_eq!(http1_with(&fixture, one, "/h1/named", named), 200);
    assert_eq!(shape_of(&fixture, "/h1/named")["tls"], honest["tls"]);
    let seen = fixture.seen();
    let passed = seen.iter().find(|head| head.starts_with("GET /h1/named"));
    let passed = passed.unwrap().to_ascii_lowercase();
    assert!(!passed.contains("x-client-shape"), "{passed}");
    assert!(passed.contains("curl/8.5.0"), "{passed}");

    // A session that began in the browser and comes from a script.
    let own = [("user-agent", BROWSER), ("cookie", "session=s1")];
    assert_eq!(client.status("/h2/session", &own).await, 200);
    assert!(shape_of(&fixture, "/h2/session").get("signs").is_none());
    let taken = "User-Agent: curl/8.5.0\r\nCookie: session=s1\r\n";
    assert_eq!(http1_with(&fixture, one, "/h1/session", taken), 200);
    let carried = shape_of(&fixture, "/h1/session");
    assert_eq!(carried["signs"], serde_json::json!(["carried"]));
}
