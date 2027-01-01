//! Wire tests use only ephemeral loopback sockets and synthetic requests.
mod ports;

use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(10);
const MARK: &str = "SYNTHETIC_CANARY";
const POLICY: &str = r#"schema-version 1
rule "deny" {
    when { path exact="/deny" }
    action "block" status=403 reason="DENY"
}
rule "watch" mode="shadow" {
    when { path exact="/watch" }
    action "block" status=403 reason="WATCH"
}
rule "reply" {
    when { path exact="/reply" }
    action "respond" status=429 body="slow" reason="LOCAL"
}
rule "trap" {
    when { path exact="/trap" }
    action "divert" to="trap" strip-credentials=#true reason="DECOY"
}
route "limited" {
    match path="/limited"
    upstream "app"
    on-engine-error "fail-closed"
    rate-limit "audit-only" mode="shadow" {
        key "client-ip"
        limit 1 per="1m"
        scope "local"
        on-store-error "local"
        action "block" status=429 reason="SHADOW_LIMIT"
    }
    rate-limit "user" {
        key "header" "X-Case"
        limit 1 per="1m" burst=1
        scope "local"
        on-store-error "local"
        action "block" status=429 reason="CLIENT_LIMIT"
    }
}
route "api" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 1024
        max-inspect-time "5000ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    rule "body" {
        when { json "/deny" exact="yes" }
        action "block" status=403 reason="DENY_BODY"
    }
}
"#;

/// A listener on a port that nothing else takes while a test starts a proxy.
///
/// A test picks ports, releases them and starts a proxy on them. A port that
/// the system chose could go to the next test in between, or to a connection
/// that somebody opens: the tests open thousands, and each one takes a port
/// of the same range for its own end. The proxy then cannot start, or a test
/// talks to the proxy of another one. So the ports come from below that
/// range, each one only once, starting at a place of this process.
fn bind() -> TcpListener {
    ports::bind()
}
#[track_caller]
fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < LIMIT,
            "local service did not reach expected state"
        );
        thread::sleep(Duration::from_millis(30));
    }
}

struct Mock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    done: Arc<AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}
impl Mock {
    fn start() -> Self {
        Self::slow(Duration::ZERO)
    }

    fn slow(delay: Duration) -> Self {
        let listener = bind();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let mut mock = Self {
            addr,
            seen: seen.clone(),
            done: done.clone(),
            task: None,
        };
        mock.task = Some(thread::spawn(move || {
            // A proxy that gives up a request closes its connection. That
            // ends this request and never the mock.
            for conn in listener.incoming() {
                if done.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut socket) = conn else { continue };
                socket.set_read_timeout(Some(LIMIT)).unwrap();
                let mut reader = BufReader::new(&socket);
                let mut raw = String::new();
                loop {
                    match reader.read_line(&mut raw) {
                        Ok(count) if count > 0 && !raw.ends_with("\r\n\r\n") => {}
                        Ok(_) => break,
                        Err(_) => {
                            raw.clear();
                            break;
                        }
                    }
                }
                if !raw.ends_with("\r\n\r\n") {
                    continue;
                }
                let length = raw
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, v)| v.trim().parse::<usize>().unwrap());
                let mut body = vec![0; length];
                if reader.read_exact(&mut body).is_err() {
                    continue;
                }
                raw.push_str(&String::from_utf8_lossy(&body));
                thread::sleep(delay);
                let (payload, extra) = if raw.starts_with("GET /cors ") {
                    (
                        "ok",
                        "Vary: Accept-Encoding\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Expose-Headers: X-Old\r\n",
                    )
                } else if raw.starts_with("POST /json")
                    || raw.starts_with("POST /small")
                    || raw.starts_with("GET /json")
                    || raw.starts_with("GET /small")
                    || raw.starts_with("GET /interim")
                {
                    (r#"{"a":1,"secret":2}"#, "")
                } else {
                    ("ok", "")
                };
                if raw.starts_with("GET /interim ") {
                    let _ = write!(socket, "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n");
                }
                seen.lock().unwrap().push(raw);
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n{extra}Set-Cookie: {MARK}\r\n\r\n{payload}",
                    payload.len()
                );
            }
        }));
        mock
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

fn start(base: &Path, metrics: SocketAddr) -> Process {
    let log = |name| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(base.join(name))
            .unwrap()
    };
    let mut p = Process(
        Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "--role", "all", "arkgate.kdl"])
            .current_dir(base)
            .stdout(log("out"))
            .stderr(log("err"))
            .spawn()
            .unwrap(),
    );
    eventually(|| {
        assert!(
            p.0.try_wait().unwrap().is_none(),
            "{}",
            fs::read_to_string(base.join("err")).unwrap()
        );
        answers(metrics)
    });
    p
}

fn send(addr: SocketAddr, raw: &str) -> String {
    let mut s = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut response = String::new();
    s.read_to_string(&mut response).unwrap();
    response
}
fn request(addr: SocketAddr, id: &str, path: &str, body: &str) -> String {
    send(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-Case: {id}\r\nOrigin: https://app.example\r\nReferer: https://user:{MARK}@app.example/docs?q={MARK}#{MARK}\r\nX-App-Version: one\r\nX-App-Version: two\r\nAuthorization: {MARK}\r\nCookie: {MARK}\r\nX-Forwarded-For: 192.0.2.1\r\nCF-Connecting-IP: 192.0.2.1\r\nX-Arkgate-Client-IP: 192.0.2.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}
fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("missing response: {resp}"))
        .parse()
        .unwrap()
}
/// Whether a listener answers one request and closes.
fn served(addr: SocketAddr) -> bool {
    answer(addr).is_some_and(|response| response.starts_with("HTTP/1.1 200"))
}

/// Whether a listener answers a request at all. A proxy that only accepts
/// connections does not serve them yet.
fn answers(addr: SocketAddr) -> bool {
    answer(addr).is_some_and(|response| response.starts_with("HTTP/1.1 "))
}

fn answer(addr: SocketAddr) -> Option<String> {
    answer_to(
        addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
}

fn answer_to(addr: SocketAddr, request: &str) -> Option<String> {
    let mut socket = TcpStream::connect(addr).ok()?;
    // A connection that the limit refused is closed already.
    socket.set_read_timeout(Some(LIMIT)).ok()?;
    let mut response = String::new();
    socket.write_all(request.as_bytes()).ok()?;
    socket.read_to_string(&mut response).ok()?;
    Some(response)
}

/// Waits until a listener has answered this request with this status. The
/// metrics listener can answer before a proxy listener serves, and a first
/// request in that time was reset. The request is one that reaches no
/// upstream, so the test still counts every request that does.
fn served_with(addr: SocketAddr, request: &str, status: u16) {
    eventually(|| {
        answer_to(addr, request)
            .is_some_and(|response| response.starts_with(&format!("HTTP/1.1 {status}")))
    });
}

/// The connections that the proxy serves on a listener at this moment.
fn open(metrics: SocketAddr, listener: SocketAddr) -> Option<i64> {
    let name = format!("arkgate_downstream_connections{{listener=\"{listener}\"}} ");
    let text = scrape(metrics);
    let line = text.lines().find_map(|line| line.strip_prefix(&name))?;
    line.trim().parse().ok()
}

fn scrape(addr: SocketAddr) -> String {
    local(addr, "/metrics")
}

fn local(addr: SocketAddr, path: &str) -> String {
    send(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
    )
}

#[test]
fn real_listeners_and_file_lifecycle() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Mock::start();
    let trap = Mock::start();
    let sockets = [bind(), bind(), bind(), bind()];
    let [waf, combined, gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let policy = root.join("policy.kdl");
    fs::write(&policy, POLICY).unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
log_header "X-App-Version"
listener bind="{waf}" mode="waf" fixed="app"
listener bind="{combined}" mode="waf+gateway"
listener bind="{gateway}" mode="gateway"
upstream name="app" address="{}"
upstream name="trap" address="{}" honeypot=#true
"#,
            app.addr, trap.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let process = start(root, metrics);
    for addr in [waf, combined, gateway] {
        eventually(|| TcpStream::connect(addr).is_ok())
    }
    for addr in [waf, combined] {
        for (id, path, body, code) in [
            ("blocked-path", "/deny", "", 403),
            ("blocked-body", "/input", r#"{"deny":"yes"}"#, 403),
            ("bad-json", "/input", "{", 400),
            ("local-reply", "/reply", "", 429),
            ("shadow", "/watch", "", 200),
            ("replay", "/input", r#"{"ok":"SYNTHETIC_CANARY"}"#, 200),
            ("divert", "/trap?q=SYNTHETIC_CANARY", "", 200),
        ] {
            let response = request(addr, id, path, body);
            assert_eq!(status(&response), code, "{addr} {id}: {response}");
            if code == 429 {
                assert!(response.ends_with("slow"))
            }
        }
    }
    assert_eq!(status(&request(gateway, "bypass", "/deny", "{")), 200);
    let before = scrape(metrics);
    for addr in [waf, combined, gateway] {
        let response = send(
            addr,
            "POST / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-Case: ambiguous\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        assert_eq!(status(&response), 400);
    }
    let count = |text: &str| {
        text.lines()
            .find(|l| l.starts_with("arkgate_engine_seconds_count "))
            .unwrap()
            .to_owned()
    };
    assert_eq!(count(&before), count(&scrape(metrics)));
    {
        let seen = app.seen.lock().unwrap();
        assert_eq!(seen.len(), 5);
        let observed: std::collections::HashSet<_> = seen
            .iter()
            .map(|raw| {
                raw.lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("x-case"))
                    .unwrap()
                    .1
                    .trim()
            })
            .collect();
        let blocked = std::collections::HashSet::from([
            "blocked-path",
            "blocked-body",
            "bad-json",
            "local-reply",
            "ambiguous",
        ]);
        assert!(observed.is_disjoint(&blocked));
        assert_eq!(
            observed,
            std::collections::HashSet::from(["shadow", "replay", "bypass"])
        );
        for raw in seen.iter() {
            let headers = raw.to_lowercase();
            assert!(headers.contains("x-arkgate-client-ip: 127.0.0.1"));
            assert!(!headers.contains("192.0.2.1"));
            assert!(!headers.contains("x-forwarded-for:"));
            assert!(!headers.contains("cf-connecting-ip:"));
            if headers.contains("x-case: replay") {
                assert!(raw.ends_with(r#"{"ok":"SYNTHETIC_CANARY"}"#))
            }
        }
        let decoys = trap.seen.lock().unwrap();
        assert_eq!(decoys.len(), 2);
        assert!(
            decoys
                .iter()
                .all(|v| v.starts_with("POST /trap ") && !v.contains(MARK))
        );
    }
    let time = Instant::now();
    for id in ["first", "second"] {
        assert_eq!(status(&request(waf, id, "/limited", "")), 200);
    }
    let denied = request(combined, "rotated", "/limited", "");
    assert_eq!(status(&denied), 429);
    assert!(time.elapsed() < Duration::from_secs(1));
    assert!(denied.to_ascii_lowercase().contains("retry-after: "));
    assert!(
        !app.seen
            .lock()
            .unwrap()
            .iter()
            .any(|raw| raw.contains("rotated"))
    );
    // A client that is gone before its request is looked at gets no work done.
    // The state of a connection is only read on Linux.
    #[cfg(target_os = "linux")]
    eventually(|| {
        let mut client = TcpStream::connect(waf).unwrap();
        let _ = client.write_all(b"GET /left HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let _ = client.shutdown(std::net::Shutdown::Write);
        !scrape(metrics).contains("arkgate_abandoned_requests_total 0\n")
    });
    // The audit thread writes after the answer, so wait for the allow line.
    let events = {
        let mut events: Vec<serde_json::Value> = Vec::new();
        eventually(|| {
            let answer = local(metrics, "/events");
            let body = answer.split_once("\r\n\r\n").unwrap().1;
            events = serde_json::from_str(body).unwrap();
            events.iter().any(|e| e["decision"] == "allow")
        });
        events
    };
    assert!(events.iter().any(|e| e["decision"] == "block"));
    // The path is there without its query, also for a request that passed.
    let of = |decision: &str| events.iter().find(|e| e["decision"] == decision);
    // Everything that is known, for the day that the record is missing.
    let allowed = of("allow").unwrap_or_else(|| {
        let counters: Vec<_> = scrape(metrics)
            .lines()
            .filter(|line| line.starts_with("arkgate_audit") || line.contains("abandoned"))
            .map(str::to_owned)
            .collect();
        panic!("no allowed request in {events:?}\n{counters:?}")
    });
    assert_eq!(allowed["status"], 200);
    assert!(allowed["path"].as_str().unwrap().starts_with('/'));
    assert_eq!(allowed["host"], "example.com");
    assert_eq!(allowed["origin"], "https://app.example");
    assert_eq!(allowed["referer"], "https://app.example/docs");
    assert_eq!(
        allowed["headers"],
        serde_json::json!({"x-app-version":"one, two"})
    );
    assert!(events.iter().all(|e| !e.to_string().contains('?')));
    assert!(events.iter().all(|e| !e.to_string().contains(MARK)));
    let replacement = POLICY.replace("/deny\" }", "/updated\" }");
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..100 {
                    assert_eq!(status(&request(combined, "load", "/safe", "")), 200);
                    thread::sleep(Duration::from_millis(15));
                }
            });
        }
        fs::write(root.join("new"), replacement).unwrap();
        fs::rename(root.join("new"), &policy).unwrap();
        eventually(|| status(&request(waf, "update", "/updated", "")) == 403);
    });
    assert_eq!(status(&request(waf, "after-reload", "/limited", "")), 429);
    fs::write(&policy, "invalid SYNTHETIC_CANARY").unwrap();
    eventually(|| scrape(metrics).contains("result=\"failure\""));
    assert_eq!(status(&request(waf, "still-active", "/updated", "")), 403);
    // The log says it once, not with every try.
    eventually(|| scrape(metrics).contains("result=\"failure\"} 2"));
    let log = fs::read_to_string(root.join("err")).unwrap();
    assert_eq!(log.matches(" is active").count(), 1, "{log}");
    assert_eq!(log.matches("is refused").count(), 1, "{log}");
    drop(process);
    let restart = start(root, metrics);
    eventually(|| TcpStream::connect(waf).is_ok());
    assert_eq!(status(&request(waf, "recovered", "/updated", "")), 403);
    assert!(scrape(metrics).contains("result=\"recovered\""));
    drop(restart);
    // Damage the latest persisted generation too. The preceding generation
    // still denies the original path while the source remains invalid.
    fs::write(root.join("state/a"), "broken").unwrap();
    let _fallback = start(root, metrics);
    eventually(|| TcpStream::connect(combined).is_ok());
    assert_eq!(status(&request(combined, "previous", "/deny", "")), 403);
    assert!(scrape(metrics).contains("result=\"recovered\""));
    for name in ["out", "err"] {
        let text = fs::read_to_string(root.join(name)).unwrap();
        assert!(!text.contains(MARK));
        if name == "out" {
            assert!(text.contains("INVALID_HTTP"));
            assert!(text.contains("DENY_BODY"));
            assert!(text.contains("WATCH"));
            assert!(text.contains("SHADOW_LIMIT"));
        }
    }
}

/// A process with a head deadline on one listener and a connection limit on
/// another.
struct Deadlines {
    _base: tempfile::TempDir,
    _app: Mock,
    process: Process,
    plain: SocketAddr,
    limited: SocketAddr,
    metrics: SocketAddr,
}

fn deadlines() -> Deadlines {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Mock::start();
    let sockets = [bind(), bind(), bind()];
    let [plain, limited, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 1024
        max-inspect-time "5000ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
listener bind="{plain}" mode="waf" fixed="app" head-timeout=1
listener bind="{limited}" mode="waf" fixed="app" max-connections=1
upstream name="app" address="{}"
"#,
            app.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let process = start(root, metrics);
    eventually(|| TcpStream::connect(plain).is_ok());
    // A connection that is only opened and dropped would take the one slot
    // of the limited listener for a moment, at a time that nobody knows. So
    // the listener is tried with a whole request, and the test starts when
    // the proxy says that the slot is free again.
    eventually(|| served(limited));
    eventually(|| open(metrics, limited) == Some(0));
    Deadlines {
        _base: base,
        _app: app,
        process,
        plain,
        limited,
        metrics,
    }
}

#[test]
fn a_slow_head_is_cut_and_a_slow_body_is_not() {
    let d = deadlines();
    // One byte per 100 ms: the head cannot finish inside the 1 s deadline.
    let mut reader = TcpStream::connect(d.plain).unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    let mut writer = reader.try_clone().unwrap();
    writer
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Slow: ")
        .unwrap();
    let slow = thread::spawn(move || {
        for _ in 0..60 {
            if writer.write_all(b"a").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    // The writer can still send a byte after the proxy closed. The kernel
    // answers that byte with a reset, and the read then ends with the reset
    // in place of the end, after the answer. So the answer counts.
    let mut answer = String::new();
    let end = reader.read_to_string(&mut answer);
    assert!(answer.contains("408 Request Timeout"), "{answer:?} {end:?}");
    slow.join().unwrap();

    // A complete head, then a body that takes longer than the deadline.
    let mut socket = TcpStream::connect(d.plain).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket
        .write_all(
            b"POST /input HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 7\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    for byte in b"{\"a\":1}" {
        socket.write_all(&[*byte]).unwrap();
        thread::sleep(Duration::from_millis(300));
    }
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    assert_eq!(status(&response), 200, "{response}");
}

#[test]
fn pipelining_and_expect_continue_still_work() {
    let d = deadlines();
    // Two requests on one kept-alive connection.
    let mut socket = TcpStream::connect(d.plain).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let mut reader = BufReader::new(socket.try_clone().unwrap());
    for path in ["/a", "/b"] {
        socket
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
            .unwrap();
        let mut response = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(!line.is_empty(), "no answer to {path}: {response}");
            response.push_str(&line);
            if line == "\r\n" {
                break;
            }
        }
        assert!(response.starts_with("HTTP/1.1 200"), "{path}: {response}");
        let mut body = [0u8; 2];
        reader.read_exact(&mut body).unwrap();
    }

    // Expect: 100-continue, then the body.
    let mut socket = TcpStream::connect(d.plain).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket
        .write_all(
            b"POST /input HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 7\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let mut reader = BufReader::new(socket.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("100"), "{line:?}");
    socket.write_all(b"{\"a\":1}").unwrap();
    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap();
    assert_eq!(status(&rest), 200, "{rest}");
}

#[test]
fn the_connection_limit_refuses_and_an_idle_connection_closes_on_sigterm() {
    let mut d = deadlines();
    let first = TcpStream::connect(d.limited).unwrap();
    eventually(|| open(d.metrics, d.limited) == Some(1));
    // The first connection waits for its head and holds the only slot.
    let mut second = TcpStream::connect(d.limited).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    second
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    let mut text = String::new();
    let _ = second.read_to_string(&mut text);
    assert!(
        text.is_empty(),
        "the second connection was served: {text:?}"
    );
    let refused = scrape(d.metrics);
    assert!(
        refused.contains("arkgate_downstream_refused_total"),
        "{refused}"
    );
    drop(first);
    // The slot is free again.
    eventually(|| {
        let mut socket = match TcpStream::connect(d.limited) {
            Ok(socket) => socket,
            Err(_) => return false,
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        if socket
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .is_err()
        {
            return false;
        }
        let mut answer = String::new();
        socket.read_to_string(&mut answer).is_ok() && answer.contains("200")
    });

    // An idle connection closes when the process is asked to stop.
    let mut idle = TcpStream::connect(d.plain).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let pid = d.process.0.id().to_string();
    Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    let mut closed = [0u8; 1];
    let read = idle.read(&mut closed);
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "the idle connection was not closed: {read:?}"
    );
    eventually(|| d.process.0.try_wait().is_ok_and(|out| out.is_some()));
}

/// An upstream that answers an upgrade with 101 and then echoes the bytes.
struct Upgrade {
    addr: SocketAddr,
    done: Arc<AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}

impl Upgrade {
    fn start() -> Self {
        Self::after(Duration::from_millis(100))
    }

    /// An upstream that waits this long before its 101.
    fn after(wait: Duration) -> Self {
        let listener = bind();
        let addr = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let flag = done.clone();
        let mut mock = Self {
            addr,
            done,
            task: None,
        };
        mock.task = Some(thread::spawn(move || {
            for conn in listener.incoming() {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut socket) = conn else { continue };
                socket.set_read_timeout(Some(LIMIT)).unwrap();
                let mut reader = BufReader::new(socket.try_clone().unwrap());
                let mut raw = String::new();
                while !raw.ends_with("\r\n\r\n") {
                    if !reader.read_line(&mut raw).is_ok_and(|count| count > 0) {
                        break;
                    }
                }
                // pingora-proxy 0.9.1 as it is published ends an upgraded
                // request when the 101 is there before it handled the end of
                // the empty request body. The build carries a change for
                // that, and the test below with no wait proves it.
                thread::sleep(wait);
                let switch = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                if !raw.ends_with("\r\n\r\n") || socket.write_all(switch).is_err() {
                    continue;
                }
                let mut buffer = [0u8; 64];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buffer[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }));
        mock
    }
}

impl Drop for Upgrade {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        let _ = self.task.take().unwrap().join();
    }
}

const SMALL: &str = r#"schema-version 1
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

#[test]
fn an_upgraded_connection_stays_open_past_the_head_deadline() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Upgrade::start();
    let sockets = [bind(), bind()];
    let [plain, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(root.join("policy.kdl"), SMALL).unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
listener bind="{plain}" mode="waf" fixed="app" head-timeout=1
upstream name="app" address="{}"
"#,
            app.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    eventually(|| TcpStream::connect(plain).is_ok());

    let mut socket = TcpStream::connect(plain).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket
        .write_all(b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .unwrap();
    let mut reader = BufReader::new(socket.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    // Longer than the head deadline, then both directions must still work.
    thread::sleep(Duration::from_millis(1500));
    socket.write_all(b"ping").unwrap();
    let mut echoed = [0u8; 4];
    reader.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"ping");
}

/// The proof: an upstream that answers its 101 at once, as one
/// on the same host does, and 200 upgrades in a row. Without the carried
/// change of pingora-proxy some of them ended right after the 101 on Linux.
#[test]
fn two_hundred_upgrades_in_a_row_stay_open_when_the_upstream_answers_at_once() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Upgrade::after(Duration::ZERO);
    let sockets = [bind(), bind()];
    let [plain, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(root.join("policy.kdl"), SMALL).unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             listener bind=\"{plain}\" mode=\"waf\" fixed=\"app\"\n\
             upstream name=\"app\" address=\"{}\"\n",
            app.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    eventually(|| TcpStream::connect(plain).is_ok());

    let mut ended = Vec::new();
    for round in 0..200 {
        let mut socket = TcpStream::connect(plain).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        socket
            .write_all(b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if !reader.read_line(&mut line).is_ok_and(|count| count > 0) {
                break;
            }
            head.push_str(&line);
            if line == "\r\n" {
                break;
            }
        }
        assert!(head.starts_with("HTTP/1.1 101"), "round {round}: {head:?}");
        // Both directions, twice: the first bytes after the 101 and some
        // that come later.
        let mut alive = true;
        for part in 0..2 {
            let sent = format!("ping-{round:03}-{part}");
            let mut echoed = vec![0u8; sent.len()];
            alive = alive
                && socket.write_all(sent.as_bytes()).is_ok()
                && reader.read_exact(&mut echoed).is_ok()
                && echoed == sent.as_bytes();
        }
        if !alive {
            ended.push(round);
        }
    }
    assert!(
        ended.is_empty(),
        "upgrades that ended after the 101: {ended:?}"
    );
}

/// Reads one response from a kept-alive connection.
fn one_response(reader: &mut BufReader<TcpStream>) {
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "the connection ended");
        if line == "\r\n" {
            break;
        }
    }
    let mut body = [0u8; 2];
    reader.read_exact(&mut body).unwrap();
}

#[test]
fn a_slow_head_of_a_later_request_is_cut() {
    let d = deadlines();
    let mut socket = TcpStream::connect(d.plain).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let mut reader = BufReader::new(socket.try_clone().unwrap());
    socket
        .write_all(b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    one_response(&mut reader);
    // The second request of the connection never completes its head.
    socket.write_all(b"GET /b HTTP/1.1\r\nHost: exa").unwrap();
    let started = Instant::now();
    let mut rest = String::new();
    let _ = reader.read_to_string(&mut rest);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the slow head stayed open for {:?}",
        started.elapsed()
    );
    assert!(rest.starts_with("HTTP/1.1 408"), "{rest:?}");
}

#[test]
fn many_requests_on_one_connection_do_not_add_layers() {
    let d = deadlines();
    let socket = TcpStream::connect(d.plain).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let mut writer = socket.try_clone().unwrap();
    let mut reader = BufReader::new(socket);
    let (mut first, mut last) = (Duration::ZERO, Duration::ZERO);
    for number in 0..20_000 {
        let begun = Instant::now();
        writer
            .write_all(b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        one_response(&mut reader);
        let took = begun.elapsed();
        if number < 1_000 {
            first += took;
        }
        if number >= 19_000 {
            last += took;
        }
    }
    // A layer per request would make the last ones far slower than the first.
    assert!(
        last < first * 3 + Duration::from_millis(500),
        "first 1000 {first:?}, last 1000 {last:?}"
    );
}

#[test]
fn a_kept_alive_connection_keeps_its_slot() {
    let d = deadlines();
    let mut first = TcpStream::connect(d.limited).unwrap();
    first.set_read_timeout(Some(LIMIT)).unwrap();
    let mut reader = BufReader::new(first.try_clone().unwrap());
    for round in 0..3 {
        first
            .write_all(b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        one_response(&mut reader);
        let gauge = scrape(d.metrics);
        assert!(
            gauge.contains("arkgate_downstream_connections{listener="),
            "{gauge}"
        );
        // The kept-alive connection still holds the only slot.
        let mut second = TcpStream::connect(d.limited).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = second.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let mut text = String::new();
        let _ = second.read_to_string(&mut text);
        assert!(
            text.is_empty(),
            "round {round}: the second connection was served: {text:?}"
        );
    }
}
#[test]
fn cors_keeps_preflights_local_and_respects_enforcement() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let app = Mock::start();
    let sockets = [bind(), bind(), bind(), bind()];
    let [waf, combined, gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(root.join("keys.json"), r#"{"keys":[]}"#).unwrap();
    fs::write(root.join("arkgate.kdl"),format!(r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
listener bind="{waf}" mode="waf" fixed="app"
listener bind="{combined}" mode="waf+gateway"
listener bind="{gateway}" mode="gateway"
upstream name="app" address="{}"
jwt route="private" issuer="https://id.example" audience="api" jwks="keys.json" algorithm="RS256" max_age=600
"#,app.addr)).unwrap();
    let cors = r#"cors credentials=#true max-age=600 {
        origins "https://app.example"
        methods "GET"
        headers "authorization"
        expose "X-Id"
    }"#;
    fs::write(
        root.join("policy.kdl"),
        format!(
            r#"schema-version 1
rule "deny" {{
    when {{ path exact="/deny" }}
    action "block" status=403 reason="DENY"
}}
route "private" {{
    match path="/private"
    upstream "app"
    on-engine-error "fail-closed"
    {cors}
}}
route "budget" {{
    match path="/budget"
    upstream "app"
    on-engine-error "fail-closed"
    {cors}
    rate-limit "one" {{
        key "client-ip"
        limit 1 per="1m"
        scope "local"
        on-store-error "local"
        action "block" status=429 reason="ONE"
    }}
}}
route "app" {{
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    {cors}
}}
"#
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    for addr in [waf, combined, gateway] {
        eventually(|| TcpStream::connect(addr).is_ok());
    }
    let call = |addr, method: &str, path: &str, fields: &str| {
        send(
            addr,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{fields}\r\n"
            ),
        )
        .to_ascii_lowercase()
    };
    let origin = "Origin: https://app.example\r\n";
    let pre = format!(
        "{origin}Access-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: Authorization\r\n"
    );
    for addr in [combined, gateway] {
        let allowed = call(addr, "OPTIONS", "/private", &pre);
        assert_eq!(status(&allowed), 204, "{allowed}");
        for field in [
            "access-control-allow-origin: https://app.example",
            "access-control-allow-credentials: true",
            "access-control-allow-headers: authorization",
            "access-control-max-age: 600",
            "vary: origin",
            "vary: access-control-request-method",
            "vary: access-control-request-headers",
        ] {
            assert!(allowed.contains(field), "{allowed}");
        }
        let plain = call(addr, "OPTIONS", "/private", origin);
        assert_eq!(status(&plain), 401);
        assert!(!plain.contains("access-control-"));
        for denied in [
            pre.replace("app.example", "other.example"),
            pre.replace("GET", "POST"),
            pre.replace("Authorization", "X-Other"),
            format!("{origin}{pre}"),
        ] {
            let answer = call(addr, "OPTIONS", "/private", &denied);
            assert_eq!(status(&answer), 403);
            assert!(!answer.contains("access-control-allow-origin"));
            assert!(answer.contains("vary: origin"));
        }
    }
    assert_eq!(status(&call(waf, "OPTIONS", "/private", &pre)), 401);
    let blocked = call(combined, "OPTIONS", "/deny", &pre);
    assert_eq!(status(&blocked), 403);
    assert!(!blocked.contains("access-control-"));
    assert!(!blocked.contains("vary: origin"));
    assert_eq!(status(&call(combined, "OPTIONS", "/budget", &pre)), 204);
    let limited = call(combined, "OPTIONS", "/budget", &pre);
    assert_eq!(status(&limited), 429);
    assert!(!limited.contains("access-control-"));
    assert!(app.seen.lock().unwrap().is_empty());
    for field in [origin, "", "Origin: https://other.example\r\n"] {
        let actual = call(combined, "GET", "/cors", field);
        assert_eq!(status(&actual), 200);
        assert!(
            actual.contains("vary: accept-encoding") && actual.contains("vary: origin"),
            "{actual}"
        );
        assert!(!actual.contains("x-old"));
        assert_eq!(
            actual.matches("access-control-allow-origin:").count(),
            usize::from(field == origin)
        );
        assert_eq!(
            actual.contains("access-control-expose-headers: x-id"),
            field == origin
        );
    }
    assert_eq!(app.seen.lock().unwrap().len(), 3);
    let warnings = || {
        fs::read_to_string(root.join("err"))
            .unwrap()
            .matches("ignore experimental CORS")
            .count()
    };
    assert_eq!(warnings(), 1);
    let path = root.join("policy.kdl");
    let policy = fs::read_to_string(&path).unwrap();
    fs::write(&path, policy.replace("max-age=600", "max-age=300")).unwrap();
    eventually(|| warnings() == 2);
    let changed = call(combined, "OPTIONS", "/private", &pre);
    assert!(changed.contains("access-control-max-age: 300"));
    fs::write(&path, policy.replace(cors, "")).unwrap();
    eventually(|| status(&call(combined, "OPTIONS", "/private", &pre)) == 401);
    let unchanged = call(combined, "GET", "/cors", origin);
    assert!(unchanged.contains("access-control-allow-origin: *"));
    assert!(unchanged.contains("access-control-expose-headers: x-old"));
    assert_eq!(warnings(), 2);
}
#[test]
fn rewrite_changes_only_the_upstream_copy() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Mock::start();
    let trap = Mock::start();
    let sockets = [bind(), bind()];
    let [combined, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
rule "deny" {
    when { path exact="/deny" }
    action "block" status=403 reason="DENY"
}
rule "deny-ok" {
    when { path exact="/ok/deny" }
    action "block" status=403 reason="DENY_OK"
}
rule "trap" {
    when { path exact="/trap" }
    action "divert" to="trap" strip-credentials=#true reason="DECOY"
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    cors credentials=#true max-age=600 {
        origins "https://app.example"
        methods "GET"
        headers "origin"
        expose "X-Id"
    }
    rewrite {
        request-header "X-Added" set="yes"
        request-header "X-Removed" remove=#true
        request-header "Origin" remove=#true
        host "changed.example"
        path strip-prefix="/ok" prepend-prefix="/inner"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
listener bind="{combined}" mode="waf+gateway"
upstream name="app" address="{}"
upstream name="trap" address="{}" honeypot=#true
"#,
            app.addr, trap.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);

    let response = send(
        combined,
        "GET /ok HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nOrigin: https://app.example\r\nX-Removed: secret\r\n\r\n",
    );
    assert_eq!(status(&response), 200, "{response}");
    // Removing Origin on the way to the upstream must not disable CORS: the
    // response decoration reads the request of the downstream session.
    let lower = response.to_ascii_lowercase();
    assert!(
        lower.contains("access-control-allow-origin: https://app.example"),
        "{response}"
    );
    assert!(lower.contains("vary: origin"), "{response}");
    {
        let seen = app.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let raw = seen[0].to_lowercase();
        assert!(raw.contains("x-added: yes"), "{raw}");
        assert!(!raw.contains("x-removed:"), "{raw}");
        assert!(!raw.contains("origin:"), "{raw}");
        assert!(raw.contains("host: changed.example"), "{raw}");
        assert!(raw.starts_with("get /inner http/1.1"), "{raw}");
    }
    eventually(|| {
        let audit = fs::read_to_string(root.join("out")).unwrap_or_default();
        audit.contains("\"origin\":\"https://app.example\"")
            && audit.contains("\"host\":\"example.com\"")
            && audit.contains("\"path\":\"/ok\"")
    });

    let blocked = send(
        combined,
        "GET /ok/deny HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&blocked), 403, "{blocked}");
    assert!(
        !app.seen
            .lock()
            .unwrap()
            .iter()
            .any(|raw| raw.starts_with("GET /inner/deny"))
    );

    let diverted = send(
        combined,
        "GET /trap HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&diverted), 200, "{diverted}");
    let decoys = trap.seen.lock().unwrap();
    assert_eq!(decoys.len(), 1);
    let raw = decoys[0].to_lowercase();
    assert!(raw.contains("host: honeypot.invalid"), "{raw}");
    assert!(!raw.contains("x-added:"), "{raw}");
    // The answer of a decoy has a trace ID like every other answer, or
    // its absence would give the decoy away.
    let lower = diverted.to_ascii_lowercase();
    let id = lower
        .lines()
        .find_map(|line| line.strip_prefix("x-arkgate-trace:"))
        .unwrap_or_else(|| panic!("{diverted}"))
        .trim();
    assert!(arkgate_proxy::trace::valid(id), "{id}");
    assert!(raw.contains(&format!("x-arkgate-trace: {id}")), "{raw}");
}

/// An upstream for the transformation: the path picks the answer, and
/// every request head is kept.
fn json_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = bind();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let heads = seen.clone();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let heads = heads.clone();
            thread::spawn(move || {
                let mut socket = socket;
                socket.set_read_timeout(Some(LIMIT)).unwrap();
                let mut raw = Vec::new();
                let mut byte = [0];
                while !raw.ends_with(b"\r\n\r\n") && socket.read(&mut byte).is_ok_and(|n| n == 1) {
                    raw.push(byte[0]);
                }
                let raw = String::from_utf8_lossy(&raw).into_owned();
                let path = raw.split(' ').nth(1).unwrap_or("").to_owned();
                heads.lock().unwrap().push(raw);
                let body = r#"{"a":1,"secret":2}"#;
                let full = |status: &str, extra: &str| {
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
                        body.len()
                    )
                };
                let answer = match path.as_str() {
                    "/hints" => format!(
                        "HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n{}",
                        full("200 OK", "")
                    ),
                    // More interim answers than any upstream has a use for.
                    "/flood" => format!(
                        "{}{}",
                        "HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n".repeat(40),
                        full("200 OK", "")
                    ),
                    "/gzip" => full("200 OK", "Content-Encoding: gzip\r\n"),
                    "/partial" => full("206 Partial Content", "Content-Range: bytes 0-17/18\r\n"),
                    "/error" => full("500 Internal Server Error", ""),
                    "/empty" => {
                        "HTTP/1.1 204 No Content\r\nConnection: close\r\nETag: \"v1\"\r\n\r\n"
                            .into()
                    }
                    _ => full(
                        "200 OK",
                        "ETag: \"v1\"\r\nDigest: sha-256=abc\r\nLast-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n",
                    ),
                };
                let _ = socket.write_all(answer.as_bytes());
            });
        }
    });
    (addr, seen)
}

/// An upstream for the cache. Every answer carries the number of the
/// request that made it, so a second copy of an answer is told from a new
/// one. `/me` answers with what the cookie says, as a page of an account.
fn counting_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = bind();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let heads = seen.clone();
    thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            let mut raw = Vec::new();
            let mut chunk = [0; 2048];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut chunk) {
                    Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let raw = String::from_utf8_lossy(&raw).into_owned();
            let lower = raw.to_ascii_lowercase();
            let field = |name: &str| {
                lower
                    .lines()
                    .find_map(|line| line.strip_prefix(name))
                    .map(|value| value.trim().to_owned())
            };
            let target = raw.split(' ').nth(1).unwrap_or("").to_owned();
            let path = target.split('?').next().unwrap_or("").to_owned();
            let number = {
                let mut heads = heads.lock().unwrap();
                heads.push(raw.clone());
                heads.len()
            };
            let who = field("cookie:")
                .or_else(|| field("x-victim:"))
                .unwrap_or_else(|| "nobody".into());
            let (kind, extra, body) = match path.as_str() {
                "/me" if who != "nobody" => (
                    "application/json",
                    "Cache-Control: private\r\n".to_owned(),
                    format!(r#"{{"n":{number},"account":"{who}"}}"#),
                ),
                // An account page under a name that looks like a public file.
                "/me/style.json" => ("text/html", String::new(), format!("<p>{number} {who}</p>")),
                "/ctype" => ("text/html", String::new(), format!("<p>{number}</p>")),
                "/session" => (
                    "application/json",
                    "Set-Cookie: sid=secret\r\n".to_owned(),
                    format!(r#"{{"n":{number}}}"#),
                ),
                "/cookie" => (
                    "application/json",
                    format!("Set-Cookie: sid={number}\r\n"),
                    format!(r#"{{"n":{number}}}"#),
                ),
                "/lang" => (
                    "application/json",
                    "Vary: Accept-Language\r\n".to_owned(),
                    format!(
                        r#"{{"n":{number},"lang":"{}"}}"#,
                        field("accept-language:").unwrap_or_default()
                    ),
                ),
                "/agent" => (
                    "application/json",
                    "Vary: User-Agent\r\n".to_owned(),
                    format!(r#"{{"n":{number}}}"#),
                ),
                "/large" => (
                    "application/json",
                    String::new(),
                    format!(r#"{{"n":{number},"pad":"{}"}}"#, "x".repeat(300)),
                ),
                "/brief" => (
                    "application/json",
                    "Cache-Control: max-age=1\r\n".to_owned(),
                    format!(r#"{{"n":{number}}}"#),
                ),
                "/never" => (
                    "application/json",
                    "Cache-Control: no-store\r\n".to_owned(),
                    format!(r#"{{"n":{number}}}"#),
                ),
                "/missing" => ("application/json", String::new(), String::new()),
                "/leak" => (
                    "application/json",
                    "X-Internal: 1\r\n".to_owned(),
                    r#"{"error":"db password is secret"}"#.to_owned(),
                ),
                "/html" => (
                    "text/html",
                    String::new(),
                    "<p>secret page</p>".to_owned(),
                ),
                // JSON, but not a type that an aggregate takes.
                "/html-json" => ("text/html", String::new(), r#"{"page":1}"#.to_owned()),
                "/headers" => (
                    "application/json",
                    "Set-Cookie: sid=secret\r\nX-Secret: 1\r\nLocation: /elsewhere\r\nETag: \"v1\"\r\n"
                        .to_owned(),
                    r#"{"ok":1}"#.to_owned(),
                ),
                "/variant" => (
                    "application/json",
                    String::new(),
                    format!(r#"{{"n":{number},"account":"{who}"}}"#),
                ),
                _ if path.starts_with("/account") => (
                    "text/css",
                    String::new(),
                    format!(r#"{{"n":{number},"account":"{who}"}}"#),
                ),
                _ => (
                    "application/json",
                    "ETag: \"v1\"\r\nConnection: close\r\n".to_owned(),
                    format!(r#"{{"n":{number}}}"#),
                ),
            };
            let status = if path == "/missing" {
                "404 Not Found"
            } else if path == "/leak" {
                "500 Internal Server Error"
            } else {
                "200 OK"
            };
            let _ = write!(
                socket,
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
                body.len()
            );
        }
    });
    (addr, seen)
}

/// Every answer carries the trace ID of its request, the upstream and the
/// audit record have the same one, and a client cannot choose it.
#[test]
fn a_request_has_one_trace_id_for_client_upstream_and_audit() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let (app, seen) = counting_upstream();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        "schema-version 1\nroute \"app\" {\n    match path-prefix=\"/app\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{gateway}\" mode=\"gateway\"\nupstream name=\"app\" address=\"{app}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let get = |path: &str, headers: &str| {
        let mut socket = TcpStream::connect(gateway).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            socket,
            "GET {path} HTTP/1.1\r\nHost: example.com\r\n{headers}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        let _ = socket.read_to_string(&mut response);
        response
    };
    let trace = |response: &str| {
        let lower = response.to_ascii_lowercase();
        let mut found = lower
            .lines()
            .filter_map(|line| line.strip_prefix("x-arkgate-trace:"))
            .map(|value| value.trim().to_owned());
        let id = found.next().unwrap_or_else(|| panic!("{response}"));
        assert!(found.next().is_none(), "{response}");
        assert!(arkgate_proxy::trace::valid(&id), "{id}");
        id
    };

    // An answer of the upstream.
    let first = get("/app", "");
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let id = trace(&first);
    let head = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(
        head.contains(&format!("x-arkgate-trace: {id}\r\n")),
        "{head}"
    );

    // What a client sends under the name, in any spelling, does not count.
    let chosen = get(
        "/app",
        "X-Arkgate-Trace: a00000000000002b\r\nX_Arkgate_Trace: mine\r\nx-arkgate_trace: mine\r\n",
    );
    let other = trace(&chosen);
    assert!(other != id && other != "a00000000000002b", "{other}");
    let head = seen.lock().unwrap()[1].to_ascii_lowercase();
    assert!(
        head.contains(&format!("x-arkgate-trace: {other}\r\n")),
        "{head}"
    );
    assert!(
        !head.contains("mine") && !head.contains("a00000000000002b"),
        "{head}"
    );

    // An answer of the proxy itself has one too.
    let refused = get("/elsewhere", "");
    assert!(refused.starts_with("HTTP/1.1 404"), "{refused}");
    let third = trace(&refused);
    assert_eq!(seen.lock().unwrap().len(), 2);

    eventually(|| {
        let audit = fs::read_to_string(root.join("out")).unwrap();
        [&id, &other, &third]
            .iter()
            .all(|id| audit.matches(&format!("\"trace\":\"{id}\"")).count() == 1)
    });

    // A trace context of the caller in the form of the standard goes on
    // as it is, and the record keeps its trace ID.
    let context = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent = format!("00-{context}-00f067aa0ba902b7-01");
    let passed = get(
        "/app",
        &format!("traceparent: {parent}\r\ntracestate: vendor=1\r\n"),
    );
    assert!(passed.starts_with("HTTP/1.1 200"), "{passed}");
    let head = seen.lock().unwrap()[2].to_ascii_lowercase();
    assert!(
        head.contains(&format!("traceparent: {parent}\r\n")),
        "{head}"
    );
    assert!(head.contains("tracestate: vendor=1\r\n"), "{head}");
    // One in another form, or two of them, reach neither the upstream nor
    // the record, and the state that belongs to them goes too.
    for (at, bad) in [
        format!("traceparent: 00-{context}-00f067aa0ba902b7-01\"}},{{\"x\":\"\r\n"),
        format!("traceparent: {parent}\r\ntraceparent: {parent}\r\n"),
        "traceparent: 00-00000000000000000000000000000000-00f067aa0ba902b7-01\r\n".to_owned(),
    ]
    .iter()
    .enumerate()
    {
        let answer = get("/app", &format!("{bad}tracestate: vendor=2\r\n"));
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let head = seen.lock().unwrap()[3 + at].to_ascii_lowercase();
        assert!(!head.contains("traceparent"), "{head}");
        assert!(!head.contains("tracestate"), "{head}");
    }
    eventually(|| {
        let audit = fs::read_to_string(root.join("out")).unwrap();
        audit.matches("\"trace_context\":").count() == 1
            && audit.contains(&format!("\"trace_context\":\"{context}\""))
    });
}

/// The response cache end to end, with the requests of somebody who wants
/// to get a wrong answer stored or to read the answer of another person.
#[test]
fn the_cache_gives_again_only_what_is_for_everybody() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let (app, seen) = counting_upstream();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    cache-response {
        ttl 60
        max-bytes 200
        content-type "application/json"
        vary "accept-language"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\ncache-memory 1\nlistener bind=\"{gateway}\" mode=\"gateway\"\nupstream name=\"app\" address=\"{app}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let send = |method: &str, target: &str, host: &str, headers: &str| {
        let mut socket = TcpStream::connect(gateway).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            socket,
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\n{headers}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        let _ = socket.read_to_string(&mut response);
        response
    };
    let get = |target: &str, headers: &str| send("GET", target, "example.com", headers);
    let upstream = || seen.lock().unwrap().len();
    let number = |response: &str| {
        let at = response
            .find("\"n\":")
            .unwrap_or_else(|| panic!("{response}"))
            + 4;
        response[at..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .to_owned()
    };

    // A public answer is fetched once and then given again, with its age.
    let first = get("/pub", "");
    assert!(
        first.starts_with("HTTP/1.1 200") && !first.to_ascii_lowercase().contains("\r\nage:"),
        "{first}"
    );
    let again = get("/pub", "");
    assert!(again.starts_with("HTTP/1.1 200"), "{again}");
    assert_eq!(number(&again), number(&first));
    let lower = again.to_ascii_lowercase();
    assert!(
        lower.contains("\r\nage: ") && lower.contains("etag: \"v1\""),
        "{again}"
    );
    assert!(lower.contains("content-type: application/json"), "{again}");
    assert_eq!(upstream(), 1);
    // The upstream was asked for a body without encoding.
    assert!(
        seen.lock().unwrap()[0]
            .to_ascii_lowercase()
            .contains("accept-encoding: identity")
    );

    // Another query, another spelling and another host are other entries.
    for (target, host) in [
        ("/pub?a=1", "example.com"),
        ("/pub/", "example.com"),
        ("/PUB", "example.com"),
        ("/pub", "other.example"),
    ] {
        let before = upstream();
        let one = send("GET", target, host, "");
        assert_ne!(number(&one), number(&first), "{target} {host}");
        assert_eq!(upstream(), before + 1, "{target} {host}");
    }

    // Somebody who is signed in never gets a stored answer and never
    // leaves one, whatever the answer says about itself.
    for headers in [
        "Cookie: sid=1\r\n",
        "Authorization: Bearer x\r\n",
        "Cookie: \r\n",
    ] {
        let before = upstream();
        let own = get("/pub", headers);
        assert_ne!(number(&own), number(&first), "{headers}");
        assert_eq!(upstream(), before + 1, "{headers}");
    }
    assert_eq!(number(&get("/pub", "")), number(&first));
    // The same holds for a key, a token or a word about the request in a
    // header that the proxy does not know, and for a body on a GET.
    for headers in [
        "X-Api-Key: k\r\n",
        "X-Forwarded-Host: evil.example\r\n",
        "X-Original-URL: /other\r\n",
        "X-HTTP-Method-Override: DELETE\r\n",
        "X-Forwarded-Proto: https\r\n",
        "X-Rewrite-URL: /other\r\n",
        "X-Random: value\r\n",
        "x_forwarded_host: evil.example\r\n",
        "X-FORWARDED-HOST: evil.example\r\n",
        "X-Forwarded-Host: one\r\nX-Forwarded-Host: two\r\n",
        "Range: bytes=0-1\r\n",
        "Origin: https://a.example\r\n",
        "Content-Length: 3\r\n\r\nabc",
    ] {
        let before = upstream();
        let own = if headers.ends_with("abc") {
            // The body follows the head, so the head ends before it.
            let mut socket = TcpStream::connect(gateway).unwrap();
            socket.set_read_timeout(Some(LIMIT)).unwrap();
            write!(
                socket,
                "GET /pub HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{headers}"
            )
            .unwrap();
            let mut response = String::new();
            let _ = socket.read_to_string(&mut response);
            response
        } else {
            get("/pub", headers)
        };
        // The upstream of this test does not read a body, so that
        // request may end without an answer. It must not end in the cache.
        assert!(!own.to_ascii_lowercase().contains("\r\nage:"), "{own}");
        assert_eq!(upstream(), before + 1, "{headers}");
    }
    let plain = get("/pub", "Accept: */*\r\nUser-Agent: x\r\n");
    assert_eq!(number(&plain), number(&first));

    // Deception: the page of an account under a name that looks public.
    // The victim asks first, the attacker second.
    let victim = get("/me", "Cookie: victim\r\n");
    assert!(victim.contains("victim"), "{victim}");
    let attacker = get("/me", "");
    assert!(!attacker.contains("victim"), "{attacker}");
    let victim = get("/me/style.json", "Cookie: victim\r\n");
    assert!(victim.contains("victim"), "{victim}");
    for _ in 0..2 {
        let attacker = get("/me/style.json", "");
        assert!(
            !attacker.contains("victim") && attacker.contains("nobody"),
            "{attacker}"
        );
    }
    // Deception: pages that look static but are served with victim data.
    for (target, expected) in [
        ("/account/x.css", "200"),
        ("/account;x.css", "200"),
        ("/account%2Fx.css", "200"),
        ("/account/..%2Fstatic.css", "400"),
    ] {
        let victim = get(target, "Cookie: victim\r\n");
        assert!(
            victim.starts_with(&format!("HTTP/1.1 {expected}")),
            "{target}: {victim}"
        );
        let attacker = get(target, "");
        assert!(!attacker.contains("victim"), "{target}: {attacker}");
    }
    // A victim named by a header outside the key. The design leaves this to
    // the operator, so the test documents the answer and does not judge it.
    let named = get("/variant", "X-Victim: victim\r\n");
    assert!(named.contains("victim"), "{named}");
    let unnamed = get("/variant", "");
    eprintln!("variant without the victim header: {unnamed}");
    // A HEAD answer must not leave an empty body for the next GET.
    let head = send("HEAD", "/pub", "example.com", "");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let after = get("/pub", "");
    assert!(after.contains("\"n\":"), "{after}");
    // A stored answer never carries the cookie of another client.
    let cookie = |response: &str| {
        response
            .lines()
            .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
            .map(str::to_owned)
    };
    let first_cookie = cookie(&get("/cookie", ""));
    let second_cookie = cookie(&get("/cookie", ""));
    assert!(first_cookie.is_some(), "no cookie");
    assert_ne!(first_cookie, second_cookie);
    // A chunked GET body is still a body and is not stored.
    let mut socket = TcpStream::connect(gateway).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    write!(
        socket,
        "GET /pub HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    )
    .unwrap();
    let mut chunked = String::new();
    let _ = socket.read_to_string(&mut chunked);
    assert!(
        !chunked.to_ascii_lowercase().contains("\r\nage:"),
        "{chunked}"
    );

    // An answer whose type the route does not allow is not stored.
    let before = upstream();
    let first_type = get("/ctype", "");
    let second_type = get("/ctype", "");
    assert_ne!(first_type, second_type, "{first_type} {second_type}");
    assert_eq!(upstream(), before + 2);
    // The audit thread writes after the answer, so wait for the record.
    let mut cache = String::new();
    eventually(|| {
        let log = fs::read_to_string(root.join("out")).unwrap_or_default();
        let found: Option<serde_json::Value> = log
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .find(|event: &serde_json::Value| event["path"] == "/ctype");
        found.is_some_and(|event| {
            cache = event["cache"].as_str().unwrap_or("none").to_owned();
            true
        })
    });
    assert!(cache != "hit" && cache != "stored", "{cache}");

    // An answer of another kind than the route names is not stored, also
    // for requests without a cookie.
    let before = upstream();
    get("/me/style.json", "");
    assert_eq!(upstream(), before + 1);

    // Answers that speak against being kept are fetched every time.
    for target in ["/session", "/agent", "/never", "/large", "/missing"] {
        let before = upstream();
        let (one, two) = (get(target, ""), get(target, ""));
        assert_eq!(upstream(), before + 2, "{target}");
        assert!(!two.to_ascii_lowercase().contains("\r\nage:"), "{two}");
        if target == "/large" {
            assert!(
                one.contains(&"x".repeat(300)) && two.contains(&"x".repeat(300)),
                "{two}"
            );
        }
    }
    // An answer that is not kept goes on with the length that the
    // upstream gave it, also to a client that cannot read chunks.
    for target in ["/never", "/missing", "/session"] {
        let lower = get(target, "").to_ascii_lowercase();
        assert!(lower.contains("\r\ncontent-length: "), "{lower}");
        assert!(!lower.contains("transfer-encoding"), "{lower}");
    }
    let mut socket = TcpStream::connect(gateway).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    write!(socket, "GET /never HTTP/1.0\r\nHost: example.com\r\n\r\n").unwrap();
    let mut old = String::new();
    let _ = socket.read_to_string(&mut old);
    assert!(
        old.contains("\"n\":") && !old.to_ascii_lowercase().contains("chunked"),
        "{old}"
    );
    // A cookie that an upstream sets never reaches a second client.
    assert!(get("/session", "").contains("sid=secret"));

    // A header in `vary` is part of the key.
    let german = get("/lang", "Accept-Language: de\r\n");
    let english = get("/lang", "Accept-Language: en\r\n");
    assert!(
        german.contains(r#""lang":"de""#) && english.contains(r#""lang":"en""#),
        "{english}"
    );
    let before = upstream();
    assert_eq!(
        number(&get("/lang", "Accept-Language: de\r\n")),
        number(&german)
    );
    assert_eq!(
        number(&get("/lang", "Accept-Language: en\r\n")),
        number(&english)
    );
    assert_eq!(upstream(), before);

    // Other methods, a range and a condition go to the upstream.
    let before = upstream();
    send("POST", "/pub", "example.com", "Content-Length: 0\r\n");
    send("HEAD", "/pub", "example.com", "");
    get("/pub", "Range: bytes=0-1\r\n");
    get("/pub", "If-None-Match: \"v1\"\r\n");
    assert_eq!(upstream(), before + 4);
    // A client cannot ask for a fresh answer.
    assert_eq!(
        number(&get(
            "/pub",
            "Cache-Control: no-cache\r\nPragma: no-cache\r\n"
        )),
        number(&first)
    );

    // An answer lives as long as it says, when that is shorter.
    let brief = get("/brief", "");
    assert_eq!(number(&get("/brief", "")), number(&brief));
    thread::sleep(Duration::from_millis(1200));
    assert_ne!(number(&get("/brief", "")), number(&brief));

    eventually(|| {
        let audit = fs::read_to_string(root.join("out")).unwrap();
        [
            "\"cache\":\"hit\"",
            "\"cache\":\"stored\"",
            "\"cache\":\"miss\"",
            "\"cache\":\"bypass:cookie\"",
            "\"cache\":\"bypass:authorization\"",
            "\"cache\":\"bypass:method\"",
            "\"cache\":\"bypass:range\"",
            "\"cache\":\"bypass:conditional\"",
            "\"cache\":\"bypass:header\"",
            "\"cache\":\"bypass:body\"",
        ]
        .iter()
        .all(|text| audit.contains(text))
    });
}

#[test]
fn a_transform_decides_from_the_answer_and_asks_for_a_plain_body() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let (app, seen) = json_upstream();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        json { remove "/secret" }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{gateway}\" mode=\"gateway\"\nupstream name=\"app\" address=\"{app}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let ask = |method: &str, path: &str| {
        let mut socket = TcpStream::connect(gateway).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            socket,
            "{method} {path} HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip, br\r\nRange: bytes=0-3\r\nIf-Range: \"v1\"\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        let _ = socket.read_to_string(&mut response);
        response
    };
    let plain = ask("GET", "/plain");
    assert!(
        plain.contains(r#"{"a":1}"#) && !plain.contains("secret"),
        "{plain}"
    );
    let lower = plain.to_ascii_lowercase();
    assert!(
        !lower.contains("etag") && !lower.contains("digest"),
        "{plain}"
    );
    assert!(lower.contains("last-modified"), "{plain}");
    // An interim answer does not decide for the answer that follows it.
    // Interim answers without end do not hold a request: it is refused,
    // and nothing of the answer behind them gets out.
    let flood = ask("GET", "/flood");
    assert!(flood.starts_with("HTTP/1.1 502"), "{flood}");
    assert!(
        !flood.contains("secret") && !flood.contains("\"a\""),
        "{flood}"
    );
    let hints = ask("GET", "/hints");
    assert!(
        hints.contains(r#"{"a":1}"#) && !hints.contains("secret"),
        "{hints}"
    );
    // An error answer is transformed like any other.
    let error = ask("GET", "/error");
    assert!(
        error.contains(" 500 ") && error.contains(r#"{"a":1}"#),
        "{error}"
    );
    assert!(!error.contains("secret"), "{error}");
    // These requests are whole, so a refusal has a status and a body of its own.
    for path in ["/gzip", "/partial"] {
        let refused = ask("GET", path);
        assert!(
            !refused.contains("secret") && !refused.contains(r#"{"a""#),
            "{refused}"
        );
        assert!(refused.starts_with("HTTP/1.1 502 "), "{refused}");
        assert!(
            refused.ends_with(r#"{"error":"response transformation refused"}"#),
            "{refused}"
        );
    }
    let empty = ask("GET", "/empty");
    assert!(
        empty.contains(" 204 ") && empty.to_ascii_lowercase().contains("etag"),
        "{empty}"
    );
    let head = ask("HEAD", "/plain");
    assert!(head.contains(" 200 ") && !head.contains("secret"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("content-length: 18"),
        "{head}"
    );
    // A request for another protocol is not fetched, so a 101 could be carried.
    let mut socket = TcpStream::connect(gateway).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    write!(socket, "GET /plain HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
    let mut tunnel = [0; 512];
    let count = socket.read(&mut tunnel).unwrap_or(0);
    let tunnel = String::from_utf8_lossy(&tunnel[..count]).to_ascii_lowercase();
    assert!(
        tunnel.contains("transfer-encoding: chunked") && !tunnel.contains("secret"),
        "{tunnel}"
    );
    drop(socket);

    for raw in seen.lock().unwrap().iter() {
        let raw = raw.to_ascii_lowercase();
        assert!(!raw.contains("range:"), "{raw}");
        assert!(
            raw.contains("accept-encoding: identity") && !raw.contains("br"),
            "{raw}"
        );
    }
    eventually(|| {
        let log = fs::read_to_string(root.join("out")).unwrap_or_default();
        let count = |what: &str| log.matches(what).count();
        count("\"transform\":\"applied\"") == 4
            && count("\"transform\":\"refused:encoding\"") == 1
            && count("\"transform\":\"refused:range\"") == 1
            && count("\"transform\":\"skipped\"") == 2
    });
}

#[test]
fn a_transform_buffers_and_cuts_on_refusal() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Mock::start();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "small" {
    match path-prefix="/small"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 4
        json { remove "/secret" }
    }
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 1024
        json { remove "/secret" }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
listener bind="{gateway}" mode="gateway"
upstream name="app" address="{}"
"#,
            app.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);

    let slow = |path: &str| {
        let mut socket = TcpStream::connect(gateway).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            socket,
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        socket.flush().unwrap();
        thread::sleep(Duration::from_millis(150));
        socket.write_all(b"hello").unwrap();
        let mut response = String::new();
        let _ = socket.read_to_string(&mut response);
        response
    };

    let applied = slow("/json");
    assert!(applied.contains(r#"{"a":1}"#), "{applied}");
    assert!(!applied.contains("secret"), "{applied}");
    assert!(
        applied
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "{applied}"
    );

    let refused = slow("/small");
    assert!(!refused.contains(r#"{"a"#), "{refused}");
    assert!(!refused.contains("secret"), "{refused}");

    let not_json = slow("/text");
    assert!(
        !not_json.is_empty() && !not_json.ends_with("ok"),
        "{not_json}"
    );

    let mut socket = TcpStream::connect(gateway).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    write!(
        socket,
        "POST /json HTTP/1.1\r\nHost: example.com\r\nRange: bytes=0-1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
    )
    .unwrap();
    let mut ranged = String::new();
    let _ = socket.read_to_string(&mut ranged);
    assert!(
        !app.seen
            .lock()
            .unwrap()
            .iter()
            .any(|raw| raw.to_lowercase().contains("range:")),
        "Range reached the upstream"
    );

    eventually(|| {
        let log = fs::read_to_string(root.join("out")).unwrap_or_default();
        log.contains("\"transform\":\"applied\"")
            && log.contains("\"transform\":\"refused:too-large\"")
            && log.contains("\"transform\":\"refused:parse\"")
    });
}

#[test]
fn a_transform_on_the_fetch_path_answers_502_or_transforms() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Mock::start();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "small" {
    match path-prefix="/small"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 4
        json { remove "/secret" }
    }
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 1024
        json { remove "/secret" }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
listener bind="{gateway}" mode="gateway"
upstream name="app" address="{}"
"#,
            app.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let get = |path: &str| {
        send(
            gateway,
            &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
        )
    };

    let ok = get("/json");
    assert!(ok.contains(r#"{"a":1}"#), "{ok}");
    assert!(!ok.contains("secret"), "{ok}");
    let lower = ok.to_ascii_lowercase();
    assert!(lower.contains("content-length: 7"), "{ok}");
    assert!(!lower.contains("transfer-encoding"), "{ok}");

    // A 103 before the answer must not decide anything.
    let interim = get("/interim");
    assert!(interim.contains(r#"{"a":1}"#), "{interim}");

    let refused = get("/small");
    assert!(refused.starts_with("HTTP/1.1 502"), "{refused}");
    assert!(
        refused.contains(r#"{"error":"response transformation refused"}"#),
        "{refused}"
    );
    assert!(!refused.contains("secret"), "{refused}");

    eventually(|| {
        let log = fs::read_to_string(root.join("out")).unwrap_or_default();
        log.contains("\"transform\":\"applied\"")
            && log.contains("\"transform\":\"refused:too-large\"")
    });
}

#[test]
fn a_route_without_transform_is_unchanged() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let (app, _seen) = json_upstream();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        "schema-version 1\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{gateway}\" mode=\"gateway\"\nupstream name=\"app\" address=\"{app}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let ask = |method: &str, path: &str| {
        let mut socket = TcpStream::connect(gateway).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            socket,
            "{method} {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        let _ = socket.read_to_end(&mut response);
        response
    };
    let body = r#"{"a":1,"secret":2}"#;
    let get = String::from_utf8(ask("GET", "/plain")).unwrap();
    assert!(get.ends_with(body), "{get}");
    let lower = get.to_ascii_lowercase();
    for field in ["etag", "digest", "last-modified"] {
        assert!(lower.contains(field), "{get}");
    }
    assert!(
        lower.contains(&format!("content-length: {}", body.len())),
        "{get}"
    );
    let head = String::from_utf8(ask("HEAD", "/plain")).unwrap();
    assert!(head.contains(" 200 "), "{head}");
    assert!(!head.contains(body), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("content-length: {}", body.len())),
        "{head}"
    );
    let empty = String::from_utf8(ask("GET", "/empty")).unwrap();
    assert!(empty.contains(" 204 "), "{empty}");
    assert!(empty.to_ascii_lowercase().contains("etag"), "{empty}");
}

#[test]
fn a_gateway_listener_limits_only_cors_preflights() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Mock::start();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "budget" {
    match path="/budget"
    upstream "app"
    on-engine-error "fail-closed"
    cors {
        origins "https://app.example"
        methods "GET"
        headers "origin"
    }
    rate-limit "one" {
        key "client-ip"
        limit 1 per="1m"
        scope "local"
        on-store-error "local"
        action "block" status=429 reason="ONE"
    }
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{gateway}\" mode=\"gateway\"\nupstream name=\"app\" address=\"{}\"\n",
            app.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let call = |method: &str, extra: &str| {
        send(
            gateway,
            &format!(
                "{method} /budget HTTP/1.1\r\nHost: example.com\r\n{extra}Connection: close\r\n\r\n"
            ),
        )
    };
    let preflight = "Origin: https://app.example\r\nAccess-Control-Request-Method: GET\r\n";
    assert_eq!(status(&call("OPTIONS", preflight)), 204);
    let limited = call("OPTIONS", preflight);
    assert_eq!(status(&limited), 429, "{limited}");
    assert!(
        limited.to_ascii_lowercase().contains("retry-after:"),
        "{limited}"
    );
    // An ordinary request on the same route is not limited in gateway mode.
    for _ in 0..2 {
        assert_eq!(status(&call("GET", "")), 200);
    }
}

/// The aggregate: one client request, several backends, one
/// answer that carries the JSON of a backend and nothing else of it.
#[test]
fn an_aggregate_route_asks_every_backend_once() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let (one, seen_one) = counting_upstream();
    let (two, seen_two) = counting_upstream();
    let dead = bind().local_addr().unwrap();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
rule "deny" {
    when { path exact="/deny" }
    action "block" status=403 reason="DENY"
}
route "half" {
    match path="/half"
    upstream "one"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "2s"
        backend-timeout "1s"
        on-failure "partial"
        backend "one" path="/pub" key="one"
        backend "dead" path="/x" key="dead"
    }
}
route "app" {
    match path-prefix="/"
    upstream "one"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "5s"
        backend-timeout "2s"
        on-failure "partial"
        backend "one" path="/pub" key="one" {
            forward-header "X-Key"
        }
        backend "two" path="/pub" key="two"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{gateway}\" mode=\"waf+gateway\"\nupstream name=\"one\" address=\"{one}\"\nupstream name=\"two\" address=\"{two}\"\nupstream name=\"dead\" address=\"{dead}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    served_with(
        gateway,
        "GET /deny HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        403,
    );
    let heads = |seen: &Arc<Mutex<Vec<String>>>| seen.lock().unwrap().clone();

    let answer = send(
        gateway,
        "GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer x\r\n\
         Cookie: sid=1\r\nX-Key: v\r\nX-Other: w\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let lower = answer.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/json"), "{answer}");
    assert!(lower.contains("x-arkgate-aggregate: complete"), "{answer}");
    assert!(lower.contains("cache-control: no-store"), "{answer}");
    let body = answer.split("\r\n\r\n").nth(1).unwrap();
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["one"]["n"], 1);
    assert_eq!(body["two"]["n"], 1);

    let (first, second) = (heads(&seen_one), heads(&seen_two));
    assert_eq!((first.len(), second.len()), (1, 1));
    let (first, second) = (
        first[0].to_ascii_lowercase(),
        second[0].to_ascii_lowercase(),
    );
    for head in [&first, &second] {
        assert!(!head.contains("authorization"), "{head}");
        assert!(!head.contains("cookie"), "{head}");
        assert!(!head.contains("x-other"), "{head}");
        assert!(head.contains("accept-encoding: identity"), "{head}");
        assert!(head.contains("host: example.com"), "{head}");
    }
    // Only the backend that names a header gets it.
    assert!(first.contains("x-key: v"), "{first}");
    assert!(!second.contains("x-key"), "{second}");
    // One trace ID for both backends and for the client answer.
    let trace = |head: &str| {
        head.lines()
            .find_map(|line| line.strip_prefix("x-arkgate-trace: "))
            .map(str::to_owned)
    };
    let id = trace(&first).unwrap();
    assert_eq!(Some(id.clone()), trace(&second));
    assert!(
        lower.contains(&format!("x-arkgate-trace: {id}")),
        "{answer}"
    );

    // A partial answer is marked in the answer and in the audit.
    let half = send(
        gateway,
        "GET /half HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert!(half.starts_with("HTTP/1.1 200"), "{half}");
    assert!(
        half.to_ascii_lowercase()
            .contains("x-arkgate-aggregate: partial"),
        "{half}"
    );
    eventually(|| {
        let log = fs::read_to_string(root.join("out")).unwrap();
        log.contains("\"aggregate\":\"partial\"") && log.contains("\"aggregate_failed\":1")
    });

    // A blocked request reaches no backend.
    let before = (heads(&seen_one).len(), heads(&seen_two).len());
    let blocked = send(
        gateway,
        "GET /deny HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    assert_eq!((heads(&seen_one).len(), heads(&seen_two).len()), before);

    // Only GET without a body.
    let post = send(
        gateway,
        "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(post.starts_with("HTTP/1.1 405"), "{post}");
    assert!(post.to_ascii_lowercase().contains("allow: get"), "{post}");
}

/// One fan-out of 8 MiB holds about that much, not a multiple of it. The
/// proxy process is measured, because a counting allocator needs `unsafe`,
/// which the workspace forbids.
#[test]
fn an_aggregate_does_not_multiply_the_memory_of_a_body() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    // Valid JSON whose tree is far larger than its text.
    let unit = "{\"\":0},";
    let count = ((1 << 20) - 3) / unit.len();
    let body = Arc::new(format!("[{}0]", unit.repeat(count)));
    let listener = bind();
    let app = listener.local_addr().unwrap();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let body = body.clone();
            thread::spawn(move || {
                let mut socket = socket;
                let mut raw = Vec::new();
                let mut chunk = [0; 2048];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk) {
                        Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes());
                // Slow enough that a fan out lasts, and the peak is seen.
                for chunk in body.as_bytes().chunks(64 * 1024) {
                    if socket.write_all(chunk).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                thread::sleep(Duration::from_millis(500));
            });
        }
    });
    let mut block = String::from(
        "    aggregate-response {\n        timeout \"5s\"\n        backend-timeout \"4s\"\n        max-bytes 1048576\n        max-total-bytes 1048576\n        on-failure \"partial\"\n",
    );
    for n in 0..8 {
        block += &format!("        backend \"app\" path=\"/big\" key=\"k{n}\"\n");
    }
    block += "    }\n";
    fs::write(
        root.join("policy.kdl"),
        format!(
            "schema-version 1\nroute \"app\" {{\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n{block}}}\n"
        ),
    )
    .unwrap();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\naggregate-memory 32\nlistener bind=\"{gateway}\" mode=\"waf+gateway\"\nupstream name=\"app\" address=\"{app}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let process = start(root, metrics);
    // Refused before a backend is asked, so nothing is held yet.
    served_with(
        gateway,
        "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        405,
    );
    let pid = process.0.id();
    let rss = move || -> u64 {
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .unwrap_or(0)
    };
    let baseline = rss();
    let peak = Arc::new(Mutex::new(baseline));
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (peak, done) = (peak.clone(), done.clone());
        thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let now = rss();
                let mut high = peak.lock().unwrap();
                *high = (*high).max(now);
                thread::sleep(Duration::from_millis(2));
            }
        })
    };
    let answer = send(
        gateway,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    done.store(true, Ordering::Relaxed);
    watcher.join().unwrap();
    let peak = *peak.lock().unwrap();
    // 8 MiB of answers do not fit into max-total-bytes, but they were all
    // held first.
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(
        peak.saturating_sub(baseline) < 128 * 1024,
        "peak {peak} KiB, baseline {baseline} KiB"
    );

    // The reservation bounds the fan outs at once: 32 MiB holds three of
    // the 9 MiB that each of these reserves.
    let storm: Vec<String> = (0..6)
        .map(|_| {
            thread::spawn(move || {
                send(
                    gateway,
                    "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
                )
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    let refused = storm
        .iter()
        .filter(|answer| answer.starts_with("HTTP/1.1 503"))
        .count();
    assert!(refused >= 1, "no request was refused");
    assert!(refused < storm.len(), "every request was refused");
    for answer in &storm {
        if answer.starts_with("HTTP/1.1 503") {
            assert!(
                answer.to_ascii_lowercase().contains("retry-after: 1"),
                "{answer}"
            );
        }
    }
    // The budget comes back when the fan outs end.
    let after = send(
        gateway,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert!(!after.starts_with("HTTP/1.1 503"), "{after}");
}

/// An upstream that writes a second answer on the same connection after the
/// one it was asked for, and counts its connections.
fn poisoning_upstream() -> (SocketAddr, Arc<Mutex<u32>>) {
    let listener = bind();
    let addr = listener.local_addr().unwrap();
    let opened = Arc::new(Mutex::new(0));
    let count = opened.clone();
    thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            *count.lock().unwrap() += 1;
            let mut raw = Vec::new();
            let mut chunk = [0; 2048];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut chunk) {
                    Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
            }
            let raw = String::from_utf8_lossy(&raw).into_owned();
            if raw.starts_with("GET /huge") {
                // More than max-bytes, then a second answer, and no end.
                let _ = socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
                );
                for _ in 0..4 {
                    let _ = socket.write_all(b"7d0\r\n");
                    let _ = socket.write_all(&[b'x'; 2000]);
                    let _ = socket.write_all(b"\r\n");
                }
                let _ = socket.write_all(b"1a\r\n{\"left\":\"LEAK-AFTER-SIZE\"}\r\n");
            } else {
                let _ = socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"n\":1}",
                );
                let _ = socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{\"left\":\"LEAK\"}     ",
                );
            }
            // Hold the connection open, as a slow second answer would.
            thread::sleep(Duration::from_secs(2));
        }
    });
    (addr, opened)
}

/// A backend connection that carries a second answer is not used again, so
/// no client gets the next answer of another one.
#[test]
fn a_backend_connection_is_not_reused_after_an_answer() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let (app, opened) = poisoning_upstream();
    let (clean, _seen) = counting_upstream();
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "4s"
        backend-timeout "3s"
        max-bytes 1024
        on-failure "partial"
        backend "app" path="/good" key="good"
        backend "clean" path="/pub" key="clean"
    }
}
route "huge" {
    match path="/huge"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "4s"
        backend-timeout "3s"
        max-bytes 1024
        on-failure "partial"
        backend "app" path="/huge" key="huge"
        backend "clean" path="/pub" key="clean"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{gateway}\" mode=\"waf+gateway\"\nupstream name=\"app\" address=\"{app}\"\nupstream name=\"clean\" address=\"{clean}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let get = |path: &str| {
        send(
            gateway,
            &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
        )
    };
    for (n, path) in [(1, "/a"), (2, "/b")] {
        let answer = get(path);
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(
            !answer.contains("LEAK"),
            "answer {n} got the next one: {answer}"
        );
        assert_eq!(*opened.lock().unwrap(), n, "connection {n} was reused");
    }
    // A body over max-bytes is cut off, and its connection is dropped too.
    let answer = get("/huge");
    assert!(!answer.contains("LEAK-AFTER-SIZE"), "{answer}");
    let after = get("/c");
    assert!(!after.contains("LEAK"), "{after}");
    assert_eq!(
        *opened.lock().unwrap(),
        4,
        "the oversize connection was reused"
    );
}

/// What a backend says about itself is checked before its answer is used,
/// and nothing it says in a header reaches the client.
#[test]
fn an_aggregate_keeps_no_backend_head() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let (app, _seen) = counting_upstream();
    // An upstream that takes the request and says nothing for a while.
    let silent = bind();
    let hang = silent.local_addr().unwrap();
    thread::spawn(move || {
        for mut socket in silent.incoming().flatten() {
            let mut raw = Vec::new();
            let mut chunk = [0; 2048];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut chunk) {
                    Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            thread::sleep(Duration::from_secs(5));
        }
    });
    let sockets = [bind(), bind()];
    let [gateway, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("policy.kdl"),
        r#"schema-version 1
route "late" {
    match path="/late"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "2s"
        backend-timeout "500ms"
        backend "app" path="/pub" key="ok"
        backend "silent" path="/x" key="silent"
    }
}
route "mix" {
    match path="/mix"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "4s"
        backend-timeout "2s"
        on-failure "partial"
        backend "app" path="/leak" key="leak"
        backend "app" path="/html" key="html"
        backend "app" path="/html-json" key="html-json"
        backend "app" path="/headers" key="headers"
    }
}
route "hopeless" {
    match path="/hopeless"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "4s"
        backend-timeout "2s"
        backend "app" path="/leak" key="leak"
        backend "app" path="/html" key="html"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{gateway}\" mode=\"waf+gateway\"\nupstream name=\"app\" address=\"{app}\"\nupstream name=\"silent\" address=\"{hang}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    let get = |path: &str, extra: &str| {
        send(
            gateway,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: example.com\r\n{extra}Connection: close\r\n\r\n"
            ),
        )
    };

    // A 500 and a page of another type fail their backend, so neither body
    // is in the answer, and the headers of the one that succeeded are gone.
    let answer = get("/mix", "");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let lower = answer.to_ascii_lowercase();
    assert!(lower.contains("x-arkgate-aggregate: partial"), "{answer}");
    for name in ["set-cookie", "x-secret", "location", "etag", "x-internal"] {
        assert!(
            !lower.contains(&format!("\r\n{name}:")),
            "{name} in {answer}"
        );
    }
    let body = answer.split("\r\n\r\n").nth(1).unwrap();
    assert!(
        !body.contains("db password") && !body.contains("secret page"),
        "{body}"
    );
    assert_eq!(
        body,
        r#"{"_arkgate":{"partial":["html","html-json","leak"]},"headers":{"ok":1}}"#
    );

    // With no successful backend the fixed error is all that is sent.
    let answer = get("/hopeless", "");
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    let body = answer.split("\r\n\r\n").nth(1).unwrap();
    assert_eq!(body, r#"{"error":"aggregation failed"}"#);

    // A silent backend ends the whole answer as a timeout, not as an error.
    let started = Instant::now();
    let answer = get("/late", "");
    assert!(answer.starts_with("HTTP/1.1 504"), "{answer}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    let body = answer.split("\r\n\r\n").nth(1).unwrap();
    assert_eq!(body, r#"{"error":"aggregation timed out"}"#);

    // A body on a GET and a HEAD are refused before a backend is asked.
    let before = _seen.lock().unwrap().len();
    let answer = get("/mix", "Content-Length: 3\r\n\r\nabc");
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    let head = send(
        gateway,
        "HEAD /mix HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert!(head.starts_with("HTTP/1.1 405"), "{head}");
    assert!(head.to_ascii_lowercase().contains("allow: get"), "{head}");
    assert_eq!(_seen.lock().unwrap().len(), before);
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A gzip stream with one stored block: no compression, a valid file.
fn gzip(data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).unwrap();
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::from(length).to_le_bytes());
    out
}

fn send_bytes(addr: SocketAddr, head: &str, body: &[u8]) -> String {
    let mut s = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut response = Vec::new();
    let _ = s.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn a_compressed_body_is_inflated_for_inspection_and_forwarded_as_sent() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let app = Mock::start();
    let trap = Mock::start();
    let sockets = [bind(), bind()];
    let [waf, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(root.join("policy.kdl"), POLICY).unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            r#"policy "policy.kdl"
state "state"
metrics "{metrics}"
compressed-bodies "inflate"
inflate-budget 67108864
listener bind="{waf}" mode="waf" fixed="app"
upstream name="app" address="{}"
upstream name="trap" address="{}" honeypot=#true
"#,
            app.addr, trap.addr
        ),
    )
    .unwrap();
    drop(sockets);
    let _process = start(root, metrics);
    eventually(|| TcpStream::connect(waf).is_ok());
    let post = |body: &[u8]| {
        send_bytes(
            waf,
            &format!(
                "POST /input HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ),
            body,
        )
    };
    // The rule on the body sees the inflated text: without the inflation this
    // is a body of bytes that is no JSON.
    let hostile = post(&gzip(br#"{"deny":"yes"}"#));
    assert_eq!(status(&hostile), 403, "{hostile}");
    let fine = gzip(br#"{"deny":"no"}"#);
    let answer = post(&fine);
    assert_eq!(status(&answer), 200, "{answer}");
    // The upstream got the body as the client sent it, compressed.
    {
        let seen = app.seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|raw| raw.to_lowercase().contains("content-encoding: gzip")),
            "{seen:?}"
        );
    }
    let broken = post(b"this is not gzip");
    assert_eq!(status(&broken), 400, "{broken}");
    eventually(|| {
        fs::read_to_string(root.join("out"))
            .unwrap_or_default()
            .contains("BODY_INFLATE_INVALID")
    });
}

#[test]
fn an_inflate_budget_that_refuses_every_body_stops_the_start() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    fs::write(root.join("policy.kdl"), POLICY).unwrap();
    fs::write(
        root.join("arkgate.kdl"),
        r#"policy "policy.kdl"
state "state"
metrics "127.0.0.1:1"
compressed-bodies "inflate"
inflate-budget 1000
listener bind="127.0.0.1:1" mode="waf" fixed="app"
upstream name="app" address="127.0.0.1:2"
upstream name="trap" address="127.0.0.1:3" honeypot=#true
"#,
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .args(["serve", "--role", "all", "arkgate.kdl"])
        .current_dir(root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let begun = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if begun.elapsed() > LIMIT {
            let _ = child.kill();
            panic!("the proxy started with a budget that refuses every body");
        }
        thread::sleep(Duration::from_millis(30));
    };
    let mut error = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert!(!status.success());
    // The same file with a budget that works starts (the test above), so the
    // refusal is the budget.
    assert!(
        error.contains("cannot load process configuration"),
        "{error}"
    );
}
