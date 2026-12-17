//! Wire tests use only ephemeral loopback sockets and synthetic requests.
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
        max-inspect-time "1000ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    rule "body" {
        when { json "/deny" exact="yes" }
        action "block" status=403 reason="DENY_BODY"
    }
}
"#;

fn bind() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}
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
            for conn in listener.incoming() {
                let mut socket = conn.unwrap();
                if done.load(Ordering::Relaxed) {
                    break;
                }
                socket.set_read_timeout(Some(LIMIT)).unwrap();
                let mut reader = BufReader::new(&socket);
                let mut raw = String::new();
                loop {
                    if reader.read_line(&mut raw).unwrap() == 0 {
                        break;
                    }
                    if raw.ends_with("\r\n\r\n") {
                        break;
                    }
                }
                if raw.is_empty() {
                    continue;
                }
                let length = raw
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, v)| v.trim().parse::<usize>().unwrap());
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                raw.push_str(std::str::from_utf8(&body).unwrap());
                let extra = if raw.starts_with("GET /cors ") {
                    "Vary: Accept-Encoding\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Expose-Headers: X-Old\r\n"
                } else {
                    ""
                };
                seen.lock().unwrap().push(raw);
                write!(socket,"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n{extra}Set-Cookie: {MARK}\r\n\r\nok").unwrap();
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
        TcpStream::connect(metrics).is_ok()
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
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-Case: {id}\r\nAuthorization: {MARK}\r\nCookie: {MARK}\r\nX-Forwarded-For: 192.0.2.1\r\nCF-Connecting-IP: 192.0.2.1\r\nX-Arkgate-Client-IP: 192.0.2.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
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
    let events = local(metrics, "/events");
    let events = events.split_once("\r\n\r\n").unwrap().1;
    let events: Vec<serde_json::Value> = serde_json::from_str(events).unwrap();
    assert!(events.iter().any(|e| e["decision"] == "block"));
    assert!(events.iter().all(|e| e["decision"] != "allow"));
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
