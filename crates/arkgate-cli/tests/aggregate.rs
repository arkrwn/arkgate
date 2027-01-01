//! The aggregate route under attack. Every socket is an
//! ephemeral loopback one, and every request, answer and certificate is
//! synthetic.

// The HTTP/2 client belongs to `http2.rs`, which uses all of it.
#[allow(dead_code)]
mod h2wire;
mod ports;

use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    process::{Child, Command},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(10);
/// A value that must never reach a client. It is no secret of anybody.
const CANARY: &str = "SYNTHETIC_CANARY";
const FAILED: &str = r#"{"error":"aggregation failed"}"#;
const TIMED_OUT: &str = r#"{"error":"aggregation timed out"}"#;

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

/// Holds a backend answer until the test lets it go. It opens when the test
/// ends, so that no backend thread waits for a test that failed.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }

    fn wait(&self) {
        let closed = self.0.0.lock().unwrap();
        let _ = self
            .0
            .1
            .wait_timeout_while(closed, LIMIT * 4, |open| !*open)
            .unwrap();
    }
}

struct Opens(Gate);

impl Drop for Opens {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// One request as a backend got it.
struct Asked<'a> {
    path: &'a str,
}

/// A backend that the test writes. It keeps every request head with the
/// connection it came on, and its handler says whether the connection stays.
#[derive(Clone)]
struct Backend {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<(usize, String)>>>,
}

impl Backend {
    fn start(handler: impl Fn(&Asked, &mut TcpStream) -> bool + Send + Sync + 'static) -> Self {
        let listener = ports::bind();
        let backend = Self {
            addr: listener.local_addr().unwrap(),
            seen: Arc::default(),
        };
        let seen = backend.seen.clone();
        let handler = Arc::new(handler);
        thread::spawn(move || {
            for (conn, socket) in listener.incoming().flatten().enumerate() {
                let (seen, handler) = (seen.clone(), handler.clone());
                thread::spawn(move || {
                    let mut socket = socket;
                    socket.set_read_timeout(Some(LIMIT * 4)).unwrap();
                    let _ = socket.set_nodelay(true);
                    loop {
                        let mut raw = Vec::new();
                        let mut byte = [0];
                        while !raw.ends_with(b"\r\n\r\n") {
                            match socket.read(&mut byte) {
                                Ok(1) => raw.push(byte[0]),
                                _ => return,
                            }
                        }
                        let head = String::from_utf8_lossy(&raw).into_owned();
                        let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                        seen.lock().unwrap().push((conn, head.clone()));
                        if !handler(&Asked { path: &path }, &mut socket) {
                            return;
                        }
                    }
                });
            }
        });
        backend
    }

    /// A backend with one answer for every request.
    fn fixed(body: &'static str) -> Self {
        Self::start(move |_, socket| say(socket, &ok(body)))
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn heads(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter().map(|(_, head)| head.clone()).collect()
    }

    /// The connections that carried a request for this path, in order.
    fn conns(&self, path: &str) -> Vec<usize> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(_, head)| head.split(' ').nth(1) == Some(path))
            .map(|(conn, _)| *conn)
            .collect()
    }
}

fn say(socket: &mut TcpStream, text: &str) -> bool {
    socket.write_all(text.as_bytes()).is_ok()
}

/// A whole JSON answer on a connection that stays open.
fn ok(body: &str) -> String {
    answer_with("200 OK", "Content-Type: application/json\r\n", body)
}

fn answer_with(status: &str, fields: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{fields}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

const CHUNKED: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Gateway {
    dir: tempfile::TempDir,
    process: Mutex<Process>,
    addr: SocketAddr,
    metrics: SocketAddr,
}

impl Gateway {
    /// Starts a proxy with one listener. `listener` is what follows its
    /// address, `process` is lines of the process file, and a listener with
    /// a certificate gets a synthetic one.
    fn start(
        listener: &str,
        process: &str,
        policy: &str,
        upstreams: &[(&str, SocketAddr)],
    ) -> Self {
        let (dir, addr, metrics) = Self::files(listener, process, policy, upstreams);
        let mut process = Self::spawn(dir.path());
        let tls = listener.contains("cert=");
        // A listener that takes a connection does not serve it yet: a
        // request right after the start was reset by a proxy that was
        // alive. So the proxy is ready when each listener has answered,
        // the metrics one and then this one, which can be later. The path
        // is the one of no route, so no backend and no counter of an
        // aggregate sees the question.
        let ready = "GET /not-a-route HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        eventually(|| {
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "{}",
                fs::read_to_string(dir.path().join("err")).unwrap()
            );
            ask(metrics, ready).is_ok_and(|answer| answer.starts_with("HTTP/1.1 "))
                && if tls {
                    handshake(addr)
                } else {
                    ask(addr, ready).is_ok_and(|answer| answer.starts_with("HTTP/1.1 "))
                }
        });
        Self {
            dir,
            process: Mutex::new(process),
            addr,
            metrics,
        }
    }

    fn files(
        listener: &str,
        process: &str,
        policy: &str,
        upstreams: &[(&str, SocketAddr)],
    ) -> (tempfile::TempDir, SocketAddr, SocketAddr) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let sockets = [ports::bind(), ports::bind()];
        let [addr, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
        fs::write(root.join("policy.kdl"), policy).unwrap();
        if listener.contains("cert=") {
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
                .arg(root.join("key.pem"))
                .arg("-out")
                .arg(root.join("cert.pem"))
                .output()
                .unwrap();
            assert!(
                made.status.success(),
                "{}",
                String::from_utf8_lossy(&made.stderr)
            );
        }
        let mut file = format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n{process}listener bind=\"{addr}\" {listener}\n"
        );
        for (name, address) in upstreams {
            file += &format!("upstream name=\"{name}\" address=\"{address}\"\n");
        }
        fs::write(root.join("arkgate.kdl"), file).unwrap();
        drop(sockets);
        (dir, addr, metrics)
    }

    fn spawn(root: &std::path::Path) -> Process {
        let log = |name| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join(name))
                .unwrap()
        };
        Process(
            Command::new(env!("CARGO_BIN_EXE_arkgate"))
                .args(["serve", "--role", "all", "arkgate.kdl"])
                .current_dir(root)
                .stdout(log("out"))
                .stderr(log("err"))
                .spawn()
                .unwrap(),
        )
    }

    /// One request on a connection of its own, and the whole answer. A
    /// failure is shown with the state of the proxy and what it wrote.
    fn exchange(&self, addr: SocketAddr, raw: &str) -> String {
        ask(addr, raw).unwrap_or_else(|error| {
            let state = self.process.lock().unwrap().0.try_wait();
            let log = fs::read_to_string(self.dir.path().join("err")).unwrap_or_default();
            panic!("{addr}: {error}, the proxy is {state:?} and wrote: {log}")
        })
    }

    fn get(&self, path: &str, fields: &str) -> Reply {
        self.send(&format!(
            "GET {path} HTTP/1.1\r\nHost: example.com\r\n{fields}Connection: close\r\n\r\n"
        ))
    }

    fn send(&self, raw: &str) -> Reply {
        reply(self.exchange(self.addr, raw))
    }

    /// The value of one series, or 0 while it was never counted.
    fn metric(&self, series: &str) -> u64 {
        let text = self.exchange(
            self.metrics,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .map_or(0, |value| value.trim().parse().unwrap())
    }

    fn backends(&self, result: &str) -> u64 {
        self.metric(&format!(
            "arkgate_aggregate_backends_total{{result=\"{result}\"}}"
        ))
    }

    fn results(&self, result: &str) -> u64 {
        self.metric(&format!("arkgate_aggregate_total{{result=\"{result}\"}}"))
    }

    fn reserved(&self) -> u64 {
        self.metric("arkgate_aggregate_reserved_bytes")
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.dir.path().join("out")).unwrap()
    }
}

/// One request on a connection of its own, and everything that comes back.
fn ask(addr: SocketAddr, raw: &str) -> std::io::Result<String> {
    let mut socket = TcpStream::connect_timeout(&addr, LIMIT)?;
    socket.set_read_timeout(Some(LIMIT))?;
    socket.write_all(raw.as_bytes())?;
    let mut text = String::new();
    socket.read_to_string(&mut text)?;
    Ok(text)
}

/// Whether a whole TLS handshake with the listener works.
fn handshake(addr: SocketAddr) -> bool {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let Ok(mut tls) = SslConnector::builder(SslMethod::tls()) else {
        return false;
    };
    // The certificate is the synthetic one of this test.
    tls.set_verify(SslVerifyMode::NONE);
    let Ok(stream) = TcpStream::connect(addr) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(LIMIT));
    tls.build().connect("localhost", stream).is_ok()
}

struct Reply {
    status: u16,
    /// Names in lower case.
    fields: Vec<(String, String)>,
    body: String,
    raw: String,
}

impl Reply {
    fn all(&self, name: &str) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("no JSON: {}", self.raw))
    }
}

fn reply(raw: String) -> Reply {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("no answer: {raw:?}"));
    let fields = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Reply {
        status,
        fields,
        body: body.to_owned(),
        raw: raw.clone(),
    }
}

/// One aggregate route. `lines` are the lines of its block.
fn route(id: &str, path: &str, upstream: &str, lines: &[&str]) -> String {
    route_with(id, path, upstream, "", lines)
}

fn route_with(id: &str, path: &str, upstream: &str, extra: &str, lines: &[&str]) -> String {
    let block: String = lines
        .iter()
        .map(|line| format!("        {line}\n"))
        .collect();
    format!(
        "route \"{id}\" {{\n    match path=\"{path}\"\n    upstream \"{upstream}\"\n    on-engine-error \"fail-closed\"\n{extra}    aggregate-response {{\n{block}    }}\n}}\n"
    )
}

fn policy(routes: &[String]) -> String {
    format!("schema-version 1\n{}", routes.concat())
}

/// What an answer says about its backends: every key that is there holds
/// the answer of its own backend, every key that is not there is named by
/// the marker, and nothing else is in the object. `never` are keys of
/// backends that always fail. Gives the number of keys that are there.
///
/// It does not ask for a complete answer. Under load a backend can run into
/// its timeout, and that makes an answer partial, never wrong.
fn mapped(body: &Value, state: &str, expected: &[(&str, Value)], never: &[&str]) -> usize {
    let object = body
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {body}"));
    let mut absent: Vec<String> = never.iter().map(|key| (*key).to_owned()).collect();
    let mut present = 0;
    for key in never {
        assert!(object.get(*key).is_none(), "`{key}` is there: {body}");
    }
    for (key, value) in expected {
        match object.get(*key) {
            Some(found) => {
                assert_eq!(found, value, "`{key}` holds another answer: {body}");
                present += 1;
            }
            None => absent.push((*key).to_owned()),
        }
    }
    absent.sort();
    let marker: Vec<String> = match object.get("_arkgate") {
        Some(marker) => marker["partial"]
            .as_array()
            .unwrap_or_else(|| panic!("no list in the marker: {body}"))
            .iter()
            .map(|key| key.as_str().unwrap().to_owned())
            .collect(),
        None => Vec::new(),
    };
    assert_eq!(marker, absent, "the marker does not name what is absent");
    assert_eq!(
        object.len(),
        present + usize::from(!absent.is_empty()),
        "{body}"
    );
    assert_eq!(
        state,
        if absent.is_empty() {
            "complete"
        } else {
            "partial"
        },
        "{body}"
    );
    present
}

/// The answers finish in an order that the test sets, and it is never the
/// order of the block twice. A key still holds the answer of its backend.
///
/// The order is set by the backend and not by sleeping: each answer is
/// written when the one before it was. The check is `mapped`, which holds
/// for a partial answer too, so a backend that is cut by its timeout on a
/// loaded machine cannot fail this test. An earlier form asked for a
/// complete answer within two seconds and failed once under load.
#[test]
fn an_aggregate_keeps_a_key_with_its_backend() {
    struct Turns {
        round: u64,
        order: Vec<&'static str>,
        next: usize,
    }
    let turns = Arc::new((
        Mutex::new(Turns {
            round: 0,
            order: Vec::new(),
            next: 0,
        }),
        Condvar::new(),
    ));
    let app = {
        let turns = turns.clone();
        Backend::start(move |asked, socket| {
            if asked.path == "/broken" {
                let body = format!(r#"{{"who":"{CANARY}"}}"#);
                return say(
                    socket,
                    &answer_with(
                        "500 Internal Server Error",
                        "Content-Type: application/json\r\n",
                        &body,
                    ),
                );
            }
            let (lock, moved) = &*turns;
            let (mut turns, _) = moved
                .wait_timeout_while(lock.lock().unwrap(), LIMIT, |turns| {
                    turns.order.get(turns.next).copied() != Some(asked.path)
                })
                .unwrap();
            let body = format!(r#"{{"who":"{}","round":{}}}"#, asked.path, turns.round);
            let sent = say(socket, &ok(&body));
            // The proxy has this answer before the next one is written.
            thread::sleep(Duration::from_millis(80));
            turns.next += 1;
            moved.notify_all();
            sent
        })
    };
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                "timeout \"30s\"",
                "on-failure \"partial\"",
                "backend \"app\" path=\"/k0\" key=\"k0\"",
                "backend \"app\" path=\"/k1\" key=\"k1\"",
                "backend \"app\" path=\"/broken\" key=\"broken\"",
                "backend \"app\" path=\"/k2\" key=\"k2\"",
                "backend \"app\" path=\"/k3\" key=\"k3\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let orders = [
        ["/k3", "/k2", "/k1", "/k0"],
        ["/k1", "/k3", "/k0", "/k2"],
        ["/k0", "/k1", "/k2", "/k3"],
        ["/k2", "/k0", "/k3", "/k1"],
    ];
    let mut present = 0;
    for (round, order) in orders.iter().enumerate() {
        {
            let mut turns = turns.0.lock().unwrap();
            turns.round = round as u64;
            turns.order = order.to_vec();
            turns.next = 0;
        }
        let answer = gateway.get("/", "");
        assert_eq!(answer.status, 200, "{}", answer.raw);
        let expected: Vec<(&str, Value)> = ["k0", "k1", "k2", "k3"]
            .into_iter()
            .map(|key| (key, json!({"who": format!("/{key}"), "round": round})))
            .collect();
        let state = answer.all("x-arkgate-aggregate").join(",");
        present += mapped(&answer.json(), &state, &expected, &["broken"]);
        // The marker is the first member, before every key of a backend.
        assert!(answer.body.starts_with(r#"{"_arkgate":"#), "{}", answer.raw);
        assert!(!answer.raw.contains(CANARY), "{}", answer.raw);
    }
    // Not a rule about load: a test that never saw an answer shows nothing.
    assert!(present > 0);
}

/// Reads one HTTP/2 answer whole.
async fn whole(response: h2::client::ResponseFuture) -> (u16, http::HeaderMap, Vec<u8>) {
    let response = tokio::time::timeout(LIMIT * 4, response)
        .await
        .unwrap()
        .unwrap();
    let (parts, mut stream) = response.into_parts();
    let mut body = Vec::new();
    while let Some(chunk) = tokio::time::timeout(LIMIT, stream.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        let _ = stream.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
    }
    (parts.status.as_u16(), parts.headers, body)
}

const H2: &str =
    "mode=\"waf+gateway\" cert=\"cert.pem\" key=\"key.pem\" http2=#true http2-max-streams=200";

/// Many streams of one HTTP/2 connection run their fan-outs at once, and
/// the backend that is asked first answers last. No stream gets the answer
/// of another backend under a key, and a request with a body is refused
/// also when no header says that it has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregate_over_http2_keeps_a_key_with_its_backend() {
    let app = Backend::start(|asked, socket| {
        let delay = match asked.path {
            "/d0" => 150,
            "/d1" => 100,
            "/d2" => 50,
            _ => 0,
        };
        thread::sleep(Duration::from_millis(delay));
        say(socket, &ok(&format!(r#"{{"who":"{}"}}"#, asked.path)))
    });
    let gateway = Gateway::start(
        H2,
        "",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                "timeout \"30s\"",
                "on-failure \"partial\"",
                "backend \"app\" path=\"/d0\" key=\"d0\"",
                "backend \"app\" path=\"/d1\" key=\"d1\"",
                "backend \"app\" path=\"/d2\" key=\"d2\"",
                "backend \"app\" path=\"/d3\" key=\"d3\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let mut client = h2wire::Client::connect(gateway.addr).await;
    // 24 fan-outs are 96 connections to the backend at once. That is under
    // the 128 that its listener holds before it accepts them: with 160 a
    // whole fan-out was refused now and then, which is a 502 and says
    // nothing about the keys.
    let waiting: Vec<_> = (0..24).map(|_| client.start_get("/").unwrap()).collect();
    let expected: Vec<(&str, Value)> = ["d0", "d1", "d2", "d3"]
        .into_iter()
        .map(|key| (key, json!({"who": format!("/{key}")})))
        .collect();
    let mut present = 0;
    for response in waiting {
        let (status, headers, body) = whole(response).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let state = headers["x-arkgate-aggregate"].to_str().unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        present += mapped(&body, state, &expected, &[]);
    }
    assert!(present > 0);

    // A body in a DATA frame needs no header. It still makes the request
    // one with a body, and no backend is asked.
    let before = app.count();
    let answer = client.get_with_body("/", &[], b"hello").await;
    assert_eq!(answer.status, 400);
    assert_eq!(
        answer.body,
        br#"{"error":"aggregation takes no request body"}"#
    );
    assert_eq!(app.count(), before);
}

/// The byte budget is one for the process, so 90 streams of one HTTP/2
/// connection share it like 90 connections do. A megabyte holds five
/// fan-outs of 192 KiB, the other 85 are told to come back, and the budget
/// is whole again when the five have ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregate_over_http2_shares_the_byte_budget() {
    let gate = Gate::default();
    let _opens = Opens(gate.clone());
    let app = {
        let gate = gate.clone();
        Backend::start(move |_, socket| {
            gate.wait();
            say(socket, &ok(r#"{"n":1}"#))
        })
    };
    let gateway = Gateway::start(
        H2,
        "aggregate-memory 1\n",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                "timeout \"30s\"",
                "max-bytes 65536",
                "max-total-bytes 65536",
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"app\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let mut client = h2wire::Client::connect(gateway.addr).await;
    let waiting: Vec<_> = (0..90).map(|_| client.start_get("/").unwrap()).collect();
    // Every stream has its answer or its reservation before a backend
    // answers, so the numbers do not depend on how fast anything is.
    tokio::task::block_in_place(|| {
        eventually(|| gateway.results("refused") == 85);
        eventually(|| app.count() == 10);
        assert_eq!(gateway.reserved(), 5 * 3 * 65536);
    });
    gate.open();
    let (mut served, mut refused) = (0, 0);
    for response in waiting {
        let (status, headers, body) = whole(response).await;
        match status {
            200 => {
                served += 1;
                assert_eq!(body, br#"{"a":{"n":1},"b":{"n":1}}"#);
            }
            503 => {
                refused += 1;
                assert_eq!(headers["retry-after"], "1");
                assert_eq!(headers["cache-control"], "no-store");
                assert_eq!(body, br#"{"error":"aggregation is busy"}"#);
            }
            other => panic!("status {other}"),
        }
    }
    assert_eq!((served, refused), (5, 85));
    assert_eq!(app.count(), 10);
    tokio::task::block_in_place(|| eventually(|| gateway.reserved() == 0));
    let (status, _, _) = whole(client.start_get("/").unwrap()).await;
    assert_eq!(status, 200);
}

/// A client that leaves ends its fan-out and gives its reservation back,
/// while every backend still holds its answer and long before the timeout
/// of the route. The proxy learns it from Pingora on every system. A client
/// that only ends its sending half is taken as gone too.
#[test]
fn an_aggregate_gives_its_reservation_back_when_the_client_leaves() {
    let gate = Gate::default();
    let _opens = Opens(gate.clone());
    let app = {
        let gate = gate.clone();
        Backend::start(move |_, socket| {
            gate.wait();
            say(socket, &ok(r#"{"n":1}"#))
        })
    };
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                // Longer than this test waits, so that a reservation that
                // comes back early was not given back by the timeout.
                "timeout \"30s\"",
                "max-bytes 65536",
                "max-total-bytes 65536",
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"app\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    assert_eq!(gateway.reserved(), 0);
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut socket = TcpStream::connect(gateway.addr).unwrap();
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        clients.push(socket);
    }
    eventually(|| gateway.reserved() == 4 * 3 * 65536);
    eventually(|| app.count() == 8);
    // One ends its sending half and waits, the others go.
    let mut waits = clients.pop().unwrap();
    waits.set_read_timeout(Some(LIMIT)).unwrap();
    waits.shutdown(std::net::Shutdown::Write).unwrap();
    drop(clients);
    eventually(|| gateway.reserved() == 0);
    assert!(!*gate.0.0.lock().unwrap(), "a backend was let go");
    // Each is counted and written down as what it was.
    eventually(|| gateway.results("abandoned") == 4);
    eventually(|| {
        gateway
            .audit()
            .matches("\"aggregate\":\"abandoned\"")
            .count()
            == 4
    });
    assert_eq!(
        (gateway.results("failed"), gateway.results("applied")),
        (0, 0)
    );
    // Nothing was written to the one that waits.
    let mut rest = Vec::new();
    let _ = waits.read_to_end(&mut rest);
    assert!(rest.is_empty(), "{}", String::from_utf8_lossy(&rest));
    gate.open();
    // The budget is whole: a new client is served.
    assert_eq!(gateway.get("/", "").status, 200);
}

/// A stream of an HTTP/2 connection that is reset ends its fan-out too,
/// and its reservation comes back while the backends still hold. Without
/// that, streams that are opened and reset at once kept the whole budget
/// until the timeout of the route, and other clients got 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregate_stops_when_its_http2_stream_is_reset() {
    let gate = Gate::default();
    let _opens = Opens(gate.clone());
    let app = {
        let gate = gate.clone();
        Backend::start(move |_, socket| {
            gate.wait();
            say(socket, &ok(r#"{"n":1}"#))
        })
    };
    let gateway = Gateway::start(
        // The resets of this test are not the subject of that limit.
        &format!("{H2} http2-max-resets=1000"),
        "aggregate-memory 1\n",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                // Longer than this test waits.
                "timeout \"30s\"",
                "max-bytes 65536",
                "max-total-bytes 65536",
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"app\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let authority = format!("localhost:{}", gateway.addr.port());
    let fields = [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", authority.as_str()),
    ];
    const CANCEL: u32 = 8;
    let mut raw = h2wire::RawClient::connect(gateway.addr).await;
    // Five fan-outs are the whole budget, and each has asked its backends.
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(raw.request(&fields).await);
    }
    tokio::task::block_in_place(|| {
        eventually(|| gateway.reserved() == 5 * 3 * 65536);
        eventually(|| app.count() == 10);
    });
    for stream in held {
        raw.reset(stream, CANCEL).await;
    }
    tokio::task::block_in_place(|| {
        eventually(|| gateway.reserved() == 0);
        eventually(|| gateway.results("abandoned") == 5);
    });
    // The sequence of the review: 40 times a request and at once its reset.
    for _ in 0..40 {
        let stream = raw.request(&fields).await;
        raw.reset(stream, CANCEL).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // A client on another connection gets its reservation, the only one
    // that is left, and its answer.
    let mut client = h2wire::Client::connect(gateway.addr).await;
    let response = client.start_get("/").unwrap();
    tokio::task::block_in_place(|| eventually(|| gateway.reserved() == 3 * 65536));
    assert!(!*gate.0.0.lock().unwrap(), "a backend was let go");
    gate.open();
    let (status, _, body) = whole(response).await;
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"a":{"n":1},"b":{"n":1}}"#);
    tokio::task::block_in_place(|| {
        eventually(|| gateway.reserved() == 0);
        assert_eq!(gateway.results("applied"), 1);
        assert_eq!(gateway.results("failed"), 0);
        assert!(gateway.audit().contains("\"aggregate\":\"abandoned\""));
    });
}

/// A client that asks and does not read holds no reservation: the answer
/// is built and within its limit when the write starts, so the reservation
/// is given back before it, and other clients are served. The write has
/// the timeout of the route as its limit, after which the request is over.
///
/// Over HTTP/1.1 it depends on the buffers of the connection how much of
/// the answer the proxy can write to a client that reads nothing. On macOS
/// the megabyte of this test fits into them in about every second run,
/// and then nothing waits and this test shows nothing. The test after this
/// one does the same over HTTP/2, where the client decides how much it is.
#[test]
fn an_aggregate_does_not_wait_for_a_client_that_does_not_read() {
    let half: &'static str = Box::leak(format!("\"{}\"", "a".repeat(500_000)).into_boxed_str());
    let app = Backend::start(move |_, socket| say(socket, &ok(half)));
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        // One fan-out of this route is the whole budget.
        "aggregate-memory 3\n",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                // Also the limit of the write, and far from what the test
                // waits for the reservation.
                "timeout \"6s\"",
                "max-bytes 1048576",
                "max-total-bytes 1048576",
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"app\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let whole = format!(r#"{{"a":{half},"b":{half}}}"#);
    let mut lazy = TcpStream::connect(gateway.addr).unwrap();
    lazy.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    eventually(|| app.count() == 2);
    let asked = Instant::now();
    // The answer is on its way to a client that takes nothing of it, and
    // the next client is served, long before that write is given up.
    eventually(|| gateway.reserved() == 0);
    let answer = gateway.get("/", "");
    assert_eq!(answer.status, 200, "{}", answer.status);
    assert_eq!(answer.body.len(), whole.len());
    assert!(
        asked.elapsed() < Duration::from_secs(4),
        "the reservation came back with the end of the write"
    );
    // The request of the one that does not read ends without it.
    let complete = "\"aggregate\":\"complete\"";
    eventually(|| gateway.audit().matches(complete).count() == 2);
    // Where the answer did not fit into the buffers of the connection, the
    // proxy has closed it: what is left to read is less than the answer,
    // and it ends.
    lazy.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut got = Vec::new();
    let end = lazy.read_to_end(&mut got);
    if got.len() < whole.len() {
        let waited = end.as_ref().is_err_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
        });
        assert!(!waited, "the connection stayed open after {}", got.len());
    }
}

/// The same over HTTP/2, where it does not depend on a buffer: a client
/// that never opens its window gets the head and 65,535 bytes of a
/// megabyte. Its reservation is back at once, another client is served,
/// and at the timeout of the route the proxy gives the stream up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregate_does_not_wait_for_an_http2_client_that_gives_no_window() {
    let half: &'static str = Box::leak(format!("\"{}\"", "a".repeat(500_000)).into_boxed_str());
    let app = Backend::start(move |_, socket| say(socket, &ok(half)));
    let gateway = Gateway::start(
        H2,
        // One fan-out of this route is the whole budget.
        "aggregate-memory 3\n",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                // Also the limit of the write, and far from what the test
                // waits for the reservation.
                "timeout \"6s\"",
                "max-bytes 1048576",
                "max-total-bytes 1048576",
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"app\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let whole = format!(r#"{{"a":{half},"b":{half}}}"#);
    let authority = format!("localhost:{}", gateway.addr.port());
    // This client sends no WINDOW_UPDATE, for the stream or the connection.
    let mut lazy = h2wire::RawClient::connect(gateway.addr).await;
    lazy.request(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", authority.as_str()),
    ])
    .await;
    // The head says that the answer is ready. Its body cannot come.
    assert_eq!(lazy.read_event().await, h2wire::Event::Status(200));
    let ready = Instant::now();
    tokio::task::block_in_place(|| eventually(|| gateway.reserved() == 0));
    let mut other = h2wire::Client::connect(gateway.addr).await;
    let (status, _, body) = self::whole(other.start_get("/").unwrap()).await;
    assert_eq!(status, 200);
    assert_eq!(body.len(), whole.len());
    assert!(
        ready.elapsed() < Duration::from_secs(4),
        "the reservation came back with the end of the write"
    );
    // The request of the one that takes nothing ends without it, and its
    // stream is ended by the proxy.
    let complete = "\"aggregate\":\"complete\"";
    tokio::task::block_in_place(|| {
        eventually(|| gateway.audit().matches(complete).count() == 2);
    });
    let end = lazy.read_event().await;
    assert!(matches!(end, h2wire::Event::Reset(_)), "{end:?}");
}

/// A backend may send interim answers before its answer, 16 of them as the design says. With one more its answer is not read.
#[test]
fn an_aggregate_reads_at_most_16_interim_answers() {
    let good = Backend::fixed(r#"{"n":1}"#);
    let early = Backend::start(|asked, socket| {
        let count: usize = asked.path.trim_start_matches('/').parse().unwrap();
        let hints = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n";
        say(socket, &(hints.repeat(count) + &ok(r#"{"n":2}"#)))
    });
    let make = |id: &str, count: usize| {
        route(
            id,
            &format!("/{id}"),
            "good",
            &[
                "timeout \"9s\"",
                "backend \"good\" path=\"/ok\" key=\"good\"",
                &format!("backend \"early\" path=\"/{count}\" key=\"early\""),
            ],
        )
    };
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[make("none", 0), make("most", 16), make("more", 17)]),
        &[("good", good.addr), ("early", early.addr)],
    );
    for path in ["/none", "/most"] {
        let answer = gateway.get(path, "");
        assert_eq!(answer.status, 200, "{path}: {}", answer.raw);
        assert_eq!(answer.body, r#"{"early":{"n":2},"good":{"n":1}}"#);
        assert!(!answer.raw.contains("style.css"), "{}", answer.raw);
    }
    let answer = gateway.get("/more", "");
    assert_eq!(answer.status, 502, "{}", answer.raw);
    assert_eq!(answer.body, FAILED);
    assert_eq!(gateway.backends("error"), 1);
}

/// A backend that is late is cut, on the head and on the body, and what the
/// client is told: a partial answer, 504 for a timeout and 502 for every
/// other failure, always with a fixed body.
///
/// It is always the timeout of the backend that cuts. Every backend starts
/// with the fan-out, and a policy whose `backend-timeout` is above its
/// `timeout` does not load, so the timeout of the whole is never the
/// earlier one. A route with `timeout` alone is cut by it through that
/// rule, and this test does not tell the two apart.
#[test]
fn an_aggregate_cuts_a_backend_that_is_late() {
    let gate = Gate::default();
    let _opens = Opens(gate.clone());
    let good = Backend::fixed(r#"{"n":1}"#);
    let bad = {
        let gate = gate.clone();
        Backend::start(move |asked, socket| match asked.path {
            "/silent" => {
                gate.wait();
                false
            }
            // A head at once, then a body that never ends in time.
            "/drip" => {
                say(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4000\r\n\r\n",
                );
                let started = Instant::now();
                while started.elapsed() < LIMIT * 2 && say(socket, " ") {
                    thread::sleep(Duration::from_millis(40));
                }
                false
            }
            _ => say(
                socket,
                &answer_with(
                    "500 Internal Server Error",
                    "Content-Type: application/json\r\n",
                    &format!(r#"{{"error":"db password {CANARY}"}}"#),
                ),
            ),
        })
    };
    let dead = ports::bind().local_addr().unwrap();
    let two = |path: &str| {
        [
            "backend \"good\" path=\"/ok\" key=\"good\"".to_owned(),
            format!("backend \"bad\" path=\"{path}\" key=\"slow\""),
        ]
    };
    let block = |settings: &[&str], path: &str| -> Vec<String> {
        settings
            .iter()
            .map(|line| (*line).to_owned())
            .chain(two(path))
            .collect()
    };
    let make = |id: &str, settings: &[&str], path: &str| {
        let lines = block(settings, path);
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        route(id, &format!("/{id}"), "good", &lines)
    };
    let per = ["timeout \"9s\"", "backend-timeout \"300ms\""];
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[
            make(
                "per",
                &[per[0], per[1], "on-failure \"partial\""],
                "/silent",
            ),
            make("drip", &[per[0], per[1], "on-failure \"partial\""], "/drip"),
            make("per-all", &per, "/silent"),
            make("total", &["timeout \"400ms\""], "/silent"),
            make("failed", &["timeout \"9s\""], "/500"),
            route(
                "dead",
                "/dead",
                "good",
                &[
                    "timeout \"9s\"",
                    "backend \"good\" path=\"/ok\" key=\"good\"",
                    "backend \"dead\" path=\"/x\" key=\"slow\"",
                ],
            ),
        ]),
        &[("good", good.addr), ("bad", bad.addr), ("dead", dead)],
    );

    // One backend is cut by its own timeout, long before the total one,
    // and the other answer is still given.
    for path in ["/per", "/drip"] {
        let started = Instant::now();
        let answer = gateway.get(path, "");
        assert!(started.elapsed() < Duration::from_secs(9), "{path}");
        assert_eq!(answer.status, 200, "{}", answer.raw);
        assert_eq!(answer.all("x-arkgate-aggregate"), ["partial"]);
        assert_eq!(
            answer.body,
            r#"{"_arkgate":{"partial":["slow"]},"good":{"n":1}}"#
        );
    }
    // A timeout is 504, of one backend or of the whole.
    for path in ["/per-all", "/total"] {
        let answer = gateway.get(path, "");
        assert_eq!(answer.status, 504, "{}", answer.raw);
        assert_eq!(answer.body, TIMED_OUT);
        assert!(answer.all("x-arkgate-aggregate").is_empty());
    }
    // Every other failure is 502, and nothing of the backend is in it.
    for path in ["/failed", "/dead"] {
        let answer = gateway.get(path, "");
        assert_eq!(answer.status, 502, "{}", answer.raw);
        assert_eq!(answer.body, FAILED);
        assert!(!answer.raw.contains(CANARY));
    }
    eventually(|| {
        (
            gateway.backends("timeout"),
            gateway.backends("error"),
            gateway.backends("ok"),
        ) == (4, 2, 6)
    });
    assert_eq!(
        (gateway.results("partial"), gateway.results("failed")),
        (2, 4)
    );
    eventually(|| {
        let audit = gateway.audit();
        audit.contains("\"aggregate\":\"failed:timeout\"")
            && audit.contains("\"aggregate\":\"failed:backend\"")
            && audit.contains("\"aggregate\":\"partial\"")
    });
    assert!(!gateway.audit().contains(CANARY));
}

/// Only the JSON of a backend reaches the client: no header of it, no
/// trailer, and a number as the text that came. An answer with two framings
/// is read as chunks, because Pingora drops the length before this code
/// sees the head.
#[test]
fn an_aggregate_answer_has_no_header_of_a_backend() {
    let numbers = r#"{"n":1.50,"e":1E2,"big":18446744073709551615}"#;
    let app = Backend::start(move |asked, socket| match asked.path {
        "/inject" => say(
            socket,
            &format!(
                "HTTP/1.1 200 Evil-Reason\r\nContent-Type: application/json; evil=\"{CANARY}\"\r\n\
                 Set-Cookie: sid={CANARY}\r\nLocation: http://{CANARY}.example/\r\nX-Evil: {CANARY}\r\n\
                 ETag: \"{CANARY}\"\r\nVary: Cookie\r\nCache-Control: public, max-age=999\r\n\
                 Access-Control-Allow-Origin: *\r\nAge: 5\r\nLast-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n\
                 X-Arkgate-Aggregate: complete\r\nContent-Length: {}\r\n\r\n{numbers}",
                numbers.len()
            ),
        ),
        "/trailer" => say(
            socket,
            &format!(
                "{CHUNKED}7\r\n{{\"n\":1}}\r\n0\r\nSet-Cookie: t={CANARY}\r\nX-Trailer: {CANARY}\r\n\r\n"
            ),
        ),
        "/length-and-chunks" => say(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\
             Transfer-Encoding: chunked\r\n\r\n7\r\n{\"n\":2}\r\n0\r\n\r\n",
        ),
        _ => say(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\
             Transfer-Encoding: chunked\r\n\r\n7\r\n{\"n\":3}\r\n0\r\n\r\n",
        ),
    });
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[
            route(
                "headers",
                "/headers",
                "app",
                &[
                    "timeout \"9s\"",
                    "backend \"app\" path=\"/inject\" key=\"a\"",
                    "backend \"app\" path=\"/trailer\" key=\"b\"",
                ],
            ),
            route(
                "framing",
                "/framing",
                "app",
                &[
                    "timeout \"9s\"",
                    "backend \"app\" path=\"/length-and-chunks\" key=\"a\"",
                    "backend \"app\" path=\"/chunks-twice\" key=\"b\"",
                ],
            ),
        ]),
        &[("app", app.addr)],
    );
    let answer = gateway.get("/headers", "");
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert!(
        answer.raw.starts_with("HTTP/1.1 200 OK\r\n"),
        "{}",
        answer.raw
    );
    assert!(!answer.raw.contains(CANARY), "{}", answer.raw);
    // The proxy writes these and no other.
    const OWN: [&str; 7] = [
        "content-type",
        "content-length",
        "cache-control",
        "x-arkgate-aggregate",
        "x-arkgate-trace",
        "connection",
        "date",
    ];
    for (name, _) in &answer.fields {
        assert!(OWN.contains(&name.as_str()), "{name}: {}", answer.raw);
    }
    assert_eq!(answer.all("content-type"), ["application/json"]);
    assert_eq!(answer.all("cache-control"), ["no-store"]);
    assert_eq!(answer.all("x-arkgate-aggregate"), ["complete"]);
    // A number is the text that the backend wrote, not a value read again.
    assert_eq!(answer.body, format!(r#"{{"a":{numbers},"b":{{"n":1}}}}"#));

    let answer = gateway.get("/framing", "");
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert_eq!(answer.body, r#"{"a":{"n":2},"b":{"n":3}}"#);
}

/// Only a GET without a body takes part. Everything else is refused before
/// a backend is asked.
#[test]
fn an_aggregate_takes_only_a_get_without_a_body() {
    let app = Backend::fixed(r#"{"n":1}"#);
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                "timeout \"9s\"",
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"app\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let head = "HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n";
    let no_body = r#"{"error":"aggregation takes no request body"}"#;
    for request in [
        format!("GET / {head}Content-Length: 5\r\n\r\nhello"),
        format!("GET / {head}Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        format!("GET / {head}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    ] {
        let answer = gateway.send(&request);
        assert_eq!(answer.status, 400, "{request:?} {}", answer.raw);
        assert_eq!(answer.body, no_body);
        assert_eq!(answer.all("cache-control"), ["no-store"]);
    }
    for (request, body) in [
        (
            format!("POST / {head}Content-Length: 2\r\n\r\n{{}}"),
            r#"{"error":"aggregation takes only GET"}"#,
        ),
        (
            format!("POST / {head}Content-Length: 0\r\n\r\n"),
            r#"{"error":"aggregation takes only GET"}"#,
        ),
        // The answer to a HEAD has no body.
        (format!("HEAD / {head}\r\n"), ""),
        (
            format!("DELETE / {head}\r\n"),
            r#"{"error":"aggregation takes only GET"}"#,
        ),
    ] {
        let answer = gateway.send(&request);
        assert_eq!(answer.status, 405, "{request:?} {}", answer.raw);
        assert_eq!(answer.all("allow"), ["GET"]);
        assert_eq!(answer.body, body);
        assert_eq!(answer.all("cache-control"), ["no-store"]);
    }
    assert_eq!(app.count(), 0, "a refused request reached a backend");
    // Refused, which is before a backend was contacted, and not failed.
    assert_eq!(
        (gateway.results("refused"), gateway.results("failed")),
        (7, 0)
    );
    // A length of zero is no body.
    let answer = gateway.send(&format!("GET / {head}Content-Length: 0\r\n\r\n"));
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert_eq!(app.count(), 2);
    eventually(|| {
        let audit = gateway.audit();
        audit.contains("\"aggregate\":\"failed:method\"")
            && audit.contains("\"aggregate\":\"failed:body\"")
    });
}

/// A backend answer counts only with status 200 and one JSON media type.
/// Without that check the body of an error page reached the client.
#[test]
fn an_aggregate_checks_the_status_and_the_type_of_a_backend() {
    let metadata = Backend::fixed(r#"{"role":"SYNTHETIC_CANARY"}"#);
    let target = metadata.addr;
    let good = Backend::fixed(r#"{"n":1}"#);
    let bad = Backend::start(move |asked, socket| {
        let secret = format!(r#"{{"error":"db password {CANARY}"}}"#);
        let json = "Content-Type: application/json\r\n";
        let text = match asked.path {
            "/500" => answer_with("500 Internal Server Error", json, &secret),
            "/404" => answer_with("404 Not Found", json, &secret),
            "/206" => answer_with("206 Partial Content", json, &secret),
            "/201" => answer_with("201 Created", json, &secret),
            "/204" => format!("HTTP/1.1 204 No Content\r\n{json}\r\n"),
            "/302" => answer_with(
                "302 Found",
                &format!("{json}Location: http://{target}/latest/meta-data\r\n"),
                &secret,
            ),
            "/html" => answer_with("200 OK", "Content-Type: text/html\r\n", &secret),
            "/none" => answer_with("200 OK", "", &secret),
            "/two" => answer_with(
                "200 OK",
                &format!("{json}Content-Type: text/html\r\n"),
                &secret,
            ),
            "/list" => answer_with(
                "200 OK",
                "Content-Type: text/html, application/json\r\n",
                &secret,
            ),
            "/gzip" => answer_with(
                "200 OK",
                &format!("{json}Content-Encoding: gzip\r\n"),
                &secret,
            ),
            // A media type with a JSON suffix is JSON.
            _ => answer_with(
                "200 OK",
                "Content-Type: application/problem+json; charset=utf-8\r\n",
                r#"{"n":2}"#,
            ),
        };
        say(socket, &text)
    });
    let refused = [
        "500", "404", "206", "201", "204", "302", "html", "none", "two", "list", "gzip",
    ];
    let mut routes = Vec::new();
    for case in refused.iter().chain(&["plus"]) {
        for mode in ["partial", "all"] {
            routes.push(route(
                &format!("{case}-{mode}"),
                &format!("/{mode}/{case}"),
                "good",
                &[
                    "timeout \"9s\"",
                    &format!("on-failure \"{mode}\""),
                    "backend \"good\" path=\"/ok\" key=\"good\"",
                    &format!("backend \"bad\" path=\"/{case}\" key=\"bad\""),
                ],
            ));
        }
    }
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&routes),
        &[("good", good.addr), ("bad", bad.addr)],
    );
    for case in refused {
        let answer = gateway.get(&format!("/partial/{case}"), "");
        assert_eq!(answer.status, 200, "{case}: {}", answer.raw);
        assert_eq!(
            answer.body, r#"{"_arkgate":{"partial":["bad"]},"good":{"n":1}}"#,
            "{case}"
        );
        assert_eq!(answer.all("x-arkgate-aggregate"), ["partial"], "{case}");
        let answer = gateway.get(&format!("/all/{case}"), "");
        assert_eq!(answer.status, 502, "{case}: {}", answer.raw);
        assert_eq!(answer.body, FAILED, "{case}");
        assert!(!answer.raw.contains(CANARY), "{case}: {}", answer.raw);
    }
    for mode in ["partial", "all"] {
        let answer = gateway.get(&format!("/{mode}/plus"), "");
        assert_eq!(answer.status, 200, "{}", answer.raw);
        assert_eq!(answer.body, r#"{"bad":{"n":2},"good":{"n":1}}"#);
    }
    // A redirect is a failure and never an address to ask.
    assert_eq!(metadata.count(), 0);
    eventually(|| gateway.backends("error") == 2 * refused.len() as u64);
    assert_eq!(gateway.backends("timeout"), 0);
    assert!(!gateway.audit().contains(CANARY));
}

/// The body of one backend and the combined body, each at its limit and
/// one byte above it. A body that is too long is refused when it is known
/// to be, not when the timeout ends the wait for it.
#[test]
fn an_aggregate_bounds_the_bytes_of_a_backend_and_of_the_answer() {
    let gate = Gate::default();
    let _opens = Opens(gate.clone());
    let good = Backend::fixed(r#"{"n":1}"#);
    let sized = |length: usize| format!("[{}1]", " ".repeat(length - 3));
    let bad = {
        let gate = gate.clone();
        Backend::start(move |asked, socket| {
            match asked.path {
            "/at" => say(socket, &ok(&sized(64))),
            "/over" => say(socket, &ok(&sized(65))),
            "/over-in-chunks" => say(
                socket,
                &format!("{CHUNKED}41\r\n{}\r\n0\r\n\r\n", sized(65)),
            ),
            // A length that cannot fit, and then no body at all.
            "/declared" => {
                say(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10000000\r\n\r\n",
                );
                gate.wait();
                false
            }
            // Chunks without an end, slow enough to be no load for the test.
            "/endless" => {
                say(socket, CHUNKED);
                let chunk = format!("1000\r\n{}\r\n", " ".repeat(4096));
                let started = Instant::now();
                while started.elapsed() < LIMIT * 2 && say(socket, &chunk) {
                    thread::sleep(Duration::from_millis(5));
                }
                false
            }
            // Bodies that fit the size and are no checked JSON value: a
            // number no double holds, a repeated key, and text after the
            // value. The parser of one backend answer refuses each.
            "/huge-number" => say(socket, &ok(r#"{"a":1e400}"#)),
            "/dup" => say(socket, &ok(r#"{"a":1,"a":2}"#)),
            "/trailing" => say(socket, &ok(r#"{"a":1}x"#)),
            // A body that ends before its declared length, door closed.
            "/short" => {
                say(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":",
                );
                false
            }
            // A byte that is no UTF-8 inside a string.
            "/utf8" => {
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":\"\xff\"}",
                    )
                    .is_ok()
            }
            "/scalar" => say(socket, &ok("42")),
            "/array" => say(socket, &ok("[1,2]")),
            // 31 levels under the key are level 32 of the combined body,
            // and 32 levels are one too many. Both fit the size bound.
            "/depth-ok" => say(socket, &ok(&("[".repeat(31) + &"]".repeat(31)))),
            "/depth-bad" => say(socket, &ok(&("[".repeat(32) + &"]".repeat(32)))),
            // One chunk and then nothing: no end, and the door stays open.
            "/chunkless" => {
                say(socket, CHUNKED);
                say(socket, "5\r\nhello\r\n");
                gate.wait();
                false
            }
            // A head that never ends, and the door stays open.
            "/half-head" => {
                say(socket, "HTTP/1.1 200 OK\r\nContent-Ty");
                gate.wait();
                false
            }
            _ => say(socket, &ok(&sized(50))),
        }
        })
    };
    let mut routes = Vec::new();
    for case in [
        "at",
        "over",
        "over-in-chunks",
        "declared",
        "endless",
        "huge-number",
        "dup",
        "trailing",
        "short",
        "utf8",
        "scalar",
        "array",
        "depth-ok",
        "depth-bad",
    ] {
        routes.push(route(
            case,
            &format!("/{case}"),
            "good",
            &[
                // Long, so that a refusal by the timeout is told from one
                // by the size.
                "timeout \"9s\"",
                "max-bytes 64",
                "on-failure \"partial\"",
                "backend \"good\" path=\"/ok\" key=\"good\"",
                &format!("backend \"bad\" path=\"/{case}\" key=\"bad\""),
            ],
        ));
    }
    // A chunked body without its last chunk stops at the backend timeout,
    // not at the route timeout. Its route says so with a short one.
    routes.push(route(
        "chunkless",
        "/chunkless",
        "good",
        &[
            "timeout \"9s\"",
            "backend-timeout \"400ms\"",
            "max-bytes 64",
            "on-failure \"partial\"",
            "backend \"good\" path=\"/ok\" key=\"good\"",
            "backend \"bad\" path=\"/chunkless\" key=\"bad\"",
        ],
    ));
    // A head that never ends stops at the same short backend timeout.
    routes.push(route(
        "half-head",
        "/half-head",
        "good",
        &[
            "timeout \"9s\"",
            "backend-timeout \"400ms\"",
            "max-bytes 64",
            "on-failure \"partial\"",
            "backend \"good\" path=\"/ok\" key=\"good\"",
            "backend \"bad\" path=\"/half-head\" key=\"bad\"",
        ],
    ));
    // `{"a":` and `,"b":` and `}` are 11 bytes around two bodies of 50.
    for (id, total) in [("total-at", 111), ("total-over", 110)] {
        routes.push(route(
            id,
            &format!("/{id}"),
            "bad",
            &[
                "timeout \"9s\"",
                &format!("max-total-bytes {total}"),
                "on-failure \"partial\"",
                "backend \"bad\" path=\"/fifty\" key=\"a\"",
                "backend \"bad\" path=\"/fifty\" key=\"b\"",
            ],
        ));
    }
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&routes),
        &[("good", good.addr), ("bad", bad.addr)],
    );
    let answer = gateway.get("/at", "");
    assert_eq!(
        answer.all("x-arkgate-aggregate"),
        ["complete"],
        "{}",
        answer.raw
    );
    assert_eq!(answer.json()["bad"], json!([1]));
    // A backend value need not be an object: a scalar and an array go into
    // the combined answer as they came.
    for (case, value) in [
        ("scalar", "42".to_owned()),
        ("array", "[1,2]".to_owned()),
        ("depth-ok", "[".repeat(31) + &"]".repeat(31)),
    ] {
        let answer = gateway.get(&format!("/{case}"), "");
        assert_eq!(answer.status, 200, "{case}: {}", answer.raw);
        assert_eq!(answer.all("x-arkgate-aggregate"), ["complete"], "{case}");
        assert_eq!(
            answer.body,
            format!(r#"{{"bad":{value},"good":{{"n":1}}}}"#),
            "{case}"
        );
    }
    for case in [
        "over",
        "over-in-chunks",
        "declared",
        "endless",
        "huge-number",
        "dup",
        "trailing",
        "short",
        "utf8",
        "depth-bad",
    ] {
        let started = Instant::now();
        let answer = gateway.get(&format!("/{case}"), "");
        assert!(started.elapsed() < Duration::from_secs(9), "{case}");
        assert_eq!(answer.status, 200, "{case}: {}", answer.raw);
        assert_eq!(
            answer.body, r#"{"_arkgate":{"partial":["bad"]},"good":{"n":1}}"#,
            "{case}"
        );
    }
    // The chunked body without its last chunk ends at the backend timeout.
    let started = Instant::now();
    let answer = gateway.get("/chunkless", "");
    assert!(started.elapsed() < Duration::from_secs(9));
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert_eq!(
        answer.body,
        r#"{"_arkgate":{"partial":["bad"]},"good":{"n":1}}"#
    );
    // A head that never ends stops there too.
    let started = Instant::now();
    let answer = gateway.get("/half-head", "");
    assert!(started.elapsed() < Duration::from_secs(9));
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert_eq!(
        answer.body,
        r#"{"_arkgate":{"partial":["bad"]},"good":{"n":1}}"#
    );
    // Refused each, for the size or for the value, and two by the timeout.
    eventually(|| gateway.backends("timeout") == 2);
    assert_eq!(gateway.backends("error"), 10);

    let answer = gateway.get("/total-at", "");
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert_eq!(answer.body.len(), 111);
    assert_eq!(answer.all("content-length"), ["111"]);
    // One byte more fails the whole answer, also when a part may be given:
    // a cut answer would look whole.
    let answer = gateway.get("/total-over", "");
    assert_eq!(answer.status, 502, "{}", answer.raw);
    assert_eq!(answer.body, FAILED);
    eventually(|| gateway.audit().contains("\"aggregate\":\"failed:size\""));
}

/// A connection to a backend is used again only after an answer that was
/// read whole and taken. After an error, a refused answer, an answer that
/// is too long or a timeout it is closed, so the rest of that answer is
/// never read as the answer to the request of another client.
///
/// Pingora 0.9.1 closes a connection whose body was not read to its end by
/// itself. The case that only this code decides is `/refused`: an answer
/// that was read whole and then not taken.
#[test]
fn an_aggregate_does_not_use_a_connection_again_after_a_failure() {
    let late = Arc::new(AtomicUsize::new(0));
    let good = Backend::fixed(r#"{"n":1}"#);
    // What a second client would get if the connection were used again.
    let rest = ok(&format!(r#"{{"leak":"{CANARY}"}}"#));
    let bad = {
        let late = late.clone();
        Backend::start(move |asked, socket| match asked.path {
            "/ok" => say(socket, &ok(r#"{"n":2}"#)),
            "/500" => say(
                socket,
                &answer_with(
                    "500 Internal Server Error",
                    "Content-Type: application/json\r\n",
                    &rest,
                ),
            ),
            "/html" => say(
                socket,
                &answer_with("200 OK", "Content-Type: text/html\r\n", &rest),
            ),
            // Read whole, and then refused for what it is.
            "/refused" => say(socket, &ok(r#"{"n":2,"n":3}"#)),
            // Longer than `max-bytes`, and its body is a whole answer.
            "/long" => say(socket, &ok(&format!("{rest}{}", " ".repeat(200)))),
            // A body longer than the length it declared, held open after.
            "/declared-long" => {
                let _ = say(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"n\":1}{\"n\":2}",
                );
                thread::sleep(Duration::from_secs(2));
                false
            }
            // After the timeout of the backend, a whole answer.
            _ => {
                thread::sleep(Duration::from_millis(900));
                let sent = say(socket, &rest);
                late.fetch_add(1, Ordering::SeqCst);
                sent
            }
        })
    };
    let mut routes = Vec::new();
    for case in [
        "ok",
        "500",
        "html",
        "refused",
        "long",
        "declared-long",
        "late",
    ] {
        routes.push(route(
            case,
            &format!("/{case}"),
            "good",
            &[
                "timeout \"9s\"",
                "backend-timeout \"300ms\"",
                "max-bytes 128",
                "on-failure \"partial\"",
                "backend \"good\" path=\"/ok\" key=\"good\"",
                &format!("backend \"bad\" path=\"/{case}\" key=\"bad\""),
            ],
        ));
    }
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&routes),
        &[("good", good.addr), ("bad", bad.addr)],
    );
    let whole = r#"{"bad":{"n":2},"good":{"n":1}}"#;
    let asks = |path: &str| {
        let answer = gateway.get(path, "");
        assert_eq!(answer.status, 200, "{}", answer.raw);
        assert!(!answer.raw.contains(CANARY), "{path}: {}", answer.raw);
        answer.body
    };
    // The test can see a connection that is used again: after an answer
    // that was taken, the next request comes on the same one.
    assert_eq!(asks("/ok"), whole);
    assert_eq!(asks("/ok"), whole);
    let first = bad.conns("/ok");
    assert_eq!(first[0], first[1], "an idle connection was not used again");

    for case in ["500", "html", "refused", "long", "declared-long", "late"] {
        let path = format!("/{case}");
        // A body longer than its declared length is read at the declared
        // length: the first value is the answer, and the rest must not
        // poison the connection for the next client.
        let expected = if case == "declared-long" {
            r#"{"bad":{"n":1},"good":{"n":1}}"#
        } else {
            r#"{"_arkgate":{"partial":["bad"]},"good":{"n":1}}"#
        };
        assert_eq!(asks(&path), expected, "{case}");
        if case == "late" {
            eventually(|| late.load(Ordering::SeqCst) == 1);
        }
        // Two clients after the failure get their own answers.
        assert_eq!(asks("/ok"), whole, "{case}");
        assert_eq!(asks("/ok"), whole, "{case}");
        let seen = bad.seen.lock().unwrap();
        let at = seen
            .iter()
            .position(|(_, head)| head.split(' ').nth(1) == Some(path.as_str()))
            .unwrap();
        let after = seen[at + 1..]
            .iter()
            .filter(|(conn, _)| *conn == seen[at].0)
            .count();
        assert_eq!(after, 0, "{case}: a request followed on the connection");
    }
}

/// A backend that the process file does not declare ends the start. The
/// proxy does not serve a route whose fan-out could only fail.
#[test]
fn an_undeclared_aggregate_backend_refuses_the_start() {
    let app = Backend::fixed(r#"{"n":1}"#);
    let (dir, addr, _) = Gateway::files(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[route(
            "app",
            "/",
            "app",
            &[
                "timeout \"2s\"",
                "on-failure \"partial\"",
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"ghost\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("app", app.addr)],
    );
    let mut process = Gateway::spawn(dir.path());
    let mut status = None;
    eventually(|| {
        status = process.0.try_wait().unwrap();
        status.is_some()
    });
    assert!(!status.unwrap().success());
    let error = fs::read_to_string(dir.path().join("err")).unwrap();
    assert!(error.contains("proxy startup failed"), "{error}");
    assert!(TcpStream::connect(addr).is_err(), "the listener was opened");
    assert_eq!(app.count(), 0);
    let ghost = Backend::fixed(r#"{"n":2}"#);
    // The same files start when the backend is declared, so it was the
    // missing declaration that refused them.
    let policy = fs::read_to_string(dir.path().join("policy.kdl")).unwrap();
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy,
        &[("app", app.addr), ("ghost", ghost.addr)],
    );
    assert_eq!(gateway.get("/", "").status, 200);
}

/// A route that reserves more than `aggregate-memory` holds could never be
/// served. It refuses the start, and as a new version of the policy it is
/// refused while the old one stays. Both times the operator is told the
/// route and the two numbers.
#[test]
fn an_aggregate_route_above_the_aggregate_memory_is_refused() {
    let app = Backend::fixed(r#"{"n":1}"#);
    let with = |total: u32| {
        policy(&[route(
            "app",
            "/",
            "app",
            &[
                "timeout \"2s\"",
                "max-bytes 262144",
                &format!("max-total-bytes {total}"),
                "backend \"app\" path=\"/a\" key=\"a\"",
                "backend \"app\" path=\"/b\" key=\"b\"",
            ],
        )])
    };
    let said = "the aggregate route \"app\" reserves 1025 KiB and aggregate-memory is 1024 KiB";
    // One byte above a megabyte, at the start.
    let (dir, addr, _) = Gateway::files(
        "mode=\"waf+gateway\"",
        "aggregate-memory 1\n",
        &with(524_289),
        &[("app", app.addr)],
    );
    let mut process = Gateway::spawn(dir.path());
    let mut status = None;
    eventually(|| {
        status = process.0.try_wait().unwrap();
        status.is_some()
    });
    assert!(!status.unwrap().success());
    let error = fs::read_to_string(dir.path().join("err")).unwrap();
    assert!(error.contains(said), "{error}");
    assert!(TcpStream::connect(addr).is_err(), "the listener was opened");
    // Exactly a megabyte starts and serves.
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "aggregate-memory 1\n",
        &with(524_288),
        &[("app", app.addr)],
    );
    assert_eq!(gateway.get("/", "").status, 200);
    // The same route with one byte more, as the next version.
    let error = || fs::read_to_string(gateway.dir.path().join("err")).unwrap();
    assert!(!error().contains("reserves"), "{}", error());
    fs::write(gateway.dir.path().join("policy.kdl"), with(524_289)).unwrap();
    eventually(|| error().contains(said));
    assert!(error().contains("the old one stays active"), "{}", error());
    assert_eq!(gateway.get("/", "").status, 200);
    assert_eq!(gateway.results("refused"), 0);
    assert_eq!(app.count(), 4);
}

/// A forwarded header is at most 8 KiB. A longer one refuses the request
/// with 400 before any backend is asked, also the backends that would not
/// get the header: an answer made without what the client sent would look
/// like an answer to its request.
#[test]
fn an_aggregate_forwards_a_header_of_at_most_8_kib() {
    let one = Backend::fixed(r#"{"n":1}"#);
    let two = Backend::fixed(r#"{"n":2}"#);
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "",
        &policy(&[route(
            "app",
            "/",
            "one",
            &[
                "timeout \"9s\"",
                "on-failure \"partial\"",
                "backend \"one\" path=\"/a\" key=\"a\" {",
                "    forward-header \"X-Key\"",
                "}",
                "backend \"two\" path=\"/b\" key=\"b\"",
            ],
        )]),
        &[("one", one.addr), ("two", two.addr)],
    );
    // At the limit the backend gets every byte, and only that backend.
    let at = "k".repeat(8192);
    let spoofed = "X-Arkgate-Client-Ip: 203.0.113.9\r\nX-Forwarded-For: 203.0.113.9\r\n\
                   Forwarded: for=203.0.113.9\r\nX-Real-Ip: 203.0.113.9\r\nX_Key: under\r\n";
    let answer = gateway.get("/", &format!("X-Key: {at}\r\n{spoofed}"));
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert_eq!(answer.body, r#"{"a":{"n":1},"b":{"n":2}}"#);
    let head = one.heads()[0].to_ascii_lowercase();
    assert!(head.contains(&format!("x-key: {at}\r\n")));
    assert!(!two.heads()[0].to_ascii_lowercase().contains("x-key"));
    // The address of the client is the one that the proxy saw, never one
    // that the client wrote, and a name with an underscore is another name.
    for head in [&head, &two.heads()[0].to_ascii_lowercase()] {
        assert!(!head.contains("203.0.113.9"), "{head}");
        assert!(!head.contains("x_key"), "{head}");
        assert!(
            head.contains("x-arkgate-client-ip: 127.0.0.1\r\n"),
            "{head}"
        );
    }
    // A header that no backend gets has only the limits of the listener.
    let answer = gateway.get("/", &format!("X-Other: {}\r\n", "o".repeat(9000)));
    assert_eq!(answer.status, 200, "{}", answer.raw);
    assert_eq!((one.count(), two.count()), (2, 2));

    let long = r#"{"error":"aggregation header too long"}"#;
    for fields in [
        format!("X-Key: {}\r\n", "k".repeat(8193)),
        format!("X-Key: {}\r\n", "k".repeat(40_000)),
        // Two lines are one value for the backend.
        format!("X-Key: {0}\r\nx-key: {0}\r\n", "k".repeat(4097)),
    ] {
        let answer = gateway.get("/", &fields);
        assert_eq!(answer.status, 400, "{}", answer.raw);
        assert_eq!(answer.body, long);
        assert_eq!(answer.all("cache-control"), ["no-store"]);
    }
    assert_eq!((one.count(), two.count()), (2, 2), "a backend was asked");
    assert_eq!(
        (gateway.results("refused"), gateway.results("failed")),
        (3, 0)
    );
    eventually(|| gateway.audit().contains("\"aggregate\":\"failed:header\""));
    assert!(!gateway.audit().contains("kkkk"));
}

/// An answer that the proxy writes in place of the aggregate is for one
/// client and one moment: no cache keeps it, and a page of an allowed
/// origin can read why its request failed.
#[test]
fn an_aggregate_error_is_not_stored_and_has_the_cors_of_its_route() {
    let gate = Gate::default();
    let _opens = Opens(gate.clone());
    let good = Backend::fixed(r#"{"n":1}"#);
    let bad = {
        let gate = gate.clone();
        Backend::start(move |asked, socket| {
            if asked.path == "/silent" {
                gate.wait();
                return false;
            }
            say(socket, &answer_with("500 Internal Server Error", "", "no"))
        })
    };
    let cors = "    cors {\n        origins \"https://app.example\"\n        methods \"GET\" \"POST\"\n        headers \"x-key\"\n    }\n";
    let make = |id: &str, lines: &[&str]| route_with(id, &format!("/{id}"), "good", cors, lines);
    let gateway = Gateway::start(
        "mode=\"waf+gateway\"",
        "aggregate-memory 1\n",
        &policy(&[
            make(
                "failed",
                &[
                    "timeout \"9s\"",
                    "backend \"good\" path=\"/ok\" key=\"good\"",
                    "backend \"bad\" path=\"/500\" key=\"bad\"",
                ],
            ),
            make(
                "slow",
                &[
                    "timeout \"300ms\"",
                    "backend \"good\" path=\"/ok\" key=\"good\"",
                    "backend \"bad\" path=\"/silent\" key=\"bad\"",
                ],
            ),
            make(
                "partial",
                &[
                    "timeout \"9s\"",
                    "on-failure \"partial\"",
                    "backend \"good\" path=\"/ok\" key=\"good\"",
                    "backend \"bad\" path=\"/500\" key=\"bad\"",
                ],
            ),
            // One fan-out of this route is the whole budget of a megabyte.
            make(
                "busy",
                &[
                    "timeout \"30s\"",
                    "max-bytes 262144",
                    "max-total-bytes 524288",
                    "backend \"good\" path=\"/ok\" key=\"good\"",
                    "backend \"bad\" path=\"/silent\" key=\"bad\"",
                ],
            ),
            make(
                "header",
                &[
                    "timeout \"9s\"",
                    "backend \"good\" path=\"/ok\" key=\"good\" {",
                    "    forward-header \"X-Key\"",
                    "}",
                    "backend \"bad\" path=\"/500\" key=\"bad\"",
                ],
            ),
        ]),
        &[("good", good.addr), ("bad", bad.addr)],
    );
    let head =
        "HTTP/1.1\r\nHost: example.com\r\nOrigin: https://app.example\r\nConnection: close\r\n";
    let long = "k".repeat(8193);
    let check = |status: u16, request: String| {
        let answer = gateway.send(&request);
        let line = request.lines().next().unwrap();
        assert_eq!(answer.status, status, "{line}: {}", answer.raw);
        assert_eq!(answer.all("cache-control"), ["no-store"], "{line}");
        assert_eq!(
            answer.all("access-control-allow-origin"),
            ["https://app.example"],
            "{line}: {}",
            answer.raw
        );
        assert_eq!(answer.all("content-type"), ["application/json"], "{line}");
    };
    for (status, request) in [
        (502, format!("GET /failed {head}\r\n")),
        (504, format!("GET /slow {head}\r\n")),
        (200, format!("GET /partial {head}\r\n")),
        (405, format!("POST /failed {head}Content-Length: 0\r\n\r\n")),
        (
            400,
            format!("GET /failed {head}Content-Length: 2\r\n\r\n{{}}"),
        ),
        (400, format!("GET /header {head}X-Key: {long}\r\n\r\n")),
    ] {
        check(status, request);
    }
    // While one fan-out holds the whole budget, the next one is told to
    // come back.
    let mut holds = TcpStream::connect(gateway.addr).unwrap();
    holds
        .write_all(b"GET /busy HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    eventually(|| gateway.reserved() == 1 << 20);
    check(503, format!("GET /busy {head}\r\n"));
    drop(holds);
    eventually(|| gateway.reserved() == 0);
    // Another origin is told nothing more than before.
    let answer = gateway.send(
        "GET /failed HTTP/1.1\r\nHost: example.com\r\nOrigin: https://other.example\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(answer.status, 502, "{}", answer.raw);
    assert!(answer.all("access-control-allow-origin").is_empty());
    assert_eq!(answer.all("cache-control"), ["no-store"]);
}
