//! Traps, lures and the one face of refusals in a running proxy. Every socket is a loopback one, and every
//! address, credential and answer is synthetic.

mod ports;

use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(20);
const PAGE: &str = "<!doctype html><html><body><h1>Shop</h1></body></html>";
const ROBOTS: &str = "User-agent: *\nDisallow: /private/\n";
/// A canary that no client was ever given.
const CANARY: &str = "decoy-key-7Qz4Xn1TrapW9c2Lk";
const A: &str = "198.51.100.7";
const B: &str = "203.0.113.9";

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

fn head_of(reader: &mut BufReader<TcpStream>) -> Option<String> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head).ok()? == 0 {
            return None;
        }
    }
    Some(head)
}

/// The application: a page, the same page in chunks and encoded, a
/// `robots.txt`, a JSON answer, and nothing else.
fn app() -> SocketAddr {
    let listener = ports::bind();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            thread::spawn(move || {
                socket.set_read_timeout(Some(LIMIT * 4)).unwrap();
                let mut writer = socket.try_clone().unwrap();
                let mut reader = BufReader::new(socket);
                while let Some(head) = head_of(&mut reader) {
                    let mut words = head.split(' ');
                    let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
                    let path = target.split('?').next().unwrap_or("");
                    let plain = |status: &str, kind: &str, more: &str, text: &str| {
                        let body = if method == "HEAD" { "" } else { text };
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n{more}Content-Length: {}\r\n\r\n{body}",
                            text.len()
                        )
                    };
                    let answer = match path {
                        "/" => plain(
                            "200 OK",
                            "text/html; charset=utf-8",
                            "ETag: \"page-1\"\r\nAccept-Ranges: bytes\r\nX-Debug-Endpoint: of-the-app\r\n",
                            PAGE,
                        ),
                        "/chunked" => {
                            let (first, rest) = PAGE.split_at(20);
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{rest}\r\n0\r\n\r\n",
                                first.len(),
                                rest.len()
                            )
                        }
                        "/encoded" => plain(
                            "200 OK",
                            "text/html",
                            "Content-Encoding: gzip\r\nETag: \"page-2\"\r\n",
                            "not really gzip",
                        ),
                        "/robots.txt" => plain("200 OK", "text/plain", "", ROBOTS),
                        "/data" => plain(
                            "200 OK",
                            "application/json",
                            "ETag: \"data-1\"\r\n",
                            "{\"ok\":true}",
                        ),
                        _ => plain("404 Not Found", "text/plain", "", "none"),
                    };
                    if writer.write_all(answer.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

const TRUST: &str = r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
route "site" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
rule "maintenance" {
    when {
        path exact="/maintenance"
    }
    action "respond" status=503 body="back soon" reason="MAINTENANCE"
}
"#;

const TRAPS: &str = r#"
    path "/backup.zip"
    prefix "/internal-debug/"
    parameter "debug"
    header "X-Debug-Token"
    cookie "admin_session"
    credential "decoy-key-7Qz4Xn1TrapW9c2Lk"
    decoy "/.env.production" body="API_KEY=decoy-key-7Qz4Xn1TrapW9c2Lk\n"
    decoy "/api/keys.json" status=200 content-type="application/json" body="{\"key\":\"decoy-key-7Qz4Xn1TrapW9c2Lk\"}"
    lure "header" name="X-Debug-Endpoint" path="/debug/session/"
    lure "html" path="/staff/export/"
    lure "robots" path="/staff-archive/"
}
"#;

const FACE: &str = r#"answers {
    status 404
    keep 503
    body "{\"error\":\"not found\"}" content-type="application/json"
    header "Cache-Control" "no-store"
}
"#;

const SCORING: &str = r#"scoring {
    mode "enforce"
    input "canary" weight=100
    stage enter=100 leave=40 {
        action "block" reason="SCORE_CANARY" status=429 hold="10m"
    }
}
"#;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Proxy {
    dir: tempfile::TempDir,
    _process: Process,
    addr: SocketAddr,
    metrics: SocketAddr,
}

/// One answer: status, headers with names in lowercase, and the body as
/// it came, a chunked one with its framing.
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        let found = self.headers.iter().find(|(key, _)| key == name);
        found.map(|(_, value)| value.as_str())
    }

    fn count(&self, name: &str) -> usize {
        self.headers.iter().filter(|(key, _)| key == name).count()
    }
}

fn ask(addr: SocketAddr, raw: &str) -> std::io::Result<String> {
    let mut socket = TcpStream::connect_timeout(&addr, LIMIT)?;
    socket.set_read_timeout(Some(LIMIT))?;
    socket.write_all(raw.as_bytes())?;
    let mut text = String::new();
    socket.read_to_string(&mut text)?;
    Ok(text)
}

impl Proxy {
    fn start(policy: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let sockets = [ports::bind(), ports::bind()];
        let [addr, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
        fs::write(root.join("policy.kdl"), policy).unwrap();
        let file = format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\nlistener bind=\"{addr}\" mode=\"waf+gateway\"\nupstream name=\"app\" address=\"{}\"\n",
            app()
        );
        fs::write(root.join("arkgate.kdl"), file).unwrap();
        drop(sockets);
        let log = |name| {
            let mut file = OpenOptions::new();
            file.create(true)
                .append(true)
                .open(root.join(name))
                .unwrap()
        };
        let child = Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "--role", "all", "arkgate.kdl"])
            .current_dir(root)
            .stdout(log("out"))
            .stderr(log("err"))
            .spawn()
            .unwrap();
        let mut process = Process(child);
        let ready = "GET /data HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        eventually(|| {
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "{}",
                fs::read_to_string(dir.path().join("err")).unwrap()
            );
            [metrics, addr]
                .iter()
                .all(|addr| ask(*addr, ready).is_ok_and(|answer| answer.starts_with("HTTP/1.1 ")))
        });
        Self {
            dir,
            _process: process,
            addr,
            metrics,
        }
    }

    /// One request of `client`, as the trusted ingress of the policy names
    /// it, with more header lines.
    fn send(&self, client: &str, method: &str, target: &str, more: &[(&str, &str)]) -> Answer {
        let mut raw = format!(
            "{method} {target} HTTP/1.1\r\nHost: example.com\r\nX-Client: {client}\r\nConnection: close\r\n"
        );
        for (name, value) in more {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("\r\n");
        let text = ask(self.addr, &raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse();
        let headers = lines
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                Some((name.to_ascii_lowercase(), value.trim().to_owned()))
            })
            .collect();
        Answer {
            status: status.unwrap(),
            headers,
            body: body.to_owned(),
        }
    }

    fn get(&self, client: &str, target: &str) -> Answer {
        self.send(client, "GET", target, &[])
    }

    /// The audit records of one client, oldest first, once there are
    /// `count` of them.
    fn records(&self, client: &str, count: usize) -> Vec<Value> {
        let read = || {
            let text = fs::read_to_string(self.dir.path().join("out")).unwrap();
            let records = text
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok());
            let mut records: Vec<_> = records
                .filter(|record| record["client"] == client)
                .collect();
            records.sort_by_key(|record| record["request_id"].as_u64());
            records
        };
        eventually(|| read().len() >= count);
        read()
    }

    fn metric(&self, series: &str) -> u64 {
        let raw = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let text = ask(self.metrics, raw).unwrap();
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '));
        value.map_or(0, |value| value.trim().parse().unwrap())
    }
}

/// The bytes of a body that came in chunks.
fn unchunked(body: &str) -> String {
    let (mut rest, mut whole) = (body, String::new());
    while let Some((size, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).unwrap();
        if size == 0 {
            break;
        }
        whole.push_str(&after[..size]);
        rest = after[size..].strip_prefix("\r\n").unwrap();
    }
    whole
}

/// More header lines of a request.
type More<'a> = &'a [(&'a str, &'a str)];

fn texts(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

#[test]
fn every_kind_of_trap_is_caught_and_refused_with_one_face() {
    let policy = format!("{TRUST}traps status=410 {{{TRAPS}{FACE}");
    let proxy = Proxy::start(&policy);
    let bearer = format!("Bearer {CANARY}");
    let cookie = "theme=dark; admin_session=1";
    let cases: [(&str, More, &str, &str); 9] = [
        ("/backup.zip", &[], "TRAP_PATH", "trap.path"),
        ("/Backup.zip/", &[], "TRAP_PATH", "trap.path"),
        ("/internal-debug/vars", &[], "TRAP_PATH", "trap.path"),
        ("/data?debug=1", &[], "TRAP_PARAMETER", "trap.parameter"),
        (
            "/data",
            &[("X-Debug-Token", "1")],
            "TRAP_HEADER",
            "trap.header",
        ),
        ("/data", &[("Cookie", cookie)], "TRAP_COOKIE", "trap.cookie"),
        (
            "/data",
            &[("Authorization", &bearer)],
            "TRAP_CREDENTIAL",
            "trap.credential",
        ),
        ("/debug/session/", &[], "TRAP_LURE", "trap.lure"),
        ("/staff-archive/2024.tar", &[], "TRAP_LURE", "trap.lure"),
    ];
    for (target, more, _, _) in &cases {
        let answer = proxy.send(A, "GET", target, more);
        // The status of the block is the one of the face, and the body and
        // the headers are the same for every cause.
        assert_eq!(answer.status, 404, "{target}");
        assert_eq!(answer.body, "{\"error\":\"not found\"}", "{target}");
        assert_eq!(answer.header("content-type"), Some("application/json"));
        assert_eq!(answer.header("cache-control"), Some("no-store"));
    }
    let records = proxy.records(A, cases.len());
    for (record, (target, _, reason, rule)) in records.iter().zip(&cases) {
        assert_eq!(record["decision"], "block", "{target}");
        assert_eq!(record["status"], 404, "{target}");
        assert_eq!(texts(&record["reasons"]), [*reason], "{target}");
        assert_eq!(texts(&record["matched"]), [*rule], "{target}");
    }
    // What is no trap passes: a cookie whose name only ends like the trap,
    // a parameter with another name, and the canary less one character.
    let near = format!("Bearer {}", &CANARY[..CANARY.len() - 1]);
    let passes: [(&str, More); 4] = [
        ("/data", &[("Cookie", "not_admin_session=1; theme=dark")]),
        ("/data?debugger=1", &[]),
        ("/data", &[("Authorization", &near)]),
        ("/backup.zip.txt", &[]),
    ];
    for (target, more) in passes {
        let answer = proxy.send(B, "GET", target, more);
        let expected = if target == "/backup.zip.txt" {
            404
        } else {
            200
        };
        assert_eq!(answer.status, expected, "{target}");
        assert_ne!(answer.body, "{\"error\":\"not found\"}", "{target}");
    }
    for record in proxy.records(B, 4) {
        assert_eq!(record["decision"], "allow");
    }
    // An answer that a rule wrote keeps what its author gave it: its
    // status, its body, and the header of every answer that the proxy
    // writes itself, not the one of the face.
    let own = proxy.get(B, "/maintenance");
    assert_eq!((own.status, own.body.as_str()), (503, "back soon"));
    assert_eq!(own.header("cache-control"), Some("private, no-store"));
    assert_eq!(
        proxy.metric(r#"arkgate_traps_total{mode="enforce",trap="path"}"#),
        3
    );
    assert_eq!(
        proxy.metric(r#"arkgate_traps_total{mode="enforce",trap="credential"}"#),
        1
    );
}

#[test]
fn a_decoy_gives_its_file_and_the_canary_in_it_marks_who_uses_it() {
    let policy = format!("{TRUST}traps {{{TRAPS}{FACE}{SCORING}");
    let proxy = Proxy::start(&policy);
    let file = proxy.get(A, "/.env.production");
    assert_eq!(file.status, 200);
    assert_eq!(file.body, format!("API_KEY={CANARY}\n"));
    assert_eq!(file.header("content-type"), Some("text/plain"));
    let keys = proxy.get(A, "/api/keys.json");
    assert_eq!(keys.header("content-type"), Some("application/json"));
    assert_eq!(keys.body, format!("{{\"key\":\"{CANARY}\"}}"));
    let records = proxy.records(A, 2);
    assert_eq!(records[0]["decision"], "respond");
    assert_eq!(texts(&records[0]["reasons"]), ["TRAP_DECOY"]);
    assert_eq!(texts(&records[1]["matched"]), ["trap.decoy-2"]);
    // The decoy alone feeds no score of this policy: the client still
    // gets the page.
    assert_eq!(proxy.get(A, "/").status, 200);

    // Whoever read the file tries the key, from another address, in the
    // credentials of Basic authentication.
    let basic = "Basic ZGVjb3kta2V5LTdRejRYbjFUcmFwVzljMkxrOng=";
    let tried = proxy.send(B, "GET", "/data", &[("Authorization", basic)]);
    assert_eq!(tried.status, 404);
    // One use of a canary is the whole score of the stage: the address is
    // refused on every path from then on, with the face of the policy.
    eventually(|| proxy.get(B, "/").status == 404);
    let records = proxy.records(B, 2);
    assert_eq!(texts(&records[0]["reasons"]), ["TRAP_CREDENTIAL"]);
    let last = records.last().unwrap();
    assert_eq!(texts(&last["reasons"]), ["SCORE_CANARY"]);
    assert_eq!(last["status"], 404);
    // The other client is not held for it.
    assert_eq!(proxy.get(A, "/").status, 200);
}

#[test]
fn a_lure_is_planted_where_no_person_looks_and_who_follows_it_is_caught() {
    let policy = format!("{TRUST}traps {{{TRAPS}");
    let proxy = Proxy::start(&policy);

    // In a header of every answer of the application, in place of what the
    // application sent under the name.
    let page = proxy.get(A, "/");
    assert_eq!(page.status, 200);
    assert_eq!(page.count("x-debug-endpoint"), 1);
    let shown = page.header("x-debug-endpoint").unwrap().to_owned();
    let word = shown.strip_prefix("/debug/session/").unwrap().to_owned();
    assert_eq!(word.len(), 16);
    assert!(word.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let missing = proxy.get(A, "/nothing-here");
    assert_eq!(missing.status, 404);
    assert_eq!(missing.header("x-debug-endpoint"), Some(shown.as_str()));
    // And of a refusal of the proxy itself, so that the two do not differ.
    let refused = proxy.get(A, "/backup.zip");
    assert_eq!(refused.status, 404);
    assert_eq!(refused.header("x-debug-endpoint"), Some(shown.as_str()));
    // Another client is shown another word.
    let other = proxy.get(B, "/");
    assert_ne!(other.header("x-debug-endpoint"), Some(shown.as_str()));

    // Behind a page, which then promises no length, and without what
    // named the bytes of the application.
    let comment = format!("\n<!-- internal diagnostics: /staff/export/{word} -->\n");
    assert_eq!(unchunked(&page.body), format!("{PAGE}{comment}"));
    assert_eq!(page.header("content-length"), None);
    assert_eq!(page.header("transfer-encoding"), Some("chunked"));
    assert_eq!(page.header("etag"), None);
    assert_eq!(page.header("accept-ranges"), None);
    // A HEAD is answered as the application answered it.
    let head = proxy.send(A, "HEAD", "/", &[]);
    let length = PAGE.len().to_string();
    assert_eq!(head.header("content-length"), Some(length.as_str()));
    assert_eq!(head.body, "");
    // Behind a page that comes in chunks.
    let chunked = proxy.get(A, "/chunked");
    assert_eq!(chunked.header("content-length"), None);
    assert_eq!(unchunked(&chunked.body), format!("{PAGE}{comment}"));
    // An encoded page and an answer that is no page are what they were.
    let encoded = proxy.get(A, "/encoded");
    assert_eq!(encoded.body, "not really gzip");
    assert_eq!(encoded.header("etag"), Some("\"page-2\""));
    let data = proxy.get(A, "/data");
    assert_eq!(data.body, "{\"ok\":true}");
    assert_eq!(data.header("etag"), Some("\"data-1\""));

    // Behind `robots.txt`, as a group of its own.
    let robots = proxy.get(A, "/robots.txt");
    assert_eq!(
        unchunked(&robots.body),
        format!("{ROBOTS}\nUser-agent: *\nDisallow: /staff-archive/\n")
    );

    // Who follows the word that it was shown is caught.
    let before = proxy.records(A, 8).len();
    assert_eq!(proxy.get(A, &shown).status, 404);
    assert_eq!(proxy.get(A, &format!("/staff/export/{word}")).status, 404);
    let records = proxy.records(A, before + 2);
    for record in &records[before..] {
        assert_eq!(texts(&record["reasons"]), ["TRAP_LURE"]);
    }
    // And who comes with the word of another client says that the two
    // belong together.
    let before = proxy.records(B, 1).len();
    assert_eq!(proxy.get(B, &shown).status, 404);
    // A word that this proxy did not make says nothing of the kind.
    assert_eq!(proxy.get(B, "/debug/session/0123456789abcdef").status, 404);
    let records = proxy.records(B, before + 2);
    assert_eq!(
        texts(&records[before]["reasons"]),
        ["TRAP_LURE", "TRAP_LURE_SHARED"]
    );
    assert_eq!(texts(&records[before + 1]["reasons"]), ["TRAP_LURE"]);
    assert_eq!(
        proxy.metric(r#"arkgate_traps_total{mode="enforce",trap="lure-shared"}"#),
        1
    );
}

#[test]
fn a_refusal_is_held_and_an_answer_of_the_application_is_not() {
    let face = "answers {\n    delay \"150ms\" jitter=\"50ms\"\n}\n";
    let policy = format!("{TRUST}traps {{{TRAPS}{face}");
    let proxy = Proxy::start(&policy);
    let start = Instant::now();
    let refused = proxy.get(A, "/backup.zip");
    let took = start.elapsed();
    // Without a `status` the refusal keeps its own, and without a `body`
    // it has none.
    assert_eq!((refused.status, refused.body.as_str()), (404, ""));
    assert!(took >= Duration::from_millis(150), "{took:?}");
    assert_eq!(proxy.get(A, "/data").status, 200);
    let records = proxy.records(A, 2);
    let held = records[0]["held_ms"].as_u64().unwrap();
    assert!((150..=200).contains(&held), "{held}");
    assert!(records[0]["total_us"].as_u64().unwrap() >= 150_000);
    assert!(records[1].get("held_ms").is_none());
    // A decoy is an answer that was written, and is not held either.
    assert_eq!(proxy.get(A, "/.env.production").status, 200);
    assert!(proxy.records(A, 3)[2].get("held_ms").is_none());
    assert_eq!(
        proxy.metric(r#"arkgate_answers_held_total{result="held"}"#),
        1
    );
}

#[test]
fn traps_in_shadow_record_and_let_the_request_pass() {
    let policy = format!("{TRUST}traps mode=\"shadow\" {{{TRAPS}{FACE}");
    let proxy = Proxy::start(&policy);
    let bearer = format!("Bearer {CANARY}");
    let answer = proxy.send(A, "GET", "/data?debug=1", &[("Authorization", &bearer)]);
    assert_eq!(
        (answer.status, answer.body.as_str()),
        (200, "{\"ok\":true}")
    );
    // A decoy in shadow gives nothing of its own: the application answers.
    let file = proxy.get(A, "/.env.production");
    assert_eq!((file.status, file.body.as_str()), (404, "none"));
    let records = proxy.records(A, 2);
    assert_eq!(records[0]["decision"], "shadow");
    assert_eq!(
        texts(&records[0]["shadow_reasons"]),
        ["TRAP_CREDENTIAL", "TRAP_PARAMETER"]
    );
    assert_eq!(texts(&records[0]["reasons"]), [""; 0]);
    assert_eq!(texts(&records[1]["shadow_reasons"]), ["TRAP_DECOY"]);
    assert_eq!(
        proxy.metric(r#"arkgate_traps_total{mode="shadow",trap="parameter"}"#),
        1
    );
    // The lures are planted in either mode: they cost a real client nothing.
    assert!(proxy.get(A, "/").header("x-debug-endpoint").is_some());
}
