//! The behavior layer of ADR 0051 in a running proxy: it records and
//! changes no answer. Every socket is a loopback one, and every address,
//! account and answer is synthetic.

mod ports;

use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(20);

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

/// One HTTP message from a connection that stays open: the head, and the
/// body that `Content-Length` announces.
fn message(reader: &mut BufReader<TcpStream>) -> Option<(String, String)> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head).ok()? == 0 {
            return None;
        }
    }
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name.eq_ignore_ascii_case("content-length")).then(|| value.trim().parse::<usize>().ok())?
    });
    let mut body = vec![0; length.unwrap_or(0)];
    reader.read_exact(&mut body).ok()?;
    Some((head, String::from_utf8_lossy(&body).into_owned()))
}

/// The application: a login that takes one password, a place that always
/// refuses, and paths that are not there.
fn app() -> SocketAddr {
    let listener = ports::bind();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            thread::spawn(move || {
                socket.set_read_timeout(Some(LIMIT * 4)).unwrap();
                let mut writer = socket.try_clone().unwrap();
                let mut reader = BufReader::new(socket);
                while let Some((head, body)) = message(&mut reader) {
                    let path = head.split(' ').nth(1).unwrap_or("");
                    let (status, text) = match path {
                        "/login" if body.contains("\"right\"") => ("200 OK", "welcome"),
                        "/login" | "/plain" | "/twin" => ("401 Unauthorized", "denied"),
                        path if path.contains("missing") => ("404 Not Found", "none"),
                        _ => ("200 OK", "ok"),
                    };
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{text}",
                        text.len()
                    );
                    if writer.write_all(answer.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

const POLICY: &str = r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
behavior {
    signal "auth-failure-burst" window="1m" min-samples=10 weight=100
    signal "credential-stuffing" window="1m" min-samples=10 distinct=5 weight=100
    signal "enumeration" window="1m" min-samples=20 distinct=15 weight=100
    score "auth" {
        stage enter=50 leave=20 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
    }
    score "recon" {
        stage enter=50 leave=20 {
            action "detect" reason="BHV_RECON_SEEN"
        }
    }
}
route "login" {
    match method="POST" path="/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 65536
        max-inspect-time "500ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
route "twin" {
    match method="POST" path="/twin"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 65536
        max-inspect-time "500ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
}
route "api" {
    match path-prefix="/api"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
route "plain" {
    match path="/plain"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

/// The policy of the replay fixtures: the defaults of ADR 0051 with the
/// weights and stages that `crates/arkgate-behavior/src/replay/tests.rs`
/// uses. The proxy takes the time of the layer from its own monotonic
/// clock and has no setting to inject a tick, so the fixture times are not
/// replayed. Every request of one fixture runs within one bucket of each
/// window, which is what the playback compares against the fixture.
const REPLAY_POLICY: &str = r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
behavior {
    signal "auth-failure-burst" window="5m" min-samples=10 weight=60
    signal "credential-stuffing" window="10m" min-samples=10 distinct=5 weight=80
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50
    score "auth" half-life="10m" {
        stage enter=150 leave=50 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
        stage enter=400 leave=150 {
            action "detect" reason="BHV_AUTH_HIGH"
        }
    }
    score "bot" half-life="10m" {
        stage enter=100 leave=40 {
            action "detect" reason="BHV_BOT_SEEN"
        }
    }
    score "recon" half-life="10m" {
        stage enter=100 leave=40 {
            action "detect" reason="BHV_RECON_SEEN"
        }
    }
}
route "login" {
    match method="POST" path="/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 65536
        max-inspect-time "500ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
route "api" {
    match path-prefix="/api"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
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

/// Writes the files of a proxy and starts it. `policy` is the text of the
/// policy file and `process` is lines of the process file.
fn spawn_with(policy: &str, process: &str) -> (tempfile::TempDir, Process, SocketAddr, SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sockets = [ports::bind(), ports::bind()];
    let [addr, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(root.join("policy.kdl"), policy).unwrap();
    let file = format!(
        "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n{process}listener bind=\"{addr}\" mode=\"waf+gateway\"\nupstream name=\"app\" address=\"{}\"\n",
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
    (dir, Process(child), addr, metrics)
}

/// Writes the files of a proxy with the default policy of these tests.
fn spawn(process: &str) -> (tempfile::TempDir, Process, SocketAddr, SocketAddr) {
    spawn_with(POLICY, process)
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

/// A request of `client`, as the trusted ingress of the policy names it.
fn request(client: &str, method: &str, path: &str, body: &str, close: bool) -> String {
    let close = if close { "Connection: close\r\n" } else { "" };
    format!(
        "{method} {path} HTTP/1.1\r\nHost: example.com\r\nX-Client: {client}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{close}\r\n{body}",
        body.len()
    )
}

fn login(account: &str, password: &str) -> String {
    format!(r#"{{"username":"{account}","password":"{password}"}}"#)
}

impl Proxy {
    fn start(process: &str) -> Self {
        Self::start_with(POLICY, process)
    }

    fn start_with(policy: &str, process: &str) -> Self {
        let (dir, mut process, addr, metrics) = spawn_with(policy, process);
        // A listener that takes a connection does not serve it yet, so the
        // proxy is ready when each listener has answered. The path is the
        // one of no route: nothing counts it.
        let ready = "GET /not-a-route HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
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

    /// The answer to one request of `client`: status, sorted header names
    /// and body.
    fn send(
        &self,
        client: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> (u16, Vec<String>, String) {
        let raw = ask(self.addr, &request(client, method, path, body, true)).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse();
        let mut names: Vec<_> = lines
            .filter_map(|line| Some(line.split_once(':')?.0.to_ascii_lowercase()))
            .collect();
        names.sort();
        (status.unwrap(), names, body.to_owned())
    }

    fn scrape(&self) -> String {
        let raw = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        ask(self.metrics, raw).unwrap()
    }

    /// The value of one series, or 0 while it was never counted.
    fn metric(&self, series: &str) -> u64 {
        let text = self.scrape();
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '));
        value.map_or(0, |value| value.trim().parse().unwrap())
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.dir.path().join("out")).unwrap()
    }

    /// What the process wrote to its error output.
    fn said(&self) -> String {
        fs::read_to_string(self.dir.path().join("err")).unwrap()
    }

    /// The audit records of one client, oldest first.
    fn records(&self, client: &str) -> Vec<Value> {
        let text = self.audit();
        let records = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok());
        let mut records: Vec<_> = records
            .filter(|record| record["client"] == client)
            .collect();
        records.sort_by_key(|record| record["request_id"].as_u64());
        records
    }
}

/// Every text of a `behavior` field is one of these or a reason code of
/// the policy, so no address, account or hash can be in one.
fn only_fixed_names(field: &Value) {
    const NAMES: [&str; 20] = [
        "mode",
        "entity",
        "scores",
        "stage",
        "signals",
        "score",
        "level",
        "action",
        "reason",
        "id",
        "contribution",
        "confidence",
        "window_s",
        "evidence",
        "samples",
        "auth",
        "bot",
        "recon",
        "shadow",
        "ip",
    ];
    const VALUES: [&str; 6] = [
        "detect",
        "BHV_AUTH_SEEN",
        "BHV_RECON_SEEN",
        "auth-failure-burst",
        "credential-stuffing",
        "enumeration",
    ];
    match field {
        Value::Object(fields) => fields.iter().for_each(|(name, value)| {
            assert!(NAMES.contains(&name.as_str()), "{name}");
            only_fixed_names(value);
        }),
        Value::Array(values) => values.iter().for_each(only_fixed_names),
        Value::String(text) => {
            assert!(
                NAMES.contains(&text.as_str()) || VALUES.contains(&text.as_str()),
                "{text}"
            )
        }
        Value::Number(number) => assert!(number.as_u64().is_some_and(|n| n <= 1_000)),
        other => panic!("{other}"),
    }
}

#[test]
fn a_burst_of_failed_logins_is_recorded_and_changes_no_answer() {
    let proxy = Proxy::start("");
    let (attacker, office, plain, scanner) = (
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
    );
    // Ten failed logins of ten accounts: both login signals fire at the
    // tenth, and the answers before and after are what the backend sent.
    // Ten accounts leave room for the seven hash bits of the distinct set;
    // with the five that credential-stuffing needs two could collide.
    let bad = |n: usize| login(&format!("Synthetic-Victim-{}", n % 10), "wrong");
    let first = proxy.send(attacker, "POST", "/login", &bad(0));
    assert_eq!((first.0, first.2.as_str()), (401, "denied"));
    for n in 1..12 {
        assert_eq!(proxy.send(attacker, "POST", "/login", &bad(n)), first);
    }
    let welcome = proxy.send(
        attacker,
        "POST",
        "/login",
        &login("synthetic-victim-0", "right"),
    );
    assert_eq!(
        (welcome.0, welcome.1, welcome.2.as_str()),
        (200, first.1.clone(), "welcome")
    );
    // An office with nine typing errors and its logins, a client on a
    // route without the node, and a client with one account name too long.
    for n in 0..9 {
        let typo = login(&format!("synthetic-colleague-{n}"), "wrong");
        assert_eq!(proxy.send(office, "POST", "/login", &typo), first);
        let fine = login(&format!("synthetic-colleague-{n}"), "right");
        assert_eq!(proxy.send(office, "POST", "/login", &fine).0, 200);
    }
    for _ in 0..12 {
        assert_eq!(proxy.send(plain, "POST", "/plain", &bad(0)), first);
    }
    // A scan of twenty paths that are not there.
    let missing = proxy.send(scanner, "GET", "/api/missing-0", "");
    assert_eq!((missing.0, missing.2.as_str()), (404, "none"));
    for n in 1..20 {
        assert_eq!(
            proxy.send(scanner, "GET", &format!("/api/missing-{n}"), ""),
            missing
        );
    }
    assert_eq!(proxy.send(scanner, "GET", "/api/there", "").0, 200);

    eventually(|| {
        [(attacker, 13), (office, 18), (plain, 12), (scanner, 21)]
            .iter()
            .all(|(client, count)| proxy.records(client).len() == *count)
    });
    let attacks = proxy.records(attacker);
    for (n, record) in attacks.iter().enumerate() {
        assert_eq!(record["decision"], "allow", "{record}");
        assert_eq!(record["behavior"].is_null(), n < 9, "{n}: {record}");
        let staged = record["shadow_reasons"] == serde_json::json!(["BHV_AUTH_SEEN"]);
        assert_eq!(staged, n >= 9, "{n}: {record}");
    }
    let fired = &attacks[9]["behavior"];
    assert_eq!(fired["mode"], "shadow");
    assert_eq!(fired["entity"], "ip");
    assert_eq!(fired["stage"]["reason"], "BHV_AUTH_SEEN");
    let ids: Vec<_> = fired["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| &s["id"])
        .collect();
    assert_eq!(ids, ["auth-failure-burst", "credential-stuffing"]);
    assert_eq!(fired["signals"][0]["evidence"]["samples"], 10);
    // The stage shows on the later requests, the good login included.
    assert!(attacks[12]["behavior"]["signals"].is_null());
    assert_eq!(attacks[12]["behavior"]["stage"]["score"], "auth");
    // The twins are silent, and the route without the node was not counted.
    for client in [office, plain] {
        for record in proxy.records(client) {
            assert!(record["behavior"].is_null(), "{record}");
            assert_eq!(record["shadow_reasons"], serde_json::json!([]), "{record}");
        }
    }
    // Two clients that a dual-stack ingress names in the mapped form, with
    // six failures each: each is its own client, so nothing fires.
    for n in 0..6 {
        for mapped in ["::ffff:198.51.100.5", "::ffff:198.51.100.6"] {
            assert_eq!(proxy.send(mapped, "POST", "/login", &bad(n)), first);
        }
    }
    for mapped in ["::ffff:198.51.100.5", "::ffff:198.51.100.6"] {
        eventually(|| proxy.records(mapped).len() == 6);
        for record in proxy.records(mapped) {
            assert!(record["behavior"].is_null(), "{record}");
        }
    }
    let scans = proxy.records(scanner);
    assert!(
        scans[..19]
            .iter()
            .all(|record| record["behavior"].is_null())
    );
    assert_eq!(scans[19]["behavior"]["signals"][0]["id"], "enumeration");
    assert_eq!(
        scans[20]["shadow_reasons"],
        serde_json::json!(["BHV_RECON_SEEN"])
    );

    for (series, count) in [
        (
            r#"arkgate_behavior_signals_total{mode="shadow",signal="auth-failure-burst"}"#,
            1,
        ),
        (
            r#"arkgate_behavior_signals_total{mode="shadow",signal="credential-stuffing"}"#,
            1,
        ),
        (
            r#"arkgate_behavior_signals_total{mode="shadow",signal="enumeration"}"#,
            1,
        ),
        (
            r#"arkgate_behavior_stages_total{action="detect",mode="shadow",score="auth"}"#,
            1,
        ),
        (
            r#"arkgate_behavior_stages_total{action="detect",mode="shadow",score="recon"}"#,
            1,
        ),
        (r#"arkgate_behavior_errors_total{cause="panic"}"#, 0),
        (r#"arkgate_behavior_errors_total{cause="lock"}"#, 0),
        (r#"arkgate_behavior_errors_total{cause="refused"}"#, 0),
    ] {
        assert_eq!(proxy.metric(series), count, "{series}");
    }
    // Three clients have a cell. The one on the plain route has none.
    eventually(|| proxy.metric(r#"arkgate_behavior_cells{kind="ip"}"#) == 5);

    // Nothing that names a client or an account left the request path.
    let (audit, metrics, said) = (proxy.audit(), proxy.scrape(), proxy.said());
    for text in [&audit, &metrics, &said] {
        assert!(!text.to_ascii_lowercase().contains("synthetic"), "{text}");
    }
    // The error output has no address of a client either, in any form.
    for part in ["198.51.100", "c633:64", "missing"] {
        assert!(!said.contains(part), "{said}");
    }
    assert!(!metrics.contains("198.51.100") && !metrics.contains("missing"));
    for line in metrics
        .lines()
        .filter(|line| line.starts_with("arkgate_behavior"))
    {
        let labels = line
            .split_once('{')
            .map_or("", |(_, rest)| rest.split('}').next().unwrap());
        for label in labels.split(',').filter(|label| !label.is_empty()) {
            let (name, value) = label.split_once('=').unwrap();
            let value = value.trim_matches('"');
            let known = match name {
                "mode" => value == "shadow",
                "action" => value == "detect",
                "kind" => value == "ip",
                "signal" => {
                    value.ends_with("burst")
                        || value.ends_with("stuffing")
                        || value == "enumeration"
                }
                "score" => ["auth", "bot", "recon"].contains(&value),
                "cause" => [
                    "panic", "lock", "refused", "account", "capacity", "idle", "pinned",
                ]
                .contains(&value),
                "le" => true,
                _ => false,
            };
            assert!(known, "{line}");
        }
    }
    for record in audit
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
    {
        if !record["behavior"].is_null() {
            only_fixed_names(&record["behavior"]);
            assert!(record["behavior"].to_string().len() <= 1_024);
        }
    }
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../arkgate-behavior/tests/fixtures")
        .join(name)
}

fn expand_label(label: &str, index: u32) -> String {
    match label.strip_suffix('*') {
        Some(stem) => format!("{stem}{index}"),
        None => label.to_owned(),
    }
}

/// One expanded observation of a fixture, as the replay driver reads it.
struct ObsRow {
    ip: String,
    role: Option<String>,
    status: u16,
    account: Option<String>,
    path: String,
}

fn parse_obs(text: &str) -> Vec<ObsRow> {
    let mut out = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fail = |what: &str| -> ! { panic!("line {}: {what}", number + 1) };
        let mut fields = HashMap::new();
        for word in line.split_whitespace() {
            let (key, value) = word.split_once('=').unwrap_or_else(|| fail(word));
            fields.insert(key, value);
        }
        let number_of = |key: &str| -> u32 {
            fields
                .get(key)
                .unwrap_or_else(|| fail(key))
                .parse()
                .unwrap_or_else(|_| fail(key))
        };
        let _ = number_of("t");
        let ip = (*fields.get("ip").unwrap_or_else(|| fail("ip"))).to_owned();
        let status = u16::try_from(number_of("status")).unwrap_or_else(|_| fail("status"));
        let role = fields.get("role").map(|role| (*role).to_owned());
        let times = fields
            .get("times")
            .map(|value| value.parse::<u32>().unwrap_or_else(|_| fail("times")))
            .unwrap_or(1);
        for index in 0..times {
            let account = fields.get("account").map(|a| expand_label(a, index));
            let path = fields
                .get("path")
                .map_or_else(|| "/".to_owned(), |p| expand_label(p, index));
            out.push(ObsRow {
                ip: ip.clone(),
                role: role.clone(),
                status,
                account,
                path,
            });
        }
    }
    out
}

/// One firing as the fixture expects it.
struct FiredLine {
    id: String,
    contribution: u64,
    confidence: u64,
    samples: u64,
}

/// One line of a fixture's `.expect` file.
struct ExpectLine {
    ip: String,
    fired: Vec<FiredLine>,
    scores: [u64; 3],
}

fn parse_expect(text: &str) -> Vec<ExpectLine> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut fields = HashMap::new();
            for word in line.split_whitespace() {
                if let Some((key, value)) = word.split_once('=') {
                    fields.insert(key, value);
                }
            }
            let fired = match fields["fired"] {
                "-" => Vec::new(),
                list => list
                    .split(',')
                    .map(|item| {
                        let (id, rest) = item.split_once(':').unwrap();
                        let (contribution, rest) = rest.split_once('@').unwrap();
                        let (confidence, samples) = rest.split_once('/').unwrap();
                        FiredLine {
                            id: id.to_owned(),
                            contribution: contribution.parse().unwrap(),
                            confidence: confidence.parse().unwrap(),
                            samples: samples.parse().unwrap(),
                        }
                    })
                    .collect(),
            };
            let score =
                |name: &str| -> u64 { fields[name].split_once('/').unwrap().0.parse().unwrap() };
            ExpectLine {
                ip: fields["ip"].to_owned(),
                fired,
                scores: [score("auth"), score("bot"), score("recon")],
            }
        })
        .collect()
}

/// Plays recorded fixtures from `crates/arkgate-behavior/tests/fixtures` as
/// real requests on loopback and compares what the proxy records with the
/// fixture's expected lines.
///
/// The proxy has no way to inject a tick into the behavior layer: it reads
/// its monotonic clock in steps of 100 ms. The time of a fixture is
/// therefore not replayed. All requests of one fixture run within one
/// bucket of each window, so each signal can fire once, at the first line
/// where the fixture expects it; the test compares that first firing, its
/// contribution, confidence, samples and scores, the silence of every other
/// line and the metrics. A fixture whose result depends on elapsed ticks,
/// such as `burst-too-slow`, stays in the replay driver.
#[test]
fn recorded_fixtures_play_through_the_proxy() {
    for name in [
        "stuffing",
        "burst-fast",
        "office-typos",
        "office",
        "two-entities",
    ] {
        let obs = fs::read_to_string(fixture_path(&format!("{name}.obs"))).unwrap();
        let expect = fs::read_to_string(fixture_path(&format!("{name}.expect"))).unwrap();
        let observed = parse_obs(&obs);
        let expected = parse_expect(&expect);
        assert_eq!(observed.len(), expected.len(), "{name}");
        for (row, line) in observed.iter().zip(&expected) {
            assert_eq!(row.ip, line.ip, "{name}");
        }
        let mut clients = BTreeMap::new();
        for row in &observed {
            let next = clients.len() + 1;
            clients
                .entry(row.ip.clone())
                .or_insert_with(|| format!("198.51.100.{next}"));
        }
        let proxy = Proxy::start_with(REPLAY_POLICY, "");
        let socket = TcpStream::connect_timeout(&proxy.addr, LIMIT).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        let mut writer = socket.try_clone().unwrap();
        let mut reader = BufReader::new(socket);
        for (index, row) in observed.iter().enumerate() {
            let client = &clients[&row.ip];
            let (method, path, body) = match row.role.as_deref() {
                Some("login") => {
                    let account = row.account.as_deref().unwrap_or_default();
                    let password = if row.status < 400 { "right" } else { "wrong" };
                    ("POST", "/login".to_owned(), login(account, password))
                }
                Some("api") => {
                    let path = if row.path.starts_with("/api") {
                        row.path.clone()
                    } else {
                        format!("/api{}", row.path)
                    };
                    ("GET", path, String::new())
                }
                other => panic!("{name} line {}: role {other:?}", index + 1),
            };
            writer
                .write_all(request(client, method, &path, &body, false).as_bytes())
                .unwrap();
            let (head, _) = message(&mut reader)
                .unwrap_or_else(|| panic!("{name} line {}: no answer", index + 1));
            let status: u16 = head
                .lines()
                .next()
                .unwrap()
                .split(' ')
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(status, row.status, "{name} line {}", index + 1);
        }
        let wanted: HashSet<String> = clients.values().cloned().collect();
        let mut records = Vec::new();
        eventually(|| {
            records = proxy
                .audit()
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .filter(|record| {
                    record["client"]
                        .as_str()
                        .is_some_and(|client| wanted.contains(client))
                })
                .collect();
            records.sort_by_key(|record| record["request_id"].as_u64());
            records.len() == observed.len()
        });
        // Inside one bucket only the first firing of a signal can happen.
        let mut first = HashMap::new();
        for (index, line) in expected.iter().enumerate() {
            for fired in &line.fired {
                first.entry(fired.id.clone()).or_insert(index);
            }
        }
        for (index, (record, line)) in records.iter().zip(&expected).enumerate() {
            let new: Vec<&FiredLine> = line
                .fired
                .iter()
                .filter(|fired| first.get(&fired.id) == Some(&index))
                .collect();
            let behavior = &record["behavior"];
            if new.is_empty() {
                assert!(behavior.is_null(), "{name} line {}: {record}", index + 1);
                assert_eq!(
                    record["shadow_reasons"],
                    json!([]),
                    "{name} line {}",
                    index + 1
                );
                continue;
            }
            assert_eq!(behavior["mode"], "shadow", "{name} line {}", index + 1);
            assert_eq!(behavior["entity"], "ip", "{name} line {}", index + 1);
            assert!(
                behavior["stage"].is_null(),
                "{name} line {}: {record}",
                index + 1
            );
            let signals = behavior["signals"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} line {}: no signals: {record}", index + 1));
            assert_eq!(signals.len(), new.len(), "{name} line {}", index + 1);
            for fired in new {
                let window_s = match fired.id.as_str() {
                    "auth-failure-burst" => 300,
                    "credential-stuffing" => 600,
                    "enumeration" => 300,
                    other => panic!("{other}"),
                };
                let signal = signals
                    .iter()
                    .find(|signal| signal["id"] == fired.id.as_str())
                    .unwrap_or_else(|| panic!("{name}: no signal {} in {record}", fired.id));
                assert_eq!(
                    signal["contribution"], fired.contribution,
                    "{name}: {}",
                    fired.id
                );
                assert_eq!(
                    signal["confidence"], fired.confidence,
                    "{name}: {}",
                    fired.id
                );
                assert_eq!(
                    signal["evidence"]["samples"], fired.samples,
                    "{name}: {}",
                    fired.id
                );
                assert_eq!(signal["window_s"], window_s, "{name}: {}", fired.id);
            }
            let mut scores = serde_json::Map::new();
            for (score, value) in ["auth", "bot", "recon"].into_iter().zip(line.scores) {
                if value > 0 {
                    scores.insert(score.to_owned(), json!(value));
                }
            }
            assert_eq!(
                behavior["scores"],
                Value::Object(scores),
                "{name} line {}",
                index + 1
            );
        }
        for signal in ["auth-failure-burst", "credential-stuffing", "enumeration"] {
            let series =
                format!(r#"arkgate_behavior_signals_total{{mode="shadow",signal="{signal}"}}"#);
            let want = u64::from(first.contains_key(signal));
            assert_eq!(proxy.metric(&series), want, "{name}: {series}");
        }
        for score in ["auth", "bot", "recon"] {
            let series = format!(
                r#"arkgate_behavior_stages_total{{action="detect",mode="shadow",score="{score}"}}"#
            );
            assert_eq!(proxy.metric(&series), 0, "{name}: {series}");
        }
        for cause in ["panic", "lock", "refused", "account"] {
            let series = format!(r#"arkgate_behavior_errors_total{{cause="{cause}"}}"#);
            assert_eq!(proxy.metric(&series), 0, "{name}: {series}");
        }
        eventually(|| proxy.metric(r#"arkgate_behavior_cells{kind="ip"}"#) == clients.len() as u64);
        assert_eq!(
            proxy.metric("arkgate_behavior_seconds_count"),
            observed.len() as u64,
            "{name}"
        );
    }
}

/// A request that the WAF itself blocks is no failed sign-in. Upstream
/// answers with a failure status still are.
#[test]
fn a_blocked_login_is_not_a_failed_sign_in() {
    let blocked = POLICY.replacen(
        "schema-version 1\n",
        "schema-version 1\nrule \"block-login\" {\n    when { path exact=\"/login\" }\n    action \"block\" status=403 reason=\"SYNTHETIC_BLOCK\"\n}\n",
        1,
    );
    let proxy = Proxy::start_with(&blocked, "");
    let victim = "198.51.100.9";
    for n in 0..40 {
        let body = login(&format!("blocked-{n}"), "wrong");
        let answer = proxy.send(victim, "POST", "/login", &body);
        assert_eq!((answer.0, answer.2.as_str()), (403, ""));
    }
    eventually(|| proxy.records(victim).len() == 40);
    for record in proxy.records(victim) {
        assert_eq!(record["decision"], "block", "{record}");
        assert_eq!(record["status"], 403, "{record}");
        assert!(record["behavior"].is_null(), "{record}");
        assert_eq!(record["shadow_reasons"], json!([]), "{record}");
    }
    assert_eq!(
        proxy
            .metric(r#"arkgate_behavior_signals_total{mode="shadow",signal="auth-failure-burst"}"#),
        0
    );
    assert_eq!(
        proxy.metric(r#"arkgate_behavior_errors_total{cause="refused"}"#),
        0
    );

    // Upstream 401 answers on the same login route still count.
    let proxy = Proxy::start("");
    let attacker = "198.51.100.10";
    for n in 0..40 {
        let body = login(&format!("upstream-{}", n % 5), "wrong");
        assert_eq!(proxy.send(attacker, "POST", "/login", &body).0, 401);
    }
    eventually(|| proxy.records(attacker).len() == 40);
    let records = proxy.records(attacker);
    assert!(
        records[..9]
            .iter()
            .all(|record| record["behavior"].is_null())
    );
    assert_eq!(
        records[9]["behavior"]["signals"][0]["id"],
        "auth-failure-burst"
    );
    assert_eq!(
        records[9]["behavior"]["signals"][0]["evidence"]["samples"],
        10
    );
    assert_eq!(records[39]["shadow_reasons"], json!(["BHV_AUTH_SEEN"]));
    assert_eq!(
        proxy
            .metric(r#"arkgate_behavior_signals_total{mode="shadow",signal="auth-failure-burst"}"#),
        1
    );
}

/// Every request comes from another address. The table holds what the
/// process file allows, no request fails, and a login whose account cannot
/// be read is a login all the same.
#[test]
fn a_flood_of_clients_stays_within_the_table_and_fails_no_request() {
    let proxy = Proxy::start("behavior-cells 1024\n");
    let socket = TcpStream::connect_timeout(&proxy.addr, LIMIT).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let mut writer = socket.try_clone().unwrap();
    let mut reader = BufReader::new(socket);
    let long = "a".repeat(300);
    for n in 0..3_000u32 {
        let client = format!("203.0.{}.{}", n / 250, n % 250);
        let body = match n % 3 {
            0 => login(&format!("synthetic-{n}"), "wrong"),
            1 => login(&long, "wrong"),
            _ => r#"{"password":"wrong"}"#.to_owned(),
        };
        let raw = request(&client, "POST", "/login", &body, false);
        writer.write_all(raw.as_bytes()).unwrap();
        let (head, body) = message(&mut reader).unwrap();
        assert!(
            head.starts_with("HTTP/1.1 401 ") && body == "denied",
            "{n}: {head}"
        );
    }
    eventually(|| proxy.metric(r#"arkgate_behavior_errors_total{cause="account"}"#) == 2_000);
    eventually(|| proxy.metric(r#"arkgate_behavior_seconds_count"#) == 3_000);
    // The cells gauge is read once a second by the reload thread.
    eventually(|| {
        let cells = proxy.metric(r#"arkgate_behavior_cells{kind="ip"}"#);
        (1..=1_024).contains(&cells)
    });
    let cells = proxy.metric(r#"arkgate_behavior_cells{kind="ip"}"#);
    assert!((1..=1_024).contains(&cells), "{cells}");
    assert!(proxy.metric(r#"arkgate_behavior_evictions_total{cause="capacity",kind="ip"}"#) > 0);
    for cause in ["panic", "lock", "refused"] {
        let series = format!(r#"arkgate_behavior_errors_total{{cause="{cause}"}}"#);
        assert_eq!(proxy.metric(&series), 0);
    }
    let said = proxy.said();
    for text in [&proxy.audit(), &said] {
        assert!(!text.contains("synthetic") && !text.contains(&long[..32]));
    }
    assert!(!said.contains("203.0."), "{said}");
}

/// The time of a request with a body of 62 KiB on the route with the
/// `account` node against the same request on a route without the node.
/// Run it in a release build: `cargo test --release -p arkgate-cli --test
/// behavior -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn the_cost_of_the_account_read() {
    let proxy = Proxy::start("");
    // A thousand keys, so that parsing it is work: 62 KiB in all.
    let pad: String = (0..1_000)
        .map(|n| format!(r#","k{n:03}":"{}""#, "x".repeat(54)))
        .collect();
    let body = format!(r#"{{"username":"synthetic-m","password":"wrong"{pad}}}"#);
    assert!(
        (62 * 1024..64 * 1024).contains(&body.len()),
        "{}",
        body.len()
    );
    for n in 0..220 {
        let client = format!("198.51.{}.{}", 100 + n / 200, n % 200);
        assert_eq!(proxy.send(&client, "POST", "/login", &body).0, 401);
        assert_eq!(proxy.send(&client, "POST", "/twin", &body).0, 401);
    }
    let mut times = [Vec::new(), Vec::new()];
    eventually(|| {
        let text = proxy.audit();
        let records = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok());
        times = [Vec::new(), Vec::new()];
        for record in records {
            let routes = ["login", "twin"];
            let Some(route) = routes.iter().position(|route| record["route"] == *route) else {
                continue;
            };
            let read = |name: &str| record[name].as_u64().unwrap();
            times[route].push((read("total_us"), read("engine_us")));
        }
        times.iter().all(|times| times.len() == 220)
    });
    for (name, times) in ["node", "twin"].into_iter().zip(&times) {
        // The first twenty warm the process up.
        let median = |pick: fn(&(u64, u64)) -> u64| {
            let mut values: Vec<u64> = times[20..].iter().map(pick).collect();
            values.sort_unstable();
            values[values.len() / 2]
        };
        println!(
            "{name}: median of {} total {} us, engine {} us",
            times.len() - 20,
            median(|time| time.0),
            median(|time| time.1)
        );
    }
}

#[test]
fn a_table_size_outside_the_range_refuses_the_start() {
    for cells in ["1023", "1048577"] {
        let (dir, mut process, ..) = spawn(&format!("behavior-cells {cells}\n"));
        let mut code = None;
        eventually(|| {
            code = process.0.try_wait().unwrap();
            code.is_some()
        });
        assert!(!code.unwrap().success());
        let said = fs::read_to_string(dir.path().join("err")).unwrap();
        assert!(
            said.contains("behavior-cells is 1024 to 1048576 cells"),
            "{said}"
        );
    }
}
