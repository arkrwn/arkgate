//! The admin role as a process, over TLS, with two proxies behind it.
mod ports;

use openssl::{
    ssl::{SslConnector, SslMethod, SslVerifyMode},
    x509::X509,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(20);
const PASSWORD: &str = "synthetic-password-1";
const POLICY: &str = "schema-version 1\nrule \"deny\" mode=\"shadow\" {\n    when { path exact=\"/deny\" }\n    action \"block\" status=403 reason=\"DENY\"\n}\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n";

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn arkgate(args: &[&str], dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_arkgate"));
    command.args(args).current_dir(dir);
    command
}

fn start(args: &[&str], dir: &Path) -> Process {
    let mut command = arkgate(args, dir);
    let quiet = command.stdout(Stdio::null()).stderr(Stdio::null());
    Process(quiet.spawn().unwrap())
}

#[track_caller]
fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < LIMIT, "expected state was not reached");
        thread::sleep(Duration::from_millis(50));
    }
}

fn free() -> SocketAddr {
    let listener = ports::bind();
    listener.local_addr().unwrap()
}

fn upstream() -> SocketAddr {
    upstream_named("")
}

/// An upstream that says who it is in a header of its answer.
fn upstream_named(name: &'static str) -> SocketAddr {
    let listener = ports::bind();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.read(&mut [0; 4096]);
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nX-Upstream: {name}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(answer.as_bytes());
            });
        }
    });
    addr
}

fn plain(addr: SocketAddr, path: &str) -> String {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return String::new();
    };
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(request.as_bytes());
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

struct Admin {
    addr: SocketAddr,
    cert: PathBuf,
}

#[derive(Default)]
struct Person {
    cookie: String,
    csrf: String,
}

impl Admin {
    /// Returns the head and the body. The certificate has to be the expected
    /// one and has to be valid for localhost.
    fn send(
        &self,
        who: &Person,
        method: &str,
        path: &str,
        body: &Value,
    ) -> Option<(String, String)> {
        self.with_headers(who, method, path, body, "")
    }

    fn with_headers(
        &self,
        who: &Person,
        method: &str,
        path: &str,
        body: &Value,
        extra: &str,
    ) -> Option<(String, String)> {
        let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
        let cert = X509::from_pem(&fs::read(&self.cert).ok()?).ok()?;
        tls.cert_store_mut().add_cert(cert).unwrap();
        tls.set_verify(SslVerifyMode::PEER);
        let stream = TcpStream::connect(self.addr).ok()?;
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        let mut stream = tls.build().connect("localhost", stream).ok()?;
        let body = body.to_string();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nContent-Type: application/json\r\nCookie: {}\r\nX-Arkgate-Token: {}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            who.cookie,
            who.csrf,
            body.len()
        );
        stream.write_all(request.as_bytes()).ok()?;
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes);
        let text = String::from_utf8(bytes).ok()?;
        let (head, body) = text.split_once("\r\n\r\n")?;
        Some((head.to_owned(), body.to_owned()))
    }

    fn api(&self, who: &Person, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let path = format!("/api/v1/{path}");
        let (head, body) = self.send(who, method, &path, body).unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(&body).unwrap())
    }

    fn sign_in(&self, name: &str) -> Person {
        let body = json!({"name": name, "password": PASSWORD});
        let nobody = Person::default();
        let (head, body) = self
            .send(&nobody, "POST", "/api/v1/session", &body)
            .unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let cookie = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(": ")?;
                name.eq_ignore_ascii_case("set-cookie").then_some(value)
            })
            .unwrap();
        let body: Value = serde_json::from_str(&body).unwrap();
        Person {
            cookie: cookie.split(';').next().unwrap().into(),
            csrf: body["csrf"].as_str().unwrap().into(),
        }
    }
}

fn account(dir: &Path, name: &str, role: &str, password: &str) -> bool {
    let args = ["account", "admin.kdl", "set", name, "--role", role];
    let mut child = arkgate(&args, dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let _ = writeln!(input, "{password}");
    drop(input);
    child.wait().unwrap().success()
}

fn admin_file(dir: &Path, addr: SocketAddr, extra: &str) {
    let text = format!(
        "state \"admin\"\nstore \"store\"\nfiles \"files\"\ninitial \"files/policy.kdl\"\nbind \"{addr}\"\n{extra}"
    );
    fs::write(dir.join("admin.kdl"), text).unwrap();
}

#[test]
fn a_change_in_the_admin_role_reaches_two_proxies_that_outlive_it() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir(dir.join("files")).unwrap();
    fs::write(dir.join("files/policy.kdl"), POLICY).unwrap();
    let app = upstream();
    let proxies = [(free(), free()), (free(), free())];
    let list: String = proxies
        .iter()
        .enumerate()
        .map(|(at, (_, metrics))| format!("proxy name=\"p{at}\" metrics=\"{metrics}\"\n"))
        .collect();
    let addr = free();
    admin_file(dir, addr, &list);
    assert!(account(dir, "ada", "editor", PASSWORD));
    assert!(account(dir, "ben", "approver", PASSWORD));
    assert!(!account(dir, "eve", "editor", "short"));
    let listed = arkgate(&["account", "admin.kdl", "list"], dir)
        .output()
        .unwrap();
    assert_eq!(listed.stdout, b"ada\teditor\nben\tapprover\n");

    let serve = ["serve", "--role", "admin", "admin.kdl"];
    let running = start(&serve, dir);
    let admin = Admin {
        addr,
        cert: dir.join("admin/tls/self-signed.crt"),
    };
    let nobody = Person::default();
    let empty = json!({});
    eventually(|| admin.send(&nobody, "GET", "/", &empty).is_some());
    let (head, page) = admin.send(&nobody, "GET", "/", &empty).unwrap();
    assert!(!page.contains("data-oidc"));
    assert!(
        admin
            .send(&nobody, "GET", "/oidc/start", &empty)
            .unwrap()
            .0
            .contains(" 404 ")
    );
    assert!(head.contains("default-src 'none'") && page.contains("<!doctype html>"));
    assert_eq!(admin.api(&nobody, "GET", "policy", &empty).0, 401);
    assert!(!plain(addr, "/").contains("200 OK"));
    // A second process must not touch the same state or address.
    let second = arkgate(&serve, dir).output().unwrap();
    assert_eq!(second.status.code(), Some(1));

    let mut children = Vec::new();
    for (at, (listen, metrics)) in proxies.iter().enumerate() {
        let name = format!("proxy{at}.kdl");
        let text = format!(
            "managed store=\"store\" key=\"admin/signing.pub\"\nstate \"state{at}\"\nmetrics \"{metrics}\"\nthreads 1\nlistener bind=\"{listen}\" mode=\"waf\" fixed=\"app\"\nupstream name=\"app\" address=\"{app}\"\n"
        );
        fs::write(dir.join(&name), text).unwrap();
        children.push(start(&["serve", &name], dir));
    }
    let all = |status: &str| {
        let has = |(listen, _): &(SocketAddr, SocketAddr)| plain(*listen, "/deny").contains(status);
        proxies.iter().all(has)
    };
    eventually(|| all(" 200 "));

    let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let (_, issued) = admin.api(
        &ada,
        "POST",
        "tokens",
        &json!({"name":"tools","expires":expires}),
    );
    let key = issued["token"].as_str().unwrap();
    let accept = "Accept: application/json, text/event-stream\r\n";
    let headers =
        format!("{accept}Authorization: Bearer {key}\r\nMCP-Protocol-Version: 2025-11-25\r\n");
    let mcp = |message: Value| {
        admin
            .with_headers(&nobody, "POST", "/mcp", &message, &headers)
            .unwrap()
    };
    assert!(
        admin
            .with_headers(&ada, "POST", "/mcp", &empty, accept)
            .unwrap()
            .0
            .contains(" 401 ")
    );
    assert!(
        admin
            .send(&nobody, "GET", "/mcp", &empty)
            .unwrap()
            .0
            .contains(" 405 ")
    );
    let (_, data) = mcp(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&data).unwrap()["result"]["protocolVersion"],
        "2025-11-25"
    );
    let (head, data) = mcp(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    assert!(head.contains(" 202 ") && data.is_empty());
    let (_, data) = mcp(json!({"jsonrpc":"2.0","id":"t","method":"tools/list"}));
    let listed = serde_json::from_str::<Value>(&data).unwrap()["result"]["tools"].clone();
    let names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "proxies",
            "policy",
            "versions",
            "version",
            "analytics",
            "map",
            "events",
            "scores",
            "judgments",
            "packs",
            "domains",
            "domain",
            "settings_catalog",
            "settings_fleet",
            "roles",
            "proposals",
            "proposal",
            "audit",
            "policy_check",
            "flow_simulate",
            "flow_suggest",
            "order_learn",
            "propose",
        ]
    );
    let (_, data) =
        mcp(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"policy"}}));
    let reply: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(reply["result"]["structuredContent"]["untrusted"], true);
    assert_eq!(
        reply["result"]["structuredContent"]["data"]["version"]["sequence"],
        1
    );
    let text = POLICY.replace("mode=\"shadow\"", "mode=\"enforce\"");
    let change = json!({"base": 1, "summary": "Enforce the rule", "text": text});
    assert_eq!(admin.api(&ada, "POST", "proposals", &change).0, 201);
    assert_eq!(
        admin.api(&ada, "POST", "proposals/1/approve", &empty).0,
        403
    );
    assert!(all(" 200 "));
    assert_eq!(
        admin.api(&ben, "POST", "proposals/1/approve", &empty).0,
        200
    );
    eventually(|| all(" 403 "));
    eventually(|| {
        let view = admin.api(&ben, "GET", "overview", &empty).1;
        let replicas = view["replicas"].as_array().unwrap();
        replicas.len() == 2 && replicas.iter().all(|r| r["sequence"] == 2)
    });

    drop(running);
    assert!(admin.send(&nobody, "GET", "/", &empty).is_none());
    assert!(all(" 403 "));
}

#[test]
fn an_approved_upstream_moves_the_traffic_of_a_proxy_that_allows_its_network() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir(dir.join("files")).unwrap();
    fs::write(dir.join("files/policy.kdl"), POLICY).unwrap();
    let (old, new) = (upstream_named("old"), upstream_named("new"));
    // The first proxy allows loopback for upstreams of a snapshot, the
    // second allows nothing.
    let proxies = [(free(), free()), (free(), free())];
    let list: String = proxies
        .iter()
        .enumerate()
        .map(|(at, (_, metrics))| format!("proxy name=\"p{at}\" metrics=\"{metrics}\"\n"))
        .collect();
    let addr = free();
    admin_file(
        dir,
        addr,
        &format!("{list}upstream-network \"127.0.0.0/8\"\n"),
    );
    assert!(account(dir, "ada", "editor", PASSWORD));
    assert!(account(dir, "ben", "approver", PASSWORD));
    let running = start(&["serve", "--role", "admin", "admin.kdl"], dir);
    let admin = Admin {
        addr,
        cert: dir.join("admin/tls/self-signed.crt"),
    };
    let (nobody, empty) = (Person::default(), json!({}));
    eventually(|| admin.send(&nobody, "GET", "/", &empty).is_some());
    let mut children = Vec::new();
    for (at, (listen, metrics)) in proxies.iter().enumerate() {
        let name = format!("proxy{at}.kdl");
        let allow = if at == 0 {
            "upstream_network \"127.0.0.0/8\"\n"
        } else {
            ""
        };
        let text = format!(
            "managed store=\"store\" key=\"admin/signing.pub\"\nstate \"state{at}\"\nmetrics \"{metrics}\"\nthreads 1\nlistener bind=\"{listen}\" mode=\"waf\" fixed=\"app\"\nupstream name=\"app\" address=\"{old}\"\n{allow}"
        );
        fs::write(dir.join(&name), text).unwrap();
        children.push(start(&["serve", &name], dir));
    }
    let from =
        |at: usize, name: &str| plain(proxies[at].0, "/").contains(&format!("X-Upstream: {name}"));
    eventually(|| from(0, "old") && from(1, "old"));

    let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
    let settings =
        |address: SocketAddr| json!({"upstreams": [{"name": "app", "address": address}]});
    // An address outside the networks of the admin role is not even proposed.
    let outside = json!({"base": 1, "summary": "Move", "text": POLICY, "settings": settings("192.0.2.1:80".parse().unwrap())});
    assert_eq!(admin.api(&ada, "POST", "proposals", &outside).0, 422);
    let change =
        json!({"base": 1, "summary": "Move the app", "text": POLICY, "settings": settings(new)});
    assert_eq!(admin.api(&ada, "POST", "proposals", &change).0, 201);
    assert!(from(0, "old"));
    assert_eq!(
        admin.api(&ben, "POST", "proposals/1/approve", &empty).0,
        200
    );
    eventually(|| from(0, "new"));
    // The proxy that allows no network keeps its last good snapshot, and
    // the admin role shows it as behind.
    let sequence = |name: &str| {
        let view = admin.api(&ben, "GET", "overview", &empty).1;
        let replicas = view["replicas"].as_array().unwrap().clone();
        let found = replicas.into_iter().find(|r| r["name"] == name);
        found.map(|r| r["sequence"].clone())
    };
    eventually(|| sequence("p0") == Some(json!(2)));
    assert!(from(1, "old"));
    // What a proxy applied reaches the admin role with its next report,
    // so the first snapshot of this proxy can still be on its way.
    eventually(|| sequence("p1") == Some(json!(1)));
    assert!(from(1, "old"));

    // A proposal without settings keeps the upstream, and one with an
    // empty list gives the file its say again, for both proxies.
    let text = POLICY.replace("mode=\"shadow\"", "mode=\"enforce\"");
    let change = json!({"base": 2, "summary": "Enforce", "text": text});
    assert_eq!(admin.api(&ada, "POST", "proposals", &change).0, 201);
    assert_eq!(
        admin.api(&ben, "POST", "proposals/2/approve", &empty).0,
        200
    );
    eventually(|| plain(proxies[0].0, "/deny").contains(" 403 "));
    assert!(from(0, "new") && from(1, "old"));
    assert!(
        plain(proxies[1].0, "/deny").contains(" 200 "),
        "the policy came without its upstreams"
    );
    let change = json!({"base": 3, "summary": "Back", "text": text, "settings": {"upstreams": []}});
    assert_eq!(admin.api(&ada, "POST", "proposals", &change).0, 201);
    assert_eq!(
        admin.api(&ben, "POST", "proposals/3/approve", &empty).0,
        200
    );
    eventually(|| from(0, "old") && plain(proxies[1].0, "/deny").contains(" 403 "));
    drop(running);
}

#[test]
fn a_supplied_certificate_is_used_and_a_broken_one_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir(dir.join("files")).unwrap();
    fs::write(dir.join("files/policy.kdl"), POLICY).unwrap();
    // The certificate of another installation stands in for an operator's own.
    let addr = free();
    admin_file(dir, addr, "");
    let serve = ["serve", "--role", "admin", "admin.kdl"];
    let own = [dir.join("own.crt"), dir.join("own.key")];
    {
        let _first = start(&serve, dir);
        let made = dir.join("admin/tls");
        // It answers only after both files are complete.
        let admin = Admin {
            addr,
            cert: made.join("self-signed.crt"),
        };
        let nobody = Person::default();
        eventually(|| admin.cert.exists() && admin.send(&nobody, "GET", "/", &json!({})).is_some());
        fs::copy(made.join("self-signed.crt"), &own[0]).unwrap();
        fs::copy(made.join("self-signed.key"), &own[1]).unwrap();
    }
    fs::remove_dir_all(dir.join("admin/tls")).unwrap();
    let addr = free();
    admin_file(dir, addr, "tls cert=\"own.crt\" key=\"own.key\"\n");
    {
        let _second = start(&serve, dir);
        let admin = Admin {
            addr,
            cert: own[0].clone(),
        };
        let nobody = Person::default();
        eventually(|| admin.send(&nobody, "GET", "/", &json!({})).is_some());
        assert!(!dir.join("admin/tls").exists());
    }
    fs::write(&own[1], "broken").unwrap();
    let broken = arkgate(&serve, dir).output().unwrap();
    assert_eq!(broken.status.code(), Some(1));
}

#[test]
fn a_proxy_without_the_store_fetches_snapshots_over_tls() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir(dir.join("files")).unwrap();
    fs::write(dir.join("files/policy.kdl"), POLICY).unwrap();
    let token = "synthetic-snapshot-token-0123456789";
    fs::write(dir.join("token"), token).unwrap();
    fs::write(dir.join("wrong"), token.replace('0', "x")).unwrap();
    let (app, addr) = (upstream(), free());
    let serve = ["serve", "--role", "admin", "admin.kdl"];
    let admin = Admin {
        addr,
        cert: dir.join("admin/tls/self-signed.crt"),
    };
    let (nobody, empty) = (Person::default(), json!({}));
    let up = || admin.send(&nobody, "GET", "/", &empty).is_some();
    let snapshot = || admin.send(&nobody, "GET", "/snapshot", &empty).unwrap().0;

    // The endpoint is off unless there is a token.
    admin_file(dir, addr, "");
    let off = start(&serve, dir);
    eventually(up);
    assert!(snapshot().starts_with("HTTP/1.1 404"));
    drop(off);
    admin_file(dir, addr, "snapshot-token \"token\"\n");
    assert!(account(dir, "ada", "editor", PASSWORD));
    assert!(account(dir, "ben", "approver", PASSWORD));
    let running = start(&serve, dir);
    eventually(up);
    assert!(snapshot().starts_with("HTTP/1.1 401"));

    let (listen, metrics) = (free(), free());
    let proxy = |name: &str, ca: &str, token: &str| {
        let text = format!(
            "managed url=\"https://localhost:{}\" key=\"admin/signing.pub\" ca=\"{ca}\" token=\"{token}\"\nstate \"{name}\"\nmetrics \"{metrics}\"\nthreads 1\nlistener bind=\"{listen}\" mode=\"waf\" fixed=\"app\"\nupstream name=\"app\" address=\"{app}\"\n",
            addr.port()
        );
        let file = format!("{name}.kdl");
        fs::write(dir.join(&file), text).unwrap();
        file
    };
    // Without trust in both directions there is no first policy.
    let foreign = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj"])
        .args([
            "/CN=localhost",
            "-keyout",
            "foreign.key",
            "-out",
            "foreign.crt",
        ])
        .current_dir(dir)
        .stderr(Stdio::null())
        .status();
    assert!(foreign.unwrap().success());
    for (name, ca, token, reason) in [
        ("untrusted", "foreign.crt", "token", "no trusted connection"),
        ("refused", "admin/tls/self-signed.crt", "wrong", "refused"),
    ] {
        let failed = arkgate(&["serve", &proxy(name, ca, token)], dir).output();
        let failed = failed.unwrap();
        assert_eq!(failed.status.code(), Some(1));
        let log = String::from_utf8_lossy(&failed.stderr).into_owned();
        assert!(log.contains(reason) && !log.contains("synthetic"), "{log}");
    }

    let file = proxy("state", "admin/tls/self-signed.crt", "token");
    let answers = |status: &str| plain(listen, "/deny").contains(status);
    let change = |base: u64, text: &str| {
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        let change = json!({"base": base, "summary": "Change the rule", "text": text});
        assert_eq!(admin.api(&ada, "POST", "proposals", &change).0, 201);
        let path = format!("proposals/{base}/approve");
        assert_eq!(admin.api(&ben, "POST", &path, &empty).0, 200);
    };
    let first = start(&["serve", &file], dir);
    eventually(|| answers(" 200 "));
    change(1, &POLICY.replace("mode=\"shadow\"", "mode=\"enforce\""));
    eventually(|| answers(" 403 "));

    // The policy outlives the admin role, also across a restart.
    drop(running);
    eventually(|| plain(metrics, "/metrics").contains("result=\"unreachable\""));
    assert!(answers(" 403 "));
    drop(first);
    let _second = start(&["serve", &file], dir);
    eventually(|| answers(" 403 "));
    let _running = start(&serve, dir);
    eventually(up);
    let active = dir.join("store/active.json");
    let older = fs::read(&active).unwrap();
    change(2, POLICY);
    eventually(|| answers(" 200 "));

    // An older snapshot in the store, or no snapshot at all, is not served.
    let with_token = || {
        let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
        tls.set_ca_file(dir.join("admin/tls/self-signed.crt"))
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let mut stream = tls.build().connect("localhost", stream).unwrap();
        let request = format!(
            "GET /snapshot HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes[..12]).into_owned()
    };
    assert_eq!(with_token(), "HTTP/1.1 200");
    let newest = fs::read(&active).unwrap();
    fs::write(&active, older).unwrap();
    assert_eq!(with_token(), "HTTP/1.1 500");
    fs::remove_file(&active).unwrap();
    std::os::unix::fs::symlink("/dev/zero", &active).unwrap();
    assert_eq!(with_token(), "HTTP/1.1 500");
    fs::remove_file(&active).unwrap();
    fs::write(&active, newest).unwrap();
    assert_eq!(with_token(), "HTTP/1.1 200");
}

#[test]
fn oidc_uses_a_browser_bound_code_and_a_separate_identity() {
    use openssl::{
        base64::encode_block,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        sha::sha256,
        sign::Signer,
        ssl::{SslAcceptor, SslMethod},
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    fn b64(data: &[u8]) -> String {
        encode_block(data)
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_")
    }
    fn header<'a>(head: &'a str, key: &str) -> &'a str {
        head.lines()
            .filter_map(|l| l.split_once(": "))
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .unwrap()
            .1
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("files")).unwrap();
    fs::write(dir.join("files/policy.kdl"), POLICY).unwrap();
    let listener = ports::bind();
    let issuer = format!("https://{}", listener.local_addr().unwrap());
    let addr = free();
    admin_file(dir, addr, "");
    let config = arkgate_admin::config::Config::load(&dir.join("admin.kdl")).unwrap();
    let cert = arkgate_admin::tls::certificate(&config).unwrap();
    let mut server = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    server.set_certificate_chain_file(cert.cert).unwrap();
    server
        .set_private_key_file(cert.key, openssl::ssl::SslFiletype::PEM)
        .unwrap();
    let tls = server.build();
    let mut bytes = [0; 32];
    openssl::rand::rand_bytes(&mut bytes).unwrap();
    let secret = b64(&bytes);
    fs::write(dir.join("secret"), &secret).unwrap();
    let auth = encode_block(format!("test:{secret}").as_bytes());
    admin_file(
        dir,
        addr,
        &format!(
            r#"oidc issuer="{issuer}" authorize="{issuer}/authorize" token="{issuer}/token" jwks="{issuer}/keys" client-id="test" secret="secret" ca="admin/tls/self-signed.crt" redirect="https://localhost:{}/oidc/callback" claim="permissions" scope="openid email groups" editor="waf-editors" approver="waf-approvers"
"#,
            addr.port()
        ),
    );
    assert!(account(dir, "ada", "viewer", PASSWORD));
    let admin = Admin {
        addr,
        cert: dir.join("admin/tls/self-signed.crt"),
    };
    let stderr = dir.join("admin.log");
    let running = Process(
        arkgate(&["serve", "--role", "admin", "admin.kdl"], dir)
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap(),
    );
    let empty = json!({});
    let nobody = Person::default();
    eventually(|| admin.send(&nobody, "GET", "/", &empty).is_some());
    let (_, page) = admin.send(&nobody, "GET", "/", &empty).unwrap();
    assert!(page.contains("data-oidc"));
    let rsa = Rsa::generate(2048).unwrap();
    let jwks = json!({"keys":[{"kid":"one","kty":"RSA","n":b64(&rsa.n().to_vec()),"e":b64(&rsa.e().to_vec())}]});
    let key = PKey::from_rsa(rsa).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut fetched = false;
    for case in [
        "ok",
        "single",
        "unclean",
        "nonce",
        "signature",
        "alg",
        "iss",
        "aud",
        "exp",
        "roles",
        "missing",
        "unknown",
        "kid",
        "kid",
    ] {
        let (head, _) = admin.send(&nobody, "GET", "/oidc/start", &empty).unwrap();
        let location = header(&head, "location");
        assert!(location.contains("&scope=openid%20email%20groups&"));
        assert!(location.starts_with(&format!("{issuer}/authorize?")));
        assert!(location.contains(&format!(
            "redirect_uri=https%3A%2F%2Flocalhost%3A{}%2Foidc%2Fcallback",
            addr.port()
        )));
        let params = arkgate_engine::normalize::query(location.split_once('?').unwrap().1).unwrap();
        let param = |k: &str| {
            params
                .iter()
                .find(|(name, _)| name == k)
                .unwrap()
                .1
                .as_str()
        };
        assert_eq!(param("code_challenge_method"), "S256");
        let cookie = header(&head, "set-cookie");
        assert!(cookie.contains("SameSite=Lax"));
        let mut user = Person {
            cookie: cookie.split(';').next().unwrap().into(),
            csrf: String::new(),
        };
        let callback = format!("/oidc/callback?state={}&code=synthetic", param("state"));
        let refused = |who: &Person, path: &str| {
            assert!(
                admin
                    .send(who, "GET", path, &empty)
                    .unwrap()
                    .0
                    .contains(" 401 ")
            )
        };
        refused(&nobody, &callback);
        refused(&user, "/oidc/callback?state=wrong&code=synthetic");
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({"iss":issuer,"sub":"ada","aud":"test","iat":time,"exp":time+300,"nonce":param("nonce"),"permissions":["unrelated","waf-editors","waf-approvers"],"email":"ada\r\n@example.com"});
        let mut h = json!({"kid":"one","alg":"RS256"});
        match case {
            "single" => {
                claims["permissions"] = json!("viewer");
                claims["email"] = Value::Null;
                claims["preferred_username"] = json!("u".repeat(200));
            }
            "alg" => h["alg"] = json!("HS256"),
            "kid" => h["kid"] = json!("absent"),
            "exp" => claims["exp"] = json!(time - 1),
            "missing" => {
                claims.as_object_mut().unwrap().remove("permissions");
            }
            "unknown" => claims["permissions"] = json!(["owner"]),
            "roles" => claims["permissions"] = json!([]),
            "iss" | "aud" | "nonce" => claims[case] = json!("wrong"),
            _ => {}
        }
        let signed = format!(
            "{}.{}",
            b64(h.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
        let mut sig = signer.sign_oneshot_to_vec(signed.as_bytes()).unwrap();
        if case == "signature" {
            sig[0] ^= 1;
        }
        let token = json!({"id_token":format!("{signed}.{}",b64(&sig))});
        let (head, body) = thread::scope(|scope| {
            let response = scope.spawn(|| admin.send(&user, "GET", &callback, &empty).unwrap());
            for reply in [&token, &jwks] {
                if reply == &jwks && fetched {
                    break;
                }
                let mut socket = None;
                eventually(|| {
                    socket = listener.accept().ok();
                    socket.is_some()
                });
                let (stream, _) = socket.unwrap();
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(LIMIT)).unwrap();
                let mut stream = tls.accept(stream).unwrap();
                let mut request = vec![0; 8192];
                let count = stream.read(&mut request).unwrap();
                let text = std::str::from_utf8(&request[..count]).unwrap();
                if reply == &token {
                    assert!(text.starts_with("POST /token "));
                    assert!(text.contains(&format!("Authorization: Basic {auth}")));
                    let verifier = text.split_once("code_verifier=").unwrap().1;
                    assert_eq!(b64(&sha256(verifier.as_bytes())), param("code_challenge"));
                } else {
                    assert!(text.starts_with("GET /keys "));
                    assert!(!text.contains(&auth));
                    fetched = true;
                }
                let len = reply.to_string().len();
                match case{
                    "ok" if reply==&token=>write!(stream,"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{len:x}\r\n{reply}\r\n0\r\n\r\n").unwrap(),
                    "single"|"unclean"=>{
                        write!(stream,"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{reply}").unwrap();
                        if case=="single"{stream.shutdown().unwrap();}
                    }
                    _=>write!(stream,"HTTP/1.0 200 OK\r\nContent-Length: {len}\r\n\r\n{reply}").unwrap(),
                }
            }
            response.join().unwrap()
        });
        assert!(!format!("{head}{body}").contains(&secret));
        refused(&user, &callback);
        if !matches!(case, "ok" | "single") {
            assert!(head.contains(" 401 "), "{case}");
            continue;
        }
        assert_eq!(header(&head, "location"), "/");
        let cookie = header(&head, "set-cookie");
        assert!(cookie.contains("SameSite=Strict"));
        user.cookie = cookie.split(';').next().unwrap().into();
        let (status, session) = admin.api(&user, "GET", "session", &empty);
        assert_eq!(status, 200);
        assert!(session["name"].as_str().unwrap().starts_with("oidc:"));
        if case == "single" {
            assert_eq!(session["roles"], json!(["viewer"]));
            continue;
        }
        assert_eq!(session["roles"], json!(["editor", "approver"]));
        user.csrf = session["csrf"].as_str().unwrap().into();
        let change =
            json!({"base":1,"summary":"Synthetic","text":POLICY.replace("shadow","enforce")});
        assert_eq!(admin.api(&user, "POST", "proposals", &change).0, 201);
        assert_eq!(
            admin.api(&user, "POST", "proposals/1/approve", &empty).0,
            403
        );
        let local = admin.sign_in("ada");
        assert_eq!(admin.api(&local, "GET", "session", &empty).1["name"], "ada");
    }
    for i in 0..17 {
        let head = admin.send(&nobody, "GET", "/oidc/start", &empty).unwrap().0;
        assert!(head.contains(if i == 16 { " 401 " } else { " 303 " }));
    }
    drop(running);
    let errors = fs::read_to_string(stderr).unwrap();
    assert!(errors.contains("nonce mismatch") && errors.contains("wrong audience"));
    for forbidden in [&secret, &auth, "synthetic", "id_token"] {
        assert!(!errors.contains(forbidden));
    }
    let log = fs::read_to_string(dir.join("admin/audit.jsonl")).unwrap();
    assert_eq!(log.matches("sign-in-failed").count(), 12);
    assert!(log.contains("\"subject\":") && log.contains("\"contact\":\"ada@example.com\""));
    assert!(log.contains(&"u".repeat(128)) && !log.contains(&"u".repeat(129)));
    assert!(log.contains("oidc:") && !log.contains(&secret) && !log.contains(&auth));
}
