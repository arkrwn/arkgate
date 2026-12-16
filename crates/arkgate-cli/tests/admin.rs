//! The admin role as a process, over TLS, with two proxies behind it.
use openssl::{
    ssl::{SslConnector, SslMethod, SslVerifyMode},
    x509::X509,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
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

fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < LIMIT, "expected state was not reached");
        thread::sleep(Duration::from_millis(50));
    }
}

fn free() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.read(&mut [0; 4096]);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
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
        let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
        let cert = X509::from_pem(&fs::read(&self.cert).ok()?).ok()?;
        tls.cert_store_mut().add_cert(cert).unwrap();
        tls.set_verify(SslVerifyMode::PEER);
        let stream = TcpStream::connect(self.addr).ok()?;
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        let mut stream = tls.build().connect("localhost", stream).ok()?;
        let body = body.to_string();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nContent-Type: application/json\r\nCookie: {}\r\nX-Arkgate-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
        eventually(|| made.join("self-signed.crt").exists());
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
    change(2, POLICY);
    eventually(|| answers(" 200 "));
}
