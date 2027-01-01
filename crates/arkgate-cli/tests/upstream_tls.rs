//! TLS from the proxy to an upstream. Loopback sockets and
//! certificates that the tests make themselves.
mod ports;

use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    ssl::{NameType, SslAcceptor, SslMethod, SslVersion},
    x509::{
        X509, X509Name,
        extension::{BasicConstraints, SubjectAlternativeName},
    },
};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LIMIT: Duration = Duration::from_secs(10);

#[track_caller]
fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < LIMIT,
            "the expected state was not reached"
        );
        thread::sleep(Duration::from_millis(30));
    }
}

struct Authority {
    cert: X509,
    key: PKey<Private>,
}

/// A certificate for `names`, valid from `days.0` to `days.1` days from now,
/// signed by `issuer` or by itself as an authority.
fn certificate(names: &[&str], days: (i64, i64), issuer: Option<&Authority>) -> Authority {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut subject = X509Name::builder().unwrap();
    let common = names.first().copied().unwrap_or("test authority");
    subject.append_entry_by_text("CN", common).unwrap();
    let subject = subject.build();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let at = |days: i64| Asn1Time::from_unix(now.as_secs() as i64 + days * 86400).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial
        .rand(64, openssl::bn::MsbOption::MAYBE_ZERO, false)
        .unwrap();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(issuer.map_or(&subject, |i| i.cert.subject_name()))
        .unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&at(days.0)).unwrap();
    cert.set_not_after(&at(days.1)).unwrap();
    if issuer.is_none() {
        let ca = BasicConstraints::new().critical().ca().build().unwrap();
        cert.append_extension(ca).unwrap();
    } else {
        let mut san = SubjectAlternativeName::new();
        for name in names {
            san.dns(name);
        }
        let san = san.build(&cert.x509v3_context(None, None)).unwrap();
        cert.append_extension(san).unwrap();
    }
    cert.sign(issuer.map_or(&key, |i| &i.key), MessageDigest::sha256())
        .unwrap();
    Authority {
        cert: cert.build(),
        key,
    }
}

fn authority() -> Authority {
    certificate(&[], (-1, 1), None)
}

/// What one connection to a TLS upstream saw.
#[derive(Clone, Debug, Default)]
struct Seen {
    /// The name of the handshake, when it was completed.
    sni: Option<String>,
    version: String,
    /// The head of every request on this connection.
    requests: Vec<String>,
}

/// An upstream that speaks TLS and keeps its connections open.
struct TlsMock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl TlsMock {
    fn start(leaf: &Authority) -> Self {
        Self::on(ports::bind(), leaf, None)
    }

    fn on(listener: TcpListener, leaf: &Authority, only: Option<SslVersion>) -> Self {
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        tls.set_certificate(&leaf.cert).unwrap();
        tls.set_private_key(&leaf.key).unwrap();
        if let Some(version) = only {
            // An old version needs the old algorithms that go with it.
            tls.set_min_proto_version(Some(version)).unwrap();
            tls.set_max_proto_version(Some(version)).unwrap();
            tls.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
            tls.set_security_level(0);
        }
        let tls = Arc::new(tls.build());
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let all = seen.clone();
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let (tls, all) = (tls.clone(), all.clone());
                thread::spawn(move || serve(socket, &tls, &all));
            }
        });
        Self { addr, seen }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn requests(&self) -> usize {
        self.seen().iter().map(|c| c.requests.len()).sum()
    }
}

fn serve(socket: TcpStream, tls: &SslAcceptor, all: &Mutex<Vec<Seen>>) {
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let place = {
        let mut all = all.lock().unwrap();
        all.push(Seen::default());
        all.len() - 1
    };
    let Ok(stream) = tls.accept(socket) else {
        return;
    };
    {
        let ssl = stream.ssl();
        let seen = &mut all.lock().unwrap()[place];
        seen.sni = Some(ssl.servername(NameType::HOST_NAME).unwrap_or("").to_owned());
        seen.version = ssl.version_str().to_owned();
    }
    let mut reader = BufReader::new(stream);
    loop {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if !reader.read_line(&mut head).is_ok_and(|count| count > 0) {
                return;
            }
        }
        let upgrade = head.to_ascii_lowercase().contains("upgrade: websocket");
        all.lock().unwrap()[place].requests.push(head);
        if upgrade {
            // Pingora 0.9.1 ends an upgraded request when the 101 is there
            // before it handled the end of the empty request body.
            thread::sleep(Duration::from_millis(100));
            let switch = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
            let mut bytes = [0; 64];
            let mut open = reader.get_mut().write_all(switch).is_ok();
            while open {
                let count = reader.read(&mut bytes).unwrap_or(0);
                open = count > 0 && reader.get_mut().write_all(&bytes[..count]).is_ok();
            }
            return;
        }
        let answer =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        if reader.get_mut().write_all(answer.as_bytes()).is_err() {
            return;
        }
    }
}

/// An upstream that answers in plain HTTP whatever it is sent.
fn plain_mock() -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = ports::bind();
    let addr = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let all = got.clone();
    thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            socket.set_read_timeout(Some(LIMIT)).unwrap();
            let mut bytes = [0; 4096];
            let count = socket.read(&mut bytes).unwrap_or(0);
            all.lock().unwrap().extend_from_slice(&bytes[..count]);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    (addr, got)
}

struct Proxy {
    process: Child,
    addr: SocketAddr,
    metrics: SocketAddr,
    dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn send(addr: SocketAddr, path: &str) -> String {
    let mut socket = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = socket.read_to_string(&mut response);
    response
}

impl Proxy {
    /// A proxy with one route for each upstream: `/name` goes to `name`.
    /// `settings` writes the files that the upstream lines name.
    fn start(upstreams: &[(&str, String)], cached: &[&str], files: impl Fn(&Path)) -> Self {
        Self::with_rules("", upstreams, cached, files)
    }

    /// As `start`, with rules of the policy. A honeypot gets no route.
    fn with_rules(
        rules: &str,
        upstreams: &[(&str, String)],
        cached: &[&str],
        files: impl Fn(&Path),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        files(base);
        let sockets = [ports::bind(), ports::bind()];
        let [addr, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
        let mut policy = format!("schema-version 1\n{rules}");
        let mut config = format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             listener bind=\"{addr}\" mode=\"waf+gateway\"\n"
        );
        for (name, line) in upstreams {
            let cache = if cached.contains(name) {
                "cache-response {\n ttl 60\n max-bytes 200\n content-type \"application/json\"\n}\n"
            } else {
                ""
            };
            config += &format!("upstream name=\"{name}\" {line}\n");
            if line.contains("honeypot") {
                continue;
            }
            policy += &format!(
                "route \"{name}\" {{\n match path-prefix=\"/{name}\"\n upstream \"{name}\"\n \
                 on-engine-error \"fail-closed\"\n{cache}}}\n"
            );
        }
        fs::write(base.join("policy.kdl"), policy).unwrap();
        fs::write(base.join("arkgate.kdl"), config).unwrap();
        drop(sockets);
        let mut process = Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "arkgate.kdl"])
            .current_dir(base)
            .stdout(File::create(base.join("audit.log")).unwrap())
            .stderr(File::create(base.join("error.log")).unwrap())
            .spawn()
            .unwrap();
        eventually(|| {
            let error = || fs::read_to_string(base.join("error.log")).unwrap();
            assert!(process.try_wait().unwrap().is_none(), "{}", error());
            // Any answer of the listener: no route has the path.
            // The listener may open after the metrics, and `send` needs it.
            TcpStream::connect(metrics).is_ok()
                && TcpStream::connect(addr).is_ok()
                && send(addr, "/").starts_with("HTTP/1.1 ")
        });
        Self {
            process,
            addr,
            metrics,
            dir,
        }
    }

    fn status(&self, path: &str) -> u16 {
        let response = send(self.addr, path);
        let status = response.split_whitespace().nth(1);
        status.and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    /// The audit records of requests for `path` that have `reason`.
    fn audited(&self, path: &str, reason: &str) -> usize {
        let log = fs::read_to_string(self.dir.path().join("audit.log")).unwrap();
        let path = format!("\"path\":\"{path}\"");
        let found = |line: &&str| line.contains(&path) && line.contains(reason);
        log.lines().filter(found).count()
    }

    fn metric(&self, line: &str) -> bool {
        send(self.metrics, "/metrics").lines().any(|l| l == line)
    }
}

fn tls(addr: SocketAddr, name: &str, ca: Option<&str>) -> String {
    let ca = ca.map_or(String::new(), |ca| format!("; ca \"{ca}\""));
    format!("address=\"{addr}\" {{ tls {{ server-name \"{name}\"{ca} }} }}")
}

#[test]
fn an_upstream_is_verified_and_never_reached_in_plain() {
    let trusted = authority();
    let other = authority();
    let good = TlsMock::start(&certificate(&["app.test"], (-1, 1), Some(&trusted)));
    let name = TlsMock::start(&certificate(&["other.test"], (-1, 1), Some(&trusted)));
    let ca = TlsMock::start(&certificate(&["app.test"], (-1, 1), Some(&other)));
    let roots = TlsMock::start(&certificate(&["app.test"], (-1, 1), Some(&trusted)));
    let expired = TlsMock::start(&certificate(&["app.test"], (-3, -1), Some(&trusted)));
    let old_cert = certificate(&["app.test"], (-1, 1), Some(&trusted));
    let old = TlsMock::on(ports::bind(), &old_cert, Some(SslVersion::TLS1_1));
    let (plain, got) = plain_mock();
    let with_ca = |addr| tls(addr, "app.test", Some("ca.pem"));
    let proxy = Proxy::start(
        &[
            ("good", with_ca(good.addr)),
            ("name", with_ca(name.addr)),
            ("ca", with_ca(ca.addr)),
            // The system roots do not know the authority of this test.
            ("roots", tls(roots.addr, "app.test", None)),
            ("expired", with_ca(expired.addr)),
            ("old", with_ca(old.addr)),
            ("plain", with_ca(plain)),
        ],
        &[],
        |base| fs::write(base.join("ca.pem"), trusted.cert.to_pem().unwrap()).unwrap(),
    );
    assert_eq!(proxy.status("/good/one"), 200);
    let seen = good.seen();
    let used = seen.iter().find(|c| !c.requests.is_empty()).unwrap();
    // The configured name, not the one of the client, and its Host as before.
    assert_eq!(used.sni.as_deref(), Some("app.test"));
    assert_eq!(used.version, "TLSv1.3");
    let head = used.requests[0].to_ascii_lowercase();
    assert!(head.starts_with("get /good/one http/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nhost: client.example\r\n"), "{head}");
    let refused = [&name, &ca, &roots, &expired, &old];
    for (path, mock) in ["/name", "/ca", "/roots", "/expired", "/old"]
        .iter()
        .zip(refused)
    {
        assert_eq!(proxy.status(path), 502, "{path}");
        // The upstream saw a connection and not one request on it.
        eventually(|| !mock.seen().is_empty());
        eventually(|| proxy.audited(path, "UPSTREAM_TLS_ERROR") == 1);
        assert_eq!(mock.requests(), 0, "{path}");
        assert_eq!(proxy.audited(path, "PROXY_ERROR"), 0);
    }
    assert_eq!(proxy.status("/plain"), 502);
    eventually(|| proxy.audited("/plain", "UPSTREAM_TLS_ERROR") == 1);
    // What the plain upstream got is the start of a handshake.
    eventually(|| !got.lock().unwrap().is_empty());
    let got = got.lock().unwrap().clone();
    assert_eq!(got[0], 0x16, "not a TLS record");
    let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
    assert!(!text.contains("get ") && !text.contains("client.example"));
    // The good one still works after all the refusals.
    assert_eq!(proxy.status("/good/two"), 200);
}

#[test]
fn an_answer_that_the_proxy_fetches_itself_is_verified_too() {
    let trusted = authority();
    let good = TlsMock::start(&certificate(&["app.test"], (-1, 1), Some(&trusted)));
    let name = TlsMock::start(&certificate(&["other.test"], (-1, 1), Some(&trusted)));
    let proxy = Proxy::start(
        &[
            ("good", tls(good.addr, "app.test", Some("ca.pem"))),
            ("name", tls(name.addr, "app.test", Some("ca.pem"))),
        ],
        &["good", "name"],
        |base| fs::write(base.join("ca.pem"), trusted.cert.to_pem().unwrap()).unwrap(),
    );
    assert_eq!(proxy.status("/good"), 200);
    eventually(|| proxy.audited("/good", "\"cache\":\"stored\"") == 1);
    assert_eq!(good.requests(), 1);
    assert_eq!(good.seen()[0].sni.as_deref(), Some("app.test"));
    assert_eq!(proxy.status("/name"), 502);
    eventually(|| proxy.audited("/name", "UPSTREAM_TLS_ERROR") == 1);
    assert_eq!(name.requests(), 0);
}

#[test]
fn two_names_on_one_address_do_not_share_a_connection() {
    let trusted = authority();
    let both = certificate(&["one.test", "two.test"], (-1, 1), Some(&trusted));
    let mock = TlsMock::start(&both);
    let proxy = Proxy::start(
        &[
            ("one", tls(mock.addr, "one.test", Some("ca.pem"))),
            ("two", tls(mock.addr, "two.test", Some("ca.pem"))),
        ],
        &[],
        |base| fs::write(base.join("ca.pem"), trusted.cert.to_pem().unwrap()).unwrap(),
    );
    // Until a connection was taken again, so that the pool was in use.
    eventually(|| {
        for path in ["/one", "/two"] {
            assert_eq!(proxy.status(path), 200);
        }
        mock.seen().iter().any(|c| c.requests.len() > 1)
    });
    let seen = mock.seen();
    for name in ["one", "two"] {
        let sni = format!("{name}.test");
        let own: Vec<_> = seen
            .iter()
            .filter(|c| c.sni.as_deref() == Some(&sni))
            .collect();
        assert!(!own.is_empty(), "{seen:?}");
        let start = format!("GET /{name} ");
        let requests = own.iter().flat_map(|c| &c.requests);
        assert!(requests.clone().all(|r| r.starts_with(&start)), "{seen:?}");
    }
    assert!(seen.iter().all(|c| c.sni.is_some()), "{seen:?}");
}

/// A CA file that breaks and changes while the proxy runs, on the flow of
/// Pingora or, with a cache on the route, on the fetch of the proxy itself.
fn rotation(cached: bool) {
    let trusted = authority();
    let other = authority();
    let mock = TlsMock::start(&certificate(&["app.test"], (-1, 1), Some(&trusted)));
    let proxy = Proxy::start(
        &[("app", tls(mock.addr, "app.test", Some("ca.pem")))],
        if cached { &["app"] } else { &[] },
        |base| fs::write(base.join("ca.pem"), trusted.cert.to_pem().unwrap()).unwrap(),
    );
    let file = proxy.dir.path().join("ca.pem");
    let replace = |bytes: &[u8]| {
        let new = proxy.dir.path().join("new");
        fs::write(&new, bytes).unwrap();
        fs::rename(&new, &file).unwrap();
    };
    // A path of its own for each request, so that none is a hit of the cache.
    let count = std::cell::Cell::new(0);
    let status = || {
        count.set(count.get() + 1);
        proxy.status(&format!("/app/{}", count.get()))
    };
    let gauge = |value| format!("arkgate_upstream_ca_refused{{upstream=\"app\"}} {value}");
    assert_eq!(status(), 200);
    let fetched = usize::from(cached);
    eventually(|| proxy.audited("/app/1", "\"decision\":\"allow\"") == 1);
    assert_eq!(proxy.audited("/app/1", "\"cache\":\"stored\""), fetched);
    eventually(|| proxy.metric(&gauge(0)));
    for broken in [&b"-----BEGIN CERTIFICATE-----\nAAAA\n"[..], b""] {
        replace(broken);
        eventually(|| proxy.metric(&gauge(1)));
        assert_eq!(status(), 200);
    }
    fs::remove_file(&file).unwrap();
    // Still refused a few reloads later, and still served.
    thread::sleep(Duration::from_secs(2));
    assert!(proxy.metric(&gauge(1)));
    assert_eq!(status(), 200);
    let error = fs::read_to_string(proxy.dir.path().join("error.log")).unwrap();
    assert_eq!(
        error.matches("the CA file is refused").count(),
        1,
        "{error}"
    );
    // The upstream kept its connections open, so the pool was in use.
    assert!(mock.seen().iter().any(|c| c.requests.len() > 1));
    // A new authority is taken, and the open connection that the old one
    // vouched for is not used again.
    replace(&other.cert.to_pem().unwrap());
    eventually(|| proxy.metric(&gauge(0)) && status() == 502);
    let before = mock.requests();
    assert_eq!(status(), 502);
    assert_eq!(mock.requests(), before);
    replace(&trusted.cert.to_pem().unwrap());
    eventually(|| status() == 200);
}

#[test]
fn a_broken_ca_file_keeps_the_last_good_one() {
    rotation(false);
}

#[test]
fn a_broken_ca_file_keeps_the_last_good_one_for_a_fetched_answer() {
    rotation(true);
}

#[test]
fn a_decoy_with_tls_is_verified_like_any_upstream() {
    let trusted = authority();
    let app = TlsMock::start(&certificate(&["app.test"], (-1, 1), Some(&trusted)));
    let trap = TlsMock::start(&certificate(&["trap.test"], (-1, 1), Some(&trusted)));
    let broken = TlsMock::start(&certificate(&["other.test"], (-1, 1), Some(&trusted)));
    let decoy = |addr, name| tls(addr, name, Some("ca.pem")).replacen(" {", " honeypot=#true {", 1);
    let rule = |path: &str, to: &str| {
        format!(
            "rule \"{to}\" {{\n when {{ path exact=\"{path}\" }}\n \
             action \"divert\" to=\"{to}\" strip-credentials=#true reason=\"DECOY\"\n}}\n"
        )
    };
    let proxy = Proxy::with_rules(
        &(rule("/app/trap", "trap") + &rule("/app/bad", "broken")),
        &[
            ("app", tls(app.addr, "app.test", Some("ca.pem"))),
            ("trap", decoy(trap.addr, "trap.test")),
            ("broken", decoy(broken.addr, "trap.test")),
        ],
        &[],
        |base| fs::write(base.join("ca.pem"), trusted.cert.to_pem().unwrap()).unwrap(),
    );
    assert_eq!(proxy.status("/app/trap"), 200);
    let seen = trap.seen();
    let used = seen.iter().find(|c| !c.requests.is_empty()).unwrap();
    assert_eq!(used.sni.as_deref(), Some("trap.test"));
    let head = used.requests[0].to_ascii_lowercase();
    assert!(head.contains("\r\nhost: honeypot.invalid\r\n"), "{head}");
    // The client gets the answer of every failed diversion. The record
    // tells the operator that it was the TLS of the decoy.
    assert_eq!(proxy.status("/app/bad"), 403);
    eventually(|| proxy.audited("/app/bad", "DIVERT_FALLBACK_BLOCK") == 1);
    assert_eq!(proxy.audited("/app/bad", "UPSTREAM_TLS_ERROR"), 1);
    eventually(|| !broken.seen().is_empty());
    assert_eq!(broken.requests() + app.requests(), 0);
}

#[test]
fn an_upgraded_connection_goes_over_tls_too() {
    let trusted = authority();
    let mock = TlsMock::start(&certificate(&["app.test"], (-1, 1), Some(&trusted)));
    let proxy = Proxy::start(
        &[("app", tls(mock.addr, "app.test", Some("ca.pem")))],
        &[],
        |base| fs::write(base.join("ca.pem"), trusted.cert.to_pem().unwrap()).unwrap(),
    );
    let mut socket = TcpStream::connect(proxy.addr).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let request = b"GET /app/ws HTTP/1.1\r\nHost: client.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    socket.write_all(request).unwrap();
    let mut reader = BufReader::new(socket.try_clone().unwrap());
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(reader.read_line(&mut head).unwrap() > 0, "{head}");
    }
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    socket.write_all(b"ping").unwrap();
    let mut echoed = [0u8; 4];
    reader.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"ping");
    let seen = mock.seen();
    let used = seen.iter().find(|c| !c.requests.is_empty()).unwrap();
    assert_eq!(used.sni.as_deref(), Some("app.test"));
    assert!(used.requests[0].starts_with("GET /app/ws "), "{used:?}");
}
