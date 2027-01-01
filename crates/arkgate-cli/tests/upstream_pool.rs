//! A pool of several endpoints, stage 2. Loopback sockets and
//! certificates that the tests make themselves.
//!
//! The generator of a proxy is seeded from OpenSSL and no setting reaches
//! it, so the shares are checked as counts: each is within 5 standard
//! deviations of a binomial count around the share of its weight.
mod ports;

use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    ssl::{NameType, SslAcceptor, SslMethod},
    x509::{
        X509, X509Name,
        extension::{BasicConstraints, SubjectAlternativeName},
    },
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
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

/// A certificate for `name`, signed by `issuer` or by itself as an authority.
fn certificate(name: &str, issuer: Option<&Authority>) -> Authority {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut subject = X509Name::builder().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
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
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if issuer.is_none() {
        let ca = BasicConstraints::new().critical().ca().build().unwrap();
        cert.append_extension(ca).unwrap();
    } else {
        let mut san = SubjectAlternativeName::new();
        san.dns(name);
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

/// An endpoint that keeps its connections open, counts its requests and
/// answers each one with JSON: after `delay`, and not while `hold` is set.
struct Mock {
    addr: SocketAddr,
    count: Arc<AtomicUsize>,
    hold: Arc<AtomicBool>,
    /// The names of the TLS handshakes that were completed.
    names: Arc<Mutex<Vec<String>>>,
}

impl Mock {
    fn start() -> Self {
        Self::with(Duration::ZERO, None)
    }

    fn with(delay: Duration, leaf: Option<&Authority>) -> Self {
        Self::on(ports::bind(), delay, leaf)
    }

    /// Starts on one address, so that a test can stop an endpoint and bring
    /// it back at the same place.
    fn at(addr: SocketAddr) -> Self {
        Self::on(
            std::net::TcpListener::bind(addr).unwrap(),
            Duration::ZERO,
            None,
        )
    }

    fn on(listener: std::net::TcpListener, delay: Duration, leaf: Option<&Authority>) -> Self {
        let tls = leaf.map(|leaf| {
            let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            tls.set_certificate(&leaf.cert).unwrap();
            tls.set_private_key(&leaf.key).unwrap();
            Arc::new(tls.build())
        });
        let mock = Self {
            addr: listener.local_addr().unwrap(),
            count: Arc::default(),
            hold: Arc::default(),
            names: Arc::default(),
        };
        let (count, hold, names) = (mock.count.clone(), mock.hold.clone(), mock.names.clone());
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let (count, hold, names) = (count.clone(), hold.clone(), names.clone());
                let tls = tls.clone();
                thread::spawn(move || {
                    socket.set_read_timeout(Some(LIMIT * 3)).unwrap();
                    let answer = |stream: &mut dyn Stream| answer(stream, &count, &hold, delay);
                    match tls {
                        None => answer(&mut BufReader::new(socket)),
                        Some(tls) => {
                            let Ok(stream) = tls.accept(socket) else {
                                return;
                            };
                            let name = stream.ssl().servername(NameType::HOST_NAME);
                            names.lock().unwrap().push(name.unwrap_or("").to_owned());
                            answer(&mut BufReader::new(stream))
                        }
                    }
                });
            }
        });
        mock
    }

    fn requests(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

/// An endpoint that switches `/ws` to a tunnel and answers other paths with
/// an empty JSON object. The tunnel stays open until the client closes it.
struct Upgrade {
    addr: SocketAddr,
    done: Arc<AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}

impl Upgrade {
    fn start() -> Self {
        let listener = ports::bind();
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
                let Ok(socket) = conn else { continue };
                thread::spawn(move || {
                    let _ = socket.set_read_timeout(Some(LIMIT));
                    let mut writer = socket.try_clone().unwrap();
                    let mut reader = BufReader::new(socket);
                    let mut raw = String::new();
                    loop {
                        let mut line = String::new();
                        if !reader.read_line(&mut line).is_ok_and(|count| count > 0) {
                            return;
                        }
                        raw.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let path = raw.split_whitespace().nth(1).unwrap_or("");
                    if path != "/ws" {
                        let body = b"{}";
                        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n";
                        let _ = writer.write_all(head);
                        let _ = writer.write_all(body);
                        return;
                    }
                    // Pingora 0.9.1 ends an upgraded request when the 101 is
                    // there before it handled the end of the empty body.
                    thread::sleep(Duration::from_millis(100));
                    let switch = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                    if writer.write_all(switch).is_err() {
                        return;
                    }
                    let mut buffer = [0u8; 64];
                    loop {
                        match reader.read(&mut buffer) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if writer.write_all(&buffer[..n]).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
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

trait Stream {
    fn head(&mut self) -> bool;
    fn send(&mut self, bytes: &[u8]) -> bool;
}

impl<S: Read + Write> Stream for BufReader<S> {
    /// Reads one request head. Says whether there was one.
    fn head(&mut self) -> bool {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if !self.read_line(&mut head).is_ok_and(|count| count > 0) {
                return false;
            }
        }
        true
    }

    fn send(&mut self, bytes: &[u8]) -> bool {
        self.get_mut().write_all(bytes).is_ok()
    }
}

fn answer(stream: &mut dyn Stream, count: &AtomicUsize, hold: &AtomicBool, delay: Duration) {
    while stream.head() {
        count.fetch_add(1, Ordering::SeqCst);
        let start = Instant::now();
        while hold.load(Ordering::SeqCst) && start.elapsed() < LIMIT * 2 {
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(delay);
        let ok =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        if !stream.send(ok) {
            return;
        }
    }
}

/// An address on loopback that nothing listens on.
fn dead() -> SocketAddr {
    ports::bind().local_addr().unwrap()
}

/// Connects, and tries again for a second when the listener of a loaded
/// machine refuses: its queue is full for a moment, it is not gone. The
/// system says that as a refusal or, on macOS, as a reset of the connect.
fn connect(addr: SocketAddr) -> TcpStream {
    use std::io::ErrorKind::{ConnectionRefused, ConnectionReset};
    for _ in 0..40 {
        match TcpStream::connect_timeout(&addr, LIMIT) {
            Err(error) if matches!(error.kind(), ConnectionRefused | ConnectionReset) => {
                thread::sleep(Duration::from_millis(25));
            }
            other => return other.unwrap(),
        }
    }
    TcpStream::connect_timeout(&addr, LIMIT).unwrap()
}

fn send(addr: SocketAddr, path: &str) -> String {
    let mut socket = connect(addr);
    socket.set_read_timeout(Some(LIMIT * 3)).unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = socket.read_to_string(&mut response);
    response
}

fn status(addr: SocketAddr, path: &str) -> u16 {
    let response = send(addr, path);
    let status = response.split_whitespace().nth(1);
    status.and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// Reads one response head from a kept-alive connection.
fn read_head(reader: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap_or(0);
        assert!(read > 0, "the connection closed before the answer");
        head.push_str(&line);
        if line == "\r\n" {
            return head;
        }
    }
}

/// The block of a pool with these endpoints and weights.
fn pool(name: &str, endpoints: &[(SocketAddr, u32)], more: &str) -> String {
    let line =
        |(addr, weight): &(SocketAddr, u32)| format!(" endpoint \"{addr}\" weight={weight}\n");
    let lines: String = endpoints.iter().map(line).collect();
    format!("upstream name=\"{name}\" {{\n{lines}{more}}}\n")
}

/// A route `/name` to the upstream `name`, with more lines in its block.
fn route(name: &str, more: &str) -> String {
    format!(
        "route \"{name}\" {{\n match path-prefix=\"/{name}\"\n upstream \"{name}\"\n \
         on-engine-error \"fail-closed\"\n{more}}}\n"
    )
}

const CACHED: &str =
    "cache-response {\n ttl 60\n max-bytes 200\n content-type \"application/json\"\n}\n";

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

impl Proxy {
    /// A proxy with these upstream lines and this policy. `files` writes
    /// what the lines name.
    fn start(upstreams: &str, routes: &str, files: impl Fn(&Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        files(base);
        let sockets = [ports::bind(), ports::bind()];
        let [addr, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
        let config = format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             listener bind=\"{addr}\" mode=\"waf+gateway\"\n\
             upstream_network \"127.0.0.0/8\"\n{upstreams}"
        );
        fs::write(
            base.join("policy.kdl"),
            format!("schema-version 1\n{routes}"),
        )
        .unwrap();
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
            // The listener itself has to answer before the first request
            // of a test: it can open after the metrics. No route has `/`.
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
        status(self.addr, path)
    }

    /// The audit records of the route `route`.
    fn audit(&self, route: &str) -> Vec<Value> {
        let log = fs::read_to_string(self.dir.path().join("audit.log")).unwrap();
        let records = log
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok());
        records.filter(|r: &Value| r["route"] == route).collect()
    }

    /// How many records of a route each endpoint has, by its name in the
    /// record. Every record has the name of the pool.
    fn endpoints(&self, route: &str, pool: &str) -> BTreeMap<String, Vec<Value>> {
        let mut seen: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for record in self.audit(route) {
            assert_eq!(record["upstream"], pool, "{record}");
            let name = record["endpoint"].as_str().unwrap().to_owned();
            assert!(name.len() == 8 && name.bytes().all(|b| b.is_ascii_hexdigit()));
            seen.entry(name).or_default().push(record);
        }
        seen
    }

    fn metric(&self, line: &str) -> bool {
        send(self.metrics, "/metrics").lines().any(|l| l == line)
    }

    fn in_flight(&self, pool: &str, count: usize) -> bool {
        self.metric(&format!(
            "arkgate_upstream_in_flight{{upstream=\"{pool}\"}} {count}"
        ))
    }

    fn usable(&self, pool: &str, count: usize) -> bool {
        self.metric(&format!(
            "arkgate_upstream_endpoints{{state=\"usable\",upstream=\"{pool}\"}} {count}"
        ))
    }
}

/// Whether a count is within 5 standard deviations of its share of `total`.
fn near(count: usize, total: usize, share: f64) -> bool {
    let expected = total as f64 * share;
    let deviation = (expected * (1.0 - share)).sqrt();
    (count as f64 - expected).abs() <= 5.0 * deviation
}

#[test]
fn two_and_three_endpoints_share_the_requests_by_their_weights() {
    let single = Mock::start();
    for weights in [&[1, 1][..], &[1, 2, 3]] {
        let mocks: Vec<Mock> = weights.iter().map(|_| Mock::start()).collect();
        let endpoints: Vec<_> = mocks
            .iter()
            .map(|m| m.addr)
            .zip(weights.iter().copied())
            .collect();
        let upstreams = format!(
            "{}upstream name=\"single\" address=\"{}\"\n",
            pool("app", &endpoints, ""),
            single.addr
        );
        let policy = route("app", "") + &route("single", "");
        let proxy = Proxy::start(&upstreams, &policy, |_| {});
        assert!(proxy.usable("app", weights.len()) && proxy.in_flight("app", 0));
        // One request at a time: nothing is in progress when an endpoint
        // is chosen, so the weights alone decide.
        let requests = 200 * weights.len();
        for _ in 0..requests {
            assert_eq!(proxy.status("/app"), 200);
        }
        let counts: Vec<usize> = mocks.iter().map(Mock::requests).collect();
        assert_eq!(counts.iter().sum::<usize>(), requests);
        let total: u32 = weights.iter().sum();
        for (count, weight) in counts.iter().zip(weights) {
            let share = f64::from(*weight) / f64::from(total);
            assert!(near(*count, requests, share), "{weights:?}: {counts:?}");
        }
        // The audit record names the pool and tells the endpoints apart
        // as the endpoints saw the requests, without an address.
        eventually(|| proxy.audit("app").len() == requests);
        let mut named: Vec<usize> = proxy
            .endpoints("app", "app")
            .values()
            .map(Vec::len)
            .collect();
        let mut counted = counts.clone();
        named.sort_unstable();
        counted.sort_unstable();
        assert_eq!(named, counted);
        let before = single.requests();
        assert_eq!(proxy.status("/single"), 200);
        assert_eq!(single.requests(), before + 1);
        eventually(|| proxy.audit("single").len() == 1);
        let record = &proxy.audit("single")[0];
        assert!(record.get("upstream").is_none() && record.get("endpoint").is_none());
        let log = fs::read_to_string(proxy.dir.path().join("audit.log")).unwrap();
        for mock in mocks.iter().chain([&single]) {
            assert!(!log.contains(&mock.addr.to_string()));
        }
        eventually(|| proxy.in_flight("app", 0));
        // A single upstream has no series of a pool.
        assert!(!send(proxy.metrics, "/metrics").contains("upstream=\"single\""));
    }
}

#[test]
fn a_slow_endpoint_gets_fewer_requests_than_a_fast_one_under_load() {
    let slow = Mock::with(Duration::from_millis(150), None);
    let fast = Mock::start();
    let upstreams = pool("app", &[(slow.addr, 1), (fast.addr, 1)], "");
    let proxy = Proxy::start(&upstreams, &route("app", ""), |_| {});
    let addr = proxy.addr;
    let clients: Vec<_> = (0..16)
        .map(|_| thread::spawn(move || (0..25).filter(|_| status(addr, "/app") == 200).count()))
        .collect();
    let served: usize = clients.into_iter().map(|c| c.join().unwrap()).sum();
    assert_eq!(served, 400);
    let (slow, fast) = (slow.requests(), fast.requests());
    assert_eq!(slow + fast, 400);
    // With the same weight, the endpoint with requests in progress loses
    // against the one without. It still gets some: it is not taken out.
    assert!(slow > 0 && slow * 3 < fast, "slow {slow}, fast {fast}");
    eventually(|| proxy.in_flight("app", 0));
}

#[test]
fn a_dead_endpoint_fails_only_the_requests_that_are_sent_to_it() {
    let live = Mock::start();
    let upstreams = pool("app", &[(dead(), 1), (live.addr, 1)], "");
    let policy =
        route("app", "") + &route("held", CACHED).replace("upstream \"held\"", "upstream \"app\"");
    let proxy = Proxy::start(&upstreams, &policy, |_| {});
    // The flow of Pingora, and the fetch that holds an answer for the cache.
    for path in ["app", "held"] {
        let (requests, before) = (200, live.requests());
        let statuses: Vec<u16> = (0..requests)
            .map(|i| proxy.status(&format!("/{path}/{i}")))
            .collect();
        let ok = statuses.iter().filter(|s| **s == 200).count();
        let failed = statuses.iter().filter(|s| **s == 502).count();
        assert_eq!(ok + failed, requests, "{statuses:?}");
        // No health check takes the dead endpoint out and no request is
        // tried again: it keeps its share, and each of those fails.
        assert!(near(failed, requests, 0.5), "{failed} of {requests} failed");
        assert_eq!(live.requests() - before, ok);
        eventually(|| proxy.audit(path).len() == requests);
        let seen = proxy.endpoints(path, "app");
        assert_eq!(seen.len(), 2);
        for records in seen.values() {
            let status = records[0]["status"].as_u64().unwrap();
            assert!(records.iter().all(|r| r["status"] == status));
            let error = |r: &Value| r["reasons"].to_string().contains("PROXY_ERROR");
            assert!(records.iter().all(|r| error(r) == (status == 502)));
            let expected = if status == 502 { failed } else { ok };
            assert_eq!(records.len(), expected);
        }
        eventually(|| proxy.in_flight("app", 0));
    }
}

#[test]
fn a_pool_with_tls_verifies_each_endpoint_against_its_own_authority() {
    let (trusted, other) = (certificate("authority", None), certificate("other", None));
    let leaf = |ca: &Authority| certificate("app.internal", Some(ca));
    let good = [
        Mock::with(Duration::ZERO, Some(&leaf(&trusted))),
        Mock::with(Duration::ZERO, Some(&leaf(&trusted))),
    ];
    let bad = [
        Mock::with(Duration::ZERO, Some(&leaf(&other))),
        Mock::with(Duration::ZERO, Some(&leaf(&trusted))),
    ];
    let plain = Mock::start();
    let tls = " tls { server-name \"app.internal\"; ca \"ca.pem\" }\n";
    // A plain upstream comes first, so the place of a pool in the file is
    // not the place of its trust settings.
    let upstreams = format!(
        "upstream name=\"plain\" address=\"{}\"\n{}{}",
        plain.addr,
        pool("app", &[(good[0].addr, 1), (good[1].addr, 1)], tls),
        pool("mixed", &[(bad[0].addr, 1), (bad[1].addr, 1)], tls),
    );
    let policy = route("plain", "") + &route("app", "") + &route("mixed", "");
    let ca = trusted.cert.to_pem().unwrap();
    let proxy = Proxy::start(&upstreams, &policy, |dir| {
        fs::write(dir.join("ca.pem"), &ca).unwrap()
    });
    for _ in 0..60 {
        assert_eq!(proxy.status("/app"), 200);
    }
    for mock in &good {
        assert!(mock.requests() > 0);
        let names = mock.names.lock().unwrap().clone();
        assert!(
            !names.is_empty() && names.iter().all(|n| n == "app.internal"),
            "{names:?}"
        );
    }
    assert_eq!(good.iter().map(Mock::requests).sum::<usize>(), 60);
    // One endpoint of the other pool shows a certificate of an authority
    // that the pool does not trust. It gets no request, and its share fails.
    let statuses: Vec<u16> = (0..60).map(|_| proxy.status("/mixed")).collect();
    let ok = statuses.iter().filter(|s| **s == 200).count();
    assert!(
        statuses.iter().all(|s| [200, 502].contains(s)),
        "{statuses:?}"
    );
    assert!(ok > 0 && ok < 60, "{statuses:?}");
    assert_eq!((bad[0].requests(), bad[1].requests()), (0, ok));
    eventually(|| proxy.audit("mixed").len() == 60);
    let refused = |r: &&Value| r["reasons"].to_string().contains("UPSTREAM_TLS_ERROR");
    assert_eq!(proxy.audit("mixed").iter().filter(refused).count(), 60 - ok);
    assert_eq!(proxy.status("/plain"), 200);
    eventually(|| proxy.in_flight("app", 0) && proxy.in_flight("mixed", 0));
}

#[test]
fn the_backends_of_an_aggregate_route_can_be_pools() {
    let users = [Mock::start(), Mock::start()];
    let orders = [Mock::start(), Mock::start(), Mock::start()];
    let of =
        |mocks: &[Mock]| -> Vec<(SocketAddr, u32)> { mocks.iter().map(|m| (m.addr, 1)).collect() };
    let upstreams = pool("users", &of(&users), "") + &pool("orders", &of(&orders), "");
    let policy = "route \"both\" {\n match path=\"/both\"\n upstream \"users\"\n \
                  on-engine-error \"fail-closed\"\n aggregate-response {\n  timeout \"5s\"\n  \
                  backend \"users\" path=\"/u\" key=\"users\"\n  \
                  backend \"orders\" path=\"/o\" key=\"orders\"\n }\n}\n";
    let proxy = Proxy::start(&upstreams, policy, |_| {});
    let requests = 90;
    for _ in 0..requests {
        let answer = send(proxy.addr, "/both");
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let complete = "x-arkgate-aggregate: complete";
        assert!(head.to_ascii_lowercase().contains(complete), "{answer}");
        let body: Value = serde_json::from_str(body).unwrap();
        let empty = serde_json::json!({});
        assert!(body["users"] == empty && body["orders"] == empty, "{body}");
    }
    for (mocks, share) in [(&users[..], 0.5), (&orders[..], 1.0 / 3.0)] {
        let counts: Vec<usize> = mocks.iter().map(Mock::requests).collect();
        assert_eq!(counts.iter().sum::<usize>(), requests);
        assert!(
            counts.iter().all(|c| near(*c, requests, share)),
            "{counts:?}"
        );
    }
    eventually(|| proxy.in_flight("users", 0) && proxy.in_flight("orders", 0));
}

#[test]
fn a_policy_reload_keeps_the_requests_in_progress_of_a_pool() {
    let mocks = [Mock::start(), Mock::start()];
    let single = Mock::start();
    for mock in &mocks {
        mock.hold.store(true, Ordering::SeqCst);
    }
    let upstreams = format!(
        "{}upstream name=\"single\" address=\"{}\"\n",
        pool("app", &[(mocks[0].addr, 1), (mocks[1].addr, 1)], ""),
        single.addr
    );
    let proxy = Proxy::start(&upstreams, &route("app", ""), |_| {});
    let addr = proxy.addr;
    let waiting: Vec<_> = (0..3)
        .map(|_| thread::spawn(move || status(addr, "/app")))
        .collect();
    // A fourth client asks and leaves without its answer.
    let mut gone = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    gone.write_all(b"GET /app HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .unwrap();
    eventually(|| proxy.in_flight("app", 4));
    drop(gone);
    // Each waiting request is on one endpoint, and both have some.
    eventually(|| mocks.iter().map(Mock::requests).sum::<usize>() == 4);
    assert!(mocks.iter().all(|m| (1..=3).contains(&m.requests())));
    // A new policy is active: the route `single` exists now.
    assert_eq!(proxy.status("/single"), 404);
    let policy = format!(
        "schema-version 1\n{}{}",
        route("app", ""),
        route("single", "")
    );
    fs::write(proxy.dir.path().join("policy.kdl"), policy).unwrap();
    eventually(|| proxy.status("/single") == 200);
    // The pool is of the process file. Its counters are the same ones.
    let held = (3..=4).any(|count| proxy.in_flight("app", count));
    assert!(held && proxy.usable("app", 2));
    for mock in &mocks {
        mock.hold.store(false, Ordering::SeqCst);
    }
    for client in waiting {
        assert_eq!(client.join().unwrap(), 200);
    }
    eventually(|| proxy.in_flight("app", 0));
}

#[test]
fn an_endpoint_at_its_limit_is_not_drawn_and_the_proxy_answers_503() {
    let mocks = [Mock::start(), Mock::start()];
    for mock in &mocks {
        mock.hold.store(true, Ordering::SeqCst);
    }
    let upstreams = pool(
        "app",
        &[(mocks[0].addr, 1), (mocks[1].addr, 1)],
        " limit endpoint-requests=1\n",
    );
    let policy =
        route("app", "") + &route("held", CACHED).replace("upstream \"held\"", "upstream \"app\"");
    let proxy = Proxy::start(&upstreams, &policy, |_| {});
    let addr = proxy.addr;
    let waiting: Vec<_> = (0..2)
        .map(|_| thread::spawn(move || status(addr, "/app")))
        .collect();
    eventually(|| {
        proxy.in_flight("app", 2) && mocks.iter().map(Mock::requests).sum::<usize>() == 2
    });
    // Both endpoints are at their limit. A request on a route that holds
    // its answer gets 503 before any endpoint is drawn, and its connection
    // stays open.
    let mut socket = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket
        .write_all(b"GET /held HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .unwrap();
    let mut reader = BufReader::new(socket.try_clone().unwrap());
    let head = read_head(&mut reader);
    assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("retry-after: 1"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase().contains("content-length: 0"),
        "{head}"
    );
    assert_eq!(mocks.iter().map(Mock::requests).sum::<usize>(), 2);
    eventually(|| proxy.audit("held").len() == 1);
    let refused = &proxy.audit("held")[0];
    assert_eq!(refused["status"], 503);
    assert!(
        refused["reasons"].to_string().contains("UPSTREAM_OVERLOAD"),
        "{refused}"
    );
    assert!(
        refused.get("upstream").is_none() && refused.get("endpoint").is_none(),
        "{refused}"
    );
    assert!(proxy.metric("arkgate_upstream_refused_total{reason=\"overload\",upstream=\"app\"} 1"));
    // Let the held requests finish, then reuse the kept connection.
    for mock in &mocks {
        mock.hold.store(false, Ordering::SeqCst);
    }
    for client in waiting {
        assert_eq!(client.join().unwrap(), 200);
    }
    eventually(|| proxy.in_flight("app", 0));
    socket
        .write_all(b"GET /app HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut answer = String::new();
    reader.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

#[test]
fn a_pool_limit_refuses_even_when_an_endpoint_is_free() {
    let mocks = [Mock::start(), Mock::start()];
    for mock in &mocks {
        mock.hold.store(true, Ordering::SeqCst);
    }
    let upstreams = pool(
        "app",
        &[(mocks[0].addr, 1), (mocks[1].addr, 1)],
        " limit requests=1 endpoint-requests=10\n",
    );
    let proxy = Proxy::start(&upstreams, &route("app", ""), |_| {});
    let addr = proxy.addr;
    let waiting = thread::spawn(move || status(addr, "/app"));
    eventually(|| {
        proxy.in_flight("app", 1) && mocks.iter().map(Mock::requests).sum::<usize>() == 1
    });
    let answer = send(addr, "/app");
    assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
    assert!(
        answer.to_ascii_lowercase().contains("retry-after: 1"),
        "{answer}"
    );
    assert_eq!(mocks.iter().map(Mock::requests).sum::<usize>(), 1);
    eventually(|| {
        proxy
            .audit("app")
            .iter()
            .any(|r| r["status"] == 503 && r["reasons"].to_string().contains("UPSTREAM_OVERLOAD"))
    });
    for mock in &mocks {
        mock.hold.store(false, Ordering::SeqCst);
    }
    assert_eq!(waiting.join().unwrap(), 200);
    eventually(|| proxy.in_flight("app", 0));
    assert_eq!(proxy.status("/app"), 200);
}

#[test]
fn a_tunnel_holds_its_place_until_it_closes() {
    let mock = Upgrade::start();
    let upstreams = pool("app", &[(mock.addr, 1)], " limit endpoint-requests=1\n");
    let policy = r#"route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;
    let proxy = Proxy::start(&upstreams, policy, |_| {});
    let addr = proxy.addr;
    let mut tunnel = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    tunnel.set_read_timeout(Some(LIMIT)).unwrap();
    tunnel
        .write_all(b"GET /ws HTTP/1.1\r\nHost: client.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .unwrap();
    let mut reader = BufReader::new(tunnel.try_clone().unwrap());
    let head = read_head(&mut reader);
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    eventually(|| proxy.in_flight("app", 1));
    let refused = send(addr, "/app");
    assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
    assert!(proxy.metric("arkgate_upstream_refused_total{reason=\"overload\",upstream=\"app\"} 1"));
    // The tunnel is still alive in both directions.
    tunnel.write_all(b"ping").unwrap();
    let mut echoed = [0u8; 4];
    reader.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"ping");
    drop(tunnel);
    drop(reader);
    eventually(|| proxy.in_flight("app", 0));
    assert_eq!(proxy.status("/app"), 200);
}

#[test]
fn an_aggregate_backend_obeys_the_limit_of_its_pool() {
    let users = [Mock::start(), Mock::start()];
    let single = Mock::start();
    for mock in &users {
        mock.hold.store(true, Ordering::SeqCst);
    }
    let upstreams = pool(
        "users",
        &[(users[0].addr, 1), (users[1].addr, 1)],
        " limit requests=1 endpoint-requests=10\n",
    ) + &format!("upstream name=\"single\" address=\"{}\"\n", single.addr);
    let policy = route("users", "")
        + r#"route "both" {
    match path="/both"
    upstream "users"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "5s"
        backend "users" path="/u" key="users"
        backend "single" path="/s" key="single"
    }
}
"#;
    let proxy = Proxy::start(&upstreams, &policy, |_| {});
    let addr = proxy.addr;
    let waiting = thread::spawn(move || status(addr, "/users"));
    eventually(|| {
        proxy.in_flight("users", 1) && users.iter().map(Mock::requests).sum::<usize>() == 1
    });
    let answer = send(addr, "/both");
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
    assert_eq!(users.iter().map(Mock::requests).sum::<usize>(), 1);
    assert_eq!(single.requests(), 0);
    eventually(|| proxy.audit("both").len() == 1);
    let record = &proxy.audit("both")[0];
    assert_eq!(record["aggregate"], "failed:backend", "{record}");
    assert_eq!(
        proxy
            .audit("both")
            .iter()
            .filter(|r| r["status"] == 502)
            .count(),
        1
    );
    assert!(
        proxy.metric("arkgate_upstream_refused_total{reason=\"overload\",upstream=\"users\"} 1")
    );
    for mock in &users {
        mock.hold.store(false, Ordering::SeqCst);
    }
    assert_eq!(waiting.join().unwrap(), 200);
    eventually(|| proxy.in_flight("users", 0));
}

#[test]
fn an_endpoint_that_refuses_connections_is_ejected_and_comes_back() {
    let live = Mock::start();
    let gone = dead();
    let upstreams = pool(
        "app",
        &[(gone, 5), (live.addr, 1)],
        " outlier failures=2 eject=1 max-eject=2 max-share=50 timeouts=#false\n",
    );
    let proxy = Proxy::start(&upstreams, &route("app", ""), |_| {});
    let addr = proxy.addr;
    let mut refused = 0;
    for _ in 0..20 {
        if status(addr, "/app") == 502 {
            refused += 1;
        }
    }
    assert!(refused >= 2, "the refused endpoint got {refused} failures");
    eventually(|| {
        proxy.metric("arkgate_upstream_endpoints{state=\"ejected\",upstream=\"app\"} 1")
            && proxy.metric("arkgate_upstream_endpoints{state=\"usable\",upstream=\"app\"} 1")
            && proxy
                .metric("arkgate_upstream_ejections_total{cause=\"outlier\",upstream=\"app\"} 1")
    });
    // While it is ejected, every request goes to the other endpoint.
    for _ in 0..10 {
        assert_eq!(status(addr, "/app"), 200);
    }
    assert!(live.requests() >= 10);
    // Bring the endpoint back at the same address, wait for the ejection
    // to end and let the one half-open trial close it.
    let back = Mock::at(gone);
    thread::sleep(Duration::from_millis(1_100));
    for _ in 0..60 {
        if proxy.metric("arkgate_upstream_endpoints{state=\"usable\",upstream=\"app\"} 2") {
            break;
        }
        assert_eq!(status(addr, "/app"), 200);
    }
    eventually(|| {
        proxy.metric("arkgate_upstream_endpoints{state=\"usable\",upstream=\"app\"} 2")
            && proxy.metric("arkgate_upstream_endpoints{state=\"ejected\",upstream=\"app\"} 0")
    });
    assert!(back.requests() > 0, "the recovered endpoint got no trial");
    eventually(|| proxy.in_flight("app", 0));
}

/// An endpoint that reads each request whole, counts it, and closes the
/// connection without a byte of answer.
struct Dropper {
    addr: SocketAddr,
    count: Arc<AtomicUsize>,
    done: Arc<AtomicBool>,
}

impl Dropper {
    fn start() -> Self {
        let listener = ports::bind();
        let addr = listener.local_addr().unwrap();
        let (count, done) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (seen, flag) = (count.clone(), done.clone());
        thread::spawn(move || {
            for conn in listener.incoming() {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(socket) = conn else { continue };
                let seen = seen.clone();
                thread::spawn(move || {
                    let _ = socket.set_read_timeout(Some(LIMIT));
                    let mut reader = BufReader::new(socket);
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        if !reader.read_line(&mut head).is_ok_and(|count| count > 0) {
                            return;
                        }
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self { addr, count, done }
    }
}

impl Drop for Dropper {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
    }
}

fn post(addr: SocketAddr, path: &str) -> u16 {
    let mut socket = connect(addr);
    socket.set_read_timeout(Some(LIMIT * 3)).unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    socket.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = socket.read_to_string(&mut response);
    response
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

const RETRY: &str = " retry attempts=2 budget=50\n";

#[test]
fn a_refused_connection_is_tried_at_another_endpoint_for_any_method() {
    let live = Mock::start();
    // A quarter of the first attempts choose the dead endpoint, and a retry
    // is paid by half a token of each request, so the budget never runs out.
    let upstreams = pool("app", &[(dead(), 1), (live.addr, 3)], RETRY);
    let policy =
        route("app", "") + &route("held", CACHED).replace("upstream \"held\"", "upstream \"app\"");
    let proxy = Proxy::start(&upstreams, &policy, |_| {});
    for path in ["app", "held"] {
        let before = live.requests();
        let requests = 60;
        let get: Vec<u16> = (0..requests)
            .map(|i| proxy.status(&format!("/{path}/g{i}")))
            .collect();
        assert!(get.iter().all(|s| *s == 200), "{path} {get:?}");
        // Nothing was written to the dead endpoint, so even a POST that
        // chose it is sent to the other one, once.
        let posted: Vec<u16> = (0..requests)
            .map(|i| post(proxy.addr, &format!("/{path}/p{i}")))
            .collect();
        assert!(posted.iter().all(|s| *s == 200), "{path} {posted:?}");
        assert_eq!(live.requests() - before, 2 * requests, "{path}");
        eventually(|| proxy.audit(path).len() == 2 * requests);
        let retried = proxy
            .audit(path)
            .iter()
            .filter(|r| r["attempts"] == 2)
            .count();
        assert!(retried > 5, "{path}: {retried} requests were tried twice");
    }
    assert!(
        send(proxy.metrics, "/metrics")
            .lines()
            .any(|l| l.starts_with("arkgate_upstream_retries_total{") && l.contains("\"sent\""))
    );
}

#[test]
fn a_request_that_was_written_is_sent_again_only_when_it_is_a_safe_method() {
    let live = Mock::start();
    let dropper = Dropper::start();
    let upstreams = pool("app", &[(dropper.addr, 1), (live.addr, 1)], RETRY);
    let proxy = Proxy::start(&upstreams, &route("app", ""), |_| {});
    // A GET that the first endpoint dropped goes to the second.
    let requests = 8;
    let get: Vec<u16> = (0..requests)
        .map(|i| proxy.status(&format!("/app/g{i}")))
        .collect();
    assert!(get.iter().all(|s| *s == 200), "{get:?}");
    let (live_before, dropped_before) = (live.requests(), dropper.count.load(Ordering::SeqCst));
    // A POST that the first endpoint read and dropped is never sent again:
    // the endpoint may have acted on it. The other endpoint sees only the
    // POSTs that chose it.
    let requests = 60;
    let posted: Vec<u16> = (0..requests)
        .map(|i| post(proxy.addr, &format!("/app/p{i}")))
        .collect();
    let ok = posted.iter().filter(|s| **s == 200).count();
    let failed = posted.iter().filter(|s| **s == 502).count();
    assert_eq!(ok + failed, requests, "{posted:?}");
    assert!(failed > 10 && ok > 10, "{failed} failed, {ok} answered");
    assert_eq!(live.requests() - live_before, ok);
    assert_eq!(
        dropper.count.load(Ordering::SeqCst) - dropped_before,
        failed
    );
    eventually(|| proxy.audit("app").len() == 8 + requests);
    let records = proxy.audit("app");
    let posts: Vec<_> = records.iter().filter(|r| r["method"] == "POST").collect();
    assert!(
        posts
            .iter()
            .all(|r| r["attempts"].as_u64().unwrap_or(1) == 1)
    );
}

/// A pool with a `dns` line and the resolver of the system.
/// `localhost` is a name that a machine answers from its own file, and a
/// name under `.invalid` has no answer by RFC 6761. No other spelling of
/// the name is used: `localhost.` has an answer on macOS and none in a
/// container on Linux.
#[test]
fn a_pool_takes_its_endpoints_from_the_resolver_of_the_system() {
    let app = Mock::start();
    // An upstream that the answer for another port of the same name names
    // too: the pool must not take the address of another upstream.
    let single = Mock::start();
    let line = |name: &str, host: &str, port: u16| {
        format!(
            "upstream name=\"{name}\" {{\n dns \"{host}\" port={port} refresh=5 keep=60 max=4\n}}\n"
        )
    };
    let upstreams = [
        line("app", "localhost", app.addr.port()),
        line("lost", "no-such-name.invalid", app.addr.port()),
        line("taken", "localhost", single.addr.port()),
        format!("upstream name=\"single\" address=\"{}\"\n", single.addr),
    ]
    .concat();
    let routes = ["app", "lost", "taken", "single"]
        .map(|name| route(name, ""))
        .concat();
    let proxy = Proxy::start(&upstreams, &routes, |_| {});

    // The proxy starts without the resolver: a request waits for nothing,
    // and gets 503 until the first answer is there.
    let first = proxy.status("/app");
    assert!(first == 200 || first == 503, "{first}");
    eventually(|| proxy.status("/app") == 200);
    let found = |name: &str, result: &str| {
        let wanted =
            format!("arkgate_upstream_discovery_total{{result=\"{result}\",upstream=\"{name}\"}} ");
        let text = send(proxy.metrics, "/metrics");
        let line = text.lines().find(|line| line.starts_with(&wanted));
        line.and_then(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    assert!(found("app", "ok") >= 1);
    // The answer of the system names 127.0.0.1, and on most machines ::1
    // as well. Only the first is inside the networks of the file, and the
    // port is the one of the line whatever the answer says.
    eventually(|| proxy.usable("app", 1));
    for _ in 0..20 {
        assert_eq!(proxy.status("/app"), 200);
    }
    assert!(app.requests() >= 20);
    // The audit thread writes after the answer.
    eventually(|| proxy.audit("app").len() >= 20);
    let records = proxy.endpoints("app", "app");
    assert_eq!(records.len(), 1, "one endpoint, by its name");
    let age = "arkgate_upstream_discovery_age_seconds{upstream=\"app\"} ";
    assert!(
        send(proxy.metrics, "/metrics")
            .lines()
            .any(|line| line.starts_with(age))
    );

    // A name without an answer: the pool has no endpoint and says so, and
    // the pool beside it is not held up by the question.
    assert_eq!(proxy.status("/lost"), 503);
    eventually(|| !proxy.audit("lost").is_empty());
    let lost = proxy.audit("lost");
    assert_eq!(lost[0]["reasons"][0], "UPSTREAM_UNAVAILABLE", "{}", lost[0]);
    assert_eq!(found("lost", "ok"), 0);
    assert_eq!(proxy.status("/app"), 200);

    // The only allowed address of this answer is the one of a single
    // upstream of the file, so the pool takes nothing and the upstream
    // keeps its requests.
    eventually(|| found("taken", "refused_address") >= 1);
    assert_eq!(found("taken", "ok"), 0);
    assert_eq!(proxy.status("/taken"), 503);
    let before = single.requests();
    assert_eq!(proxy.status("/single"), 200);
    assert_eq!(single.requests(), before + 1);
    // The log names the pool once, and no address of an answer. The line
    // of a refusal is written after its count.
    let read = || fs::read_to_string(proxy.dir.path().join("error.log")).unwrap();
    eventually(|| read().contains("upstream taken: an address of the dns answer"));
    let log = read();
    assert!(
        log.contains("upstream app: 1 endpoints by dns, 1 new and 0 gone"),
        "{log}"
    );
    assert_eq!(
        log.matches("upstream taken: an address of the dns answer")
            .count(),
        1,
        "{log}"
    );
    assert!(!log.contains("127.0.0.1") && !log.contains("::1"), "{log}");
}
