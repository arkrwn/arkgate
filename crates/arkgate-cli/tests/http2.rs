//! HTTP/2 wire tests use synthetic certificates and ephemeral loopback sockets.
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use std::{
    fs::{self, File},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(10);
const POLICY: &str = r#"schema-version 1
rule "deny" {
    when { path exact="/deny" }
    action "block" status=403 reason="DENY"
}
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

fn bind() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < LIMIT, "local service did not start");
        thread::sleep(Duration::from_millis(30));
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
    _dir: tempfile::TempDir,
    addr: SocketAddr,
}

fn start(settings: &str) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let sockets = [bind(), bind(), bind()];
    let [addr, metrics, upstream] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    drop(sockets);
    fs::write(base.join("policy.kdl"), POLICY).unwrap();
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
    fs::write(
        base.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             listener bind=\"{addr}\" mode=\"waf\" fixed=\"app\" cert=\"cert.pem\" key=\"key.pem\" {settings}\n\
             upstream name=\"app\" address=\"{upstream}\"\n"
        ),
    )
    .unwrap();
    let process = Process(
        Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "arkgate.kdl"])
            .current_dir(base)
            .stdout(File::create(base.join("audit.log")).unwrap())
            .stderr(File::create(base.join("error.log")).unwrap())
            .spawn()
            .unwrap(),
    );
    eventually(|| TcpStream::connect(metrics).is_ok());
    Fixture {
        _process: process,
        _dir: dir,
        addr,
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
}
