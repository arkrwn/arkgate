//! A proxy that is asked to stop finishes its requests and then leaves at once.
#![cfg(unix)]
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const SLOW: Duration = Duration::from_secs(2);
const POLICY: &str = r#"schema-version 1
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Answers each request, and the path `/slow` only after a while.
fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let mut socket = socket.unwrap();
            thread::spawn(move || {
                let mut raw = [0; 4096];
                let n = socket.read(&mut raw).unwrap_or(0);
                if raw[..n].starts_with(b"GET /slow") {
                    thread::sleep(SLOW);
                }
                let _ = socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    addr
}

fn ask(addr: SocketAddr, path: &str) -> TcpStream {
    let mut socket = TcpStream::connect(addr).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(socket, "GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
    socket
}

#[test]
fn open_requests_end_and_then_the_process_does() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let free = [(); 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [proxy, other, metrics] = free.each_ref().map(|s| s.local_addr().unwrap());
    drop(free);
    fs::write(base.join("policy.kdl"), POLICY).unwrap();
    fs::write(
        base.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             listener bind=\"{proxy}\" mode=\"waf\" fixed=\"app\"\n\
             listener bind=\"{other}\" mode=\"waf\" fixed=\"app\"\n\
             upstream name=\"app\" address=\"{}\"\n",
            upstream()
        ),
    )
    .unwrap();
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "--role", "all", "arkgate.kdl"])
            .current_dir(base)
            .stdout(File::create(base.join("audit")).unwrap())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while TcpStream::connect(proxy).is_err() {
        assert!(start.elapsed() < Duration::from_secs(10));
        thread::sleep(Duration::from_millis(30));
    }

    // The second listener has nothing to do and ends first, which must not
    // look like the end of a request. One client keeps its connection open after the answer, one waits.
    let mut idle = ask(proxy, "/fast");
    let mut raw = [0; 1024];
    let n = idle.read(&mut raw).unwrap();
    assert!(raw[..n].starts_with(b"HTTP/1.1 200"));
    let mut slow = ask(proxy, "/slow");
    thread::sleep(Duration::from_millis(300));

    let asked = Instant::now();
    let pid = process.0.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let mut answer = String::new();
    slow.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("ok"), "{answer}");

    let status = loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            break status;
        }
        assert!(asked.elapsed() < Duration::from_secs(8), "still running");
        thread::sleep(Duration::from_millis(30));
    };
    assert!(status.success(), "{status}");
    assert!(asked.elapsed() >= SLOW - Duration::from_millis(400));
    assert!(TcpStream::connect(proxy).is_err());
    let audit = fs::read_to_string(base.join("audit")).unwrap();
    assert_eq!(audit.lines().count(), 2, "{audit}");
}
