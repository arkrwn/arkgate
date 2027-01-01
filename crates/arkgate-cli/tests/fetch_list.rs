//! `arkgate fetch-list` and a list that reports, with real processes: the
//! command fetches from a feed over TLS and replaces the file of a list,
//! and a proxy that reads the file names the list in its audit records.
//! Every socket is a loopback one and every address is synthetic.

mod ports;

use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(20);
const KEY: &str = "SYNTHETIC_FEED_KEY";

#[track_caller]
fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < LIMIT,
            "local service did not reach expected state"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// A feed on loopback with TLS. It answers every request with what `answer`
/// holds at that moment, and keeps the head of each request.
struct Feed {
    port: u16,
    ca: PathBuf,
    answer: Arc<Mutex<(String, String)>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Feed {
    fn start(dir: &Path) -> Self {
        let (cert, key) = (dir.join("feed-cert.pem"), dir.join("feed-key.pem"));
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
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor
            .set_private_key_file(&key, SslFiletype::PEM)
            .unwrap();
        acceptor.set_certificate_chain_file(&cert).unwrap();
        let acceptor = acceptor.build();
        let listener = ports::bind();
        let port = listener.local_addr().unwrap().port();
        let answer = Arc::new(Mutex::new(("200 OK".to_owned(), String::new())));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (shared, heads) = (answer.clone(), seen.clone());
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let Ok(stream) = acceptor.accept(socket) else {
                    continue;
                };
                let mut stream = BufReader::new(stream);
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head += &line;
                }
                heads.lock().unwrap().push(head);
                let (status, body) = shared.lock().unwrap().clone();
                let text = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.get_mut().write_all(text.as_bytes());
                let _ = stream.get_mut().shutdown();
            }
        });
        Self {
            port,
            ca: cert,
            answer,
            seen,
        }
    }

    fn serve(&self, status: &str, body: &str) {
        *self.answer.lock().unwrap() = (status.to_owned(), body.to_owned());
    }

    fn url(&self) -> String {
        format!("https://localhost:{}/lists/drop.txt?kind=ip", self.port)
    }

    /// Runs the command against this feed, with more options.
    fn fetch(&self, out: &Path, more: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["fetch-list", "--allow-private", "--timeout", "10"])
            .args(["--url", &self.url()])
            .arg("--ca")
            .arg(&self.ca)
            .arg("--out")
            .arg(out)
            .args(more)
            .output()
            .unwrap()
    }
}

/// The exit code, standard output and standard error of a run.
fn said(out: &Output) -> (Option<i32>, String, String) {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

#[test]
fn the_command_writes_a_list_that_reads_and_leaves_the_file_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let feed = Feed::start(root);
    let out = root.join("feed.txt");
    let list = "# drop list\n198.51.100.7\n203.0.113.0/24 ; a network\n";
    feed.serve("200 OK", list);

    let (code, stdout, stderr) = said(&feed.fetch(&out, &[]));
    assert_eq!((code, stderr.as_str()), (Some(0), ""), "{stdout}");
    assert_eq!(
        stdout,
        format!("written: {} (2 entries, 0 lines skipped)\n", out.display())
    );
    assert_eq!(fs::read_to_string(&out).unwrap(), list);
    // The same list again is left alone.
    let (code, stdout, _) = said(&feed.fetch(&out, &[]));
    assert_eq!(code, Some(0));
    assert_eq!(
        stdout,
        format!("unchanged: {} (2 entries)\n", out.display())
    );
    // One request each, for the path and the query of the URL, with no key.
    let seen = feed.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].starts_with("GET /lists/drop.txt?kind=ip HTTP/1.1\r\n"));
    assert!(!seen[0].contains(KEY));

    // Every refusal: exit 1, one line that names no place, the file as it was.
    let refused = |more: &[&str], why: &str| {
        let (code, stdout, stderr) = said(&feed.fetch(&out, more));
        assert_eq!((code, stdout.as_str()), (Some(1), ""), "{why}: {stderr}");
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(
            stderr.starts_with("error: ") && stderr.contains(why),
            "{why}: {stderr}"
        );
        for part in ["localhost", "drop.txt", KEY, "198.51.100", "203.0.113"] {
            assert!(!stderr.contains(part), "{stderr}");
        }
        assert_eq!(fs::read_to_string(&out).unwrap(), list, "{why}");
        let left: Vec<_> = fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".new"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    };
    feed.serve("404 Not Found", "198.51.100.9\n");
    refused(&[], "the server answered with status 404");
    feed.serve("302 Found", "");
    refused(&[], "a redirect (302), which is not followed");
    feed.serve("200 OK", "<html>\n<body>\nmaintenance\n</body>\n</html>\n");
    refused(&[], "no line of the answer is an address or a network");
    feed.serve("200 OK", "# nothing today\n");
    refused(&[], "needs --allow-empty");
    feed.serve("200 OK", "198.51.100.9\n");
    refused(&["--min-entries", "2"], "fewer than --min-entries");
    refused(&["--max-drop", "40"], "more than --max-drop allows");
    // Without the word of the operator a loopback feed is not asked at all.
    let before = feed.seen.lock().unwrap().len();
    let plain = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .args(["fetch-list", "--url", &feed.url(), "--out"])
        .arg(&out)
        .arg("--ca")
        .arg(&feed.ca)
        .output()
        .unwrap();
    let (code, _, stderr) = said(&plain);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("needs --allow-private"), "{stderr}");
    assert_eq!(feed.seen.lock().unwrap().len(), before);
    assert_eq!(fs::read_to_string(&out).unwrap(), list);
    // And without the authority of the feed its certificate is not taken.
    let unknown = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .args([
            "fetch-list",
            "--allow-private",
            "--url",
            &feed.url(),
            "--out",
        ])
        .arg(&out)
        .output()
        .unwrap();
    let (code, _, stderr) = said(&unknown);
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("certificate of the server was not accepted"),
        "{stderr}"
    );

    // The limits that are met let the list through.
    let (code, stdout, _) = said(&feed.fetch(&out, &["--max-drop", "50"]));
    assert_eq!(code, Some(0));
    assert!(stdout.starts_with("written: "), "{stdout}");
    assert_eq!(fs::read_to_string(&out).unwrap(), "198.51.100.9\n");
    // An empty feed empties the list on purpose only.
    feed.serve("200 OK", "# nothing today\n");
    let (code, _, _) = said(&feed.fetch(&out, &["--allow-empty"]));
    assert_eq!(code, Some(0));
    assert_eq!(fs::read_to_string(&out).unwrap(), "#!empty\n");
}

#[test]
fn a_header_file_is_private_and_its_key_goes_to_the_feed_only() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let feed = Feed::start(root);
    feed.serve("200 OK", "198.51.100.7\n");
    let out = root.join("feed.txt");
    let file = root.join("feed.headers");
    fs::write(&file, format!("# the key of the feed\nX-Feed-Key: {KEY}\n")).unwrap();
    let with = |file: &Path| feed.fetch(&out, &["--header-file", file.to_str().unwrap()]);

    // A file that others can read is refused before any request.
    for mode in [0o644, 0o640, 0o604] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        let (code, stdout, stderr) = said(&with(&file));
        assert_eq!((code, stdout.as_str()), (Some(1), ""), "{mode:o}");
        assert!(stderr.contains("only its owner can read"), "{stderr}");
        assert!(!stderr.contains(KEY));
    }
    assert!(feed.seen.lock().unwrap().is_empty());
    assert!(!out.exists());

    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let (code, stdout, stderr) = said(&with(&file));
    assert_eq!((code, stderr.as_str()), (Some(0), ""), "{stdout}");
    assert!(!stdout.contains(KEY));
    let seen = feed.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].contains(&format!("X-Feed-Key: {KEY}\r\n")),
        "{seen:?}"
    );

    // A line that would change the request is refused, and no message
    // repeats the file.
    for bad in [
        "Host: other.example",
        "X-Feed-Key: a\u{7f}b",
        "no colon here",
    ] {
        fs::write(&file, format!("X-Feed-Key: {KEY}\n{bad}\n")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let (code, _, stderr) = said(&with(&file));
        assert_eq!(code, Some(1), "{bad}");
        assert!(
            !stderr.contains(KEY) && !stderr.contains("other.example"),
            "{stderr}"
        );
    }
    assert_eq!(feed.seen.lock().unwrap().len(), 1);
    let (code, _, stderr) = said(&with(&root.join("missing.headers")));
    assert_eq!(code, Some(1));
    assert!(stderr.contains("--header-file cannot be read"), "{stderr}");
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An application that answers every request with 200.
fn app() -> SocketAddr {
    let listener = ports::bind();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            thread::spawn(move || {
                socket.set_read_timeout(Some(LIMIT)).unwrap();
                let mut reader = BufReader::new(socket.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 2 {
                    line.clear();
                }
                let _ = socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    addr
}

fn ask(addr: SocketAddr, raw: &str) -> std::io::Result<String> {
    let mut socket = TcpStream::connect_timeout(&addr, LIMIT)?;
    socket.set_read_timeout(Some(LIMIT))?;
    socket.write_all(raw.as_bytes())?;
    let mut text = String::new();
    socket.read_to_string(&mut text)?;
    Ok(text)
}

const POLICY: &str = r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
rule "deny-blocked" {
    when { address in-list="blocked" }
    action "block" status=403 reason="LISTED"
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

/// A proxy with three lists: one that reports and that no rule tests, one
/// that a rule denies on and that reports as well, and one that does not
/// report. The feed command fills the first one while the proxy runs.
#[test]
fn a_list_that_reports_is_named_in_the_audit_record_and_follows_its_feed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let feed = Feed::start(root);
    fs::create_dir(root.join("lists")).unwrap();
    let watched = root.join("lists/watched.txt");
    fs::write(&watched, "198.51.100.7\n203.0.113.0/24\n").unwrap();
    fs::write(
        root.join("lists/blocked.txt"),
        "198.51.100.66\n198.51.100.7\n",
    )
    .unwrap();
    fs::write(root.join("lists/quiet.txt"), "198.51.100.7\n198.51.100.8\n").unwrap();
    fs::write(root.join("policy.kdl"), POLICY).unwrap();
    let sockets = [ports::bind(), ports::bind()];
    let [addr, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             address-list name=\"watched\" path=\"lists/watched.txt\" report=#true\n\
             address-list name=\"blocked\" path=\"lists/blocked.txt\" report=#true\n\
             address-list name=\"quiet\" path=\"lists/quiet.txt\"\n\
             listener bind=\"{addr}\" mode=\"waf+gateway\"\n\
             upstream name=\"app\" address=\"{}\"\n",
            app()
        ),
    )
    .unwrap();
    drop(sockets);
    let log = |name: &str| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join(name))
            .unwrap()
    };
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "--role", "all", "arkgate.kdl"])
            .current_dir(root)
            .stdout(log("out"))
            .stderr(log("err"))
            .spawn()
            .unwrap(),
    );
    let ready = "GET /ready HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    eventually(|| {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "{}",
            fs::read_to_string(root.join("err")).unwrap()
        );
        [metrics, addr]
            .iter()
            .all(|addr| ask(*addr, ready).is_ok_and(|answer| answer.starts_with("HTTP/1.1 ")))
    });
    let send = |client: &str, path: &str| -> u16 {
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: example.com\r\nX-Client: {client}\r\nConnection: close\r\n\r\n"
        );
        let answer = ask(addr, &raw).unwrap();
        answer.split(' ').nth(1).unwrap().parse().unwrap()
    };
    // The newest audit record of a request for `path`.
    let record = |path: &str| -> Value {
        let mut found = None;
        eventually(|| {
            let text = fs::read_to_string(root.join("out")).unwrap();
            let mut records = text
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok());
            found = records.rfind(|record| record["path"] == path);
            found.is_some()
        });
        found.unwrap()
    };

    // On the list that reports and on the one that does not: only the
    // first is named, and the answer is the one of the application.
    assert_eq!(send("198.51.100.7", "/both"), 403);
    assert_eq!(send("203.0.113.9", "/network"), 200);
    assert_eq!(send("198.51.100.8", "/quiet-only"), 200);
    assert_eq!(send("198.51.100.66", "/denied"), 403);
    assert_eq!(send("192.0.2.1", "/none"), 200);
    // In the order of the process file, and also for a request that a rule stopped.
    assert_eq!(record("/both")["lists"], json!(["watched", "blocked"]));
    assert_eq!(record("/both")["decision"], "block");
    assert_eq!(record("/network")["lists"], json!(["watched"]));
    assert_eq!(record("/network")["decision"], "allow");
    assert_eq!(record("/denied")["lists"], json!(["blocked"]));
    // A record of an address on no reporting list has no such field.
    for path in ["/quiet-only", "/none"] {
        let record = record(path);
        assert!(record.get("lists").is_none(), "{record}");
    }

    // The feed brings another list, and the proxy follows the file.
    feed.serve("200 OK", "# today\n192.0.2.1\n");
    let out = feed.fetch(&watched, &[]);
    assert_eq!(said(&out).0, Some(0), "{:?}", said(&out));
    let mut round = 0;
    eventually(|| {
        round += 1;
        let path = format!("/after-{round}");
        assert_eq!(send("192.0.2.1", &path), 200);
        record(&path)["lists"] == json!(["watched"])
    });
    assert_eq!(send("203.0.113.9", "/gone"), 200);
    assert!(record("/gone").get("lists").is_none());
    assert_eq!(send("198.51.100.7", "/still-blocked"), 403);
    assert_eq!(record("/still-blocked")["lists"], json!(["blocked"]));

    // A feed that breaks leaves the list of the proxy as it is.
    feed.serve("200 OK", "<html>maintenance</html>\n");
    assert_eq!(said(&feed.fetch(&watched, &[])).0, Some(1));
    thread::sleep(Duration::from_secs(3));
    assert_eq!(send("192.0.2.1", "/kept"), 200);
    assert_eq!(record("/kept")["lists"], json!(["watched"]));
    // The error output of the proxy names no client.
    let said = fs::read_to_string(root.join("err")).unwrap();
    for part in ["198.51.100", "203.0.113", "192.0.2"] {
        assert!(!said.contains(part), "{said}");
    }
}
