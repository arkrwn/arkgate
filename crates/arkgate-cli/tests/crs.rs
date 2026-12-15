//! Imported CRS rules enforced by a real listener.
//!
//! Uses only ephemeral loopback sockets, a local recording upstream and
//! synthetic requests.
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(10);
const SCORE: &str = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'";

fn rule(id: u32, variables: &str, operator: &str) -> String {
    format!(
        "SecRule {variables} \"{operator}\" \"id:{id},phase:2,block,t:none,t:urlDecodeUni,\
         tag:'paranoia-level/1',severity:'CRITICAL',{SCORE}\"\n"
    )
}

const POLICY: &str = r#"schema-version 1
crs "crs.json"
route "shadow" {
    match path-prefix="/shadow"
    upstream "app"
    on-engine-error "fail-closed"
    crs mode="shadow" {
        max-bytes 4096
        max-inspect-time "1000ms"
        on-incomplete "block" status=400
    }
}
route "open" {
    match path-prefix="/open"
    upstream "app"
    on-engine-error "fail-closed"
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    crs {
        max-bytes 4096
        max-inspect-time "1000ms"
        on-incomplete "block" status=400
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

fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < LIMIT, "local service did not start");
        thread::sleep(Duration::from_millis(30));
    }
}

/// Records the `X-Case` value of every request that reaches the upstream.
fn upstream(seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let mut socket = conn.unwrap();
            socket.set_read_timeout(Some(LIMIT)).unwrap();
            let mut reader = BufReader::new(&socket);
            let (mut head, mut length) = (String::new(), 0usize);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                    if name.eq_ignore_ascii_case("x-case") {
                        head = value.trim().to_string();
                    }
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            if !head.is_empty() {
                seen.lock().unwrap().push(head);
            }
            let _ = write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
        }
    });
    addr
}

fn send(addr: SocketAddr, case: &str, target: &str, media: &str, body: &str) -> u16 {
    let mut socket = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    write!(
        socket,
        "POST {target} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-Case: {case}\r\n\
         Content-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("no response for {case}"))
        .parse()
        .unwrap()
}

#[test]
fn imported_rules_block_before_the_upstream_is_contacted() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let rules = [
        rule(941100, "ARGS|ARGS_NAMES|XML:/*", "@detectXSS"),
        rule(942100, "ARGS|ARGS_NAMES", "@detectSQLi"),
        rule(933110, "FILES", r"@rx \.php$"),
    ];
    fs::write(root.join("rules.conf"), rules.concat()).unwrap();
    let report = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .args(["import-crs", "rules.conf"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(report.status.success());
    fs::write(root.join("crs.json"), report.stdout).unwrap();
    fs::write(root.join("policy.kdl"), POLICY).unwrap();

    let seen = Arc::new(Mutex::new(Vec::new()));
    let app = upstream(seen.clone());
    let sockets = [(); 2].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [waf, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             listener bind=\"{waf}\" mode=\"waf\" fixed=\"app\"\n\
             upstream name=\"app\" address=\"{app}\"\n"
        ),
    )
    .unwrap();
    drop(sockets);
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["serve", "--role", "all", "arkgate.kdl"])
            .current_dir(root)
            .stdout(File::create(root.join("out")).unwrap())
            .stderr(File::create(root.join("err")).unwrap())
            .spawn()
            .unwrap(),
    );
    eventually(|| {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "{}",
            fs::read_to_string(root.join("err")).unwrap()
        );
        TcpStream::connect(waf).is_ok()
    });

    let form = "application/x-www-form-urlencoded";
    let multipart = "multipart/form-data; boundary=b";
    let upload = |name: &str| {
        format!(
            "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{name}\"\r\n\r\nx\r\n--b--\r\n"
        )
    };
    let cases = [
        ("clean", "/item?q=hello", form, "note=fine".to_string(), 200),
        (
            "xss-query",
            "/item?q=%3Cscript%3Ealert(1)%3C/script%3E",
            form,
            String::new(),
            403,
        ),
        (
            "sqli-form",
            "/item",
            form,
            "id=1'+OR+'1'='1".to_string(),
            403,
        ),
        (
            "sqli-json",
            "/item",
            "application/json",
            r#"{"id":"1' OR '1'='1"}"#.to_string(),
            403,
        ),
        (
            "xss-xml",
            "/item",
            "application/xml",
            "<a>&lt;script&gt;alert(1)&lt;/script&gt;</a>".to_string(),
            403,
        ),
        ("upload-php", "/item", multipart, upload("shell.php"), 403),
        ("upload-txt", "/item", multipart, upload("notes.txt"), 200),
        (
            "broken-multipart",
            "/item",
            multipart,
            "--b\r\nno end".to_string(),
            400,
        ),
        (
            "broken-json",
            "/item",
            "application/json",
            "{".to_string(),
            400,
        ),
        (
            "too-large",
            "/item",
            form,
            format!("a={}", "b".repeat(5000)),
            400,
        ),
        (
            "shadow-xss",
            "/shadow?q=%3Cscript%3Ealert(1)%3C/script%3E",
            form,
            String::new(),
            200,
        ),
        (
            "no-crs",
            "/open?q=%3Cscript%3Ealert(1)%3C/script%3E",
            form,
            String::new(),
            200,
        ),
    ];
    for (case, target, media, body, expected) in &cases {
        assert_eq!(send(waf, case, target, media, body), *expected, "{case}");
    }

    // Exactly the allowed requests reached the upstream.
    let mut forwarded = seen.lock().unwrap().clone();
    forwarded.sort();
    assert_eq!(forwarded, ["clean", "no-crs", "shadow-xss", "upload-txt"]);

    // The audit log carries the score and the rules, and no request content.
    drop(process);
    let log = fs::read_to_string(root.join("out")).unwrap();
    let events: Vec<serde_json::Value> = log
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let with = |reason: &str, field: &str| {
        events
            .iter()
            .filter(|e| {
                e[field]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|v| v == reason))
            })
            .count()
    };
    assert_eq!(with("CRS_ANOMALY_SCORE", "reasons"), 5);
    assert_eq!(with("CRS_INCOMPLETE", "reasons"), 3);
    assert_eq!(with("CRS_ANOMALY_SCORE", "shadow_reasons"), 1);
    assert_eq!(with("crs-942100", "matched"), 2);
    assert!(events.iter().any(|e| e["score"] == 5));
    assert!(!log.contains("script") && !log.contains("shell.php"));
}
