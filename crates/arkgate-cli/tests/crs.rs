//! Imported CRS rules enforced by a real listener.
//!
//! Uses only ephemeral loopback sockets, a local recording upstream and
//! synthetic requests.
mod ports;

use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    process::{Child, Command},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(10);
const LEAK: &str = "SYNTHETIC-LEAK-MARKER";
const SCORE: &str = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'";

fn rule(id: u32, variables: &str, operator: &str) -> String {
    format!(
        "SecRule {variables} \"{operator}\" \"id:{id},phase:2,block,t:none,t:urlDecodeUni,\
         tag:'paranoia-level/1',severity:'CRITICAL',{SCORE}\"\n"
    )
}

// The policy wide setting covers the last route. One route turns it off and
// the others set their own.
const POLICY: &str = r#"schema-version 1
crs "crs.json" {
    max-bytes 4096
    max-inspect-time "1000ms"
    on-incomplete "block" status=400
}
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
route "held" {
    match path-prefix="/held"
    upstream "app"
    on-engine-error "fail-closed"
    crs {
        max-bytes 4096
        max-inspect-time "1000ms"
        on-incomplete "block" status=400
        inspect-responses #true
    }
    rewrite {
        request-header "X-Rewritten" set="yes"
        path strip-prefix="/held" prepend-prefix="/inner"
    }
}
route "watched" {
    match path-prefix="/watched"
    upstream "app"
    on-engine-error "fail-closed"
    crs mode="shadow" {
        max-bytes 4096
        max-inspect-time "1000ms"
        on-incomplete "block" status=400
        inspect-responses #true
    }
}
route "open" {
    match path-prefix="/open"
    upstream "app"
    on-engine-error "fail-closed"
    crs "off"
}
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

/// Asks the process to stop and waits for it. Records are written by a
/// thread of their own after the answer is sent, and a process that is
/// killed takes the unwritten ones with it. One that is asked to stop
/// writes them first.
fn stopped(mut process: Process) {
    let pid = process.0.id().to_string();
    Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    eventually(|| process.0.try_wait().is_ok_and(|out| out.is_some()));
}

#[track_caller]
fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < LIMIT, "local service did not start");
        thread::sleep(Duration::from_millis(30));
    }
}

/// Records the `X-Case` value and the lower case header of every request that
/// reaches the upstream.
fn upstream(
    seen: Arc<Mutex<Vec<String>>>,
    headers: Arc<Mutex<String>>,
    paths: Arc<Mutex<Vec<String>>>,
) -> SocketAddr {
    let listener = ports::bind();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let mut socket = conn.unwrap();
            socket.set_read_timeout(Some(LIMIT)).unwrap();
            let mut reader = BufReader::new(&socket);
            let (mut head, mut length) = (String::new(), 0usize);
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            paths.lock().unwrap().push(first.trim().to_owned());
            let mut fields = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                fields.push_str(&line.to_lowercase());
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
            *headers.lock().unwrap() = fields;
            if !head.is_empty() {
                seen.lock().unwrap().push(head);
            }
            // The path chooses the response, like a reflecting test backend.
            let reply = if first.contains("bigjson") {
                format!(r#"{{"a":1,"secret":2,"pad":"{}"}}"#, "x".repeat(5000))
            } else if first.contains("jsonleak") {
                format!(r#"{{"msg":"stack trace {LEAK}"}}"#)
            } else if first.contains("json") {
                r#"{"a":1,"secret":2}"#.to_string()
            } else if first.contains("leak") {
                format!("stack trace {LEAK} at line 1")
            } else if first.contains("large") {
                "x".repeat(6000)
            } else {
                "ok".to_string()
            };
            let _ = write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    addr
}

fn send(addr: SocketAddr, case: &str, target: &str, media: &str, body: &str) -> u16 {
    exchange(addr, case, target, media, body)
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("no response for {case}"))
        .parse()
        .unwrap()
}

/// Sends one request and returns everything the client received.
fn exchange(addr: SocketAddr, case: &str, target: &str, media: &str, body: &str) -> String {
    let mut socket = TcpStream::connect_timeout(&addr, LIMIT).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    write!(
        socket,
        "POST {target} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-Case: {case}\r\n\
         Content-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = Vec::new();
    // A withheld response ends without a clean close of the body.
    let _ = socket.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn imported_rules_block_before_the_upstream_is_contacted() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let rules = [
        rule(941100, "ARGS|ARGS_NAMES|XML:/*", "@detectXSS"),
        rule(942100, "ARGS|ARGS_NAMES", "@detectSQLi"),
        rule(933110, "FILES", r"@rx \.php$"),
        format!(
            "SecRule RESPONSE_BODY \"@contains {LEAK}\" \"id:950900,phase:4,block,t:none,\
             tag:'paranoia-level/1',severity:'ERROR',\
             setvar:'tx.outbound_anomaly_score_pl1=+%{{tx.error_anomaly_score}}'\"\n"
        ),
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
    let headers = Arc::new(Mutex::new(String::new()));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let app = upstream(seen.clone(), headers.clone(), paths.clone());
    let sockets = [(); 2].map(|_| ports::bind());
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

    // A held response reaches the client only after the response rules saw it.
    let reply = |case: &str, target: &str| exchange(waf, case, target, form, "");
    let fine = reply("held-fine", "/held/fine");
    assert!(
        fine.starts_with("HTTP/1.1 200") && fine.contains("ok"),
        "{fine}"
    );
    // The response inspection path clones the request itself; the rewrite
    // applies to that copy too.
    assert!(
        headers.lock().unwrap().contains("x-rewritten: yes"),
        "{}",
        headers.lock().unwrap()
    );
    assert!(
        paths
            .lock()
            .unwrap()
            .iter()
            .any(|line| line == "POST /inner/fine HTTP/1.1"),
        "{:?}",
        paths.lock().unwrap()
    );
    // A refused response is replaced whole: its own status and no content.
    for (case, target) in [("held-leak", "/held/leak"), ("held-large", "/held/large")] {
        let refused = reply(case, target);
        assert!(refused.starts_with("HTTP/1.1 502"), "{case}: {refused}");
        assert!(
            !refused.contains(LEAK) && !refused.contains("xxxx"),
            "{case}"
        );
    }
    assert!(
        fine.to_ascii_lowercase().contains("content-length: 2"),
        "{fine}"
    );
    // A shadow route and a route without response inspection deliver the body.
    assert!(reply("watched-leak", "/watched/leak").contains(LEAK));
    assert!(reply("watched-large", "/watched/large").contains(&"x".repeat(1000)));
    assert!(reply("open-leak", "/open/leak").contains(LEAK));

    // The audit log carries the score and the rules, and no request content.
    // On both ways to the upstream a client cannot remove the client address,
    // and fields that concern one connection stay there.
    for path in ["/item", "/held"] {
        let ask = |fields: &str| {
            headers.lock().unwrap().clear();
            let mut socket = TcpStream::connect(waf).unwrap();
            socket.set_read_timeout(Some(LIMIT)).unwrap();
            write!(
                socket,
                "GET {path} HTTP/1.1\r\nHost: example.com\r\n{fields}\r\n\r\n"
            )
            .unwrap();
            let mut reply = String::new();
            let _ = socket.read_to_string(&mut reply);
            let forwarded = headers.lock().unwrap().clone();
            (reply.lines().next().unwrap().to_owned(), forwarded)
        };
        for named in ["X-Arkgate-Client-IP", "X-Private\r\nX-Private: 1"] {
            let (line, forwarded) = ask(&format!("Connection: close, {named}"));
            assert!(line.contains(" 400 "), "{path} {named}: {line}");
            assert_eq!(forwarded, "", "{path} {named}");
        }
        let (line, forwarded) = ask(
            "Connection: close, Upgrade, HTTP2-Settings, TE\r\nUpgrade: h2c\r\n\
             HTTP2-Settings: AA\r\nTE: trailers\r\nKeep-Alive: 5\r\nProxy-Authorization: x",
        );
        assert!(line.contains(" 200 "), "{path}: {line}");
        let mut names: Vec<_> = forwarded
            .lines()
            .filter_map(|line| line.split_once(':'))
            .map(|(name, _)| name)
            .collect();
        names.sort();
        let expected: &[&str] = if path == "/held" {
            &[
                "host",
                "x-arkgate-client-ip",
                "x-arkgate-trace",
                "x-rewritten",
            ]
        } else {
            &["host", "x-arkgate-client-ip", "x-arkgate-trace"]
        };
        assert_eq!(names, expected, "{path}");
    }
    stopped(process);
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
    // The whole output, for the day that a record is missing.
    let all = || {
        let errors = fs::read_to_string(root.join("err")).unwrap_or_default();
        format!("{} records\n{log}\nstderr:\n{errors}", events.len())
    };
    assert_eq!(with("CRS_ANOMALY_SCORE", "reasons"), 5, "{}", all());
    assert_eq!(with("CRS_INCOMPLETE", "reasons"), 3);
    assert_eq!(with("CRS_ANOMALY_SCORE", "shadow_reasons"), 1);
    assert_eq!(with("crs-942100", "matched"), 2);
    assert_eq!(with("CRS_RESPONSE_SCORE", "reasons"), 1);
    assert_eq!(with("CRS_RESPONSE_INCOMPLETE", "reasons"), 1);
    assert_eq!(with("CRS_RESPONSE_SCORE", "shadow_reasons"), 1);
    assert_eq!(with("CRS_RESPONSE_INCOMPLETE", "shadow_reasons"), 1);
    assert_eq!(with("crs-950900", "matched"), 2);
    let refused: Vec<_> = events
        .iter()
        .filter(|e| {
            e["reasons"]
                .as_array()
                .is_some_and(|r| r.iter().any(|v| v == "CRS_RESPONSE_SCORE"))
        })
        .collect();
    assert_eq!(
        (
            refused[0]["status"].as_u64(),
            refused[0]["decision"].as_str()
        ),
        (Some(502), Some("block"))
    );
    assert!(events.iter().any(|e| e["score"] == 5));
    assert!(!log.contains("script") && !log.contains("shell.php") && !log.contains(LEAK));
}

#[test]
fn response_rules_and_transformation_share_one_held_answer() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path();
    let rules = format!(
        "SecRule RESPONSE_BODY \"@contains {LEAK}\" \"id:950900,phase:4,block,t:none,\
         tag:'paranoia-level/1',severity:'ERROR',\
         setvar:'tx.outbound_anomaly_score_pl1=+%{{tx.error_anomaly_score}}'\"\n"
    );
    fs::write(root.join("rules.conf"), rules).unwrap();
    let report = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .args(["import-crs", "rules.conf"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(report.status.success());
    fs::write(root.join("crs.json"), report.stdout).unwrap();
    let crs = |extra: &str, mode: &str| {
        format!(
            "    crs{mode} {{\n        max-bytes 4096\n        max-inspect-time \"1000ms\"\n        on-incomplete {extra}\n        inspect-responses #true\n    }}\n    transform-response {{\n        max-bytes 8192\n        json {{ remove \"/secret\" }}\n    }}\n"
        )
    };
    let route = |name: &str, prefix: &str, crs: String| {
        format!(
            "route \"{name}\" {{\n    match path-prefix=\"{prefix}\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n{crs}}}\n"
        )
    };
    let policy = format!(
        "schema-version 1\ncrs \"crs.json\"\n{}{}{}{}{}",
        route("clean", "/clean", crs("\"block\" status=400", "")),
        route("block", "/block", crs("\"block\" status=400", "")),
        route("bigblock", "/bigblock", crs("\"block\" status=400", "")),
        route("bigpass", "/bigpass", crs("\"pass\"", "")),
        route(
            "shadow",
            "/shadow",
            crs("\"block\" status=400", " mode=\"shadow\"")
        ),
    );
    fs::write(root.join("policy.kdl"), policy).unwrap();

    let seen = Arc::new(Mutex::new(Vec::new()));
    let headers = Arc::new(Mutex::new(String::new()));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let app = upstream(seen.clone(), headers.clone(), paths.clone());
    let sockets = [(); 2].map(|_| ports::bind());
    let [listener, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    fs::write(
        root.join("arkgate.kdl"),
        format!(
            "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n\
             listener bind=\"{listener}\" mode=\"waf+gateway\"\n\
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
            "{}{}",
            fs::read_to_string(root.join("out")).unwrap(),
            fs::read_to_string(root.join("err")).unwrap()
        );
        TcpStream::connect(listener).is_ok()
    });

    let get = |path: &str| {
        let mut socket = TcpStream::connect(listener).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            socket,
            "GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        let _ = socket.read_to_end(&mut response);
        String::from_utf8_lossy(&response).into_owned()
    };
    // The request head goes first, the body 150 ms later.
    let late = |path: &str| {
        let mut socket = TcpStream::connect(listener).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            socket,
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\r\n"
        )
        .unwrap();
        socket.flush().unwrap();
        thread::sleep(Duration::from_millis(150));
        socket.write_all(b"{}").unwrap();
        let mut response = Vec::new();
        let _ = socket.read_to_end(&mut response);
        String::from_utf8_lossy(&response).into_owned()
    };

    for response in [get("/clean/json"), late("/clean/json")] {
        assert!(response.contains(r#"{"a":1}"#), "{response}");
        assert!(!response.contains("secret"), "{response}");
    }
    for response in [get("/block/jsonleak"), late("/block/jsonleak")] {
        assert!(!response.contains(LEAK), "{response}");
        assert!(!response.contains("\"msg\""), "{response}");
    }
    let blocked = get("/block/jsonleak");
    assert!(blocked.starts_with("HTTP/1.1 502"), "{blocked}");
    assert!(
        !blocked.contains(r#"{"error":"response transformation refused"}"#),
        "{blocked}"
    );
    for response in [get("/bigblock/bigjson"), late("/bigblock/bigjson")] {
        assert!(!response.contains("\"pad\""), "{response}");
    }
    for response in [get("/bigpass/bigjson"), late("/bigpass/bigjson")] {
        assert!(response.contains("\"pad\""), "{response}");
        assert!(!response.contains("secret"), "{response}");
    }
    let shadow = get("/shadow/jsonleak");
    assert!(shadow.contains("\"msg\""), "{shadow}");
    assert!(!shadow.contains("secret"), "{shadow}");

    // The audit line of a request can be written after its answer.
    eventually(|| {
        fs::read_to_string(root.join("out"))
            .unwrap_or_default()
            .matches("\"transform\":\"applied\"")
            .count()
            >= 5
    });
    let log = fs::read_to_string(root.join("out")).unwrap();
    let events: Vec<serde_json::Value> = log
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    assert_eq!(
        events
            .iter()
            .filter(|e| e["transform"] == "applied")
            .count(),
        5,
        "{log}"
    );
    assert!(
        events.iter().any(|e| e["shadow_reasons"]
            .as_array()
            .is_some_and(|r| r.iter().any(|v| v == "CRS_RESPONSE_SCORE"))),
        "{log}"
    );
    drop(process);
}
