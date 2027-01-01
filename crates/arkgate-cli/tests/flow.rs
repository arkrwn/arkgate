//! Sequence flows in a running proxy: a request on a step is
//! forwarded only inside a journey that went through the steps before it.
//! Every socket is a loopback one, and every address, subject, key and
//! answer is synthetic.

mod ports;

use openssl::{
    base64::encode_block,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command},
    sync::{
        Arc, Barrier, Condvar, Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LIMIT: Duration = Duration::from_secs(20);

/// A text that the response rules of these tests refuse to hand on.
const LEAK: &str = "SYNTHETIC-LEAK-MARKER";

#[track_caller]
fn eventually(mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < LIMIT,
            "local service did not reach expected state"
        );
        thread::sleep(Duration::from_millis(20));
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
    let chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    });
    if chunked {
        let mut body = Vec::new();
        loop {
            let mut size = String::new();
            reader.read_line(&mut size).ok()?;
            let size = usize::from_str_radix(size.trim().split(';').next()?, 16).ok()?;
            let mut chunk = vec![0; size + 2];
            reader.read_exact(&mut chunk).ok()?;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
        return Some((head, String::from_utf8_lossy(&body).into_owned()));
    }
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name.eq_ignore_ascii_case("content-length")).then(|| value.trim().parse::<usize>().ok())?
    });
    let mut body = vec![0; length.unwrap_or(0)];
    reader.read_exact(&mut body).ok()?;
    Some((head, String::from_utf8_lossy(&body).into_owned()))
}

/// The value of a header of a request head.
fn header<'a>(head: &'a str, wanted: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case(wanted).then_some(value.trim())
    })
}

/// The application behind the proxy. It counts the requests of each path
/// and answers what the header `X-Answer` of a request asks for: a status,
/// `cookie` for an answer with cookies and a cache lifetime of its own,
/// `early` for a 103 before the 200, `text` for a body that is no JSON,
/// `leak` for a body that the response rules refuse, `ticket` for an answer
/// that sets what only the proxy may set, `drop` for no answer and a closed
/// connection, `stale` for the same on a connection that already served a
/// request and a 200 on a new one, or `hold-<status>` for an answer that
/// waits until the test lets it go. A path that starts with `/shaped` gets a JSON body.
struct App {
    addr: SocketAddr,
    seen: Arc<Mutex<HashMap<String, u64>>>,
    /// The head of the last request of each path, as the application got
    /// it.
    heads: Arc<Mutex<HashMap<String, String>>>,
    /// The body of the last request of each path, as the application got
    /// it, with chunks put together.
    bodies: Arc<Mutex<HashMap<String, String>>>,
    /// The requests that wait, and how often the test let them go.
    gate: Arc<(Mutex<(u64, u64)>, Condvar)>,
}

impl App {
    fn start() -> Self {
        let listener = ports::bind();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(HashMap::new()));
        let counts = seen.clone();
        let heads = Arc::new(Mutex::new(HashMap::new()));
        let got = heads.clone();
        let bodies = Arc::new(Mutex::new(HashMap::new()));
        let kept = bodies.clone();
        let gate = Arc::new((Mutex::new((0, 0)), Condvar::new()));
        let held = gate.clone();
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let counts = counts.clone();
                let got = got.clone();
                let kept = kept.clone();
                let held = held.clone();
                thread::spawn(move || {
                    socket.set_read_timeout(Some(LIMIT * 4)).unwrap();
                    let mut writer = socket.try_clone().unwrap();
                    let mut reader = BufReader::new(socket);
                    let mut served = 0;
                    while let Some((head, sent)) = message(&mut reader) {
                        let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                        kept.lock().unwrap().insert(path.clone(), sent);
                        *counts.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                        got.lock().unwrap().insert(path.clone(), head.clone());
                        let (mut status, mut extra, mut early) = (200, "", "");
                        let (mut kind, mut body) = ("text/plain", "ok");
                        if path.starts_with("/shaped") {
                            (kind, body) = ("application/json", r#"{"keep":1,"secret":2}"#);
                        }
                        match header(&head, "x-answer") {
                            Some("text") => (kind, body) = ("text/plain", "ok"),
                            Some("leak") => body = LEAK,
                            // No answer: the connection is closed.
                            Some("drop") => return,
                            // A connection that the proxy kept is closed
                            // on the request that comes on it.
                            Some("stale") if served > 0 => return,
                            Some("stale") => {}
                            Some("ticket") => {
                                extra = "Set-Cookie: app=1; Path=/\r\nSet-Cookie: __Host-arkgate-flow-checkout=FROM-THE-UPSTREAM; Path=/\r\nSet-Cookie: __host-Arkgate-Flow-api=FROM-THE-UPSTREAM\r\nArkgate-Flow: FROM-THE-UPSTREAM\r\n";
                            }
                            Some(hold) if hold.starts_with("hold-") => {
                                status = hold[5..].parse().unwrap_or(200);
                                let (lock, signal) = &*held;
                                let mut state = lock.lock().unwrap();
                                let at = state.1;
                                state.0 += 1;
                                while state.1 == at {
                                    state = signal.wait(state).unwrap();
                                }
                                state.0 -= 1;
                            }
                            Some("cookie") => {
                                extra = "Set-Cookie: app=1; Path=/\r\nSet-Cookie: theme=dark\r\nCache-Control: max-age=60\r\n";
                            }
                            Some("early") => {
                                early =
                                    "HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n";
                            }
                            Some(code) => status = code.parse().unwrap_or(200),
                            None => {}
                        }
                        let answer = if status == 204 {
                            format!("HTTP/1.1 204 Synthetic\r\n{extra}\r\n")
                        } else {
                            let length = body.len();
                            format!(
                                "{early}HTTP/1.1 {status} Synthetic\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n{extra}\r\n{body}"
                            )
                        };
                        if writer.write_all(answer.as_bytes()).is_err() {
                            return;
                        }
                        served += 1;
                    }
                });
            }
        });
        Self {
            addr,
            seen,
            heads,
            bodies,
            gate,
        }
    }

    /// The head of the last request that reached the application on a
    /// path.
    fn head(&self, path: &str) -> String {
        let heads = self.heads.lock().unwrap();
        heads.get(path).cloned().unwrap_or_default()
    }

    /// The body that the last request on a path had when it reached the
    /// application.
    fn body(&self, path: &str) -> String {
        let bodies = self.bodies.lock().unwrap();
        bodies.get(path).cloned().unwrap_or_default()
    }

    /// The requests whose answer the application holds.
    fn waiting(&self) -> u64 {
        self.gate.0.lock().unwrap().0
    }

    /// Lets every held answer go.
    fn release(&self) {
        self.gate.0.lock().unwrap().1 += 1;
        self.gate.1.notify_all();
    }

    /// The requests that reached the application on a path.
    fn count(&self, path: &str) -> u64 {
        self.seen.lock().unwrap().get(path).copied().unwrap_or(0)
    }
}

/// The routes of the policy of these tests. Every route is one path.
/// `pair-broken` and `shaped-down` go to an upstream that nothing listens
/// on, the `shaped` routes transform their answer, so the proxy holds it
/// whole, and a route whose name ends in `-put` takes a PUT, which a proxy
/// may send again.
const ROUTES: [&str; 33] = [
    "cart",
    "address",
    "pickup",
    "pay",
    "done",
    "pair-start",
    "left",
    "right",
    "join",
    "pair-broken",
    "pair-after",
    "api-open",
    "api-close",
    "acct-view",
    "acct-edit",
    "shaped-one",
    "shaped-two",
    "shaped-three",
    "shaped-once",
    "shaped-down",
    "retry-open",
    "retry-put",
    "again-put",
    "plain",
    "stage-start",
    "stage-confirm",
    "stage-pay",
    "trap-start",
    "trap-next",
    "body-start",
    "body-pay",
    "body-shadow-start",
    "body-shadow-pay",
];

/// Six flows: a checkout with a branch, a step that runs once and an end,
/// a flow whose last step needs two steps, one that carries the ticket in
/// a header, one that binds the journey to a verified subject, one on
/// routes whose answers the proxy holds, and one whose steps take a method
/// that a proxy may send again.
const FLOWS: &str = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    reject status=409
    step "cart" route="cart"
    step "address" route="address" { after "cart" }
    step "pickup" route="pickup" { after "cart" }
    step "pay" route="pay" {
        after "address"
        after "pickup"
        once
    }
    step "done" route="done" { after "pay"; end; success 201 }
}
flow "pair" {
    mode "enforce"
    expires "15m"
    step "start" route="pair-start"
    step "left" route="left" { after "start" }
    step "right" route="right" { after "start" }
    step "join" route="join" { after "left" "right" }
    step "broken" route="pair-broken" { after "start"; once }
    step "after" route="pair-after" { after "broken" }
}
flow "api" {
    mode "enforce"
    carrier "header"
    expires "10s"
    reject status=422
    step "open" route="api-open"
    step "close" route="api-close" { after "open"; end }
}
flow "account" {
    mode "enforce"
    bind "subject"
    expires "15m"
    step "view" route="acct-view"
    step "edit" route="acct-edit" { after "view" }
}
flow "shaped" {
    mode "enforce"
    expires "15m"
    step "one" route="shaped-one"
    step "two" route="shaped-two" { after "one" }
    step "three" route="shaped-three" { after "two" }
    step "once" route="shaped-once" { after "one"; once }
    step "down" route="shaped-down" { after "one"; once }
}
flow "retry" {
    mode "enforce"
    expires "15m"
    step "open" route="retry-open"
    step "put" route="retry-put" { after "open"; once }
    step "again" route="again-put" { after "open" }
}
flow "bodied" {
    mode "enforce"
    expires "15m"
    strikes 3
    step "start" route="body-start" { value "order" json="/order" }
    step "pay" route="body-pay" { after "start"; once; value "order" json="/order" }
}
flow "bodyshadow" {
    mode "shadow"
    expires "15m"
    step "start" route="body-shadow-start" { value "order" json="/order" }
    step "pay" route="body-shadow-pay" { after "start"; value "order" json="/order" }
}
flow "stage" {
    mode "enforce"
    expires "15m"
    pin "header" "x-pin"
    strikes 3
    step "start" route="stage-start" { value "order" header="x-order" }
    step "confirm" route="stage-confirm" {
        after "start"
        gap min="2s" max="3s"
        value "order" header="x-order"
    }
    step "pay" route="stage-pay" { after "confirm"; once }
}
"#;

/// A flow whose refusals go to a honeypot upstream of the process file.
const TRAP: &str = r#"flow "trap" {
    mode "enforce"
    expires "15m"
    decoy "decoy"
    step "start" route="trap-start"
    step "next" route="trap-next" { after "start" }
}
"#;

/// A flow on routes whose answers the response rules read before the
/// client gets them.
const SEEN: &str = r#"flow "seen" {
    mode "enforce"
    expires "15m"
    step "one" route="seen-one"
    step "two" route="seen-two" { after "one" }
    step "three" route="seen-three" { after "two" }
    step "once" route="seen-once" { after "one"; once }
}
"#;

/// The policy with these flows.
fn policy(flows: &str) -> String {
    let mut text = String::from(
        r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
rule "attack" {
    when {
        header "X-Attack" regex="^yes$"
    }
    action "block" status=403 reason="ATTACK"
}
"#,
    );
    for route in ROUTES {
        let upstream = if route == "pair-broken" || route == "shaped-down" {
            "down"
        } else {
            "app"
        };
        let transform = if route.starts_with("shaped") {
            "    transform-response {\n        json { remove \"/secret\" }\n    }\n"
        } else {
            ""
        };
        let method = if route.ends_with("-put") {
            "PUT"
        } else {
            "POST"
        };
        // A route whose steps read an order from a JSON body.
        let body = if route.starts_with("body-") {
            "    body content-type=\"application/json\" {\n        max-bytes 262144\n        max-inspect-time \"4000ms\"\n        on-oversize \"block\" status=413\n        on-unparseable \"block\" status=400\n    }\n"
        } else {
            ""
        };
        text.push_str(&format!(
            "route \"{route}\" {{\n    match method=\"{method}\" path=\"/{route}\"\n    upstream \"{upstream}\"\n    on-engine-error \"fail-closed\"\n{body}{transform}}}\n"
        ));
    }
    // A route that asks two backends, and forwards three headers of the
    // client to the first. It is a step of no flow.
    text.push_str(
        "route \"fan\" {\n    match method=\"GET\" path=\"/fan\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n    aggregate-response {\n        timeout \"9s\"\n        backend \"app\" path=\"/shaped-fan\" key=\"a\" {\n            forward-header \"Cookie\"\n            forward-header \"Arkgate-Flow\"\n            forward-header \"X-Other\"\n        }\n        backend \"app\" path=\"/shaped-fan-b\" key=\"b\"\n    }\n}\n",
    );
    text.push_str(flows);
    text
}

/// The files of a proxy whose policy has, beside the flows of these tests,
/// response rules and the flow `seen` on routes that inspect their answers.
fn inspected() -> tempfile::TempDir {
    let mut text = policy(FLOWS);
    text.push_str(
        "crs \"crs.json\" {\n    max-bytes 4096\n    max-inspect-time \"1000ms\"\n    on-incomplete \"block\" status=400\n}\n",
    );
    for route in ["seen-one", "seen-two", "seen-three", "seen-once"] {
        text.push_str(&format!(
            "route \"{route}\" {{\n    match method=\"POST\" path=\"/{route}\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n    crs {{\n        max-bytes 4096\n        max-inspect-time \"1000ms\"\n        on-incomplete \"block\" status=400\n        inspect-responses #true\n    }}\n}}\n"
        ));
    }
    text.push_str(SEEN);
    let dir = files(&text);
    let rule = format!(
        "SecRule RESPONSE_BODY \"@contains {LEAK}\" \"id:950900,phase:4,block,t:none,\
         tag:'paranoia-level/1',severity:'ERROR',\
         setvar:'tx.outbound_anomaly_score_pl1=+%{{tx.error_anomaly_score}}'\"\n"
    );
    fs::write(dir.path().join("rules.conf"), rule).unwrap();
    let report = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .args(["import-crs", "rules.conf"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(report.status.success());
    fs::write(dir.path().join("crs.json"), report.stdout).unwrap();
    dir
}

/// The lines of the process file that verify the tokens of the two routes
/// of the flow that binds the subject.
const JWT: &str = r#"jwt route="acct-view" issuer="https://id.example" audience="api" jwks="keys.json" algorithm="RS256" max_age=600
jwt route="acct-edit" issuer="https://id.example" audience="api" jwks="keys.json" algorithm="RS256" max_age=600
"#;

fn url(bytes: &[u8]) -> String {
    encode_block(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// The key of the synthetic issuer, made once for the test process.
fn issuer() -> &'static PKey<Private> {
    static KEY: OnceLock<PKey<Private>> = OnceLock::new();
    KEY.get_or_init(|| PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
}

fn jwks() -> String {
    let rsa = issuer().rsa().unwrap();
    let key =
        json!({"kty":"RSA","kid":"one","n":url(&rsa.n().to_vec()),"e":url(&rsa.e().to_vec())});
    json!({ "keys": [key] }).to_string()
}

/// A valid token of the issuer, for this subject or for nobody.
fn token(subject: Option<&str>) -> String {
    token_of("https://id.example", subject)
}

/// A valid token that names this issuer. Every issuer of these tests
/// signs with the one key.
fn token_of(issuer_name: &str, subject: Option<&str>) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut claims = json!({"iss":issuer_name,"aud":"api","exp":now.as_secs()+600});
    if let Some(subject) = subject {
        claims["sub"] = json!(subject);
    }
    let data = format!(
        "{}.{}",
        url(json!({"alg":"RS256","kid":"one"}).to_string().as_bytes()),
        url(claims.to_string().as_bytes())
    );
    let mut signer = Signer::new(MessageDigest::sha256(), issuer()).unwrap();
    signer.update(data.as_bytes()).unwrap();
    format!("{data}.{}", url(&signer.sign_to_vec().unwrap()))
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

/// A client address that no other request of the test process has, so
/// that the audit record of a request is found by it.
fn client() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("198.18.{}.{}", next >> 8 & 255, next & 255)
}

/// An answer of the proxy and the audit record of its request.
struct Reply {
    status: u16,
    /// The names in lower case, in the order of the answer.
    headers: Vec<(String, String)>,
    body: String,
    record: Value,
}

impl Reply {
    fn all(&self, wanted: &str) -> Vec<&str> {
        let found = self.headers.iter().filter(|(name, _)| name == wanted);
        found.map(|(_, value)| value.as_str()).collect()
    }

    /// The ticket that the answer sets in the cookie of a flow.
    fn ticket(&self, flow: &str) -> Option<String> {
        let name = format!("__Host-arkgate-flow-{flow}=");
        let cookies = self.all("set-cookie");
        let mut found = cookies.iter().filter_map(|value| value.strip_prefix(&name));
        let value = found.next()?;
        assert!(found.next().is_none(), "the cookie of a flow is set once");
        Some(value.split(';').next().unwrap().to_owned())
    }

    /// The answer carries nothing of a flow.
    #[track_caller]
    fn bare(&self) {
        let cookies = self.all("set-cookie");
        assert!(
            cookies.iter().all(|value| !value.contains("arkgate-flow")),
            "{cookies:?}"
        );
        assert!(self.all("arkgate-flow").is_empty());
        assert!(!self.all("cache-control").contains(&"no-store"));
    }

    /// The request went on and its step completed: the verdict, and the
    /// name of the journey in the record.
    #[track_caller]
    fn completed(&self, verdict: &str) -> String {
        let flow = &self.record["flow"];
        assert_eq!(self.status / 100, 2, "{}", self.record);
        assert_eq!(flow["verdict"], verdict, "{flow}");
        assert_eq!(flow["completed"], true, "{flow}");
        assert!(flow.get("cause").is_none(), "{flow}");
        assert_eq!(self.record["decision"], "allow");
        assert_eq!(self.record["reasons"], json!([]));
        assert_eq!(self.all("cache-control"), ["no-store"]);
        let name = flow["journey"].as_str().unwrap();
        assert!(name.len() == 8 && name.bytes().all(|b| b.is_ascii_hexdigit()));
        name.to_owned()
    }

    /// The request was refused by the flow: its status, an empty body,
    /// nothing of a flow in the answer, and the cause in the record.
    #[track_caller]
    fn refused(&self, status: u16, cause: &str, reason: &str) {
        let flow = &self.record["flow"];
        assert_eq!(self.status, status, "{}", self.record);
        assert_eq!(self.body, "");
        assert_eq!(self.all("content-length"), ["0"]);
        self.bare();
        assert_eq!(flow["verdict"], "reject", "{flow}");
        assert_eq!(flow["cause"], cause, "{flow}");
        assert_eq!(flow["completed"], false, "{flow}");
        assert_eq!(flow["mode"], "enforce", "{flow}");
        assert_eq!(self.record["decision"], "block");
        assert_eq!(self.record["reasons"], json!([reason]));
        assert_eq!(self.record["shadow_reasons"], json!([]));
        assert_eq!(self.record["status"], status);
    }
}

/// A cookie header with the ticket of a flow.
fn cookie(flow: &str, ticket: &str) -> (&'static str, String) {
    ("Cookie", format!("__Host-arkgate-flow-{flow}={ticket}"))
}

/// The headers of a request on a step of `checkout` or `pair`.
fn with(flow: &str, ticket: &str) -> Vec<(&'static str, String)> {
    vec![cookie(flow, ticket)]
}

struct Proxy {
    dir: tempfile::TempDir,
    process: Option<Process>,
    app: App,
    lines: String,
    waf: SocketAddr,
    combined: SocketAddr,
    gateway: SocketAddr,
    metrics: SocketAddr,
}

/// A port that nothing listens on.
fn closed() -> SocketAddr {
    ports::bind().local_addr().unwrap()
}

/// Writes the process file with new ports and starts the proxy in `root`.
fn launch(root: &Path, app: SocketAddr, lines: &str) -> (Process, [SocketAddr; 4]) {
    let sockets = [ports::bind(), ports::bind(), ports::bind(), ports::bind()];
    let addrs = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let [waf, combined, gateway, metrics] = addrs;
    let down = closed();
    let file = format!(
        "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"{metrics}\"\n{lines}listener bind=\"{waf}\" mode=\"waf\" fixed=\"app\"\nlistener bind=\"{combined}\" mode=\"waf+gateway\"\nlistener bind=\"{gateway}\" mode=\"gateway\"\nupstream name=\"app\" address=\"{app}\"\nupstream name=\"down\" address=\"{down}\"\n"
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
    (Process(child), addrs)
}

/// The files of a proxy with this policy.
fn files(policy: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("policy.kdl"), policy).unwrap();
    fs::write(dir.path().join("keys.json"), jwks()).unwrap();
    dir
}

/// What a proxy that does not start says, with these files.
fn start_refused(dir: &tempfile::TempDir, lines: &str) -> String {
    let (mut process, _) = launch(dir.path(), closed(), lines);
    let mut code = None;
    eventually(|| {
        code = process.0.try_wait().unwrap();
        code.is_some()
    });
    assert!(!code.unwrap().success());
    fs::read_to_string(dir.path().join("err")).unwrap()
}

impl Proxy {
    /// A proxy with the flows of these tests.
    fn start(lines: &str) -> Self {
        Self::start_with(FLOWS, lines)
    }

    fn start_with(flows: &str, lines: &str) -> Self {
        Self::start_in(files(&policy(flows)), lines)
    }

    fn start_in(dir: tempfile::TempDir, lines: &str) -> Self {
        Self::start_as(dir, &format!("{JWT}{lines}"))
    }

    /// A proxy with exactly these lines in its process file.
    fn start_as(dir: tempfile::TempDir, lines: &str) -> Self {
        let app = App::start();
        let lines = lines.to_owned();
        let mut proxy = Self {
            dir,
            process: None,
            lines,
            waf: app.addr,
            combined: app.addr,
            gateway: app.addr,
            metrics: app.addr,
            app,
        };
        proxy.run();
        proxy
    }

    /// Starts the process, after stopping the one that runs.
    fn run(&mut self) {
        self.process = None;
        let (mut process, addrs) = launch(self.dir.path(), self.app.addr, &self.lines);
        [self.waf, self.combined, self.gateway, self.metrics] = addrs;
        // A listener that takes a connection does not serve it yet, so the
        // proxy is ready when each listener has answered. The path is the
        // one of no route.
        let ready = "GET /not-a-route HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        eventually(|| {
            assert!(process.0.try_wait().unwrap().is_none(), "{}", self.said());
            addrs
                .iter()
                .all(|addr| ask(*addr, ready).is_ok_and(|answer| answer.starts_with("HTTP/1.1 ")))
        });
        self.process = Some(process);
    }

    /// Replaces the policy of the running proxy.
    fn reload(&self, flows: &str) {
        let root = self.dir.path();
        fs::write(root.join("new"), policy(flows)).unwrap();
        fs::rename(root.join("new"), root.join("policy.kdl")).unwrap();
    }

    /// One request and its answer, without its record.
    fn send(&self, to: SocketAddr, client: &str, path: &str, headers: &[(&str, String)]) -> Reply {
        // A header `X-Body` is the body of the request, not a header.
        let body = headers
            .iter()
            .find_map(|(name, value)| (*name == "X-Body").then(|| value.clone()))
            .unwrap_or_default();
        let mut raw = format!(
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nX-Client: {client}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers.iter().filter(|(name, _)| *name != "X-Body") {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("\r\n");
        raw.push_str(&body);
        let text = ask(to, &raw).unwrap();
        let mut rest = text.as_str();
        loop {
            let (head, body) = rest.split_once("\r\n\r\n").unwrap_or((rest, ""));
            let mut lines = head.lines();
            let status = lines.next().unwrap_or("").split(' ').nth(1);
            let status: u16 = status.unwrap_or("0").parse().unwrap();
            // An interim answer is no answer.
            if (100..200).contains(&status) {
                rest = body;
                continue;
            }
            let headers = lines
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    Some((name.to_ascii_lowercase(), value.trim().to_owned()))
                })
                .collect();
            return Reply {
                status,
                headers,
                body: body.to_owned(),
                record: Value::Null,
            };
        }
    }

    /// One request through this listener, its answer and its record.
    fn call_on(&self, to: SocketAddr, path: &str, headers: &[(&str, String)]) -> Reply {
        let client = client();
        let mut reply = self.send(to, &client, path, headers);
        let wanted = format!("\"client\":\"{client}\"");
        // The audit thread writes after the answer, and a line that it is
        // still writing is no record yet.
        eventually(|| {
            let text = self.audit();
            let line = text.lines().rev().find(|line| line.contains(&wanted));
            reply.record = line
                .and_then(|line| serde_json::from_str(line).ok())
                .unwrap_or(Value::Null);
            !reply.record.is_null()
        });
        reply
    }

    /// One request through the gateway listener.
    fn call(&self, path: &str, headers: &[(&str, String)]) -> Reply {
        self.call_on(self.gateway, path, headers)
    }

    /// A step of `flow` that is expected to go on and to complete: the
    /// new ticket.
    #[track_caller]
    fn step(&self, flow: &str, path: &str, ticket: Option<&str>) -> String {
        let headers = ticket.map(|ticket| with(flow, ticket)).unwrap_or_default();
        let reply = self.call(path, &headers);
        let verdict = if ticket.is_some() { "pass" } else { "start" };
        reply.completed(verdict);
        reply.ticket(flow).unwrap()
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

    /// The requests on the steps of a flow by what the flow said.
    fn decisions(&self, flow: &str, mode: &str, verdict: &str) -> u64 {
        self.metric(&format!(
            "arkgate_flow_decisions_total{{flow=\"{flow}\",mode=\"{mode}\",verdict=\"{verdict}\"}}"
        ))
    }

    /// Every error of the flow layer that was counted.
    fn errors(&self) -> Vec<String> {
        let text = self.scrape();
        let lines = text
            .lines()
            .filter(|line| line.starts_with("arkgate_flow_errors_total{"));
        lines
            .filter(|line| !line.ends_with(" 0"))
            .map(str::to_owned)
            .collect()
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.dir.path().join("out")).unwrap()
    }

    /// What the process wrote to its error output.
    fn said(&self) -> String {
        fs::read_to_string(self.dir.path().join("err")).unwrap()
    }

    /// Nothing that the proxy wrote has one of these texts.
    #[track_caller]
    fn wrote_none_of(&self, secrets: &[String]) {
        let written = format!("{}{}{}", self.audit(), self.said(), self.scrape());
        for secret in secrets {
            assert!(!written.contains(secret.as_str()), "{secret}");
        }
    }
}

/// The same ticket with one character changed to another of its alphabet.
fn flipped(ticket: &str, at: usize) -> String {
    let mut bytes = ticket.as_bytes().to_vec();
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).unwrap()
}

#[test]
fn a_journey_in_its_order_passes_on_every_listener() {
    let proxy = Proxy::start("");
    let mut tickets = Vec::new();
    for (round, listener) in [proxy.waf, proxy.combined, proxy.gateway]
        .into_iter()
        .enumerate()
    {
        let paths = ["/cart", "/address", "/pickup", "/pay", "/done"];
        let before = paths.map(|path| proxy.app.count(path));
        let seen = || {
            let now = paths.map(|path| proxy.app.count(path));
            [0, 1, 2, 3, 4].map(|at| now[at] - before[at])
        };
        let on = |path: &str, ticket: Option<&str>, answer: Option<&str>| {
            let mut headers = ticket.map(|t| with("checkout", t)).unwrap_or_default();
            headers.extend(answer.map(|answer| ("X-Answer", answer.to_owned())));
            proxy.call_on(listener, path, &headers)
        };
        // Without a journey nothing but the entry step goes on, in each
        // listener mode, and the application never sees the request.
        for path in ["/address", "/pickup", "/pay", "/done"] {
            let reply = on(path, None, None);
            reply.refused(409, "no-journey", "FLOW_NO_JOURNEY");
            assert!(reply.record["flow"].get("journey").is_none());
        }
        assert_eq!(seen(), [0; 5], "listener {round}");
        let reply = on("/cart", None, None);
        let name = reply.completed("start");
        assert_eq!(reply.record["flow"]["id"], "checkout");
        assert_eq!(reply.record["flow"]["step"], "cart");
        assert_eq!(reply.record["flow"]["mode"], "enforce");
        assert_eq!(reply.record["route"], "cart");
        let started = reply.ticket("checkout").unwrap();
        assert_eq!(started.len(), 112);
        let set = reply.all("set-cookie");
        assert_eq!(
            set,
            [format!(
                "__Host-arkgate-flow-checkout={started}; Path=/; Max-Age=900; Secure; HttpOnly; SameSite=Lax"
            )]
        );
        // A step that is skipped: `pay` needs one arm of the branch.
        let reply = on("/pay", Some(&started), None);
        reply.refused(409, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
        assert_eq!(reply.record["flow"]["journey"], name.as_str());
        assert_eq!(seen(), [1, 0, 0, 0, 0]);
        // The four steps in their order, by the first arm.
        let reply = on("/address", Some(&started), None);
        assert_eq!(reply.completed("pass"), name);
        let addressed = reply.ticket("checkout").unwrap();
        let reply = on("/pay", Some(&addressed), None);
        assert_eq!(reply.completed("pass"), name);
        let paid = reply.ticket("checkout").unwrap();
        let reply = on("/done", Some(&paid), Some("201"));
        assert_eq!((reply.status, reply.completed("pass")), (201, name.clone()));
        assert_eq!(reply.body, "ok");
        let done = reply.ticket("checkout").unwrap();
        assert_eq!(seen(), [1, 1, 0, 1, 1]);
        // The other arm, in a journey of its own.
        let other = on("/cart", None, None);
        assert_ne!(other.completed("start"), name);
        let other = on("/pickup", other.ticket("checkout").as_deref(), None);
        let other = on("/pay", other.ticket("checkout").as_deref(), None);
        other.completed("pass");
        assert_eq!(seen(), [2, 1, 1, 2, 1]);
        tickets.extend([started, addressed, paid, done]);
    }
    assert_eq!(proxy.decisions("checkout", "enforce", "start"), 6);
    assert_eq!(proxy.decisions("checkout", "enforce", "pass"), 15);
    assert_eq!(proxy.decisions("checkout", "enforce", "reject"), 15);
    assert_eq!(proxy.errors(), Vec::<String>::new());
    eventually(|| proxy.metric("arkgate_flow_journeys") == 6);
    assert_eq!(proxy.metric("arkgate_flow_evictions_total"), 0);
    // No ticket is in a record, a log line or a metric.
    proxy.wrote_none_of(&tickets);
}

#[test]
fn a_value_that_the_proxy_did_not_sign_is_refused_before_the_application() {
    let proxy = Proxy::start("");
    let started = proxy.step("checkout", "/cart", None);
    let good = proxy.step("checkout", "/address", Some(&started));
    let other = proxy.step("pair", "/pair-start", None);
    let before = proxy.decisions("checkout", "enforce", "reject");
    let seen = proxy.app.count("/pay");
    let mut asked = 0;
    let mut refused = |headers: &[(&str, String)], cause: &str, reason: &str| {
        let reply = proxy.call("/pay", headers);
        reply.refused(409, cause, reason);
        assert!(reply.record["flow"].get("journey").is_none());
        asked += 1;
        assert_eq!(
            proxy.decisions("checkout", "enforce", "reject"),
            before + asked
        );
        assert_eq!(proxy.app.count("/pay"), seen);
    };
    // No ticket.
    refused(&[], "no-journey", "FLOW_NO_JOURNEY");
    // One character of a good ticket changed, at its start, in its middle
    // and at its end.
    for at in [0, 20, 40, 71, 111] {
        let changed = flipped(&good, at);
        refused(&with("checkout", &changed), "forged", "FLOW_FORGED");
    }
    // No ticket at all.
    for value in [
        "",
        "x",
        &good[..111],
        &good[..72],
        &format!("{good}A"),
        "%00",
    ] {
        refused(&with("checkout", value), "forged", "FLOW_FORGED");
    }
    // The ticket of another flow of the same proxy.
    refused(&with("checkout", &other), "forged", "FLOW_FORGED");
    // The ticket of this flow under the name of another, or in the header
    // of the other carrier.
    refused(&with("pair", &good), "no-journey", "FLOW_NO_JOURNEY");
    refused(
        &[("arkgate-flow", good.clone())],
        "no-journey",
        "FLOW_NO_JOURNEY",
    );
    // The carrier twice, in one line and in two, also with a good ticket.
    let twice = format!("__Host-arkgate-flow-checkout={good}; __Host-arkgate-flow-checkout={good}");
    refused(&[("Cookie", twice)], "no-journey", "FLOW_NO_JOURNEY");
    let lines = [cookie("checkout", &good), cookie("checkout", &good)];
    refused(&lines, "no-journey", "FLOW_NO_JOURNEY");
    let lines = [cookie("checkout", &good), cookie("checkout", "x")];
    refused(&lines, "no-journey", "FLOW_NO_JOURNEY");
    // The good ticket still passes, beside any other cookie.
    let beside =
        format!("a=1; __Host-arkgate-flow-checkout={good}; __Host-arkgate-flow-pair={other}");
    let reply = proxy.call("/pay", &[("Cookie", beside)]);
    reply.completed("pass");
    assert_eq!(proxy.app.count("/pay"), seen + 1);
    assert_eq!(proxy.errors(), Vec::<String>::new());
    proxy.wrote_none_of(&[started, good, other]);
}

#[test]
fn a_step_runs_once_and_an_end_ends_the_journey() {
    let proxy = Proxy::start("");
    let started = proxy.step("checkout", "/cart", None);
    let addressed = proxy.step("checkout", "/address", Some(&started));
    let reply = proxy.call("/pay", &with("checkout", &addressed));
    let name = reply.completed("pass");
    let paid = reply.ticket("checkout").unwrap();
    // `pay` again: with the ticket that shows it, and with the one from
    // before it, which the table of the proxy completes.
    for ticket in [&paid, &addressed, &started] {
        let reply = proxy.call("/pay", &with("checkout", ticket));
        reply.refused(409, "repeated", "FLOW_REPEATED");
        assert_eq!(reply.record["flow"]["journey"], name.as_str());
    }
    assert_eq!(proxy.app.count("/pay"), 1);
    // A step that does not run once may be asked again.
    proxy.step("checkout", "/address", Some(&paid));
    // An old ticket does not take the journey back: `done` follows `pay`.
    let reply = proxy.call(
        "/done",
        &[cookie("checkout", &started), ("X-Answer", "201".into())],
    );
    assert_eq!(reply.completed("pass"), name);
    let done = reply.ticket("checkout").unwrap();
    // After the end, with the last ticket and with every older one.
    for ticket in [&done, &paid, &addressed, &started] {
        for path in ["/address", "/pickup", "/pay", "/done"] {
            let reply = proxy.call(path, &with("checkout", ticket));
            reply.refused(409, "ended", "FLOW_ENDED");
            assert_eq!(reply.record["flow"]["journey"], name.as_str());
        }
    }
    assert_eq!(proxy.app.count("/done"), 1);
    assert_eq!(proxy.app.count("/pay"), 1);
    // The entry step starts a new journey, with another id.
    let reply = proxy.call("/cart", &with("checkout", &done));
    let fresh = reply.completed("start");
    assert_ne!(fresh, name);
    let again = reply.ticket("checkout").unwrap();
    let reply = proxy.call("/address", &with("checkout", &again));
    assert_eq!(reply.completed("pass"), fresh);
    // An entry step inside a live journey goes on in it.
    let reply = proxy.call("/cart", &with("checkout", &again));
    assert_eq!(reply.completed("pass"), fresh);
    // 3 repeated and 16 after the end.
    assert_eq!(proxy.decisions("checkout", "enforce", "reject"), 19);
    assert_eq!(proxy.decisions("checkout", "enforce", "start"), 2);
    assert_eq!(proxy.decisions("checkout", "enforce", "pass"), 6);
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

#[test]
fn an_answer_that_is_no_success_completes_nothing() {
    let proxy = Proxy::start("");
    let started = proxy.step("checkout", "/cart", None);
    let not_completed = |reply: &Reply, status: u16| {
        assert_eq!(reply.status, status);
        reply.bare();
        let flow = &reply.record["flow"];
        assert_eq!(flow["verdict"], "pass", "{flow}");
        assert_eq!(flow["completed"], false, "{flow}");
        assert_eq!(reply.record["decision"], "allow");
    };
    // The application refuses or fails: the request went on, and the
    // journey is where it was.
    for status in ["500", "404", "401", "302", "400"] {
        let headers = [cookie("checkout", &started), ("X-Answer", status.into())];
        let reply = proxy.call("/address", &headers);
        not_completed(&reply, status.parse().unwrap());
        assert_eq!(reply.body, "ok");
        let reply = proxy.call("/pay", &with("checkout", &started));
        reply.refused(409, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    }
    assert_eq!(proxy.app.count("/address"), 5);
    assert_eq!(proxy.app.count("/pay"), 0);
    // A success of another step is none of this one: `done` takes 201.
    let addressed = proxy.step("checkout", "/address", Some(&started));
    let paid = proxy.step("checkout", "/pay", Some(&addressed));
    let reply = proxy.call("/done", &with("checkout", &paid));
    not_completed(&reply, 200);
    // So the journey has not ended.
    proxy.step("checkout", "/address", Some(&paid));
    // An interim answer is no answer: the step completes once, with the
    // answer after it.
    let headers = [cookie("checkout", &paid), ("X-Answer", "early".into())];
    let reply = proxy.call("/pickup", &headers);
    reply.completed("pass");
    assert_eq!(reply.all("set-cookie").len(), 1);
    // The upstream is down: the proxy answers 502 itself.
    let started = proxy.step("pair", "/pair-start", None);
    let reply = proxy.call("/pair-broken", &with("pair", &started));
    not_completed(&reply, 502);
    let reply = proxy.call("/pair-after", &with("pair", &started));
    reply.refused(403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    assert_eq!(proxy.app.count("/pair-after"), 0);
    // A request that passed is counted as passed, whatever its answer.
    assert_eq!(proxy.decisions("pair", "enforce", "start"), 1);
    assert_eq!(proxy.decisions("pair", "enforce", "pass"), 1);
    assert_eq!(proxy.decisions("pair", "enforce", "reject"), 1);
    assert_eq!(proxy.decisions("checkout", "enforce", "reject"), 5);
    assert_eq!(proxy.decisions("checkout", "enforce", "pass"), 10);
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

#[test]
fn shadow_forwards_everything_and_records_what_enforce_would_refuse() {
    let flows = FLOWS.replacen("mode \"enforce\"", "mode \"shadow\"", 1);
    let proxy = Proxy::start_with(&flows, "");
    let would = |reply: &Reply, cause: &str, reason: &str| {
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, "ok");
        // A request that would be refused completes nothing.
        reply.bare();
        let flow = &reply.record["flow"];
        assert_eq!(flow["mode"], "shadow");
        assert_eq!(flow["verdict"], "reject", "{flow}");
        assert_eq!(flow["cause"], cause, "{flow}");
        assert_eq!(flow["completed"], false, "{flow}");
        assert_eq!(reply.record["decision"], "shadow");
        assert_eq!(reply.record["reasons"], json!([]));
        assert_eq!(reply.record["shadow_reasons"], json!([reason]));
        assert_eq!(reply.record["status"], 200);
    };
    let reply = proxy.call("/pay", &[]);
    would(&reply, "no-journey", "FLOW_NO_JOURNEY");
    let reply = proxy.call("/pay", &with("checkout", "forged"));
    would(&reply, "forged", "FLOW_FORGED");
    assert_eq!(proxy.app.count("/pay"), 2);
    // Tickets are issued as in enforce.
    let reply = proxy.call("/cart", &[]);
    let name = reply.completed("start");
    assert_eq!(reply.record["flow"]["mode"], "shadow");
    let started = reply.ticket("checkout").unwrap();
    // The skipped step is forwarded and does not count as complete: the
    // step after it would be refused too, as in enforce.
    let reply = proxy.call("/pay", &with("checkout", &started));
    would(&reply, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    assert_eq!(reply.record["flow"]["journey"], name.as_str());
    let headers = [cookie("checkout", &started), ("X-Answer", "201".into())];
    let reply = proxy.call("/done", &headers);
    assert_eq!(reply.status, 201);
    reply.bare();
    assert_eq!(
        reply.record["shadow_reasons"],
        json!(["FLOW_OUT_OF_SEQUENCE"])
    );
    // The journey in its order records nothing.
    let addressed = proxy.step("checkout", "/address", Some(&started));
    let paid = proxy.step("checkout", "/pay", Some(&addressed));
    let reply = proxy.call("/pay", &with("checkout", &paid));
    would(&reply, "repeated", "FLOW_REPEATED");
    assert_eq!(proxy.app.count("/pay"), 5);
    assert_eq!(proxy.decisions("checkout", "shadow", "reject"), 5);
    assert_eq!(proxy.decisions("checkout", "shadow", "start"), 1);
    assert_eq!(proxy.decisions("checkout", "shadow", "pass"), 2);
    assert_eq!(proxy.decisions("checkout", "enforce", "reject"), 0);
    // The other flows of the policy still enforce.
    proxy
        .call("/join", &[])
        .refused(403, "no-journey", "FLOW_NO_JOURNEY");
}

#[test]
fn a_rule_decides_before_the_flow_and_the_flow_records_nothing() {
    let proxy = Proxy::start("");
    let started = proxy.step("checkout", "/cart", None);
    let count = |verdict: &str| proxy.decisions("checkout", "enforce", verdict);
    let before = (count("start"), count("pass"), count("reject"));
    let attack = ("X-Attack", String::from("yes"));
    // With a good ticket, without one, and on the entry step, on the two
    // listeners that run the rules. A gateway listener runs none.
    let asked = [
        ("/address", Some(&started)),
        ("/pay", None),
        ("/cart", None),
    ];
    let listeners = [proxy.waf, proxy.combined];
    for (listener, (path, ticket)) in listeners.into_iter().flat_map(|l| asked.map(|a| (l, a))) {
        let mut headers = ticket.map(|t| with("checkout", t)).unwrap_or_default();
        headers.push(attack.clone());
        let reply = proxy.call_on(listener, path, &headers);
        assert_eq!(reply.status, 403);
        reply.bare();
        assert_eq!(reply.record["decision"], "block");
        assert_eq!(reply.record["reasons"], json!(["ATTACK"]));
        assert!(reply.record.get("flow").is_none(), "{}", reply.record);
        assert_eq!(proxy.app.count(path), u64::from(path == "/cart"));
    }
    assert_eq!((count("start"), count("pass"), count("reject")), before);
    // The blocked request on the step completed nothing.
    proxy.call("/pay", &with("checkout", &started)).refused(
        409,
        "out-of-sequence",
        "FLOW_OUT_OF_SEQUENCE",
    );
}

#[test]
fn a_bound_journey_belongs_to_the_subject_that_started_it() {
    let proxy = Proxy::start("");
    let bearer = |subject: Option<&str>| ("Authorization", format!("Bearer {}", token(subject)));
    let alice = bearer(Some("synthetic-alice"));
    let bob = bearer(Some("synthetic-bob"));
    let reply = proxy.call("/acct-view", std::slice::from_ref(&alice));
    let name = reply.completed("start");
    let ticket = reply.ticket("account").unwrap();
    // Another verified subject with the ticket of the first.
    let reply = proxy.call("/acct-edit", &[bob.clone(), cookie("account", &ticket)]);
    reply.refused(403, "actor", "FLOW_ACTOR");
    assert_eq!(reply.record["flow"]["journey"], name.as_str());
    // A valid token that names nobody.
    let reply = proxy.call("/acct-edit", &[bearer(None), cookie("account", &ticket)]);
    reply.refused(403, "actor", "FLOW_ACTOR");
    assert_eq!(proxy.app.count("/acct-edit"), 0);
    // No token: the verification refuses before the flow is asked.
    let reply = proxy.call("/acct-edit", &[cookie("account", &ticket)]);
    assert_eq!(reply.status, 401);
    assert!(reply.record.get("flow").is_none(), "{}", reply.record);
    // The subject of the journey goes on, also with a new token.
    let again = bearer(Some("synthetic-alice"));
    let reply = proxy.call("/acct-edit", &[again, cookie("account", &ticket)]);
    assert_eq!(reply.completed("pass"), name);
    assert_eq!(proxy.app.count("/acct-edit"), 1);
    // The second subject has a journey of its own, and the first cannot
    // use that one either.
    let reply = proxy.call("/acct-view", std::slice::from_ref(&bob));
    let other = reply.ticket("account").unwrap();
    assert_ne!(reply.completed("start"), name);
    proxy
        .call("/acct-edit", &[alice.clone(), cookie("account", &other)])
        .refused(403, "actor", "FLOW_ACTOR");
    proxy
        .call("/acct-edit", &[bob, cookie("account", &other)])
        .completed("pass");
    // A token without a subject starts no journey: the entry step is
    // forwarded as it always is, and the miss is counted.
    let reply = proxy.call("/acct-view", &[bearer(None)]);
    assert_eq!(reply.status, 200);
    reply.bare();
    assert_eq!(reply.record["flow"]["verdict"], "start");
    assert_eq!(reply.record["flow"]["completed"], false);
    assert_eq!(
        proxy.errors(),
        ["arkgate_flow_errors_total{cause=\"subject\"} 1"]
    );
    assert_eq!(proxy.decisions("account", "enforce", "start"), 3);
    assert_eq!(proxy.decisions("account", "enforce", "pass"), 2);
    assert_eq!(proxy.decisions("account", "enforce", "reject"), 3);
    // Neither a subject nor a ticket nor a token is written anywhere.
    let secrets = [
        "synthetic-alice",
        "synthetic-bob",
        ticket.as_str(),
        other.as_str(),
        &alice.1[7..],
    ];
    proxy.wrote_none_of(&secrets.map(str::to_owned));
}

#[test]
fn a_bound_flow_on_a_route_without_a_jwt_refuses_the_start() {
    let dir = files(&policy(FLOWS));
    // One of the two routes of the flow has a `jwt`, the other has none.
    let one = JWT.lines().next().unwrap();
    let said = start_refused(&dir, &format!("{one}\n"));
    assert!(
        said.contains("flow account binds the subject and route acct-edit has no jwt"),
        "{said}"
    );
    let dir = files(&policy(FLOWS));
    let said = start_refused(&dir, "");
    assert!(
        said.contains("flow account binds the subject and route acct-view has no jwt"),
        "{said}"
    );
    // A running proxy keeps its policy when a reload brings such a flow.
    let unbound = FLOWS.replace("    bind \"subject\"\n", "");
    let dir = files(&policy(&unbound));
    let app = App::start();
    let mut proxy = Proxy {
        dir,
        process: None,
        lines: String::new(),
        waf: app.addr,
        combined: app.addr,
        gateway: app.addr,
        metrics: app.addr,
        app,
    };
    proxy.run();
    let ticket = proxy.step("account", "/acct-view", None);
    proxy.reload(FLOWS);
    eventually(|| {
        proxy
            .said()
            .contains("flow account binds the subject and route acct-view has no jwt")
    });
    // The flow of the policy that is still active takes its ticket.
    proxy.step("account", "/acct-edit", Some(&ticket));
}

#[test]
fn two_steps_of_one_journey_that_complete_together_both_count() {
    let proxy = Arc::new(Proxy::start(""));
    for round in 0..20 {
        let started = proxy.step("pair", "/pair-start", None);
        // Neither step alone lets the last one through.
        proxy.call("/join", &with("pair", &started)).refused(
            403,
            "out-of-sequence",
            "FLOW_OUT_OF_SEQUENCE",
        );
        let gate = Arc::new(Barrier::new(2));
        let run = |path: &'static str| {
            let (proxy, gate, started) = (proxy.clone(), gate.clone(), started.clone());
            thread::spawn(move || {
                gate.wait();
                let reply = proxy.call(path, &with("pair", &started));
                reply.completed("pass");
                reply.ticket("pair").unwrap()
            })
        };
        let threads = [run("/left"), run("/right")];
        let tickets = threads.map(|thread| thread.join().unwrap());
        // Each answer was made from the ticket of the start. Whichever the
        // client kept, and also with the old one, both steps are complete.
        for ticket in [&tickets[0], &tickets[1], &started] {
            let reply = proxy.call("/join", &with("pair", ticket));
            assert_eq!(reply.status, 200, "round {round}: {}", reply.record);
            reply.completed("pass");
        }
    }
    assert_eq!(proxy.app.count("/join"), 60);
    assert_eq!(proxy.decisions("pair", "enforce", "reject"), 20);
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

#[test]
fn a_reload_keeps_the_journeys_unless_a_step_changed() {
    let proxy = Proxy::start("");
    let started = proxy.step("checkout", "/cart", None);
    let addressed = proxy.step("checkout", "/address", Some(&started));
    let paid = proxy.step("checkout", "/pay", Some(&addressed));
    proxy
        .call("/pay", &with("checkout", &addressed))
        .refused(409, "repeated", "FLOW_REPEATED");
    // Only the mode: the journeys go on, and the table still knows that
    // `pay` ran, which the old ticket does not show.
    let shadow = FLOWS.replacen("mode \"enforce\"", "mode \"shadow\"", 1);
    proxy.reload(&shadow);
    eventually(|| proxy.send(proxy.gateway, "198.19.0.1", "/pay", &[]).status == 200);
    let reply = proxy.call("/pay", &with("checkout", &addressed));
    assert_eq!(reply.status, 200);
    assert_eq!(reply.record["flow"]["mode"], "shadow");
    assert_eq!(reply.record["flow"]["cause"], "repeated");
    assert_eq!(reply.record["shadow_reasons"], json!(["FLOW_REPEATED"]));
    let pickup = proxy.step("checkout", "/pickup", Some(&paid));
    // Back to enforce with the same steps: still the same journeys.
    proxy.reload(FLOWS);
    eventually(|| proxy.send(proxy.gateway, "198.19.0.2", "/pay", &[]).status == 409);
    proxy
        .call("/pay", &with("checkout", &addressed))
        .refused(409, "repeated", "FLOW_REPEATED");
    proxy.step("checkout", "/address", Some(&pickup));
    // A step changes: `pay` may run again. Every ticket of the flow is of
    // another shape now, and its client starts again.
    let changed = FLOWS.replacen("        once\n", "", 1);
    assert_ne!(changed, FLOWS);
    let other = proxy.step("pair", "/pair-start", None);
    proxy.reload(&changed);
    eventually(|| {
        let reply = proxy.send(
            proxy.gateway,
            "198.19.0.3",
            "/pay",
            &with("checkout", &paid),
        );
        assert_eq!(reply.status, 409);
        proxy.audit().contains("FLOW_SHAPE")
    });
    for ticket in [&started, &addressed, &paid, &pickup] {
        for path in ["/address", "/pay", "/done"] {
            let reply = proxy.call(path, &with("checkout", ticket));
            reply.refused(409, "shape", "FLOW_SHAPE");
            assert!(reply.record["flow"].get("journey").is_none());
        }
    }
    // A flow that did not change keeps its journeys through all of it.
    proxy.step("pair", "/left", Some(&other));
    // And a new journey of the changed flow runs under the new steps.
    let started = proxy.step("checkout", "/cart", None);
    let addressed = proxy.step("checkout", "/address", Some(&started));
    let paid = proxy.step("checkout", "/pay", Some(&addressed));
    proxy.step("checkout", "/pay", Some(&paid));
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

#[test]
fn a_restart_keeps_the_journeys_with_a_flow_key_and_not_without() {
    // With a key file: the same key after the restart.
    let dir = files(&policy(FLOWS));
    let key = dir.path().join("flow.key");
    fs::write(&key, "synthetic key of the flow tests, 48 bytes long..").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let mut proxy = Proxy::start_in(dir, "flow-key \"flow.key\"\n");
    let started = proxy.step("checkout", "/cart", None);
    let reply = proxy.call("/address", &with("checkout", &started));
    let name = reply.completed("pass");
    let addressed = reply.ticket("checkout").unwrap();
    let paid = proxy.step("checkout", "/pay", Some(&addressed));
    proxy.run();
    let reply = proxy.call("/address", &with("checkout", &started));
    // The same journey under the same name, on the same key.
    assert_eq!(reply.completed("pass"), name);
    proxy
        .call("/pay", &with("checkout", &paid))
        .refused(409, "repeated", "FLOW_REPEATED");
    // The table did not outlive the process: what only it knew is gone.
    // This is the gap that the guide names for a restart.
    proxy.step("checkout", "/pay", Some(&addressed));
    // The key is in nothing that the proxy wrote.
    proxy.wrote_none_of(&["synthetic key of the flow tests".to_owned()]);

    // Without the setting a proxy draws a key at each start.
    let mut proxy = Proxy::start("");
    let started = proxy.step("checkout", "/cart", None);
    proxy.step("checkout", "/address", Some(&started));
    proxy.run();
    let reply = proxy.call("/address", &with("checkout", &started));
    reply.refused(409, "forged", "FLOW_FORGED");
    assert_eq!(proxy.decisions("checkout", "enforce", "reject"), 1);
    assert_eq!(proxy.decisions("checkout", "enforce", "pass"), 0);
    // The client starts again.
    let started = proxy.step("checkout", "/cart", None);
    proxy.step("checkout", "/address", Some(&started));

    // A key file that others can read refuses the start. As for every
    // problem of the process file, the reason stays out of the log.
    let dir = files(&policy(FLOWS));
    let key = dir.path().join("flow.key");
    fs::write(&key, "synthetic key of the flow tests, 48 bytes long..").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let said = start_refused(&dir, &format!("{JWT}flow-key \"flow.key\"\n"));
    assert!(said.contains("cannot load process configuration"), "{said}");
    assert!(!said.contains("synthetic key"));
}

#[test]
fn the_header_carries_the_ticket_of_a_flow_that_asks_for_it() {
    let proxy = Proxy::start("");
    let reply = proxy.call("/api-open", &[]);
    let name = reply.completed("start");
    let sent = reply.all("arkgate-flow");
    assert_eq!(sent.len(), 1);
    let ticket = sent[0].to_owned();
    assert_eq!(ticket.len(), 112);
    assert!(reply.all("set-cookie").is_empty());
    // The same ticket in a cookie is not the carrier of this flow.
    proxy
        .call("/api-close", &with("api", &ticket))
        .refused(422, "no-journey", "FLOW_NO_JOURNEY");
    proxy
        .call("/api-close", &[])
        .refused(422, "no-journey", "FLOW_NO_JOURNEY");
    // The header twice.
    let twice = [
        ("arkgate-flow", ticket.clone()),
        ("arkgate-flow", ticket.clone()),
    ];
    proxy
        .call("/api-close", &twice)
        .refused(422, "no-journey", "FLOW_NO_JOURNEY");
    let changed = [("arkgate-flow", flipped(&ticket, 30))];
    proxy
        .call("/api-close", &changed)
        .refused(422, "forged", "FLOW_FORGED");
    assert_eq!(proxy.app.count("/api-close"), 0);
    let reply = proxy.call("/api-close", &[("Arkgate-Flow", ticket.clone())]);
    assert_eq!(reply.completed("pass"), name);
    let last = reply.all("arkgate-flow")[0].to_owned();
    assert_ne!(last, ticket);
    assert!(reply.all("set-cookie").is_empty());
    proxy
        .call("/api-close", &[("arkgate-flow", last)])
        .refused(422, "ended", "FLOW_ENDED");
    assert_eq!(proxy.app.count("/api-close"), 1);
    assert_eq!(proxy.decisions("api", "enforce", "start"), 1);
    assert_eq!(proxy.decisions("api", "enforce", "pass"), 1);
    assert_eq!(proxy.decisions("api", "enforce", "reject"), 5);
    proxy.wrote_none_of(&[ticket]);
}

#[test]
fn a_route_that_is_no_step_is_untouched() {
    let proxy = Proxy::start("");
    let ticket = proxy.step("checkout", "/cart", None);
    // The count of the journeys is read once a second.
    eventually(|| proxy.metric("arkgate_flow_journeys") == 1);
    let before = proxy.scrape();
    let flow_lines = |text: &str| -> Vec<String> {
        let lines = text
            .lines()
            .filter(|line| line.starts_with("arkgate_flow_"));
        lines.map(str::to_owned).collect()
    };
    for headers in [
        vec![],
        with("checkout", &ticket),
        with("checkout", "forged"),
        vec![("arkgate-flow", ticket.clone())],
        vec![("X-Answer", "cookie".to_owned())],
    ] {
        let reply = proxy.call("/plain", &headers);
        assert_eq!((reply.status, reply.body.as_str()), (200, "ok"));
        reply.bare();
        assert!(reply.record.get("flow").is_none(), "{}", reply.record);
        assert_eq!(reply.record["decision"], "allow");
        // What the application set is what the client gets.
        if headers.iter().any(|(name, _)| *name == "X-Answer") {
            assert_eq!(reply.all("set-cookie"), ["app=1; Path=/", "theme=dark"]);
            assert_eq!(reply.all("cache-control"), ["max-age=60"]);
        } else {
            assert!(reply.all("set-cookie").is_empty());
            assert!(reply.all("cache-control").is_empty());
        }
    }
    assert_eq!(proxy.app.count("/plain"), 5);
    // A path that no route has, on the listener that forwards it anyway.
    let reply = proxy.call_on(proxy.waf, "/elsewhere", &with("checkout", &ticket));
    assert_eq!(reply.status, 200);
    reply.bare();
    assert!(reply.record.get("flow").is_none());
    // No series of the flow layer moved.
    assert_eq!(flow_lines(&proxy.scrape()), flow_lines(&before));
}

#[test]
fn a_completed_step_keeps_the_cookies_of_the_upstream_and_is_not_stored() {
    let proxy = Proxy::start("");
    for listener in [proxy.waf, proxy.combined, proxy.gateway] {
        let reply = proxy.call_on(listener, "/cart", &[("X-Answer", "cookie".into())]);
        reply.completed("start");
        let ticket = reply.ticket("checkout").unwrap();
        // The cookies of the application first and whole, then the ticket.
        let set = reply.all("set-cookie");
        assert_eq!(set.len(), 3, "{set:?}");
        assert_eq!(set[..2], ["app=1; Path=/", "theme=dark"]);
        assert!(set[2].starts_with("__Host-arkgate-flow-checkout="));
        // The lifetime that the application gave is replaced.
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        // An answer that completes nothing is left as the upstream made
        // it, cache lifetime and all.
        let headers = [cookie("checkout", &ticket), ("X-Answer", "cookie".into())];
        let reply = proxy.call_on(listener, "/pay", &headers);
        reply.refused(409, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
        let headers = [cookie("checkout", &ticket), ("X-Answer", "500".into())];
        let reply = proxy.call_on(listener, "/address", &headers);
        assert_eq!(reply.status, 500);
        reply.bare();
    }
}

/// A route that transforms its answer is served by the path of the proxy
/// that fetches the whole answer before the client gets a byte. A step
/// completes there as on the path that streams.
#[test]
fn a_step_completes_on_a_route_whose_answer_the_proxy_holds() {
    let proxy = Proxy::start("");
    for (round, listener) in [proxy.combined, proxy.gateway].into_iter().enumerate() {
        let round = round as u64;
        let on = |path: &str, ticket: Option<&str>, answer: &str| {
            let mut headers = ticket.map(|t| with("shaped", t)).unwrap_or_default();
            headers.push(("X-Answer", answer.to_owned()));
            proxy.call_on(listener, path, &headers)
        };
        on("/shaped-two", None, "cookie").refused(403, "no-journey", "FLOW_NO_JOURNEY");
        assert_eq!(proxy.app.count("/shaped-two"), round * 5);
        // The transformed answer of a completed step: the ticket beside
        // the cookies of the application, and no cache keeps it.
        let reply = on("/shaped-one", None, "cookie");
        let name = reply.completed("start");
        assert_eq!(reply.record["transform"], "applied");
        assert_eq!(reply.body, r#"{"keep":1}"#);
        let started = reply.ticket("shaped").unwrap();
        let set = reply.all("set-cookie");
        assert_eq!(set.len(), 3, "{set:?}");
        assert_eq!(set[..2], ["app=1; Path=/", "theme=dark"]);
        // An answer of the upstream that is no success.
        for status in ["500", "404", "302"] {
            let reply = on("/shaped-two", Some(&started), status);
            assert_eq!(reply.status.to_string(), status);
            reply.bare();
            assert_eq!(reply.record["flow"]["verdict"], "pass");
            assert_eq!(reply.record["flow"]["completed"], false);
            on("/shaped-three", Some(&started), "200").refused(
                403,
                "out-of-sequence",
                "FLOW_OUT_OF_SEQUENCE",
            );
        }
        // A success of the upstream that the proxy refuses to hand on: the
        // client gets the answer of the proxy, and the step is complete,
        // because the application ran it. The ticket is in that answer.
        let reply = on("/shaped-two", Some(&started), "text");
        assert_eq!(reply.status, 502, "{}", reply.record);
        assert!(
            reply.record["transform"]
                .as_str()
                .is_some_and(|text| text.starts_with("refused:")),
            "{}",
            reply.record
        );
        assert_eq!(reply.record["flow"]["verdict"], "pass");
        assert_eq!(reply.record["flow"]["completed"], true);
        assert_eq!(reply.record["flow"]["journey"], name.as_str());
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        assert!(!reply.body.contains("ok"), "{}", reply.body);
        let refused = reply.ticket("shaped").unwrap();
        // Both the new ticket and the old one, by the table, go on.
        for ticket in [&refused, &started] {
            on("/shaped-three", Some(ticket), "200").completed("pass");
        }
        assert_eq!(proxy.app.count("/shaped-three"), round * 4 + 2);
        // An answer without a body completes the step as any success does.
        let reply = on("/shaped-two", Some(&started), "204");
        assert_eq!((reply.status, reply.completed("pass")), (204, name.clone()));
        assert_eq!(reply.record["transform"], "skipped");
        let second = reply.ticket("shaped").unwrap();
        let reply = on("/shaped-three", Some(&second), "200");
        assert_eq!(reply.completed("pass"), name);
        assert_eq!(reply.body, r#"{"keep":1}"#);
        // The old ticket is completed by the table on this path too.
        on("/shaped-three", Some(&started), "200").completed("pass");
        assert_eq!(proxy.app.count("/shaped-three"), round * 4 + 4);
    }
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

/// A step with `once` is reserved by the request that passes it: of
/// requests with one ticket that arrive together, one reaches the
/// application. The step is given back when the application says that it
/// did not run it, and never when nobody knows what the application did.
#[test]
fn a_step_that_runs_once_reaches_the_application_once_among_parallel_requests() {
    let proxy = Arc::new(Proxy::start(""));
    // The path that streams the answer, in two listener modes, and the
    // path that holds the answer of a route that transforms it.
    let cases = [
        ("checkout", "/pay", 409, proxy.gateway),
        ("checkout", "/pay", 409, proxy.waf),
        ("shaped", "/shaped-once", 403, proxy.combined),
    ];
    for (case, (flow, path, status, listener)) in cases.into_iter().enumerate() {
        let ticket = if flow == "checkout" {
            let started = proxy.step(flow, "/cart", None);
            proxy.step(flow, "/address", Some(&started))
        } else {
            proxy.step(flow, "/shaped-one", None)
        };
        let before = proxy.app.count(path);
        let ask = |answer: &str| {
            let headers = [cookie(flow, &ticket), ("X-Answer", answer.to_owned())];
            proxy.call_on(listener, path, &headers)
        };
        // Eight requests with one ticket, and the application holds the
        // answer of the one that it gets.
        let (sender, answers) = mpsc::channel();
        let gate = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (proxy, gate, sender) = (proxy.clone(), gate.clone(), sender.clone());
                let headers = [cookie(flow, &ticket), ("X-Answer", "hold-500".to_owned())];
                thread::spawn(move || {
                    gate.wait();
                    let reply = proxy.call_on(listener, path, &headers);
                    sender.send(reply).unwrap();
                })
            })
            .collect();
        for _ in 0..7 {
            let reply = answers.recv_timeout(LIMIT).unwrap();
            reply.refused(status, "repeated", "FLOW_REPEATED");
        }
        // The proxy refuses the seven as soon as one has the step, which is
        // before that one is at the application.
        eventually(|| proxy.app.waiting() == 1);
        assert_eq!(proxy.app.count(path), before + 1);
        // One that comes later, while the first is still in flight.
        ask("200").refused(status, "repeated", "FLOW_REPEATED");
        // The application fails the request that it has. That is its word
        // that the step did not run: it is free for the next request.
        proxy.app.release();
        let reply = answers.recv_timeout(LIMIT).unwrap();
        assert_eq!(reply.status, 500, "{}", reply.record);
        reply.bare();
        assert_eq!(reply.record["flow"]["verdict"], "pass");
        assert_eq!(reply.record["flow"]["completed"], false);
        for thread in threads {
            thread.join().unwrap();
        }
        // The client goes away while its request is with the application.
        let gone = format!("198.19.40.{}", case + 1);
        let mut socket = TcpStream::connect_timeout(&listener, LIMIT).unwrap();
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nX-Client: {gone}\r\nContent-Length: 0\r\nCookie: __Host-arkgate-flow-{flow}={ticket}\r\nX-Answer: hold-200\r\n\r\n"
        );
        socket.write_all(raw.as_bytes()).unwrap();
        eventually(|| proxy.app.waiting() == 1);
        assert_eq!(proxy.app.count(path), before + 2);
        ask("200").refused(status, "repeated", "FLOW_REPEATED");
        drop(socket);
        let ended = format!("\"client\":\"{gone}\"");
        if flow == "shaped" {
            // The path that holds the answer reads the upstream to its
            // end, also for a client that is gone.
            proxy.app.release();
        }
        // The request has ended for the proxy. Nobody knows what the
        // application did with it, so nobody gets the step again: not
        // while the application still works on it, and not afterwards.
        eventually(|| proxy.audit().contains(&ended));
        for _ in 0..3 {
            ask("200").refused(status, "repeated", "FLOW_REPEATED");
        }
        if flow != "shaped" {
            assert_eq!(proxy.app.waiting(), 1);
            proxy.app.release();
            eventually(|| proxy.app.waiting() == 0);
        }
        ask("200").refused(status, "repeated", "FLOW_REPEATED");
        // The application got the step twice in all: the one that it
        // failed, and the one whose client went away.
        assert_eq!(proxy.app.count(path), before + 2);
        // The rest of the journey is not held up by it.
        if flow == "checkout" {
            proxy.step(flow, "/pickup", Some(&ticket));
        } else {
            proxy.step(flow, "/shaped-two", Some(&ticket));
        }
    }
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

/// A request on a step that runs once and that ends without an answer of
/// the application: the step is free again when the request was never
/// written to the application, and stays held when it was, on the path
/// that streams and on the path that holds the answer.
#[test]
fn a_held_step_is_free_again_only_when_the_request_was_never_written() {
    let proxy = Proxy::start("");
    // Nothing listens on the upstream of these two steps: no request was
    // written, and every one passes the flow again.
    for (flow, listener, entry, path) in [
        ("pair", proxy.gateway, "/pair-start", "/pair-broken"),
        ("shaped", proxy.combined, "/shaped-one", "/shaped-down"),
    ] {
        let ticket = proxy.step(flow, entry, None);
        for _ in 0..3 {
            let reply = proxy.call_on(listener, path, &with(flow, &ticket));
            assert_eq!(reply.status, 502, "{}", reply.record);
            reply.bare();
            assert_eq!(reply.record["flow"]["verdict"], "pass");
            assert_eq!(reply.record["flow"]["completed"], false);
        }
    }
    // The application takes the request and closes the connection without
    // an answer. Nobody knows what it did, so nobody gets the step again.
    for (flow, listener, path, status) in [
        ("checkout", proxy.gateway, "/pay", 409),
        ("checkout", proxy.waf, "/pay", 409),
        ("shaped", proxy.combined, "/shaped-once", 403),
        ("shaped", proxy.gateway, "/shaped-once", 403),
    ] {
        let ticket = if flow == "checkout" {
            let started = proxy.step(flow, "/cart", None);
            proxy.step(flow, "/address", Some(&started))
        } else {
            proxy.step(flow, "/shaped-one", None)
        };
        let before = proxy.app.count(path);
        let headers = [cookie(flow, &ticket), ("X-Answer", "drop".to_owned())];
        let reply = proxy.call_on(listener, path, &headers);
        assert_eq!(reply.status, 502, "{}", reply.record);
        reply.bare();
        assert_eq!(reply.record["flow"]["verdict"], "pass");
        assert_eq!(reply.record["flow"]["completed"], false);
        for _ in 0..3 {
            let reply = proxy.call_on(listener, path, &with(flow, &ticket));
            reply.refused(status, "repeated", "FLOW_REPEATED");
        }
        assert_eq!(proxy.app.count(path), before + 1);
    }
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

/// A step is complete when the application answered with a success, also
/// when the proxy then refuses to hand that answer on. A step that runs
/// once ran once, however often the client asks again.
#[test]
fn a_success_that_the_proxy_does_not_hand_on_ran_the_step() {
    let proxy = Proxy::start("");
    for listener in [proxy.combined, proxy.gateway] {
        let started = proxy.step("shaped", "/shaped-one", None);
        let before = proxy.app.count("/shaped-once");
        let ask = |ticket: &str| {
            let headers = [cookie("shaped", ticket), ("X-Answer", "text".to_owned())];
            proxy.call_on(listener, "/shaped-once", &headers)
        };
        // The application answers 200 with a body that the transformation
        // of the route refuses.
        let reply = ask(&started);
        assert_eq!(reply.status, 502, "{}", reply.record);
        assert!(
            reply.record["transform"]
                .as_str()
                .is_some_and(|text| text.starts_with("refused:")),
            "{}",
            reply.record
        );
        assert_eq!(reply.record["flow"]["completed"], true);
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        let ticket = reply.ticket("shaped").unwrap();
        // Again and again, with the old ticket and with the new one.
        for _ in 0..2 {
            for ticket in [&started, &ticket] {
                ask(ticket).refused(403, "repeated", "FLOW_REPEATED");
            }
        }
        assert_eq!(proxy.app.count("/shaped-once"), before + 1);
        // The journey goes on.
        proxy.step("shaped", "/shaped-two", Some(&started));
    }
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

/// A route that inspects its answers is served by the path that fetches
/// the whole answer too, and a step completes there when the header of
/// the application arrives, whatever the response rules say of the body.
#[test]
fn a_step_completes_on_a_route_whose_answer_the_response_rules_read() {
    let proxy = Proxy::start_in(inspected(), "");
    for (round, listener) in [proxy.waf, proxy.combined].into_iter().enumerate() {
        let round = round as u64;
        let on = |path: &str, ticket: Option<&str>, answer: &str| {
            let mut headers = ticket.map(|t| with("seen", t)).unwrap_or_default();
            headers.push(("X-Answer", answer.to_owned()));
            proxy.call_on(listener, path, &headers)
        };
        on("/seen-two", None, "200").refused(403, "no-journey", "FLOW_NO_JOURNEY");
        assert_eq!(proxy.app.count("/seen-two"), round);
        // An answer that the rules let through: the ticket beside the
        // cookies of the application.
        let reply = on("/seen-one", None, "cookie");
        let name = reply.completed("start");
        assert_eq!(reply.body, "ok");
        let started = reply.ticket("seen").unwrap();
        let set = reply.all("set-cookie");
        assert_eq!(set.len(), 3, "{set:?}");
        assert_eq!(set[..2], ["app=1; Path=/", "theme=dark"]);
        // An answer of the application that is no success.
        let reply = on("/seen-once", Some(&started), "500");
        assert_eq!(reply.status, 500);
        reply.bare();
        assert_eq!(reply.record["flow"]["completed"], false);
        // A success whose body the rules refuse: the client gets the
        // answer of the proxy, and the step ran.
        let reply = on("/seen-once", Some(&started), "leak");
        assert_eq!(reply.status, 502, "{}", reply.record);
        assert!(!reply.body.contains(LEAK));
        assert_eq!(reply.record["decision"], "block");
        assert_eq!(reply.record["reasons"], json!(["CRS_RESPONSE_SCORE"]));
        assert_eq!(reply.record["flow"]["verdict"], "pass");
        assert_eq!(reply.record["flow"]["completed"], true);
        assert_eq!(reply.record["flow"]["journey"], name.as_str());
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        let ticket = reply.ticket("seen").unwrap();
        for ticket in [&started, &ticket] {
            on("/seen-once", Some(ticket), "200").refused(403, "repeated", "FLOW_REPEATED");
        }
        assert_eq!(proxy.app.count("/seen-once"), round * 2 + 2);
        // The steps after it, with the old ticket, by the table.
        let reply = on("/seen-two", Some(&started), "200");
        assert_eq!(reply.completed("pass"), name);
        assert_eq!(reply.body, "ok");
        let second = reply.ticket("seen").unwrap();
        on("/seen-three", Some(&second), "200").completed("pass");
        on("/seen-three", Some(&started), "200").completed("pass");
        assert_eq!(proxy.app.count("/seen-three"), round * 2 + 2);
    }
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

/// The ticket is between the client and the proxy. No upstream gets it, on
/// a step or on any other route, and what an upstream says in its place is
/// not handed on.
#[test]
fn the_ticket_stays_between_the_client_and_the_proxy() {
    let proxy = Proxy::start("");
    for listener in [proxy.waf, proxy.combined, proxy.gateway] {
        let started = proxy.call_on(listener, "/cart", &[]);
        let started = started.ticket("checkout").unwrap();
        let around = |flow: &str, ticket: &str| {
            let line = format!("a=1; __Host-arkgate-flow-{flow}={ticket}; b=2");
            [("Cookie", line), ("Arkgate-Flow", ticket.to_owned())]
        };
        // What the application got of the last request on a path.
        let got = |path: &str| {
            let head = proxy.app.head(path);
            assert!(!head.is_empty(), "{path}");
            assert!(!head.contains(started.as_str()), "{head}");
            assert!(
                !head.to_ascii_lowercase().contains("arkgate-flow"),
                "{head}"
            );
            header(&head, "cookie").map(str::to_owned)
        };
        // A step, with other cookies around the ticket.
        let reply = proxy.call_on(listener, "/address", &around("checkout", &started));
        reply.completed("pass");
        assert_eq!(got("/address").as_deref(), Some("a=1; b=2"));
        // The ticket alone: no cookie header is left.
        let reply = proxy.call_on(listener, "/pickup", &with("checkout", &started));
        reply.completed("pass");
        assert_eq!(got("/pickup"), None);
        // A route that is no step of any flow.
        let reply = proxy.call_on(listener, "/plain", &around("checkout", &started));
        assert_eq!(reply.status, 200);
        assert_eq!(got("/plain").as_deref(), Some("a=1; b=2"));
        // A route whose answer the proxy holds.
        let one = proxy.call_on(listener, "/shaped-one", &[]);
        let one = one.ticket("shaped").unwrap();
        let reply = proxy.call_on(listener, "/shaped-two", &around("shaped", &one));
        reply.completed("pass");
        let head = proxy.app.head("/shaped-two");
        assert!(!head.contains(one.as_str()), "{head}");
        assert_eq!(got("/shaped-two").as_deref(), Some("a=1; b=2"));
        // The flow that carries its ticket in the header.
        let open = proxy.call_on(listener, "/api-open", &[]);
        let open = open.all("arkgate-flow")[0].to_owned();
        let reply = proxy.call_on(listener, "/api-close", &[("Arkgate-Flow", open.clone())]);
        reply.completed("pass");
        let head = proxy.app.head("/api-close");
        assert!(!head.contains(open.as_str()), "{head}");
        assert_eq!(got("/api-close"), None);

        // The other way: an upstream that sets the cookie of a flow and
        // the header of the carrier. The client gets the ticket of the
        // proxy and nothing of that.
        let upstream = [("X-Answer", "ticket".to_owned())];
        let clean = |reply: &Reply| {
            let text = format!("{:?}", reply.headers);
            assert!(!text.contains("FROM-THE-UPSTREAM"), "{text}");
        };
        for (path, flow) in [("/cart", "checkout"), ("/shaped-one", "shaped")] {
            let reply = proxy.call_on(listener, path, &upstream);
            reply.completed("start");
            clean(&reply);
            assert_eq!(reply.ticket(flow).unwrap().len(), 112);
            let set = reply.all("set-cookie");
            assert_eq!(set.len(), 2, "{set:?}");
            assert_eq!(set[0], "app=1; Path=/");
            assert!(reply.all("arkgate-flow").is_empty());
        }
        let reply = proxy.call_on(listener, "/api-open", &upstream);
        reply.completed("start");
        clean(&reply);
        assert_eq!(reply.all("set-cookie"), ["app=1; Path=/"]);
        let own = reply.all("arkgate-flow");
        assert_eq!((own.len(), own[0].len()), (1, 112));
        // On a route that is no step, and on an answer that completes
        // nothing.
        let reply = proxy.call_on(listener, "/plain", &upstream);
        assert_eq!(reply.status, 200);
        clean(&reply);
        assert_eq!(reply.all("set-cookie"), ["app=1; Path=/"]);
        assert!(reply.all("arkgate-flow").is_empty());
    }
    assert_eq!(proxy.errors(), Vec::<String>::new());
    // A policy without a flow has no carrier, and takes nothing out.
    proxy.reload("");
    let headers = [
        ("Cookie", "a=1; __Host-arkgate-flow-checkout=x".to_owned()),
        ("Arkgate-Flow", "y".to_owned()),
    ];
    eventually(|| {
        proxy.send(proxy.gateway, "198.19.30.1", "/plain", &headers);
        header(&proxy.app.head("/plain"), "arkgate-flow") == Some("y")
    });
    assert_eq!(
        header(&proxy.app.head("/plain"), "cookie"),
        Some("a=1; __Host-arkgate-flow-checkout=x")
    );
}

/// The proxy sends a request again when a connection to the application
/// that it had kept turns out to be closed, if the method allows it, and
/// the client never sees it. A request that holds a step that runs once
/// is written once, in a flow that refuses. A flow in `shadow` changes
/// nothing that a client gets, so its request is sent again as any other.
#[test]
fn a_request_that_holds_a_step_is_not_sent_a_second_time() {
    for mode in ["enforce", "shadow"] {
        let flows = FLOWS.replace(
            "flow \"retry\" {\n    mode \"enforce\"",
            &format!("flow \"retry\" {{\n    mode \"{mode}\""),
        );
        assert_eq!(flows != FLOWS, mode == "shadow");
        let proxy = Proxy::start_with(&flows, "");
        let put = |path: &str, ticket: &str, answer: &str| {
            let client = client();
            let raw = format!(
                "PUT {path} HTTP/1.1\r\nHost: example.com\r\nX-Client: {client}\r\nContent-Length: 0\r\nConnection: close\r\nCookie: __Host-arkgate-flow-retry={ticket}\r\nX-Answer: {answer}\r\n\r\n"
            );
            let text = ask(proxy.gateway, &raw).unwrap();
            let status = text.split(' ').nth(1).unwrap_or("0");
            status.parse::<u16>().unwrap()
        };
        // The entry step leaves a connection to the application with the
        // proxy. The application closes it on the next request, without
        // an answer, and answers on a new connection.
        let open = || {
            let ticket = proxy.step("retry", "/retry-open", None);
            thread::sleep(Duration::from_millis(100));
            ticket
        };
        // A step that may run again: the proxy sends it a second time, on
        // another connection, and the client gets the answer.
        for _ in 0..5 {
            let ticket = open();
            assert_eq!(put("/again-put", &ticket, "stale"), 200, "{mode}");
        }
        let again = proxy.app.count("/again-put");
        assert!(again > 5, "{mode}: this proxy never sends a request again");
        // A step that runs once.
        let mut tickets = Vec::new();
        let mut answers = Vec::new();
        for _ in 0..5 {
            let ticket = open();
            answers.push(put("/retry-put", &ticket, "stale"));
            tickets.push(ticket);
        }
        let written = proxy.app.count("/retry-put");
        if mode == "shadow" {
            // As without the flow: sent again, and answered.
            assert_eq!(answers, [200; 5]);
            assert!(written > 5, "{written}");
            continue;
        }
        // Written once each time, so the client of a request on a closed
        // connection gets the answer of the proxy.
        assert_eq!(written, 5, "{answers:?}");
        assert!(answers.contains(&502), "{answers:?}");
        assert!(answers.iter().all(|status| [200, 502].contains(status)));
        // And the step stays taken: after a 502 nobody knows what the
        // application did, and after a 200 it ran.
        for ticket in &tickets {
            assert_eq!(put("/retry-put", ticket, "200"), 403);
        }
        assert_eq!(proxy.app.count("/retry-put"), 5);
        assert_eq!(proxy.errors(), Vec::<String>::new());
    }
}

/// A backend of an aggregate route is an upstream too: a header of the
/// client that the route forwards to it carries no ticket.
#[test]
fn a_backend_of_an_aggregate_gets_no_ticket() {
    let proxy = Proxy::start("");
    let started = proxy.step("checkout", "/cart", None);
    let get = |listener: SocketAddr, headers: &str| {
        let client = client();
        let raw = format!(
            "GET /fan HTTP/1.1\r\nHost: example.com\r\nX-Client: {client}\r\nConnection: close\r\n{headers}\r\n"
        );
        ask(listener, &raw).unwrap()
    };
    for (round, listener) in [proxy.combined, proxy.gateway].into_iter().enumerate() {
        let headers = format!(
            "Cookie: a=1; __Host-arkgate-flow-checkout={started}; b=2\r\nArkgate-Flow: {started}\r\nX-Other: kept\r\n"
        );
        let answer = get(listener, &headers);
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let both = r#"{"a":{"keep":1,"secret":2},"b":{"keep":1,"secret":2}}"#;
        assert!(answer.contains(both), "{answer}");
        assert_eq!(proxy.app.count("/shaped-fan"), round as u64 * 2 + 1);
        // What the route forwards is there, without the ticket.
        let head = proxy.app.head("/shaped-fan");
        assert_eq!(header(&head, "cookie"), Some("a=1; b=2"), "{head}");
        assert_eq!(header(&head, "x-other"), Some("kept"), "{head}");
        assert_eq!(header(&head, "arkgate-flow"), None, "{head}");
        assert!(!head.contains(started.as_str()), "{head}");
        assert!(
            !head.to_ascii_lowercase().contains("arkgate-flow"),
            "{head}"
        );
        // The backend that gets no header of the client gets none.
        let other = proxy.app.head("/shaped-fan-b");
        assert_eq!(header(&other, "cookie"), None, "{other}");
        assert_eq!(header(&other, "x-other"), None, "{other}");
        // The ticket alone leaves no cookie header at all.
        let answer = get(
            listener,
            &format!("Cookie: __Host-arkgate-flow-checkout={started}\r\n"),
        );
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let head = proxy.app.head("/shaped-fan");
        assert_eq!(header(&head, "cookie"), None, "{head}");
        assert!(!head.contains(started.as_str()), "{head}");
    }
}

/// The same `sub` under another issuer is another caller.
#[test]
fn a_bound_journey_belongs_to_the_issuer_of_its_subject_too() {
    let lines = JWT.replace(
        "route=\"acct-edit\" issuer=\"https://id.example\"",
        "route=\"acct-edit\" issuer=\"https://other.example\"",
    );
    assert_ne!(lines, JWT);
    let proxy = Proxy::start_as(files(&policy(FLOWS)), &lines);
    let bearer = |issuer: &str| {
        let token = token_of(issuer, Some("synthetic-alice"));
        ("Authorization", format!("Bearer {token}"))
    };
    let reply = proxy.call("/acct-view", &[bearer("https://id.example")]);
    reply.completed("start");
    let ticket = reply.ticket("account").unwrap();
    // The route verifies the token of the other issuer, and the journey
    // is not the one of the subject of that name there.
    let other = bearer("https://other.example");
    let reply = proxy.call("/acct-edit", &[other, cookie("account", &ticket)]);
    reply.refused(403, "actor", "FLOW_ACTOR");
    assert_eq!(proxy.app.count("/acct-edit"), 0);
    // The issuer of the journey is not verified on that route at all.
    let same = bearer("https://id.example");
    let reply = proxy.call("/acct-edit", &[same, cookie("account", &ticket)]);
    assert_eq!(reply.status, 401);
    assert_eq!(proxy.app.count("/acct-edit"), 0);
}

#[test]
fn a_table_size_outside_the_range_refuses_the_start() {
    for journeys in ["1023", "1048577", "0"] {
        let dir = files(&policy(FLOWS));
        let said = start_refused(&dir, &format!("{JWT}flow-journeys {journeys}\n"));
        assert!(
            said.contains("flow-journeys is 1024 to 1048576 journeys"),
            "{said}"
        );
    }
    // The bound is checked for a policy without a flow too.
    let dir = files(&policy(""));
    let said = start_refused(&dir, "flow-journeys 1023\n");
    assert!(
        said.contains("flow-journeys is 1024 to 1048576 journeys"),
        "{said}"
    );
}

#[test]
fn a_full_table_keeps_what_it_knows_or_makes_the_journey_start_again() {
    let proxy = Arc::new(Proxy::start("flow-journeys 1024\n"));
    // A journey whose `once` step ran, known to the table alone.
    let started = proxy.step("checkout", "/cart", None);
    let addressed = proxy.step("checkout", "/address", Some(&started));
    proxy.step("checkout", "/pay", Some(&addressed));
    proxy
        .call("/pay", &with("checkout", &addressed))
        .refused(409, "repeated", "FLOW_REPEATED");
    assert_eq!(proxy.metric("arkgate_flow_evictions_total"), 0);
    // Journeys on six connections at a time: each starts, and with `pay`
    // each also goes to the step that runs once.
    let flood = |each: u32, pay: bool| {
        let threads: Vec<_> = (0..6u32)
            .map(|thread| {
                let proxy = proxy.clone();
                thread::spawn(move || {
                    let mut tickets = Vec::new();
                    for at in 0..each {
                        let client = format!("198.19.{}.{}", 10 + thread, at % 250);
                        let reply = proxy.send(proxy.gateway, &client, "/cart", &[]);
                        assert_eq!(reply.status, 200);
                        let ticket = reply.ticket("checkout").unwrap();
                        if pay {
                            for path in ["/address", "/pay"] {
                                let headers = with("checkout", &ticket);
                                let reply = proxy.send(proxy.gateway, &client, path, &headers);
                                assert_eq!(reply.status, 200);
                            }
                        }
                        tickets.push(ticket);
                    }
                    tickets
                })
            })
            .collect();
        let tickets = threads.into_iter().flat_map(|t| t.join().unwrap());
        tickets.collect::<Vec<String>>()
    };
    // 3000 journeys start, through a table of 1024: half of it is for
    // journeys that only started.
    let tickets = flood(500, false);
    assert_eq!(tickets.len(), 3_000);
    assert_eq!(proxy.app.count("/cart"), 3_001);
    // The table stays within its size, and what left it is counted.
    eventually(|| proxy.metric("arkgate_flow_journeys") == 513);
    assert_eq!(proxy.metric("arkgate_flow_evictions_total"), 3_000 - 512);
    // Every journey that only started goes on from its ticket, the ones
    // that left the table too.
    for ticket in tickets.iter().step_by(40) {
        let reply = proxy.send(
            proxy.gateway,
            "198.19.20.1",
            "/address",
            &with("checkout", ticket),
        );
        assert_eq!(reply.status, 200);
        assert!(reply.ticket("checkout").is_some());
    }
    // And the table still knows the step that ran once: the journeys that
    // only started did not push it out.
    proxy
        .call("/pay", &with("checkout", &addressed))
        .refused(409, "repeated", "FLOW_REPEATED");
    assert_eq!(proxy.metric("arkgate_flow_forgotten_total"), 0);

    // 1500 journeys pay, through the 512 places for journeys of which the
    // table knows more than a ticket shows. The first journey leaves.
    let paid = flood(250, true);
    assert_eq!(paid.len(), 1_500);
    eventually(|| proxy.metric("arkgate_flow_journeys") <= 1_024);
    // Its older ticket is no journey any more, on any step but the entry
    // step: the proxy cannot tell what the journey did, so the client
    // starts again. The step that ran once does not run a second time.
    let pay = proxy.app.count("/pay");
    for path in ["/pay", "/address", "/pickup", "/done"] {
        proxy.call(path, &with("checkout", &addressed)).refused(
            409,
            "no-journey",
            "FLOW_NO_JOURNEY",
        );
    }
    assert_eq!(proxy.app.count("/pay"), pay);
    assert_eq!(proxy.metric("arkgate_flow_forgotten_total"), 4);
    let reply = proxy.call("/cart", &with("checkout", &addressed));
    reply.completed("start");
    let again = reply.ticket("checkout").unwrap();
    assert_eq!(proxy.metric("arkgate_flow_forgotten_total"), 5);
    // A journey that starts now is not touched by any of it.
    let addressed = proxy.step("checkout", "/address", Some(&again));
    proxy.step("checkout", "/pay", Some(&addressed));
    proxy
        .call("/pay", &with("checkout", &addressed))
        .refused(409, "repeated", "FLOW_REPEATED");
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

/// The headers of a request of the flow `stage`: the pin, the order and
/// the ticket.
fn staged(ticket: Option<&str>, pin: &str, order: Option<&str>) -> Vec<(&'static str, String)> {
    let mut headers = vec![("X-Pin", pin.to_owned())];
    if let Some(order) = order {
        headers.push(("X-Order", order.to_owned()));
    }
    if let Some(ticket) = ticket {
        headers.push(cookie("stage", ticket));
    }
    headers
}

fn begin(proxy: &Proxy, pin: &str, order: &str) -> String {
    let reply = proxy.call("/stage-start", &staged(None, pin, Some(order)));
    reply.completed("start");
    reply.ticket("stage").unwrap()
}

#[test]
fn a_ticket_moved_to_a_client_with_another_pin_gives_actor() {
    let proxy = Proxy::start("");
    let ticket = begin(&proxy, "client-a", "o1");
    let seen = proxy.app.count("/stage-confirm");
    // More often than the strikes of the flow: none of it counts.
    for pin in ["client-b", "", "CLIENT-A", "client-a-"] {
        for _ in 0..4 {
            let reply = proxy.call("/stage-confirm", &staged(Some(&ticket), pin, Some("o1")));
            reply.refused(403, "actor", "FLOW_ACTOR");
        }
    }
    assert_eq!(proxy.app.count("/stage-confirm"), seen);
    // The owner is not locked out by what a thief did with the ticket.
    std::thread::sleep(Duration::from_millis(2100));
    let reply = proxy.call(
        "/stage-confirm",
        &staged(Some(&ticket), "client-a", Some("o1")),
    );
    reply.completed("pass");
}

#[test]
fn a_step_fired_before_gap_min_is_too_early_and_after_gap_max_too_late() {
    let proxy = Proxy::start("");
    let early = begin(&proxy, "c", "o");
    let slow = begin(&proxy, "c", "o");
    let on_time = begin(&proxy, "c", "o");
    let seen = proxy.app.count("/stage-confirm");
    proxy
        .call("/stage-confirm", &staged(Some(&early), "c", Some("o")))
        .refused(403, "too-early", "FLOW_TOO_EARLY");
    assert_eq!(proxy.app.count("/stage-confirm"), seen);
    std::thread::sleep(Duration::from_millis(2100));
    // The same journey, 2 seconds on: `min` is met.
    proxy
        .call("/stage-confirm", &staged(Some(&on_time), "c", Some("o")))
        .completed("pass");
    std::thread::sleep(Duration::from_millis(2100));
    // More than 3 seconds since the start.
    proxy
        .call("/stage-confirm", &staged(Some(&slow), "c", Some("o")))
        .refused(403, "too-late", "FLOW_TOO_LATE");
    assert_eq!(proxy.app.count("/stage-confirm"), seen + 1);
}

#[test]
fn a_later_step_with_another_value_or_without_it_is_a_mismatch() {
    let proxy = Proxy::start("");
    let seen = proxy.app.count("/stage-confirm");
    let mut tickets = Vec::new();
    for _ in 0..4 {
        tickets.push(begin(&proxy, "c", "order-1"));
    }
    std::thread::sleep(Duration::from_millis(2100));
    for (ticket, order) in tickets
        .iter()
        .zip([Some("order-2"), None, Some(""), Some("ORDER-1")])
    {
        let reply = proxy.call("/stage-confirm", &staged(Some(ticket), "c", order));
        reply.refused(403, "mismatch", "FLOW_MISMATCH");
    }
    assert_eq!(proxy.app.count("/stage-confirm"), seen);
    // The right order goes on, and so does a request that repeats it.
    let reply = proxy.call(
        "/stage-confirm",
        &staged(Some(&tickets[0]), "c", Some("order-1")),
    );
    reply.completed("pass");
    // An entry step whose order cannot be read goes on and starts nothing.
    let reply = proxy.call("/stage-start", &staged(None, "c", None));
    assert_eq!(reply.status / 100, 2);
    assert!(reply.ticket("stage").is_none());
    assert_eq!(reply.record["flow"]["completed"], false);
}

#[test]
fn strikes_lock_the_journey_at_exactly_n_and_an_entry_step_starts_again() {
    let proxy = Proxy::start("");
    let ticket = begin(&proxy, "c", "o");
    let headers = staged(Some(&ticket), "c", Some("o"));
    let seen = proxy.app.count("/stage-pay");
    for _ in 0..3 {
        proxy
            .call("/stage-pay", &headers)
            .refused(403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    }
    // Locked: refused on every step that is no entry step, also the one
    // that would have passed.
    std::thread::sleep(Duration::from_millis(2100));
    for path in ["/stage-confirm", "/stage-pay"] {
        proxy
            .call(path, &headers)
            .refused(403, "locked", "FLOW_LOCKED");
    }
    assert_eq!(proxy.app.count("/stage-pay"), seen);
    // The entry step starts a new journey, which is not locked.
    let fresh = proxy.call("/stage-start", &headers);
    fresh.completed("start");
    let fresh = fresh.ticket("stage").unwrap();
    std::thread::sleep(Duration::from_millis(2100));
    proxy
        .call("/stage-confirm", &staged(Some(&fresh), "c", Some("o")))
        .completed("pass");
    // The old ticket stays locked.
    proxy
        .call("/stage-confirm", &headers)
        .refused(403, "locked", "FLOW_LOCKED");
}

#[test]
fn a_post_that_says_cross_site_is_still_a_strike() {
    // The excuse is for a top-level navigation with a safe method and the
    // cookie carrier, which the unit tests of the proxy cover. A POST that
    // labels itself cross-site is no such navigation and counts.
    let proxy = Proxy::start("");
    let ticket = begin(&proxy, "c", "o");
    let mut cross = staged(Some(&ticket), "c", Some("o"));
    cross.push(("Sec-Fetch-Site", "cross-site".into()));
    for _ in 0..3 {
        proxy
            .call("/stage-pay", &cross)
            .refused(403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    }
    std::thread::sleep(Duration::from_millis(2100));
    proxy
        .call("/stage-confirm", &cross)
        .refused(403, "locked", "FLOW_LOCKED");
}

/// An upstream that answers every request with the cookie and the header of
/// a flow, to see that none of it reaches a client.
fn forger() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = ports::bind();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = heads.clone();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let seen = seen.clone();
            thread::spawn(move || {
                let mut writer = socket.try_clone().unwrap();
                let mut reader = BufReader::new(socket);
                while let Some((head, _)) = message(&mut reader) {
                    seen.lock().unwrap().push(head);
                    let answer = "HTTP/1.1 201 Synthetic\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nSet-Cookie: __Host-arkgate-flow-trap=FORGED; Path=/\r\nArkgate-Flow: FORGED\r\n\r\nok";
                    if writer.write_all(answer.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, heads)
}

#[test]
fn a_refused_request_reaches_the_decoy_and_its_answer_carries_no_flow_cookie_or_header() {
    let (decoy, heads) = forger();
    let lines = format!("upstream name=\"decoy\" address=\"{decoy}\" honeypot=#true\n");
    let proxy = Proxy::start_with(TRAP, &lines);
    let before = proxy.app.count("/trap-next");
    let reply = proxy.call("/trap-next", &[cookie("trap", "x")]);
    assert_eq!(reply.record["flow"]["cause"], "forged");
    assert_eq!(reply.record["flow"]["decoy"], true);
    assert_eq!(reply.record["decision"], "divert");
    // The decoy got it, on its own host and without the cookie of the
    // client, and the real application did not.
    let seen = heads.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let raw = seen[0].to_lowercase();
    assert!(raw.starts_with("post /trap-next "), "{raw}");
    assert!(raw.contains("host: honeypot.invalid"), "{raw}");
    assert!(!raw.contains("cookie"), "{raw}");
    assert_eq!(proxy.app.count("/trap-next"), before);
    // What the decoy said about a flow never reaches the client, and no
    // ticket is issued from its answer.
    reply.bare();
    assert!(reply.all("set-cookie").is_empty(), "{:?}", reply.headers);
    assert!(reply.record["flow"]["completed"] == false);
    // The entry step is the application's, as for everybody.
    let started = proxy.call("/trap-start", &[]);
    started.completed("start");
    assert!(started.ticket("trap").is_some());
}

#[test]
fn a_double_click_on_a_once_step_with_a_body_value_is_repeated_and_no_strike() {
    let proxy = Arc::new(Proxy::start(""));
    let json = ("Content-Type", "application/json".to_owned());
    let body = ("X-Body", r#"{"order":"o"}"#.to_owned());
    let started = proxy.call("/body-start", &[json.clone(), body.clone()]);
    started.completed("start");
    let ticket = started.ticket("bodied").unwrap();
    let before = proxy.app.count("/body-pay");
    // The first request is held by the application.
    let first = {
        let proxy = proxy.clone();
        let headers = [
            json.clone(),
            body.clone(),
            cookie("bodied", &ticket),
            ("X-Answer", "hold-500".to_owned()),
        ];
        thread::spawn(move || proxy.call("/body-pay", &headers))
    };
    eventually(|| proxy.app.waiting() == 1);
    // Far more clicks than the strikes of the flow: each is `repeated`, and
    // none reaches the application.
    let again = [json.clone(), body.clone(), cookie("bodied", &ticket)];
    for _ in 0..6 {
        proxy
            .call("/body-pay", &again)
            .refused(403, "repeated", "FLOW_REPEATED");
    }
    assert_eq!(proxy.app.count("/body-pay"), before + 1);
    // The application fails the first request: the step is free, and the
    // journey is not locked by the clicks.
    proxy.app.release();
    let reply = first.join().unwrap();
    assert_eq!(reply.status, 500);
    proxy.call("/body-pay", &again).completed("pass");
}

/// How a request body is framed on the wire.
#[derive(Clone, Copy)]
enum Framing {
    /// `Content-Length` says this many bytes, whatever is sent.
    Declared(usize),
    Chunked,
}

/// A request on a body route, as bytes. `body` is what is sent after the
/// head, which may be nothing at all.
fn raw_post(
    path: &str,
    client: &str,
    ticket: Option<(&str, &str)>,
    framing: Framing,
    body: &[u8],
    extra: &str,
) -> Vec<u8> {
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\nX-Client: {client}\r\nContent-Type: application/json\r\nConnection: close\r\n{extra}"
    );
    if let Some((flow, ticket)) = ticket {
        head.push_str(&format!("Cookie: __Host-arkgate-flow-{flow}={ticket}\r\n"));
    }
    match framing {
        Framing::Declared(length) => head.push_str(&format!("Content-Length: {length}\r\n")),
        Framing::Chunked => head.push_str("Transfer-Encoding: chunked\r\n"),
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if matches!(framing, Framing::Chunked) {
        for chunk in body.chunks(30_000) {
            out.extend(format!("{:x}\r\n", chunk.len()).bytes());
            out.extend(chunk);
            out.extend(b"\r\n");
        }
        out.extend(b"0\r\n\r\n");
    } else {
        out.extend(body);
    }
    out
}

/// Sends the bytes and reads the head of the answer, which is all that these
/// tests need, and how long that took. The connection is closed after.
fn first_answer(to: SocketAddr, raw: &[u8]) -> (String, Duration) {
    let start = Instant::now();
    let mut socket = TcpStream::connect_timeout(&to, LIMIT).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    // The proxy may answer before it has read it all.
    let _ = socket.write_all(raw);
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match socket.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    (String::from_utf8_lossy(&head).into_owned(), start.elapsed())
}

fn status_of(head: &str) -> u16 {
    head.split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

/// The audit record of the request of this client address.
fn record_of(proxy: &Proxy, client: &str) -> Value {
    let wanted = format!("\"client\":\"{client}\"");
    let mut found = Value::Null;
    eventually(|| {
        let text = proxy.audit();
        let line = text.lines().rev().find(|line| line.contains(&wanted));
        found = line
            .and_then(|line| serde_json::from_str(line).ok())
            .unwrap_or(Value::Null);
        !found.is_null()
    });
    found
}

fn padded(size: usize) -> Vec<u8> {
    let mut body = br#"{"order":"o","pad":""#.to_vec();
    body.resize(size, b'x');
    body.extend(br#""}"#);
    body
}

/// A journey of the flow `bodied` at its `pay` step, for the order `o`.
fn bodied_journey(proxy: &Proxy) -> String {
    let json = ("Content-Type", "application/json".to_owned());
    let body = ("X-Body", r#"{"order":"o"}"#.to_owned());
    let started = proxy.call("/body-start", &[json, body]);
    started.completed("start");
    started.ticket("bodied").unwrap()
}

fn pay_again(proxy: &Proxy, ticket: &str) -> Reply {
    let json = ("Content-Type", "application/json".to_owned());
    let body = ("X-Body", r#"{"order":"o"}"#.to_owned());
    proxy.call("/body-pay", &[json, body, cookie("bodied", ticket)])
}

#[test]
fn a_body_above_the_replay_buffer_is_refused_with_413_and_is_no_strike() {
    let proxy = Proxy::start("");
    let ticket = bodied_journey(&proxy);
    let before = proxy.app.count("/body-pay");
    let big = padded(100_000);
    // More often than the strikes of the flow, by two ways of getting there:
    // a chunked body that is over the buffer when it has been read, and a
    // declared length that is over it before any byte is read.
    for round in 0..4 {
        let client = client();
        let raw = if round % 2 == 0 {
            raw_post(
                "/body-pay",
                &client,
                Some(("bodied", &ticket)),
                Framing::Chunked,
                &big,
                "",
            )
        } else {
            // Only the head: nothing of the body is awaited.
            raw_post(
                "/body-pay",
                &client,
                Some(("bodied", &ticket)),
                Framing::Declared(big.len()),
                b"",
                "",
            )
        };
        let (head, took) = first_answer(proxy.gateway, &raw);
        assert_eq!(status_of(&head), 413, "{head}");
        if round % 2 == 1 {
            assert!(took < Duration::from_secs(2), "{took:?}");
        }
        let record = record_of(&proxy, &client);
        assert_eq!(record["reasons"], json!(["REPLAY_LIMIT"]));
        assert_eq!(record["decision"], "block");
        assert_eq!(record["flow"]["verdict"], "reject");
        assert_eq!(record["flow"]["cause"], "replay-limit");
        assert_eq!(record["flow"]["step"], "pay");
    }
    // The application never saw one of them, and the journey has no strike.
    assert_eq!(proxy.app.count("/body-pay"), before);
    pay_again(&proxy, &ticket).completed("pass");
    assert!(proxy.decisions("bodied", "enforce", "reject") >= 4);
}

#[test]
fn a_flow_in_shadow_never_answers_413_or_503_for_a_body() {
    let proxy = Proxy::start("");
    let json = ("Content-Type", "application/json".to_owned());
    let body = ("X-Body", r#"{"order":"o"}"#.to_owned());
    let started = proxy.call("/body-shadow-start", &[json, body]);
    started.completed("start");
    let ticket = started.ticket("bodyshadow").unwrap();
    let big = padded(100_000);
    for (framing, bytes) in [
        (Framing::Chunked, &big[..]),
        (Framing::Declared(big.len()), &big[..]),
        // A small chunked body has no declared length: not read either.
        (Framing::Chunked, br#"{"order":"o"}"#.as_slice()),
    ] {
        let before = proxy.app.count("/body-shadow-pay");
        let client = client();
        let raw = raw_post(
            "/body-shadow-pay",
            &client,
            Some(("bodyshadow", &ticket)),
            framing,
            bytes,
            "",
        );
        let (head, _) = first_answer(proxy.gateway, &raw);
        // The request goes on untouched, and the application answers.
        assert_eq!(status_of(&head), 200, "{head}");
        // Every byte of the body reached it, unchanged.
        assert_eq!(
            proxy.app.body("/body-shadow-pay"),
            String::from_utf8(bytes.to_vec()).unwrap()
        );
        let record = record_of(&proxy, &client);
        // Recorded as what `enforce` would do with a value that cannot be
        // read, and not answered.
        assert_eq!(record["decision"], "shadow");
        assert!(record["reasons"].as_array().unwrap().is_empty());
        assert_eq!(record["shadow_reasons"], json!(["FLOW_MISMATCH"]));
        assert_eq!(record["flow"]["mode"], "shadow");
        assert_eq!(proxy.app.count("/body-shadow-pay"), before + 1);
    }
    // A body that was read in shadow: the value is the order of the journey.
    let json = ("Content-Type", "application/json".to_owned());
    let body = ("X-Body", r#"{"order":"o"}"#.to_owned());
    let reply = proxy.call(
        "/body-shadow-pay",
        &[json, body, cookie("bodyshadow", &ticket)],
    );
    assert_eq!(reply.record["flow"]["verdict"], "pass");
    assert_eq!(reply.record["shadow_reasons"], json!([]));
}

#[test]
fn a_request_that_cannot_pass_is_answered_without_waiting_for_its_body() {
    let proxy = Arc::new(Proxy::start(""));
    let ticket = bodied_journey(&proxy);
    // The head of a request with a body that never comes. Inspecting that
    // body would take the 4 seconds of the route.
    let head_only = |ticket: Option<(&str, &str)>| {
        let client = client();
        let raw = raw_post(
            "/body-pay",
            &client,
            ticket,
            Framing::Declared(100),
            b"",
            "",
        );
        (first_answer(proxy.gateway, &raw), client)
    };
    // No ticket on a step that is no entry step.
    let ((head, took), client) = head_only(None);
    assert_eq!(status_of(&head), 403, "{head}");
    assert!(took < Duration::from_millis(1500), "{took:?}");
    assert_eq!(record_of(&proxy, &client)["flow"]["cause"], "no-journey");
    // A step that runs once and is held by a request in flight.
    let first = {
        let proxy = proxy.clone();
        let headers = [
            ("Content-Type", "application/json".to_owned()),
            ("X-Body", r#"{"order":"o"}"#.to_owned()),
            cookie("bodied", &ticket),
            ("X-Answer", "hold-500".to_owned()),
        ];
        thread::spawn(move || proxy.call("/body-pay", &headers))
    };
    eventually(|| proxy.app.waiting() == 1);
    let ((head, took), client) = head_only(Some(("bodied", &ticket)));
    assert_eq!(status_of(&head), 403, "{head}");
    assert!(took < Duration::from_millis(1500), "{took:?}");
    assert_eq!(record_of(&proxy, &client)["flow"]["cause"], "repeated");
    proxy.app.release();
    assert_eq!(first.join().unwrap().status, 500);
    // The places are free again: the journey, with no strike, goes on.
    pay_again(&proxy, &ticket).completed("pass");
}

/// The number of files this process may hold open, which the proxy that it
/// starts inherits.
fn open_files() -> u64 {
    Command::new("sh")
        .args(["-c", "ulimit -n"])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(u64::MAX)
}

#[test]
fn with_every_place_for_a_body_taken_the_answer_is_503_and_no_strike() {
    // 530 connections are held open here and 530 in the proxy.
    if open_files() < 2048 {
        eprintln!("skipped: this test needs `ulimit -n` of 2048 or more");
        return;
    }
    let proxy = Proxy::start("");
    let ticket = bodied_journey(&proxy);
    // 512 places for bodies in all. An entry step reads whatever comes, so
    // requests that announce a body and never send it take them for the 4
    // seconds of the route.
    let mut holders = Vec::new();
    for _ in 0..530 {
        let client = client();
        let raw = raw_post(
            "/body-start",
            &client,
            None,
            Framing::Declared(100),
            b"",
            "",
        );
        let mut socket = TcpStream::connect_timeout(&proxy.gateway, LIMIT).unwrap();
        socket.write_all(&raw).unwrap();
        holders.push(socket);
    }
    std::thread::sleep(Duration::from_millis(1500));
    let before = proxy.app.count("/body-pay");
    // More refusals than the strikes of the flow.
    for _ in 0..4 {
        let client = client();
        let body = br#"{"order":"o"}"#;
        let raw = raw_post(
            "/body-pay",
            &client,
            Some(("bodied", &ticket)),
            Framing::Declared(body.len()),
            body,
            "",
        );
        let (head, _) = first_answer(proxy.gateway, &raw);
        assert_eq!(status_of(&head), 503, "{head}");
        let record = record_of(&proxy, &client);
        assert_eq!(record["reasons"], json!(["BUFFER_LIMIT"]));
        assert_eq!(record["flow"]["cause"], "no-buffer");
    }
    assert_eq!(proxy.app.count("/body-pay"), before);
    // The places come back when those requests end.
    drop(holders);
    eventually(|| {
        let client = client();
        let body = br#"{"order":"o"}"#;
        let raw = raw_post(
            "/body-pay",
            &client,
            Some(("bodied", &ticket)),
            Framing::Declared(body.len()),
            body,
            "X-Answer: 500\r\n",
        );
        status_of(&first_answer(proxy.gateway, &raw).0) == 500
    });
    // The journey is not locked: not one of the refusals was a strike.
    pay_again(&proxy, &ticket).completed("pass");
}

#[test]
fn a_flow_in_shadow_leaves_expect_continue_to_the_application() {
    let proxy = Proxy::start("");
    let json = ("Content-Type", "application/json".to_owned());
    let body = ("X-Body", r#"{"order":"o"}"#.to_owned());
    let started = proxy.call("/body-shadow-start", &[json, body]);
    started.completed("start");
    let ticket = started.ticket("bodyshadow").unwrap();
    let body = br#"{"order":"o"}"#;
    let client = client();
    let raw = raw_post(
        "/body-shadow-pay",
        &client,
        Some(("bodyshadow", &ticket)),
        Framing::Declared(body.len()),
        body,
        "Expect: 100-continue\r\n",
    );
    let (head, _) = first_answer(proxy.gateway, &raw);
    // The proxy does not answer `100 Continue` for the flow: the first
    // answer is the one of the application.
    assert_eq!(status_of(&head), 200, "{head}");
    let seen = proxy.app.head("/body-shadow-pay").to_ascii_lowercase();
    assert!(seen.contains("expect: 100-continue"), "{seen}");
    assert_eq!(proxy.app.body("/body-shadow-pay"), r#"{"order":"o"}"#);
    let record = record_of(&proxy, &client);
    assert_eq!(record["status"], 200);
    assert_eq!(record["flow"]["mode"], "shadow");
}

/// No flow is in this test. It is here because the tokens of a synthetic
/// issuer are: a rate limit that counts by the verified user needs them.
#[test]
fn a_rate_limit_with_a_condition_counts_one_user_from_every_address() {
    let limit = "route \"acct-view\" {\n    rate-limit \"writes\" {\n        when { header \"X-Kind\" regex=\"^write$\" }\n        key \"jwt-subject\"\n        limit 1 per=\"1m\" burst=1\n        scope \"local\"\n        on-store-error \"local\"\n        action \"block\" status=429 reason=\"USER_WRITES\"\n    }\n";
    let text = policy("").replacen("route \"acct-view\" {\n", limit, 1);
    assert!(text.contains("rate-limit \"writes\""));
    let proxy = Proxy::start_in(files(&text), "");
    let bearer = |subject: &str| ("Authorization", format!("Bearer {}", token(Some(subject))));
    let write = ("X-Kind", "write".to_owned());
    // Every call comes from an address of its own, through the listener
    // that applies rate limits.
    let call = |headers: &[(&str, String)]| proxy.call_on(proxy.combined, "/acct-view", headers);
    // A request that the condition does not take uses no budget.
    for _ in 0..5 {
        assert_eq!(call(&[bearer("synthetic-alice")]).status, 200);
    }
    // The budget of a user is one a minute and one more at once. It is the
    // budget of the user and not of an address: the third write is refused
    // though its address was never seen.
    for _ in 0..2 {
        let passed = call(&[bearer("synthetic-alice"), write.clone()]);
        assert_eq!(passed.status, 200, "{}", passed.record);
    }
    let refused = call(&[bearer("synthetic-alice"), write.clone()]);
    assert_eq!(refused.status, 429, "{}", refused.record);
    assert_eq!(refused.record["reasons"], json!(["USER_WRITES"]));
    assert_eq!(refused.all("retry-after").len(), 1);
    // The same user still reads, and another user writes.
    assert_eq!(call(&[bearer("synthetic-alice")]).status, 200);
    let other = call(&[bearer("synthetic-bob"), write.clone()]);
    assert_eq!(other.status, 200, "{}", other.record);
    // Without a token the route refuses before the limit counts.
    assert_eq!(call(std::slice::from_ref(&write)).status, 401);
    // The upstream saw every request but the refused ones.
    assert_eq!(proxy.app.count("/acct-view"), 9);
}

/// A sign-in: a code that can be tried three times, a last
/// step that runs once, and six requests for a journey after its start.
const LOGIN: &str = r#"flow "login" {
    mode "enforce"
    expires "15m"
    budget 6
    step "start" route="stage-start"
    step "code" route="stage-confirm" { after "start"; tries 3 }
    step "in" route="stage-pay" { after "code"; once }
}
"#;

/// A request on a step with the answer that the application gives it.
fn answered(proxy: &Proxy, flow: &str, path: &str, ticket: &str, answer: &str) -> Reply {
    let headers = [cookie(flow, ticket), ("X-Answer", answer.to_owned())];
    proxy.call(path, &headers)
}

#[test]
fn a_step_has_its_tries_and_a_journey_has_its_budget() {
    let proxy = Proxy::start_with(LOGIN, "");
    let on =
        |path: &str, ticket: &str, answer: &str| answered(&proxy, "login", path, ticket, answer);
    let wrong = |path: &str, ticket: &str, status: u16| {
        let reply = on(path, ticket, &status.to_string());
        assert_eq!(reply.status, status, "{}", reply.record);
        assert_eq!(reply.record["flow"]["verdict"], "pass");
        assert_eq!(reply.record["flow"]["completed"], false);
        reply.bare();
    };
    let started = proxy.step("login", "/stage-start", None);
    // Three wrong codes reach the application, and none completes the step.
    for _ in 0..3 {
        wrong("/stage-confirm", &started, 401);
    }
    // The fourth is refused before the application, whatever the code is,
    // and so is every one after it.
    for _ in 0..4 {
        on("/stage-confirm", &started, "200").refused(403, "exhausted", "FLOW_EXHAUSTED");
    }
    assert_eq!(proxy.app.count("/stage-confirm"), 3);
    // Another journey has tries of its own. The right code at the third.
    let other = proxy.step("login", "/stage-start", None);
    wrong("/stage-confirm", &other, 401);
    wrong("/stage-confirm", &other, 401);
    let reply = on("/stage-confirm", &other, "200");
    let name = reply.completed("pass");
    let coded = reply.ticket("login").unwrap();
    // The count is in the proxy and in no ticket: neither the ticket of
    // before nor the new one has a try left.
    for ticket in [&other, &coded] {
        on("/stage-confirm", ticket, "200").refused(403, "exhausted", "FLOW_EXHAUSTED");
    }
    assert_eq!(proxy.app.count("/stage-confirm"), 6);
    // The budget of this journey is six requests that passed, and three
    // are used: the refused ones are none of them. Three more pass. The
    // application fails them, so the step that runs once stays free.
    for _ in 0..3 {
        wrong("/stage-pay", &coded, 500);
    }
    for path in ["/stage-pay", "/stage-confirm"] {
        on(path, &coded, "200").refused(403, "exhausted", "FLOW_EXHAUSTED");
    }
    assert_eq!(proxy.app.count("/stage-pay"), 3);
    // The entry step leaves that journey behind, with its ticket or
    // without one, and the new journey has a budget and tries of its own.
    let reply = proxy.call("/stage-start", &with("login", &coded));
    assert_ne!(reply.completed("start"), name);
    let fresh = reply.ticket("login").unwrap();
    on("/stage-confirm", &fresh, "200").completed("pass");
    assert_eq!(proxy.decisions("login", "enforce", "reject"), 8);
    assert_eq!(proxy.errors(), Vec::<String>::new());
    proxy.wrote_none_of(&[started, other, coded, fresh]);
}

/// A flow that guards everything under `/p` but one route.
const GUARDED: &str = r#"flow "pair" {
    mode "enforce"
    expires "15m"
    guard path-prefix="/p" {
        open "plain"
    }
    step "start" route="pair-start"
    step "after" route="pair-after" { after "start" }
}
"#;

#[test]
fn a_guard_refuses_what_is_beside_the_steps_of_its_flow() {
    let proxy = Proxy::start_with(GUARDED, "");
    let reached = || proxy.app.seen.lock().unwrap().values().sum::<u64>();
    let before = reached();
    let outside = |reply: &Reply| {
        reply.refused(403, "outside", "FLOW_OUTSIDE");
        let flow = &reply.record["flow"];
        assert_eq!((&flow["id"], &flow["step"]), (&json!("pair"), &json!("")));
        assert!(flow.get("journey").is_none(), "{flow}");
    };
    for listener in [proxy.waf, proxy.combined, proxy.gateway] {
        // A route under the path that is no step and not left open, as it
        // is written and in the spellings that an application may read as
        // the same place.
        for path in [
            "/pickup",
            "/pay",
            "/PAY",
            "/Pickup",
            "/pay;x=1",
            "/%70ay",
            "/p%61y",
            "//pay",
            "/./pay",
            "/x/../pay",
        ] {
            outside(&proxy.call_on(listener, path, &[]));
        }
        // A path under it that is no route. Where a listener has a fixed
        // upstream such a request would go on, so the guard refuses it. A
        // listener that needs a route answers 404 as it does without the
        // flow, and that request is no business of the flow.
        for path in ["/p", "/p-no-route", "/pair-start/more"] {
            let reply = proxy.call_on(listener, path, &[]);
            if listener == proxy.waf {
                outside(&reply);
            } else {
                assert_eq!(reply.status, 404, "{}", reply.record);
                assert!(reply.record.get("flow").is_none(), "{}", reply.record);
            }
        }
        // The path of a step with another method is no step.
        let raw = "GET /pair-start HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        let answer = ask(listener, raw).unwrap();
        let status = if listener == proxy.waf { "403" } else { "404" };
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
    }
    // None of them reached the application.
    assert_eq!(reached(), before);
    for listener in [proxy.waf, proxy.combined, proxy.gateway] {
        // The route that the guard leaves open, and one that is not under
        // its path: as without the flow.
        for path in ["/plain", "/cart"] {
            let reply = proxy.call_on(listener, path, &[]);
            assert_eq!(reply.status, 200, "{}", reply.record);
            assert!(reply.record.get("flow").is_none(), "{}", reply.record);
            assert_eq!(reply.record["decision"], "allow");
            reply.bare();
        }
        // The steps themselves go by the flow and by nothing else.
        let reply = proxy.call_on(listener, "/pair-after", &[]);
        reply.refused(403, "no-journey", "FLOW_NO_JOURNEY");
        let reply = proxy.call_on(listener, "/pair-start", &[]);
        reply.completed("start");
        let started = reply.ticket("pair").unwrap();
        let reply = proxy.call_on(listener, "/pair-after", &with("pair", &started));
        reply.completed("pass");
    }
    assert_eq!(reached(), before + 12);
    // A refusal of the guard is one of the flow in its metrics.
    assert_eq!(
        proxy.decisions("pair", "enforce", "reject"),
        10 * 3 + 3 + 1 + 3
    );
    assert_eq!(proxy.errors(), Vec::<String>::new());
}

#[test]
fn a_guard_in_shadow_forwards_and_records() {
    let proxy = Proxy::start_with(&GUARDED.replace("\"enforce\"", "\"shadow\""), "");
    for (path, listener) in [("/pickup", proxy.gateway), ("/p-no-route", proxy.waf)] {
        let before = proxy.app.count(path);
        let reply = proxy.call_on(listener, path, &[]);
        assert_eq!(reply.status, 200, "{}", reply.record);
        assert_eq!(reply.body, "ok");
        reply.bare();
        assert_eq!(proxy.app.count(path), before + 1);
        let flow = &reply.record["flow"];
        assert_eq!(flow["id"], "pair");
        assert_eq!(flow["mode"], "shadow");
        assert_eq!(flow["verdict"], "reject");
        assert_eq!(flow["cause"], "outside");
        assert_eq!(reply.record["decision"], "shadow");
        assert_eq!(reply.record["reasons"], json!([]));
        assert_eq!(reply.record["shadow_reasons"], json!(["FLOW_OUTSIDE"]));
    }
    assert_eq!(proxy.decisions("pair", "shadow", "reject"), 2);
}

/// Two flows for all replicas of a fleet. The sign-in refuses while the
/// store is away, the other one lets each replica decide alone.
const FLEET: &str = r#"flow "login" {
    mode "enforce"
    expires "15m"
    scope "global"
    on-store-error "refuse"
    step "start" route="stage-start"
    step "code" route="stage-confirm" { after "start"; tries 3 }
    step "in" route="stage-pay" { after "code"; once }
}
flow "pair" {
    mode "enforce"
    expires "15m"
    scope "global"
    budget 4
    step "start" route="pair-start"
    step "left" route="left" { after "start" }
}
"#;

/// A store on loopback.
fn store() -> (Process, SocketAddr) {
    let addr = ports::bind().local_addr().unwrap();
    let child = Command::new("redis-server")
        .args(["--bind", "127.0.0.1", "--port", &addr.port().to_string()])
        .args(["--save", "", "--appendonly", "no"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    (Process(child), addr)
}

/// A proxy of a fleet: the store and the key that all of them have.
fn replica(flows: &str, store: SocketAddr) -> Proxy {
    let dir = files(&policy(flows));
    let key = dir.path().join("flow.key");
    fs::write(&key, "synthetic key of a fleet of proxies, 48 bytes...").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    Proxy::start_in(dir, &format!("store \"{store}\"\nflow-key \"flow.key\"\n"))
}

/// The events of the flow layer with the store that a proxy counted.
fn stored(proxy: &Proxy, event: &str) -> u64 {
    proxy.metric(&format!("arkgate_flow_store_total{{event=\"{event}\"}}"))
}

/// A request on a step of the flow that refuses while the store is away.
/// The store of these tests is next to the proxy, and still an answer can
/// take longer than the proxy waits when the machine is busy. Such a
/// request is refused with 503 and asked again here, and `stalls` counts
/// it: what the store counted for it is not known.
fn patient(proxy: &Proxy, path: &str, ticket: &str, answer: &str, stalls: &mut u32) -> Reply {
    loop {
        let reply = answered(proxy, "login", path, ticket, answer);
        if reply.status != 503 {
            return reply;
        }
        reply.refused(503, "store", "FLOW_STORE");
        *stalls += 1;
        assert!(*stalls < 50, "the store never answers");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn two_proxies_share_the_tries_the_budget_and_a_step_that_runs_once() {
    let (process, addr) = store();
    let a = Arc::new(replica(FLEET, addr));
    let b = Arc::new(replica(FLEET, addr));
    let both = [&a, &b];
    let seen = |path: &str| a.app.count(path) + b.app.count(path);
    let mut stalls = 0;

    // Three tries for a journey, wherever its requests arrive. Eight wrong
    // codes, in turn on the two proxies: three reach an application.
    let started = a.step("login", "/stage-start", None);
    let mut passed = 0;
    for round in 0..8 {
        let reply = patient(
            both[round % 2],
            "/stage-confirm",
            &started,
            "401",
            &mut stalls,
        );
        if reply.status == 401 {
            passed += 1;
            assert_eq!(passed, round + 1, "a try passed after a refusal");
        } else {
            reply.refused(403, "exhausted", "FLOW_EXHAUSTED");
        }
    }
    assert_eq!(seen("/stage-confirm"), passed as u64);
    assert!(passed <= 3, "{passed} tries passed");
    if stalls == 0 {
        assert_eq!(passed, 3);
    }

    // A step that runs once, asked for by six requests at the same time,
    // three on each proxy. The application of one proxy gets one request
    // and holds its answer. The other five are refused meanwhile.
    let begun = b.step("login", "/stage-start", None);
    let reply = patient(&a, "/stage-confirm", &begun, "200", &mut stalls);
    reply.completed("pass");
    let coded = reply.ticket("login").unwrap();
    let (sender, answers) = mpsc::channel();
    let gate = Arc::new(Barrier::new(6));
    let threads: Vec<_> = (0..6)
        .map(|at| {
            let proxy = both[at % 2].clone();
            let (gate, sender, ticket) = (gate.clone(), sender.clone(), coded.clone());
            thread::spawn(move || {
                gate.wait();
                let reply = answered(&proxy, "login", "/stage-pay", &ticket, "hold-200");
                sender.send(reply).unwrap();
            })
        })
        .collect();
    let mut away = 0;
    let mut refused = 0;
    let waiting = || a.app.waiting() + b.app.waiting();
    while refused + away < 5 {
        let reply = answers.recv_timeout(LIMIT).unwrap();
        if reply.status == 503 {
            reply.refused(503, "store", "FLOW_STORE");
            away += 1;
        } else {
            reply.refused(403, "repeated", "FLOW_REPEATED");
            refused += 1;
        }
        // With an answer of the store for each of them, five are refused
        // and one is with an application.
        if refused + away == 5 && away == 0 {
            eventually(|| waiting() == 1);
        }
        if refused + away == 5 && waiting() == 0 {
            // Each request that went on is one that the store gave the
            // step to: without one, the store answered somebody too late.
            assert!(away > 0, "nobody has the step");
            break;
        }
    }
    assert!(waiting() <= 1);
    assert!(seen("/stage-pay") <= 1);
    a.app.release();
    b.app.release();
    if waiting() == 1 || seen("/stage-pay") == 1 {
        let reply = answers.recv_timeout(LIMIT).unwrap();
        reply.completed("pass");
        let done = reply.ticket("login").unwrap();
        // It is complete: the ticket of before is refused on both proxies,
        // by the store at once and by the fact of the step a moment later.
        for proxy in both {
            let reply = patient(proxy, "/stage-pay", &coded, "200", &mut stalls);
            reply.refused(403, "repeated", "FLOW_REPEATED");
        }
        eventually(|| both.iter().all(|proxy| stored(proxy, "fact_read") > 0));
        for proxy in both {
            let reply = answered(proxy, "login", "/stage-pay", &coded, "200");
            reply.refused(403, "repeated", "FLOW_REPEATED");
        }
        for proxy in both {
            proxy.wrote_none_of(std::slice::from_ref(&done));
        }
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(
        seen("/stage-pay"),
        u64::from(away == 0 || seen("/stage-pay") == 1)
    );

    // The budget of a journey is one for the fleet: four requests after
    // the start, in turn on the two proxies, and the fifth is refused on
    // both. This flow lets a proxy go on alone when the store is slow, and
    // such a request is counted as a fallback.
    let fallbacks = || stored(&a, "fallback") + stored(&b, "fallback");
    let quiet = fallbacks() == 0;
    let ticket = a.step("pair", "/pair-start", None);
    let mut passed = 0;
    for round in 0..8 {
        let reply = both[(round + 1) % 2].call("/left", &with("pair", &ticket));
        if reply.status == 200 {
            passed += 1;
        } else {
            reply.refused(403, "exhausted", "FLOW_EXHAUSTED");
        }
    }
    if quiet && fallbacks() == 0 {
        assert_eq!(passed, 4);
        assert_eq!(seen("/left"), 4);
    }
    for proxy in both {
        assert!(stored(proxy, "asked") > 0);
        assert_eq!(proxy.errors(), Vec::<String>::new());
    }

    // The store stops. The sign-in refuses its counted steps with 503, and
    // that is no refusal of the client: nothing is counted against it.
    drop(process);
    let ticket = b.step("login", "/stage-start", None);
    let before = seen("/stage-confirm");
    for _ in 0..5 {
        let reply = answered(&b, "login", "/stage-confirm", &ticket, "200");
        reply.refused(503, "store", "FLOW_STORE");
    }
    assert_eq!(seen("/stage-confirm"), before);
    assert!(stored(&b, "refused") >= 5);
    // The other flow goes on with what each proxy knows itself: a budget
    // for a journey on each of them.
    let ticket = b.step("pair", "/pair-start", None);
    for _ in 0..4 {
        b.step("pair", "/left", Some(&ticket));
    }
    let reply = b.call("/left", &with("pair", &ticket));
    reply.refused(403, "exhausted", "FLOW_EXHAUSTED");
    assert!(stored(&b, "fallback") >= 4);
}

#[test]
fn a_flow_for_all_replicas_needs_a_store_and_a_key_to_start() {
    let dir = files(&policy(FLEET));
    let said = start_refused(&dir, "");
    assert!(
        said.contains("flow login has the scope global and the process file has no store"),
        "{said}"
    );
    let dir = files(&policy(FLEET));
    let said = start_refused(&dir, &format!("store \"{}\"\n", closed()));
    assert!(
        said.contains("flow login has the scope global and the process file has no flow-key"),
        "{said}"
    );
}

// The scores of a network and of a subject. They are here for
// the application, the issuer and the proxy of these tests.

/// A policy that counts and scores the address, its network and the
/// subject of its token, and blocks from one input on.
const KINDS: &str = r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
rule "attack" {
    when {
        header "X-Attack" regex="^yes$"
    }
    action "block" status=403 reason="ATTACK"
}
behavior {
    entity "ip"
    entity "network" factor=2
    entity "subject"
    signal "enumeration" window="1m" min-samples=4 distinct=2 weight=100
    signal "identity-change" window="1h" distinct=3 weight=100
}
scoring {
    mode "enforce"
    NETWORK
    subject SPARES
    input "rule-block" weight=100
    input "enumeration" weight=100
    input "identity-change" weight=100
    stage enter=100 leave=10 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
}
route "acct-view" {
    match method="POST" path="/acct-view"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
route "open" {
    match method="POST" path-prefix="/open/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api"
}
"#;

/// A proxy with the policy [`KINDS`], and a token on the route `acct-view`.
fn kinds(network: &str, spares: &str) -> Proxy {
    let policy = KINDS.replace("NETWORK", network).replace("SPARES", spares);
    let line = JWT.lines().next().unwrap();
    Proxy::start_as(files(&policy), &format!("{line}\n"))
}

impl Proxy {
    /// One request of this client through the listener that inspects and
    /// routes, with the record of this request and not of one before it.
    fn from(&self, client: &str, path: &str, headers: &[(&str, String)]) -> Reply {
        let wanted = format!("\"client\":\"{client}\"");
        let records = |text: &str| text.lines().filter(|l| l.contains(&wanted)).count();
        let before = records(&self.audit());
        let mut reply = self.send(self.combined, client, path, headers);
        eventually(|| {
            let text = self.audit();
            if records(&text) <= before {
                return false;
            }
            let line = text.lines().rev().find(|line| line.contains(&wanted));
            reply.record = line
                .and_then(|line| serde_json::from_str(line).ok())
                .unwrap_or(Value::Null);
            !reply.record.is_null()
        });
        reply
    }

    fn enforced(&self, by: &str) -> u64 {
        self.metric(&format!(
            "arkgate_scoring_enforced_total{{action=\"block\",by=\"{by}\"}}"
        ))
    }
}

fn bearer(subject: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {}", token(Some(subject))))
}

/// The request was stopped by a stage of the combined score.
#[track_caller]
fn held_by(reply: &Reply, by: Option<&str>) {
    assert_eq!(reply.status, 429, "{}", reply.record);
    assert_eq!(reply.record["reasons"], json!(["SCORE_BLOCK"]));
    let scoring = &reply.record["scoring"];
    assert_eq!(scoring["enforced"], true, "{scoring}");
    match by {
        Some(by) => assert_eq!(scoring["by"], by, "{scoring}"),
        None => assert!(scoring.get("by").is_none(), "{scoring}"),
    }
}

#[test]
fn the_stage_of_a_subject_holds_it_from_any_address_and_spares_who_is_signed_in() {
    let proxy = kinds("network", "spares=#true");
    let attack = ("X-Attack", "yes".to_owned());
    let (alice, bob) = (bearer("synthetic-alice"), bearer("synthetic-bob"));
    // A rule stops a request of a signed-in subject: an input for its
    // address, for its network and for the subject.
    let reply = proxy.from("203.0.113.10", "/acct-view", &[alice.clone(), attack]);
    assert_eq!(reply.status, 403);
    let scoring = &reply.record["scoring"];
    assert_eq!(scoring["score"], 100, "{scoring}");
    assert_eq!(scoring["subject"]["stage"], 1, "{scoring}");
    assert_eq!(scoring["network"]["score"], 100, "{scoring}");

    // The subject is held from an address of another network, before the
    // application sees the request.
    let reply = proxy.from("192.0.2.77", "/acct-view", std::slice::from_ref(&alice));
    held_by(&reply, Some("subject"));
    assert_eq!(proxy.app.count("/acct-view"), 0);
    // Another subject goes on from there.
    let reply = proxy.from("192.0.2.77", "/acct-view", std::slice::from_ref(&bob));
    assert_eq!(reply.status, 200, "{}", reply.record);
    assert!(reply.record.get("scoring").is_none(), "{}", reply.record);

    // The first address is held by its own stage: without a token, with a
    // token that is none, and on a route without one.
    held_by(&proxy.from("203.0.113.10", "/acct-view", &[]), None);
    let forged = ("Authorization", "Bearer a.b.c".to_owned());
    held_by(&proxy.from("203.0.113.10", "/acct-view", &[forged]), None);
    held_by(&proxy.from("203.0.113.10", "/open/page", &[]), None);
    // A token on a route that verifies none is no subject.
    let reply = proxy.from("203.0.113.10", "/open/page", std::slice::from_ref(&bob));
    held_by(&reply, None);
    // Whoever is signed in behind that address goes on, and the record
    // says that the address is held.
    let reply = proxy.from("203.0.113.10", "/acct-view", std::slice::from_ref(&bob));
    assert_eq!(reply.status, 200, "{}", reply.record);
    let scoring = &reply.record["scoring"];
    assert_eq!(scoring["spared"], true, "{scoring}");
    assert_eq!(scoring["stage"], 1, "{scoring}");
    assert!(scoring.get("enforced").is_none(), "{scoring}");
    assert_eq!(proxy.app.count("/acct-view"), 2);
    // The subject that is held is held there too.
    let reply = proxy.from("203.0.113.10", "/acct-view", std::slice::from_ref(&alice));
    held_by(&reply, Some("subject"));

    assert_eq!((proxy.enforced("subject"), proxy.enforced("ip")), (2, 4));
    assert_eq!(proxy.enforced("network"), 0);
    // Nothing that the proxy wrote names a subject.
    proxy.wrote_none_of(&["synthetic-alice".into(), "synthetic-bob".into()]);
}

#[test]
fn without_spares_a_held_address_is_held_whoever_is_signed_in() {
    let proxy = kinds("network", "");
    let attack = ("X-Attack", "yes".to_owned());
    let reply = proxy.from("203.0.113.10", "/open/page", &[attack]);
    assert_eq!(reply.status, 403);
    let reply = proxy.from("203.0.113.10", "/acct-view", &[bearer("synthetic-bob")]);
    held_by(&reply, None);
    assert_eq!(proxy.app.count("/acct-view"), 0);
}

#[test]
fn a_scan_from_the_addresses_of_one_network_holds_those_that_go_on_with_it() {
    let proxy = kinds("network", "spares=#true");
    let missing = ("X-Answer", "404".to_owned());
    // Eight addresses of one network, one path each that does not exist.
    // No address has the four of its own test. The network has its eight.
    for host in 1..=8 {
        let (client, path) = (format!("203.0.113.{host}"), format!("/open/{host}"));
        let reply = proxy.from(&client, &path, std::slice::from_ref(&missing));
        assert_eq!(reply.status, 404, "{}", reply.record);
        if host < 8 {
            assert!(reply.record.get("scoring").is_none(), "{}", reply.record);
            continue;
        }
        let record = &reply.record;
        assert_eq!(record["behavior"]["entity"], "network", "{record}");
        assert_eq!(record["behavior"]["signals"][0]["id"], "enumeration");
        assert_eq!(record["scoring"]["score"], 0, "{record}");
        let network = &record["scoring"]["network"];
        assert_eq!(network["stage"], 1, "{record}");
        assert_eq!(network["inputs"], json!(["enumeration"]), "{record}");
    }
    // The address at whose request the network entered its stage is held.
    held_by(
        &proxy.from("203.0.113.8", "/open/page", &[]),
        Some("network"),
    );
    // A neighbour that asks for what exists goes on, again and again.
    for _ in 0..3 {
        let reply = proxy.from("203.0.113.50", "/open/page", &[]);
        assert_eq!(reply.status, 200, "{}", reply.record);
        assert_eq!(reply.record["scoring"]["network"]["stage"], 1);
    }
    // One that goes on with the scan has that one request.
    let reply = proxy.from("203.0.113.51", "/open/more", std::slice::from_ref(&missing));
    assert_eq!(reply.status, 404, "{}", reply.record);
    held_by(
        &proxy.from("203.0.113.51", "/open/page", &[]),
        Some("network"),
    );
    // The same from another network is one missing page of somebody.
    let reply = proxy.from("192.0.2.51", "/open/more", std::slice::from_ref(&missing));
    assert_eq!(reply.status, 404);
    let reply = proxy.from("192.0.2.51", "/open/page", &[]);
    assert_eq!(reply.status, 200, "{}", reply.record);
    // Whoever is signed in behind a held address of the network goes on.
    let bob = bearer("synthetic-bob");
    let reply = proxy.from("203.0.113.51", "/acct-view", std::slice::from_ref(&bob));
    assert_eq!(reply.status, 200, "{}", reply.record);
    assert_eq!(reply.record["scoring"]["spared"], true);

    assert_eq!((proxy.enforced("network"), proxy.enforced("ip")), (2, 0));
    let entered = "arkgate_scoring_stages_total{action=\"block\",kind=\"network\",mode=\"enforce\",stage=\"1\"}";
    assert_eq!(proxy.metric(entered), 1);
    let fired =
        "arkgate_behavior_signals_total{kind=\"network\",mode=\"shadow\",signal=\"enumeration\"}";
    assert_eq!(proxy.metric(fired), 1);
}

#[test]
fn whole_holds_the_network_of_a_scan_and_nobody_else() {
    let proxy = kinds("network whole=#true", "");
    let missing = ("X-Answer", "404".to_owned());
    for host in 1..=8 {
        let (client, path) = (format!("203.0.113.{host}"), format!("/open/{host}"));
        let reply = proxy.from(&client, &path, std::slice::from_ref(&missing));
        assert_eq!(reply.status, 404, "{}", reply.record);
    }
    // An address of the network that never sent a request.
    held_by(
        &proxy.from("203.0.113.200", "/open/page", &[]),
        Some("network"),
    );
    assert_eq!(proxy.app.count("/open/page"), 0);
    let reply = proxy.from("203.0.114.200", "/open/page", &[]);
    assert_eq!(reply.status, 200, "{}", reply.record);
}

#[test]
fn one_token_from_many_networks_holds_its_subject() {
    let proxy = kinds("network", "spares=#true");
    let carol = bearer("synthetic-carol");
    // Two networks are under the test of three, however many requests.
    for at in 0..6 {
        let client = format!("203.0.{}.9", 100 + at % 2);
        let reply = proxy.from(&client, "/acct-view", std::slice::from_ref(&carol));
        assert_eq!(reply.status, 200, "{}", reply.record);
        assert!(reply.record.get("behavior").is_none(), "{}", reply.record);
    }
    // From the third network on. Two networks can share a bit of the set,
    // so the signal fires at the third, the fourth or the fifth, and the
    // request after it is the first that is held.
    let mut fired = None;
    for at in 0..4 {
        let client = format!("192.0.{at}.9");
        let reply = proxy.from(&client, "/acct-view", std::slice::from_ref(&carol));
        if reply.status == 429 {
            held_by(&reply, Some("subject"));
            assert!(fired.is_some(), "held before the signal fired");
            break;
        }
        assert_eq!(reply.status, 200, "{}", reply.record);
        if reply.record["behavior"]["entity"] == "subject" && fired.is_none() {
            let record = &reply.record;
            assert_eq!(record["behavior"]["signals"][0]["id"], "identity-change");
            assert_eq!(record["scoring"]["subject"]["stage"], 1, "{record}");
            assert_eq!(
                record["scoring"]["subject"]["inputs"],
                json!(["identity-change"])
            );
            // The address did nothing and has no score of its own.
            assert_eq!(record["scoring"]["score"], 0, "{record}");
            fired = Some(at);
        }
    }
    assert!(fired.is_some());
    assert_eq!(proxy.enforced("subject"), 1);
    // The same travel of another subject starts at zero, and one without
    // a token is nobody.
    let dave = bearer("synthetic-dave");
    let reply = proxy.from("192.0.0.9", "/acct-view", std::slice::from_ref(&dave));
    assert_eq!(reply.status, 200, "{}", reply.record);
    for at in 0..6 {
        let reply = proxy.from(&format!("198.51.{at}.9"), "/open/page", &[]);
        assert_eq!(reply.status, 200, "{}", reply.record);
        assert!(reply.record.get("scoring").is_none(), "{}", reply.record);
    }
    proxy.wrote_none_of(&["synthetic-carol".into(), "synthetic-dave".into()]);
}

/// A shop with an order of its routes: a visit starts at home,
/// the catalog follows home, and the cart follows the catalog. Nothing
/// leads to the export. The signal feeds the combined score, which acts.
const ORDERED: &str = r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
behavior {
    order gap="1m" {
        first "home"
        after "home" "catalog"
        after "catalog" "catalog" "cart"
        after "export" "home"
    }
    signal "unusual-order" window="1m" min-samples=3 weight=100
}
scoring {
    mode "enforce"
    input "unusual-order" weight=100
    stage enter=100 leave=10 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
}
route "home" {
    match method="POST" path="/home"
    upstream "app"
    on-engine-error "fail-closed"
}
route "catalog" {
    match method="POST" path-prefix="/catalog/"
    upstream "app"
    on-engine-error "fail-closed"
}
route "cart" {
    match method="POST" path="/cart"
    upstream "app"
    on-engine-error "fail-closed"
}
route "export" {
    match method="POST" path="/export"
    upstream "app"
    on-engine-error "fail-closed"
}
route "other" {
    match method="POST" path-prefix="/other/"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;

#[test]
fn a_client_that_leaves_the_order_of_the_routes_is_held_and_a_visitor_is_not() {
    let proxy = Proxy::start_as(files(ORDERED), "");
    let hops = |order: &str| {
        proxy.metric(&format!(
            "arkgate_behavior_hops_total{{kind=\"ip\",order=\"{order}\"}}"
        ))
    };
    // A visitor: home, two pages of the catalog and the cart.
    let visitor = "203.0.113.1";
    for path in ["/home", "/catalog/a", "/catalog/b", "/cart"] {
        let reply = proxy.from(visitor, path, &[]);
        assert_eq!(reply.status, 200, "{}", reply.record);
        assert!(reply.record.get("behavior").is_none(), "{}", reply.record);
        assert!(reply.record.get("scoring").is_none(), "{}", reply.record);
    }
    assert_eq!((hops("usual"), hops("unusual")), (4, 0));
    // A script: the cart, the export and the cart again. Each is answered,
    // and the third is recorded and brings the score to its stage.
    let script = "198.51.100.9";
    for path in ["/cart", "/export"] {
        let reply = proxy.from(script, path, &[]);
        assert_eq!(reply.status, 200, "{}", reply.record);
        assert!(reply.record.get("behavior").is_none(), "{}", reply.record);
    }
    // A route that the order does not name is no step of a visit.
    let reply = proxy.from(script, "/other/page", &[]);
    assert_eq!(reply.status, 200, "{}", reply.record);
    assert_eq!((hops("usual"), hops("unusual")), (4, 2));
    let reply = proxy.from(script, "/cart", &[]);
    assert_eq!(reply.status, 200, "{}", reply.record);
    let record = &reply.record;
    assert_eq!(record["behavior"]["entity"], "ip", "{record}");
    assert_eq!(record["behavior"]["signals"][0]["id"], "unusual-order");
    assert_eq!(record["behavior"]["signals"][0]["evidence"]["samples"], 3);
    assert_eq!(record["scoring"]["inputs"], json!(["unusual-order"]));
    assert_eq!(record["scoring"]["stage"], 1, "{record}");
    // Nothing of the visit is in the record but the route of the request.
    let text = record["behavior"].to_string();
    assert!(!text.contains("export") && !text.contains("cart"), "{text}");
    // From here on the script is held, where it starts a visit as well.
    held_by(&proxy.from(script, "/home", &[]), None);
    assert_eq!(proxy.app.count("/home"), 1);
    // A request that the stage stopped is no step of a visit.
    assert_eq!((hops("usual"), hops("unusual")), (4, 3));
    // The visitor goes on.
    let reply = proxy.from(visitor, "/home", &[]);
    assert_eq!(reply.status, 200, "{}", reply.record);
    assert_eq!(
        proxy.metric(
            "arkgate_behavior_signals_total{kind=\"ip\",mode=\"shadow\",signal=\"unusual-order\"}"
        ),
        1
    );
}
