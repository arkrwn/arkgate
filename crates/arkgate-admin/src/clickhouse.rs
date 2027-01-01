use crate::Result;
use arkgate_state::deadline::{Deadline, Timed};
use openssl::{
    base64::encode_block,
    sha::sha256,
    ssl::{SslConnector, SslMethod},
    x509::{X509, store::X509StoreBuilder},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs,
    io::{BufRead, Read, Write},
    net::{IpAddr, ToSocketAddrs},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Settings {
    pub url: String,
    pub user: String,
    pub password_file: PathBuf,
    pub ca: Option<PathBuf>,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        let uri: http::Uri = self.url.parse()?;
        let authority = uri.authority().ok_or("clickhouse URL needs an authority")?;
        if uri.path() != "/"
            || uri.query().is_some()
            || self.url.contains(['?', '#', '\\', '@'])
            || !self.url.is_ascii()
        {
            return Err("invalid clickhouse URL".into());
        }
        let host = uri
            .host()
            .filter(|host| !host.is_empty())
            .ok_or("clickhouse URL needs a host")?;
        let loopback = host.eq_ignore_ascii_case("localhost")
            || literal(host)
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        match uri.scheme_str() {
            Some("http") if loopback => {}
            Some("https") if self.ca.is_some() => {}
            Some("http") => return Err("cleartext HTTP is allowed only on loopback".into()),
            Some("https") => return Err("HTTPS ClickHouse requires a CA file".into()),
            _ => return Err("clickhouse URL must use HTTP or HTTPS".into()),
        }
        if authority.port_u16() == Some(0) {
            return Err("clickhouse URL has an invalid port".into());
        }
        if self.user.trim().is_empty() || self.password_file.as_os_str().is_empty() {
            return Err("clickhouse requires a user and a password file".into());
        }
        Ok(())
    }

    pub fn password(&self) -> Result<String> {
        self.validate()?;
        if fs::metadata(&self.password_file)?.permissions().mode() & 0o777 != 0o600 {
            return Err("clickhouse password file must have mode 600".into());
        }
        let value = fs::read_to_string(&self.password_file)?;
        let value = value.trim();
        if value.is_empty() || value.len() > 4096 {
            return Err("invalid clickhouse password file".into());
        }
        Ok(value.to_owned())
    }
}

/// The host of a URL without the brackets of an IPv6 address.
fn literal(host: &str) -> &str {
    let inner = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    inner.unwrap_or(host)
}

#[derive(Default)]
struct State {
    events: VecDeque<(u64, Value, usize)>,
    bytes: usize,
    dropped: u64,
    next_id: u64,
}

#[derive(Clone)]
pub struct Queue {
    state: Arc<Mutex<State>>,
    max_events: usize,
    max_bytes: usize,
    /// Set when more than one admin process uses the state. Only the leader
    /// takes in events then, so that no event is sent twice.
    cluster: Arc<std::sync::OnceLock<Arc<crate::cluster::Cluster>>>,
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            max_events: 10_000,
            max_bytes: 64 << 20,
            cluster: Arc::default(),
        }
    }

    /// Makes this the queue of a cluster of admin processes.
    pub fn share(&self, cluster: Arc<crate::cluster::Cluster>) {
        let _ = self.cluster.set(cluster);
    }

    #[cfg(test)]
    fn with_limits(max_events: usize, max_bytes: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            max_events,
            max_bytes,
            cluster: Arc::default(),
        }
    }

    pub fn push(&self, event: Value) -> Result<()> {
        if self.cluster.get().is_some_and(|cluster| !cluster.leads()) {
            return Ok(());
        }
        if !event.is_object() {
            return Err("a ClickHouse event must be a JSON object".into());
        }
        let bytes = serde_json::to_vec(&event)?.len() + 1;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if self.max_events == 0 || bytes > self.max_bytes {
            state.dropped += 1;
            return Ok(());
        }
        while !state.events.is_empty()
            && (state.events.len() >= self.max_events || state.bytes + bytes > self.max_bytes)
        {
            let (_, _, old) = state.events.pop_front().unwrap();
            state.bytes = state.bytes.saturating_sub(old);
            state.dropped += 1;
        }
        state.next_id += 1;
        let id = state.next_id;
        state.bytes += bytes;
        state.events.push_back((id, event, bytes));
        Ok(())
    }

    pub fn batch_with_ids(&self) -> (Vec<u64>, Vec<Value>) {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut bytes = 0;
        let mut ids = Vec::new();
        let mut events = Vec::new();
        for (id, event, length) in state.events.iter().take(100) {
            if bytes + length > self.max_bytes.min(1 << 20) {
                break;
            }
            bytes += length;
            ids.push(*id);
            events.push(event.clone());
        }
        (ids, events)
    }

    pub fn batch(&self) -> Vec<Value> {
        self.batch_with_ids().1
    }

    pub fn acknowledge(&self, count: usize) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        for _ in 0..count {
            let Some((_, _, bytes)) = state.events.pop_front() else {
                break;
            };
            state.bytes = state.bytes.saturating_sub(bytes);
        }
    }

    pub fn acknowledge_ids(&self, ids: &[u64]) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut removed = 0;
        state.events.retain(|(id, _, bytes)| {
            if ids.contains(id) {
                removed += *bytes;
                false
            } else {
                true
            }
        });
        state.bytes = state.bytes.saturating_sub(removed);
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .events
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .bytes
    }

    pub fn dropped(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .dropped
    }
}

struct Pending {
    ids: Vec<u64>,
    body: Vec<u8>,
    token: String,
}

pub struct Writer {
    settings: Settings,
    queue: Queue,
    pending: Mutex<Option<Pending>>,
}

impl Writer {
    pub fn new(settings: Settings, queue: Queue) -> Result<Self> {
        // Both files are read again for each batch, so that a new secret
        // needs no restart. Reading them here finds a wrong path at start.
        settings.password()?;
        if let Some(ca) = &settings.ca
            && X509::stack_from_pem(&fs::read(ca)?)?.is_empty()
        {
            return Err("the ClickHouse CA file has no certificate".into());
        }
        Ok(Self {
            settings,
            queue,
            pending: Mutex::new(None),
        })
    }

    pub fn flush(&self) -> Result<bool> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if pending.is_none() {
            let (ids, events) = self.queue.batch_with_ids();
            if events.is_empty() {
                return Ok(false);
            }
            let mut body = Vec::new();
            for event in &events {
                serde_json::to_writer(&mut body, event)?;
                body.push(b'\n');
            }
            let token = crate::hex(&sha256(&body));
            *pending = Some(Pending { ids, body, token });
        }
        {
            let current = pending.as_ref().unwrap();
            self.insert(&current.body, &current.token)?;
        }
        let ids = std::mem::take(&mut pending.as_mut().unwrap().ids);
        self.queue.acknowledge_ids(&ids);
        *pending = None;
        Ok(true)
    }

    fn insert(&self, body: &[u8], token: &str) -> Result<()> {
        self.insert_within(body, token, INSERT)
    }

    fn insert_within(&self, body: &[u8], token: &str, total: Duration) -> Result<()> {
        self.insert_by(body, token, &Deadline::new(total).silence(SILENCE))
    }

    fn insert_by(&self, body: &[u8], token: &str, deadline: &Deadline) -> Result<()> {
        self.send(body, token, deadline)
            .map_err(|error| slow(deadline, error))
    }

    fn send(&self, body: &[u8], token: &str, deadline: &Deadline) -> Result<()> {
        let (mut stream, authority, credentials) = open(&self.settings, deadline)?;
        // A proxy that is newer than the table may send a field that the
        // table has no column for. That field is left out, the row is kept.
        let query = format!(
            "/?query=INSERT%20INTO%20arkgate_requests%20FORMAT%20JSONEachRow&insert_deduplication_token={token}&input_format_skip_unknown_fields=1"
        );
        let request = format!(
            "POST {query} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Basic {credentials}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(request.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        let status = receive(&mut stream)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!("ClickHouse answered with status {status}").into())
        }
    }
}

/// One question: the connection, the TLS handshake, the request and the
/// whole answer together.
const QUESTION: Duration = Duration::from_secs(5);
/// One batch of at most 1 MiB, measured in the same way.
const INSERT: Duration = Duration::from_secs(30);
/// Longest silence of the server while it takes a batch.
const SILENCE: Duration = Duration::from_secs(5);
const SLOW: &str = "ClickHouse answers too slowly";

/// Names the cause when the time ran out. A wait that ends inside TLS
/// looks like a connection that broke.
fn slow(
    deadline: &Deadline,
    error: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    if deadline.late() { SLOW.into() } else { error }
}

/// The most that one answer to a question of Analytics may hold.
const MAX_ANSWER: usize = 8 << 20;
/// The longest path with its parameters. The server refuses longer ones.
const MAX_QUESTION: usize = 256 << 10;

fn percent(text: &str, to: &mut String) {
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            to.push(byte as char);
        } else {
            to.push_str(&format!("%{byte:02X}"));
        }
    }
}

/// Asks one question and returns the lines of the answer. The values never
/// become a part of the statement: they travel as parameters, each under
/// the name that the statement uses for it.
pub fn select(
    settings: &Settings,
    statement: &str,
    values: &[(String, String)],
) -> Result<Vec<u8>> {
    select_within(settings, statement, values, QUESTION)
}

fn select_within(
    settings: &Settings,
    statement: &str,
    values: &[(String, String)],
    total: Duration,
) -> Result<Vec<u8>> {
    let deadline = Deadline::new(total);
    ask(settings, statement, values, &deadline).map_err(|error| slow(&deadline, error))
}

fn ask(
    settings: &Settings,
    statement: &str,
    values: &[(String, String)],
    deadline: &Deadline,
) -> Result<Vec<u8>> {
    // The server waits with its status until the answer is whole, and gives
    // up a question that takes too long. It does so a second before this
    // side does, so that its reason arrives.
    let mut path = String::from(
        "/?wait_end_of_query=1&max_execution_time=4&output_format_json_quote_64bit_integers=0",
    );
    for (name, value) in values {
        path.push_str("&param_");
        path.push_str(name);
        path.push('=');
        // A parameter is read like a value of a tab separated line.
        let mut escaped = String::new();
        for sign in value.chars() {
            match sign {
                '\\' => escaped.push_str("\\\\"),
                '\t' => escaped.push_str("\\t"),
                '\n' => escaped.push_str("\\n"),
                '\r' => escaped.push_str("\\r"),
                '\0' => escaped.push_str("\\0"),
                other => escaped.push(other),
            }
        }
        percent(&escaped, &mut path);
    }
    if path.len() > MAX_QUESTION {
        return Err("the question is too long for ClickHouse".into());
    }
    let (mut stream, authority, credentials) = open(settings, deadline)?;
    // Version 1.0, so that the answer ends with the connection and needs no
    // decoding of chunks.
    let request = format!(
        "POST {path} HTTP/1.0\r\nHost: {authority}\r\nAuthorization: Basic {credentials}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        statement.len()
    );
    stream.write_all(request.as_bytes())?;
    stream.write_all(statement.as_bytes())?;
    stream.flush()?;
    let mut all = Vec::new();
    stream.take(MAX_ANSWER as u64 + 1).read_to_end(&mut all)?;
    if all.len() > MAX_ANSWER {
        return Err("the answer of ClickHouse is too large".into());
    }
    let end = all
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or("ClickHouse answer has no end of its headers")?;
    let head = std::str::from_utf8(&all[..end])?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    if status != Some(200) {
        return Err(format!("ClickHouse answered a question with status {status:?}").into());
    }
    // An answer in chunks would be read as lines with lengths in between.
    if head.to_ascii_lowercase().contains("transfer-encoding") {
        return Err("ClickHouse answered in chunks".into());
    }
    Ok(all.split_off(end + 4))
}

/// A connection to the server of the settings, with what a request needs.
/// The deadline began before it and also ends every later read and write.
fn open(settings: &Settings, deadline: &Deadline) -> Result<(Stream, String, String)> {
    {
        let uri: http::Uri = settings.url.parse()?;
        let authority = uri.authority().ok_or("clickhouse URL needs an authority")?;
        let host = uri.host().ok_or("clickhouse URL needs a host")?;
        let port = authority
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("https") {
                443
            } else {
                8123
            });
        let secure = uri.scheme_str() == Some("https");
        let address = (literal(host), port)
            .to_socket_addrs()?
            // A name can point somewhere else than its text says.
            .find(|address| secure || address.ip().is_loopback())
            .ok_or("ClickHouse address did not resolve to a usable address")?;
        let socket = deadline.connect(&address, Duration::MAX)?;
        let stream = if secure {
            let mut connector = SslConnector::builder(SslMethod::tls())?;
            let mut store = X509StoreBuilder::new()?;
            for cert in X509::stack_from_pem(&fs::read(
                settings.ca.as_ref().ok_or("ClickHouse requires a CA")?,
            )?)? {
                store.add_cert(cert)?;
            }
            connector.set_cert_store(store.build());
            Stream::Tls(connector.build().connect(literal(host), socket)?)
        } else {
            Stream::Plain(socket)
        };
        let credentials =
            encode_block(format!("{}:{}", settings.user, settings.password()?).as_bytes());
        Ok((stream, authority.to_string(), credentials))
    }
}

enum Stream {
    Plain(Timed),
    Tls(openssl::ssl::SslStream<Timed>),
}

impl Read for Stream {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(bytes),
            Self::Tls(stream) => stream.read(bytes),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(bytes),
            Self::Tls(stream) => stream.write(bytes),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

fn receive(stream: &mut Stream) -> Result<u16> {
    const MAX_RESPONSE: usize = 64 * 1024;
    const MAX_LINE: usize = 8 * 1024;
    let mut reader = std::io::BufReader::new(stream.take(MAX_RESPONSE as u64 + 1));
    let mut line = String::new();
    let mut status = None;
    let mut total = 0;
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        total += read;
        if total > MAX_RESPONSE || line.len() > MAX_LINE {
            return Err("ClickHouse response headers are too large".into());
        }
        if read == 0 {
            return Err("ClickHouse response ended before its headers".into());
        }
        if line == "\r\n" {
            return status.ok_or_else(|| "ClickHouse response has no status".into());
        }
        if status.is_none() {
            status = Some(
                line.split_whitespace()
                    .nth(1)
                    .ok_or("invalid ClickHouse response")?
                    .parse::<u16>()?,
            );
        }
    }
}

pub struct Worker {
    stop: mpsc::Sender<()>,
    task: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub fn start(settings: Settings, queue: Queue) -> Result<Self> {
        // Settings that cannot work stop the start, not the thread.
        let writer = Writer::new(settings, queue)?;
        let (stop, stopped) = mpsc::channel();
        let task = thread::Builder::new()
            .name("clickhouse-writer".into())
            .spawn(move || {
                let mut delay = Duration::from_secs(1);
                // One line when the inserts start to fail and one when they
                // work again, so that a long outage does not fill the log.
                let mut failing = false;
                while stopped.try_recv().is_err() {
                    let result = writer.flush();
                    match (&result, failing) {
                        (Err(error), false) => {
                            failing = true;
                            eprintln!("admin: ClickHouse does not take the requests: {error}");
                        }
                        (Ok(_), true) => {
                            failing = false;
                            eprintln!("admin: ClickHouse takes the requests again");
                        }
                        _ => {}
                    }
                    match result {
                        Ok(true) => delay = Duration::from_secs(1),
                        Ok(false) => {
                            if stopped.recv_timeout(Duration::from_secs(5)).is_ok() {
                                break;
                            }
                        }
                        Err(_) => {
                            if stopped.recv_timeout(delay).is_ok() {
                                break;
                            }
                            delay = (delay * 2).min(Duration::from_secs(30));
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            task: Some(task),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slow::{self, Slow};
    use arkgate_config::Format;
    use std::{
        fs,
        io::{BufReader, Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        path::Path,
        sync::Arc,
        thread,
        time::Instant,
    };

    fn secret(dir: &Path) -> PathBuf {
        let path = dir.join("secret");
        fs::write(&path, "secret\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn settings(addr: SocketAddr, dir: &Path) -> Settings {
        Settings {
            url: format!("http://{addr}"),
            user: "analytics".into(),
            password_file: secret(dir),
            ca: None,
        }
    }

    fn read_request(stream: &TcpStream) -> String {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut raw = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let end = line == "\r\n";
            raw.push_str(&line);
            if end {
                break;
            }
        }
        let length = raw
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        raw.push_str(std::str::from_utf8(&body).unwrap());
        raw
    }

    struct Mock {
        addr: SocketAddr,
        requests: Arc<Mutex<Vec<String>>>,
        task: Option<thread::JoinHandle<()>>,
    }

    impl Mock {
        fn start(statuses: Vec<u16>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let captured = requests.clone();
            let task = thread::spawn(move || {
                for status in statuses {
                    let (mut stream, _) = listener.accept().unwrap();
                    let raw = read_request(&stream);
                    captured.lock().unwrap().push(raw);
                    write!(
                        stream,
                        "HTTP/1.1 {status} Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .unwrap();
                }
            });
            Self {
                addr,
                requests,
                task: Some(task),
            }
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            let _ = TcpStream::connect(self.addr);
            let _ = self.task.take().unwrap().join();
        }
    }

    fn eventually(mut ok: impl FnMut() -> bool) {
        let start = Instant::now();
        while !ok() {
            assert!(start.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn api_config(dir: &Path, url: Option<SocketAddr>) -> crate::config::Config {
        fs::write(dir.join("policy.kdl"), "schema-version 1\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n").unwrap();
        let clickhouse = url
            .map(|addr| {
                format!(
                    "clickhouse url=\"http://{addr}\" user=\"analytics\" password-file=\"secret\"\n"
                )
            })
            .unwrap_or_default();
        fs::write(dir.join("admin.kdl"), format!("state \"state\"\nstore \"store\"\nfiles \"files\"\ninitial \"policy.kdl\"\nbind \"127.0.0.1:443\"\n{clickhouse}")).unwrap();
        secret(dir);
        crate::config::Config::load(&dir.join("admin.kdl")).unwrap()
    }

    #[test]
    fn settings_and_queue_are_bounded() {
        let base = "state \"admin\"\nstore \"store\"\nfiles \"policy\"\nbind \"127.0.0.1:443\"\n";
        let parse =
            |extra: &str| crate::config::Config::parse(Format::Kdl, &format!("{base}{extra}"));
        assert!(parse("").unwrap().clickhouse.is_none());
        let text = "clickhouse url=\"http://127.0.0.1:8123\" user=\"analytics\" password-file=\"secret\" ca=\"ca.pem\"\n";
        let cfg = parse(text).unwrap();
        let clickhouse = cfg.clickhouse.clone().unwrap();
        assert_eq!(clickhouse.url, "http://127.0.0.1:8123");
        assert_eq!(
            crate::config::Config::parse(Format::Json, &serde_json::to_string(&cfg).unwrap())
                .unwrap()
                .clickhouse,
            Some(clickhouse.clone())
        );
        assert_eq!(
            crate::config::Config::parse(Format::Toml, &toml::to_string(&cfg).unwrap())
                .unwrap()
                .clickhouse,
            Some(clickhouse)
        );
        for invalid in [
            "clickhouse url=\"https://clickhouse.example\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"ftp://127.0.0.1:8123\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"http://user@127.0.0.1:8123\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"http://127.0.0.1:8123/?x=1\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"http://127.0.0.1:8123\" user=\"\" password-file=\"secret\"",
            "clickhouse url=\"http://127.0.0.1:8123\" user=\"analytics\"",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }

        let queue = Queue::with_limits(2, 100);
        queue.push(serde_json::json!({"id": 1})).unwrap();
        queue.push(serde_json::json!({"id": 2})).unwrap();
        queue.push(serde_json::json!({"id": 3})).unwrap();
        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.batch()[0]["id"], 2);
        queue.acknowledge(1);
        assert_eq!(queue.batch()[0]["id"], 3);
        queue.acknowledge(1);
        assert!(queue.is_empty());
        assert_eq!(queue.bytes(), 0);
        let small = Queue::with_limits(10, 16);
        small
            .push(serde_json::json!({"long": "0123456789abcdef"}))
            .unwrap();
        assert!(small.is_empty());
        assert_eq!(small.dropped(), 1);
        assert!(small.push(serde_json::json!(1)).is_err());
    }

    #[test]
    fn password_file_must_be_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, "secret\n").unwrap();
        let settings = Settings {
            url: "http://127.0.0.1:8123".into(),
            user: "analytics".into(),
            password_file: path.clone(),
            ca: None,
        };
        assert!(settings.password().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(settings.password().unwrap(), "secret");
    }

    #[test]
    fn writer_retries_identical_bytes_and_worker_stops() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Mock::start(vec![500, 200, 200]);
        let queue = Queue::new();
        queue.push(serde_json::json!({"id": 1})).unwrap();
        queue.push(serde_json::json!({"id": 2})).unwrap();
        let writer = Writer::new(settings(mock.addr, dir.path()), queue.clone()).unwrap();
        assert!(writer.flush().is_err());
        assert_eq!(queue.len(), 2);
        assert!(writer.flush().unwrap());
        assert!(queue.is_empty());

        let worker = Worker::start(settings(mock.addr, dir.path()), queue.clone()).unwrap();
        queue.push(serde_json::json!({"id": 3})).unwrap();
        eventually(|| mock.requests().len() == 3);
        drop(worker);
        assert!(queue.is_empty());
        let requests = mock.requests();
        assert_eq!(requests[0], requests[1]);
        assert!(requests[0].starts_with("POST /?query=INSERT%20INTO%20arkgate_requests%20FORMAT%20JSONEachRow&insert_deduplication_token="));
        assert!(requests[0].contains("Authorization: Basic YW5hbHl0aWNzOnNlY3JldA==\r\n"));
        assert!(requests[0].contains("Content-Type: application/x-ndjson\r\n"));
        assert!(requests[0].ends_with("{\"id\":1}\n{\"id\":2}\n"));
    }

    /// A record of a proxy with a `behavior` block has a field that the
    /// table has no column for. The batch is sent whole and with the
    /// setting that makes ClickHouse leave that field out, so the row is
    /// kept and nothing fails.
    #[test]
    fn a_record_with_the_behavior_field_is_inserted_without_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Mock::start(vec![200]);
        let queue = Queue::new();
        let field = serde_json::json!({"mode": "shadow", "entity": "ip",
            "scores": {"auth": 50},
            "stage": {"score": "auth", "level": 1, "action": "detect",
                "reason": "BHV_AUTH_SEEN"},
            "signals": [{"id": "auth-failure-burst", "contribution": 50,
                "confidence": 50, "window_s": 60, "evidence": {"samples": 10}}]});
        let record = serde_json::json!({"timestamp": 1, "request_id": 1, "status": 401,
            "shadow_reasons": ["BHV_AUTH_SEEN"], "behavior": field});
        queue.push(record.clone()).unwrap();
        let writer = Writer::new(settings(mock.addr, dir.path()), queue.clone()).unwrap();
        assert!(writer.flush().unwrap());
        assert!(queue.is_empty() && queue.dropped() == 0);
        let requests = mock.requests();
        let (head, body) = requests[0].split_once("\r\n\r\n").unwrap();
        let first = head.lines().next().unwrap();
        assert!(
            first.contains("&input_format_skip_unknown_fields=1 "),
            "{first}"
        );
        assert_eq!(body, format!("{record}\n"));
    }

    #[test]
    fn retry_keeps_the_original_batch_when_the_queue_grows() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Mock::start(vec![500, 200]);
        let queue = Queue::new();
        queue.push(serde_json::json!({"id": 1})).unwrap();
        let writer = Writer::new(settings(mock.addr, dir.path()), queue.clone()).unwrap();

        assert!(writer.flush().is_err());
        queue.push(serde_json::json!({"id": 2})).unwrap();
        assert!(writer.flush().unwrap());

        let requests = mock.requests();
        assert_eq!(requests[0], requests[1]);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.batch()[0]["id"], 2);
    }

    #[test]
    fn response_headers_have_a_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let task = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let response = format!("HTTP/1.1 200 OK\r\nX-Long: {}\r\n\r\n", "a".repeat(70_000));
            socket.write_all(response.as_bytes()).unwrap();
        });
        let socket = TcpStream::connect(addr).unwrap();
        let socket = Deadline::new(QUESTION).over(socket);
        assert!(receive(&mut Stream::Plain(socket)).is_err());
        task.join().unwrap();
    }

    #[test]
    fn an_ipv6_loopback_address_is_accepted_in_brackets() {
        let settings = |url: &str| Settings {
            url: url.into(),
            user: "analytics".into(),
            password_file: "secret".into(),
            ca: None,
        };
        assert!(settings("http://[::1]:8123").validate().is_ok());
        assert!(settings("http://[2001:db8::1]:8123").validate().is_err());
        assert_eq!(literal("[::1]"), "::1");
        assert_eq!(literal("localhost"), "localhost");
    }

    #[test]
    fn worker_returns_initialization_errors() {
        let dir = tempfile::tempdir().unwrap();
        let invalid = Settings {
            url: "https://clickhouse.example".into(),
            user: "analytics".into(),
            password_file: dir.path().join("secret"),
            ca: None,
        };
        assert!(Worker::start(invalid, Queue::new()).is_err());

        let missing = Settings {
            url: "http://127.0.0.1:8123".into(),
            user: "analytics".into(),
            password_file: dir.path().join("missing"),
            ca: None,
        };
        assert!(Worker::start(missing, Queue::new()).is_err());
    }

    #[test]
    fn api_starts_a_worker_only_when_clickhouse_is_configured() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Mock::start(vec![200]);
        let config = api_config(dir.path(), Some(mock.addr));
        let api = crate::api::Api::open(&config, crate::fleet::Fleet::new(&[])).unwrap();
        let queue = api.clickhouse_queue().unwrap();
        queue.push(serde_json::json!({"id": 1})).unwrap();
        eventually(|| !mock.requests().is_empty());
        // The worker takes the events off the queue after the answer came,
        // which can be a moment after the mock saw the request.
        eventually(|| queue.is_empty());

        let plain_dir = tempfile::tempdir().unwrap();
        let plain = api_config(plain_dir.path(), None);
        let api = crate::api::Api::open(&plain, crate::fleet::Fleet::new(&[])).unwrap();
        assert!(api.clickhouse_queue().is_none());
    }

    /// ClickHouse on loopback, with TLS or without, and the settings for it.
    fn server(dir: &Path, tls: bool, slow: Slow) -> (Settings, slow::Peer) {
        let head = format!("HTTP/1.1 200 OK\r\n{}\r\n", slow::padding());
        let acceptor = tls.then(|| slow::acceptor(dir));
        let peer = slow::peer(acceptor, slow, &head, &[b'a'; 800]);
        let mut settings = settings(([127, 0, 0, 1], peer.port).into(), dir);
        if tls {
            settings.url = settings.url.replace("http://", "https://");
            settings.ca = Some(dir.join("ca.pem"));
        }
        (settings, peer)
    }

    #[test]
    fn a_question_is_answered_with_tls_and_without() {
        for tls in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (settings, _peer) = server(dir.path(), tls, Slow::Never);
            assert_eq!(select(&settings, "SELECT 1", &[]).unwrap(), [b'a'; 800]);
        }
    }

    /// A question ends at its deadline wherever ClickHouse turns slow.
    fn held(tls: bool, slow: Slow) {
        let dir = tempfile::tempdir().unwrap();
        let (settings, peer) = server(dir.path(), tls, slow);
        let start = Instant::now();
        let result = select_within(&settings, "SELECT 1", &[], slow::TOTAL);
        peer.held(start.elapsed());
        assert_eq!(result.unwrap_err().to_string(), SLOW);
    }

    #[test]
    fn a_silent_clickhouse_ends_a_question_at_the_deadline() {
        held(false, Slow::Silent);
    }

    #[test]
    fn a_slow_handshake_ends_a_question_at_the_deadline() {
        held(true, Slow::Handshake);
    }

    #[test]
    fn a_slow_head_ends_a_question_at_the_deadline() {
        held(false, Slow::Head);
        held(true, Slow::Head);
    }

    #[test]
    fn a_slow_body_ends_a_question_at_the_deadline() {
        held(false, Slow::Body);
    }

    /// An insert ends at its deadline wherever ClickHouse turns slow, and
    /// says that this was the cause.
    fn insert_held(tls: bool, slow: Slow, body: &[u8]) {
        let dir = tempfile::tempdir().unwrap();
        let (settings, peer) = server(dir.path(), tls, slow);
        let writer = Writer::new(settings, Queue::new()).unwrap();
        let start = Instant::now();
        let result = writer.insert_within(body, "token", slow::TOTAL);
        peer.held_within(start.elapsed(), slow::SLACK / 2);
        assert_eq!(result.unwrap_err().to_string(), SLOW);
    }

    #[test]
    fn a_slow_answer_ends_an_insert_at_the_deadline() {
        insert_held(false, Slow::Head, b"{}\n");
    }

    #[test]
    fn a_batch_that_clickhouse_never_reads_ends_at_the_deadline() {
        insert_held(false, Slow::Deaf, &slow::large());
        insert_held(true, Slow::Deaf, &slow::large());
    }

    #[test]
    fn a_batch_that_clickhouse_reads_slowly_ends_at_the_deadline() {
        insert_held(false, Slow::Sip, &slow::large());
        insert_held(true, Slow::Sip, &slow::large());
    }

    #[test]
    fn a_silence_with_tls_is_reported_as_slow_and_not_as_a_broken_connection() {
        let dir = tempfile::tempdir().unwrap();
        let (settings, _peer) = server(dir.path(), true, Slow::Deaf);
        let writer = Writer::new(settings, Queue::new()).unwrap();
        // The silence ends the wait for the answer, long before the deadline.
        let deadline = Deadline::new(slow::TOTAL * 20).silence(Duration::from_millis(300));
        let error = writer.insert_by(b"{}\n", "token", &deadline).unwrap_err();
        assert_eq!(error.to_string(), SLOW);
    }

    #[test]
    fn the_server_gives_up_a_question_before_this_side_does() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Mock::start(vec![200]);
        let _ = select(&settings(mock.addr, dir.path()), "SELECT 1", &[]);
        eventually(|| !mock.requests().is_empty());
        assert!(mock.requests()[0].contains("&max_execution_time=4&"));
        assert_eq!(QUESTION, Duration::from_secs(5));
    }
}
