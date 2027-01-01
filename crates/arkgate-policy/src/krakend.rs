//! Translation of a KrakenD version 3 configuration file.
//!
//! Pure: bytes go in, a policy, upstream lines and a report come out.
//! Nothing is fetched, rendered or run. No text of the source reaches the
//! output, except member names inside a pointer: names come from an index
//! and an address is written only after it was parsed as one.
//!
//! A setting that restricts or hides something and cannot be carried over
//! exactly is `unsafe`, and its endpoint gets no route unless the caller
//! allows that. Anything that keeps a route from reaching the right place
//! is `blocking`, and no flag changes that.
use arkgate_config::model as m;
use serde::Serialize;
use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Largest source that is read.
pub const MAX_BYTES: usize = 1 << 20;
/// Deepest nesting of the source.
pub const MAX_DEPTH: u8 = 32;
/// Most endpoints of one source.
pub const MAX_ENDPOINTS: usize = 1024;
/// Most entries of one report. A source with more settings is refused.
pub const MAX_ENTRIES: usize = 65_536;
/// Most pointers that one endpoint lists as the cause of its status, and
/// the longest pointer that is listed there.
const MAX_BECAUSE: usize = 8;
const MAX_BECAUSE_BYTES: usize = 256;

/// The codes of the `unsafe` entries. A caller allows them one by one.
pub const UNSAFE_KINDS: [&str; 11] = [
    "answer-not-rewritten",
    "body-filter-not-translated",
    "header-allow-list",
    "jwt-needs-the-operator",
    "path-variable",
    "query-allow-list",
    "restriction-not-translated",
    "tls-host-check-off",
    "tls-setting-not-translated",
    "tls-verification-off",
    "unknown-namespace",
];

/// Why a source was refused as a whole. No variant carries source text.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    /// The message of the JSON reader with its line and column.
    Syntax(String),
    NotVersion3,
    TooManyEndpoints,
    TooManySettings,
    /// A kind to allow that is not in [`UNSAFE_KINDS`].
    UnknownKind,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "the file is larger than {MAX_BYTES} bytes"),
            Self::Syntax(problem) => write!(f, "the file is not readable JSON: {problem}"),
            Self::NotVersion3 => {
                f.write_str("the file is not an object with `version` 3 and a list of `endpoints`")
            }
            Self::TooManyEndpoints => write!(f, "more than {MAX_ENDPOINTS} endpoints"),
            Self::TooManySettings => write!(f, "more than {MAX_ENTRIES} settings to report"),
            Self::UnknownKind => write!(
                f,
                "--allow-unsafe takes kinds from this list: {}",
                UNSAFE_KINDS.join(",")
            ),
        }
    }
}

/// A JSON value. Member names are unique and nesting is bounded.
#[derive(Debug, PartialEq)]
enum Node {
    Null,
    Bool(bool),
    /// The value when it is a whole number that is not negative.
    Number(Option<u64>),
    Text(String),
    List(Vec<Node>),
    Object(BTreeMap<String, Node>),
}

/// Reads one value with the levels of nesting that are left.
struct Reader(u8);

impl<'de> DeserializeSeed<'de> for Reader {
    type Value = Node;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Reader {
    type Value = Node;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Null)
    }
    fn visit_bool<E>(self, value: bool) -> Result<Node, E> {
        Ok(Node::Bool(value))
    }
    fn visit_u64<E>(self, value: u64) -> Result<Node, E> {
        Ok(Node::Number(Some(value)))
    }
    fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
        Ok(Node::Number(None))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
        Ok(Node::Number(None))
    }
    fn visit_str<E>(self, value: &str) -> Result<Node, E> {
        Ok(Node::Text(value.to_owned()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Node, A::Error> {
        let inner = self.0.checked_sub(1).ok_or_else(too_deep)?;
        let mut items = Vec::new();
        while let Some(item) = access.next_element_seed(Reader(inner))? {
            items.push(item);
        }
        Ok(Node::List(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Node, A::Error> {
        let inner = self.0.checked_sub(1).ok_or_else(too_deep)?;
        let mut members = BTreeMap::new();
        while let Some(name) = access.next_key::<String>()? {
            let value = access.next_value_seed(Reader(inner))?;
            if members.insert(name, value).is_some() {
                return Err(A::Error::custom("a member name is repeated"));
            }
        }
        Ok(Node::Object(members))
    }
}

fn too_deep<E: serde::de::Error>() -> E {
    E::custom(format_args!("nesting is deeper than {MAX_DEPTH} levels"))
}

fn parse(source: &[u8]) -> Result<Node, Error> {
    let mut reader = serde_json::Deserializer::from_slice(source);
    let node = Reader(MAX_DEPTH)
        .deserialize(&mut reader)
        .and_then(|node| reader.end().map(|()| node));
    node.map_err(|error| Error::Syntax(error.to_string()))
}

/// The classes. When several apply, the later one wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    Supported,
    Translated,
    Emulated,
    Unsupported,
    ManualAction,
    Unsafe,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Entry {
    /// RFC 6901 pointer into the source.
    pub pointer: String,
    pub setting: String,
    /// The member is absent and its default is what was classified.
    pub implied: bool,
    pub class: Class,
    pub code: &'static str,
    pub detail: &'static str,
    /// The endpoint gets no route, whatever the caller allows.
    pub blocking: bool,
    /// Rests on a KrakenD behavior that has not been checked.
    pub unverified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Emitted,
    EmittedUnsafe,
    WithheldUnsafe,
    NotTranslatable,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Endpoint {
    pub pointer: String,
    pub status: Status,
    pub route: Option<String>,
    /// The first entries that caused the status, at most eight, and none
    /// whose pointer is longer than 256 bytes.
    pub because: Vec<String>,
    /// The unsafe kinds that the caller allowed for the route that was
    /// written. Empty for every other status.
    pub allowed: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Upstream {
    pub name: String,
    pub address: SocketAddr,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Summary {
    pub supported: usize,
    pub translated: usize,
    pub emulated: usize,
    pub unsupported: usize,
    pub manual_action: usize,
    #[serde(rename = "unsafe")]
    pub unsafe_: usize,
    pub endpoints: usize,
    pub routes: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Report {
    pub format: &'static str,
    pub schema: u32,
    pub source_sha256: String,
    /// The unsafe kinds that the caller allowed, in order.
    pub allow_unsafe: Vec<&'static str>,
    pub summary: Summary,
    pub upstreams: Vec<Upstream>,
    pub endpoints: Vec<Endpoint>,
    pub entries: Vec<Entry>,
}

#[derive(Debug)]
pub struct Output {
    pub policy: m::Policy,
    /// `upstream` lines for a process file in KDL.
    pub upstreams: String,
    pub report: Report,
}

/// A class with its fixed code and sentence.
#[derive(Clone, Copy)]
struct Verdict {
    class: Class,
    code: &'static str,
    detail: &'static str,
    /// The endpoint gets no route, whatever the caller allows.
    blocking: bool,
    /// Rests on a KrakenD behavior that has not been checked.
    unverified: bool,
}

use Class::{Unsafe, Unsupported};
const BLOCKS: bool = true;
const PASSES: bool = false;
const ASSUMED: bool = true;
const KNOWN: bool = false;

/// One verdict per row: name, class, whether it blocks the route, whether
/// it rests on an assumption about KrakenD, code, sentence.
macro_rules! verdicts {
    ($($name:ident: $class:ident $blocking:ident $unverified:ident $code:literal $detail:literal;)*) => {
        $(const $name: Verdict = Verdict {
            class: Class::$class,
            code: $code,
            detail: $detail,
            blocking: $blocking,
            unverified: $unverified,
        };)*
    };
}

verdicts! {
    NO_EFFECT: Supported PASSES KNOWN "no-effect" "Has no effect on a request.";
    READ: Supported PASSES KNOWN "read" "Read as written.";
    INHERITED: Supported PASSES KNOWN "default-of-the-file" "Read where an endpoint or a backend does not set its own.";
    PASS_THROUGH: Supported PASSES KNOWN "pass-through" "The answer passes as the backend wrote it.";
    FORWARD_ALL: Supported PASSES KNOWN "forward-all" "Everything is forwarded, as Arkgate does.";
    UPSTREAM: Translated PASSES ASSUMED "upstream-address" "Written as an `upstream` line. Arkgate sends the Host header of the client, compare what the backend expects.";
    PREFIX_SWAP: Translated PASSES KNOWN "path-prefix-swap" "Written as a `rewrite` that strips one prefix and prepends another. A path in another case matches the route and is then answered with 500.";
    LENIENT: Emulated PASSES ASSUMED "path-lenient" "Arkgate also takes this path in another case, with a slash at the end and with path parameters.";
    TIMEOUT: Unsupported PASSES ASSUMED "timeout-fixed" "Arkgate has no time limit per route toward an upstream: 3 seconds to connect and 30 to read are fixed.";
    CACHE: Unsupported PASSES ASSUMED "cache-not-translated" "Not carried over in this version. Arkgate has `cache-response` on a route.";
    CORS: Unsupported PASSES ASSUMED "cors-not-translated" "Not carried over in this version. Without it a browser of another origin is refused, which is stricter. Arkgate has `cors` on a route.";
    SHAPE: Unsupported PASSES ASSUMED "body-shape-not-translated" "KrakenD reshapes the answer here. Arkgate passes it as the backend wrote it.";
    CONCURRENT: Unsupported PASSES ASSUMED "concurrent-calls" "Arkgate sends one request to the upstream and does not race several.";
    BREAKER: Unsupported PASSES KNOWN "circuit-breaker-not-translated" "Not carried over in this version. Arkgate has a circuit breaker on a pool.";
    TELEMETRY: Unsupported PASSES KNOWN "telemetry" "Arkgate has its own metrics and audit log. Nothing of this is carried over.";
    ROUTER: Unsupported PASSES ASSUMED "router-options" "Options of the KrakenD router have no counterpart. Compare the answers for unknown paths and methods.";
    UNKNOWN_MEMBER: Unsupported PASSES ASSUMED "unknown-setting" "This version does not know the setting and did nothing with it.";
    WRONG_TYPE: Unsupported BLOCKS KNOWN "wrong-type" "The value is missing or does not have the type this setting takes.";
    BAD_PATH: Unsupported BLOCKS KNOWN "path-not-plain" "Not a path of plain segments and `{name}` segments, or not a prefix change of the endpoint path. Nothing in Arkgate expresses it.";
    OVERLAP: Unsupported BLOCKS KNOWN "matcher-overlap" "Another endpoint would get the same Arkgate matcher, and the first route that matches wins. Neither is written.";
    SEVERAL: Unsupported BLOCKS KNOWN "several-backends" "Not carried over in this version, so nothing is written. Arkgate has `aggregate-response` on a route.";
    METHOD_CHANGE: Unsupported BLOCKS KNOWN "method-change" "Arkgate sends the method of the client and cannot change it.";
    POOL: Unsupported BLOCKS KNOWN "pool-not-translated" "Not carried over in this version, so nothing is written. Arkgate has pools of endpoints, also with endpoints from DNS.";
    BACKEND_KIND: Unsupported BLOCKS ASSUMED "backend-kind" "Changes how the backend is called. Arkgate speaks plain HTTP/1.1 to one address.";
    PROXY: Unsupported BLOCKS ASSUMED "proxy-behavior" "Changes how the backends of an endpoint are called or combined.";
    NO_HOST: Unsupported BLOCKS KNOWN "no-host" "The backend has no host.";
    TLS_NAME: ManualAction BLOCKS KNOWN "tls-host-name" "A TLS host by name has no address here and is never resolved. Complete the commented `upstream` in `upstreams.kdl`: its `tls` block carries the server name of the host, and its `address` is left to you.";
    TLS_SERVER_NAME: ManualAction BLOCKS KNOWN "tls-server-name" "An IP address is no name for the certificate. Complete the `server-name` of the commented `upstream` in `upstreams.kdl` with a name that the certificate carries.";
    TLS_CA: Translated PASSES ASSUMED "tls-ca-file" "Written as the `ca` of each `tls` block in `upstreams.kdl`. Arkgate trusts only that file, not the system roots.";
    TLS_CA_NONE: Supported PASSES KNOWN "tls-ca-default" "No private authority is named; the system roots are used.";
    TLS_CA_MANUAL: ManualAction PASSES ASSUMED "tls-ca-manual" "The private authorities need one PEM file per `tls` block. Put their certificates in one file and add its `ca` path to `upstreams.kdl`.";
    TLS_INSECURE: Unsafe PASSES ASSUMED "tls-verification-off" "KrakenD can skip certificate verification here. Arkgate always verifies the chain and the name, also when this kind is allowed, and no `tls` block without verification is written.";
    TLS_HOST_CHECK: Unsafe PASSES ASSUMED "tls-host-check-off" "KrakenD can skip the name check of the certificate here. Arkgate always verifies the name, also when this kind is allowed, and no `tls` block without the name check is written.";
    TLS_OTHER: Unsafe PASSES ASSUMED "tls-setting-not-translated" "This client TLS setting is not carried over in this version. Arkgate keeps verification on with TLS 1.2 or 1.3 and its own cipher settings.";
    HOST_SCHEME: Unsupported BLOCKS KNOWN "host-scheme" "Only `http://` and `https://` are read.";
    HOST_ADDRESS: Unsupported BLOCKS KNOWN "host-address" "Not an address that a request can be sent to.";
    HOST_NAME: ManualAction BLOCKS KNOWN "host-name" "An upstream is an address today, and a name is never resolved here. Give the address, or write a pool that takes its endpoints from DNS.";
    HOST_SECRET: ManualAction BLOCKS KNOWN "host-credentials" "A host with credentials is not read. Give the upstream an address and keep the secret out of the policy.";
    LISTENER: ManualAction PASSES KNOWN "listener" "Belongs to a `listener` line of the process file. The translator reads no key and binds nothing.";
    PLUGIN: ManualAction PASSES KNOWN "not-run" "Scripts, plugins and modifiers are never loaded or run. Decide what replaces this one.";
    NOT_RUN: ManualAction BLOCKS KNOWN "not-run" "Scripts, plugins and modifiers are never loaded or run. Decide what replaces this one.";
    TEMPLATE: ManualAction BLOCKS KNOWN "template-marker" "Looks like a template that was not rendered. Templates are never rendered here. Render the file first.";
    VARIABLE: Unsafe PASSES KNOWN "path-variable" "Arkgate has no matcher with a variable segment. When the kind is allowed, the route takes the prefix in front of the first variable, and a rule refuses with 404 what the pattern does not take. Rules do not run on a `gateway` listener: use `waf+gateway`, or the route is wider than the endpoint.";
    HEADER_LIST: Unsafe PASSES ASSUMED "header-allow-list" "KrakenD forwards only the listed request headers, and none without a list. Arkgate forwards all and has no allow list. When the kind is allowed, the route removes Authorization and Cookie unless they are listed, and every other header passes.";
    QUERY_LIST: Unsafe PASSES ASSUMED "query-allow-list" "KrakenD forwards only the listed query parameters, and none without a list. Arkgate forwards the whole query and cannot drop a part of it.";
    REWRITTEN: Unsafe PASSES ASSUMED "answer-not-rewritten" "KrakenD decodes the answer and writes its own, without the status and the headers of the backend. Arkgate passes the answer as it is, so a client would see them.";
    FILTER: Unsafe PASSES ASSUMED "body-filter-not-translated" "KrakenD removes members of the answer here. Arkgate would pass them. `transform-response` can do this and is not written in this version.";
    JWT: Unsafe PASSES ASSUMED "jwt-needs-the-operator" "KrakenD checks a token here. Arkgate checks one per route from a `jwt` line in the process file with a local key file. The key URL is never fetched. Add that line for this route before allowing the kind.";
    NOT_CARRIED: Unsafe PASSES ASSUMED "restriction-not-translated" "This setting refuses or limits requests, or adds protection to answers. It is not carried over in this version, so the route would be more open.";
    UNKNOWN_NAMESPACE: Unsafe PASSES ASSUMED "unknown-namespace" "This version does not know the namespace. It may restrict requests, so the route is held back.";
}

type Table = [(&'static str, Verdict)];

const ROOT: &Table = &[
    ("$schema", NO_EFFECT),
    ("name", NO_EFFECT),
    ("version", READ),
    ("host", INHERITED),
    ("output_encoding", INHERITED),
    ("port", LISTENER),
    ("listen_ip", LISTENER),
    ("tls", LISTENER),
    ("read_header_timeout", LISTENER),
    ("plugin", PLUGIN),
    ("timeout", TIMEOUT),
    ("cache_ttl", CACHE),
];

const ENDPOINT: &Table = &[
    ("timeout", TIMEOUT),
    ("cache_ttl", CACHE),
    ("concurrent_calls", CONCURRENT),
];

const BACKEND: &Table = &[
    ("allow", FILTER),
    ("deny", FILTER),
    ("mapping", SHAPE),
    ("group", SHAPE),
    ("target", SHAPE),
    ("is_collection", SHAPE),
    ("sd", POOL),
    ("sd_scheme", POOL),
    ("input_headers", NOT_CARRIED),
    ("input_query_strings", NOT_CARRIED),
];

/// A name that ends in `/` stands for every namespace that starts with it.
const NAMESPACES: &Table = &[
    ("auth/validator", JWT),
    ("auth/", NOT_CARRIED),
    ("qos/ratelimit/", NOT_CARRIED),
    ("qos/circuit-breaker", BREAKER),
    ("qos/http-cache", CACHE),
    ("security/cors", CORS),
    ("security/", NOT_CARRIED),
    ("validation/", NOT_CARRIED),
    ("modifier/", NOT_RUN),
    ("plugin/", NOT_RUN),
    ("backend/", BACKEND_KIND),
    ("proxy", PROXY),
    ("telemetry/", TELEMETRY),
    ("router", ROUTER),
    ("documentation/", NO_EFFECT),
];

fn find(table: &Table, name: &str, unknown: Verdict) -> Verdict {
    let hit =
        |(key, _): &&(&str, Verdict)| *key == name || (key.ends_with('/') && name.starts_with(key));
    table
        .iter()
        .find(hit)
        .map_or(unknown, |(_, verdict)| *verdict)
}

/// One step of an RFC 6901 pointer.
fn step(base: &str, name: &str) -> String {
    format!("{base}/{}", name.replace('~', "~0").replace('/', "~1"))
}

fn text(node: &Node) -> Option<&str> {
    match node {
        Node::Text(text) => Some(text),
        _ => None,
    }
}

/// The segments of a plain path, each with whether it is a variable.
/// `None` for anything that this version does not read as a path.
fn segments(path: &str) -> Option<Vec<(&str, bool)>> {
    if path == "/" {
        return Some(Vec::new());
    }
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let one = |segment| {
        let name = str::strip_prefix(segment, '{').and_then(|s| s.strip_suffix('}'));
        match name {
            Some(name) if !name.is_empty() && name.bytes().all(word) => Some((segment, true)),
            None if !matches!(segment, "" | "." | "..") && segment.bytes().all(plain) => {
                Some((segment, false))
            }
            _ => None,
        }
    };
    (path.len() <= 1024).then_some(())?;
    path.strip_prefix('/')?.split('/').map(one).collect()
}

fn join(segments: &[(&str, bool)]) -> Option<String> {
    (!segments.is_empty()).then(|| segments.iter().map(|(s, _)| format!("/{s}")).collect())
}

/// The prefix to strip and the prefix to prepend that turn the path of an
/// endpoint into the path of its backend, when a prefix swap can do that.
fn prefix_swap<'a>(
    from: &'a [(&'a str, bool)],
    to: &'a [(&'a str, bool)],
) -> Option<[Option<String>; 2]> {
    let same = from.iter().rev().zip(to.iter().rev());
    let same = same.take_while(|(a, b)| a == b).count();
    let head = |all: &'a [(&'a str, bool)]| all.get(..all.len() - same).unwrap_or_default();
    let (strip, prepend) = (head(from), head(to));
    let variable = strip.iter().chain(prepend).any(|(_, variable)| *variable);
    // A prefix in front of `/` would leave a slash at the end.
    (!variable && (to.is_empty() || !from.is_empty())).then(|| [join(strip), join(prepend)])
}

/// One address and how a backend reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Plain(SocketAddr),
    /// An `https://` address with an IP literal. Its certificate needs a
    /// server name that the config does not give.
    TlsAddress(SocketAddr),
    /// An `https://` host name. The server name is the host; the address
    /// is left to the operator because no name is resolved here.
    TlsName {
        name: String,
        port: u16,
    },
}

/// A TLS server name as the design accepts it: lower case, DNS labels,
/// 1 to 253 characters, no trailing dot and no IP address.
fn server_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let numeric = lower.bytes().all(|b| b.is_ascii_digit());
    let valid = (1..=253).contains(&lower.len())
        && lower.split('.').all(label)
        && !lower
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()) && numeric);
    (valid && lower.parse::<IpAddr>().is_err()).then_some(lower)
}

/// A CA path this translator writes into a KDL string and the operator
/// moves beside the process file. Only a simple visible path is copied.
fn ca_path(path: &str) -> bool {
    (1..=256).contains(&path.len())
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-:@+".contains(&b))
}

/// The target of a host such as `http://10.0.0.5:8080` or
/// `https://name:8443`. No name is resolved and no socket is opened.
fn target(host: &str) -> Result<Target, Verdict> {
    if host.contains('@') {
        return Err(HOST_SECRET);
    }
    let (rest, tls) = if let Some(rest) = host.strip_prefix("http://") {
        (rest, false)
    } else if let Some(rest) = host.strip_prefix("https://") {
        (rest, true)
    } else {
        return Err(HOST_SCHEME);
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let default_port = if tls { 443 } else { 80 };
    let bare = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']'));
    let ip = || bare.unwrap_or(rest).parse::<IpAddr>();
    if let Ok(address) = rest.parse::<SocketAddr>() {
        if address.port() == 0 || address.ip().is_unspecified() {
            return Err(HOST_ADDRESS);
        }
        return Ok(if tls {
            Target::TlsAddress(address)
        } else {
            Target::Plain(address)
        });
    }
    if let Ok(ip) = ip() {
        if ip.is_unspecified() {
            return Err(HOST_ADDRESS);
        }
        let address = SocketAddr::new(ip, default_port);
        return Ok(if tls {
            Target::TlsAddress(address)
        } else {
            Target::Plain(address)
        });
    }
    if !tls {
        return Err(HOST_NAME);
    }
    let (name, port) = match rest.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && !name.contains(']') => {
            let port = port.parse::<u16>().map_err(|_| HOST_NAME)?;
            (name, port)
        }
        Some(_) => return Err(HOST_NAME),
        None => (rest, default_port),
    };
    if port == 0 {
        return Err(HOST_ADDRESS);
    }
    let name = server_name(name).ok_or(HOST_NAME)?;
    Ok(Target::TlsName { name, port })
}

/// The pointer, below this node, of its first string with a template
/// marker. Member names count too.
fn marker(node: &Node) -> Option<String> {
    match node {
        Node::Text(text) => text.contains("{{").then(String::new),
        Node::List(items) => {
            let inside = |(index, item)| Some(format!("/{index}{}", marker(item)?));
            items.iter().enumerate().find_map(inside)
        }
        Node::Object(members) => members.iter().find_map(|(name, value)| {
            let rest = if name.contains("{{") {
                String::new()
            } else {
                marker(value)?
            };
            Some(step("", name) + &rest)
        }),
        _ => None,
    }
}

/// A route that could be written, before it is known whether it may be.
struct Candidate {
    index: usize,
    route: m::Route,
    /// The method and the place in lower case, to find overlaps.
    place: String,
    prefix: bool,
}

/// Where a private CA came from in `client_tls`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CaState {
    None,
    Path(String),
    Manual,
}

/// One upstream line or a commented template for the operator.
#[derive(Clone, Debug, PartialEq, Eq)]
enum UpstreamDef {
    Plain(SocketAddr),
    TlsTemplate {
        address: Option<SocketAddr>,
        server_name: Option<String>,
        port: u16,
        ca: CaState,
    },
}

impl UpstreamDef {
    fn report_address(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain(address) => Some(*address),
            Self::TlsTemplate { .. } => None,
        }
    }

    fn line(&self, name: &str) -> String {
        match self {
            Self::Plain(address) => {
                format!("upstream name=\"{name}\" address=\"{address}\"\n")
            }
            Self::TlsTemplate {
                address,
                server_name,
                port,
                ca,
            } => {
                let server = server_name.as_deref().unwrap_or("<server-name>");
                let place = address.map_or_else(
                    || format!("<address>:{port}"),
                    |address| address.to_string(),
                );
                let ca = match ca {
                    CaState::None => String::new(),
                    CaState::Path(path) => format!("; ca \"{path}\""),
                    CaState::Manual => "; ca \"<ca-file>\"".to_owned(),
                };
                format!(
                    "// upstream name=\"{name}\" address=\"{place}\" {{ tls {{ server-name \"{server}\"{ca} }} }}\n"
                )
            }
        }
    }
}

struct Translator<'a> {
    root: &'a BTreeMap<String, Node>,
    entries: Vec<Entry>,
    upstreams: Vec<UpstreamDef>,
    ca: CaState,
}

impl Translator<'_> {
    fn note(&mut self, pointer: String, setting: &str, implied: bool, verdict: Verdict) {
        self.entries.push(Entry {
            pointer,
            setting: setting.to_owned(),
            implied,
            class: verdict.class,
            code: verdict.code,
            detail: verdict.detail,
            blocking: verdict.blocking,
            unverified: verdict.unverified,
        });
    }

    /// Notes a member, or its default at the object that lacks it.
    fn member(&mut self, base: &str, name: &str, present: bool, verdict: Verdict) {
        let pointer = if present {
            step(base, name)
        } else {
            base.to_owned()
        };
        self.note(pointer, name, !present, verdict);
    }

    /// Reads `client_tls`, whose known settings are the CA paths and the
    /// switches that weaken TLS. Verification is never turned off.
    fn client_tls(&mut self, node: &Node) {
        let Node::Object(members) = node else {
            return self.note("/client_tls".to_owned(), "client_tls", false, WRONG_TYPE);
        };
        for (name, value) in members {
            match name.as_str() {
                "allow_insecure_connections" | "disable_host_checking" => {
                    self.weak_tls("/client_tls", name, value);
                }
                "ca_certs" => self.ca_certs(value),
                _ => self.member("/client_tls", name, true, TLS_OTHER),
            }
        }
    }

    /// A root or `client_tls` switch that weakens TLS is unsafe, and no
    /// translation ever turns verification off, also with its kind allowed.
    fn weak_tls(&mut self, base: &str, name: &str, value: &Node) {
        let weak = match name {
            "allow_insecure_connections" => TLS_INSECURE,
            _ => TLS_HOST_CHECK,
        };
        let verdict = match value {
            Node::Bool(true) => weak,
            Node::Bool(false) => READ,
            _ => WRONG_TYPE,
        };
        self.member(base, name, true, verdict);
    }

    fn ca_certs(&mut self, value: &Node) {
        let (verdict, state) = match value {
            Node::List(items) if items.is_empty() => (TLS_CA_NONE, CaState::None),
            Node::List(items) => match items.as_slice() {
                [Node::Text(path)] if ca_path(path) => (TLS_CA, CaState::Path(path.clone())),
                _ => (TLS_CA_MANUAL, CaState::Manual),
            },
            _ => (TLS_CA_MANUAL, CaState::Manual),
        };
        self.ca = state;
        self.member("/client_tls", "ca_certs", true, verdict);
    }

    fn namespaces(&mut self, base: &str, node: &Node) {
        let Node::Object(members) = node else {
            return self.note(base.to_owned(), "extra_config", false, WRONG_TYPE);
        };
        for name in members.keys() {
            self.member(base, name, true, find(NAMESPACES, name, UNKNOWN_NAMESPACE));
        }
    }

    /// Notes the first template marker in a member, if it has one. One
    /// entry per member holds the route back and keeps the report small.
    fn template(&mut self, base: &str, name: &str, value: &Node) {
        let found = if name.contains("{{") {
            Some(String::new())
        } else {
            marker(value)
        };
        if let Some(rest) = found {
            self.note(step(base, name) + &rest, "", false, TEMPLATE);
        }
    }

    /// `no-op` passes the answer. Everything else is decoded and rewritten
    /// by KrakenD, which hides the status and the headers of the backend.
    fn encoding(&mut self, base: &str, name: &str, value: Option<&Node>, fallback: Option<&Node>) {
        let verdict = match value.or(fallback) {
            Some(Node::Text(text)) if text == "no-op" => PASS_THROUGH,
            Some(Node::Text(_)) | None => REWRITTEN,
            Some(_) => WRONG_TYPE,
        };
        self.member(base, name, value.is_some(), verdict);
    }

    /// An allow list of KrakenD. Returns the names in lower case when it is
    /// one, and `None` when everything is forwarded, as Arkgate does.
    fn allow_list(&mut self, base: &str, name: &str, value: Option<&Node>) -> Option<Vec<String>> {
        let names: Vec<String> = match value {
            Some(Node::List(items)) => items
                .iter()
                .filter_map(text)
                .map(str::to_lowercase)
                .collect(),
            Some(_) => {
                self.member(base, name, true, WRONG_TYPE);
                return Some(Vec::new());
            }
            None => Vec::new(),
        };
        let all = names == ["*"];
        let list = if name == "input_headers" {
            HEADER_LIST
        } else {
            QUERY_LIST
        };
        self.member(
            base,
            name,
            value.is_some(),
            if all { FORWARD_ALL } else { list },
        );
        (!all).then_some(names)
    }

    /// The upstream for the one host of a backend. A host name is never
    /// resolved and an IP address is no certificate name: each yields a
    /// commented `tls` block for the operator, and no route.
    fn upstream(&mut self, base: &str, own: Option<&Node>) -> Option<String> {
        let parsed = match own.or(self.root.get("host")) {
            None => Err(NO_HOST),
            Some(Node::List(hosts)) => match hosts.as_slice() {
                [Node::Text(host)] => target(host),
                [_] | [] => Err(WRONG_TYPE),
                _ => Err(POOL),
            },
            Some(_) => Err(WRONG_TYPE),
        };
        let (verdict, def, usable) = match parsed {
            Ok(Target::Plain(address)) => (UPSTREAM, Some(UpstreamDef::Plain(address)), true),
            Ok(Target::TlsAddress(address)) => (
                TLS_SERVER_NAME,
                Some(UpstreamDef::TlsTemplate {
                    address: Some(address),
                    server_name: None,
                    port: address.port(),
                    ca: self.ca.clone(),
                }),
                false,
            ),
            Ok(Target::TlsName { name, port }) => (
                TLS_NAME,
                Some(UpstreamDef::TlsTemplate {
                    address: None,
                    server_name: Some(name),
                    port,
                    ca: self.ca.clone(),
                }),
                false,
            ),
            Err(verdict) => (verdict, None, false),
        };
        let name = def.map(|def| {
            let known = self.upstreams.iter().position(|other| other == &def);
            let index = known.unwrap_or_else(|| {
                self.upstreams.push(def);
                self.upstreams.len() - 1
            });
            format!("kd-u{index}")
        });
        // The host of the file is one setting, noted once at the root. What
        // it means for this backend is noted here.
        self.member(base, "host", own.is_some(), verdict);
        name.filter(|_| usable)
    }

    /// Reads one endpoint, notes every setting and builds its route when
    /// the route can reach the right place.
    fn endpoint(&mut self, index: usize, node: &Node) -> Option<Candidate> {
        let base = format!("/endpoints/{index}");
        let Node::Object(endpoint) = node else {
            self.note(base, "", false, WRONG_TYPE);
            return None;
        };
        let has = |name| endpoint.contains_key(name);
        let mut backend = None;
        for (name, value) in endpoint {
            let verdict = match (name.as_str(), value) {
                ("endpoint" | "method" | "output_encoding", _)
                | ("input_headers" | "input_query_strings", _) => continue,
                ("extra_config", _) => {
                    self.namespaces(&step(&base, name), value);
                    continue;
                }
                ("concurrent_calls", Node::Number(Some(1))) => READ,
                ("backend", Node::List(list)) => match list.as_slice() {
                    [Node::Object(one)] => {
                        backend = Some(one);
                        continue;
                    }
                    [_, _, ..] => SEVERAL,
                    _ => WRONG_TYPE,
                },
                ("backend", _) => WRONG_TYPE,
                _ => find(ENDPOINT, name, UNKNOWN_MEMBER),
            };
            self.member(&base, name, true, verdict);
        }
        let path = endpoint.get("endpoint").and_then(text);
        let from = path.and_then(segments);
        let variable = from.as_ref().is_some_and(|s| s.iter().any(|(_, v)| *v));
        let place = match &from {
            None => BAD_PATH,
            Some(_) if variable => VARIABLE,
            Some(_) => LENIENT,
        };
        self.member(&base, "endpoint", has("endpoint"), place);
        if !has("timeout") && !self.root.contains_key("timeout") {
            self.member(&base, "timeout", false, TIMEOUT);
        }
        let method = match endpoint.get("method") {
            None => Some("GET"),
            Some(Node::Text(m)) => ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
                .into_iter()
                .find(|known| known == m),
            Some(_) => None,
        };
        let known = if method.is_some() { READ } else { WRONG_TYPE };
        self.member(&base, "method", has("method"), known);
        let fallback = self.root.get("output_encoding");
        self.encoding(
            &base,
            "output_encoding",
            endpoint.get("output_encoding"),
            fallback,
        );
        let headers = self.allow_list(&base, "input_headers", endpoint.get("input_headers"));
        self.allow_list(
            &base,
            "input_query_strings",
            endpoint.get("input_query_strings"),
        );
        let Some(backend) = backend else {
            if !has("backend") {
                self.member(&base, "backend", false, WRONG_TYPE);
            }
            return None;
        };

        let base = format!("{base}/backend/0");
        for (name, value) in backend {
            match name.as_str() {
                "host" | "url_pattern" | "method" | "encoding" => {}
                "extra_config" => self.namespaces(&step(&base, name), value),
                _ => self.member(&base, name, true, find(BACKEND, name, UNKNOWN_MEMBER)),
            }
        }
        let upstream = self.upstream(&base, backend.get("host"));
        self.encoding(&base, "encoding", backend.get("encoding"), None);
        let same_method = backend.get("method").is_none_or(|value| {
            let same = text(value).is_some() && text(value) == method;
            self.member(
                &base,
                "method",
                true,
                if same { READ } else { METHOD_CHANGE },
            );
            same
        });
        let to = backend.get("url_pattern").and_then(text).and_then(segments);
        let swap = from
            .as_ref()
            .zip(to.as_ref())
            .and_then(|(from, to)| prefix_swap(from, to));
        let pattern = match &swap {
            None => BAD_PATH,
            Some([None, None]) => READ,
            Some(_) => PREFIX_SWAP,
        };
        self.member(
            &base,
            "url_pattern",
            backend.contains_key("url_pattern"),
            pattern,
        );

        let (path, from, method) = (path?, from?, method?);
        let [strip_prefix, prepend_prefix] = swap?;
        let upstream = same_method.then_some(upstream).flatten()?;
        let mut matcher = m::RouteMatch {
            methods: vec![method.to_owned()],
            ..m::RouteMatch::default()
        };
        let mut rules = Vec::new();
        if variable {
            // The prefix in front of the first variable, and a rule that
            // refuses what the whole pattern does not take.
            let fixed = from.iter().take_while(|(_, variable)| !variable);
            let prefix: String = fixed.map(|(s, _)| format!("/{s}")).collect();
            matcher.path_prefix = Some(prefix + "/");
            let part = |(s, variable): &(&str, bool)| match variable {
                true => "/[^/]+".to_owned(),
                false => format!("/{}", s.replace('.', "\\.")),
            };
            let regex = format!("^{}$", from.iter().map(part).collect::<String>());
            rules.push(m::Rule {
                id: format!("kd-e{index}-path"),
                mode: m::Mode::Enforce,
                when: m::Condition::Not(Box::new(m::Condition::Path(m::StrMatch::Regex(regex)))),
                action: m::Action {
                    kind: m::ActionKind::Block,
                    status: Some(404),
                    body: None,
                    to: None,
                    strip_credentials: None,
                    reason: "KD_PATH_PATTERN".to_owned(),
                },
            });
        } else {
            matcher.path = Some(path.to_owned());
        }
        // With an allow list the route is unsafe and is only written for a
        // caller that allows that. It then hides the two credentials at least.
        let hide = |name: &&str| headers.iter().flatten().all(|l| l != name && l != "*");
        let remove = |name: &str| m::HeaderEdit {
            name: name.to_owned(),
            set: None,
            remove: true,
        };
        let hidden = ["authorization", "cookie"]
            .into_iter()
            .filter(hide)
            .map(remove);
        let rewrite = m::Rewrite {
            request_headers: headers.iter().flat_map(|_| hidden.clone()).collect(),
            host: None,
            strip_prefix,
            prepend_prefix,
        };
        let place = matcher.path.as_ref().or(matcher.path_prefix.as_ref())?;
        Some(Candidate {
            index,
            place: format!("{method} {}", place.to_lowercase()),
            prefix: variable,
            route: m::Route {
                id: format!("kd-e{index}"),
                matcher,
                upstream,
                on_engine_error: m::FailPolicy::FailClosed,
                cors: None,
                body: None,
                rules,
                rate_limits: Vec::new(),
                crs: None,
                crs_off: false,
                rewrite: (rewrite != m::Rewrite::default()).then_some(rewrite),
                transform_response: None,
                cache_response: None,
                aggregate_response: None,
                compress_response: None,
                ws_message: None,
                grpc: None,
                behavior: None,
            },
        })
    }
}

/// Translates a KrakenD version 3 configuration. `allow` names the kinds
/// of [`UNSAFE_KINDS`] that the caller accepts: an endpoint with `unsafe`
/// entries gets its route only when every kind among them is named. The
/// entries stay `unsafe` and the report says which kinds each route used.
pub fn translate(source: &[u8], allow: &[&str]) -> Result<Output, Error> {
    if source.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    if allow.iter().any(|kind| !UNSAFE_KINDS.contains(kind)) {
        return Err(Error::UnknownKind);
    }
    let allowed = |kind: &&str| allow.contains(kind);
    let allow: Vec<&'static str> = UNSAFE_KINDS.into_iter().filter(allowed).collect();
    let tree = parse(source)?;
    let root = match &tree {
        Node::Object(root) if root.get("version") == Some(&Node::Number(Some(3))) => root,
        _ => return Err(Error::NotVersion3),
    };
    let endpoints = match root.get("endpoints") {
        Some(Node::List(endpoints)) => endpoints.as_slice(),
        None => &[],
        Some(_) => return Err(Error::NotVersion3),
    };
    if endpoints.len() > MAX_ENDPOINTS {
        return Err(Error::TooManyEndpoints);
    }
    let mut t = Translator {
        root,
        entries: Vec::new(),
        upstreams: Vec::new(),
        ca: CaState::None,
    };
    for (name, value) in root {
        match name.as_str() {
            "endpoints" => continue,
            "extra_config" => t.namespaces("/extra_config", value),
            "client_tls" => t.client_tls(value),
            "allow_insecure_connections" | "disable_host_checking" => t.weak_tls("", name, value),
            _ => t.member("", name, true, find(ROOT, name, UNKNOWN_MEMBER)),
        }
        t.template("", name, value);
    }
    let build = |(index, node): (usize, &Node)| {
        t.template("/endpoints", &index.to_string(), node);
        t.endpoint(index, node)
    };
    let mut candidates: Vec<Candidate> = endpoints.iter().enumerate().filter_map(build).collect();

    // The first route that matches wins, so two routes must not take the
    // same place. Exact places are written first and may lie under a prefix.
    let overlaps = |a: &Candidate, b: &Candidate| {
        let nested = a.place.starts_with(&b.place) || b.place.starts_with(&a.place);
        a.index != b.index
            && a.prefix == b.prefix
            && if a.prefix { nested } else { a.place == b.place }
    };
    let clashes = |a: &&Candidate| candidates.iter().any(|b| overlaps(a, b));
    let clash: Vec<usize> = candidates.iter().filter(clashes).map(|a| a.index).collect();
    for index in &clash {
        let pointer = format!("/endpoints/{index}/endpoint");
        if let Some(entry) = t.entries.iter_mut().find(|e| e.pointer == pointer) {
            entry.class = entry.class.max(OVERLAP.class);
            (entry.code, entry.detail, entry.blocking) = (OVERLAP.code, OVERLAP.detail, true);
        }
    }
    candidates.retain(|c| !clash.contains(&c.index));
    candidates.sort_by_key(|c| (c.prefix, c.index));

    if t.entries.len() > MAX_ENTRIES {
        return Err(Error::TooManySettings);
    }
    // What holds each endpoint back: whether something blocks, the unsafe
    // kinds, and the pointers. An entry outside `endpoints` counts for all
    // of them.
    let mut held = vec![(false, Vec::new(), Vec::new()); endpoints.len()];
    let mut all = (false, Vec::new(), Vec::new());
    for entry in t.entries.iter().filter(|e| e.blocking || e.class == Unsafe) {
        let inside = entry.pointer.strip_prefix("/endpoints/");
        let index = inside.and_then(|rest| rest.split('/').next()?.parse::<usize>().ok());
        let slot = index
            .and_then(|index| held.get_mut(index))
            .unwrap_or(&mut all);
        slot.0 |= entry.blocking;
        if entry.class == Unsafe && !slot.1.contains(&entry.code) {
            slot.1.push(entry.code);
        }
        let short = entry.pointer.len() <= MAX_BECAUSE_BYTES;
        if short && slot.2.len() < MAX_BECAUSE && slot.2.last() != Some(&entry.pointer) {
            slot.2.push(entry.pointer.clone());
        }
    }
    let mut report_endpoints = Vec::new();
    for (index, (blocking, own, mut because)) in held.into_iter().enumerate() {
        because.extend(all.2.iter().take(MAX_BECAUSE - because.len()).cloned());
        let built = candidates.iter().any(|c| c.index == index);
        // The kinds of this endpoint and of the root, in the fixed order.
        let risky = |kind: &&str| own.contains(kind) || all.1.contains(kind);
        let kinds: Vec<&'static str> = UNSAFE_KINDS.into_iter().filter(risky).collect();
        let status = match (blocking || all.0 || !built, kinds.is_empty()) {
            (true, _) => Status::NotTranslatable,
            (false, true) => Status::Emitted,
            (false, false) if kinds.iter().all(|kind| allow.contains(kind)) => {
                Status::EmittedUnsafe
            }
            (false, false) => Status::WithheldUnsafe,
        };
        let emitted = matches!(status, Status::Emitted | Status::EmittedUnsafe);
        report_endpoints.push(Endpoint {
            pointer: format!("/endpoints/{index}"),
            status,
            route: emitted.then(|| format!("kd-e{index}")),
            because,
            allowed: if emitted { kinds } else { Vec::new() },
        });
    }
    let written = |index: usize| {
        report_endpoints
            .get(index)
            .is_some_and(|e| e.route.is_some())
    };
    candidates.retain(|c| written(c.index));

    let count = |class| t.entries.iter().filter(|e| e.class == class).count();
    let summary = Summary {
        supported: count(Class::Supported),
        translated: count(Class::Translated),
        emulated: count(Class::Emulated),
        unsupported: count(Unsupported),
        manual_action: count(Class::ManualAction),
        unsafe_: count(Unsafe),
        endpoints: endpoints.len(),
        routes: candidates.len(),
    };
    let upstreams: Vec<Upstream> = (t.upstreams.iter().enumerate())
        .filter_map(|(index, def)| {
            Some(Upstream {
                name: format!("kd-u{index}"),
                address: def.report_address()?,
            })
        })
        .collect();
    let lines: String = (t.upstreams.iter().enumerate())
        .map(|(index, def)| def.line(&format!("kd-u{index}")))
        .collect();
    let digest = Sha256::digest(source);
    Ok(Output {
        policy: m::Policy {
            schema_version: arkgate_config::SCHEMA_VERSION,
            routes: candidates.into_iter().map(|c| c.route).collect(),
            ..m::Policy::default()
        },
        upstreams: lines,
        report: Report {
            format: "arkgate-krakend-report",
            schema: 1,
            source_sha256: digest.iter().map(|b| format!("{b:02x}")).collect(),
            allow_unsafe: allow,
            summary,
            upstreams,
            endpoints: report_endpoints,
            entries: t.entries,
        },
    })
}
