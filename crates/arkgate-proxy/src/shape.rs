//! Shapes: what a client looks like below HTTP, beside what it
//! says that it is.
//!
//! **Two shapes of a connection**, each 64 bits of a SHA-256 that are
//! written as 16 hex digits:
//!
//! - `tls`: the ciphers that the client offered in its ClientHello, in
//!   their order, with the values that are only there to keep servers
//!   tolerant (GREASE, RFC 8701) taken out and noted as one bit, and the
//!   compression methods. The TLS library of a program decides them, and
//!   a `User-Agent` does not.
//! - `h2`: the settings with which the client opened HTTP/2, in their
//!   order, the first change of the window of the connection, and how
//!   many priorities it sent before its first request. The HTTP library
//!   decides them.
//!
//! The hash has no key: one program has one shape at every proxy and
//! after every start, so a shape of a record can be listed in a policy
//! and shared. It names software and no person. It is no fingerprint of
//! any public format: the safe interface of the TLS library gives the
//! ciphers and not the extensions, and this workspace has no `unsafe`.
//!
//! **Where a shape comes from.** A connection that the proxy accepted
//! itself has the two above. A request that came through a trusted
//! ingress is on the connection of the ingress, so it has no shape,
//! unless the policy names the header in which the ingress says what it
//! saw: the value of that header is hashed into a `tls` shape of its
//! own. The header is taken off every request that came through no
//! ingress, so a client cannot choose its shape.
//!
//! **What is said of a request**, in the field `shape` of its record:
//!
//! - `listed`: a shape of it is one that the policy lists.
//! - `http1`: it names a browser and speaks HTTP/1 on a connection that
//!   was offered HTTP/2. A browser takes HTTP/2 where it can.
//! - `rare` and `rare-h2`: it names a browser, and few of the clients
//!   that name that browser have its shape while many have another.
//! - `moved` and `carried`: its session began with another shape, or in
//!   another program.
//!
//! None of it stops a request. The inputs `shape-listed`,
//! `shape-changed` and `false-browser` of the combined score count them.
//!
//! **Cost.** One SHA-256 of some hundred bytes for a handshake and one
//! for the first frames of an HTTP/2 connection. A request reads two
//! atomics, searches the `User-Agent` for five words, and takes a lock
//! only for a session and, at most every ten seconds for one client and
//! shape, for the shapes of its browser.

use std::{
    any::Any,
    net::IpAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use arc_swap::ArcSwapOption;
use arkgate_behavior::{
    HashKey, Tick,
    shape::{self as model, Company, Engine, Kind, Program, Seen, Sessions, Standing, Test},
    signal::TAG_SHAPE,
};
use arkgate_engine::{
    CompiledPolicy,
    given::Holder,
    shapes::{self as ir, Shapes as Node},
};
use openssl::{
    ex_data::Index,
    ssl::{ClientHelloResponse, Ssl, SslFiletype, SslRef},
};
use pingora::{
    ErrorType, OrErr,
    listeners::{TlsAccept, tls::TlsSettings},
    protocols::tls::{SslDigest, TlsRef},
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::metrics::Metrics;

/// The most bytes of a list of ciphers that are hashed: 256 ciphers.
const MAX_CIPHERS: usize = 512;
/// The most bytes of the first frames of an HTTP/2 connection that are
/// hashed: sixteen settings, or what else fits.
const MAX_OPENING: usize = 96;
/// The most frames before the first request that are looked at.
const MAX_FRAMES: u8 = 16;
/// For this many ticks a client is not counted again for a shape.
const ASKED_FOR: u32 = 100;
/// The entries of the table that remembers who was counted lately.
const BOARD: usize = 4096;

const LISTED: &str = "listed";
const HTTP1: &str = "http1";
const RARE: &str = "rare";
const RARE_H2: &str = "rare-h2";

fn number(sha: Sha256) -> u64 {
    let digest = sha.finalize();
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes).max(1)
}

/// The shape of a list of ciphers as a ClientHello has it, two bytes
/// each, and of its compression methods. Zero for no list.
pub fn ciphers(list: &[u8], compression: &[u8]) -> u64 {
    if list.is_empty() {
        return 0;
    }
    let list = &list[..list.len().min(MAX_CIPHERS)];
    // A value of GREASE has two bytes that are alike and end in `a`.
    let grease = |pair: &&[u8]| pair.len() == 2 && pair[0] == pair[1] && pair[0] & 0x0f == 0x0a;
    let mut sha = Sha256::new();
    sha.update(b"arkgate shape v1 tls");
    sha.update([u8::from(list.chunks(2).any(|pair| grease(&pair)))]);
    for pair in list.chunks(2).filter(|pair| !grease(pair)) {
        sha.update([pair.len() as u8]);
        sha.update(pair);
    }
    let compression = &compression[..compression.len().min(8)];
    sha.update([0xff, compression.len() as u8]);
    sha.update(compression);
    number(sha)
}

/// The shape that a trusted ingress names in its header: the value as it
/// is, 1 to 256 bytes of visible ASCII. It is never the shape of a
/// connection, whatever the value.
pub fn named(value: &[u8]) -> u64 {
    let visible = |byte: &u8| byte.is_ascii_graphic();
    if value.is_empty() || value.len() > Node::MAX_VALUE || !value.iter().all(visible) {
        return 0;
    }
    let mut sha = Sha256::new();
    sha.update(b"arkgate shape v1 named");
    sha.update(value);
    number(sha)
}

/// What a ClientHello gave, kept with its connection until the handshake
/// is over.
struct Hello(u64);

/// The place of a [`Hello`] in a connection of the TLS library. `None`
/// when the library gave none: then no connection has a `tls` shape.
fn index() -> Option<Index<Ssl, Hello>> {
    static INDEX: OnceLock<Option<Index<Ssl, Hello>>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().ok())
}

fn hello(ssl: &SslRef) -> u64 {
    if ssl.client_hello_isv2() {
        return 0;
    }
    let list = ssl.client_hello_ciphers().unwrap_or(&[]);
    let compression = ssl.client_hello_compression_methods().unwrap_or(&[]);
    ciphers(list, compression)
}

/// What the proxy knows of a connection that it accepted itself. It is
/// the extension of the TLS digest of the connection, so every request
/// on it finds it.
#[derive(Debug, Default)]
pub struct Connection {
    tls: u64,
    h2: AtomicU64,
}

impl Connection {
    /// The `tls` and the `h2` shape. Zero is none.
    pub fn shapes(&self) -> (u64, u64) {
        (self.tls, self.h2.load(Ordering::Relaxed))
    }

    /// The connection of a TLS digest, when the proxy noted one.
    pub fn of(digest: &SslDigest) -> Option<&Self> {
        digest.extension.get::<Self>()
    }

    /// Notes the `h2` shape, when the client has opened HTTP/2.
    pub fn opened(&self, h2: u64) {
        self.h2.store(h2, Ordering::Relaxed);
    }
}

struct Callbacks;

#[async_trait::async_trait]
impl TlsAccept for Callbacks {
    async fn handshake_complete_callback(
        &self,
        ssl: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let noted = index().and_then(|index| ssl.ex_data(index));
        Some(Arc::new(Connection {
            tls: noted.map_or(0, |hello| hello.0),
            h2: AtomicU64::new(0),
        }))
    }
}

/// The TLS settings of a listener with this certificate and key: the
/// ones of `TlsSettings::intermediate`, and every connection gets its
/// [`Connection`].
pub fn settings(cert: &str, key: &str) -> pingora::Result<TlsSettings> {
    const ERROR: ErrorType = ErrorType::Custom("TLSConfigError");
    let mut tls = TlsSettings::with_callbacks(Box::new(Callbacks))?;
    tls.set_private_key_file(key, SslFiletype::PEM)
        .or_err_with(ERROR, || format!("fail to read key file {key}"))?;
    tls.set_certificate_chain_file(cert)
        .or_err_with(ERROR, || format!("fail to read cert file {cert}"))?;
    if let Some(index) = index() {
        tls.set_client_hello_callback(move |ssl, _alert| {
            // The library calls this from C. Nothing may unwind into it.
            let read = std::panic::AssertUnwindSafe(|| hello(ssl));
            let shape = std::panic::catch_unwind(read).unwrap_or(0);
            ssl.set_ex_data(index, Hello(shape));
            Ok(ClientHelloResponse::SUCCESS)
        });
    }
    Ok(tls)
}

/// Reads the frames with which a client opens HTTP/2, up to its first
/// request, for the `h2` shape of the connection. It is fed the frames
/// as [`crate::head`] follows them, and copies at most [`MAX_OPENING`]
/// bytes.
#[derive(Debug)]
pub struct Opening {
    bytes: [u8; MAX_OPENING],
    len: usize,
    /// The bytes of the frame that is read now which are still copied.
    take: usize,
    frames: u8,
    priorities: u8,
}

impl Default for Opening {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_OPENING],
            len: 0,
            take: 0,
            frames: 0,
            priorities: 0,
        }
    }
}

impl Opening {
    fn put(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        }
    }

    /// The head of a frame. The shape when the opening is over: the frame
    /// is the first request, or the client sent more frames before one
    /// than are looked at. Nothing is to be fed after that.
    pub fn frame(&mut self, kind: u8, flags: u8, stream: u32, length: usize) -> Option<u64> {
        self.take = 0;
        self.frames = self.frames.saturating_add(1);
        match (kind, stream) {
            // HEADERS.
            (0x1, _) => return Some(self.done()),
            // SETTINGS, and not the answer to ours.
            (0x4, 0) if flags & 0x1 == 0 => {
                self.put(0x4);
                self.take = length;
            }
            // WINDOW_UPDATE of the connection.
            (0x8, 0) => {
                self.put(0x8);
                self.take = length.min(4);
            }
            // PRIORITY.
            (0x2, _) => self.priorities = self.priorities.saturating_add(1),
            _ => {}
        }
        (self.frames >= MAX_FRAMES).then(|| self.done())
    }

    /// One byte of the content of the frame.
    pub fn byte(&mut self, byte: u8) {
        if self.take > 0 {
            self.take -= 1;
            self.put(byte);
        }
    }

    fn done(&self) -> u64 {
        let mut sha = Sha256::new();
        sha.update(b"arkgate shape v1 h2");
        sha.update(&self.bytes[..self.len]);
        sha.update([0xff, self.priorities]);
        number(sha)
    }
}

/// What the proxy made of the shape of a request, in the field `shape`
/// of the audit record. A shape names a program and no client.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ShapeRecord {
    /// The shape of the TLS connection, or the one that the ingress
    /// named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<String>,
    /// The shape of the HTTP/2 connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2: Option<String>,
    /// The browser engine that the `User-Agent` names: `chromium`,
    /// `gecko` or `webkit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub says: Option<&'static str>,
    /// What was found: `listed`, `http1`, `rare`, `rare-h2`, `moved`,
    /// `carried`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signs: Vec<&'static str>,
    /// Whether the session differs in a way that is new: the input
    /// `shape-changed` counts it once. Not written.
    #[serde(skip)]
    pub fresh: bool,
    /// The two shapes as numbers. Not written.
    #[serde(skip)]
    pub shapes: (u64, u64),
}

impl ShapeRecord {
    /// What the input `shape-listed` of the client score counts.
    pub fn listed(&self) -> bool {
        self.signs.contains(&LISTED)
    }

    /// What the input `false-browser` of the client score counts, on top
    /// of another input.
    pub fn false_browser(&self) -> bool {
        let lies = |sign: &&str| [HTTP1, RARE, RARE_H2].contains(sign);
        self.signs.iter().any(lies)
    }
}

/// A request, for [`Shapes::judge`].
pub struct Asked<'a> {
    pub node: &'a Node,
    pub headers: &'a http::HeaderMap,
    pub version: http::Version,
    pub client: IpAddr,
    /// Whether the request came through no ingress: its connection is the
    /// one of its client.
    pub direct: bool,
    /// The shapes of the connection, when the proxy noted them.
    pub connection: Option<(u64, u64)>,
    /// Whether the listener offers HTTP/2 to a client that asks.
    pub offers_h2: bool,
    /// Whether something else vouches for what the request is: the
    /// signature of an agent of the policy. It is then not asked whether
    /// it is a browser.
    pub vouched: bool,
    pub now: Tick,
}

/// Takes the header of an ingress off a request that came through none,
/// so that neither this proxy nor an upstream reads a shape that the
/// client wrote.
pub fn strip(node: &Node, request: &mut pingora::http::RequestHeader, direct: bool) {
    if let (true, Some(name)) = (direct, node.header.as_deref()) {
        request.remove_header(name);
    }
}

fn mix(key: u64) -> u64 {
    let key = (key ^ (key >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let key = (key ^ (key >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    key ^ (key >> 31)
}

struct Tables {
    company: Company,
    sessions: Sessions,
    /// Who was counted for which shape lately, and how the shape stood:
    /// 38 bits of the two, two bits of the standing, 24 bits of the tick.
    board: Box<[AtomicU64]>,
}

impl Tables {
    fn new() -> Self {
        Self {
            company: Company::new(),
            sessions: Sessions::new(),
            board: (0..BOARD).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    /// Whether `shape` is rare among the clients that name `engine`. The
    /// client is counted for it at most every ten seconds: in between the
    /// last answer stands, from one atomic.
    fn rare(&self, at: (Engine, Kind), shape: u64, client: u64, now: Tick, test: &Test) -> bool {
        if shape == 0 {
            return false;
        }
        let row = at.0 as u64 * 2 + at.1 as u64 + 1;
        let key = mix(client ^ shape.rotate_left(23) ^ row.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let Some(entry) = self.board.get((key as usize) & (BOARD - 1)) else {
            return false;
        };
        let (tag, tick) = (key >> 26, u64::from(now) & 0xff_ffff);
        let last = entry.load(Ordering::Relaxed);
        let age = tick.wrapping_sub(last & 0xff_ffff) & 0xff_ffff;
        let standing = (last >> 24) & 0x3;
        if last >> 26 == tag && standing != 0 && age < u64::from(ASKED_FOR) {
            return standing == 3;
        }
        let standing = match self.company.see(at.0, at.1, shape, client, now, test) {
            Standing::Unknown => 1,
            Standing::Usual => 2,
            Standing::Rare { .. } => 3,
        };
        entry.store(tag << 26 | standing << 24 | tick, Ordering::Relaxed);
        standing == 3
    }
}

/// The 64 bits of a keyed hash that stand for a client or a session.
fn keyed(key: &HashKey, kind: &[u8], bytes: &[u8]) -> u64 {
    let hashed = key.hash(TAG_SHAPE, &[kind, bytes]);
    let mut first = [0; 8];
    first.copy_from_slice(&hashed.as_bytes()[..8]);
    u64::from_be_bytes(first).max(1)
}

/// The shapes of one process: what follows the `shapes` node of the
/// policy.
#[derive(Default)]
pub struct Shapes {
    kept: ArcSwapOption<Tables>,
    /// What the table of sessions had evicted when the metrics were last
    /// written.
    evicted: AtomicU64,
}

impl Shapes {
    /// Follows a policy that became active. Without the node there are no
    /// tables. A policy that changes the node keeps what they hold: the
    /// numbers of the node are brought along with every request.
    pub fn retain(&self, policy: &CompiledPolicy) {
        match (policy.shapes.is_some(), self.kept.load().is_some()) {
            (true, false) => {
                self.kept.store(Some(Arc::new(Tables::new())));
                self.evicted.store(0, Ordering::Relaxed);
            }
            (false, true) => self.kept.store(None),
            _ => {}
        }
    }

    /// Whether the policy has the node.
    pub fn active(&self) -> bool {
        self.kept.load().is_some()
    }

    /// Writes the numbers of the tables into the metrics.
    pub fn publish(&self, metrics: &Metrics) {
        let stats = self.kept.load().as_ref().map(|kept| kept.sessions.stats());
        let stats = stats.unwrap_or_default();
        metrics.shape_sessions(stats.used as u64);
        let before = self.evicted.swap(stats.evicted, Ordering::Relaxed);
        metrics.shape_evicted(stats.evicted.saturating_sub(before));
    }

    /// What the shape of a request says. `None` when the policy has no
    /// node, and for a request without a shape that nothing is said of.
    pub fn judge(
        &self,
        key: &HashKey,
        asked: &Asked<'_>,
        metrics: &Metrics,
    ) -> Option<ShapeRecord> {
        let kept = self.kept.load();
        let kept = kept.as_ref()?;
        let node = asked.node;
        let header = node.header.as_deref().filter(|_| !asked.direct);
        let header = header.and_then(|name| asked.headers.get(name));
        let ((tls, h2), from) = match (asked.connection.filter(|_| asked.direct), header) {
            (Some(shapes), _) => (shapes, "connection"),
            (None, Some(value)) => ((named(value.as_bytes()), 0), "header"),
            (None, None) => ((0, 0), "none"),
        };
        let from = if tls == 0 && h2 == 0 { "none" } else { from };
        metrics.shape_seen(from);
        let agent = asked.headers.get(http::header::USER_AGENT);
        let agent = agent.map_or(&[][..], |value| value.as_bytes());
        let says = model::engine(agent).filter(|_| !asked.vouched);
        let texts = [tls, h2].map(|shape| (shape != 0).then(|| ir::write(shape)));
        let mut signs = Vec::new();
        let is_listed = |text: &String| node.listed.binary_search(text).is_ok();
        if texts.iter().flatten().any(is_listed) {
            signs.push(LISTED);
        }
        if let Some(engine) = says {
            // A browser takes HTTP/2 where it is offered. The request
            // that opens a WebSocket is the one that it sends as HTTP/1.
            let upgrades = asked.headers.contains_key(http::header::UPGRADE);
            let own = asked.direct && asked.connection.is_some();
            if own && asked.offers_h2 && asked.version < http::Version::HTTP_2 && !upgrades {
                signs.push(HTTP1);
            }
            let client = match asked.client.to_canonical() {
                IpAddr::V4(ip) => keyed(key, b"a", &ip.octets()),
                IpAddr::V6(ip) => keyed(key, b"a", &ip.octets()[..8]),
            };
            let test = Test::new(node.many, node.share, node.keep_ticks);
            if kept.rare((engine, Kind::Tls), tls, client, asked.now, &test) {
                signs.push(RARE);
            }
            if kept.rare((engine, Kind::H2), h2, client, asked.now, &test) {
                signs.push(RARE_H2);
            }
        }
        let session = match node.holder.as_ref() {
            Some(Holder::Cookie(name)) => crate::given::cookie(asked.headers, name),
            Some(Holder::Header(name)) => asked.headers.get(name.as_str()).map(|v| v.as_bytes()),
            None => None,
        };
        let session = session.filter(|v| !v.is_empty() && v.len() <= Node::MAX_HOLDER);
        let mut fresh = false;
        if let Some(value) = session {
            let (session, program) = (keyed(key, b"c", value), Program::of(agent).tag());
            let shape = model::shape_tag(tls);
            let seen = kept
                .sessions
                .see(session, program, shape, asked.now, node.keep_ticks);
            match seen {
                Some(Seen::New(change)) => {
                    signs.push(change.name());
                    fresh = true;
                }
                Some(Seen::Again(change)) => signs.push(change.name()),
                Some(Seen::First | Seen::Own) | None => {}
            }
        }
        for sign in &signs {
            metrics.shape_sign(sign);
        }
        if tls == 0 && h2 == 0 && signs.is_empty() {
            return None;
        }
        let [tls_text, h2_text] = texts;
        Some(ShapeRecord {
            tls: tls_text,
            h2: h2_text,
            says: says.map(Engine::name),
            signs,
            fresh,
            shapes: (tls, h2),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_behavior::shape::Change;

    /// The ciphers of a browser, of the same browser with other values of
    /// GREASE, and of a library.
    const BROWSER: &[u8] = &[
        0x1a, 0x1a, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0,
        0x30, 0xcc, 0xa9, 0xcc, 0xa8,
    ];
    const LIBRARY: &[u8] = &[
        0x13, 0x02, 0x13, 0x03, 0x13, 0x01, 0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0x00,
        0xff,
    ];

    #[test]
    fn the_ciphers_of_a_program_are_its_shape() {
        let shape = ciphers(BROWSER, &[0]);
        assert_ne!(shape, 0);
        assert_eq!(shape, ciphers(BROWSER, &[0]));
        // The value of GREASE is drawn for each connection, and its place
        // too: neither is a part of the shape.
        let mut drawn = BROWSER.to_vec();
        drawn[..2].copy_from_slice(&[0xfa, 0xfa]);
        assert_eq!(ciphers(&drawn, &[0]), shape);
        let moved = [&BROWSER[2..], &[0x0a, 0x0a][..]].concat();
        assert_eq!(ciphers(&moved, &[0]), shape);
        // That it is there at all is one.
        assert_ne!(ciphers(&BROWSER[2..], &[0]), shape);
        // Another order is another program, and so is another list, and
        // other compression.
        let mut swapped = BROWSER.to_vec();
        swapped.swap(3, 5);
        assert_ne!(ciphers(&swapped, &[0]), shape);
        assert_ne!(ciphers(LIBRARY, &[0]), shape);
        assert_ne!(ciphers(BROWSER, &[1, 0]), shape);
        assert_ne!(ciphers(BROWSER, &[]), shape);
        // No list is no shape, and a list of any length is read.
        assert_eq!(ciphers(&[], &[0]), 0);
        assert_ne!(ciphers(&[0x13], &[0]), 0);
        let long = vec![0x13; 70_000];
        assert_eq!(ciphers(&long, &[0]), ciphers(&long[..MAX_CIPHERS], &[0]));
    }

    #[test]
    fn a_shape_that_an_ingress_names_is_never_the_one_of_a_connection() {
        let shape = named(b"t13d1516h2_8daaf6152771_02713d6af862");
        assert_ne!(shape, 0);
        assert_eq!(shape, named(b"t13d1516h2_8daaf6152771_02713d6af862"));
        assert_ne!(shape, named(b"t13d1516h2_8daaf6152771_02713d6af863"));
        // A value that is the text of a shape is hashed as any other.
        let text = ir::write(ciphers(BROWSER, &[0]));
        assert_ne!(named(text.as_bytes()), ciphers(BROWSER, &[0]));
        let bad: [&[u8]; 5] = [b"", b"two words", b"line\n", b"\xff", &[b'a'; 257]];
        for bad in bad {
            assert_eq!(named(bad), 0, "{bad:?}");
        }
        assert_ne!(named(&[b'a'; 256]), 0);
    }

    /// A frame of a client: its kind, its flags, its stream and its
    /// content.
    type Frame<'a> = (u8, u8, u32, &'a [u8]);

    /// The shape of the frames of a client.
    fn opened(frames: &[Frame<'_>]) -> u64 {
        let mut opening = Opening::default();
        for (kind, flags, stream, content) in frames {
            if let Some(shape) = opening.frame(*kind, *flags, *stream, content.len()) {
                return shape;
            }
            content.iter().for_each(|byte| opening.byte(*byte));
        }
        panic!("the opening never ended");
    }

    const SETTINGS: &[u8] = &[0, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 0x60, 0, 0];
    const WINDOW: &[u8] = &[0, 0xef, 0, 1];
    const HEADERS: Frame<'static> = (0x1, 0x5, 1, b"head");

    #[test]
    fn the_first_frames_of_a_connection_are_its_shape() {
        let browser = [(0x4, 0, 0, SETTINGS), (0x8, 0, 0, WINDOW), HEADERS];
        let shape = opened(&browser);
        assert_ne!(shape, 0);
        assert_eq!(shape, opened(&browser));
        // The answer to the settings of the proxy, a ping and the window
        // of a stream are no part of it.
        let noisy = [
            (0x4, 0, 0, SETTINGS),
            (0x4, 0x1, 0, &[][..]),
            (0x6, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8][..]),
            (0x8, 0, 0, WINDOW),
            (0x8, 0, 3, WINDOW),
            HEADERS,
        ];
        assert_eq!(opened(&noisy), shape);
        // Other settings, another order of them, another window, no
        // window, and a priority are other programs.
        let other = [0, 4, 0, 0x60, 0, 0, 0, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0];
        let others: [&[Frame<'_>]; 7] = [
            &[(0x4, 0, 0, &other[..]), (0x8, 0, 0, WINDOW), HEADERS],
            &[(0x4, 0, 0, &SETTINGS[..12]), (0x8, 0, 0, WINDOW), HEADERS],
            &[
                (0x4, 0, 0, SETTINGS),
                (0x8, 0, 0, &[0, 0xef, 0, 2][..]),
                HEADERS,
            ],
            &[(0x4, 0, 0, SETTINGS), HEADERS],
            &[(0x8, 0, 0, WINDOW), (0x4, 0, 0, SETTINGS), HEADERS],
            &[
                (0x4, 0, 0, SETTINGS),
                (0x8, 0, 0, WINDOW),
                (0x2, 0, 3, &[0; 5][..]),
                HEADERS,
            ],
            &[HEADERS],
        ];
        for frames in others {
            let found = opened(frames);
            assert_ne!(found, 0);
            assert_ne!(found, shape, "{frames:?}");
        }
    }

    #[test]
    fn an_opening_ends_and_copies_no_more_than_it_has_room_for() {
        // A client that never sends a request is looked at for sixteen
        // frames.
        let pings = |count: usize| {
            let mut opening = Opening::default();
            for sent in 1..=count {
                if let Some(shape) = opening.frame(0x6, 0, 0, 8) {
                    return Some((sent, shape));
                }
                (0..8).for_each(|byte| opening.byte(byte));
            }
            None
        };
        assert_eq!(pings(15), None);
        let (sent, shape) = pings(40).unwrap();
        assert_eq!(sent, usize::from(MAX_FRAMES));
        assert_ne!(shape, 0);
        // Settings that are longer than the room are cut, and the frame
        // is followed to its end all the same.
        let long = vec![7; 4096];
        let cut = opened(&[(0x4, 0, 0, &long), HEADERS]);
        assert_eq!(
            cut,
            opened(&[(0x4, 0, 0, &long[..MAX_OPENING - 1]), HEADERS])
        );
        // A connection notes it, and one without TLS has nothing to note
        // it on.
        let connection = Connection::default();
        assert_eq!(connection.shapes(), (0, 0));
        connection.opened(cut);
        assert_eq!(connection.shapes(), (0, cut));
        let plain = SslDigest::new("", "", None, None, Vec::new());
        assert!(Connection::of(&plain).is_none());
    }

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    fn node() -> Node {
        Node {
            keep_ticks: Node::DEFAULT_KEEP_TICKS,
            many: 50,
            share: 5,
            holder: Some(Holder::Cookie("session".into())),
            header: Some("x-client-shape".into()),
            listed: vec![ir::write(ciphers(LIBRARY, &[0]))],
        }
    }

    struct Bench {
        shapes: Shapes,
        key: HashKey,
        metrics: Metrics,
        node: Node,
    }

    impl Bench {
        fn new() -> Self {
            let shapes = Shapes::default();
            let node = node();
            let policy = CompiledPolicy {
                shapes: Some(node.clone()),
                ..CompiledPolicy::default()
            };
            shapes.retain(&policy);
            Self {
                shapes,
                key: HashKey::new([7; 32]),
                metrics: Metrics::new().unwrap(),
                node,
            }
        }

        /// A request of the client `client` over HTTP/2 on a connection
        /// of its own with these ciphers.
        fn direct(&self, client: u8, list: &[u8], headers: &[(&str, &str)]) -> Option<ShapeRecord> {
            let connection = Some((ciphers(list, &[0]), 0x2222));
            self.ask(client, connection, true, http::Version::HTTP_2, headers)
        }

        fn ask(
            &self,
            client: u8,
            connection: Option<(u64, u64)>,
            direct: bool,
            version: http::Version,
            headers: &[(&str, &str)],
        ) -> Option<ShapeRecord> {
            let mut map = http::HeaderMap::new();
            for (name, value) in headers {
                let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
                map.append(name, value.parse().unwrap());
            }
            let asked = Asked {
                node: &self.node,
                headers: &map,
                version,
                client: IpAddr::from([198, 51, 100, client]),
                direct,
                connection,
                offers_h2: true,
                vouched: false,
                now: 100,
            };
            self.shapes.judge(&self.key, &asked, &self.metrics)
        }
    }

    #[test]
    fn a_request_has_the_shapes_of_its_connection_and_what_it_names() {
        let bench = Bench::new();
        let record = bench.direct(1, BROWSER, &[("user-agent", CHROME)]).unwrap();
        assert_eq!(record.tls, Some(ir::write(ciphers(BROWSER, &[0]))));
        assert_eq!(record.h2.as_deref(), Some("0000000000002222"));
        assert_eq!(record.says, Some("chromium"));
        assert_eq!(record.signs, Vec::<&str>::new());
        assert_eq!(record.shapes, (ciphers(BROWSER, &[0]), 0x2222));
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 3, "{json}");
        // A program that says what it is names no browser.
        let record = bench.direct(2, BROWSER, &[("user-agent", "curl/8.5.0")]);
        assert_eq!(record.unwrap().says, None);
        // A request on a connection without TLS, of which nothing is
        // said, has no record.
        let plain = bench.ask(
            3,
            None,
            true,
            http::Version::HTTP_11,
            &[("user-agent", CHROME)],
        );
        assert_eq!(plain, None);
        // A policy without the node has no record either.
        let none = Shapes::default();
        assert!(!none.active());
    }

    #[test]
    fn the_record_stays_small_and_names_no_one() {
        // Everything that can be said at once: a session has moved or was
        // carried, and not both.
        let shape = Some("f".repeat(16));
        let record = ShapeRecord {
            tls: shape.clone(),
            h2: shape,
            says: Some("chromium"),
            signs: vec![LISTED, HTTP1, RARE, RARE_H2, Change::Carried.name()],
            fresh: true,
            shapes: (u64::MAX, u64::MAX),
        };
        let size = serde_json::to_string(&record).unwrap().len();
        assert!(size <= 130, "{size}");
        // A session and an address are hashed with the key of the
        // process, and neither is in the record.
        let bench = Bench::new();
        let headers = [("user-agent", CHROME), ("cookie", "session=s3cr3t")];
        let record = bench.direct(9, BROWSER, &headers).unwrap();
        let text = serde_json::to_string(&record).unwrap();
        assert!(
            !text.contains("s3cr3t") && !text.contains("198.51"),
            "{text}"
        );
    }

    #[test]
    fn a_listed_shape_is_found_on_either_of_the_two() {
        let mut bench = Bench::new();
        let record = bench
            .direct(1, LIBRARY, &[("user-agent", "curl/8.5.0")])
            .unwrap();
        assert_eq!(record.signs, [LISTED]);
        assert!(record.listed());
        assert!(!record.false_browser());
        assert!(!bench.direct(1, BROWSER, &[]).unwrap().listed());
        bench.node.listed = vec!["0000000000002222".into()];
        assert!(bench.direct(1, BROWSER, &[]).unwrap().listed());
    }

    #[test]
    fn a_browser_that_speaks_http1_where_http2_is_offered_is_none() {
        let bench = Bench::new();
        let connection = Some((ciphers(BROWSER, &[0]), 0));
        let ask = |headers: &[(&str, &str)]| {
            let record = bench.ask(1, connection, true, http::Version::HTTP_11, headers);
            record.unwrap().signs
        };
        assert_eq!(ask(&[("user-agent", CHROME)]), [HTTP1]);
        // The request that opens a WebSocket is HTTP/1 in a browser too,
        // and a program that names no browser may speak what it likes.
        let socket = [("user-agent", CHROME), ("upgrade", "websocket")];
        assert_eq!(ask(&socket), Vec::<&str>::new());
        assert_eq!(ask(&[("user-agent", "curl/8.5.0")]), Vec::<&str>::new());
        // Over HTTP/2 there is nothing to say.
        let record = bench.direct(1, BROWSER, &[("user-agent", CHROME)]).unwrap();
        assert!(!record.false_browser());
    }

    #[test]
    fn a_shape_that_few_clients_of_a_browser_have_is_rare() {
        let bench = Bench::new();
        let browser = [("user-agent", CHROME)];
        for client in 0..200 {
            let record = bench.direct(client, BROWSER, &browser).unwrap();
            assert!(!record.false_browser(), "{client}");
        }
        // One client with the name of the browser and the ciphers of a
        // library. The shape is listed too, which is another matter.
        let record = bench.direct(250, LIBRARY, &browser).unwrap();
        assert_eq!(record.signs, [LISTED, RARE]);
        assert!(record.false_browser());
        // Under its own name it is what it says.
        let record = bench
            .direct(250, LIBRARY, &[("user-agent", "curl/8.5.0")])
            .unwrap();
        assert_eq!(record.signs, [LISTED]);
        // What vouches for a request is not asked.
        let mut map = http::HeaderMap::new();
        map.insert("user-agent", CHROME.parse().unwrap());
        let asked = Asked {
            node: &bench.node,
            headers: &map,
            version: http::Version::HTTP_2,
            client: IpAddr::from([198, 51, 100, 250]),
            direct: true,
            connection: Some((ciphers(LIBRARY, &[0]), 0x2222)),
            offers_h2: true,
            vouched: true,
            now: 100,
        };
        let record = bench
            .shapes
            .judge(&bench.key, &asked, &bench.metrics)
            .unwrap();
        assert_eq!((record.says, record.signs), (None, vec![LISTED]));
    }

    #[test]
    fn a_session_that_leaves_its_program_is_said_once() {
        let bench = Bench::new();
        let browser = [("user-agent", CHROME), ("cookie", "a=1; session=s1")];
        let script = [
            ("user-agent", "python-requests/2.32"),
            ("cookie", "session=s1"),
        ];
        let lying = [("user-agent", CHROME), ("cookie", "session=s1; b=2")];
        assert_eq!(
            bench.direct(1, BROWSER, &browser).unwrap().signs,
            Vec::<&str>::new()
        );
        let carried = bench.direct(2, LIBRARY, &script).unwrap();
        assert_eq!(carried.signs, [LISTED, Change::Carried.name()]);
        assert!(carried.fresh);
        let again = bench.direct(2, LIBRARY, &script).unwrap();
        assert_eq!(again.signs, [LISTED, Change::Carried.name()]);
        assert!(!again.fresh);
        // The same name as the browser, and the ciphers of the library.
        let moved = bench.direct(2, LIBRARY, &lying).unwrap();
        assert_eq!(moved.signs, [LISTED, Change::Moved.name()]);
        assert!(moved.fresh);
        // Another session, and a request without one, are their own.
        let other = [
            ("user-agent", "python-requests/2.32"),
            ("cookie", "session=s2"),
        ];
        assert_eq!(bench.direct(2, LIBRARY, &other).unwrap().signs, [LISTED]);
        let none = [("user-agent", "python-requests/2.32")];
        assert_eq!(bench.direct(2, LIBRARY, &none).unwrap().signs, [LISTED]);
    }

    #[test]
    fn behind_an_ingress_the_shape_is_the_one_that_the_ingress_names() {
        let bench = Bench::new();
        // The connection is the one of the ingress: its shapes are not
        // those of the client.
        let ingress = Some((ciphers(LIBRARY, &[0]), 0x2222));
        let ask = |headers: &[(&str, &str)]| {
            bench.ask(1, ingress, false, http::Version::HTTP_11, headers)
        };
        assert_eq!(ask(&[("user-agent", CHROME)]), None);
        let named_by = [("user-agent", CHROME), ("x-client-shape", "abc")];
        let record = ask(&named_by).unwrap();
        assert_eq!(record.tls, Some(ir::write(named(b"abc"))));
        assert_eq!((record.h2, record.says), (None, Some("chromium")));
        // Not `http1`: what the ingress speaks to the proxy is its own
        // matter. And not `listed`: the shape of the ingress is not the
        // one of the request.
        assert_eq!(record.signs, Vec::<&str>::new());
        // A value that is no shape is none.
        let bad = [("user-agent", CHROME), ("x-client-shape", "two words")];
        assert_eq!(ask(&bad), None);
        // A client that came through no ingress cannot name its shape:
        // the header is not read, and it is taken off.
        let direct = bench.direct(1, BROWSER, &named_by).unwrap();
        assert_eq!(direct.tls, Some(ir::write(ciphers(BROWSER, &[0]))));
        let mut request = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("x-client-shape", "abc").unwrap();
        strip(&bench.node, &mut request, false);
        assert!(request.headers.contains_key("x-client-shape"));
        strip(&bench.node, &mut request, true);
        assert!(!request.headers.contains_key("x-client-shape"));
    }
}
