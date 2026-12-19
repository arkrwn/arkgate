//! The response cache of ADR 0045: its store, and the rules for which
//! request may look into it and which answer may go into it.
//!
//! The rules prefer a miss to a doubt. Whatever they cannot read, such as
//! a header that is not text or a number that is not one, means that the
//! answer is not stored.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use arkgate_engine::ir::CacheRoute;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use lru::LruCache;
use pingora::http::RequestHeader;

/// Longest path and query of a request that takes part.
const MAX_TARGET: usize = 8192;

/// Why a request does not take part, or `None` when it does. Such a
/// request goes to the upstream as without a cache, and its answer is not
/// stored.
///
/// `Cache-Control` and `Pragma` of a request are not looked at: a client
/// cannot ask for a fresh answer.
///
/// `vary` are the headers in the key of the route. `cors` says that the
/// proxy answers for the origin itself.
pub fn bypass(req: &RequestHeader, vary: &[String], cors: bool) -> Option<&'static str> {
    if req.method != Method::GET {
        return Some("method");
    }
    // A body is not in the key, and some upstreams answer from it.
    let empty = |value: &HeaderValue| value.as_bytes() == b"0";
    if req.headers.contains_key("transfer-encoding")
        || !req.headers.get_all("content-length").iter().all(empty)
    {
        return Some("body");
    }
    // An answer for somebody who is signed in is theirs alone.
    for (name, cause) in [
        ("authorization", "authorization"),
        ("cookie", "cookie"),
        ("range", "range"),
        // What follows a change of protocol is not an answer to keep.
        ("upgrade", "upgrade"),
        ("if-match", "conditional"),
        ("if-none-match", "conditional"),
        ("if-modified-since", "conditional"),
        ("if-unmodified-since", "conditional"),
        ("if-range", "conditional"),
    ] {
        if req.headers.contains_key(name) {
            return Some(cause);
        }
    }
    if req.raw_path().len() > MAX_TARGET {
        return Some("length");
    }
    // The proxy cannot know by which header an upstream tells one client
    // from another, or lets a client change its answer: an API key, a
    // forwarded host, an override of the method. So a request takes part
    // only when every header of it is in the key or is one of those that
    // a plain fetch of a public address has.
    for name in req.headers.keys() {
        let name = name.as_str();
        let plain = PLAIN.contains(&name)
            || FETCH.contains(&name)
            || (name == "origin" && cors)
            || vary.iter().any(|v| v == name);
        if !plain {
            return Some("header");
        }
    }
    None
}

/// What a browser says about a fetch. Other names that start with `sec-`
/// are not known and keep a request out.
const FETCH: [&str; 9] = [
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "sec-gpc",
    "sec-purpose",
];

/// Request headers that do not keep a request out of the cache, though
/// they are not in the key. Those of one connection never reach the
/// upstream. The last four are removed by the proxy or written by it
/// from the address of the client, so no value of a client is in them.
const PLAIN: [&str; 24] = [
    "te",
    "keep-alive",
    "proxy-connection",
    "host",
    "accept",
    "accept-encoding",
    "accept-language",
    "user-agent",
    "referer",
    "cache-control",
    "pragma",
    "connection",
    "content-length",
    "dnt",
    "priority",
    "upgrade-insecure-requests",
    "via",
    "traceparent",
    "tracestate",
    "x-arkgate-client-ip",
    crate::trace::HEADER,
    "x-forwarded-for",
    "forwarded",
    "x-real-ip",
];

/// The key of a request. Path and query go in as the bytes that came, so
/// two spellings that an upstream may tell apart are never one entry.
pub fn key(version: &[u8], route: &str, host: &str, req: &RequestHeader, vary: &[String]) -> Key {
    let mut key = Key::default()
        .part(version)
        .part(route.as_bytes())
        .part(host.as_bytes())
        .part(req.raw_path());
    for name in vary {
        let mut values = req.headers.get_all(name.as_str()).iter().peekable();
        if values.peek().is_none() {
            key = key.maybe(None);
            continue;
        }
        // Two lines of a header and one line with both values may be two
        // things to an upstream.
        for value in values {
            key = key.maybe(Some(value.as_bytes()));
        }
        key = key.maybe(None);
    }
    key
}

/// The directives of a list header in lower case, over all its lines, or
/// `None` when a line is not text.
fn listed(headers: &HeaderMap, name: &str) -> Option<Vec<String>> {
    let mut all = Vec::new();
    for value in headers.get_all(name) {
        for item in value.to_str().ok()?.split(',') {
            let item = item.trim().to_ascii_lowercase();
            if !item.is_empty() {
                all.push(item);
            }
        }
    }
    Some(all)
}

/// How long an answer may be kept, or why it is not stored.
pub fn storable(
    route: &CacheRoute,
    status: u16,
    headers: &HeaderMap,
    body: usize,
) -> Result<Duration, &'static str> {
    if status != 200 || headers.contains_key("content-range") {
        return Err("status");
    }
    // Without a length and without chunks, the end of the connection is
    // the end of the body, and an answer that was cut off looks whole.
    // Only these two say where it ends: chunks as the last encoding, or
    // one length that is a number.
    // The last item as it is written, also when it is empty: that is
    // what the reader of the upstream connection goes by.
    let encodings = headers.get_all("transfer-encoding").iter().next_back();
    let last = match encodings.map(|line| line.to_str()) {
        Some(line) => Some(
            line.map_err(|_| "framing")?
                .rsplit(',')
                .next()
                .unwrap_or(""),
        ),
        None => None,
    };
    let mut lengths = headers.get_all("content-length").iter();
    let sure = match (last, lengths.next(), lengths.next()) {
        (Some(last), None, _) => last.trim().eq_ignore_ascii_case("chunked"),
        (None, Some(length), None) => {
            let length = length.to_str().ok();
            length.is_some_and(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
        }
        _ => false,
    };
    if !sure {
        return Err("framing");
    }
    // An answer of another kind under the same address is the mark of
    // deception: the application gave a page of its own for a path that
    // looks like a public file.
    let mut kinds = headers.get_all("content-type").iter();
    let (Some(kind), None) = (kinds.next(), kinds.next()) else {
        return Err("content-type");
    };
    let kind = kind.to_str().map_err(|_| "content-type")?;
    let kind = kind.split(';').next().unwrap_or("").trim();
    if !route
        .content_types
        .iter()
        .any(|t| t.eq_ignore_ascii_case(kind))
    {
        return Err("content-type");
    }
    if body as u64 > route.max_bytes {
        return Err("size");
    }
    if headers.contains_key("set-cookie") {
        return Err("set-cookie");
    }
    // An answer that names one origin was made for the origin that asked.
    // It is for all only when the origin is part of the key.
    let open = |value: &HeaderValue| value.as_bytes() == b"*";
    if !headers
        .get_all("access-control-allow-origin")
        .iter()
        .all(open)
        && !route.vary.iter().any(|name| name == "origin")
    {
        return Err("origin");
    }
    let encodings = listed(headers, "content-encoding").ok_or("encoding")?;
    if encodings.iter().any(|e| e != "identity") {
        return Err("encoding");
    }
    // `Vary: *` says that no two requests are the same. It is never stored,
    // whatever the route lists.
    let vary = listed(headers, "vary").ok_or("vary")?;
    if vary
        .iter()
        .any(|name| name == "*" || !route.vary.contains(name))
    {
        return Err("vary");
    }
    if listed(headers, "pragma")
        .ok_or("cache-control")?
        .iter()
        .any(|p| p == "no-cache")
    {
        return Err("cache-control");
    }
    // What an upstream says to the caches in front of it holds here too.
    for name in ["surrogate-control", "cdn-cache-control"] {
        let said = listed(headers, name).ok_or("cache-control")?;
        if said.iter().any(|d| {
            ["private", "no-store", "no-cache"]
                .iter()
                .any(|no| d.starts_with(no))
        }) {
            return Err("cache-control");
        }
    }
    let mut life = route.ttl;
    let (mut shared, mut own) = (None, None);
    // A comma inside quotes is no border, and `listed` splits there. No
    // directive that lets an answer live needs quotes.
    let quoted = |value: &HeaderValue| value.as_bytes().contains(&b'"');
    if headers.get_all("cache-control").iter().any(quoted) {
        return Err("cache-control");
    }
    for directive in listed(headers, "cache-control").ok_or("cache-control")? {
        let (name, value) = match directive.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value.trim().trim_matches('"'))),
            None => (directive.as_str(), None),
        };
        let seconds = || {
            value
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or("cache-control")
        };
        // `no-cache; no-store` is one directive with a name that nobody
        // knows. What is not written as the standard says is not read.
        if name.contains([';', ' ', '\t']) {
            return Err("cache-control");
        }
        match name {
            "private" | "no-store" | "no-cache" => return Err("cache-control"),
            // Said twice with two values, the shorter one counts.
            "s-maxage" => {
                shared = Some(shared.map_or(seconds()?, |s: u64| s.min(seconds().unwrap_or(0))))
            }
            "max-age" => own = Some(own.map_or(seconds()?, |s: u64| s.min(seconds().unwrap_or(0)))),
            _ => {}
        }
    }
    if let Some(seconds) = shared.or(own) {
        life = life.min(seconds);
    }
    // An answer that another cache held already is that much older.
    let mut ages = headers.get_all("age").iter();
    match (ages.next(), ages.next()) {
        (None, _) => {}
        (Some(age), None) => {
            let age = age.to_str().ok().and_then(|a| a.trim().parse::<u64>().ok());
            life = life.saturating_sub(age.ok_or("age")?);
        }
        _ => return Err("age"),
    }
    if life == 0 {
        return Err("expired");
    }
    Ok(Duration::from_secs(life))
}

/// The headers of an answer that are kept. Those of one connection are
/// not, and neither are the length and the age, which a hit sets itself.
pub fn kept(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    const NEVER: [&str; 18] = [
        // Said to one client about one request.
        crate::trace::HEADER,
        "set-cookie",
        "set-cookie2",
        "authentication-info",
        "www-authenticate",
        "clear-site-data",
        "server-timing",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "age",
    ];
    let named = listed(headers, "connection").unwrap_or_default();
    headers
        .iter()
        .filter(|(name, _)| {
            let name = name.as_str();
            !NEVER.contains(&name)
                && !named.iter().any(|n| n == name)
                && !crate::identity::same_name(name, crate::trace::HEADER)
        })
        // A copy of its own. A value as it was read is a piece of the
        // whole buffer of the upstream connection and would keep all of
        // it in memory.
        .filter_map(|(name, value)| {
            let value = HeaderValue::from_bytes(value.as_bytes()).ok()?;
            Some((name.clone(), value))
        })
        .collect()
}

/// The seconds that an answer was held by caches before this one.
pub fn age(headers: &HeaderMap) -> u64 {
    let age = headers.get("age").and_then(|age| age.to_str().ok());
    age.and_then(|age| age.trim().parse().ok()).unwrap_or(0)
}

/// What every entry costs besides its bytes, counted against the bound.
const OVERHEAD: usize = 256;
/// What every stored header costs besides its bytes.
const PER_HEADER: usize = 96;

/// A key that two requests share only when every part of them is the same.
///
/// Each part is written with its length in front. Without that, parts
/// could be moved across their border: the route `a` with the host `bc`
/// and the route `ab` with the host `c` must not be one key.
#[derive(Default)]
pub struct Key(Vec<u8>);

impl Key {
    pub fn part(mut self, bytes: &[u8]) -> Self {
        self.0
            .extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        self.0.extend_from_slice(bytes);
        self
    }

    /// A part that may be absent. An absent header and an empty one are two
    /// things to an upstream, so they are two keys.
    pub fn maybe(mut self, bytes: Option<&[u8]>) -> Self {
        match bytes {
            Some(bytes) => {
                self.0.push(1);
                self.part(bytes)
            }
            None => {
                self.0.push(0);
                self
            }
        }
    }
}

/// An answer as it is given again.
pub struct Stored {
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    /// When the upstream gave it, for the `Age` header.
    pub since: Instant,
}

struct Entry {
    stored: Arc<Stored>,
    until: Instant,
    size: usize,
}

struct Inner {
    entries: LruCache<Box<[u8]>, Entry>,
    bytes: usize,
}

pub struct Store {
    inner: Mutex<Inner>,
    budget: usize,
}

impl Store {
    /// A store that holds at most `budget` bytes in all its entries.
    pub fn new(budget: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: LruCache::unbounded(),
                bytes: 0,
            }),
            budget,
        }
    }

    /// The answer under a key, when there is one and its time is not over.
    /// An entry past its time is never given, and it is removed here.
    pub fn get(&self, key: &Key, now: Instant) -> Option<Arc<Stored>> {
        // A store that cannot be read has no answer, which is a miss.
        let mut inner = self.inner.lock().ok()?;
        let entry = inner.entries.get(key.0.as_slice())?;
        if now < entry.until {
            return Some(entry.stored.clone());
        }
        if let Some(gone) = inner.entries.pop(key.0.as_slice()) {
            inner.bytes -= gone.size;
        }
        None
    }

    /// Keeps an answer for `life`. Entries that were used longest ago make
    /// room. An answer that is larger than the whole store is not kept.
    /// Returns whether it was kept.
    pub fn put(&self, key: Key, stored: Stored, life: Duration, now: Instant) -> bool {
        let headers: usize = stored
            .headers
            .iter()
            .map(|(name, value)| PER_HEADER + name.as_str().len() + value.len())
            .sum();
        let size = OVERHEAD + key.0.len() + headers + stored.body.len();
        if life.is_zero() || size > self.budget {
            return false;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let entry = Entry {
            stored: Arc::new(stored),
            until: now + life,
            size,
        };
        if let Some(old) = inner.entries.put(key.0.into_boxed_slice(), entry) {
            inner.bytes -= old.size;
        }
        inner.bytes += size;
        while inner.bytes > self.budget {
            let Some((_, gone)) = inner.entries.pop_lru() else {
                break;
            };
            inner.bytes -= gone.size;
        }
        true
    }

    /// Entries and bytes held, for the metrics.
    pub fn held(&self) -> (usize, usize) {
        self.inner
            .lock()
            .map_or((0, 0), |inner| (inner.entries.len(), inner.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> RequestHeader {
        let mut req = RequestHeader::build(method, target.as_bytes(), None).unwrap();
        for (name, value) in headers {
            req.append_header(name.to_string(), *value).unwrap();
        }
        req
    }

    fn route() -> CacheRoute {
        CacheRoute {
            ttl: 60,
            max_bytes: 1000,
            content_types: vec!["application/json".into()],
            vary: vec!["accept-language".into()],
        }
    }

    /// The head of an answer with a length, as nearly every answer has.
    fn head(headers: &[(&str, &str)]) -> HeaderMap {
        let mut map = bare(headers);
        map.insert("content-length", HeaderValue::from_static("2"));
        map
    }

    fn bare(headers: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        map
    }

    const JSON: (&str, &str) = ("content-type", "application/json");

    /// A header that the proxy does not know may be how the upstream tells
    /// clients apart, or how a client changes the answer for all.
    #[test]
    fn a_request_with_a_header_outside_the_key_does_not_take_part() {
        let vary = vec!["x-tenant".to_owned()];
        for name in [
            "x-api-key",
            "x-auth-token",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-original-url",
            "x-http-method-override",
            "cf-access-jwt-assertion",
            "origin",
            "sec-token",
            "x-anything",
        ] {
            let req = request("GET", "/a", &[(name, "1")]);
            assert_eq!(bypass(&req, &vary, false), Some("header"), "{name}");
        }
        let plain = [
            ("accept", "*/*"),
            ("accept-language", "de"),
            ("user-agent", "x"),
            ("sec-fetch-mode", "cors"),
            ("te", "trailers"),
            ("x-arkgate-client-ip", "192.0.2.1"),
            ("content-length", "0"),
            ("x-tenant", "a"),
        ];
        assert_eq!(bypass(&request("GET", "/a", &plain), &vary, false), None);
        // The origin is the proxy's own matter on a route with CORS.
        let origin = [("origin", "https://a.example")];
        assert_eq!(bypass(&request("GET", "/a", &origin), &[], true), None);
        // A body is not in the key.
        for body in [("content-length", "5"), ("transfer-encoding", "chunked")] {
            let req = request("GET", "/a", &[body]);
            assert_eq!(bypass(&req, &[], false), Some("body"), "{body:?}");
        }
    }

    /// What says less than a whole answer, or says no in another header.
    #[test]
    fn an_answer_without_a_sure_end_is_not_stored() {
        assert_eq!(storable(&route(), 200, &bare(&[JSON]), 0), Err("framing"));
        let chunked = bare(&[JSON, ("transfer-encoding", "chunked")]);
        assert!(storable(&route(), 200, &chunked, 0).is_ok());
        for other in ["identity", "gzip", "chunked, gzip", "chunked,", "chunked, "] {
            let head = bare(&[JSON, ("transfer-encoding", other)]);
            assert_eq!(storable(&route(), 200, &head, 0), Err("framing"), "{other}");
        }
        for lengths in [
            &[("content-length", "+2")][..],
            &[("content-length", "2"); 2],
        ] {
            let head = bare(&[&[JSON], lengths].concat());
            assert_eq!(storable(&route(), 200, &head, 0), Err("framing"));
        }
        for (name, value, cause) in [
            ("content-range", "bytes 0-1/2", "status"),
            ("surrogate-control", "no-store", "cache-control"),
            ("cdn-cache-control", "private", "cache-control"),
            ("cache-control", "no-cache; no-store", "cache-control"),
            ("cache-control", "private; max-age=0", "cache-control"),
            ("cache-control", "no-store max-age=0", "cache-control"),
            (
                "cache-control",
                "ext=\"a, s-maxage=3600\", max-age=0",
                "cache-control",
            ),
        ] {
            let head = head(&[JSON, (name, value)]);
            assert_eq!(storable(&route(), 200, &head, 0), Err(cause), "{name}");
        }
    }

    #[test]
    fn only_an_anonymous_plain_get_takes_part() {
        assert_eq!(bypass(&request("GET", "/a?b=1", &[]), &[], false), None);
        // What a client says about caching changes nothing.
        let fresh = [("cache-control", "no-cache"), ("pragma", "no-cache")];
        assert_eq!(bypass(&request("GET", "/a", &fresh), &[], false), None);
        for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
            assert_eq!(
                bypass(&request(method, "/a", &[]), &[], false),
                Some("method")
            );
        }
        for (name, cause) in [
            ("Authorization", "authorization"),
            ("Cookie", "cookie"),
            ("Range", "range"),
            ("Upgrade", "upgrade"),
            ("If-None-Match", "conditional"),
            ("If-Match", "conditional"),
            ("If-Modified-Since", "conditional"),
            ("If-Unmodified-Since", "conditional"),
            ("If-Range", "conditional"),
        ] {
            // An empty value is a header all the same.
            for value in ["x", ""] {
                let req = request("GET", "/a", &[(name, value)]);
                assert_eq!(bypass(&req, &[], false), Some(cause), "{name}");
            }
        }
        let long = format!("/{}", "a".repeat(MAX_TARGET));
        assert_eq!(
            bypass(&request("GET", &long, &[]), &[], false),
            Some("length")
        );
        assert_eq!(
            bypass(&request("GET", &long[..MAX_TARGET], &[]), &[], false),
            None
        );
    }

    #[test]
    fn a_key_joins_only_what_is_the_same_in_every_part() {
        let vary = route().vary;
        let of =
            |version: &str, route: &str, host: &str, target: &str, headers: &[(&str, &str)]| {
                key(
                    version.as_bytes(),
                    route,
                    host,
                    &request("GET", target, headers),
                    &vary,
                )
                .0
            };
        let base = of("v1", "r", "a.example", "/a?b=1", &[]);
        assert_eq!(base, of("v1", "r", "a.example", "/a?b=1", &[]));
        // A header outside `vary` is not in the key.
        assert_eq!(
            base,
            of("v1", "r", "a.example", "/a?b=1", &[("x-other", "1")])
        );
        for other in [
            of("v2", "r", "a.example", "/a?b=1", &[]),
            of("v1", "s", "a.example", "/a?b=1", &[]),
            of("v1", "r", "b.example", "/a?b=1", &[]),
            // Spellings that an upstream may read as one stay apart.
            of("v1", "r", "a.example", "/a?b=1&", &[]),
            of("v1", "r", "a.example", "/a/?b=1", &[]),
            of("v1", "r", "a.example", "/A?b=1", &[]),
            of("v1", "r", "a.example", "/%61?b=1", &[]),
            of("v1", "r", "a.example", "/a", &[]),
            of("v1", "r", "a.example", "/a?", &[]),
            of(
                "v1",
                "r",
                "a.example",
                "/a?b=1",
                &[("accept-language", "de")],
            ),
            of("v1", "r", "a.example", "/a?b=1", &[("accept-language", "")]),
        ] {
            assert_ne!(base, other);
        }
        let de = of("v1", "r", "a.example", "/a", &[("accept-language", "de")]);
        assert_eq!(
            de,
            of("v1", "r", "a.example", "/a", &[("Accept-Language", "de")])
        );
        assert_ne!(
            de,
            of("v1", "r", "a.example", "/a", &[("accept-language", "DE")])
        );
        // Two lines are not one line with both.
        let two = [("accept-language", "de"), ("accept-language", "en")];
        let one = [("accept-language", "de, en")];
        assert_ne!(
            of("v1", "r", "h", "/a", &two),
            of("v1", "r", "h", "/a", &one)
        );
        assert_ne!(of("v1", "r", "h", "/a", &two), de);
    }

    #[test]
    fn an_answer_is_stored_only_when_nothing_speaks_against_it() {
        let life = |status: u16, headers: &[(&str, &str)], body: usize| {
            storable(&route(), status, &head(headers), body)
        };
        let minute = Ok(Duration::from_secs(60));
        assert_eq!(life(200, &[JSON], 1000), minute);
        assert_eq!(
            life(
                200,
                &[("content-type", "Application/JSON; charset=utf-8")],
                0
            ),
            minute
        );
        let more = [
            JSON,
            ("cache-control", "public, must-revalidate"),
            ("vary", "Accept-Language"),
        ];
        assert_eq!(life(200, &more, 0), minute);
        assert_eq!(
            life(200, &[JSON, ("content-encoding", "identity")], 0),
            minute
        );
        for status in [201, 204, 206, 301, 304, 404, 500] {
            assert_eq!(life(status, &[JSON], 0), Err("status"));
        }
        assert_eq!(life(200, &[JSON], 1001), Err("size"));
        for (headers, cause) in [
            // The mark of deception: another kind than the route expects.
            (vec![("content-type", "text/html")], "content-type"),
            (vec![], "content-type"),
            (vec![JSON, ("content-type", "text/html")], "content-type"),
            (
                vec![("content-type", "application/json-seq")],
                "content-type",
            ),
            (
                vec![("content-type", "text/html, application/json")],
                "content-type",
            ),
            (vec![JSON, ("set-cookie", "a=b")], "set-cookie"),
            (vec![JSON, ("set-cookie", "")], "set-cookie"),
            (
                vec![JSON, ("access-control-allow-origin", "https://a.example")],
                "origin",
            ),
            (
                vec![JSON, ("access-control-allow-origin", "null")],
                "origin",
            ),
            (vec![JSON, ("content-encoding", "gzip")], "encoding"),
            (vec![JSON, ("content-encoding", "identity, br")], "encoding"),
            (vec![JSON, ("vary", "*")], "vary"),
            (vec![JSON, ("vary", "accept-language, user-agent")], "vary"),
            (
                vec![JSON, ("vary", "accept-language"), ("vary", "origin")],
                "vary",
            ),
            (vec![JSON, ("cache-control", "private")], "cache-control"),
            (
                vec![JSON, ("cache-control", "max-age=60, Private")],
                "cache-control",
            ),
            (vec![JSON, ("cache-control", "no-store")], "cache-control"),
            (vec![JSON, ("cache-control", "no-cache")], "cache-control"),
            (
                vec![JSON, ("cache-control", "no-cache=\"set-cookie\"")],
                "cache-control",
            ),
            (
                vec![
                    JSON,
                    ("cache-control", "public"),
                    ("cache-control", "no-store"),
                ],
                "cache-control",
            ),
            (
                vec![JSON, ("cache-control", "max-age=soon")],
                "cache-control",
            ),
            (vec![JSON, ("cache-control", "max-age=-1")], "cache-control"),
            (vec![JSON, ("cache-control", "max-age")], "cache-control"),
            (vec![JSON, ("pragma", "no-cache")], "cache-control"),
            (vec![JSON, ("cache-control", "max-age=0")], "expired"),
            (
                vec![JSON, ("cache-control", "s-maxage=0, max-age=60")],
                "expired",
            ),
            (vec![JSON, ("age", "60")], "expired"),
            (vec![JSON, ("age", "soon")], "age"),
            (vec![JSON, ("age", "1"), ("age", "2")], "age"),
        ] {
            assert_eq!(life(200, &headers, 0), Err(cause), "{headers:?}");
        }
        assert_eq!(
            life(200, &[JSON, ("access-control-allow-origin", "*")], 0),
            minute
        );
        let mut by_origin = route();
        by_origin.vary.push("origin".into());
        let named = head(&[
            JSON,
            ("access-control-allow-origin", "https://a.example"),
            ("vary", "Origin"),
        ]);
        assert_eq!(storable(&by_origin, 200, &named, 0), minute);
        // A route that lists `*` does not make `Vary: *` an answer for all.
        let mut wide = route();
        wide.vary.push("*".into());
        assert_eq!(
            storable(&wide, 200, &head(&[JSON, ("vary", "*")]), 0),
            Err("vary")
        );
        // A header that is not text is not understood, so nothing is stored.
        let mut odd = head(&[JSON]);
        odd.insert(
            "cache-control",
            HeaderValue::from_bytes(b"max-age=60\xff").unwrap(),
        );
        assert_eq!(storable(&route(), 200, &odd, 0), Err("cache-control"));
    }

    #[test]
    fn an_answer_lives_as_long_as_the_shortest_word_on_it() {
        let life = |headers: &[(&str, &str)]| {
            storable(&route(), 200, &head(headers), 0).map(|d| d.as_secs())
        };
        assert_eq!(life(&[JSON, ("cache-control", "max-age=10")]), Ok(10));
        // The route bounds what the upstream asks for.
        assert_eq!(life(&[JSON, ("cache-control", "max-age=86400")]), Ok(60));
        // `s-maxage` is the word for a shared cache and goes first.
        assert_eq!(
            life(&[JSON, ("cache-control", "max-age=5, s-maxage=20")]),
            Ok(20)
        );
        // Quotes are refused whole: a comma inside them is no border.
        assert_eq!(
            life(&[JSON, ("cache-control", "s-maxage=\"7\"")]),
            Err("cache-control")
        );
        assert_eq!(
            life(&[JSON, ("cache-control", "max-age=30, max-age=10")]),
            Ok(10)
        );
        assert_eq!(
            life(&[
                JSON,
                ("cache-control", "max-age=10"),
                ("cache-control", "max-age=30")
            ]),
            Ok(10)
        );
        assert_eq!(life(&[JSON, ("age", "45")]), Ok(15));
        assert_eq!(
            life(&[JSON, ("cache-control", "max-age=50"), ("age", "45")]),
            Ok(5)
        );
        // `Expires` is not looked at.
        assert_eq!(life(&[JSON, ("expires", "0")]), Ok(60));
    }

    #[test]
    fn headers_of_one_connection_are_not_kept() {
        let headers = head(&[
            JSON,
            ("etag", "\"v1\""),
            ("connection", "close, X-Hop"),
            ("x-hop", "1"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("content-length", "3"),
            ("age", "4"),
            ("upgrade", "h2c"),
            ("x-kept", "1"),
        ]);
        let mut names: Vec<_> = kept(&headers)
            .into_iter()
            .map(|(name, _)| name.to_string())
            .collect();
        names.sort();
        assert_eq!(names, ["content-type", "etag", "x-kept"]);
    }

    fn answer(body: &'static str) -> Stored {
        Stored {
            headers: vec![(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/json"),
            )],
            body: Bytes::from_static(body.as_bytes()),
            since: Instant::now(),
        }
    }

    fn parts(names: &[&str]) -> Key {
        names
            .iter()
            .fold(Key::default(), |key, part| key.part(part.as_bytes()))
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn parts_of_a_key_cannot_move_across_their_border() {
        let same = |a: &Key, b: &Key| a.0 == b.0;
        assert!(same(&parts(&["a", "bc"]), &parts(&["a", "bc"])));
        for (a, b) in [
            (parts(&["a", "bc"]), parts(&["ab", "c"])),
            (parts(&["a", "b"]), parts(&["a", "b", ""])),
            (parts(&["ab"]), parts(&["a", "b"])),
            (parts(&["a\0\0\0\0\0\0\0\u{1}b"]), parts(&["a", "b"])),
        ] {
            assert!(!same(&a, &b));
        }
        let (absent, empty) = (Key::default().maybe(None), Key::default().maybe(Some(b"")));
        assert!(!same(&absent, &empty));
        // An absent part and then `x` is not a present `x`.
        let (a, b) = (
            Key::default().maybe(None).part(b"x"),
            Key::default().maybe(Some(b"x")),
        );
        assert!(!same(&a, &b));
    }

    #[test]
    fn an_answer_is_given_until_its_time_is_over_and_never_after() {
        let store = Store::new(1 << 20);
        let now = Instant::now();
        assert!(store.get(&parts(&["a"]), now).is_none());
        assert!(store.put(parts(&["a"]), answer("one"), MINUTE, now));
        assert_eq!(store.get(&parts(&["a"]), now).unwrap().body, "one");
        assert!(store.get(&parts(&["b"]), now).is_none());
        let last = now + MINUTE - Duration::from_millis(1);
        assert!(store.get(&parts(&["a"]), last).is_some());
        assert!(store.get(&parts(&["a"]), now + MINUTE).is_none());
        // It is gone, not only hidden.
        assert_eq!(store.held(), (0, 0));
        assert!(store.get(&parts(&["a"]), now).is_none());
        // A life of no time at all is not a life.
        assert!(!store.put(parts(&["a"]), answer("one"), Duration::ZERO, now));
    }

    #[test]
    fn a_new_answer_takes_the_place_of_the_old_one() {
        let store = Store::new(1 << 20);
        let now = Instant::now();
        store.put(parts(&["a"]), answer("one"), MINUTE, now);
        let (_, before) = store.held();
        store.put(parts(&["a"]), answer("three"), MINUTE, now);
        assert_eq!(store.get(&parts(&["a"]), now).unwrap().body, "three");
        assert_eq!(store.held(), (1, before + 2));
    }

    #[test]
    fn a_full_store_drops_what_was_used_longest_ago() {
        let one =
            OVERHEAD + 8 + 1 + PER_HEADER + "content-type".len() + "application/json".len() + 3;
        let store = Store::new(3 * one);
        let now = Instant::now();
        for name in ["a", "b", "c"] {
            assert!(store.put(parts(&[name]), answer("one"), MINUTE, now));
        }
        assert_eq!(store.held(), (3, 3 * one));
        // `a` is used, so `b` is the one that waited longest.
        assert!(store.get(&parts(&["a"]), now).is_some());
        assert!(store.put(parts(&["d"]), answer("one"), MINUTE, now));
        assert_eq!(store.held(), (3, 3 * one));
        assert!(store.get(&parts(&["b"]), now).is_none());
        for name in ["a", "c", "d"] {
            assert!(store.get(&parts(&[name]), now).is_some(), "{name}");
        }
        // One that does not fit at all leaves the store as it is.
        let large = Stored {
            body: Bytes::from(vec![0; 3 * one]),
            ..answer("")
        };
        assert!(!store.put(parts(&["e"]), large, MINUTE, now));
        assert_eq!(store.held(), (3, 3 * one));
    }

    /// The bound holds whatever is put in, in whatever order.
    #[test]
    fn the_bound_on_memory_holds() {
        let budget = 64 * 1024;
        let store = Store::new(budget);
        let now = Instant::now();
        for n in 0..2000u32 {
            let stored = Stored {
                body: Bytes::from(vec![0; (n as usize * 37) % 9000]),
                ..answer("")
            };
            store.put(parts(&[&(n % 300).to_string()]), stored, MINUTE, now);
            let (entries, bytes) = store.held();
            assert!(bytes <= budget, "{bytes}");
            assert!(entries > 0);
        }
    }
}
