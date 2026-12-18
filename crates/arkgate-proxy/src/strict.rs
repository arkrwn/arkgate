//! Validate the original wire framing before building any engine view.
use arkgate_engine::normalize;
use http::{HeaderName, Version, uri::Authority};
use pingora::http::RequestHeader;

pub struct Target {
    pub host: String,
    pub path: String,
    pub query: Vec<(String, String)>,
}

// Pingora can remove Content-Length when Transfer-Encoding is present.
// Looking at the parsed map alone would lose the evidence of ambiguity.
fn framing(raw: &[u8]) -> Option<()> {
    let mut length = false;
    let mut transfer = false;
    let mut lines = raw.split(|b| *b == b'\n');
    let start = lines.next()?.strip_suffix(b"\r")?;
    if start.split(|b| *b == b' ').count() != 3 || start.contains(&b'\t') {
        return None;
    }
    // Only the origin form is accepted. The parsed header no longer shows
    // that a target was sent with a scheme and host.
    let target = start.split(|b| *b == b' ').nth(1)?;
    if !target.starts_with(b"/") && target != b"*" {
        return None;
    }
    for line in lines {
        let line = line.strip_suffix(b"\r")?;
        if line.is_empty() {
            return Some(());
        }
        let colon = line.iter().position(|b| *b == b':')?;
        let name = HeaderName::from_bytes(&line[..colon]).ok()?;
        let value = line[colon + 1..].trim_ascii();
        if name == "content-length" {
            if length || transfer || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            std::str::from_utf8(value).ok()?.parse::<u64>().ok()?;
            length = true;
        }
        if name == "transfer-encoding" {
            if length || transfer || !value.eq_ignore_ascii_case(b"chunked") {
                return None;
            }
            transfer = true;
        }
    }
    None
}

/// Fields that concern one connection only and are never passed on.
pub const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "http2-settings",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// A field named by `Connection` is dropped by the next hop. A client must not
/// use that to remove what the engine has seen or what Arkgate adds.
fn connection(req: &RequestHeader) -> Option<()> {
    for value in req.headers.get_all("connection") {
        for token in value.as_bytes().split(|b| *b == b',') {
            let token = token.trim_ascii();
            if token.is_empty() {
                continue;
            }
            let name = HeaderName::from_bytes(token).ok()?;
            let added = name == "host"
                || name.as_str().starts_with("x-arkgate-")
                || name.as_str().starts_with("x-forwarded-");
            let passed_on = req.headers.contains_key(&name) && !HOP_BY_HOP.contains(&name.as_str());
            if added || passed_on {
                return None;
            }
        }
    }
    Some(())
}

pub fn validate(req: &RequestHeader, raw: &[u8]) -> Option<Target> {
    connection(req)?;
    if req.version != Version::HTTP_2 {
        framing(raw)?;
        if req.uri.authority().is_some() || req.uri.scheme().is_some() {
            return None;
        }
    } else if req.headers.contains_key("transfer-encoding") {
        return None;
    }
    for name in [
        "host",
        "content-length",
        "content-type",
        "authorization",
        "transfer-encoding",
    ] {
        if req.headers.get_all(name).iter().count() > 1 {
            return None;
        }
    }
    if !req.raw_path_is_utf8() || req.headers.values().any(|v| v.to_str().is_err()) {
        return None;
    }
    let authority = req.uri.authority().map(Authority::as_str);
    let host = match req.headers.get("host") {
        Some(h) => h.to_str().ok()?,
        None => authority?,
    };
    if host.contains('@') || authority.is_some_and(|a| !a.eq_ignore_ascii_case(host)) {
        return None;
    }
    let parsed = host.parse::<Authority>().ok()?;
    if parsed.host().is_empty() {
        return None;
    }
    Some(Target {
        host: host.to_owned(),
        path: normalize::path(req.uri.path()).ok()?,
        query: normalize::query(req.uri.query().unwrap_or("")).ok()?,
    })
}

/// The path checks of a client request, for a path produced by a rewrite.
/// Returns the normalized path, or `None` when the path is malformed.
pub fn rewritten_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let normalized = normalize::path(raw).ok()?;
    if normalized.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_framing_precedes_header_cleanup() {
        for field in [
            "Content-Length: 1\r\nContent-Length: 1",
            "Content-Length: 1\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\ncontent-length: 0",
            "Host : example.com",
            " Header: x",
            "Content-Length: +4",
            "Transfer-Encoding: gzip",
        ] {
            assert!(framing(format!("GET / HTTP/1.1\r\n{field}\r\n\r\n").as_bytes()).is_none());
        }
        for (target, accepted) in [
            ("/", true),
            ("*", true),
            ("http://localhost", false),
            ("http://localhost/a", false),
            ("localhost:443", false),
        ] {
            let raw = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert_eq!(framing(raw.as_bytes()).is_some(), accepted, "{target}");
        }
    }
    #[test]
    fn a_client_cannot_make_the_next_hop_drop_a_field() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for (value, accepted) in [
            ("close", true),
            ("Keep-Alive, TE, Upgrade", true),
            ("x-absent", true),
            ("close, X-Arkgate-Client-IP", false),
            ("X-Forwarded-For", false),
            ("Host", false),
            ("close,x-present", false),
            ("\"x-present\"", false),
        ] {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            req.insert_header("host", "example.com").unwrap();
            req.insert_header("te", "trailers").unwrap();
            req.insert_header("x-present", "1").unwrap();
            req.insert_header("connection", "close").unwrap();
            req.append_header("connection", value).unwrap();
            assert_eq!(validate(&req, raw).is_some(), accepted, "{value}");
        }
    }
    #[test]
    fn invalid_targets_and_ambiguous_hosts_fail() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for path in ["/%zz", "/?x=%00", "/valid"] {
            let mut req = RequestHeader::build("GET", path.as_bytes(), None).unwrap();
            req.insert_header("host", "example.com").unwrap();
            assert_eq!(validate(&req, raw).is_some(), path == "/valid");
            req.append_header("host", "other.example.com").unwrap();
            assert!(validate(&req, raw).is_none());
        }
    }
}
