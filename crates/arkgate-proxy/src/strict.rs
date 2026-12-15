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

pub fn validate(req: &RequestHeader, raw: &[u8]) -> Option<Target> {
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
