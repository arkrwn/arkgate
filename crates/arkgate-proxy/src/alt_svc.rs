//! `Alt-Svc`: who may send a client to another service.
//!
//! An `Alt-Svc` header ([RFC 7838]) tells a client that the same origin is
//! served somewhere else, for days. A client that follows one of an
//! upstream talks to that place and not to this proxy any more, and no
//! request of it is inspected. So the header of an upstream never reaches a
//! client, and the only `Alt-Svc` that a listener sends is the one that the
//! operator wrote for it in the process file.
//!
//! What the operator may write is checked by [`check`]: `clear`, or up to
//! [`MAX_SERVICES`] services on the host of the listener itself. A value
//! with another host is refused, since the proxy cannot know that the
//! requests to that host are inspected.
//!
//! [RFC 7838]: https://www.rfc-editor.org/rfc/rfc7838

use pingora::http::ResponseHeader;

/// The name of the header.
pub const HEADER: &str = "alt-svc";
/// The most bytes of the value of a listener.
pub const MAX_BYTES: usize = 256;
/// The most services in the value of a listener.
pub const MAX_SERVICES: usize = 4;
/// The longest that a client may keep a service: one year.
pub const MAX_AGE: u64 = 31_536_000;

/// The protocols that a value may name: HTTP/3 and HTTP/2 over TLS.
const PROTOCOLS: [&str; 2] = ["h3", "h2"];

/// Takes the `Alt-Svc` of an upstream out of its answer.
pub fn strip(header: &mut ResponseHeader) {
    header.remove_header(HEADER);
}

/// Writes the value of the listener into an answer, in place of any other.
pub fn advertise(value: Option<&http::HeaderValue>, header: &mut ResponseHeader) {
    header.remove_header(HEADER);
    if let Some(value) = value {
        let _ = header.insert_header(HEADER, value.clone());
    }
}

/// The header value of a checked text.
pub fn value(text: &str) -> Result<http::HeaderValue, &'static str> {
    check(text)?;
    http::HeaderValue::from_str(text.trim_matches(' ')).map_err(|_| WRONG)
}

const WRONG: &str = "alt-svc is \"clear\" or up to 4 services such as h3=\":443\"; ma=3600, \
                     each on the host of the listener";

/// Whether `text` is a value that a listener may send: `clear`, or one to
/// [`MAX_SERVICES`] services separated by commas. A service is `h3` or `h2`,
/// `=`, and a quoted authority with an empty host and a port from 1 to
/// 65535, then at most one `ma` of 0 to [`MAX_AGE`] seconds and at most one
/// `persist=1`, each after a semicolon.
pub fn check(text: &str) -> Result<(), &'static str> {
    // Only visible ASCII and the space: a line break or a tab inside the
    // value is no part of it, also where a parameter would be trimmed.
    let text = text.trim_matches(' ');
    let plain = text.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
    if text.is_empty() || text.len() > MAX_BYTES || !plain {
        return Err(WRONG);
    }
    if text == "clear" {
        return Ok(());
    }
    let mut services = 0usize;
    for service in text.split(',') {
        services += 1;
        if services > MAX_SERVICES {
            return Err(WRONG);
        }
        let mut parts = service.split(';').map(|part| part.trim_matches(' '));
        let (protocol, authority) = parts
            .next()
            .and_then(|first| first.split_once('='))
            .ok_or(WRONG)?;
        if !PROTOCOLS.contains(&protocol) {
            return Err(WRONG);
        }
        let port = authority
            .strip_prefix("\":")
            .and_then(|rest| rest.strip_suffix('"'))
            .ok_or(WRONG)?;
        if !number(port).is_some_and(|port| (1..=65_535).contains(&port)) {
            return Err(WRONG);
        }
        let (mut age, mut persist) = (false, false);
        for parameter in parts {
            match parameter.split_once('=') {
                Some(("ma", seconds)) if !age => {
                    if !number(seconds).is_some_and(|seconds| seconds <= MAX_AGE) {
                        return Err(WRONG);
                    }
                    age = true;
                }
                Some(("persist", "1")) if !persist => persist = true,
                _ => return Err(WRONG),
            }
        }
    }
    Ok(())
}

/// A number of 1 to 10 digits without a sign and without a leading zero,
/// except for zero itself.
fn number(text: &str) -> Option<u64> {
    let plain = !text.is_empty()
        && text.len() <= 10
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_on_the_host_of_the_listener_is_taken() {
        for text in [
            "clear",
            "h3=\":443\"",
            "h3=\":443\"; ma=3600",
            "h3=\":443\";ma=0;persist=1",
            " h3=\":8443\"; ma=86400, h2=\":443\"; persist=1 ",
            "h3=\":1\", h3=\":2\", h3=\":3\", h2=\":65535\"",
            "h3=\":443\"; ma=31536000",
        ] {
            assert_eq!(check(text), Ok(()), "{text}");
            assert!(value(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn another_host_and_every_other_form_is_refused() {
        // Every part is right, and the whole is longer than a value may be.
        let long = format!("h3=\":443\";{}ma=1", " ".repeat(MAX_BYTES));
        for text in [
            "",
            " ",
            "Clear",
            "clear, h3=\":443\"",
            // Another host: the requests to it would not pass the proxy.
            "h3=\"origin.example.com:443\"",
            "h3=\"[::1]:443\"",
            "h2=\"203.0.113.9:443\"",
            // Not a service of this kind.
            "h3=:443",
            "h3=\":443",
            "h3=\":0\"",
            "h3=\":65536\"",
            "h3=\":0443\"",
            "h3=\":+443\"",
            "h3=\":\"",
            "h3-29=\":443\"",
            "http/1.1=\":443\"",
            "H3=\":443\"",
            "=\":443\"",
            "h3",
            // Parameters.
            "h3=\":443\"; ma=31536001",
            "h3=\":443\"; ma=-1",
            "h3=\":443\"; ma=1; ma=2",
            "h3=\":443\"; persist=0",
            "h3=\":443\"; persist=1; persist=1",
            "h3=\":443\"; v=\"46\"",
            "h3=\":443\";",
            "h3=\":443\",",
            ",h3=\":443\"",
            // Too many, too long, and bytes that are no part of a header.
            "h3=\":1\", h3=\":2\", h3=\":3\", h3=\":4\", h3=\":5\"",
            "h3=\":443\"\r\nx: y",
            "h3=\":443\";\r\n ma=1",
            "h3=\":443\";\n\tma=1",
            "h3=\":443\"; ma=1\r\n",
            "\th3=\":443\"",
            "h3=\":443\";\tma=1",
            "h3=\":443\"; ma=1\u{0}",
            "h3=\":443\"\u{7f}",
            "h3=\":443\"; ma=1\u{e9}",
        ] {
            assert!(check(text).is_err(), "{text:?}");
            assert!(value(text).is_err(), "{text:?}");
        }
        assert!(check(&long).is_err());
        // The same parts within the limit, and spaces around the whole.
        let short = format!("  h3=\":443\";{}ma=1  ", " ".repeat(64));
        assert_eq!(check(&short), Ok(()));
    }

    #[test]
    fn the_value_of_an_upstream_never_stays() {
        let mut header = ResponseHeader::build(200, None).unwrap();
        header
            .append_header("Alt-Svc", "h3=\"evil.example:443\"")
            .unwrap();
        header.append_header("alt-svc", "h2=\":8443\"").unwrap();
        strip(&mut header);
        assert!(header.headers.get(HEADER).is_none());

        header
            .append_header("ALT-SVC", "h3=\"evil.example:443\"")
            .unwrap();
        let own = value("h3=\":443\"; ma=60").unwrap();
        advertise(Some(&own), &mut header);
        let all: Vec<_> = header.headers.get_all(HEADER).iter().collect();
        assert_eq!(all, [&own]);
        advertise(None, &mut header);
        assert!(header.headers.get(HEADER).is_none());
    }
}
