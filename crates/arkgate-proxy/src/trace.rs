//! The trace ID of a request: 16 hex digits that the client, the audit
//! record and the upstream all see, so that one request can be found again.
//!
//! An ID says nothing about the request, the client, the time, the proxy or
//! the number of requests. It is `a`, then 13 digits from the random source
//! of the system, then two digits that follow from the first 14. The `a`
//! and the last two digits let a person or a tool tell an ID that was typed
//! wrong from a real one. They are no proof that the proxy made it: anybody
//! can compute them.
use pingora::http::ResponseHeader;
use pingora::proxy::Session;

/// The header that carries the ID to the client and to the upstream.
pub const HEADER: &str = "x-arkgate-trace";

/// CRC-8 with the polynomial 0x07.
fn check(bytes: &[u8]) -> u8 {
    let mut crc = 0u8;
    for byte in bytes {
        crc ^= byte;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 {
                (crc << 1) ^ 0x07
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn written(mut bytes: [u8; 8]) -> String {
    bytes[0] = 0xa0 | (bytes[0] & 0x0f);
    bytes[7] = check(&bytes[..7]);
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(16);
    for byte in bytes {
        text.push(DIGITS[usize::from(byte >> 4)] as char);
        text.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    text
}

/// A new ID, or `None` when the system gives no random bytes. There is no
/// weaker source to fall back on: an ID that can be guessed is worse than
/// none.
pub fn new() -> Option<String> {
    let mut bytes = [0; 8];
    openssl::rand::rand_bytes(&mut bytes).ok()?;
    Some(written(bytes))
}

/// Whether a text has the form of an ID: 16 lower-case hex digits, `a`
/// first, and the right two digits at the end.
pub fn valid(text: &str) -> bool {
    let mut bytes = [0; 8];
    if text.len() != 16 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return false;
    }
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        *byte = digit(pair[0]) << 4 | digit(pair[1]);
    }
    bytes[0] >> 4 == 0xa && bytes[7] == check(&bytes[..7])
}

/// Gives the request its ID and writes it into the request, from where the
/// upstream gets it. What a client sent under this name, in any spelling
/// that an upstream may take for it, is removed.
pub fn begin(s: &mut Session) -> Option<String> {
    let req = s.req_header_mut();
    // Almost no request carries the name, so nothing is collected then.
    let same = |name: &http::HeaderName| crate::identity::same_name(name.as_str(), HEADER);
    if req.headers.keys().any(same) {
        let sent: Vec<_> = req
            .headers
            .keys()
            .filter(|name| same(name))
            .cloned()
            .collect();
        for name in sent {
            req.remove_header(&name);
        }
    }
    let id = new()?;
    req.insert_header(HEADER, id.as_str()).ok()?;
    Some(id)
}

/// The trace ID of a W3C `traceparent` value: version `00`, 32 hex digits
/// of the trace, 16 of the caller, 2 of flags, all in lower case, and
/// neither ID all zero.
pub fn parent(value: &str) -> Option<&str> {
    let hex = |text: &str, len: usize| {
        text.len() == len
            && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && text.bytes().any(|b| b != b'0')
    };
    let mut parts = value.split('-');
    let (version, trace, caller, flags) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let flags_ok = flags.len() == 2 && flags.bytes().all(|b| b.is_ascii_hexdigit());
    (version == "00" && parts.next().is_none() && hex(trace, 32) && hex(caller, 16) && flags_ok)
        .then_some(trace)
}

/// Reads the trace context that the caller sent. A good one goes on to the
/// upstream as it is, and its trace ID is what the audit record keeps. One
/// that is not in the form of the standard, or that is there twice, is
/// taken away together with `tracestate`, as the standard asks of a
/// receiver, so that nothing but a checked value reaches the upstream or
/// the record.
pub fn context(s: &mut Session) -> Option<String> {
    let req = s.req_header_mut();
    let mut sent = req.headers.get_all("traceparent").iter();
    let first = sent.next()?;
    let good = sent.next().is_none().then(|| first.to_str().ok()).flatten();
    if let Some(trace) = good.and_then(parent) {
        return Some(trace.to_owned());
    }
    req.remove_header("traceparent");
    req.remove_header("tracestate");
    None
}

/// Takes away what a client sent under the name, without giving an ID.
/// For a request that failed before `begin` ran: nothing of the client
/// may come back as the ID of an answer.
pub fn forget(s: &mut Session) {
    s.req_header_mut().remove_header(HEADER);
}

/// Writes the ID of the request into an answer. An upstream cannot set
/// it, in no spelling.
pub fn stamp(s: &Session, header: &mut ResponseHeader) {
    let same = |name: &http::HeaderName| crate::identity::same_name(name.as_str(), HEADER);
    if header.headers.keys().any(same) {
        let named: Vec<_> = header
            .headers
            .keys()
            .filter(|name| same(name))
            .cloned()
            .collect();
        for name in named {
            header.remove_header(&name);
        }
    }
    if let Some(id) = s.req_header().headers.get(HEADER).cloned() {
        let _ = header.insert_header(HEADER, id);
    }
}

/// An answer of the proxy itself with a status and a body, with the ID.
pub async fn error(s: &mut Session, status: u16, body: bytes::Bytes) -> pingora::Result<()> {
    error_with(s, status, body, |_| {}).await
}

/// The same, with a last word on its header: what the proxy owes the
/// client whatever the answer is.
pub async fn error_with(
    s: &mut Session,
    status: u16,
    body: bytes::Bytes,
    more: impl FnOnce(&mut pingora::http::ResponseHeader),
) -> pingora::Result<()> {
    let mut header = pingora::protocols::http::ServerSession::generate_error(status);
    if !body.is_empty() {
        header.set_content_length(body.len())?;
    }
    stamp(s, &mut header);
    more(&mut header);
    s.write_error_response(header, body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_has_its_form_and_a_changed_one_does_not() {
        for _ in 0..1000 {
            let id = new().unwrap();
            assert!(valid(&id), "{id}");
            assert!(id.starts_with('a') && id.len() == 16, "{id}");
            // One digit changed, anywhere, is seen.
            for at in 0..16 {
                let mut other = id.clone().into_bytes();
                other[at] = if other[at] == b'0' { b'1' } else { b'0' };
                let other = String::from_utf8(other).unwrap();
                assert!(other == id || !valid(&other), "{id} {other}");
            }
        }
        for text in [
            "",
            "a",
            "A000000000000000",
            "a00000000000000",
            "a0000000000000000",
            "g000000000000000",
        ] {
            assert!(!valid(text), "{text}");
        }
    }

    /// The same bytes give the same ID, and the fixed parts do not depend
    /// on anything but those bytes.
    #[test]
    fn a_trace_context_is_taken_only_in_the_form_of_the_standard() {
        let trace = "4bf92f3577b34da6a3ce929d0e0e4736";
        let good = format!("00-{trace}-00f067aa0ba902b7-01");
        assert_eq!(parent(&good), Some(trace));
        for bad in [
            "",
            "00",
            &format!("01-{trace}-00f067aa0ba902b7-01"),
            &format!("ff-{trace}-00f067aa0ba902b7-01"),
            &format!("00-{trace}-00f067aa0ba902b7"),
            &format!("00-{trace}-00f067aa0ba902b7-01-extra"),
            &format!("00-{}-00f067aa0ba902b7-01", trace.to_uppercase()),
            &format!("00-{}-00f067aa0ba902b7-01", &trace[1..]),
            &format!("00-{trace}0-00f067aa0ba902b7-01"),
            &format!("00-{}-00f067aa0ba902b7-01", "0".repeat(32)),
            &format!("00-{trace}-{}-01", "0".repeat(16)),
            &format!("00-{trace}-00f067aa0ba902b7-0"),
            &format!("00-{trace}-00f067aa0ba902b7-zz"),
            &format!(" 00-{trace}-00f067aa0ba902b7-01"),
            &format!("00-{trace}-00f067aa0ba902b7-01\"}}"),
        ] {
            assert_eq!(parent(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_id_is_made_of_its_random_bytes_alone() {
        assert_eq!(written([0; 8]), "a00000000000002b");
        assert_eq!(
            written([0xff; 8]),
            written([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0])
        );
        assert!(valid(&written([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0
        ])));
    }

    #[test]
    fn ids_do_not_repeat_in_a_small_sample() {
        let ids: std::collections::HashSet<_> = (0..10_000).map(|_| new().unwrap()).collect();
        assert_eq!(ids.len(), 10_000);
    }
}
