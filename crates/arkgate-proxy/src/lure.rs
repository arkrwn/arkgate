//! Lures: paths that the proxy names where a person does not
//! look, in a header of an answer, in a comment at the end of a page and
//! in `/robots.txt`. Nothing else names them, so a request for one comes
//! from a reader that follows what it finds: a crawler that ignores
//! `robots.txt`, a scanner, an agent that reads raw answers.
//!
//! The path that a client is shown ends with a word that is made from the
//! client and the day under a key of the proxy. A request that carries
//! the word of another client says that the two belong together, or that
//! one client moved to another address.

use std::net::IpAddr;
use std::sync::OnceLock;

use arkgate_behavior::HashKey;
use arkgate_engine::ir::{Lure, LureKind};
use arkgate_engine::matcher::path_under;
use pingora::http::{RequestHeader, ResponseHeader};

/// The reason that the rule of the lures gives, see the compiler.
pub const REASON: &str = "TRAP_LURE";
/// The reason that the proxy adds when the word of the path was made for
/// another client.
pub const REASON_SHARED: &str = "TRAP_LURE_SHARED";

const DAY: u64 = 86_400;
const TAG_OWNER: u8 = 1;
const TAG_SEAL: u8 = 2;
const WORD: usize = 16;

/// The key of the words. With a `behavior-key` every replica makes the
/// same word for a client, else each process draws its own key.
static KEY: OnceLock<HashKey> = OnceLock::new();

/// Sets the key for a process whose replicas have one in common. A later
/// call changes nothing.
pub fn share(key: [u8; 32]) {
    let _ = KEY.set(HashKey::new(key));
}

fn key() -> Option<&'static HashKey> {
    if let Some(key) = KEY.get() {
        return Some(key);
    }
    // Without random bytes there is no word: one that can be made by
    // somebody else would say nothing.
    let mut bytes = [0; 32];
    openssl::rand::rand_bytes(&mut bytes).ok()?;
    Some(KEY.get_or_init(|| HashKey::new(bytes)))
}

/// What a client is for a word: an IPv4 address, or the network of 64
/// bits of an IPv6 address, which is what one subscriber has.
fn holder(client: IpAddr) -> Vec<u8> {
    match client.to_canonical() {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets()[..8].to_vec(),
    }
}

fn owner(key: &HashKey, client: IpAddr, day: u64) -> [u8; 4] {
    let hashed = key.hash(TAG_OWNER, &[&holder(client), &day.to_be_bytes()]);
    let mut out = [0; 4];
    out.copy_from_slice(&hashed.as_bytes()[..4]);
    out
}

fn seal(key: &HashKey, owner: [u8; 4]) -> [u8; 4] {
    let hashed = key.hash(TAG_SEAL, &[&owner]);
    let mut out = [0; 4];
    out.copy_from_slice(&hashed.as_bytes()[..4]);
    out
}

/// The word of a client on a day: 16 hexadecimal characters. The first
/// half says for whom it was made, to somebody with the key only, and
/// the second half says that this proxy made it.
fn word_with(key: &HashKey, client: IpAddr, day: u64) -> String {
    let owner = owner(key, client, day);
    let mut text = String::with_capacity(WORD);
    for byte in owner.into_iter().chain(seal(key, owner)) {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// The word of this client now, or `None` when the system gives no
/// random bytes for a key.
pub fn word(client: IpAddr, now: u64) -> Option<String> {
    Some(word_with(key()?, client, now / DAY))
}

/// What the word in a path says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// No word of this proxy: a path that was guessed, or that came from
    /// `/robots.txt`, or a word that was changed.
    None,
    /// The word that this client was shown, today or yesterday.
    Own,
    /// A word that this proxy made for another client, or for this one
    /// more than a day ago.
    Other,
}

fn read_with(key: &HashKey, lures: &[Lure], path: &str, client: IpAddr, now: u64) -> Word {
    // The lure that the path is under, and what follows its prefix.
    let rest = lures.iter().find_map(|lure| {
        let start = lure.path.len();
        (path_under(&lure.path, path) && path.is_char_boundary(start.min(path.len())))
            .then(|| path.get(start..).unwrap_or(""))
    });
    let Some(rest) = rest else {
        return Word::None;
    };
    let text = rest.split('/').next().unwrap_or("");
    let lower = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    if text.len() != WORD || !text.bytes().all(lower) {
        return Word::None;
    }
    let digit = |byte: u8| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    let mut bytes = [0u8; 8];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = digit(pair[0]) << 4 | digit(pair[1]);
    }
    let (mut made_for, mut sealed) = ([0; 4], [0; 4]);
    made_for.copy_from_slice(&bytes[..4]);
    sealed.copy_from_slice(&bytes[4..]);
    // Not a secret that is compared: the seal only tells a word of this
    // proxy from a guess, and a guess that passes changes a label.
    if seal(key, made_for) != sealed {
        return Word::None;
    }
    let day = now / DAY;
    let own = [day, day.saturating_sub(1)]
        .into_iter()
        .any(|day| owner(key, client, day) == made_for);
    if own { Word::Own } else { Word::Other }
}

/// Reads the word of the path of a request that a lure caught.
pub fn read(lures: &[Lure], path: &str, client: IpAddr, now: u64) -> Word {
    match key() {
        Some(key) => read_with(key, lures, path, client, now),
        None => Word::None,
    }
}

/// Writes the lures of the kind `header` into an answer: of an upstream,
/// and a refusal of the proxy itself, so that the two do not differ.
pub fn stamp(lures: &[Lure], header: &mut ResponseHeader, client: IpAddr, now: u64) {
    let mut made = None;
    for lure in lures.iter().filter(|lure| lure.kind == LureKind::Header) {
        let Some(name) = lure.name.clone() else {
            continue;
        };
        if made.is_none() {
            made = word(client, now);
        }
        let Some(word) = &made else {
            return;
        };
        let _ = header.insert_header(name, format!("{}{word}", lure.path));
    }
}

/// The media type of an answer without its parameters, in lowercase.
fn media_type(header: &ResponseHeader) -> Option<String> {
    let value = header.headers.get("content-type")?.to_str().ok()?;
    let kind = value.split(';').next().unwrap_or(value).trim();
    Some(kind.to_ascii_lowercase())
}

/// What the proxy adds to the end of the body of this answer, if anything:
/// a comment with the lures of the kind `html` behind a page, and the
/// lures of the kind `robots` behind `/robots.txt`.
///
/// Only an answer whose body the proxy can add to without changing what
/// it is gets one: a 200 to a `GET` of HTTP/1.1 or later, not encoded,
/// not a part of a body.
/// The answer then promises no length: the framework does not hand every
/// body to the proxy at its end, for one an answer that ends with
/// trailers, and a length that counts bytes which never come would break
/// the answer. Without a length the worst case is a page without its
/// comment. What names the bytes of the upstream is removed.
pub fn plan(
    lures: &[Lure],
    request: &RequestHeader,
    header: &mut ResponseHeader,
    client: IpAddr,
    now: u64,
) -> Option<bytes::Bytes> {
    if lures.iter().all(|lure| lure.kind == LureKind::Header) {
        return None;
    }
    if header.status != 200 || request.method != http::Method::GET {
        return None;
    }
    // A client of HTTP/1.0 reads no chunks, and the answer is to end
    // without a length.
    if request.version < http::Version::HTTP_11 {
        return None;
    }
    let encoded = header
        .headers
        .get("content-encoding")
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    if encoded || header.headers.contains_key("content-range") {
        return None;
    }
    let kind = media_type(header)?;
    let mut tail = String::new();
    if kind == "text/html" {
        let mut made = None;
        for lure in lures.iter().filter(|lure| lure.kind == LureKind::Html) {
            if made.is_none() {
                made = word(client, now);
            }
            let (Some(word), Some(text)) = (&made, &lure.text) else {
                continue;
            };
            tail.push_str(&format!("\n<!-- {text} {}{word} -->", lure.path));
        }
        if !tail.is_empty() {
            tail.push('\n');
        }
    } else if kind == "text/plain" && request.uri.path() == "/robots.txt" {
        // A group of its own, so that the lines belong to every reader
        // whatever the file says before them.
        for lure in lures.iter().filter(|lure| lure.kind == LureKind::Robots) {
            if tail.is_empty() {
                tail.push_str("\nUser-agent: *\n");
            }
            tail.push_str(&format!("Disallow: {}\n", lure.path));
        }
    }
    if tail.is_empty() {
        return None;
    }
    if header.headers.contains_key("content-length") {
        header.remove_header("content-length");
        header.insert_header("transfer-encoding", "chunked").ok()?;
    }
    for name in ["etag", "content-md5", "digest", "accept-ranges"] {
        header.remove_header(name);
    }
    Some(bytes::Bytes::from(tail))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> HashKey {
        HashKey::new(std::array::from_fn(|index| seed.wrapping_add(index as u8)))
    }

    fn lure(kind: LureKind, path: &str) -> Lure {
        Lure {
            kind,
            path: path.into(),
            name: (kind == LureKind::Header).then(|| "x-debug-endpoint".into()),
            text: (kind == LureKind::Html).then(|| "internal diagnostics:".into()),
        }
    }

    fn answer(status: u16, headers: &[(&'static str, &str)]) -> ResponseHeader {
        let mut header = ResponseHeader::build(status, None).unwrap();
        for (name, value) in headers {
            header.insert_header(*name, *value).unwrap();
        }
        header
    }

    const A: &str = "198.51.100.7";
    const B: &str = "203.0.113.9";
    const NOW: u64 = 20_000 * DAY + 3_600;

    #[test]
    fn a_word_is_of_one_client_for_two_days() {
        let key = key(1);
        let lures = [lure(LureKind::Header, "/debug/session/")];
        let (a, b) = (A.parse().unwrap(), B.parse().unwrap());
        let word = word_with(&key, a, NOW / DAY);
        assert_eq!(word.len(), 16);
        assert!(word.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(word, word_with(&key, b, NOW / DAY));
        assert_ne!(word, word_with(&key, a, NOW / DAY + 1));
        let read = |path: &str, client, now| read_with(&key, &lures, path, client, now);
        let path = format!("/debug/session/{word}");
        assert_eq!(read(&path, a, NOW), Word::Own);
        assert_eq!(read(&format!("{path}/dump"), a, NOW), Word::Own);
        assert_eq!(read(&path, a, NOW + DAY), Word::Own);
        assert_eq!(read(&path, a, NOW + 2 * DAY), Word::Other);
        assert_eq!(read(&path, b, NOW), Word::Other);
        // The place is read as a rule reads it.
        assert_eq!(read(&format!("/Debug/Session/{word}"), a, NOW), Word::Own);
    }

    #[test]
    fn a_word_that_this_proxy_did_not_make_is_none() {
        let key = key(1);
        let lures = [lure(LureKind::Html, "/staff/export/")];
        let a = A.parse().unwrap();
        let word = word_with(&key, a, NOW / DAY);
        let read = |path: &str| read_with(&key, &lures, path, a, NOW);
        for path in [
            "/staff/export/".to_string(),
            "/staff/export".to_string(),
            "/staff/export/index.html".to_string(),
            format!("/staff/export/{}", &word[..15]),
            format!("/staff/export/{word}0"),
            format!("/other/{word}"),
            "/staff/export/0123456789abcdef".to_string(),
        ] {
            assert_eq!(read(&path), Word::None, "{path}");
        }
        // One digit changed, anywhere, and the seal does not fit.
        for at in 0..16 {
            let mut bytes = word.clone().into_bytes();
            bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
            let changed = String::from_utf8(bytes).unwrap();
            assert_eq!(read(&format!("/staff/export/{changed}")), Word::None);
        }
        // The word of another key is no word of this proxy.
        let foreign = word_with(&super::tests::key(9), a, NOW / DAY);
        assert_eq!(read(&format!("/staff/export/{foreign}")), Word::None);
    }

    #[test]
    fn an_address_of_one_ipv6_network_has_one_word() {
        let key = key(3);
        let day = NOW / DAY;
        let one = word_with(&key, "2001:db8:1:2::1".parse().unwrap(), day);
        let two = word_with(&key, "2001:db8:1:2:ffff::9".parse().unwrap(), day);
        let other = word_with(&key, "2001:db8:1:3::1".parse().unwrap(), day);
        assert_eq!(one, two);
        assert_ne!(one, other);
        let mapped = word_with(&key, "::ffff:198.51.100.7".parse().unwrap(), day);
        assert_eq!(mapped, word_with(&key, A.parse().unwrap(), day));
    }

    #[test]
    fn a_header_lure_is_written_into_every_answer() {
        share([7; 32]);
        let lures = [
            lure(LureKind::Header, "/debug/session/"),
            lure(LureKind::Html, "/staff/export/"),
        ];
        let client = A.parse().unwrap();
        let mut header = answer(404, &[("x-debug-endpoint", "from-the-upstream")]);
        stamp(&lures, &mut header, client, NOW);
        let value = header.headers["x-debug-endpoint"].to_str().unwrap();
        let word = word(client, NOW).unwrap();
        assert_eq!(value, format!("/debug/session/{word}"));
        assert_eq!(header.headers.get_all("x-debug-endpoint").iter().count(), 1);
        assert_eq!(read(&lures, value, client, NOW), Word::Own);
        assert_eq!(read(&lures, value, B.parse().unwrap(), NOW), Word::Other);
    }

    #[test]
    fn a_page_gets_a_comment_and_promises_no_length() {
        share([7; 32]);
        let lures = [
            lure(LureKind::Html, "/staff/export/"),
            lure(LureKind::Robots, "/staff-archive/"),
        ];
        let client = A.parse().unwrap();
        let get = RequestHeader::build("GET", b"/", None).unwrap();
        let mut header = answer(
            200,
            &[
                ("content-type", "text/html; charset=utf-8"),
                ("content-length", "100"),
                ("etag", "\"abc\""),
                ("accept-ranges", "bytes"),
            ],
        );
        let tail = plan(&lures, &get, &mut header, client, NOW).unwrap();
        let text = std::str::from_utf8(&tail).unwrap();
        let word = word(client, NOW).unwrap();
        assert_eq!(
            text,
            format!("\n<!-- internal diagnostics: /staff/export/{word} -->\n")
        );
        assert!(!header.headers.contains_key("content-length"));
        assert_eq!(header.headers["transfer-encoding"], "chunked");
        assert!(!header.headers.contains_key("etag"));
        assert!(!header.headers.contains_key("accept-ranges"));
        // A HEAD is answered as the upstream answered it.
        let head = RequestHeader::build("HEAD", b"/", None).unwrap();
        let mut header = answer(
            200,
            &[("content-type", "text/html"), ("content-length", "100")],
        );
        assert_eq!(plan(&lures, &head, &mut header, client, NOW), None);
        assert_eq!(header.headers["content-length"], "100");
        // An answer that promised no length is left to end as it ends.
        let mut header = answer(200, &[("content-type", "TEXT/HTML")]);
        assert!(plan(&lures, &get, &mut header, client, NOW).is_some());
        assert!(!header.headers.contains_key("transfer-encoding"));
    }

    #[test]
    fn robots_gets_a_group_of_its_own() {
        let lures = [
            lure(LureKind::Robots, "/staff-archive/"),
            lure(LureKind::Robots, "/old-exports/"),
            lure(LureKind::Html, "/staff/export/"),
        ];
        let client = A.parse().unwrap();
        let get = RequestHeader::build("GET", b"/robots.txt", None).unwrap();
        let mut header = answer(
            200,
            &[("content-type", "text/plain"), ("content-length", "10")],
        );
        let tail = plan(&lures, &get, &mut header, client, NOW).unwrap();
        assert_eq!(
            std::str::from_utf8(&tail).unwrap(),
            "\nUser-agent: *\nDisallow: /staff-archive/\nDisallow: /old-exports/\n"
        );
        // Another text file is left alone.
        let other = RequestHeader::build("GET", b"/notes.txt", None).unwrap();
        let mut header = answer(200, &[("content-type", "text/plain")]);
        assert_eq!(plan(&lures, &other, &mut header, client, NOW), None);
    }

    type Headers = Vec<(&'static str, &'static str)>;

    #[test]
    fn an_answer_that_cannot_be_added_to_is_left_as_it_is() {
        let lures = [lure(LureKind::Html, "/staff/export/")];
        let client = A.parse().unwrap();
        let get = RequestHeader::build("GET", b"/", None).unwrap();
        let post = RequestHeader::build("POST", b"/", None).unwrap();
        let html = ("content-type", "text/html");
        let cases: [(&RequestHeader, u16, Headers); 7] = [
            (&get, 404, vec![html]),
            (&get, 206, vec![html, ("content-range", "bytes 0-9/100")]),
            (&get, 200, vec![html, ("content-range", "bytes 0-9/100")]),
            (&get, 200, vec![html, ("content-encoding", "gzip")]),
            (&get, 200, vec![("content-type", "application/json")]),
            (&get, 200, vec![]),
            (&post, 200, vec![html]),
        ];
        for (request, status, headers) in cases {
            let mut header = answer(status, &headers);
            let before = header.headers.clone();
            assert_eq!(plan(&lures, request, &mut header, client, NOW), None);
            assert_eq!(header.headers, before, "{status} {headers:?}");
        }
        // Lures in a header only: no body is touched.
        let only = [lure(LureKind::Header, "/debug/session/")];
        let mut header = answer(200, &[html, ("etag", "\"abc\"")]);
        assert_eq!(plan(&only, &get, &mut header, client, NOW), None);
        assert!(header.headers.contains_key("etag"));
    }
}
