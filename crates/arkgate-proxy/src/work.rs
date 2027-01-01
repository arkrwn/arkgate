//! Work: what a stage of the combined score asks of a client
//! before its requests go on.
//!
//! The proxy gives the client a *token*. The client looks for a *value*
//! such that the SHA-256 of `<token>.<value>` begins with as many zero
//! bits as the stage asks for, and sends the two back as its *proof*, in
//! the header [`PROOF`] or the cookie [`COOKIE`]. Each bit doubles the
//! work of the client. The proxy checks a proof with two hashes.
//!
//! **Nothing is stored.** A token is `1.<expiry>.<seal>`: when it ends, in
//! seconds since 1970 as hexadecimal digits, and a keyed hash of that time
//! and of whom it was made for. A proof says everything that the check
//! needs:
//!
//! - the seal says that this proxy made the token for this client, so a
//!   proof cannot be made for a later time or handed to another client,
//! - the expiry bounds how long one piece of work is good for,
//! - the zero bits are counted when the proof is checked, against what
//!   the stage asks for then. A client that climbed to a stage that asks
//!   for more has to work again on the same token.
//!
//! All requests of a client within [`STEP`] seconds get the same token, so
//! a page and what it loads work on one.
//!
//! **The key.** With a `behavior-key` every replica makes and takes the
//! same tokens. Without one each process draws its own key, and a proof of
//! one proxy is nothing to another.
//!
//! **The page.** A browser that asks for a page gets one that does the
//! work in a script, puts the proof in the cookie and loads again. The
//! page shows nothing of the request: every value in it is made here, of
//! digits and letters. Its policy allows the one script and the one style
//! that carry the nonce of the answer, and nothing else.

use std::net::IpAddr;
use std::sync::OnceLock;

use arkgate_behavior::HashKey;
use pingora::http::RequestHeader;
use sha2::{Digest, Sha256};

/// The header of an answer that asks: the token.
pub const ASK: &str = "arkgate-work";
/// The header of an answer that asks: the zero bits.
pub const ASK_BITS: &str = "arkgate-work-bits";
/// The header of a request with a proof.
pub const PROOF: &str = "arkgate-proof";
/// The cookie of a request with a proof. The page sets it.
pub const COOKIE: &str = "ag_work";

/// Tokens end at a multiple of this many seconds.
pub const STEP: u64 = 16;
/// The longest proof that is read.
const MAX_PROOF: usize = 96;
/// The longest value of a proof.
const MAX_VALUE: usize = 16;
const VERSION: &str = "1";
const TAG_ADDRESS: u8 = 1;
const TAG_SUBJECT: u8 = 2;
const PAGE: &str = include_str!("work/page.html");

/// The key of the seals. With a `behavior-key` every replica has the
/// same, else each process draws its own.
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
    // Without random bytes there is no token: one that somebody else can
    // make would say nothing.
    let mut bytes = [0; 32];
    openssl::rand::rand_bytes(&mut bytes).ok()?;
    Some(KEY.get_or_init(|| HashKey::new(bytes)))
}

/// Whom a token is made for: the client of a stage of an address or of a
/// network, or the subject of a stage of a subject.
#[derive(Clone, Copy, Debug)]
pub enum Holder<'a> {
    /// An IPv4 address, or the `/64` of an IPv6 address, which is what one
    /// subscriber has.
    Address(IpAddr),
    Subject(&'a [u8]),
}

fn seal(key: &HashKey, holder: Holder<'_>, expiry: u64) -> String {
    let expiry = expiry.to_be_bytes();
    let hashed = match holder {
        Holder::Address(client) => match client.to_canonical() {
            IpAddr::V4(address) => key.hash(TAG_ADDRESS, &[&address.octets(), &expiry]),
            IpAddr::V6(address) => key.hash(TAG_ADDRESS, &[&address.octets()[..8], &expiry]),
        },
        Holder::Subject(subject) => key.hash(TAG_SUBJECT, &[subject, &expiry]),
    };
    let mut text = String::with_capacity(32);
    for byte in hashed.as_bytes() {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

fn token_with(key: &HashKey, holder: Holder<'_>, now: u64, valid: u32) -> (String, u64) {
    // At least `valid` from now, and the same for every request of the
    // next seconds.
    let expiry = ((now + u64::from(valid)) / STEP + 1) * STEP;
    let token = format!("{VERSION}.{expiry:x}.{}", seal(key, holder, expiry));
    (token, expiry - now)
}

/// The token of this client now, and for how many seconds it is good.
/// `None` when the system gives no random bytes for a key.
pub fn token(holder: Holder<'_>, now: u64, valid: u32) -> Option<(String, u64)> {
    Some(token_with(key()?, holder, now, valid))
}

/// What a proof is worth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The work was done.
    Passed,
    /// A token of this proxy for this client, with fewer zero bits than
    /// the stage asks for.
    Weak,
    /// A token of this proxy for this client whose time is over, or that
    /// is good for longer than the stage lets one be.
    Expired,
    /// No proof of this proxy for this client.
    Invalid,
}

impl Verdict {
    /// The word of the verdict in a record and a metric.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Weak => "weak",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
        }
    }
}

/// The zero bits that a hash begins with.
pub(crate) fn zeros(digest: &[u8]) -> u32 {
    let mut count = 0;
    for byte in digest {
        count += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    count
}

fn lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_with(
    key: &HashKey,
    proof: &str,
    holder: Holder<'_>,
    now: u64,
    valid: u32,
    bits: u8,
) -> Verdict {
    if proof.len() > MAX_PROOF {
        return Verdict::Invalid;
    }
    let mut parts = proof.split('.');
    let (Some(version), Some(expiry), Some(sealed), Some(value), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Verdict::Invalid;
    };
    let plain = |b: u8| b.is_ascii_digit() || b.is_ascii_lowercase();
    if version != VERSION
        || expiry.is_empty()
        || expiry.len() > 12
        || !lower_hex(expiry)
        || sealed.len() != 32
        || !lower_hex(sealed)
        || value.is_empty()
        || value.len() > MAX_VALUE
        || !value.bytes().all(plain)
    {
        return Verdict::Invalid;
    }
    let Ok(expiry) = u64::from_str_radix(expiry, 16) else {
        return Verdict::Invalid;
    };
    // The seal first: a time that the proxy did not write says nothing.
    let made = seal(key, holder, expiry);
    if !openssl::memcmp::eq(made.as_bytes(), sealed.as_bytes()) {
        return Verdict::Invalid;
    }
    if expiry <= now || expiry > now + u64::from(valid) + STEP {
        return Verdict::Expired;
    }
    if zeros(&Sha256::digest(proof.as_bytes())) >= u32::from(bits) {
        Verdict::Passed
    } else {
        Verdict::Weak
    }
}

/// Checks a proof for this client now, against the `bits` and the `valid`
/// seconds of the stage that asks.
pub fn check(proof: &str, holder: Holder<'_>, now: u64, valid: u32, bits: u8) -> Verdict {
    match key() {
        Some(key) => check_with(key, proof, holder, now, valid, bits),
        None => Verdict::Invalid,
    }
}

fn pair(raw: &[u8]) -> (&[u8], &[u8]) {
    let raw = raw.trim_ascii();
    match raw.iter().position(|byte| *byte == b'=') {
        Some(at) => (&raw[..at], &raw[at + 1..]),
        None => (raw, &[]),
    }
}

/// The proof of a request: its header, else the cookie. A request with
/// two headers, or with the cookie twice, has none: nobody says which one
/// the client means.
pub fn proof_of(request: &RequestHeader) -> Option<&str> {
    let mut headers = request.headers.get_all(PROOF).iter();
    if let Some(first) = headers.next() {
        if headers.next().is_some() {
            return None;
        }
        return first.to_str().ok().map(str::trim);
    }
    let mut found = None;
    for line in request.headers.get_all(http::header::COOKIE) {
        for raw in line.as_bytes().split(|byte| *byte == b';') {
            let (name, value) = pair(raw);
            if name != COOKIE.as_bytes() {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some(value);
        }
    }
    std::str::from_utf8(found?).ok()
}

/// Whether the name of the cookie is anywhere in a value.
fn names_cookie(value: &[u8]) -> bool {
    let name = COOKIE.as_bytes();
    value.windows(name.len()).any(|window| window == name)
}

/// Takes the proof out of a request that goes to an upstream: the header,
/// and every pair of a `cookie` line with the name of the cookie. The
/// other pairs stay in their order, and a line with nothing left is
/// dropped. Nothing is allocated for a request without the cookie.
pub fn strip_request(request: &mut RequestHeader) {
    request.remove_header(PROOF);
    let lines = request.headers.get_all(http::header::COOKIE);
    if !lines.iter().any(|line| names_cookie(line.as_bytes())) {
        return;
    }
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for line in lines {
        let line = line.as_bytes();
        let mut rest = Vec::with_capacity(line.len());
        for raw in line.split(|byte| *byte == b';') {
            let raw = raw.trim_ascii();
            if raw.is_empty() || pair(raw).0 == COOKIE.as_bytes() {
                continue;
            }
            if !rest.is_empty() {
                rest.extend_from_slice(b"; ");
            }
            rest.extend_from_slice(raw);
        }
        if !rest.is_empty() {
            kept.push(rest);
        }
    }
    request.remove_header("cookie");
    for line in kept {
        // Bytes of a header that was read are a header value.
        let _ = request.append_header("cookie", line);
    }
}

/// Whether the request is one of a browser for a page: only such a client
/// can run the script of the page.
pub fn wants_page(request: &RequestHeader) -> bool {
    request.method == http::Method::GET
        && request
            .headers
            .get_all(http::header::ACCEPT)
            .iter()
            .any(|value| {
                let value = value.as_bytes();
                value.windows(9).any(|window| window == b"text/html")
            })
}

/// What a client is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub token: String,
    pub bits: u8,
    /// The seconds that the token is good for.
    pub age: u64,
}

/// The body of an answer that asks, and the headers that go with it. A
/// browser that asks for a page gets the page, and every other client the
/// three values as JSON.
pub fn answer(asked: &Asked, page: bool) -> Option<(String, Vec<(&'static str, String)>)> {
    let bits = asked.bits.to_string();
    let mut headers = vec![
        (ASK, asked.token.clone()),
        (ASK_BITS, bits.clone()),
        ("cache-control", "no-store".to_owned()),
        ("x-content-type-options", "nosniff".to_owned()),
    ];
    if !page {
        let body = format!(
            "{{\"work\":\"sha-256\",\"bits\":{bits},\"token\":\"{}\"}}",
            asked.token
        );
        headers.push(("content-type", "application/json".to_owned()));
        return Some((body, headers));
    }
    // A nonce that nobody can guess, or no page: a script that any
    // content of the origin could carry would be no policy.
    let mut bytes = [0; 16];
    openssl::rand::rand_bytes(&mut bytes).ok()?;
    let nonce: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let body = PAGE
        .replace("{{nonce}}", &nonce)
        .replace("{{token}}", &asked.token)
        .replace("{{bits}}", &bits)
        .replace("{{age}}", &asked.age.to_string());
    let policy = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    headers.push(("content-type", "text/html; charset=utf-8".to_owned()));
    headers.push(("content-security-policy", policy));
    headers.push(("referrer-policy", "no-referrer".to_owned()));
    Some((body, headers))
}

/// Does the work, for a test: the first value whose proof has the bits.
#[cfg(test)]
pub fn solve(token: &str, bits: u8) -> String {
    (0u64..)
        .map(|count| format!("{token}.{count}"))
        .find(|proof| zeros(&Sha256::digest(proof.as_bytes())) >= u32::from(bits))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn key() -> HashKey {
        HashKey::new([7; 32])
    }

    fn address(text: &str) -> Holder<'static> {
        Holder::Address(text.parse().unwrap())
    }

    fn request(headers: &[(&'static str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        request
    }

    #[test]
    fn a_proof_is_taken_from_whom_it_was_made_for_and_for_as_long_as_it_is_good() {
        let (key, client) = (key(), address("198.51.100.7"));
        let (token, age) = token_with(&key, client, NOW, 300);
        assert!((300..=300 + STEP).contains(&age), "{age}");
        // A token leaves room for its point and the longest value.
        assert!(token.len() < MAX_PROOF - MAX_VALUE, "{token}");
        let proof = solve(&token, 12);
        let check = |holder, now, bits| check_with(&key, &proof, holder, now, 300, bits);
        assert_eq!(check(client, NOW, 12), Verdict::Passed);
        assert_eq!(check(client, NOW + age - 1, 12), Verdict::Passed);
        // Its time is over.
        assert_eq!(check(client, NOW + age, 12), Verdict::Expired);
        // Another client, and a subject, did not do this work.
        assert_eq!(check(address("198.51.100.8"), NOW, 12), Verdict::Invalid);
        assert_eq!(check(Holder::Subject(b"alice"), NOW, 12), Verdict::Invalid);
        // An IPv6 address is its network of 64 bits.
        let (home, beside, other) = (
            address("2001:db8:1:2::7"),
            address("2001:db8:1:2:ffff::9"),
            address("2001:db8:1:3::7"),
        );
        let (token, _) = token_with(&key, home, NOW, 300);
        let proof = solve(&token, 8);
        assert_eq!(
            check_with(&key, &proof, beside, NOW, 300, 8),
            Verdict::Passed
        );
        assert_eq!(
            check_with(&key, &proof, other, NOW, 300, 8),
            Verdict::Invalid
        );
        // Another proxy, with another key, takes none of it.
        let other = HashKey::new([8; 32]);
        assert_eq!(
            check_with(&other, &proof, home, NOW, 300, 8),
            Verdict::Invalid
        );
    }

    #[test]
    fn a_stage_that_asks_for_more_wants_more_work_on_the_same_token() {
        let (key, client) = (key(), address("198.51.100.7"));
        let (token, _) = token_with(&key, client, NOW, 300);
        // A value with ten zero bits and not sixteen.
        let weak = (0u64..)
            .map(|count| format!("{token}.{count}"))
            .find(|proof| (10..16).contains(&zeros(&Sha256::digest(proof.as_bytes()))))
            .unwrap();
        assert_eq!(
            check_with(&key, &weak, client, NOW, 300, 10),
            Verdict::Passed
        );
        assert_eq!(check_with(&key, &weak, client, NOW, 300, 16), Verdict::Weak);
        let strong = solve(&token, 16);
        assert_eq!(
            check_with(&key, &strong, client, NOW, 300, 16),
            Verdict::Passed
        );
        // A stage that lets a proof be good for a shorter time does not
        // take one that was made for a longer one.
        assert_eq!(
            check_with(&key, &strong, client, NOW, 60, 16),
            Verdict::Expired
        );
    }

    #[test]
    fn requests_of_the_same_seconds_work_on_one_token_and_a_token_is_never_good_for_less() {
        let (key, client) = (key(), address("198.51.100.7"));
        // A time at which a token of 30 seconds has just begun.
        let start = NOW - (NOW + 30) % STEP;
        let (first, _) = token_with(&key, client, start, 30);
        for later in 0..STEP {
            let (token, age) = token_with(&key, client, start + later, 30);
            assert_eq!(token, first, "{later}");
            assert!(age > 30, "{later}");
        }
        assert_ne!(token_with(&key, client, start + STEP, 30).0, first);
    }

    #[test]
    fn what_is_no_proof_of_this_proxy_is_refused_before_any_work_is_counted() {
        let (key, client) = (key(), address("198.51.100.7"));
        let (token, _) = token_with(&key, client, NOW, 300);
        let proof = solve(&token, 8);
        let parts: Vec<&str> = proof.split('.').collect();
        let later = format!("1.{:x}.{}.{}", NOW + 86_400, parts[2], parts[3]);
        let long = format!("{token}.{}", "0".repeat(MAX_VALUE + 1));
        for bad in [
            "",
            ".",
            "...",
            "1",
            &token,
            &format!("{token}."),
            &format!("{token}.A"),
            &format!("{token}.1.2"),
            &format!("2.{}.{}.{}", parts[1], parts[2], parts[3]),
            &format!("1.{}.{}.{}", parts[1], "0".repeat(32), parts[3]),
            &format!("1.{}.{}.{}", parts[1], &parts[2][..31], parts[3]),
            &format!("1.{}.{}.{}", parts[1].to_uppercase(), parts[2], parts[3]),
            &format!("1.{}.{}.{}", "f".repeat(13), parts[2], parts[3]),
            // A time that the proxy did not write.
            &later,
            &long,
            &"1".repeat(MAX_PROOF + 1),
            "1.é.0.0",
        ] {
            assert_eq!(
                check_with(&key, bad, client, NOW, 300, 8),
                Verdict::Invalid,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_zero_bits_of_a_hash_are_counted_from_its_start() {
        assert_eq!(zeros(&[0x80, 0]), 0);
        assert_eq!(zeros(&[0x01, 0]), 7);
        assert_eq!(zeros(&[0, 0x40, 0]), 9);
        assert_eq!(zeros(&[0, 0, 0x0f, 0xff]), 20);
        assert_eq!(zeros(&[0, 0]), 16);
        assert_eq!(zeros(&[]), 0);
    }

    #[test]
    fn a_proof_is_read_from_its_header_or_its_cookie_and_from_neither_when_it_is_there_twice() {
        let read =
            |headers: &[(&'static str, &str)]| proof_of(&request(headers)).map(str::to_owned);
        assert_eq!(read(&[]), None);
        assert_eq!(read(&[(PROOF, " 1.a.b.c ")]), Some("1.a.b.c".into()));
        assert_eq!(read(&[(PROOF, "1.a.b.c"), (PROOF, "1.a.b.d")]), None);
        assert_eq!(
            read(&[("cookie", "theme=dark; ag_work=1.a.b.c; lang=en")]),
            Some("1.a.b.c".into())
        );
        assert_eq!(
            read(&[("cookie", "a=1"), ("cookie", "ag_work=1.a.b.c")]),
            Some("1.a.b.c".into())
        );
        // The header is the word of a client that sends both.
        assert_eq!(
            read(&[(PROOF, "1.a.b.c"), ("cookie", "ag_work=1.a.b.d")]),
            Some("1.a.b.c".into())
        );
        assert_eq!(
            read(&[("cookie", "ag_work=1.a.b.c; ag_work=1.a.b.d")]),
            None
        );
        assert_eq!(
            read(&[("cookie", "ag_work=1.a.b.c"), ("cookie", "ag_work=1.a.b.c")]),
            None
        );
        // Another name is another cookie.
        assert_eq!(read(&[("cookie", "xag_work=1.a.b.c; ag_work2=1")]), None);
        assert_eq!(read(&[("cookie", "ag_work")]), Some(String::new()));
    }

    #[test]
    fn no_upstream_gets_the_proof() {
        let mut with = request(&[
            (PROOF, "1.a.b.c"),
            ("cookie", "theme=dark; ag_work=1.a.b.c; lang=en"),
            ("cookie", "ag_work=1.a.b.d"),
            ("cookie", "session=synthetic"),
            ("accept", "*/*"),
        ]);
        strip_request(&mut with);
        assert!(with.headers.get(PROOF).is_none());
        let cookies: Vec<&[u8]> = with
            .headers
            .get_all("cookie")
            .iter()
            .map(|value| value.as_bytes())
            .collect();
        assert_eq!(
            cookies,
            [&b"theme=dark; lang=en"[..], &b"session=synthetic"[..]]
        );
        assert_eq!(with.headers.get("accept").unwrap(), "*/*");
        // A cookie whose name only contains the name stays.
        let mut near = request(&[("cookie", "xag_work=1; ag_work_2=2")]);
        strip_request(&mut near);
        assert_eq!(
            near.headers.get("cookie").unwrap(),
            "xag_work=1; ag_work_2=2"
        );
    }

    #[test]
    fn a_browser_that_asks_for_a_page_gets_one_and_another_client_the_values() {
        let page = request(&[("accept", "text/html,application/xhtml+xml,*/*;q=0.8")]);
        assert!(wants_page(&page));
        assert!(!wants_page(&request(&[("accept", "application/json")])));
        assert!(!wants_page(&request(&[])));
        let mut post = RequestHeader::build("POST", b"/", None).unwrap();
        post.append_header("accept", "text/html").unwrap();
        assert!(!wants_page(&post));

        let asked = Asked {
            token: "1.6b49d210.0123456789abcdef0123456789abcdef".into(),
            bits: 18,
            age: 310,
        };
        let (body, headers) = answer(&asked, false).unwrap();
        assert_eq!(
            body,
            r#"{"work":"sha-256","bits":18,"token":"1.6b49d210.0123456789abcdef0123456789abcdef"}"#
        );
        let of = |headers: &[(&'static str, String)], name: &str| {
            let found = headers.iter().find(|(known, _)| *known == name);
            found.map(|(_, value)| value.clone())
        };
        assert_eq!(of(&headers, ASK), Some(asked.token.clone()));
        assert_eq!(of(&headers, ASK_BITS), Some("18".into()));
        assert_eq!(of(&headers, "cache-control"), Some("no-store".into()));
        assert_eq!(
            of(&headers, "content-type"),
            Some("application/json".into())
        );
        assert_eq!(of(&headers, "content-security-policy"), None);

        let (body, headers) = answer(&asked, true).unwrap();
        assert_eq!(
            of(&headers, "content-type"),
            Some("text/html; charset=utf-8".into())
        );
        // Everything that was to be filled in is, with the values of the
        // answer, and the policy names the nonce of the page.
        assert!(!body.contains("{{"), "{body}");
        assert!(body.contains(
            r#"var token = "1.6b49d210.0123456789abcdef0123456789abcdef", bits = 18, age = 310;"#
        ));
        let policy = of(&headers, "content-security-policy").unwrap();
        let nonce = policy
            .split("'nonce-")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .unwrap();
        assert_eq!(nonce.len(), 32);
        assert_eq!(body.matches(&format!("nonce=\"{nonce}\"")).count(), 2);
        assert!(policy.starts_with("default-src 'none'; script-src 'nonce-"));
        assert!(policy.ends_with("frame-ancestors 'none'"));
        // Two answers do not share a nonce.
        let (_, again) = answer(&asked, true).unwrap();
        assert_ne!(of(&again, "content-security-policy"), Some(policy));
    }
}
