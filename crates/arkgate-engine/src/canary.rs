//! Canary credentials: values that no client of the application
//! was ever given. The operator leaves them where only somebody who
//! searches finds them, such as a decoy file, and a request that carries
//! one says where its sender has been.

use aho_corasick::AhoCorasick;

use crate::error::EngineError;
use crate::request::{BodyView, RequestView};

/// The least length of a canary. A shorter value could be part of the
/// text of an ordinary request.
pub const MIN_LEN: usize = 16;
pub const MAX_LEN: usize = 128;
pub const MAX_VALUES: usize = 64;
/// How many different bytes a canary has at the least, for the same
/// reason as its length.
pub const MIN_DISTINCT: usize = 6;
/// The longest `Authorization` value that is decoded to look inside.
const MAX_BASIC: usize = 1024;

/// Whether a text can be a canary: 16 to 128 bytes of the unreserved
/// characters of a URL, `A-Z a-z 0-9 . _ ~ -`, with at least six
/// different ones. Such a text is the same before and after
/// percent-decoding, so one search finds it wherever it is.
pub fn valid(value: &str) -> bool {
    let unreserved = |byte: u8| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte);
    let mut seen = [false; 256];
    let mut distinct = 0;
    for byte in value.bytes() {
        if !seen[usize::from(byte)] {
            seen[usize::from(byte)] = true;
            distinct += 1;
        }
    }
    (MIN_LEN..=MAX_LEN).contains(&value.len())
        && value.bytes().all(unreserved)
        && distinct >= MIN_DISTINCT
}

/// The canaries of a policy, prepared for one pass over a text.
#[derive(Debug)]
pub struct Canary {
    finder: AhoCorasick,
}

impl Canary {
    pub fn new(values: &[String]) -> Result<Self, EngineError> {
        const WHAT: &str = "canary credential";
        if values.is_empty() || values.len() > MAX_VALUES || !values.iter().all(|v| valid(v)) {
            return Err(EngineError::Rejected(WHAT));
        }
        let finder = AhoCorasick::new(values).map_err(|_| EngineError::Rejected(WHAT))?;
        Ok(Self { finder })
    }

    /// Whether the request carries a canary: in its path, its query, a
    /// header, the credentials of `Basic` authentication, or a body that
    /// the route holds.
    pub fn found(&self, request: &RequestView<'_>) -> bool {
        let has = |text: &[u8]| self.finder.is_match(text);
        if has(request.raw_path.as_bytes()) || has(request.path.as_bytes()) {
            return true;
        }
        if request.raw_query.is_some_and(|query| has(query.as_bytes())) {
            return true;
        }
        let pair = |(name, value): &(String, String)| has(name.as_bytes()) || has(value.as_bytes());
        if request.query.iter().any(pair) {
            return true;
        }
        for (name, value) in request.headers {
            if has(value.as_bytes()) {
                return true;
            }
            let credentials = name == "authorization" || name == "proxy-authorization";
            if credentials && basic(value).is_some_and(|decoded| has(&decoded)) {
                return true;
            }
        }
        matches!(request.body, BodyView::Bytes { data, .. } if has(data))
    }
}

/// The bytes of `Basic` credentials, when the value has that scheme and its
/// rest is base64. A value that is longer than any real one is not read.
fn basic(value: &str) -> Option<Vec<u8>> {
    let (scheme, rest) = value.trim_start().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") || rest.len() > MAX_BASIC {
        return None;
    }
    let mut out = Vec::with_capacity(rest.len() / 4 * 3 + 3);
    let (mut bits, mut count) = (0u32, 0u8);
    for byte in rest.trim().bytes() {
        let six = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(six);
        count += 1;
        if count == 4 {
            out.extend_from_slice(&bits.to_be_bytes()[1..]);
            (bits, count) = (0, 0);
        }
    }
    // What is left of a group: two characters are one byte, three are two.
    match count {
        2 => out.push((bits >> 4) as u8),
        3 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
        _ => {}
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::ClientIdentity;

    const KEY: &str = "decoy-key-7Qz4Xn1TrapW9c2Lk";

    fn found(change: impl FnOnce(&mut Parts)) -> bool {
        let mut parts = Parts::default();
        change(&mut parts);
        let canary = Canary::new(&[KEY.to_string()]).unwrap();
        canary.found(&RequestView {
            method: "GET",
            host: "example.com",
            path: &parts.path,
            raw_path: &parts.path,
            raw_query: parts.raw_query.as_deref(),
            protocol: "HTTP/1.1",
            query: &parts.query,
            headers: &parts.headers,
            client: ClientIdentity {
                ip: "192.0.2.1".parse().unwrap(),
                ingress: None,
                country: None,
                asn: None,
            },
            body: match &parts.body {
                Some(data) => BodyView::Bytes {
                    content_type: "application/json",
                    data,
                },
                None => BodyView::Absent,
            },
        })
    }

    #[derive(Default)]
    struct Parts {
        path: String,
        raw_query: Option<String>,
        query: Vec<(String, String)>,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    }

    #[test]
    fn a_canary_is_found_wherever_a_request_carries_it() {
        assert!(!found(|parts| parts.path = "/".into()));
        assert!(found(|parts| parts.path = format!("/files/{KEY}/list")));
        assert!(found(|parts| parts.raw_query = Some(format!("key={KEY}"))));
        assert!(found(|parts| parts.query = vec![("key".into(), KEY.into())]));
        assert!(found(|parts| parts.query = vec![(KEY.into(), "1".into())]));
        let header = |name: &str, value: String| vec![(name.to_string(), value)];
        assert!(found(
            |parts| parts.headers = header("x-api-key", KEY.into())
        ));
        let bearer = format!("Bearer {KEY}");
        assert!(found(
            |parts| parts.headers = header("authorization", bearer)
        ));
        let cookie = format!("theme=dark; token={KEY}; lang=en");
        assert!(found(|parts| parts.headers = header("cookie", cookie)));
        let body = format!("{{\"access_key\":\"{KEY}\"}}").into_bytes();
        assert!(found(|parts| parts.body = Some(body)));
        // All of it but the last character is no canary.
        let short = KEY[..KEY.len() - 1].to_string();
        assert!(!found(|parts| parts.headers = header("x-api-key", short)));
    }

    #[test]
    fn basic_credentials_are_decoded_before_the_search() {
        // "deploy:decoy-key-7Qz4Xn1TrapW9c2Lk" and "decoy-key-7Qz4Xn1TrapW9c2Lk:x".
        for encoded in [
            "ZGVwbG95OmRlY295LWtleS03UXo0WG4xVHJhcFc5YzJMaw==",
            "ZGVjb3kta2V5LTdRejRYbjFUcmFwVzljMkxrOng=",
            "ZGVjb3kta2V5LTdRejRYbjFUcmFwVzljMkxrOng",
        ] {
            let value = format!("Basic {encoded}");
            let headers = vec![("authorization".to_string(), value)];
            assert!(found(|parts| parts.headers = headers), "{encoded}");
        }
        for value in [
            "Basic ZGVwbG95OnNlY3JldA==",
            "Basic ***",
            "Basic",
            "Digest x",
        ] {
            let headers = vec![("authorization".to_string(), value.to_string())];
            assert!(!found(|parts| parts.headers = headers), "{value}");
        }
        assert_eq!(basic("basic  YWJj").as_deref(), Some(&b"abc"[..]));
        assert_eq!(basic("Basic YWI=").as_deref(), Some(&b"ab"[..]));
        assert_eq!(basic("Basic YQ==").as_deref(), Some(&b"a"[..]));
        assert_eq!(basic(&format!("Basic {}", "A".repeat(MAX_BASIC + 1))), None);
    }

    #[test]
    fn a_canary_has_a_length_an_alphabet_and_enough_different_bytes() {
        assert!(valid(KEY));
        assert!(valid("sk_test.4f9a~2c-71be05d3"));
        for bad in [
            "",
            "short-canary-15",
            "aaaaaaaaaaaaaaaaaaaa",
            "ababababababababab",
            "with space in the text",
            "with/slash/in/the/text",
            "percent%41encoded-text",
            &"abcdefgh".repeat(17),
        ] {
            assert!(!valid(bad), "{bad}");
        }
        assert!(Canary::new(&[]).is_err());
        assert!(Canary::new(&["short".to_string()]).is_err());
        let many: Vec<String> = (0..=MAX_VALUES)
            .map(|n| format!("canary-value-{n:06}"))
            .collect();
        assert!(Canary::new(&many).is_err());
        assert!(Canary::new(&many[..MAX_VALUES]).is_ok());
    }
}
