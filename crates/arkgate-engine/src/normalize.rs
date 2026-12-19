//! Request normalization. See section 10 of `DESIGN.md`.

use crate::error::EngineError;

/// Normalizes a raw request path.
///
/// Rules: one percent-decoding pass, reject invalid encoding and NUL bytes,
/// resolve `.` and `..` segments without escaping the root, and merge
/// repeated slashes. The result always starts with `/`.
///
/// A slash produced by decoding `%2F` is treated as a separator, because a
/// backend that decodes the path would see it that way. A trailing slash
/// and path parameters are kept in the result. A dot segment with a path
/// parameter, such as `..;x`, is rejected.
pub fn path(raw: &str) -> Result<String, EngineError> {
    if !raw.starts_with('/') {
        return Err(EngineError::Rejected("path does not start with a slash"));
    }
    // An upstream that drops path parameters does so on the bytes that
    // came, up to the next slash that is written as one. A slash that is
    // percent-encoded inside a parameter is a border here and none there:
    // `/admin;%2F..` is `/` here and `/admin` there.
    let encoded_slash = |parameters: &str| parameters.to_ascii_lowercase().contains("%2f");
    if raw
        .split('/')
        .filter_map(|segment| segment.split_once(';'))
        .any(|(_, parameters)| encoded_slash(parameters))
    {
        return Err(EngineError::Rejected("encoded slash in a path parameter"));
    }
    let decoded = percent_decode(raw.as_bytes(), false)?;

    let mut segments: Vec<&str> = Vec::new();
    let mut trailing_slash = false;
    for segment in decoded.split('/') {
        match segment {
            "" | "." => trailing_slash = true,
            ".." => {
                // A segment of parameters alone is no segment to an
                // upstream that drops them, so `..` goes past it:
                // `/a/;x/../b` is `/b` there, and must be here.
                while segments.last().is_some_and(|s| s.starts_with(';')) {
                    segments.pop();
                }
                segments.pop();
                trailing_slash = true;
            }
            // An upstream that drops path parameters first reads `..;x`
            // as `..` and leaves the place that the proxy saw. No client
            // has a use for such a segment.
            other if matches!(other.split(';').next(), Some("." | "..")) => {
                return Err(EngineError::Rejected("dot segment with a path parameter"));
            }
            other => {
                segments.push(other);
                trailing_slash = false;
            }
        }
    }

    let mut out = String::with_capacity(decoded.len());
    for segment in &segments {
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() || trailing_slash {
        out.push('/');
    }
    Ok(out)
}

/// Splits and decodes a raw query string into pairs, keeping duplicates in order.
///
/// Rules: one percent-decoding pass per key and value, `+` decodes to a
/// space, and invalid encoding is rejected. A piece without `=` becomes a
/// key with an empty value. Empty pieces between `&` are skipped.
pub fn query(raw: &str) -> Result<Vec<(String, String)>, EngineError> {
    let mut pairs = Vec::new();
    for piece in raw.split('&') {
        if piece.is_empty() {
            continue;
        }
        let (key, value) = piece.split_once('=').unwrap_or((piece, ""));
        pairs.push((
            percent_decode(key.as_bytes(), true)?,
            percent_decode(value.as_bytes(), true)?,
        ));
    }
    Ok(pairs)
}

/// Decodes percent-encoding exactly once.
fn percent_decode(input: &[u8], plus_as_space: bool) -> Result<String, EngineError> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let byte = match input[i] {
            b'%' => {
                let hi = input.get(i + 1).copied().and_then(hex_value);
                let lo = input.get(i + 2).copied().and_then(hex_value);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => {
                        i += 2;
                        hi << 4 | lo
                    }
                    _ => return Err(EngineError::Rejected("invalid percent-encoding")),
                }
            }
            b'+' if plus_as_space => b' ',
            other => other,
        };
        if byte == 0 {
            return Err(EngineError::Rejected("NUL byte"));
        }
        out.push(byte);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| EngineError::Rejected("invalid UTF-8 after decoding"))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected<T: std::fmt::Debug>(result: Result<T, EngineError>) -> bool {
        matches!(result, Err(EngineError::Rejected(_)))
    }

    #[test]
    fn path_edge_cases() {
        let cases = [
            ("/", "/"),
            ("/a", "/a"),
            ("/a/", "/a/"),
            ("/a/b/c", "/a/b/c"),
            ("//a///b", "/a/b"),
            ("/a//", "/a/"),
            ("/./a/./b", "/a/b"),
            ("/a/.", "/a/"),
            ("/a/b/..", "/a/"),
            ("/a/b/../c", "/a/c"),
            ("/a/../../b", "/b"),
            ("/..", "/"),
            ("/../../..", "/"),
            ("/../etc/passwd", "/etc/passwd"),
            ("/a%20b", "/a b"),
            ("/%61dmin", "/admin"),
            ("/a%2Fb", "/a/b"),
            ("/a%2f..%2f..%2fetc", "/etc"),
            ("/%2e%2e/%2e%2e/etc", "/etc"),
            ("/a/%2E/b", "/a/b"),
            ("/caf%C3%A9", "/caf\u{e9}"),
            ("/a...b/...", "/a...b/..."),
        ];
        for (raw, expected) in cases {
            assert_eq!(path(raw).as_deref(), Ok(expected), "{raw}");
        }
    }

    #[test]
    fn path_decodes_only_once() {
        assert_eq!(path("/a%2520b").as_deref(), Ok("/a%20b"));
        assert_eq!(path("/%252e%252e/etc").as_deref(), Ok("/%2e%2e/etc"));
        assert_eq!(path("/100%25").as_deref(), Ok("/100%"));
    }

    /// An upstream that drops path parameters before it resolves dot
    /// segments would leave the place that the proxy matched.
    #[test]
    fn a_dot_segment_with_a_path_parameter_is_rejected() {
        for raw in [
            "/public/..;/admin",
            "/public/..;x=1/admin",
            "/public/.;/admin",
            "/public/..%3B/admin",
            "/..;",
            "/a/%2e%2e;x/b",
        ] {
            assert!(rejected(path(raw)), "{raw}");
        }
        for raw in [
            "/admin;%2F..",
            "/admin;x%2f..%2Fpublic",
            "/a;%2F",
            "/a/b;c=%2Fd/e",
        ] {
            assert!(rejected(path(raw)), "{raw}");
        }
        // `..` goes past a segment of parameters alone.
        assert_eq!(path("/public/;x/../admin").unwrap(), "/admin");
        assert_eq!(path("/public/;x/;y/../admin").unwrap(), "/admin");
        assert_eq!(path("/;x/../admin").unwrap(), "/admin");
        assert_eq!(path("/public/a;x/../admin").unwrap(), "/public/admin");
        assert_eq!(path("/;jsessionid=1").unwrap(), "/;jsessionid=1");
        // An encoded slash outside a parameter is a border, as before.
        assert_eq!(path("/a%2Fb;x").unwrap(), "/a/b;x");
        // Path parameters elsewhere, and dots in a name, stay.
        assert_eq!(path("/a;x/b;y=1").unwrap(), "/a;x/b;y=1");
        assert_eq!(path("/a/...;x/b").unwrap(), "/a/...;x/b");
        assert_eq!(path("/a/.b;x").unwrap(), "/a/.b;x");
    }

    #[test]
    fn path_rejects_invalid_input() {
        for raw in [
            "", "a/b", "*", "/a%", "/a%2", "/a%zz", "/a%00b", "/a\0b", "/%ff", "/%C3",
        ] {
            assert!(rejected(path(raw)), "{raw:?}");
        }
    }

    #[test]
    fn path_is_idempotent_without_percent() {
        for raw in ["/", "/a/b/", "//a/./b/../c", "/a%2Fb/%2e%2e/c", "/a%20b/"] {
            let once = path(raw).unwrap();
            assert!(!once.contains('%'));
            assert_eq!(path(&once).as_deref(), Ok(once.as_str()), "{raw}");
        }
    }

    #[test]
    fn path_never_escapes_the_root() {
        for raw in ["/../a", "/a/../../..", "/%2e%2e/%2e%2e", "/..%2f..%2f"] {
            let out = path(raw).unwrap();
            assert!(out.starts_with('/'), "{raw}");
            assert!(!out.split('/').any(|s| s == ".."), "{raw}");
        }
    }

    #[test]
    fn query_edge_cases() {
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_eq!(query(""), Ok(vec![]));
        assert_eq!(query("a=1"), Ok(vec![pair("a", "1")]));
        assert_eq!(
            query("a=1&a=2&b=3"),
            Ok(vec![pair("a", "1"), pair("a", "2"), pair("b", "3")])
        );
        assert_eq!(query("flag"), Ok(vec![pair("flag", "")]));
        assert_eq!(query("a="), Ok(vec![pair("a", "")]));
        assert_eq!(query("=v"), Ok(vec![pair("", "v")]));
        assert_eq!(query("&&a=1&"), Ok(vec![pair("a", "1")]));
        assert_eq!(query("a=b=c"), Ok(vec![pair("a", "b=c")]));
        assert_eq!(query("q=a+b%20c"), Ok(vec![pair("q", "a b c")]));
        assert_eq!(query("q=1%2B1"), Ok(vec![pair("q", "1+1")]));
        assert_eq!(query("%6b=%76"), Ok(vec![pair("k", "v")]));
        assert_eq!(query("q=%2526"), Ok(vec![pair("q", "%26")]));
        assert_eq!(query("q=a%26b"), Ok(vec![pair("q", "a&b")]));
    }

    #[test]
    fn query_rejects_invalid_input() {
        for raw in ["a=%", "a=%2", "%zz=1", "a=%00", "a=%ff"] {
            assert!(rejected(query(raw)), "{raw:?}");
        }
    }
}
