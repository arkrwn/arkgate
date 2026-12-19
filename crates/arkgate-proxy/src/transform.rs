//! Checks a JSON response body before any value is built.
//!
//! Pure: bytes in, a fixed refusal reason out. It never touches Pingora, the
//! filesystem or the network.
use std::collections::HashSet;

/// The most a body or a pointer can make this module do.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    TooLarge,
    Parse,
    Number,
    DuplicateKey,
    Pointer,
    Depth,
}

impl Refused {
    pub fn as_str(self) -> &'static str {
        match self {
            Refused::TooLarge => "too-large",
            Refused::Parse => "parse",
            Refused::Number => "number",
            Refused::DuplicateKey => "duplicate-key",
            Refused::Pointer => "pointer",
            Refused::Depth => "depth",
        }
    }
}

/// Reads the raw body and refuses what a later value would silently change.
pub fn check(body: &[u8], max_bytes: u64) -> Result<(), Refused> {
    if body.len() as u64 > max_bytes {
        return Err(Refused::TooLarge);
    }
    check_raw(body)
}

// ---------------------------------------------------------------------------
// Raw text checks, before any value is built
// ---------------------------------------------------------------------------

fn check_raw(body: &[u8]) -> Result<(), Refused> {
    // Checked once for the whole body. A check for each character of a
    // string would read the rest of the body every time.
    let text = std::str::from_utf8(body).map_err(|_| Refused::Parse)?;
    let mut scan = Scan {
        bytes: body,
        text,
        at: 0,
    };
    scan.space();
    scan.value(0)?;
    scan.space();
    if scan.at == body.len() {
        Ok(())
    } else {
        Err(Refused::Parse)
    }
}

struct Scan<'a> {
    bytes: &'a [u8],
    /// The same body as text.
    text: &'a str,
    at: usize,
}

impl Scan<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, text: &[u8]) -> Result<(), Refused> {
        if self.bytes.get(self.at..self.at + text.len()) == Some(text) {
            self.at += text.len();
            Ok(())
        } else {
            Err(Refused::Parse)
        }
    }

    fn value(&mut self, depth: usize) -> Result<(), Refused> {
        if depth > MAX_DEPTH {
            return Err(Refused::Depth);
        }
        self.space();
        match self.peek().ok_or(Refused::Parse)? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(|_| ()),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Refused::Parse),
        }
    }

    fn object(&mut self, depth: usize) -> Result<(), Refused> {
        self.at += 1;
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.space();
            if self.peek() != Some(b'"') {
                return Err(Refused::Parse);
            }
            if !keys.insert(self.string()?) {
                return Err(Refused::DuplicateKey);
            }
            self.space();
            if self.peek() != Some(b':') {
                return Err(Refused::Parse);
            }
            self.at += 1;
            self.value(depth + 1)?;
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(Refused::Parse),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<(), Refused> {
        self.at += 1;
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(());
        }
        loop {
            self.value(depth + 1)?;
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(Refused::Parse),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, Refused> {
        let text = self.bytes.get(self.at..self.at + 4).ok_or(Refused::Parse)?;
        let text = std::str::from_utf8(text).map_err(|_| Refused::Parse)?;
        let value = u32::from_str_radix(text, 16).map_err(|_| Refused::Parse)?;
        self.at += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, Refused> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or(Refused::Parse)?;
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let escape = self.peek().ok_or(Refused::Parse)?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let high = self.hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&high) {
                                if self.bytes.get(self.at..self.at + 2) != Some(b"\\u") {
                                    return Err(Refused::Parse);
                                }
                                self.at += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Refused::Parse);
                                }
                                0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&high) {
                                return Err(Refused::Parse);
                            } else {
                                high
                            };
                            out.push(char::from_u32(code).ok_or(Refused::Parse)?);
                        }
                        _ => return Err(Refused::Parse),
                    }
                }
                0..=0x1f => return Err(Refused::Parse),
                _ => {
                    // Everything up to the next quote, escape or control
                    // character. Those are ASCII, so both ends are character
                    // boundaries.
                    let rest = &self.bytes[self.at..];
                    let stop = |b: &u8| matches!(b, b'"' | b'\\' | 0..=0x1f);
                    let end = self.at + rest.iter().position(stop).unwrap_or(rest.len());
                    out.push_str(self.text.get(self.at..end).ok_or(Refused::Parse)?);
                    self.at = end;
                }
            }
        }
    }

    fn number(&mut self) -> Result<(), Refused> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.at += 1;
            }
            Some(b'1'..=b'9') => {
                self.at += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(Refused::Parse),
        }
        let mut float = false;
        if self.peek() == Some(b'.') {
            float = true;
            self.at += 1;
            let digits = self.at;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            if self.at == digits {
                return Err(Refused::Parse);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            float = true;
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            let digits = self.at;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            if self.at == digits {
                return Err(Refused::Parse);
            }
        }
        let token = std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| Refused::Parse)?;
        if !number_is_exact(token, float) {
            return Err(Refused::Number);
        }
        Ok(())
    }
}

/// A decimal written as sign, significant digits and a power of ten.
struct Decimal {
    negative: bool,
    digits: String,
    exponent: i64,
}

fn decimal(token: &str) -> Option<Decimal> {
    let (negative, rest) = match token.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let (mantissa, exponent) = match rest.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i64>().ok()?),
        None => (rest, 0),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let mut digits: String = format!("{whole}{fraction}")
        .chars()
        .skip_while(|c| *c == '0')
        .collect();
    if digits.is_empty() {
        return Some(Decimal {
            negative: false,
            digits,
            exponent: 0,
        });
    }
    let mut exponent = exponent - fraction.len() as i64;
    while digits.ends_with('0') {
        digits.pop();
        exponent += 1;
    }
    Some(Decimal {
        negative,
        digits,
        exponent,
    })
}

fn same_decimal(a: &str, b: &str) -> bool {
    match (decimal(a), decimal(b)) {
        (Some(a), Some(b)) => {
            (a.digits.is_empty() && b.digits.is_empty())
                || (a.negative == b.negative && a.digits == b.digits && a.exponent == b.exponent)
        }
        _ => false,
    }
}

/// Whether `token` keeps its value when serde_json stores it.
fn number_is_exact(token: &str, float: bool) -> bool {
    if !float {
        return if token.starts_with('-') {
            token.parse::<i64>().is_ok()
        } else {
            token.parse::<u64>().is_ok()
        };
    }
    // Asked of serde_json itself, since it is what stores the number later.
    // Without its feature `float_roundtrip` it reads some decimals as the
    // neighbouring value, and this check would then refuse them.
    let Ok(value) = serde_json::from_str::<f64>(token) else {
        return false;
    };
    value.is_finite() && same_decimal(token, &format!("{value}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(body: &str) -> Refused {
        check(body.as_bytes(), 1 << 20).unwrap_err()
    }

    #[test]
    fn duplicate_keys_are_refused() {
        assert_eq!(reason(r#"{"a":1,"a":2}"#), Refused::DuplicateKey);
        assert_eq!(reason(r#"{"a":1,"\u0061":2}"#), Refused::DuplicateKey);
        assert!(check(br#"{"a":{"a":1}}"#, 1 << 20).is_ok());
    }

    #[test]
    fn numbers_that_change_value_are_refused() {
        for body in [
            r#"{"n":18446744073709551616}"#,
            r#"{"n":-9223372036854775809}"#,
            r#"{"n":0.1000000000000000000001}"#,
            r#"{"n":9007199254740993.0}"#,
            r#"{"n":1e400}"#,
            r#"{"n":1e-400}"#,
        ] {
            assert_eq!(reason(body), Refused::Number, "{body}");
        }
    }

    #[test]
    fn decimals_are_read_as_the_standard_library_reads_them() {
        // These three came back as a neighbouring value before the feature
        // `float_roundtrip` of serde_json was on.
        for token in ["80499574e-270", "7871e-283", "14403e-130"] {
            let read: f64 = serde_json::from_str(token).unwrap();
            assert_eq!(read.to_bits(), token.parse::<f64>().unwrap().to_bits());
            assert!(
                check(format!("[{token}]").as_bytes(), 1 << 20).is_ok(),
                "{token}"
            );
        }
    }

    #[test]
    fn numbers_with_the_same_value_are_accepted() {
        for body in [
            r#"{"a":10.50,"b":1.0E3,"c":-0.0}"#,
            r#"{"a":0,"b":-1,"c":1.5,"d":0.1}"#,
        ] {
            assert!(check(body.as_bytes(), 1 << 20).is_ok(), "{body}");
        }
    }

    #[test]
    fn strings_that_look_like_numbers_or_keys_are_accepted() {
        let body = r#"{"a":"10.50","b":"{\"x\":1,\"x\":2}","c":"1e400"}"#;
        assert!(check(body.as_bytes(), 1 << 20).is_ok());
    }

    #[test]
    fn strings_keep_every_character_and_end_where_they_end() {
        assert!(check(r#"{"é":"日本語 \" \\ 😀","e\u0301":1}"#.as_bytes(), 1 << 20).is_ok());
        assert_eq!(reason(r#"{"é":1,"\u00e9":2}"#), Refused::DuplicateKey);
        assert_eq!(reason(r#"{"a\\":1,"a\u005c":2}"#), Refused::DuplicateKey);
        assert_eq!(reason("{\"a\":\"x\ny\"}"), Refused::Parse);
        assert_eq!(reason(r#"{"a":"x"#), Refused::Parse);
        assert_eq!(check(b"{\"a\":\"\xff\"}", 1 << 20), Err(Refused::Parse));
    }

    #[test]
    fn a_long_string_is_read_once() {
        // Each character once checked the rest of the body, which took
        // seconds for a body of this size.
        let body = format!("{{\"a\":\"{}\"}}", "x".repeat(1 << 20));
        let start = std::time::Instant::now();
        assert!(check(body.as_bytes(), 2 << 20).is_ok());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn depth_over_32_is_refused() {
        let body = format!("{}0{}", "[".repeat(33), "]".repeat(33));
        assert_eq!(reason(&body), Refused::Depth);
    }

    #[test]
    fn invalid_json_is_refused() {
        for body in ["{", r#"{"a":}"#, r#"{"a":1} x"#] {
            assert_eq!(reason(body), Refused::Parse, "{body}");
        }
    }

    #[test]
    fn the_size_limit_comes_first() {
        assert_eq!(check(br#"{"a":1}"#, 5).unwrap_err(), Refused::TooLarge);
        assert!(check(br#"{"a":1}"#, 7).is_ok());
    }
}
