//! Read one bounded response: a JSON value, or the text of a list. Only TLS
//! close_notify delimits an unsized body.
use crate::Result;
use arkgate_state::deadline::Timed;
use openssl::ssl::{ErrorCode, SslStream};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read};

const MAX: usize = 256 * 1024;
const BAD: &str = "invalid provider response";

struct Whole<'a>(&'a mut SslStream<Timed>);
impl Read for Whole<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.ssl_read(buf) {
            Ok(n) if n > 0 => Ok(n),
            Err(e) if e.code() == ErrorCode::ZERO_RETURN => Ok(0),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

/// The stream ends a read that outlasts the deadline of the request.
pub fn receive(stream: &mut SslStream<Timed>) -> Result<Value> {
    parse(Whole(stream))
}

/// Why the text of a response was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The status was not 200. The number is the status when it was one.
    Status(Option<u16>),
    /// The body is longer than the caller allows.
    TooLarge,
    /// The body is compressed or in another coding.
    Coded,
    /// The response is not a complete HTTP/1 message.
    Broken,
}

/// The body of a 200 response as bytes, at most `most` of them, for a feed
/// of addresses. A body in a content coding is refused: the request asks for
/// none, and nothing here unpacks one.
pub fn receive_text(
    stream: &mut SslStream<Timed>,
    most: usize,
) -> std::result::Result<Vec<u8>, Refused> {
    body(Whole(stream), most, true)
}

/// The same reader without a connection, for tests and the fuzz targets.
#[cfg(any(test, fuzzing))]
pub fn text_of(bytes: &[u8], most: usize) -> std::result::Result<Vec<u8>, Refused> {
    body(bytes, most, true)
}

/// The same reader without a connection, for the fuzz targets.
#[cfg(fuzzing)]
pub fn parse_bytes(bytes: &[u8]) -> Result<Value> {
    parse(bytes)
}

fn line(reader: &mut impl BufRead) -> Result<String> {
    let mut text = String::new();
    reader.read_line(&mut text)?;
    if !text.ends_with("\r\n") {
        return Err(BAD.into());
    }
    text.truncate(text.len() - 2);
    Ok(text)
}

fn parse(source: impl Read) -> Result<Value> {
    let body = body(source, MAX, false).map_err(|_| BAD)?;
    Ok(serde_json::from_slice(&body)?)
}

/// Reads one response. `plain` refuses a content coding.
fn body(source: impl Read, most: usize, plain: bool) -> std::result::Result<Vec<u8>, Refused> {
    // The head of a response gets room of its own, so that a body of the
    // full size still fits.
    const HEAD: usize = 64 * 1024;
    let broken = |_| Refused::Broken;
    let mut reader = BufReader::new(source.take((most + HEAD) as u64 + 1));
    let status = line(&mut reader).map_err(broken)?;
    let mut words = status.split(' ');
    if !matches!(words.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(Refused::Broken);
    }
    let code = words.next().unwrap_or("");
    if code != "200" {
        let number = (code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
            .then(|| code.parse().ok())
            .flatten();
        return Err(Refused::Status(number));
    }
    let mut size = None;
    let mut chunks = false;
    let mut head = status.len();
    loop {
        let field = line(&mut reader).map_err(broken)?;
        if field.is_empty() {
            break;
        }
        head += field.len() + 2;
        if head > HEAD {
            return Err(Refused::Broken);
        }
        let (name, value) = field.split_once(':').ok_or(Refused::Broken)?;
        if name.trim() != name {
            return Err(Refused::Broken);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if size.is_some() || chunks {
                return Err(Refused::Broken);
            }
            size = Some(value.trim().parse::<usize>().map_err(|_| Refused::Broken)?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if size.is_some() || chunks || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(Refused::Broken);
            }
            chunks = true;
        } else if plain
            && name.eq_ignore_ascii_case("content-encoding")
            && !value.trim().eq_ignore_ascii_case("identity")
        {
            return Err(Refused::Coded);
        }
    }
    let mut body = Vec::new();
    if chunks {
        loop {
            let field = line(&mut reader).map_err(broken)?;
            let digits = field.split(';').next().ok_or(Refused::Broken)?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Refused::Broken);
            }
            let n = usize::from_str_radix(digits, 16).map_err(|_| Refused::Broken)?;
            if n == 0 {
                while !line(&mut reader).map_err(broken)?.is_empty() {}
                break;
            }
            let offset = body.len();
            if n > most - offset {
                return Err(Refused::TooLarge);
            }
            body.resize(offset + n, 0);
            reader
                .read_exact(&mut body[offset..])
                .map_err(|_| Refused::Broken)?;
            if !line(&mut reader).map_err(broken)?.is_empty() {
                return Err(Refused::Broken);
            }
        }
    } else if let Some(n) = size {
        if n > most {
            return Err(Refused::TooLarge);
        }
        body.resize(n, 0);
        reader.read_exact(&mut body).map_err(|_| Refused::Broken)?;
    } else {
        reader
            .by_ref()
            .take(most as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| Refused::Broken)?;
        if body.len() > most {
            return Err(Refused::TooLarge);
        }
    }
    // The response used up its room, or bytes follow the message. No read
    // waits for more here: a peer that keeps the connection open after a
    // sized body does not hold the caller until the deadline.
    if reader.get_ref().limit() == 0 || !reader.buffer().is_empty() {
        return Err(Refused::Broken);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_requires_complete_messages() {
        let response = |tail: &str| parse(format!("HTTP/1.1 200 OK\r\n{tail}").as_bytes());
        let chunked = "Transfer-Encoding: chunked\r\n\r\n";
        for valid in [
            "\r\n{}",
            "Content-Length: 2\r\n\r\n{}",
            &format!("{chunked}1;x=y\r\n{{\r\n1\r\n}}\r\n0\r\nX-T: ok\r\n\r\n"),
        ] {
            assert_eq!(response(valid).unwrap(), serde_json::json!({}));
        }
        for bad in [
            "\r\n{",
            "Content-Length: 3\r\n\r\n{}",
            &format!("Content-Length: 2\r\n{chunked}{{}}"),
            &format!("{chunked}2\r\n{{}}\r\n0\r\n"),
            &format!("{chunked}3\r\n{{}}"),
            &format!("{chunked}FFFFFFFFFFFFFFFF\r\n"),
            &format!("\r\n{{}}{}", " ".repeat(MAX)),
        ] {
            assert!(response(bad).is_err());
        }
    }

    #[test]
    fn a_list_is_text_of_a_bounded_size() {
        let response = |head: &str, tail: &str| text_of(format!("{head}\r\n{tail}").as_bytes(), 16);
        assert_eq!(
            response("HTTP/1.1 200 OK", "Content-Length: 10\r\n\r\n192.0.2.1\n").unwrap(),
            b"192.0.2.1\n"
        );
        assert_eq!(
            response("HTTP/1.1 200 OK", "\r\n192.0.2.1\n").unwrap(),
            b"192.0.2.1\n"
        );
        assert_eq!(
            response("HTTP/1.1 200 OK", "Content-Encoding: identity\r\n\r\nx").unwrap(),
            b"x"
        );
        for (head, tail, why) in [
            (
                "HTTP/1.1 301 Moved",
                "Location: https://x.example/\r\n\r\n",
                Refused::Status(Some(301)),
            ),
            ("HTTP/1.1 404 Not Found", "\r\n", Refused::Status(Some(404))),
            ("HTTP/1.1 2000 OK", "\r\n", Refused::Status(None)),
            ("HTTP/2 200", "\r\n", Refused::Broken),
            (
                "HTTP/1.1 200 OK",
                "Content-Encoding: gzip\r\n\r\nx",
                Refused::Coded,
            ),
            (
                "HTTP/1.1 200 OK",
                "Content-Length: 17\r\n\r\n",
                Refused::TooLarge,
            ),
            (
                "HTTP/1.1 200 OK",
                "\r\n12345678901234567",
                Refused::TooLarge,
            ),
            (
                "HTTP/1.1 200 OK",
                "Transfer-Encoding: chunked\r\n\r\n11\r\n12345678901234567\r\n0\r\n\r\n",
                Refused::TooLarge,
            ),
            (
                "HTTP/1.1 200 OK",
                "Content-Length: 4\r\n\r\n12",
                Refused::Broken,
            ),
            (
                "HTTP/1.1 200 OK",
                "Content-Length: 1\r\n\r\n12",
                Refused::Broken,
            ),
        ] {
            assert_eq!(response(head, tail).unwrap_err(), why, "{head} {tail:?}");
        }
        // A head that does not end is not read without an end.
        let long = format!("HTTP/1.1 200 OK\r\n{}", "X-A: b\r\n".repeat(20_000));
        assert_eq!(text_of(long.as_bytes(), 16).unwrap_err(), Refused::Broken);
    }
}
