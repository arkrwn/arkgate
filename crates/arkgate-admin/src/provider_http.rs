//! Read one bounded JSON response. Only TLS close_notify delimits an unsized body.
use crate::Result;
use openssl::ssl::{ErrorCode, SslStream};
use serde_json::Value;
use std::{
    io::{self, BufRead, BufReader, Read},
    net::TcpStream,
    time::{Duration, Instant},
};

const MAX: usize = 256 * 1024;
const BAD: &str = "invalid provider response";

pub fn receive(stream: &mut SslStream<TcpStream>, timeout: Duration) -> Result<Value> {
    struct Timed<'a>(&'a mut SslStream<TcpStream>, Instant);
    impl Read for Timed<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let left = self
                .1
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            self.0.get_ref().set_read_timeout(Some(left))?;
            match self.0.ssl_read(buf) {
                Ok(n) if n > 0 => Ok(n),
                Err(e) if e.code() == ErrorCode::ZERO_RETURN => Ok(0),
                _ => Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }
    parse(Timed(stream, Instant::now() + timeout))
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
    let mut reader = BufReader::new(source.take(MAX as u64 + 1));
    let status = line(&mut reader)?;
    if !matches!(
        status.split(' ').take(2).collect::<Vec<_>>().as_slice(),
        ["HTTP/1.0" | "HTTP/1.1", "200"]
    ) {
        return Err(BAD.into());
    }
    let mut size = None;
    let mut chunks = false;
    loop {
        let field = line(&mut reader)?;
        if field.is_empty() {
            break;
        }
        let (name, value) = field.split_once(':').ok_or(BAD)?;
        if name.trim() != name {
            return Err(BAD.into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            if size.is_some() || chunks {
                return Err(BAD.into());
            }
            size = Some(value.trim().parse::<usize>()?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if size.is_some() || chunks || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(BAD.into());
            }
            chunks = true;
        }
    }
    let mut body = Vec::new();
    if chunks {
        loop {
            let field = line(&mut reader)?;
            let digits = field.split(';').next().ok_or(BAD)?;
            if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BAD.into());
            }
            let n = usize::from_str_radix(digits, 16)?;
            if n == 0 {
                while !line(&mut reader)?.is_empty() {}
                break;
            }
            let offset = body.len();
            if n > MAX - offset {
                return Err(BAD.into());
            }
            body.resize(offset + n, 0);
            reader.read_exact(&mut body[offset..])?;
            if !line(&mut reader)?.is_empty() {
                return Err(BAD.into());
            }
        }
    } else if let Some(n) = size {
        if n > MAX {
            return Err(BAD.into());
        }
        body.resize(n, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader.read_to_end(&mut body)?;
    }
    if reader.get_ref().limit() == 0 || !reader.buffer().is_empty() {
        return Err(BAD.into());
    }
    Ok(serde_json::from_slice(&body)?)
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
}
