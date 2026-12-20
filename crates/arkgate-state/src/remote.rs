//! Fetches snapshots from an admin role on another host.
//!
//! The bytes go into a local file, and a `Reader` verifies them there. This
//! module protects the connection and the token. It does not decide what a
//! valid snapshot is. See `docs/adr/0024-snapshots-over-https.md`.

use crate::{
    ACTIVE, MAX_BYTES, Result,
    deadline::{Deadline, Timed},
    file,
};
use http::Uri;
use openssl::{
    ssl::{SslConnector, SslMethod},
    x509::{X509, store::X509StoreBuilder},
};
use std::{
    fs,
    io::{Read, Write},
    net::ToSocketAddrs,
    path::{Path, PathBuf},
    time::Duration,
};

/// Where the admin role serves the active snapshot.
pub const PATH: &str = "/snapshot";

/// Longest wait for one address to accept the connection. Each address
/// gets a share of the time that is left, see `Deadline::connect_any`.
const CONNECT: Duration = Duration::from_secs(5);
/// Longest silence on the connection.
const SILENCE: Duration = Duration::from_secs(10);
/// Longest fetch: the connection, the TLS handshake, the request and the
/// whole answer together.
const TOTAL: Duration = Duration::from_secs(60);
const MAX_HEAD: usize = 16 << 10;
const SLOW: &str = "the admin role answers too slowly";

/// Reads the token that both sides share. It is read again for each use, so
/// that a new one needs no restart.
pub fn token(path: &Path) -> Result<String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("cannot read the snapshot token: {error}"))?;
    let token = text.trim();
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the snapshot token needs 32 to 256 visible ASCII characters".into());
    }
    Ok(token.to_owned())
}

/// Host and port of `https://host[:port]`. An IPv6 address loses its brackets.
pub fn address(url: &str) -> Result<(String, u16)> {
    let invalid = "the address of the admin role must look like https://host:port";
    let uri: Uri = url.parse().map_err(|_| invalid)?;
    let authority = uri.authority().ok_or(invalid)?;
    let plain = uri.path() == "/" && uri.query().is_none() && !url.contains(['@', '#']);
    if uri.scheme_str() != Some("https") || !plain || uri.host().is_none_or(str::is_empty) {
        return Err(invalid.into());
    }
    let host = authority.host().trim_matches(['[', ']']);
    let port = match authority.as_str().rsplit_once(':') {
        Some((before, port)) if before == authority.host() => port.parse().map_err(|_| invalid)?,
        _ => 443,
    };
    if port == 0 {
        return Err(invalid.into());
    }
    Ok((host.to_owned(), port))
}

/// The admin role as a proxy sees it.
pub struct Remote {
    host: String,
    port: u16,
    ca: PathBuf,
    token: PathBuf,
    copy: PathBuf,
    /// Names the content that `copy` holds, as the admin role calls it.
    tag: Option<String>,
}

impl Remote {
    /// `dir` receives the snapshot and can then be opened as a store.
    pub fn open(url: &str, ca: &Path, token_file: &Path, dir: &Path) -> Result<Self> {
        let (host, port) = address(url)?;
        token(token_file)?;
        fs::create_dir_all(dir)?;
        Ok(Self {
            host,
            port,
            ca: ca.into(),
            token: token_file.into(),
            copy: dir.join(ACTIVE),
            tag: None,
        })
    }

    /// Replaces the local copy if the admin role has something else.
    pub fn refresh(&mut self) -> Result<bool> {
        let mut request = format!(
            "GET {PATH} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
            self.host,
            token(&self.token)?
        );
        // A copy that somebody removed has to be fetched again.
        if let Some(tag) = self.tag.as_ref().filter(|_| self.copy.exists()) {
            request += &format!("If-None-Match: {tag}\r\n");
        }
        request += "\r\n";
        let deadline = Deadline::new(TOTAL).silence(SILENCE);
        let answer = self.exchange(request.as_bytes(), &deadline)?;
        match answer.status {
            200 => {}
            304 if self.tag.is_some() => return Ok(false),
            401 => return Err("the admin role refused the snapshot token".into()),
            404 => return Err("the admin role does not serve snapshots".into()),
            status => return Err(format!("the admin role answered with status {status}").into()),
        }
        file::replace(&self.copy, &answer.body, 0o640)?;
        self.tag = answer.tag;
        Ok(true)
    }

    /// One request and its answer within the deadline. Its clock started
    /// before the connection is made, so that no part of the exchange has
    /// time of its own. Whatever a wait that ran out looked like, also
    /// inside the TLS handshake, it is reported as what it is.
    fn exchange(&self, request: &[u8], deadline: &Deadline) -> Result<Answer> {
        self.within(request, deadline)
            .map_err(|error| if deadline.late() { SLOW.into() } else { error })
    }

    fn within(&self, request: &[u8], deadline: &Deadline) -> Result<Answer> {
        let mut tls = SslConnector::builder(SslMethod::tls())?;
        // Only the given authority counts, not those of the system.
        let mut store = X509StoreBuilder::new()?;
        for cert in X509::stack_from_pem(&fs::read(&self.ca)?)? {
            store.add_cert(cert)?;
        }
        tls.set_cert_store(store.build());
        let stream = self.connect(deadline)?;
        // The handshake reads and writes on the timed socket. A wait that
        // runs out there ends it, and it is not taken up again.
        let mut stream = tls
            .build()
            .connect(&self.host, stream)
            .map_err(|error| format!("no trusted connection to the admin role: {error}"))?;
        stream.write_all(request)?;
        receive(&mut stream)
    }

    fn connect(&self, deadline: &Deadline) -> Result<Timed> {
        let found: Vec<_> = (self.host.as_str(), self.port).to_socket_addrs()?.collect();
        if found.is_empty() {
            return Err("the name of the admin role has no address".into());
        }
        deadline
            .connect_any(&found, CONNECT)
            .map_err(|error| format!("cannot reach the admin role: {error}").into())
    }
}

#[derive(Debug)]
struct Answer {
    status: u16,
    tag: Option<String>,
    body: Vec<u8>,
}

/// Reads one response. A body that is shorter than announced is an error.
/// The stream ends a read that takes too long.
fn receive(stream: &mut impl Read) -> Result<Answer> {
    let mut bytes = Vec::new();
    let mut chunk = vec![0; 64 << 10];
    let mut more = |bytes: &mut Vec<u8>| -> Result<()> {
        match stream.read(&mut chunk)? {
            0 => Err("the answer of the admin role is incomplete".into()),
            count => {
                bytes.extend_from_slice(&chunk[..count]);
                Ok(())
            }
        }
    };
    let end = loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if bytes.len() > MAX_HEAD {
            return Err("the answer of the admin role has no end of headers".into());
        }
        more(&mut bytes)?;
    };
    let mut body = bytes.split_off(end + 4);
    let head = String::from_utf8(bytes)?;
    let mut lines = head.trim_end().split("\r\n");
    let status = lines.next().and_then(|line| line.split(' ').nth(1));
    let status = status
        .ok_or("the admin role did not answer with HTTP")?
        .parse()?;
    let (mut length, mut tag) = (None, None);
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<u64>()?);
        } else if name.eq_ignore_ascii_case("etag") {
            tag = Some(value.trim().to_owned());
        }
    }
    if status == 200 {
        let length = length.ok_or("the admin role did not announce a length")?;
        if length > MAX_BYTES {
            return Err("snapshot is too large".into());
        }
        while (body.len() as u64) < length {
            more(&mut body)?;
        }
        if body.len() as u64 != length {
            return Err("the answer of the admin role is longer than announced".into());
        }
    }
    Ok(Answer { status, tag, body })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slow::{self, Slow};

    #[test]
    fn only_a_plain_https_address_is_accepted() {
        let ok = |url: &str, host: &str, port| {
            assert_eq!(address(url).unwrap(), (host.to_owned(), port), "{url}");
        };
        ok("https://admin.example", "admin.example", 443);
        ok("https://admin.example:8443/", "admin.example", 8443);
        ok("https://10.0.0.1:9", "10.0.0.1", 9);
        ok("https://[fd00::1]", "fd00::1", 443);
        ok("https://[fd00::1]:8443", "fd00::1", 8443);
        for url in [
            "",
            "admin.example:443",
            "http://admin.example",
            "https://",
            "https://admin.example:0",
            "https://admin.example:99999",
            "https://admin.example/path",
            "https://admin.example/?a=b",
            "https://admin.example/#a",
            "https://name@admin.example",
        ] {
            assert!(address(url).is_err(), "{url}");
        }
    }

    #[test]
    fn a_token_is_long_and_fits_in_a_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        assert!(token(&path).is_err());
        for (text, ok) in [
            ("a".repeat(32) + "\n", true),
            ("a".repeat(31), false),
            ("a".repeat(257), false),
            ("a".repeat(32) + "\r\nX: 1", false),
            ("a ".repeat(32), false),
        ] {
            fs::write(&path, &text).unwrap();
            assert_eq!(token(&path).is_ok(), ok, "{text:?}");
        }
    }

    #[test]
    fn an_answer_is_complete_or_an_error() {
        let read = |text: &str| receive(&mut text.as_bytes());
        let answer =
            read("HTTP/1.1 200 OK\r\nETag: \"a\"\r\nContent-Length: 3\r\n\r\nabc").unwrap();
        assert_eq!((answer.status, answer.tag.as_deref()), (200, Some("\"a\"")));
        assert_eq!(answer.body, b"abc");
        assert_eq!(
            read("HTTP/1.1 304 Not Modified\r\n\r\n").unwrap().status,
            304
        );
        for text in [
            "",
            "HTTP/1.1 200 OK\r\n",
            "nonsense\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\nabc",
        ] {
            assert!(read(text).is_err(), "{text:?}");
        }
        assert!(receive(&mut std::io::repeat(b'a')).is_err());
    }

    const REQUEST: &[u8] = b"GET /snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n";

    /// A proxy in `dir` and the admin role that it asks, which is slow.
    fn managed(dir: &Path, slow: Slow) -> (Remote, slow::Peer) {
        let head = format!(
            "HTTP/1.1 200 OK\r\nETag: \"a\"\r\n{}Content-Length: 800\r\n\r\n",
            slow::padding()
        );
        let peer = slow::peer(Some(slow::acceptor(dir)), slow, &head, &[b'a'; 800]);
        let token = dir.join("token");
        fs::write(&token, "a".repeat(32)).unwrap();
        let url = format!("https://localhost:{}", peer.port);
        let remote = Remote::open(&url, &dir.join("ca.pem"), &token, &dir.join("store")).unwrap();
        (remote, peer)
    }

    #[test]
    fn a_snapshot_arrives_from_an_admin_role_that_is_not_slow() {
        let dir = tempfile::tempdir().unwrap();
        let (mut remote, _peer) = managed(dir.path(), Slow::Never);
        assert!(remote.refresh().unwrap());
        assert_eq!(remote.tag.as_deref(), Some("\"a\""));
        assert_eq!(fs::read(&remote.copy).unwrap(), [b'a'; 800]);
    }

    /// The fetch ends at its deadline wherever the admin role turns slow.
    fn held(slow: Slow) {
        let dir = tempfile::tempdir().unwrap();
        let (remote, peer) = managed(dir.path(), slow);
        let start = std::time::Instant::now();
        let deadline = Deadline::new(slow::TOTAL);
        let error = remote.exchange(REQUEST, &deadline).unwrap_err();
        peer.held(start.elapsed());
        assert_eq!(error.to_string(), SLOW);
    }

    #[test]
    fn a_silent_admin_role_ends_at_the_deadline() {
        held(Slow::Silent);
    }

    #[test]
    fn a_slow_handshake_ends_at_the_deadline() {
        held(Slow::Handshake);
    }

    #[test]
    fn a_slow_head_ends_at_the_deadline() {
        held(Slow::Head);
    }

    #[test]
    fn a_slow_body_ends_at_the_deadline() {
        held(Slow::Body);
    }

    #[test]
    fn a_silence_inside_the_handshake_is_reported_as_slow() {
        let dir = tempfile::tempdir().unwrap();
        let (remote, _peer) = managed(dir.path(), Slow::Silent);
        // The silence ends the wait, long before the deadline.
        let deadline = Deadline::new(slow::TOTAL * 20).silence(Duration::from_millis(300));
        let error = remote.exchange(REQUEST, &deadline).unwrap_err();
        assert_eq!(error.to_string(), SLOW);
    }

    #[test]
    fn a_certificate_of_another_authority_is_not_reported_as_slow() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let (mut remote, _peer) = managed(dir.path(), Slow::Never);
        slow::acceptor(other.path());
        remote.ca = other.path().join("ca.pem");
        let deadline = Deadline::new(TOTAL);
        let error = remote.exchange(REQUEST, &deadline).unwrap_err().to_string();
        assert!(
            error.starts_with("no trusted connection to the admin role: "),
            "{error}"
        );
    }
}
