//! One bounded HTTPS GET of a list of addresses, for `arkgate fetch-list`.
//!
//! The command runs beside the proxy, from a timer of the host, so that no
//! part of the proxy opens a connection to a third party. The name is looked
//! up once and the address that passes the check gets the connection, no
//! redirect is followed, the certificate is checked against the roots of the
//! system and the authorities of `ca`, and one deadline covers the exchange.
//! An error text never holds the URL, a header or a part of the answer.

use crate::provider_http::{Refused, receive_text};
use arkgate_state::{address, deadline::Deadline};
use openssl::{
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::X509,
};
use std::{
    io::Write,
    net::{SocketAddr, ToSocketAddrs},
    path::Path,
    time::Duration,
};

/// The longest that a connect may take, of the time of the whole exchange.
const CONNECT: Duration = Duration::from_secs(10);
/// Headers of a request, and the longest name and value of one.
pub const MAX_HEADERS: usize = 8;
const MAX_HEADER_NAME: usize = 64;
const MAX_HEADER_VALUE: usize = 4096;

/// What to fetch and under which limits.
pub struct Ask<'a> {
    /// Starts with `https://` and holds no password.
    pub url: &'a str,
    /// More authorities, for a feed inside the organisation.
    pub ca: Option<&'a Path>,
    /// Sent with the request, for a feed that wants a key.
    pub headers: &'a [(String, String)],
    /// A private or loopback address may be the server of the feed.
    pub private: bool,
    /// The most bytes of the body.
    pub most: usize,
    /// The time for the whole exchange.
    pub total: Duration,
}

/// The lines of a header file: `Name: value`, one for each line. Blank lines
/// and lines that start with `#` are skipped.
pub fn headers(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or("a line of the header file has no colon")?;
        let (name, value) = (name.trim(), value.trim());
        let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        if name.is_empty() || name.len() > MAX_HEADER_NAME || !name.bytes().all(token) {
            return Err("a header name is 1 to 64 characters of letters, digits, - and _".into());
        }
        let fixed = [
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "accept-encoding",
            "te",
            "upgrade",
        ];
        if fixed.iter().any(|one| name.eq_ignore_ascii_case(one)) {
            return Err("the header file names a header that the command sets itself".into());
        }
        if value.is_empty()
            || value.len() > MAX_HEADER_VALUE
            || value.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(
                "a header value is 1 to 4096 characters without a control character".into(),
            );
        }
        if found.len() >= MAX_HEADERS {
            return Err("the header file holds more than 8 headers".into());
        }
        found.push((name.to_owned(), value.to_owned()));
    }
    Ok(found)
}

/// Fetches the body. The caller reads it as a list and decides what to do
/// with it: nothing is written here.
pub fn fetch(ask: &Ask<'_>) -> Result<Vec<u8>, String> {
    fetch_with(ask, &|host, port| {
        Ok((host, port).to_socket_addrs()?.collect())
    })
}

type Lookup<'a> = &'a dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>;

pub(crate) fn fetch_with(ask: &Ask<'_>, lookup: Lookup<'_>) -> Result<Vec<u8>, String> {
    let (host, port, path) = crate::hooks::address(ask.url).map_err(|_| {
        "the URL starts with https://, has no password in it and no space".to_owned()
    })?;
    let mut tls = SslConnector::builder(SslMethod::tls()).map_err(|_| "TLS is not usable")?;
    tls.set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|_| "TLS is not usable")?;
    if let Some(file) = ask.ca {
        let pem = std::fs::read(file).map_err(|_| "the file of --ca cannot be read")?;
        let certs = X509::stack_from_pem(&pem).map_err(|_| "the file of --ca is not PEM")?;
        if certs.is_empty() {
            return Err("the file of --ca holds no certificate".into());
        }
        for cert in certs {
            tls.cert_store_mut()
                .add_cert(cert)
                .map_err(|_| "a certificate of --ca was not accepted")?;
        }
    }
    let tls = tls.build();
    let deadline = Deadline::new(ask.total);
    let found = lookup(&host, port).map_err(|_| "the name of the server was not found")?;
    // With `private`, loopback passes too: a mirror of a feed often runs on
    // the host itself. Link-local and metadata addresses never pass.
    let loopback: Vec<ipnet::IpNet> = if ask.private {
        ["127.0.0.0/8", "::1/128"]
            .iter()
            .filter_map(|net| net.parse().ok())
            .collect()
    } else {
        Vec::new()
    };
    let allowed: Vec<SocketAddr> = found
        .iter()
        .filter(|a| address::receiver(**a, ask.private, &loopback, &[]))
        .take(3)
        .copied()
        .collect();
    if allowed.is_empty() {
        return Err(if found.is_empty() {
            "the name of the server has no address".into()
        } else {
            "the server has a private or reserved address, which needs --allow-private".into()
        });
    }
    let socket = deadline
        .connect_any(&allowed, CONNECT)
        .map_err(|_| "the server did not accept a connection")?;
    let mut stream = tls
        .connect(&host, socket)
        .map_err(|_| "the certificate of the server was not accepted")?;
    let authority = match (host.contains(':'), port) {
        (true, port) => format!("[{host}]:{port}"),
        (false, 443) => host.clone(),
        (false, port) => format!("{host}:{port}"),
    };
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: arkgate-fetch-list\r\nAccept: text/plain, */*;q=0.5\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    for (name, value) in ask.headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|_| "the connection to the server failed")?;
    receive_text(&mut stream, ask.most).map_err(|refused| {
        if deadline.late() {
            return "the server took too long".to_owned();
        }
        match refused {
            Refused::Status(Some(status @ 300..=399)) => {
                format!("the server answered with a redirect ({status}), which is not followed")
            }
            Refused::Status(Some(status)) => format!("the server answered with status {status}"),
            Refused::Status(None) | Refused::Broken => {
                "the server did not answer with a complete response".to_owned()
            }
            Refused::TooLarge => "the list is larger than the limit".to_owned(),
            Refused::Coded => "the server sent a compressed list, which is not unpacked".to_owned(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        sync::mpsc,
    };

    const KEY: &str = "SYNTHETIC_FEED_KEY";

    /// A feed on loopback with TLS that answers one connection with
    /// `answer` and sends the head of the request to the channel. With
    /// `notify` it ends TLS as a server does. Without it the connection is
    /// cut, as by somebody on the path.
    fn feed(dir: &Path, answer: &[u8], notify: bool) -> (u16, mpsc::Receiver<String>) {
        let acceptor = crate::slow::acceptor(dir);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (send, got) = mpsc::channel();
        let answer = answer.to_vec();
        std::thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else {
                return;
            };
            let Ok(stream) = acceptor.accept(socket) else {
                let _ = send.send(String::new());
                return;
            };
            let mut stream = BufReader::new(stream);
            let mut head = String::new();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                head += &line;
            }
            let _ = stream.get_mut().write_all(&answer);
            if notify {
                let _ = stream.get_mut().shutdown();
            }
            let _ = send.send(head);
        });
        (port, got)
    }

    /// Fetches `https://localhost:<port>/lists/bad.txt?kind=ip` from the
    /// feed above, with its authority and one header.
    fn fetch_from(
        dir: &Path,
        port: u16,
        change: impl FnOnce(&mut Ask<'_>),
    ) -> Result<Vec<u8>, String> {
        let url = format!("https://localhost:{port}/lists/bad.txt?kind=ip");
        let ca = dir.join("ca.pem");
        let headers = [("X-Feed-Key".to_owned(), KEY.to_owned())];
        let mut ask = Ask {
            url: &url,
            ca: Some(&ca),
            headers: &headers,
            private: true,
            most: 1024,
            total: Duration::from_secs(10),
        };
        change(&mut ask);
        let found = fetch_with(&ask, &|_, port| {
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        });
        // No message names the place, the key or a part of an answer.
        if let Err(message) = &found {
            for part in ["localhost", "bad.txt", KEY, "198.51.100", "X-Feed-Key"] {
                assert!(!message.contains(part), "{message}");
            }
        }
        found
    }

    fn answer(head: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {head}\r\n\r\n{body}").into_bytes()
    }

    const LIST: &str = "198.51.100.7\n203.0.113.0/24\n";

    #[test]
    fn a_list_is_fetched_with_one_request_that_asks_for_plain_text() {
        let dir = tempfile::tempdir().unwrap();
        let sized = answer(&format!("200 OK\r\nContent-Length: {}", LIST.len()), LIST);
        let (port, got) = feed(dir.path(), &sized, true);
        assert_eq!(
            fetch_from(dir.path(), port, |_| {}).unwrap(),
            LIST.as_bytes()
        );
        let head = got.recv().unwrap();
        let lines: Vec<&str> = head.lines().collect();
        assert_eq!(lines[0], "GET /lists/bad.txt?kind=ip HTTP/1.1");
        assert!(lines.contains(&format!("Host: localhost:{port}").as_str()));
        assert!(lines.contains(&"Accept-Encoding: identity"));
        assert!(lines.contains(&"Connection: close"));
        assert!(lines.contains(&format!("X-Feed-Key: {KEY}").as_str()));
        // In chunks, and as a body that ends with the connection.
        let chunked = answer(
            "200 OK\r\nTransfer-Encoding: chunked",
            &format!("{:x}\r\n{LIST}\r\n0\r\n\r\n", LIST.len()),
        );
        for (response, notify) in [(chunked, true), (answer("200 OK", LIST), true)] {
            let (port, _got) = feed(dir.path(), &response, notify);
            assert_eq!(
                fetch_from(dir.path(), port, |_| {}).unwrap(),
                LIST.as_bytes()
            );
        }
    }

    #[test]
    fn a_body_that_is_cut_is_not_a_list() {
        let dir = tempfile::tempdir().unwrap();
        let why = "the server did not answer with a complete response";
        // The connection ends without the end of TLS: half of a network
        // could be the last line. And a length that the body does not reach.
        let unsized_cut = answer("200 OK", "198.51.100.7\n203.0.113.0/2");
        let short = answer("200 OK\r\nContent-Length: 64", LIST);
        let open = answer("200 OK\r\nTransfer-Encoding: chunked", "5\r\n198.5");
        for (response, notify) in [
            (unsized_cut, false),
            (short.clone(), false),
            (short, true),
            (open, true),
        ] {
            let (port, _got) = feed(dir.path(), &response, notify);
            assert_eq!(fetch_from(dir.path(), port, |_| {}).unwrap_err(), why);
        }
    }

    #[test]
    fn an_answer_that_is_no_plain_list_of_the_size_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let sized = |head: &str, body: &str| {
            answer(&format!("{head}\r\nContent-Length: {}", body.len()), body)
        };
        for (response, why) in [
            (
                sized("302 Found\r\nLocation: https://198.51.100.9/", ""),
                "the server answered with a redirect (302), which is not followed",
            ),
            (
                sized("307 Temporary Redirect\r\nLocation: /other", ""),
                "the server answered with a redirect (307), which is not followed",
            ),
            (
                sized("404 Not Found", "198.51.100.7\n"),
                "the server answered with status 404",
            ),
            (
                sized("500 Oops", LIST),
                "the server answered with status 500",
            ),
            (
                sized("200 OK\r\nContent-Encoding: gzip", "xx"),
                "the server sent a compressed list, which is not unpacked",
            ),
            (
                sized("200 OK", &"198.51.100.7\n".repeat(100)),
                "the list is larger than the limit",
            ),
            (
                b"SSH-2.0-synthetic\r\n".to_vec(),
                "the server did not answer with a complete response",
            ),
        ] {
            let (port, _got) = feed(dir.path(), &response, true);
            assert_eq!(fetch_from(dir.path(), port, |_| {}).unwrap_err(), why);
        }
    }

    #[test]
    fn the_server_is_one_that_the_command_may_reach_and_can_prove_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let sized = answer(&format!("200 OK\r\nContent-Length: {}", LIST.len()), LIST);
        // Loopback needs the word of the operator.
        let (port, _got) = feed(dir.path(), &sized, true);
        let private = "the server has a private or reserved address, which needs --allow-private";
        assert_eq!(
            fetch_from(dir.path(), port, |ask| ask.private = false).unwrap_err(),
            private
        );
        // Without the authority of the feed its certificate proves nothing.
        let (port, got) = feed(dir.path(), &sized, true);
        let unknown = "the certificate of the server was not accepted";
        assert_eq!(
            fetch_from(dir.path(), port, |ask| ask.ca = None).unwrap_err(),
            unknown
        );
        assert_eq!(got.recv().unwrap(), "");
        // A certificate for another name is not the one of this server.
        let (port, got) = feed(dir.path(), &sized, true);
        let other = format!("https://feed.example:{port}/lists/bad.txt");
        let ca = dir.path().join("ca.pem");
        let ask = Ask {
            url: &other,
            ca: Some(&ca),
            headers: &[],
            private: true,
            most: 1024,
            total: Duration::from_secs(10),
        };
        let local = |_: &str, port: u16| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]);
        assert_eq!(fetch_with(&ask, &local).unwrap_err(), unknown);
        assert_eq!(got.recv().unwrap(), "");
        // An address of the link or of a metadata service never passes, and
        // neither does a name without an address or one that is not found.
        for (found, why) in [
            (vec!["169.254.169.254:443", "[fe80::1]:443"], private),
            (vec!["0.0.0.0:443"], private),
            (vec![], "the name of the server has no address"),
        ] {
            let found: Vec<SocketAddr> = found.iter().map(|a| a.parse().unwrap()).collect();
            let lookup = move |_: &str, _: u16| Ok(found.clone());
            assert_eq!(fetch_with(&ask, &lookup).unwrap_err(), why);
        }
        let none = |_: &str, _: u16| Err(std::io::ErrorKind::NotFound.into());
        assert_eq!(
            fetch_with(&ask, &none).unwrap_err(),
            "the name of the server was not found"
        );
    }

    #[test]
    fn the_url_is_https_without_a_password_and_the_ca_is_a_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let never = |_: &str, _: u16| -> std::io::Result<Vec<SocketAddr>> {
            panic!("no name is looked up for a URL that is refused")
        };
        let ask = |url: &'static str| Ask {
            url,
            ca: None,
            headers: &[],
            private: false,
            most: 1024,
            total: Duration::from_secs(1),
        };
        for url in [
            "http://feed.example/list.txt",
            "https://user:SYNTHETIC_PASSWORD@feed.example/list.txt",
            "https://feed.example/a list.txt",
            "https://feed.example:0/list.txt",
            "https://feed.example/list.txt\r\nX-Injected: 1",
            "feed.example/list.txt",
            "",
        ] {
            let message = fetch_with(&ask(url), &never).unwrap_err();
            assert_eq!(
                message,
                "the URL starts with https://, has no password in it and no space"
            );
        }
        let ca = dir.path().join("ca.pem");
        let with = |ca: &Path| {
            let mut ask = ask("https://feed.example/list.txt");
            ask.ca = Some(ca);
            fetch_with(&ask, &never).unwrap_err()
        };
        assert_eq!(with(&ca), "the file of --ca cannot be read");
        std::fs::write(&ca, "not a certificate\n").unwrap();
        assert_eq!(with(&ca), "the file of --ca holds no certificate");
    }

    #[test]
    fn a_feed_that_does_not_answer_ends_at_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let acceptor = crate::slow::acceptor(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let stream = acceptor.accept(socket);
            std::thread::sleep(Duration::from_secs(3));
            drop(stream);
        });
        let started = std::time::Instant::now();
        let found = fetch_from(dir.path(), port, |ask| ask.total = Duration::from_secs(1));
        assert_eq!(found.unwrap_err(), "the server took too long");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        held.join().unwrap();
    }

    #[test]
    fn a_header_file_holds_names_and_values_that_cannot_change_the_request() {
        let read =
            headers("# the key of the feed\n\nAuthorization: Bearer abc\n  X-Key :  v 1  \n");
        assert_eq!(
            read.unwrap(),
            [
                ("Authorization".to_owned(), "Bearer abc".to_owned()),
                ("X-Key".to_owned(), "v 1".to_owned()),
            ]
        );
        assert_eq!(headers("").unwrap(), []);
        for bad in [
            "Authorization Bearer",
            ": value",
            "X Key: value",
            "X-Key\u{e9}: value",
            "X-Key:",
            "X-Key: a\u{7f}b",
            "X-Key: a\u{0}b",
            "Host: other.example",
            "content-length: 0",
            "Transfer-Encoding: chunked",
            "CONNECTION: keep-alive",
            "Accept-Encoding: gzip",
            "TE: trailers",
            "Upgrade: h2c",
        ] {
            assert!(headers(bad).is_err(), "{bad:?}");
        }
        // A carriage return alone is no line break, so it would stay in the value.
        assert!(headers("X-Key: a\rX-Injected: 1").is_err());
        let long_name = format!("{}: v", "n".repeat(MAX_HEADER_NAME + 1));
        let long_value = format!("X-Key: {}", "v".repeat(MAX_HEADER_VALUE + 1));
        assert!(headers(&long_name).is_err() && headers(&long_value).is_err());
        let eight = "X-A: 1\n".repeat(MAX_HEADERS);
        assert_eq!(headers(&eight).unwrap().len(), MAX_HEADERS);
        assert!(headers(&format!("{eight}X-A: 1\n")).is_err());
        // No message repeats a line of the file.
        let message = headers("X-Key: SYNTHETIC_FEED_KEY\u{7f}").unwrap_err();
        assert!(!message.contains("SYNTHETIC"), "{message}");
    }
}
