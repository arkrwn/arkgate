//! A peer on loopback that is slow on purpose, for the tests of the
//! deadlines. `arkgate-admin` builds this file into its own tests as well,
//! so that both crates meet the same peer.

use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    ssl::{SslAcceptor, SslMethod, SslStream},
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// The deadline that the tests give a caller.
pub const TOTAL: Duration = Duration::from_millis(1500);
/// What a caller may take beyond its deadline on a busy machine.
pub const SLACK: Duration = Duration::from_secs(4);
/// A slow peer sends one byte and then waits this long.
const STEP: Duration = Duration::from_millis(50);
/// A slow peer goes on for this long, far beyond `TOTAL + SLACK`. A caller
/// without a deadline is held until then.
const PATIENCE: Duration = Duration::from_secs(10);

/// Where the peer starts to be slow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slow {
    Never,
    /// Accepts the connection and then sends nothing.
    Silent,
    /// One byte at a time from the first byte of the TLS handshake.
    Handshake,
    /// One byte at a time from the first byte of the answer.
    Head,
    /// One byte at a time after the head of the answer.
    Body,
    /// Never reads the request. With TLS, after the handshake.
    Deaf,
    /// Reads the request in pieces with pauses, slower than it is sent.
    Sip,
}

pub struct Peer {
    pub port: u16,
    /// Gets a message when the slow part begins.
    pub reached: mpsc::Receiver<()>,
}

impl Peer {
    /// Checks a caller that was held by a slow part: it gave up at its
    /// deadline, not before it and not when the peer lost its patience.
    pub fn held(&self, took: Duration) {
        self.held_within(took, SLACK);
    }

    /// The same with less room. A write to a peer that does not read can
    /// go on after some seconds on some systems, so a write that has no
    /// timeout of its own is only told apart inside a smaller one.
    pub fn held_within(&self, took: Duration, slack: Duration) {
        eprintln!("the caller was held for {took:?}");
        // The message was sent before the caller could give up.
        self.reached
            .recv_timeout(PATIENCE)
            .expect("the peer did not reach its slow part");
        assert!(took >= TOTAL, "ended early after {took:?}");
        assert!(took < TOTAL + slack, "held for {took:?}");
    }
}

/// A certificate for `localhost` and `127.0.0.1` that signs itself. It is
/// written to `ca.pem` in `dir`.
pub fn acceptor(dir: &Path) -> SslAcceptor {
    let key = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
    let key = PKey::from_ec_key(key).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let names = SubjectAlternativeName::new()
        .dns("localhost")
        .ip("127.0.0.1")
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(names).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();
    std::fs::write(dir.join("ca.pem"), cert.to_pem().unwrap()).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    acceptor.build()
}

/// The socket of the peer. While `on` is set, a write sends one byte and
/// then waits, below TLS, so that one TLS record arrives in many pieces.
struct Drip {
    socket: TcpStream,
    on: Arc<AtomicBool>,
    until: Instant,
}

impl Read for Drip {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.read(bytes)
    }
}

impl Write for Drip {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.on.load(Ordering::Relaxed) {
            return self.socket.write(bytes);
        }
        if Instant::now() >= self.until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let sent = self.socket.write(&bytes[..bytes.len().min(1)])?;
        thread::sleep(STEP);
        Ok(sent)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

trait Stream: Read + Write {
    /// Says that the answer is whole, where the protocol has a way to.
    fn close(&mut self) {}
}

impl Stream for Drip {}

impl Stream for SslStream<Drip> {
    fn close(&mut self) {
        let _ = self.shutdown();
    }
}

/// Serves one connection: reads a request and answers with `head` and
/// `body`. Without `tls` it speaks plain HTTP.
pub fn peer(tls: Option<SslAcceptor>, slow: Slow, head: &str, body: &[u8]) -> Peer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (reach, reached) = mpsc::channel();
    let (head, body) = (head.to_owned(), body.to_vec());
    thread::spawn(move || {
        let Ok((socket, _)) = listener.accept() else {
            return;
        };
        if slow == Slow::Silent {
            let _ = reach.send(());
            let _ = socket.set_read_timeout(Some(PATIENCE));
            let mut sink = [0; 512];
            while matches!((&socket).read(&mut sink), Ok(count) if count > 0) {}
            return;
        }
        let on = Arc::new(AtomicBool::new(slow == Slow::Handshake));
        if slow == Slow::Handshake {
            let _ = reach.send(());
        }
        let drip = Drip {
            socket,
            on: on.clone(),
            until: Instant::now() + PATIENCE,
        };
        let mut stream: Box<dyn Stream> = match tls {
            Some(tls) => match tls.accept(drip) {
                Ok(stream) => Box::new(stream),
                // The caller gave up, or the patience ran out.
                Err(_) => return,
            },
            None => Box::new(drip),
        };
        if slow == Slow::Deaf || slow == Slow::Sip {
            let _ = reach.send(());
            let until = Instant::now() + PATIENCE;
            let mut sink = vec![0; 64 << 10];
            while Instant::now() < until {
                if slow == Slow::Sip && !matches!(stream.read(&mut sink), Ok(count) if count > 0) {
                    return;
                }
                thread::sleep(STEP);
            }
            return;
        }
        // The whole request, so that the close does not reset the answer.
        let mut seen = Vec::new();
        let mut byte = [0; 1];
        while !seen.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => seen.push(byte[0]),
                _ => return,
            }
        }
        let text = String::from_utf8_lossy(&seen).to_ascii_lowercase();
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |value| value.trim().parse().unwrap());
        if stream.read_exact(&mut vec![0; length]).is_err() {
            return;
        }
        if slow == Slow::Head {
            on.store(true, Ordering::Relaxed);
            let _ = reach.send(());
        }
        if stream.write_all(head.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
        if slow == Slow::Body {
            on.store(true, Ordering::Relaxed);
            let _ = reach.send(());
        }
        if stream.write_all(&body).is_ok() && stream.flush().is_ok() {
            stream.close();
        }
    });
    Peer { port, reached }
}

/// A header that makes a slow head longer than the patience of the peer.
pub fn padding() -> String {
    format!("X-Pad: {}\r\n", "a".repeat(600))
}

/// More than the system keeps for a peer that does not read.
pub fn large() -> Vec<u8> {
    vec![b'a'; 16 << 20]
}
