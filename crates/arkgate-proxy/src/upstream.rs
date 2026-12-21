//! TLS to an upstream: whom the proxy trusts, and the one place that builds
//! a peer. See ADR 0053. Only the reload thread reads CA files after boot.
//! It also holds the pools of the file and chooses the endpoint of a
//! request for one, see ADR 0052.
use crate::{
    config::{Target, Upstream, UpstreamTls},
    snapshot::Result,
};
use arc_swap::ArcSwap;
use openssl::x509::X509;
use pingora::prelude::{Error, ErrorType, HttpPeer};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// A connection that nobody uses is closed after this time. Firewalls and load
/// balancers on the way drop idle connections without a word, often after a few
/// minutes, and the next request on such a connection would fail.
pub const IDLE: Duration = Duration::from_secs(60);
/// How long the proxy waits for a connection to an upstream.
const CONNECT: Duration = Duration::from_secs(3);
/// Most bytes of a CA file.
const MAX_CA_BYTES: usize = 65536;
/// Most certificates in a CA file.
const MAX_CA_CERTS: usize = 32;
const BEGIN: &str = "-----BEGIN ";

pub mod model;
pub mod outlier;
pub mod pools;
pub mod select;
pub mod split;
pub mod tuning;

/// The authorities of one upstream at one moment.
struct Roots {
    /// Without a CA file the system roots of the connector hold.
    certs: Option<Arc<Box<[X509]>>>,
    /// Keeps pooled connections apart: Pingora has address, scheme, SNI and
    /// verification settings in its key, but not the authorities.
    group: u64,
}

struct Entry {
    upstream: String,
    server_name: String,
    ca: Option<PathBuf>,
    roots: ArcSwap<Roots>,
    refused: AtomicBool,
}

/// A version of TLS that a connection to an upstream may have.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub enum Version {
    Tls12,
    Tls13,
}

/// The lowest version that carries a request to an upstream.
pub const FLOOR: Version = Version::Tls12;

impl Version {
    /// By the name that OpenSSL gives a connection. Older ones have none here.
    fn named(name: &str) -> Option<Self> {
        match name {
            "TLSv1.2" => Some(Self::Tls12),
            "TLSv1.3" => Some(Self::Tls13),
            _ => None,
        }
    }
}

/// The TLS settings of the upstreams, at the place each has in the file.
pub struct Trust {
    entries: Vec<Option<Entry>>,
    /// `FLOOR` in a proxy. Nothing in a file or a request reaches it.
    floor: Version,
    /// The pools of the file, with the requests in progress on each
    /// endpoint. Empty for a file without a pool.
    pools: pools::Pools,
    /// The clock of the outlier ejections, shared by the pools and their
    /// metrics.
    epoch: Instant,
}

/// At most `MAX_CA_BYTES` of a regular file. To open a pipe waits for its
/// other end, with no limit, and that would hold the start or the thread
/// that reloads. So the kind is asked by path before the file is opened,
/// and once more on the handle, which is what is then read. Both follow
/// a symbolic link. Between the two questions the file can be replaced by
/// a pipe: only by somebody who can write the directory, and who can so
/// replace the authorities as well.
fn read(path: &Path) -> Result<Vec<u8>> {
    let regular = "the CA of an upstream is not a regular file";
    if !std::fs::metadata(path)?.is_file() {
        return Err(regular.into());
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(regular.into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_CA_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CA_BYTES {
        return Err("the CA file of an upstream is larger than 65536 bytes".into());
    }
    Ok(bytes)
}

fn group(entry: (&str, &str), pem: Option<&[u8]>) -> u64 {
    let mut hash = Sha256::new();
    for part in [entry.0.as_bytes(), entry.1.as_bytes()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.update([u8::from(pem.is_some())]);
    hash.update(pem.unwrap_or_default());
    let mut first = [0; 8];
    first.copy_from_slice(&hash.finalize()[..8]);
    u64::from_be_bytes(first)
}

/// PEM certificates and nothing else: every block of the file is one.
fn certificates(pem: &[u8]) -> Result<Arc<Box<[X509]>>> {
    let text = std::str::from_utf8(pem).map_err(|_| "the CA of an upstream is not PEM")?;
    let certs = X509::stack_from_pem(pem).map_err(|_| "the CA of an upstream is not PEM")?;
    let blocks = text.matches(BEGIN).count();
    if certs.is_empty() || certs.len() != blocks {
        return Err("the CA of an upstream has something that is no PEM certificate".into());
    }
    if certs.len() > MAX_CA_CERTS {
        return Err("the CA of an upstream has more than 32 certificates".into());
    }
    Ok(Arc::new(certs.into_boxed_slice()))
}

impl Entry {
    fn name(&self) -> (&str, &str) {
        (&self.upstream, &self.server_name)
    }

    /// The set on disk, or nothing when it is the one in use.
    fn read(&self, current: Option<u64>) -> Result<Option<Roots>> {
        let pem = self.ca.as_deref().map(read).transpose()?;
        let group = group(self.name(), pem.as_deref());
        if current == Some(group) {
            return Ok(None);
        }
        let certs = pem.as_deref().map(certificates).transpose()?;
        Ok(Some(Roots { certs, group }))
    }
}

impl Trust {
    /// Reads every CA file. One that cannot be used stops the start.
    pub fn load(upstreams: &[Upstream]) -> Result<Self> {
        Self::above(upstreams, FLOOR)
    }

    /// As `load`, for a floor that is named. Only `load` and tests call it.
    pub(crate) fn above(upstreams: &[Upstream], floor: Version) -> Result<Self> {
        let named = upstreams.iter().map(|u| (u.name.as_str(), u.tls.as_ref()));
        Self::named(named, floor)
    }

    /// As `load`, for the upstreams and the pools of a process file.
    pub fn of(config: &crate::config::Config) -> Result<Self> {
        let mut trust = Self::named(config.trust(), FLOOR)?;
        trust.pools = pools::Pools::of(config)?;
        Ok(trust)
    }

    /// Where a request for `target` goes: an endpoint of its pool, chosen
    /// now and counted until the `Lease` is dropped, or the target itself
    /// when it is a single upstream. Every way to an upstream asks here
    /// first and builds its peer from the answer. A pool with no place
    /// left answers `Refusal::Overload`.
    pub fn resolve(&self, target: Target) -> std::result::Result<pools::Chosen, pools::Refusal> {
        self.pools.resolve_at(target, self.now_ms())
    }

    /// As `resolve`, with the clock passed in. Tests of the outlier state
    /// use this so that they can drive time.
    #[cfg(test)]
    pub(crate) fn resolve_at(
        &self,
        target: Target,
        now_ms: u64,
    ) -> std::result::Result<pools::Chosen, pools::Refusal> {
        self.pools.resolve_at(target, now_ms)
    }

    /// Milliseconds since the clock of this process started. Monotonic and
    /// shared by every pool and every ejection.
    pub fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// The pools that are served, for the metrics.
    pub fn pools(&self) -> &pools::Pools {
        &self.pools
    }

    /// One entry for each name, at its place in the list.
    fn named<'a>(
        mut all: impl Iterator<Item = (&'a str, Option<&'a UpstreamTls>)>,
        floor: Version,
    ) -> Result<Self> {
        let entry = |(name, tls): (&str, Option<&UpstreamTls>)| -> Result<Option<Entry>> {
            let Some(tls) = tls else { return Ok(None) };
            let mut entry = Entry {
                upstream: name.to_owned(),
                server_name: tls.server_name.clone(),
                ca: tls.ca.clone(),
                roots: ArcSwap::from_pointee(Roots {
                    certs: None,
                    group: 0,
                }),
                refused: AtomicBool::new(false),
            };
            let roots = entry.read(None)?.ok_or("no authorities")?;
            entry.roots = ArcSwap::from_pointee(roots);
            Ok(Some(entry))
        };
        let entries = all.by_ref().map(entry).collect::<Result<_>>()?;
        let pools = pools::Pools::default();
        Ok(Self {
            entries,
            floor,
            pools,
            epoch: Instant::now(),
        })
    }

    /// Reads the CA files again. A file that cannot be used leaves the last
    /// good set in place. Says for each upstream with a file whether its
    /// file is refused now, and whether that is news.
    pub fn refresh(&self, mut report: impl FnMut(&str, bool, bool)) {
        for entry in self.entries.iter().flatten().filter(|e| e.ca.is_some()) {
            let refused = match entry.read(Some(entry.roots.load().group)) {
                Ok(Some(roots)) => {
                    entry.roots.store(Arc::new(roots));
                    false
                }
                Ok(None) => false,
                Err(_) => true,
            };
            let before = entry.refused.swap(refused, Ordering::Relaxed);
            report(&entry.upstream, refused, before != refused);
        }
    }

    /// The peer of an upstream. A target that asks for TLS gets a peer that
    /// verifies the chain and the configured name, or none at all.
    pub fn peer(&self, target: Target) -> pingora::Result<HttpPeer> {
        let mut peer = match target.tls {
            None => HttpPeer::new(target.address, false, String::new()),
            Some(index) => {
                // Pingora does not verify a peer with an empty name.
                let known = |e: &&Entry| !e.server_name.is_empty();
                let entry = self
                    .entries
                    .get(index)
                    .and_then(Option::as_ref)
                    .filter(known);
                let Some(entry) = entry else {
                    return Error::e_explain(ErrorType::InternalError, "upstream TLS settings");
                };
                let roots = entry.roots.load();
                let mut peer = HttpPeer::new(target.address, true, entry.server_name.clone());
                peer.options.verify_cert = true;
                peer.options.verify_hostname = true;
                peer.options.alternative_cn = None;
                peer.options.set_http_version(1, 1);
                peer.options.ca = roots.certs.clone();
                peer.group_key = roots.group;
                // The handshake shares the time to connect.
                peer.options.total_connection_timeout = Some(CONNECT);
                peer
            }
        };
        peer.options.connection_timeout = Some(CONNECT);
        peer.options.read_timeout = Some(Duration::from_secs(30));
        peer.options.idle_timeout = Some(IDLE);
        Ok(peer)
    }

    /// Refuses a connection that may not carry a request to this peer: one
    /// to a TLS upstream without TLS 1.2 or later. Pingora has no lowest
    /// version for one peer, so every place that takes a connection asks
    /// here before it writes a byte.
    pub fn admit(
        &self,
        peer: &HttpPeer,
        digest: Option<&pingora::protocols::Digest>,
    ) -> pingora::Result<()> {
        if usable(peer, digest, self.floor) {
            return Ok(());
        }
        Error::e_explain(ErrorType::TLSHandshakeFailure, "less than TLS 1.2")
    }
}

/// Whether a connection to a peer may carry a request: any plain one, and
/// one with TLS of `floor` or later for a peer that asks for TLS.
fn usable(peer: &HttpPeer, digest: Option<&pingora::protocols::Digest>, floor: Version) -> bool {
    use pingora::upstreams::peer::Peer;
    let version = digest
        .and_then(|d| d.ssl_digest.as_ref())
        .and_then(|d| Version::named(&d.version));
    !peer.tls() || version.is_some_and(|version| version >= floor)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::UpstreamTls;
    use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::X509Name};
    use pingora::upstreams::peer::Peer;

    fn authority(name: &str) -> Vec<u8> {
        identity(name).0
    }

    /// A certificate that signed itself, as PEM, and its key.
    pub(crate) fn identity(name: &str) -> (Vec<u8>, PKey<openssl::pkey::Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (cert.build().to_pem().unwrap(), key)
    }

    /// An upstream on loopback that speaks only `version` of TLS as
    /// `name`, answers every request and counts them. Gives its address,
    /// the file with its certificate and the count.
    pub(crate) fn server(
        dir: &Path,
        name: &str,
        version: openssl::ssl::SslVersion,
    ) -> (
        std::net::SocketAddr,
        PathBuf,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use openssl::ssl::{SslAcceptor, SslMethod};
        use std::io::{BufRead, BufReader, Write};
        let (pem, key) = identity(name);
        let file = dir.join(format!("{name}.pem"));
        std::fs::write(&file, &pem).unwrap();
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        tls.set_certificate(&X509::from_pem(&pem).unwrap()).unwrap();
        tls.set_private_key(&key).unwrap();
        tls.set_min_proto_version(Some(version)).unwrap();
        tls.set_max_proto_version(Some(version)).unwrap();
        let tls = tls.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let requests = count.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let Ok(stream) = tls.accept(socket) else {
                    continue;
                };
                let mut reader = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    if !reader.read_line(&mut head).is_ok_and(|n| n > 0) {
                        break;
                    }
                }
                if head.ends_with("\r\n\r\n") {
                    requests.fetch_add(1, Ordering::SeqCst);
                    let answer =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = reader.get_mut().write_all(answer);
                }
            }
        });
        (address, file, count)
    }

    pub(crate) fn upstream(name: &str, server_name: &str, ca: Option<&Path>) -> Upstream {
        Upstream {
            name: name.into(),
            address: "192.0.2.1:443".parse().unwrap(),
            honeypot: false,
            tls: Some(UpstreamTls {
                server_name: server_name.into(),
                ca: ca.map(Path::to_owned),
            }),
        }
    }

    fn target(tls: Option<usize>) -> Target {
        Target {
            address: "192.0.2.1:443".parse().unwrap(),
            tls,
        }
    }

    #[test]
    fn a_ca_file_is_bounded_pem_with_certificates_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        let load = |bytes: &[u8]| {
            std::fs::write(&path, bytes).unwrap();
            Trust::load(&[upstream("app", "app.internal", Some(&path))])
        };
        let pem = authority("test");
        assert!(load(&pem).is_ok());
        assert!(load(&pem.repeat(MAX_CA_CERTS)).is_ok());
        assert!(load(&pem.repeat(MAX_CA_CERTS + 1)).is_err());
        let mut padded = pem.clone();
        padded.resize(MAX_CA_BYTES, b'\n');
        assert!(load(&padded).is_ok());
        padded.push(b'\n');
        assert!(load(&padded).is_err());
        let der = X509::from_pem(&pem).unwrap().to_der().unwrap();
        let key = Rsa::generate(2048).unwrap().private_key_to_pem().unwrap();
        let cut = &pem[..pem.len() / 2];
        for bad in [&b""[..], b"not a certificate", &der, &key, cut] {
            assert!(load(bad).is_err());
        }
        // A key next to a certificate is not what this file is for.
        assert!(load(&[pem.clone(), key.clone()].concat()).is_err());
        assert!(Trust::load(&[upstream("app", "a", Some(dir.path()))]).is_err());
        let missing = dir.path().join("none.pem");
        assert!(Trust::load(&[upstream("app", "a", Some(&missing))]).is_err());
        // Without a file there is nothing to read: the system roots hold.
        assert!(Trust::load(&[upstream("app", "a", None)]).is_ok());
    }

    /// The result of `work`, which must not take longer than a few seconds.
    fn soon<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(work()));
        let limit = Duration::from_secs(5);
        wait.recv_timeout(limit).expect("reading a CA file hangs")
    }

    #[test]
    fn a_pipe_in_place_of_a_ca_file_is_refused_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        // Nobody writes to it: to open it would wait for ever.
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&pipe, &link).unwrap();
        for path in [pipe.clone(), link] {
            let at_start = soon(move || Trust::load(&[upstream("app", "a", Some(&path))]).is_ok());
            assert!(!at_start);
        }
        // A link to a regular file is followed as before.
        let real = dir.path().join("real.pem");
        std::fs::write(&real, authority("one")).unwrap();
        let path = dir.path().join("ca.pem");
        std::os::unix::fs::symlink(&real, &path).unwrap();
        let trust = Arc::new(Trust::load(&[upstream("app", "a", Some(&path))]).unwrap());
        // The file becomes a pipe while the proxy runs.
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&pipe, &path).unwrap();
        let again = trust.clone();
        let seen = soon(move || {
            let mut seen = Vec::new();
            again.refresh(|_, refused, news| seen.push((refused, news)));
            seen
        });
        assert_eq!(seen, [(true, true)]);
        assert!(trust.peer(target(Some(0))).unwrap().get_ca().is_some());
    }

    #[test]
    fn the_pool_key_tells_upstreams_names_and_authorities_apart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, authority("one")).unwrap();
        let pairs = [
            ("a", "a.internal"),
            ("a", "b.internal"),
            ("b", "a.internal"),
            ("ab", "c"),
            ("a", "bc"),
        ];
        let all: Vec<_> = pairs
            .iter()
            .map(|(name, server)| upstream(name, server, Some(&path)))
            .collect();
        let trust = Trust::load(&all).unwrap();
        let keys: std::collections::HashSet<u64> = (0..pairs.len())
            .map(|index| trust.peer(target(Some(index))).unwrap().group_key)
            .collect();
        assert_eq!(keys.len(), pairs.len());
    }

    #[test]
    fn a_broken_file_keeps_the_last_good_authorities() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, authority("one")).unwrap();
        let trust = Trust::load(&[upstream("app", "app.internal", Some(&path))]).unwrap();
        let state = |trust: &Trust| {
            let mut seen = Vec::new();
            trust.refresh(|name, refused, news| seen.push((name.to_owned(), refused, news)));
            let peer = trust.peer(target(Some(0))).unwrap();
            let subject = format!("{:?}", peer.options.ca.as_ref().unwrap()[0].subject_name());
            (seen, peer.reuse_hash(), subject)
        };
        let (seen, first, subject) = state(&trust);
        assert_eq!(seen, [("app".to_owned(), false, false)]);
        assert!(subject.contains("one"));
        for broken in [Some(&b"-----BEGIN CERTIFICATE-----\nAAAA"[..]), None] {
            match broken {
                Some(bytes) => std::fs::write(&path, bytes).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
            let (seen, hash, subject) = state(&trust);
            assert_eq!(seen, [("app".to_owned(), true, broken.is_some())]);
            assert_eq!(hash, first);
            assert!(subject.contains("one"));
        }
        // A new set is used, and no connection of the old one is taken again.
        std::fs::write(&path, authority("two")).unwrap();
        let (seen, hash, subject) = state(&trust);
        assert_eq!(seen, [("app".to_owned(), false, true)]);
        assert_ne!(hash, first);
        assert!(subject.contains("two"));
    }

    #[test]
    fn a_tls_upstream_takes_no_connection_below_tls_1_2() {
        use pingora::protocols::{Digest, tls::SslDigest};
        let trust = Trust::load(&[upstream("app", "app.internal", None)]).unwrap();
        let (tls, plain) = (trust.peer(target(Some(0))), trust.peer(target(None)));
        let (tls, plain) = (tls.unwrap(), plain.unwrap());
        let with = |version: &'static str| Digest {
            ssl_digest: Some(Arc::new(SslDigest::new("", version, None, None, vec![]))),
            ..Default::default()
        };
        for (version, ok) in [
            ("TLSv1.3", true),
            ("TLSv1.2", true),
            ("TLSv1.1", false),
            ("TLSv1", false),
            ("SSLv3", false),
            ("", false),
        ] {
            assert_eq!(usable(&tls, Some(&with(version)), FLOOR), ok, "{version}");
            let last = version == "TLSv1.3";
            assert_eq!(usable(&tls, Some(&with(version)), Version::Tls13), last);
            assert_eq!(trust.admit(&tls, Some(&with(version))).is_ok(), ok);
        }
        // A connection without TLS state is a plain one.
        assert!(!usable(&tls, Some(&Digest::default()), FLOOR));
        assert!(usable(&plain, Some(&Digest::default()), Version::Tls13));
    }

    #[test]
    fn a_peer_verifies_the_configured_name_and_shares_no_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, authority("one")).unwrap();
        let mut plain = upstream("plain", "unused", None);
        plain.tls = None;
        let trust = Trust::load(&[
            upstream("a", "a.internal", Some(&path)),
            upstream("b", "b.internal", Some(&path)),
            upstream("c", "a.internal", None),
            plain,
        ])
        .unwrap();
        let mut hashes = std::collections::HashSet::new();
        for (index, name) in [(0, "a.internal"), (1, "b.internal"), (2, "a.internal")] {
            let peer = trust.peer(target(Some(index))).unwrap();
            assert!(peer.tls() && peer.verify_cert() && peer.verify_hostname());
            assert_eq!(peer.sni(), name);
            assert_eq!(peer.alternative_cn(), None);
            assert_eq!(peer.get_ca().is_some(), index != 2);
            assert_eq!(peer.get_alpn().unwrap().get_max_http_version(), 1);
            // Not usable until a connection says that it has TLS 1.2.
            assert!(!usable(&peer, None, FLOOR));
            assert!(hashes.insert(peer.reuse_hash()));
        }
        let peer = trust.peer(target(None)).unwrap();
        assert!(!peer.tls() && peer.sni().is_empty() && usable(&peer, None, FLOOR));
        assert!(hashes.insert(peer.reuse_hash()));
        // No settings, no peer: never a plain one in their place.
        for index in [3, 4] {
            assert!(trust.peer(target(Some(index))).is_err());
        }
        assert!(Trust::load(&[]).unwrap().peer(target(Some(0))).is_err());
    }
}
