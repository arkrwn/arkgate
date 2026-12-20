//! TLS to an upstream: whom the proxy trusts, and the one place that builds
//! a peer. See ADR 0053. Only the reload thread reads CA files after boot.
use crate::{
    config::{Target, Upstream},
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
    time::Duration,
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

/// The TLS settings of the upstreams, at the place each has in the file.
#[derive(Default)]
pub struct Trust(Vec<Option<Entry>>);

/// At most `MAX_CA_BYTES` of a regular file. A pipe or a device would hold
/// the thread that reloads.
fn read(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("the CA of an upstream is not a regular file".into());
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
        let entry = |u: &Upstream| -> Result<Option<Entry>> {
            let Some(tls) = &u.tls else { return Ok(None) };
            let mut entry = Entry {
                upstream: u.name.clone(),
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
        Ok(Self(upstreams.iter().map(entry).collect::<Result<_>>()?))
    }

    /// Reads the CA files again. A file that cannot be used leaves the last
    /// good set in place. Says for each upstream with a file whether its
    /// file is refused now, and whether that is news.
    pub fn refresh(&self, mut report: impl FnMut(&str, bool, bool)) {
        for entry in self.0.iter().flatten().filter(|e| e.ca.is_some()) {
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
                let entry = self.0.get(index).and_then(Option::as_ref).filter(known);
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
}

/// Whether a connection to a peer may carry a request: any plain one, and
/// one with TLS 1.2 or later for a peer that asks for TLS.
pub fn usable(peer: &HttpPeer, digest: Option<&pingora::protocols::Digest>) -> bool {
    use pingora::upstreams::peer::Peer;
    let version = digest
        .and_then(|d| d.ssl_digest.as_ref())
        .map(|d| &*d.version);
    !peer.tls() || matches!(version, Some("TLSv1.2" | "TLSv1.3"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamTls;
    use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::X509Name};
    use pingora::upstreams::peer::Peer;

    fn authority(name: &str) -> Vec<u8> {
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
        cert.build().to_pem().unwrap()
    }

    fn upstream(name: &str, server_name: &str, ca: Option<&Path>) -> Upstream {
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
            assert_eq!(usable(&tls, Some(&with(version))), ok, "{version}");
        }
        // A connection without TLS state is a plain one.
        assert!(!usable(&tls, Some(&Digest::default())));
        assert!(usable(&plain, Some(&Digest::default())));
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
            assert!(!usable(&peer, None));
            assert!(hashes.insert(peer.reuse_hash()));
        }
        let peer = trust.peer(target(None)).unwrap();
        assert!(!peer.tls() && peer.sni().is_empty() && usable(&peer, None));
        assert!(hashes.insert(peer.reuse_hash()));
        // No settings, no peer: never a plain one in their place.
        for index in [3, 4] {
            assert!(trust.peer(target(Some(index))).is_err());
        }
        assert!(Trust::default().peer(target(Some(0))).is_err());
    }
}
