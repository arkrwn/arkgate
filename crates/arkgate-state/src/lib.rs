//! Managed policy distribution.
//!
//! The admin role publishes one signed snapshot into a directory that the
//! proxies can read. Publishing replaces a single file, so a proxy sees the
//! previous snapshot or the next one and nothing in between. The signature
//! covers the sequence number and the policy hash. A proxy only holds the
//! public key, so write access to the directory is not enough to change a
//! policy. See `docs/adr/0021-managed-policy-distribution.md`.

pub mod file;
pub mod remote;

use arkgate_engine::CompiledPolicy;
use arkgate_policy::hash::policy_hash;
use openssl::{
    pkey::{Id, PKey, Private, Public},
    sign::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Name of the published snapshot inside the store directory.
pub const ACTIVE: &str = "active.json";

/// Largest snapshot that is read. The full CRS compiles to about 1 MiB.
const MAX_BYTES: u64 = 64 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    sequence: u64,
    hash: String,
    policy: CompiledPolicy,
    signature: Vec<u8>,
}

/// A snapshot whose signature and hash were verified.
#[derive(Debug)]
pub struct Release {
    /// Grows with every publication, also when an older policy returns.
    pub sequence: u64,
    pub hash: String,
    pub policy: CompiledPolicy,
}

fn message(sequence: u64, hash: &str) -> Vec<u8> {
    format!("arkgate managed policy v1\n{sequence}\n{hash}\n").into_bytes()
}

/// Reads a published snapshot. Others may be able to write to the store, so
/// the size is limited and anything but a regular file is refused.
pub fn load(path: &Path) -> Result<Vec<u8>> {
    // Asked before opening, because opening a pipe waits for a writer.
    if !fs::metadata(path)?.is_file() {
        return Err("the snapshot is not a regular file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("snapshot is too large".into());
    }
    Ok(bytes)
}

/// The reading side, used by proxies.
pub struct Reader {
    path: PathBuf,
    key: PKey<Public>,
}

impl Reader {
    pub fn open(store: &Path, public_key: &Path) -> Result<Self> {
        let key = PKey::public_key_from_pem(&fs::read(public_key)?)?;
        if key.id() != Id::ED25519 {
            return Err("the snapshot key must be an Ed25519 public key".into());
        }
        Ok(Self {
            path: store.join(ACTIVE),
            key,
        })
    }

    /// The file whose replacement announces a new snapshot.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read(&self) -> Result<Release> {
        self.verify(&load(&self.path)?)
    }

    /// Checks the signature and the hash of a snapshot that was read.
    pub fn verify(&self, bytes: &[u8]) -> Result<Release> {
        let signed: Signed = serde_json::from_slice(bytes)?;
        let mut verifier = Verifier::new_without_digest(&self.key)?;
        let message = message(signed.sequence, &signed.hash);
        if !verifier
            .verify_oneshot(&signed.signature, &message)
            .unwrap_or(false)
        {
            return Err("snapshot signature is not valid".into());
        }
        if policy_hash(&signed.policy)? != signed.hash {
            return Err("snapshot content does not match its signed hash".into());
        }
        Ok(Release {
            sequence: signed.sequence,
            hash: signed.hash,
            policy: signed.policy,
        })
    }
}

/// The writing side, used by the admin role.
pub struct Publisher {
    key: PKey<Private>,
    reader: Reader,
}

impl Publisher {
    /// Opens the store. The first call creates the signing key, readable by
    /// its owner only, and the public key that proxies verify with.
    pub fn open(store: &Path, private_key: &Path, public_key: &Path) -> Result<Self> {
        fs::create_dir_all(store)?;
        if !private_key.try_exists()? {
            let key = PKey::generate_ed25519()?;
            file::create(private_key, &key.private_key_to_pem_pkcs8()?, 0o600)?;
        }
        if fs::metadata(private_key)?.permissions().mode() & 0o077 != 0 {
            return Err("the signing key must be readable by its owner only".into());
        }
        let key = PKey::private_key_from_pem(&fs::read(private_key)?)?;
        file::replace(public_key, &key.public_key_to_pem()?, 0o644)?;
        Ok(Self {
            key,
            reader: Reader::open(store, public_key)?,
        })
    }

    /// The published snapshot, or nothing when there is none yet. A snapshot
    /// that cannot be verified is an error and never counts as absent.
    pub fn active(&self) -> Result<Option<Release>> {
        match fs::metadata(self.reader.path()) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
            Ok(_) => self.reader.read().map(Some),
        }
    }

    /// Signs a policy and makes it the active one. Returns its hash.
    pub fn publish(&self, sequence: u64, policy: &CompiledPolicy) -> Result<String> {
        if self.active()?.is_some_and(|a| a.sequence >= sequence) {
            return Err("the sequence number must grow".into());
        }
        let hash = policy_hash(policy)?;
        let mut signer = Signer::new_without_digest(&self.key)?;
        let signed = Signed {
            sequence,
            signature: signer.sign_oneshot_to_vec(&message(sequence, &hash))?,
            hash: hash.clone(),
            policy: policy.clone(),
        };
        let bytes = serde_json::to_vec(&signed)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("snapshot is too large".into());
        }
        file::replace(self.reader.path(), &bytes, 0o640)?;
        Ok(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_regular_file_of_limited_size_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large");
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_BYTES).unwrap();
        assert!(load(&path).is_ok());
        file.set_len(MAX_BYTES + 1).unwrap();
        assert!(load(&path).is_err());
        assert!(load(dir.path()).is_err());
        assert!(load(Path::new("/dev/zero")).is_err());
    }

    struct Store {
        dir: tempfile::TempDir,
        publisher: Publisher,
    }

    fn store() -> Store {
        let dir = tempfile::tempdir().unwrap();
        let publisher = Publisher::open(
            &dir.path().join("store"),
            &dir.path().join("signing.pem"),
            &dir.path().join("signing.pub"),
        )
        .unwrap();
        Store { dir, publisher }
    }

    impl Store {
        fn reader(&self) -> Reader {
            Reader::open(
                &self.dir.path().join("store"),
                &self.dir.path().join("signing.pub"),
            )
            .unwrap()
        }
        fn tamper(&self, change: impl FnOnce(&mut serde_json::Value)) {
            let path = self.dir.path().join("store").join(ACTIVE);
            let mut value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            change(&mut value);
            fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
        }
    }

    fn policy(path: &str) -> CompiledPolicy {
        let text = format!(
            "schema-version 1\nroute \"app\" {{\nmatch path=\"{path}\"\nupstream \"app\"\non-engine-error \"fail-closed\"\n}}\n"
        );
        let source = parse(&text).expect("the test policy is valid");
        arkgate_policy::compile::compile(&source, Path::new(".")).unwrap()
    }

    fn parse(text: &str) -> Option<arkgate_config::Policy> {
        arkgate_config::formats::parse(arkgate_config::Format::Kdl, text).ok()
    }

    #[test]
    fn a_published_policy_is_read_back_and_the_sequence_only_grows() {
        let s = store();
        assert!(s.publisher.active().unwrap().is_none());
        assert!(s.reader().read().is_err());
        let hash = s.publisher.publish(1, &policy("/a")).unwrap();
        let release = s.reader().read().unwrap();
        assert_eq!((release.sequence, &release.hash), (1, &hash));
        assert_eq!(policy_hash(&release.policy).unwrap(), hash);
        assert!(s.publisher.publish(1, &policy("/b")).is_err());
        s.publisher.publish(2, &policy("/b")).unwrap();
        assert_ne!(s.reader().read().unwrap().hash, hash);
        // Opening again keeps the key, so the active snapshot still verifies.
        let again = Publisher::open(
            &s.dir.path().join("store"),
            &s.dir.path().join("signing.pem"),
            &s.dir.path().join("signing.pub"),
        )
        .unwrap();
        assert_eq!(again.active().unwrap().unwrap().sequence, 2);
    }

    #[test]
    fn changed_snapshots_and_foreign_signatures_are_rejected() {
        let s = store();
        let other = store();
        s.publisher.publish(1, &policy("/a")).unwrap();
        other.publisher.publish(7, &policy("/b")).unwrap();
        let path = |s: &Store| s.dir.path().join("store").join(ACTIVE);
        let original = fs::read(path(&s)).unwrap();
        let mut foreign = serde_json::Value::Null;
        other.tamper(|v| foreign = v["policy"].clone());
        for change in [
            &(|v: &mut serde_json::Value| v["sequence"] = 9.into())
                as &dyn Fn(&mut serde_json::Value),
            &|v: &mut serde_json::Value| v["policy"] = foreign.clone(),
            &|v: &mut serde_json::Value| v["hash"] = "0".repeat(64).into(),
            &|v: &mut serde_json::Value| {
                v["signature"][0] = (v["signature"][0].as_u64().unwrap() ^ 1).into()
            },
            &|v: &mut serde_json::Value| v["signature"] = serde_json::json!([]),
            &|v: &mut serde_json::Value| v["extra"] = 1.into(),
        ] {
            s.tamper(|v| change(v));
            assert!(s.reader().read().is_err());
            assert!(s.publisher.active().is_err());
            assert!(s.publisher.publish(99, &policy("/c")).is_err());
            fs::write(path(&s), &original).unwrap();
        }
        fs::copy(path(&other), path(&s)).unwrap();
        assert!(s.reader().read().is_err());
    }

    #[test]
    fn the_signing_key_must_be_private() {
        let s = store();
        let key = s.dir.path().join("signing.pem");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&key), 0o600);
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            Publisher::open(
                &s.dir.path().join("store"),
                &key,
                &s.dir.path().join("signing.pub")
            )
            .is_err()
        );
    }
}
