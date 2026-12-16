//! File-mode snapshots. The local signing key protects the on-disk cache.
//! This is not the managed admin trust chain.
use arc_swap::ArcSwap;
use arkgate_config::{Format, Policy, formats};
use arkgate_engine::{CompiledPolicy, Engine};
use arkgate_policy::{compile, hash, selftest};
use openssl::{
    pkey::{PKey, Private},
    sign::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
pub type Check = Arc<dyn Fn(&CompiledPolicy) -> Result<crate::geo::Geo> + Send + Sync>;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct Snapshot {
    pub geo: crate::geo::Geo,
    pub engine: Engine,
    pub version: String,
    sequence: u64,
    /// Hash of the policy alone, and the same bound to the databases.
    policy_hash: String,
    hash: String,
}
impl Snapshot {
    fn new(policy: CompiledPolicy, sequence: u64, check: &Check) -> Result<Self> {
        Inputs::new(policy, check)?.build(sequence)
    }
}

/// A checked policy and its databases, before the costly engine is built.
struct Inputs {
    policy: CompiledPolicy,
    geo: crate::geo::Geo,
    policy_hash: String,
    hash: String,
}

impl Inputs {
    fn new(policy: CompiledPolicy, check: &Check) -> Result<Self> {
        let geo = check(&policy)?;
        let policy_hash = hash::policy_hash(&policy)?;
        let hash = geo.bind(policy_hash.clone());
        Ok(Self {
            policy,
            geo,
            policy_hash,
            hash,
        })
    }

    fn build(self, sequence: u64) -> Result<Snapshot> {
        Ok(Snapshot {
            geo: self.geo,
            version: format!("{sequence}-{}", self.hash),
            sequence,
            policy_hash: self.policy_hash,
            hash: self.hash,
            engine: Engine::new(self.policy)?,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Signed {
    sequence: u64,
    hash: String,
    policy: CompiledPolicy,
    signature: Vec<u8>,
}

pub trait SnapshotStore {
    fn load(&self, check: &Check) -> Option<Snapshot>;
    fn save(&self, value: &Snapshot) -> Result<()>;
}

struct Directory {
    path: PathBuf,
    key: PKey<Private>,
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

impl Directory {
    fn open(path: &Path) -> Result<Self> {
        fs::create_dir_all(path)?;
        let pem = path.join("cache.pem");
        if !pem.try_exists()? {
            let key = PKey::generate_ed25519()?;
            write_file(&pem, &key.private_key_to_pem_pkcs8()?)?;
        }
        Ok(Self {
            path: path.into(),
            key: PKey::private_key_from_pem(&fs::read(pem)?)?,
        })
    }

    fn read(&self, path: &Path, check: &Check) -> Result<Snapshot> {
        let data: Signed = serde_json::from_slice(&fs::read(path)?)?;
        let version = format!("{}-{}", data.sequence, data.hash);
        let mut verifier = Verifier::new_without_digest(&self.key)?;
        if !verifier.verify_oneshot(&data.signature, version.as_bytes())? {
            return Err("invalid snapshot".into());
        }
        let snapshot = Snapshot::new(data.policy, data.sequence, check)?;
        if snapshot.hash != data.hash {
            return Err("snapshot inputs changed".into());
        }
        Ok(snapshot)
    }
}

impl SnapshotStore for Directory {
    fn load(&self, check: &Check) -> Option<Snapshot> {
        ["a", "b"]
            .into_iter()
            .filter_map(|name| self.read(&self.path.join(name), check).ok())
            .max_by_key(|v| v.sequence)
    }

    fn save(&self, value: &Snapshot) -> Result<()> {
        let mut signer = Signer::new_without_digest(&self.key)?;
        let record = Signed {
            sequence: value.sequence,
            hash: value.hash.clone(),
            policy: value.engine.policy().clone(),
            signature: signer.sign_oneshot_to_vec(value.version.as_bytes())?,
        };
        let tmp = self.path.join("pending");
        if tmp.try_exists()? {
            fs::remove_file(&tmp)?;
        }
        write_file(&tmp, &serde_json::to_vec(&record)?)?;
        fs::rename(
            tmp,
            self.path.join(if value.sequence.is_multiple_of(2) {
                "a"
            } else {
                "b"
            }),
        )?;
        File::open(&self.path)?.sync_all()?;
        Ok(())
    }
}

/// The policy text and the state of every file it refers to.
#[derive(Default, PartialEq)]
struct Fingerprint {
    text: String,
    files: Vec<(PathBuf, u64, i64, i64, u64)>,
}

impl Fingerprint {
    fn new(text: String, source: &Policy, base: &Path) -> Result<Self> {
        let schemas = source.routes.iter().filter_map(|r| r.body.as_ref());
        let files = schemas
            .filter_map(|b| b.schema.as_ref())
            .chain(&source.crs)
            .map(|name| {
                let path = base.join(name);
                let m = fs::metadata(&path)?;
                Ok((path, m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
            })
            .collect::<Result<_>>()?;
        Ok(Self { text, files })
    }
}

/// Compiles the policy file. Returns nothing when the result is the active
/// snapshot. `verified` is the input that last passed every step. The reload
/// loop asks every second, so an unchanged input must cost next to nothing:
/// with the CRS imported, compiling it takes a good part of a core.
fn candidate(
    file: &Path,
    sequence: u64,
    active: Option<&Snapshot>,
    verified: &mut Fingerprint,
    check: &Check,
) -> Result<Option<Snapshot>> {
    let format = Format::from_extension(
        file.extension()
            .and_then(|v| v.to_str())
            .ok_or("missing extension")?,
    )?;
    let base = file.parent().ok_or("missing policy directory")?;
    let text = fs::read_to_string(file)?;
    let source = formats::parse(format, &text)?;
    let seen = Fingerprint::new(text, &source, base)?;
    if let Some(active) = active
        && *verified == seen
        && check(active.engine.policy())?.bind(active.policy_hash.clone()) == active.hash
    {
        return Ok(None);
    }
    let compiled = compile::compile(&source, base)?;
    selftest::run(&compiled, &source.tests, now())?;
    let inputs = Inputs::new(compiled, check)?;
    let next = if active.is_some_and(|s| s.hash == inputs.hash) {
        None
    } else {
        Some(inputs.build(sequence)?)
    };
    *verified = seen;
    Ok(next)
}

/// The cache of this replica and the input that was last verified.
struct Writer {
    store: Directory,
    verified: Fingerprint,
}

pub struct Live {
    active: ArcSwap<Snapshot>,
    writer: Mutex<Writer>,
    source: PathBuf,
    check: Check,
    pub recovered: bool,
}
impl Live {
    pub fn boot(source: &Path, state: &Path, check: Check) -> Result<Self> {
        let store = Directory::open(state)?;
        let old = store.load(&check);
        let sequence = old.as_ref().map_or(1, |s| s.sequence + 1);
        let mut verified = Fingerprint::default();
        let next = candidate(source, sequence, old.as_ref(), &mut verified, &check);
        let (active, recovered) = match next {
            Ok(Some(next)) => {
                store.save(&next)?;
                (next, false)
            }
            Ok(None) => (old.ok_or("missing active policy")?, false),
            Err(e) => (old.ok_or(e)?, true),
        };
        Ok(Self {
            active: ArcSwap::from_pointee(active),
            writer: Mutex::new(Writer { store, verified }),
            source: source.into(),
            check,
            recovered,
        })
    }

    pub fn get(&self) -> Arc<Snapshot> {
        self.active.load_full()
    }

    pub fn reload(&self) -> Result<bool> {
        let mut writer = self.writer.lock().map_err(|_| "snapshot writer failed")?;
        let Writer { store, verified } = &mut *writer;
        let old = self.get();
        let sequence = old.sequence + 1;
        let next = candidate(&self.source, sequence, Some(&old), verified, &self.check)?;
        let Some(next) = next else {
            return Ok(false);
        };
        store.save(&next)?;
        self.active.store(Arc::new(next));
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIRST: &str = "schema-version 1\n";
    const SECOND: &str = "schema-version 1\nroute \"app\" {\nmatch path=\"/a\"\nupstream \"app\"\non-engine-error \"fail-closed\"\n}\n";

    #[test]
    fn recover_only_signed_and_intact_snapshots() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("policy.kdl");
        let boot = || Live::boot(&file, d.path(), Arc::new(|_| Ok(Default::default())));
        assert!(boot().is_err());
        fs::write(&file, FIRST).unwrap();
        let initial = boot().unwrap().get().version.clone();
        fs::write(&file, SECOND).unwrap();
        assert_ne!(boot().unwrap().get().version, initial);
        fs::write(&file, "invalid").unwrap();
        fs::write(d.path().join("a"), "invalid").unwrap();
        let recovered = boot().unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.get().version, initial);
        let path = d.path().join("b");
        let mut data: Signed = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        data.signature[0] ^= 1;
        fs::write(path, serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(boot().is_err());
    }

    #[test]
    fn readers_keep_one_generation_across_reloads() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("policy.kdl");
        fs::write(&file, FIRST).unwrap();
        let live = Live::boot(&file, d.path(), Arc::new(|_| Ok(Default::default()))).unwrap();
        let first = live.get();
        fs::write(&file,"schema-version 1\ntest \"reject\" {\nrequest method=\"GET\" path=\"/\"\nexpect \"block\"\n}\n").unwrap();
        // The compiled form did not change, and the failing test still counts.
        assert!(live.reload().is_err());
        assert!(Arc::ptr_eq(&first, &live.get()));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..2000 {
                        let value = live.get();
                        assert_eq!(
                            value.hash,
                            hash::policy_hash(value.engine.policy()).unwrap()
                        );
                    }
                });
            }
            for text in [SECOND, FIRST, SECOND, FIRST, SECOND] {
                fs::write(&file, text).unwrap();
                assert!(live.reload().unwrap());
            }
        });
        assert!(first.engine.policy().routes.is_empty());
        assert_eq!(live.get().engine.policy().routes.len(), 1);
    }

    #[test]
    fn a_change_in_a_referenced_file_is_noticed() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("policy.kdl");
        let schema = d.path().join("body.json");
        fs::write(&schema, r#"{"type":"object"}"#).unwrap();
        fs::write(
            &file,
            "schema-version 1\nroute \"app\" {\nmatch path=\"/a\"\nupstream \"app\"\non-engine-error \"fail-closed\"\nbody content-type=\"application/json\" {\nmax-bytes 1024\nmax-inspect-time \"5ms\"\non-oversize \"block\" status=413\non-unparseable \"block\" status=400\nschema \"body.json\"\n}\n}\n",
        )
        .unwrap();
        let live = Live::boot(&file, d.path(), Arc::new(|_| Ok(Default::default()))).unwrap();
        let first = live.get();
        assert!(!live.reload().unwrap());
        fs::write(&schema, r#"{"type":"object","required":["a"]}"#).unwrap();
        assert!(live.reload().unwrap());
        assert_ne!(live.get().version, first.version);
        fs::remove_file(&schema).unwrap();
        assert!(live.reload().is_err());
    }
}
