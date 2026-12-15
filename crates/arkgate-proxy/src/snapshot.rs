//! File-mode snapshots. The local signing key protects the on-disk cache.
//! This is not the managed admin trust chain.
use arc_swap::ArcSwap;
use arkgate_config::{Format, formats};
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
    os::unix::fs::OpenOptionsExt,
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
    hash: String,
}
impl Snapshot {
    fn new(policy: CompiledPolicy, sequence: u64, check: &Check) -> Result<Self> {
        let geo = check(&policy)?;
        let hash = geo.bind(hash::policy_hash(&policy)?);
        Ok(Self {
            geo,
            version: format!("{sequence}-{hash}"),
            sequence,
            hash,
            engine: Engine::new(policy)?,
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

fn candidate(file: &Path, sequence: u64, check: &Check) -> Result<Snapshot> {
    let format = Format::from_extension(
        file.extension()
            .and_then(|v| v.to_str())
            .ok_or("missing extension")?,
    )?;
    let source = formats::parse(format, &fs::read_to_string(file)?)?;
    let compiled = compile::compile(&source, file.parent().ok_or("missing policy directory")?)?;
    selftest::run(&compiled, &source.tests, now())?;
    Snapshot::new(compiled, sequence, check)
}

pub struct Live {
    active: ArcSwap<Snapshot>,
    writer: Mutex<Directory>,
    source: PathBuf,
    check: Check,
    pub recovered: bool,
}
impl Live {
    pub fn boot(source: &Path, state: &Path, check: Check) -> Result<Self> {
        let store = Directory::open(state)?;
        let old = store.load(&check);
        let sequence = old.as_ref().map_or(1, |s| s.sequence + 1);
        let (active, recovered) = match candidate(source, sequence, &check) {
            Ok(next) => match old {
                Some(current) if current.hash == next.hash => (current, false),
                _ => {
                    store.save(&next)?;
                    (next, false)
                }
            },
            Err(e) => (old.ok_or(e)?, true),
        };
        Ok(Self {
            active: ArcSwap::from_pointee(active),
            writer: Mutex::new(store),
            source: source.into(),
            check,
            recovered,
        })
    }

    pub fn get(&self) -> Arc<Snapshot> {
        self.active.load_full()
    }

    pub fn reload(&self) -> Result<bool> {
        let store = self.writer.lock().map_err(|_| "snapshot writer failed")?;
        let old = self.get();
        let next = candidate(&self.source, old.sequence + 1, &self.check)?;
        if old.hash == next.hash {
            return Ok(false);
        }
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
}
