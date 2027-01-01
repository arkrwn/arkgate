//! The active policy of a proxy and its on-disk cache.
//!
//! The policy comes from a file that this process compiles, or from the
//! signed snapshots of an admin role. The local signing key only protects
//! the cache. It is not part of the trust chain of managed snapshots.
use arc_swap::ArcSwap;
use arkgate_config::{Format, Policy, formats};
use arkgate_engine::{CompiledPolicy, Engine};
use arkgate_policy::{compile, selftest};
use arkgate_state::{Reader, Settings, Upstream};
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
/// Checks a policy and the upstreams that came with it against this host.
pub type Check = Arc<dyn Fn(&CompiledPolicy, &[Upstream]) -> Result<crate::geo::Geo> + Send + Sync>;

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
    /// The upstreams that came with the policy. They go before those of
    /// the process file.
    pub upstreams: Vec<Upstream>,
    /// Which route of this policy is which step of a sequence flow, see
    /// It is of this snapshot and of no other, because a route
    /// is known here by its place in the policy.
    pub flows: arkgate_flow::Program,
    /// The first 8 bytes of the SHA-256 of the hash of the policy: what
    /// two replicas compare before one counts what the other tells of a
    /// request. A record means the same only under one policy.
    pub mark: [u8; 8],
    sequence: u64,
    /// Hash of the policy and its upstreams, and the same bound to the
    /// databases.
    policy_hash: String,
    hash: String,
}
impl Snapshot {
    pub(crate) fn new(
        policy: CompiledPolicy,
        upstreams: Vec<Upstream>,
        sequence: u64,
        check: &Check,
    ) -> Result<Self> {
        Inputs::new(policy, upstreams, check)?.build(sequence)
    }
}

/// A checked policy and its databases, before the costly engine is built.
struct Inputs {
    policy: CompiledPolicy,
    upstreams: Vec<Upstream>,
    geo: crate::geo::Geo,
    policy_hash: String,
    hash: String,
}

impl Inputs {
    fn new(policy: CompiledPolicy, upstreams: Vec<Upstream>, check: &Check) -> Result<Self> {
        let geo = check(&policy, &upstreams)?;
        // Without upstreams this is the hash of the policy alone, as before.
        let settings = (!upstreams.is_empty()).then(|| Settings {
            upstreams: upstreams.clone(),
        });
        let policy_hash = arkgate_state::content_hash(&policy, settings.as_ref())?;
        let hash = geo.bind(policy_hash.clone());
        Ok(Self {
            policy,
            upstreams,
            geo,
            policy_hash,
            hash,
        })
    }

    fn build(self, sequence: u64) -> Result<Snapshot> {
        let digest = openssl::sha::sha256(self.policy_hash.as_bytes());
        let mut mark = [0; 8];
        mark.copy_from_slice(&digest[..8]);
        Ok(Snapshot {
            mark,
            geo: self.geo,
            flows: arkgate_flow::Program::new(&self.policy),
            upstreams: self.upstreams,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upstreams: Vec<Upstream>,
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
        let snapshot = Snapshot::new(data.policy, data.upstreams, data.sequence, check)?;
        if snapshot.hash != data.hash {
            return Err("snapshot inputs changed".into());
        }
        Ok(snapshot)
    }
}

impl Directory {
    /// Why a cached snapshot that is there was not used, for the one who
    /// reads the error of a start.
    fn refused(&self, check: &Check) -> Option<String> {
        let files = ["a", "b"].map(|name| self.path.join(name));
        let present = files.iter().filter(|path| path.exists());
        let mut reasons = present.filter_map(|path| self.read(path, check).err());
        reasons.next().map(|reason| reason.to_string())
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
            upstreams: value.upstreams.clone(),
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

/// Where the policy of this proxy comes from.
pub enum Source {
    File(PathBuf),
    Managed(Reader),
}

/// The policy text and the state of every file that was read.
#[derive(Default, PartialEq)]
struct Fingerprint {
    text: String,
    files: Vec<(PathBuf, u64, i64, i64, u64)>,
}

impl Fingerprint {
    fn new(text: String, files: impl Iterator<Item = PathBuf>) -> Result<Self> {
        let files = files
            .map(|path| {
                let m = fs::metadata(&path)?;
                Ok((path, m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
            })
            .collect::<Result<_>>()?;
        Ok(Self { text, files })
    }

    /// Nothing that was read for the active snapshot has changed since.
    fn matches(&self, verified: &Self, active: Option<&Snapshot>, check: &Check) -> Result<bool> {
        match active {
            Some(active) if self == verified => {
                let geo = check(active.engine.policy(), &active.upstreams)?;
                Ok(geo.bind(active.policy_hash.clone()) == active.hash)
            }
            _ => Ok(false),
        }
    }
}

/// Reads the source. Returns nothing when the result is the active snapshot.
/// `verified` is the input that last passed every step. The reload loop asks
/// every second, so an unchanged input must cost next to nothing: with the
/// CRS imported, compiling it takes a good part of a core.
fn candidate(
    source: &Source,
    active: Option<&Snapshot>,
    verified: &mut Fingerprint,
    check: &Check,
) -> Result<Option<Snapshot>> {
    match source {
        Source::File(file) => compiled(file, active, verified, check),
        Source::Managed(reader) => published(reader, active, verified, check),
    }
}

fn compiled(
    file: &Path,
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
    let seen = Fingerprint::new(text, references(&source).map(|name| base.join(name)))?;
    if seen.matches(verified, active, check)? {
        return Ok(None);
    }
    let compiled = compile::compile(&source, base)?;
    selftest::run(&compiled, &source.tests, now())?;
    let inputs = Inputs::new(compiled, Vec::new(), check)?;
    let next = if active.is_some_and(|s| s.hash == inputs.hash) {
        None
    } else {
        Some(inputs.build(active.map_or(1, |s| s.sequence + 1))?)
    };
    *verified = seen;
    Ok(next)
}

/// The files that a policy refers to, relative to its own directory.
fn references(source: &Policy) -> impl Iterator<Item = &String> {
    let bodies = source.routes.iter().filter_map(|r| r.body.as_ref());
    bodies.filter_map(|b| b.schema.as_ref()).chain(&source.crs)
}

/// A snapshot of the admin role. It was compiled and tested there.
fn published(
    reader: &Reader,
    active: Option<&Snapshot>,
    verified: &mut Fingerprint,
    check: &Check,
) -> Result<Option<Snapshot>> {
    let file = std::iter::once(reader.path().to_path_buf());
    let seen = Fingerprint::new(String::new(), file)?;
    if seen.matches(verified, active, check)? {
        return Ok(None);
    }
    let release = reader.read()?;
    // An old snapshot still carries a valid signature. Putting it back must
    // not undo a later decision. A rollback is a new publication.
    if active.is_some_and(|s| s.sequence > release.sequence) {
        return Err("the published snapshot is older than the active one".into());
    }
    // The check refuses upstreams that this host does not allow, and with
    // them the whole snapshot. Taking the policy alone would run it against
    // upstreams that the people who approved it did not mean.
    let upstreams = release.settings.map(|s| s.upstreams).unwrap_or_default();
    let inputs = Inputs::new(release.policy, upstreams, check)?;
    // One number names one policy. A second policy with the same number means
    // that the admin role lost a version.
    let other =
        |s: &Snapshot| s.sequence == release.sequence && s.policy_hash != inputs.policy_hash;
    if active.is_some_and(other) {
        return Err("another policy was published with the number of the active one".into());
    }
    let same = |s: &Snapshot| s.hash == inputs.hash && s.sequence == release.sequence;
    let next = if active.is_some_and(same) {
        None
    } else {
        Some(inputs.build(release.sequence)?)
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
    source: Source,
    check: Check,
    pub recovered: bool,
}
impl Live {
    pub fn boot(source: Source, state: &Path, check: Check) -> Result<Self> {
        // Each source counts its own sequence numbers.
        let store = match &source {
            Source::File(_) => Directory::open(state)?,
            Source::Managed(_) => Directory::open(&state.join("managed"))?,
        };
        let old = store.load(&check);
        // A cache that the host refuses now, for example after a rule for
        // upstreams became stricter, is named in the error of the start.
        let cached = match old {
            Some(_) => None,
            None => store.refused(&check),
        };
        // An error with nothing to add keeps its type, so the caller can
        // still tell which one it is.
        let explain = |error: Box<dyn Error + Send + Sync>| -> Box<dyn Error + Send + Sync> {
            match &cached {
                Some(reason) if !error.to_string().contains(reason.as_str()) => {
                    format!("{error}. The cached snapshot was not used: {reason}").into()
                }
                _ => error,
            }
        };
        let mut verified = Fingerprint::default();
        let next = candidate(&source, old.as_ref(), &mut verified, &check);
        let (active, recovered) = match next {
            Ok(Some(next)) => {
                store.save(&next)?;
                (next, false)
            }
            Ok(None) => (
                old.ok_or_else(|| explain("missing active policy".into()))?,
                false,
            ),
            Err(e) => (old.ok_or_else(|| explain(e))?, true),
        };
        Ok(Self {
            active: ArcSwap::from_pointee(active),
            writer: Mutex::new(Writer { store, verified }),
            source,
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
        let next = candidate(&self.source, Some(&old), verified, &self.check)?;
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
        let boot = || {
            Live::boot(
                Source::File(file.clone()),
                d.path(),
                Arc::new(|_, _| Ok(Default::default())),
            )
        };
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
        let live = Live::boot(
            Source::File(file.clone()),
            d.path(),
            Arc::new(|_, _| Ok(Default::default())),
        )
        .unwrap();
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
                            arkgate_policy::hash::policy_hash(value.engine.policy()).unwrap()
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
        let live = Live::boot(
            Source::File(file.clone()),
            d.path(),
            Arc::new(|_, _| Ok(Default::default())),
        )
        .unwrap();
        let first = live.get();
        assert!(!live.reload().unwrap());
        fs::write(&schema, r#"{"type":"object","required":["a"]}"#).unwrap();
        assert!(live.reload().unwrap());
        assert_ne!(live.get().version, first.version);
        fs::remove_file(&schema).unwrap();
        assert!(live.reload().is_err());
    }

    #[test]
    fn a_managed_proxy_follows_the_store_and_refuses_what_is_old_or_unsigned() {
        use arkgate_state::{ACTIVE, Publisher};
        let d = tempfile::tempdir().unwrap();
        let at = |name: &str| d.path().join(name);
        let publisher =
            Publisher::open(&at("store"), &at("signing.pem"), &at("signing.pub")).unwrap();
        let compiled = |text: &str| {
            let source = formats::parse(Format::Kdl, text).unwrap();
            compile::compile(&source, d.path()).unwrap()
        };
        // The host of this test allows one network for upstreams.
        let allowed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let host = allowed.clone();
        let check: Check = Arc::new(move |_, added| {
            let inside = |u: &Upstream| u.address.ip().to_string().starts_with("10.0.");
            let allowed = host.load(std::sync::atomic::Ordering::Relaxed);
            if !added.is_empty() && !(allowed && added.iter().all(inside)) {
                return Err("upstream not allowed".into());
            }
            Ok(Default::default())
        });
        let boot = || {
            let reader = Reader::open(&at("store"), &at("signing.pub")).unwrap();
            Live::boot(Source::Managed(reader), &at("state"), check.clone())
        };
        assert!(boot().is_err());
        publisher.publish(1, &compiled(FIRST)).unwrap();
        let first = fs::read(at("store").join(ACTIVE)).unwrap();
        let live = boot().unwrap();
        assert!(live.get().version.starts_with("1-"));
        assert!(!live.reload().unwrap());
        publisher.publish(2, &compiled(SECOND)).unwrap();
        assert!(live.reload().unwrap());
        assert!(live.get().version.starts_with("2-"));
        // The same content published again still moves the version.
        publisher.publish(3, &compiled(SECOND)).unwrap();
        assert!(live.reload().unwrap());
        let third = live.get().version.clone();
        assert!(third.starts_with("3-"));
        // An old snapshot with a valid signature, then a broken one.
        for bytes in [first, b"broken".to_vec()] {
            fs::write(at("store").join(ACTIVE), bytes).unwrap();
            assert!(live.reload().is_err());
            assert_eq!(live.get().version, third);
            let restarted = boot().unwrap();
            assert!(restarted.recovered);
            assert_eq!(restarted.get().version, third);
        }
        // Upstreams that the host does not allow: the policy that comes with
        // them is not taken alone.
        fs::remove_file(at("store").join(ACTIVE)).unwrap();
        let settings = |address: &str| Settings {
            upstreams: vec![Upstream {
                name: "app".into(),
                address: address.parse().unwrap(),
                honeypot: false,
            }],
        };
        let outside = settings("192.0.2.9:8080");
        let publish = |sequence, text, with: &Settings| {
            let done = publisher.publish_with(sequence, &compiled(text), Some(with));
            done.unwrap();
        };
        publish(4, FIRST, &outside);
        assert!(live.reload().is_err());
        assert_eq!(live.get().version, third);
        assert!(live.get().upstreams.is_empty());
        // Allowed upstreams come with the policy, change the version also
        // when the policy stays, and are there again after a restart.
        publish(5, FIRST, &settings("10.0.0.5:8080"));
        assert!(live.reload().unwrap());
        let with = live.get().version.clone();
        assert_eq!(live.get().upstreams, settings("10.0.0.5:8080").upstreams);
        publish(6, FIRST, &settings("10.0.0.6:8080"));
        assert!(live.reload().unwrap());
        assert_ne!(
            live.get().version[2..],
            with[2..],
            "the address is in the version"
        );
        let restarted = boot().unwrap();
        assert_eq!(
            restarted.get().upstreams,
            settings("10.0.0.6:8080").upstreams
        );
        assert_eq!(restarted.get().version, live.get().version);
        // The host takes its permission back: neither the cache nor the
        // store gives a policy any more, so the proxy does not start.
        allowed.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(boot().is_err());
        assert!(live.reload().is_err());
        allowed.store(true, std::sync::atomic::Ordering::Relaxed);
        // A snapshot without upstreams takes them away again.
        publisher.publish(7, &compiled(SECOND)).unwrap();
        assert!(live.reload().unwrap());
        assert!(live.get().upstreams.is_empty());
        let third = live.get().version.clone();
        assert!(third.starts_with("7-"));
        // Another policy with the number of the active one.
        fs::remove_file(at("store").join(ACTIVE)).unwrap();
        publisher.publish(7, &compiled(FIRST)).unwrap();
        assert!(live.reload().is_err());
        assert_eq!(live.get().version, third);
        // The store is gone and the proxy starts from its own cache.
        fs::remove_dir_all(at("store")).unwrap();
        assert!(live.reload().is_err());
        assert_eq!(boot().unwrap().get().version, third);
    }
    #[test]
    fn a_start_names_the_upstream_that_the_host_no_longer_allows() {
        use arkgate_state::Publisher;
        let d = tempfile::tempdir().unwrap();
        let at = |name: &str| d.path().join(name);
        let publisher =
            Publisher::open(&at("store"), &at("signing.pem"), &at("signing.pub")).unwrap();
        let source = formats::parse(Format::Kdl, FIRST).unwrap();
        let compiled = compile::compile(&source, d.path()).unwrap();
        let settings = Settings {
            upstreams: vec![Upstream {
                name: "app".into(),
                address: "10.0.0.5:8080".parse().unwrap(),
                honeypot: false,
            }],
        };
        publisher
            .publish_with(1, &compiled, Some(&settings))
            .unwrap();
        let strict = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rule = strict.clone();
        let check: Check = Arc::new(move |_, added| {
            if rule.load(std::sync::atomic::Ordering::Relaxed)
                && let Some(upstream) = added.first()
            {
                return Err(format!("the upstream {} is no longer allowed", upstream.name).into());
            }
            Ok(Default::default())
        });
        let boot = || {
            let reader = Reader::open(&at("store"), &at("signing.pub")).unwrap();
            Live::boot(Source::Managed(reader), &at("state"), check.clone())
        };
        assert_eq!(boot().unwrap().get().upstreams, settings.upstreams);
        // A rule that became stricter refuses the cached snapshot and the
        // published one. The proxy does not start, and says why.
        strict.store(true, std::sync::atomic::Ordering::Relaxed);
        let error = boot().err().unwrap().to_string();
        assert!(
            error.contains("the upstream app is no longer allowed"),
            "{error}"
        );
        // Also when the admin role cannot be asked.
        fs::remove_dir_all(at("store")).unwrap();
        fs::create_dir(at("store")).unwrap();
        let error = boot().err().unwrap().to_string();
        assert!(
            error.contains("the upstream app is no longer allowed"),
            "{error}"
        );
        assert!(error.contains("cached snapshot"), "{error}");
        // A cache that is merely absent adds nothing to the error.
        fs::remove_dir_all(at("state")).unwrap();
        let error = boot().err().unwrap().to_string();
        assert!(!error.contains("cached snapshot"), "{error}");
    }
}
