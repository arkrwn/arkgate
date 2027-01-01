//! More than one admin process on one state directory. Experimental, off
//! unless the process file says `shared-state #true`. See
//!
//! Every process opens the same directory on a POSIX file system. A change
//! takes an exclusive advisory lock on `cluster/write.lock`, reads what the
//! others wrote, changes it and writes it back, and then replaces the
//! generation file with a new random value. Before a request is answered the
//! process compares that value with the one it last saw and, if it differs,
//! reloads what it keeps in memory. The generation is a value that is only
//! compared for equality, never a time, so a clock that jumps changes nothing.
//!
//! The background work that must not run twice belongs to one process, the
//! leader. See `lease.rs`. Sessions, limits on sign-in and the state of a
//! sign-in with a provider are tables on disk, see `table.rs`.

mod lease;
mod table;

pub use lease::Fence;
pub use table::Shared;

use crate::{Result, now, random_hex};
use arkgate_state::file;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions, TryLockError},
    io::{ErrorKind, Read},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Seconds between two beats of a process.
const EVERY: Duration = Duration::from_secs(2);
/// How long a change waits for the lock of another process.
pub(crate) const WAIT: Duration = Duration::from_secs(20);
/// A process whose beat did not change for this long is not alive.
const ALIVE: Duration = Duration::from_secs(10);
/// A process that was not alive for this long loses its file.
const FORGET: Duration = Duration::from_secs(600);
/// Files of processes that are read in one beat, at most.
const MAX_PEERS: usize = 64;
/// The largest peer file that is read.
const MAX_PEER_BYTES: u64 = 4096;

/// Locks a file of the cluster directory, waiting for at most `within`.
/// The lock ends when the returned file is dropped, or with the process.
pub(crate) fn lock_file(path: &Path, exclusive: bool, within: Duration) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let started = Instant::now();
    loop {
        let tried = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        match tried {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        if started.elapsed() >= within {
            return Err("another admin process holds a lock for too long".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Reads a small JSON file. A missing file is `None`.
pub(crate) fn read_json<T: serde::de::DeserializeOwned>(
    path: &Path,
    most: u64,
) -> Result<Option<T>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(most + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > most {
        return Err("a file of the cluster directory is too large".into());
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

/// What a process says about itself, in `cluster/peers/<id>.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    id: String,
    bind: SocketAddr,
    pid: u32,
    started: u64,
    /// Rises with every beat. Whoever reads it sees whether it still rises.
    beat: u64,
}

/// What this process saw of another one.
struct Seen {
    peer: Peer,
    changed: Instant,
}

/// One admin process, as the overview shows it.
#[derive(Clone, Debug, Serialize)]
pub struct Admin {
    pub id: String,
    pub bind: SocketAddr,
    pub pid: u32,
    pub started: u64,
    pub alive: bool,
    pub leader: bool,
    pub own: bool,
}

pub struct Cluster {
    dir: PathBuf,
    id: String,
    bind: SocketAddr,
    started: u64,
    /// The generation that the memory of this process matches.
    seen: AtomicU64,
    /// Changes and reloads of this process, one at a time. It comes before
    /// every file lock, so two threads cannot wait for each other.
    gate: Mutex<()>,
    key: Vec<u8>,
    lead: lease::Lead,
    peers: Mutex<HashMap<String, Seen>>,
    beat: AtomicU64,
    /// Called once each time this process becomes the leader.
    elected: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

/// A hold on the state of the cluster. Dropping it ends the hold and, for a
/// change, tells the others that something changed.
pub struct Turn<'a> {
    cluster: &'a Cluster,
    changed: bool,
    // The file first: the lock ends before the gate does.
    _lock: File,
    _gate: MutexGuard<'a, ()>,
}

impl Turn<'_> {
    /// Nothing was changed, so the others need not look again.
    pub fn unchanged(&mut self) {
        self.changed = false;
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if self.changed
            && let Err(error) = self.cluster.bump()
        {
            eprintln!("admin: cannot tell the other admin processes about a change: {error}");
        }
    }
}

fn plain<T>(guard: std::sync::LockResult<MutexGuard<'_, T>>) -> MutexGuard<'_, T> {
    guard.unwrap_or_else(|error| error.into_inner())
}

impl Cluster {
    /// Opens the directory of the cluster inside the state directory.
    pub fn open(state: &Path, bind: SocketAddr) -> Result<Arc<Self>> {
        let dir = state.join("cluster");
        fs::create_dir_all(dir.join("peers"))?;
        for path in [&dir, &dir.join("peers")] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Self::sweep_pending(&dir);
        let cluster = Self {
            id: random_hex(8)?,
            bind,
            started: now(),
            seen: AtomicU64::new(0),
            gate: Mutex::new(()),
            key: Self::secret(&dir)?,
            lead: lease::Lead::default(),
            peers: Mutex::default(),
            beat: AtomicU64::new(0),
            elected: OnceLock::new(),
            dir,
        };
        // The first reader finds a file.
        let lock = lock_file(&cluster.path("write.lock"), true, WAIT)?;
        if !cluster.path("generation").exists() {
            cluster.bump()?;
        }
        drop(lock);
        Ok(Arc::new(cluster))
    }

    /// Removes what a start of the key that was cut short left behind: the
    /// files `.key.<hex>.pending` directly inside the cluster directory, and
    /// nothing else, and only when no one wrote them in the last minute.
    fn sweep_pending(dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let stale = name
                .strip_prefix(".key.")
                .and_then(|rest| rest.strip_suffix(".pending"))
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let old = meta
                .modified()
                .ok()
                .and_then(|at| at.elapsed().ok())
                .is_some_and(|age| age.as_secs() >= 60);
            if stale && meta.is_file() && old {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// The key that derives what must not be stored, such as the token of a
    /// page that guards against forged requests. Made once for a directory.
    fn secret(dir: &Path) -> Result<Vec<u8>> {
        let path = dir.join("key");
        // A file with a name of its own is written whole and then linked into
        // place, which does not replace. So a process that starts meanwhile
        // finds no key or a whole one, never an empty one, and a crash leaves
        // only a temporary file.
        let pending = dir.join(format!(".key.{}.pending", random_hex(8)?));
        file::create(&pending, random_hex(32)?.as_bytes(), 0o600)?;
        let linked = fs::hard_link(&pending, &path);
        let _ = fs::remove_file(&pending);
        match linked {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let text = fs::read_to_string(&path)?;
        let key = crate::unhex(text.trim()).filter(|key| key.len() == 32);
        key.ok_or_else(|| "the key of the cluster directory is not valid".into())
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// A value that only this directory can make from `input`, as hex.
    pub(crate) fn derive(&self, label: &str, input: &str) -> Result<String> {
        use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
        let key = PKey::hmac(&self.key)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
        signer.update(label.as_bytes())?;
        signer.update(&[0])?;
        signer.update(input.as_bytes())?;
        Ok(crate::hex(&signer.sign_to_vec()?))
    }

    /// The generation in the file, if it can be read.
    fn generation(&self) -> Option<u64> {
        let mut text = [0; 32];
        let mut file = File::open(self.path("generation")).ok()?;
        let length = file.read(&mut text).ok()?;
        u64::from_str_radix(std::str::from_utf8(&text[..length]).ok()?.trim(), 16).ok()
    }

    /// Replaces the generation with a value that no process has seen.
    fn bump(&self) -> Result<()> {
        let next = loop {
            let bytes: [u8; 8] = crate::unhex(&random_hex(8)?)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("no random number")?;
            let next = u64::from_be_bytes(bytes);
            if next != 0 && Some(next) != self.generation() {
                break next;
            }
        };
        file::replace(
            &self.path("generation"),
            format!("{next:016x}").as_bytes(),
            0o600,
        )?;
        self.seen.store(next, Ordering::SeqCst);
        Ok(())
    }

    /// Reloads what the others changed. The caller holds a lock on
    /// `write.lock`, so nobody changes anything meanwhile.
    fn catch_up(&self, reload: impl FnOnce() -> Result<()>) -> Result<()> {
        let now = self.generation();
        if now.is_none() || now != Some(self.seen.load(Ordering::SeqCst)) {
            reload()?;
            self.seen.store(now.unwrap_or(0), Ordering::SeqCst);
        }
        Ok(())
    }

    /// Takes the right to change the state. The memory of this process
    /// matches the files when this returns, and nobody else changes them
    /// until the turn is dropped.
    pub fn change(&self, reload: impl FnOnce() -> Result<()>) -> Result<Turn<'_>> {
        self.change_within(reload, WAIT)
    }

    /// `change` that waits for the lock of another process for `within` and
    /// then gives up with an error.
    pub fn change_within(
        &self,
        reload: impl FnOnce() -> Result<()>,
        within: Duration,
    ) -> Result<Turn<'_>> {
        let gate = plain(self.gate.lock());
        let lock = lock_file(&self.path("write.lock"), true, within)?;
        self.catch_up(reload)?;
        Ok(Turn {
            cluster: self,
            changed: true,
            _lock: lock,
            _gate: gate,
        })
    }

    /// Before an answer: reloads when another process changed something. One
    /// read of a small file when nothing changed.
    pub fn refresh(&self, reload: impl FnOnce() -> Result<()>) -> Result<()> {
        if self
            .generation()
            .is_some_and(|g| g == self.seen.load(Ordering::SeqCst))
        {
            return Ok(());
        }
        let _gate = plain(self.gate.lock());
        // Shared, so that nobody is in the middle of a change.
        let _lock = lock_file(&self.path("write.lock"), false, WAIT)?;
        self.catch_up(reload)
    }

    /// Sets what happens when this process becomes the leader.
    pub fn when_elected(&self, then: impl Fn() + Send + Sync + 'static) {
        let _ = self.elected.set(Box::new(then));
    }

    /// Starts the thread of the beat: it says that this process is alive and
    /// takes, keeps or gives up the lead.
    pub fn start(self: &Arc<Self>) -> Result<()> {
        self.beat_once();
        let cluster = self.clone();
        std::thread::Builder::new()
            .name("cluster".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(EVERY);
                    cluster.beat_once();
                }
            })?;
        Ok(())
    }

    fn beat_once(&self) {
        if let Err(error) = self.say_alive().and_then(|()| self.look_around()) {
            eprintln!("admin: the beat of the cluster failed: {error}");
        }
        match self.take_or_keep_lead() {
            Ok(true) => {
                if let Some(then) = self.elected.get() {
                    then();
                }
            }
            Ok(false) => {}
            Err(error) => eprintln!("admin: the lead of the cluster failed: {error}"),
        }
    }

    fn say_alive(&self) -> Result<()> {
        let beat = self.beat.fetch_add(1, Ordering::SeqCst) + 1;
        let me = Peer {
            id: self.id.clone(),
            bind: self.bind,
            pid: std::process::id(),
            started: self.started,
            beat,
        };
        let path = self.dir.join("peers").join(format!("{}.json", self.id));
        Ok(file::replace(&path, &serde_json::to_vec(&me)?, 0o600)?)
    }

    /// Reads the files of the others and notes which beat.
    fn look_around(&self) -> Result<()> {
        let mut seen = plain(self.peers.lock());
        let mut found = Vec::new();
        for entry in fs::read_dir(self.dir.join("peers"))?.take(MAX_PEERS) {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            // A file that does not read is a process that is writing or gone.
            if let Ok(Some(peer)) = read_json::<Peer>(&path, MAX_PEER_BYTES)
                && peer.id != self.id
                && path.file_stem().is_some_and(|s| *s == *peer.id)
            {
                found.push(peer);
            }
        }
        let names: Vec<String> = found.iter().map(|p| p.id.clone()).collect();
        for peer in found {
            match seen.get_mut(&peer.id) {
                Some(old) if old.peer.beat == peer.beat && old.peer.started == peer.started => {}
                Some(old) => {
                    old.peer = peer;
                    old.changed = Instant::now();
                }
                None => {
                    seen.insert(
                        peer.id.clone(),
                        Seen {
                            peer,
                            changed: Instant::now(),
                        },
                    );
                }
            }
        }
        seen.retain(|id, other| {
            let gone = !names.contains(id);
            let old = other.changed.elapsed() >= FORGET;
            if old && !gone {
                let _ = fs::remove_file(self.dir.join("peers").join(format!("{id}.json")));
            }
            !(gone || old)
        });
        Ok(())
    }

    /// The processes of the cluster that this one knows, this one first.
    pub fn admins(&self) -> Vec<Admin> {
        let leader = self.lead.current();
        let mut all = vec![Admin {
            id: self.id.clone(),
            bind: self.bind,
            pid: std::process::id(),
            started: self.started,
            alive: true,
            leader: leader.as_deref() == Some(self.id.as_str()),
            own: true,
        }];
        let seen = plain(self.peers.lock());
        let mut others: Vec<&Seen> = seen.values().collect();
        others.sort_by_key(|other| (other.peer.started, other.peer.id.clone()));
        for other in others {
            all.push(Admin {
                id: other.peer.id.clone(),
                bind: other.peer.bind,
                pid: other.peer.pid,
                started: other.peer.started,
                alive: other.changed.elapsed() < ALIVE,
                leader: leader.as_deref() == Some(other.peer.id.as_str()),
                own: false,
            });
        }
        all
    }

    /// The answer of the overview for this cluster.
    pub fn overview(&self) -> Value {
        json!({ "shared": true, "processes": self.admins() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_that_start_together_get_the_same_whole_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let keys: Vec<Vec<u8>> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || Cluster::secret(&path).unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert!(keys.iter().all(|key| key.len() == 32 && *key == keys[0]));
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(names.len(), 1, "no temporary file stays");
    }
}
