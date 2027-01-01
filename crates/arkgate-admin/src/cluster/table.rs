//! A table that every process of the cluster reads and changes: a file with
//! its own lock. A change reads the file under the lock, changes it and
//! replaces it. A read costs one `stat` when the file did not change.

use super::{WAIT, lock_file, plain};
use crate::Result;
use arkgate_state::file;
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// What tells that a file is the one that was read: a replaced file has
/// another inode.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp(u64, i64, i64, u64);

struct Held<T> {
    stamp: Option<Stamp>,
    value: T,
}

pub struct Shared<T> {
    path: PathBuf,
    lock: PathBuf,
    held: Mutex<Held<T>>,
    decode: fn(&[u8]) -> Result<T>,
    encode: fn(&T) -> Result<Vec<u8>>,
    /// The largest file that is read.
    most: u64,
}

impl<T: Default> Shared<T> {
    pub fn open(
        dir: &Path,
        name: &str,
        most: u64,
        decode: fn(&[u8]) -> Result<T>,
        encode: fn(&T) -> Result<Vec<u8>>,
    ) -> Self {
        Self {
            path: dir.join(format!("{name}.json")),
            lock: dir.join(format!("{name}.lock")),
            held: Mutex::new(Held {
                stamp: None,
                value: T::default(),
            }),
            decode,
            encode,
            most,
        }
    }

    fn stamp(&self) -> Result<Option<Stamp>> {
        match fs::metadata(&self.path) {
            Ok(meta) => Ok(Some(Stamp(
                meta.ino(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.len(),
            ))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Brings the copy in memory up to date with the file.
    fn load(&self, held: &mut Held<T>) -> Result<()> {
        let stamp = self.stamp()?;
        if stamp == held.stamp && stamp.is_some() {
            return Ok(());
        }
        match stamp {
            None => held.value = T::default(),
            Some(stamp) => {
                if stamp.3 > self.most {
                    return Err("a table of the cluster directory is too large".into());
                }
                held.value = (self.decode)(&fs::read(&self.path)?)?;
            }
        }
        held.stamp = stamp;
        Ok(())
    }

    /// Looks at the table without a lock. A replaced file is complete, so
    /// what is read is one state of the table.
    pub fn peek<R>(&self, look: impl FnOnce(&T) -> R) -> Result<R> {
        let mut held = plain(self.held.lock());
        self.load(&mut held)?;
        Ok(look(&held.value))
    }

    /// Changes the table under the lock of its file. `change` says with
    /// its second value whether the table has to be written.
    pub fn change<R>(&self, change: impl FnOnce(&mut T) -> (R, bool)) -> Result<R> {
        // This lock first: another thread of this process waits here and
        // not at the lock of the file.
        let mut held = plain(self.held.lock());
        let _lock = lock_file(&self.lock, true, WAIT)?;
        held.stamp = None;
        self.load(&mut held)?;
        let (result, write) = change(&mut held.value);
        if write {
            let bytes = (self.encode)(&held.value)?;
            file::replace(&self.path, &bytes, 0o600)?;
            held.stamp = self.stamp()?;
        } else {
            // The value may have been changed in memory only.
            held.stamp = None;
        }
        Ok(result)
    }
}
