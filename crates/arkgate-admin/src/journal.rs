//! The admin audit log: one JSON line per action, in a file that only grows.

use crate::{Result, now};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub time: u64,
    pub who: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<IpAddr>,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

pub struct Journal {
    path: PathBuf,
    file: Mutex<File>,
}

/// How much of the end of the file is read for display.
const TAIL: u64 = 256 * 1024;

impl Journal {
    pub fn open(state: &Path) -> Result<Self> {
        let path = state.join("audit.jsonl");
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            path,
            file: Mutex::new(file),
        })
    }

    /// Returns only after the line is on disk. A caller that is about to
    /// change something does not go on when this fails.
    pub fn write(
        &self,
        who: &str,
        peer: Option<IpAddr>,
        action: &str,
        target: impl ToString,
        detail: &str,
    ) -> Result<()> {
        let mut line = serde_json::to_vec(&Entry {
            time: now(),
            who: who.into(),
            peer,
            action: action.into(),
            target: target.to_string(),
            detail: detail.into(),
        })?;
        line.push(b'\n');
        let mut file = self.file.lock().map_err(|_| "audit log failed")?;
        file.write_all(&line)?;
        Ok(file.sync_data()?)
    }

    /// The latest entries, newest first.
    pub fn latest(&self, count: usize) -> Result<Vec<Entry>> {
        let mut file = File::open(&self.path)?;
        let start = file.metadata()?.len().saturating_sub(TAIL);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let text = String::from_utf8_lossy(&bytes);
        // The first line may be cut in half, and then it does not parse.
        let entries = text.lines().rev();
        Ok(entries
            .filter_map(|line| serde_json::from_str(line).ok())
            .take(count)
            .collect())
    }
}

#[test]
fn entries_are_appended_and_read_back_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    for id in 0..3000 {
        journal
            .write("ada", None, "propose", id, "line\nbreak")
            .unwrap();
    }
    let journal = Journal::open(dir.path()).unwrap();
    journal.write("ben", None, "approve", 7, "").unwrap();
    let latest = journal.latest(200).unwrap();
    assert_eq!(latest.len(), 200);
    assert_eq!(
        (latest[0].who.as_str(), latest[0].target.as_str()),
        ("ben", "7")
    );
    assert_eq!(latest[1].target, "2999");
}
