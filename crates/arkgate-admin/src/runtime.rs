//! Settings that an admin changes while the process runs, see ADR 0044.
//! They are kept beside the accounts and go before the process file.

use std::fs;
use std::path::{Path, PathBuf};

use crate::Result;
use arkgate_state::file;
use serde::{Deserialize, Serialize};

/// What was changed. A setting that is not here has the value of the file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_days: Option<u16>,
}

pub struct Runtime {
    path: PathBuf,
}

impl Runtime {
    pub fn open(state: &Path) -> Self {
        Self {
            path: state.join("settings.json"),
        }
    }

    /// A file that cannot be read stops the caller. Guessing would bring
    /// back a value that an admin had replaced.
    pub fn read(&self) -> Result<Changed> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Changed::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn write(&self, changed: &Changed) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let bytes = serde_json::to_vec_pretty(changed)?;
        Ok(file::replace(&self.path, &bytes, 0o600)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_kept_and_a_broken_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = Runtime::open(dir.path());
        assert_eq!(runtime.read().unwrap(), Changed::default());
        let changed = Changed {
            history_days: Some(7),
        };
        runtime.write(&changed).unwrap();
        assert_eq!(Runtime::open(dir.path()).read().unwrap(), changed);
        runtime.write(&Changed::default()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("settings.json")).unwrap(),
            "{}"
        );
        fs::write(
            dir.path().join("settings.json"),
            "{\"history_days\":7,\"bind\":1}",
        )
        .unwrap();
        assert!(runtime.read().is_err());
    }
}
