//! Writes that survive a crash: a file has its old content or its new one.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Result, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Creates a file that must not exist yet.
pub fn create(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    // The mode given to `open` is reduced by the umask.
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Replaces the content of a file in one step, or creates it. Callers that
/// write the same path must not run at the same time.
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(ErrorKind::InvalidInput.into());
    };
    let mut pending = OsString::from(".");
    pending.push(name);
    pending.push(".pending");
    let pending = dir.join(pending);
    match fs::remove_file(&pending) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    create(&pending, bytes, mode)?;
    fs::rename(&pending, path)?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    File::open(dir)?.sync_all()
}

#[test]
fn replace_leaves_one_complete_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("value");
    fs::write(dir.path().join(".value.pending"), "left over").unwrap();
    for text in ["first", "second"] {
        replace(&path, text.as_bytes(), 0o600).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    assert!(create(&path, b"third", 0o600).is_err());
}
