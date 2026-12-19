//! Groups of the operator's own making, see ADR 0042. The four roles are
//! built in and are not in this file.
use crate::{Result, accounts::Permission, now};
use arkgate_state::file;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub const MAX_GROUPS: usize = 64;
const BUILT_IN: [&str; 4] = ["viewer", "editor", "approver", "admin"];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    pub permissions: Vec<Permission>,
    pub changed: u64,
}

/// Says why a group cannot be, if it cannot.
/// Says why a name cannot be the name of a group of the operator's own
/// making.
pub fn refuse_name(name: &str) -> Option<&'static str> {
    refuse(name, &[Permission::Notify])
}

pub fn refuse(name: &str, permissions: &[Permission]) -> Option<&'static str> {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_".contains(c);
    if name.is_empty() || name.len() > 64 || !name.chars().all(allowed) {
        return Some("A group name uses a-z, 0-9, dash and underscore, at most 64.");
    }
    if BUILT_IN.contains(&name) {
        return Some("This name belongs to a built-in group.");
    }
    if permissions.is_empty() {
        return Some("A group needs at least one permission.");
    }
    // Reading comes with every account, and the power over accounts stays
    // with the built-in group `admin` alone.
    let own =
        |permission: &Permission| !matches!(permission, Permission::Read | Permission::Accounts);
    if !permissions.iter().all(own) {
        return Some("A group holds propose, approve, notify and settings only.");
    }
    None
}

pub struct Groups {
    path: PathBuf,
    /// One change at a time, so that none is lost.
    writer: std::sync::Mutex<()>,
}

impl Groups {
    pub fn open(state: &Path) -> Self {
        Self {
            path: state.join("groups.json"),
            writer: std::sync::Mutex::new(()),
        }
    }

    pub fn list(&self) -> Result<Vec<Group>> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    /// What these groups add. A name without a group adds nothing.
    pub fn permissions(&self, names: &[String]) -> Result<Vec<Permission>> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let groups = self.list()?;
        let held = groups.iter().filter(|group| names.contains(&group.name));
        Ok(held.flat_map(|group| group.permissions.clone()).collect())
    }

    /// Makes a group, or replaces the permissions of one.
    pub fn set(&self, name: &str, permissions: &[Permission]) -> Result<()> {
        if let Some(reason) = refuse(name, permissions) {
            return Err(reason.into());
        }
        let _one = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let mut groups = self.list()?;
        groups.retain(|group| group.name != name);
        if groups.len() >= MAX_GROUPS {
            return Err(format!("There are at most {MAX_GROUPS} groups.").into());
        }
        let mut permissions = permissions.to_vec();
        permissions.sort_by_key(|permission| Permission::ALL.iter().position(|p| p == permission));
        permissions.dedup();
        groups.push(Group {
            name: name.into(),
            permissions,
            changed: now(),
        });
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        self.save(&groups)
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        let _one = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let mut groups = self.list()?;
        let before = groups.len();
        groups.retain(|group| group.name != name);
        self.save(&groups)?;
        Ok(groups.len() < before)
    }

    fn save(&self, groups: &[Group]) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        Ok(file::replace(
            &self.path,
            &serde_json::to_vec_pretty(groups)?,
            0o600,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::*;

    #[test]
    fn a_group_is_stored_with_its_permissions_in_one_order() {
        let dir = tempfile::tempdir().unwrap();
        let groups = Groups::open(&dir.path().join("admin"));
        assert!(groups.list().unwrap().is_empty());
        groups.set("oncall", &[Notify, Approve, Notify]).unwrap();
        groups.set("authors", &[Propose]).unwrap();
        let list = groups.list().unwrap();
        assert_eq!(list[0].name, "authors");
        assert_eq!(list[1].permissions, [Approve, Notify]);
        let names = ["oncall".to_string(), "gone".to_string()];
        assert_eq!(groups.permissions(&names).unwrap(), [Approve, Notify]);
        groups.set("oncall", &[Settings]).unwrap();
        assert_eq!(groups.permissions(&names).unwrap(), [Settings]);
        assert!(groups.remove("oncall").unwrap());
        assert!(!groups.remove("oncall").unwrap());
    }

    #[test]
    fn a_group_never_holds_the_power_over_accounts() {
        for (name, permissions) in [
            ("ops", &[Accounts][..]),
            ("ops", &[Notify, Accounts]),
            ("ops", &[Read]),
            ("ops", &[]),
            ("admin", &[Notify]),
            ("viewer", &[Notify]),
            ("Ops", &[Notify]),
            ("", &[Notify]),
            ("a b", &[Notify]),
        ] {
            assert!(
                refuse(name, permissions).is_some(),
                "{name} {permissions:?}"
            );
        }
        assert!(refuse(&"a".repeat(65), &[Notify]).is_some());
        assert!(refuse("ops_1-a", &[Propose, Approve, Notify, Settings]).is_none());
    }

    #[test]
    fn the_number_of_groups_has_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let groups = Groups::open(dir.path());
        for number in 0..MAX_GROUPS {
            groups.set(&format!("g{number}"), &[Notify]).unwrap();
        }
        assert!(groups.set("one-more", &[Notify]).is_err());
        // Replacing one of them is not one more.
        groups.set("g0", &[Settings]).unwrap();
    }
}
