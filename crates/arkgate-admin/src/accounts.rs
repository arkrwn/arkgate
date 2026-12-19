//! Local accounts. They are managed on the host with `arkgate account`. Only
//! there can the first account with the role admin come from, which then
//! manages accounts in the web UI. See `docs/adr/0035-accounts-in-the-web-ui.md`.

use crate::{Result, hex, now, random_hex, unhex};
use arkgate_state::file;
use openssl::{memcmp, pkcs5::scrypt};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub const MIN_PASSWORD: usize = 12;
pub const MAX_PASSWORD: usize = 256;

/// Every account can read. The roles add to that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    /// Proposes changes.
    Editor,
    /// Approves or rejects the changes of somebody else.
    Approver,
    /// Manages accounts. It neither proposes nor approves.
    Admin,
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Approver => "approver",
            Self::Admin => "admin",
        })
    }
}

impl std::str::FromStr for Role {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        match text {
            "viewer" => Ok(Self::Viewer),
            "editor" => Ok(Self::Editor),
            "approver" => Ok(Self::Approver),
            "admin" => Ok(Self::Admin),
            _ => Err("use viewer, editor, approver or admin".into()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hashed {
    n: u64,
    r: u64,
    p: u64,
    salt: String,
    hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub name: String,
    pub roles: Vec<Role>,
    /// Groups of the operator's own making that the account is in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Changes with the password, and ends the sessions of the old one.
    pub credential: String,
    pub changed: u64,
    password: Hashed,
}

impl Role {
    /// The role of this name, as the files and the API write it.
    pub fn parse(name: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(name.into())).ok()
    }

    pub fn granted_by(self, roles: &[Role]) -> bool {
        self == Role::Viewer || roles.contains(&self)
    }

    /// What the role allows on top of reading.
    pub fn permissions(self) -> &'static [Permission] {
        match self {
            Role::Viewer => &[],
            Role::Editor => &[Permission::Propose],
            Role::Approver => &[Permission::Approve],
            Role::Admin => &[
                Permission::Notify,
                Permission::Settings,
                Permission::Accounts,
            ],
        }
    }
}

/// What the API checks, see ADR 0042. The list is fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    /// Every account has it.
    Read,
    Propose,
    /// Approve or reject the change of somebody else.
    Approve,
    /// Webhooks and alerts.
    Notify,
    /// Read the settings of the process.
    Settings,
    /// Accounts and what they may do.
    Accounts,
}

impl Permission {
    pub const ALL: [Permission; 6] = [
        Permission::Read,
        Permission::Propose,
        Permission::Approve,
        Permission::Notify,
        Permission::Settings,
        Permission::Accounts,
    ];

    pub fn granted_by(self, roles: &[Role]) -> bool {
        self == Permission::Read || roles.iter().any(|role| role.permissions().contains(&self))
    }

    /// The permissions of an account with these roles, in the order of `ALL`.
    pub fn of(roles: &[Role]) -> Vec<Permission> {
        Self::with(roles, &[])
    }

    /// The same with what the groups of the account add.
    pub fn with(roles: &[Role], added: &[Permission]) -> Vec<Permission> {
        let held =
            |permission: &Permission| permission.granted_by(roles) || added.contains(permission);
        Self::ALL.into_iter().filter(held).collect()
    }
}

impl Account {
    pub fn has(&self, role: Role) -> bool {
        role.granted_by(&self.roles)
    }
}

fn derive(password: &str, salt: &[u8], (n, r, p): (u64, u64, u64)) -> Result<[u8; 32]> {
    let mut key = [0; 32];
    scrypt(password.as_bytes(), salt, n, r, p, 256 << 20, &mut key)?;
    Ok(key)
}

/// 64 MiB per attempt, one of the settings that OWASP lists for scrypt.
const COST: (u64, u64, u64) = (1 << 16, 8, 2);

/// A new password, ready to store.
fn hashed(password: &str) -> Result<Hashed> {
    if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&password.len()) {
        return Err(format!("a password has {MIN_PASSWORD} to {MAX_PASSWORD} bytes").into());
    }
    let salt = random_hex(16)?;
    let hash = derive(password, &unhex(&salt).ok_or("invalid salt")?, COST)?;
    Ok(Hashed {
        n: COST.0,
        r: COST.1,
        p: COST.2,
        salt,
        hash: hex(&hash),
    })
}

pub struct Accounts {
    path: PathBuf,
    /// One change at a time: each reads the file, changes it and writes it
    /// back. Two at once would lose one, and the lost one can be the removal
    /// of a right.
    writer: std::sync::Mutex<()>,
}

impl Accounts {
    pub fn open(state: &Path) -> Self {
        Self {
            path: state.join("accounts.json"),
            writer: std::sync::Mutex::new(()),
        }
    }

    pub fn list(&self) -> Result<Vec<Account>> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn find(&self, name: &str) -> Result<Option<Account>> {
        Ok(self.list()?.into_iter().find(|a| a.name == name))
    }

    /// Creates an account, or replaces the password and roles of one.
    pub fn set(&self, name: &str, roles: &[Role], password: &str) -> Result<()> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-_".contains(c);
        if name.is_empty() || name.len() > 64 || !name.chars().all(allowed) {
            return Err("a name uses a-z, 0-9, dot, dash and underscore, at most 64".into());
        }
        // The slow part comes before the file is read, outside the lock.
        let password = hashed(password)?;
        let _one = self.one();
        let mut accounts = self.list()?;
        // A new password or new roles do not take an account out of its
        // groups.
        let old = accounts.iter().position(|a| a.name == name);
        let groups = old.map(|at| accounts.remove(at).groups).unwrap_or_default();
        accounts.push(Account {
            name: name.into(),
            roles: roles.to_vec(),
            groups,
            credential: random_hex(16)?,
            changed: now(),
            password,
        });
        accounts.sort_by(|a, b| a.name.cmp(&b.name));
        self.save(&accounts)
    }

    /// Replaces the roles of an account and keeps its password. The new
    /// credential ends its sessions, which hold the old roles on a page.
    pub fn set_roles(&self, name: &str, roles: &[Role]) -> Result<bool> {
        let _one = self.one();
        let mut accounts = self.list()?;
        let Some(account) = accounts.iter_mut().find(|a| a.name == name) else {
            return Ok(false);
        };
        account.roles = roles.to_vec();
        account.credential = random_hex(16)?;
        account.changed = now();
        self.save(&accounts)?;
        Ok(true)
    }

    /// Replaces the groups of an account. The new credential ends its
    /// sessions, as new roles do.
    pub fn set_groups(&self, name: &str, groups: &[String]) -> Result<bool> {
        let _one = self.one();
        let mut accounts = self.list()?;
        let Some(account) = accounts.iter_mut().find(|a| a.name == name) else {
            return Ok(false);
        };
        account.groups = groups.to_vec();
        account.groups.sort();
        account.groups.dedup();
        account.credential = random_hex(16)?;
        account.changed = now();
        self.save(&accounts)?;
        Ok(true)
    }

    /// Ends the sessions of every account in a group, after the group changed.
    pub fn end_sessions_of(&self, group: &str) -> Result<()> {
        let _one = self.one();
        let mut accounts = self.list()?;
        for account in accounts
            .iter_mut()
            .filter(|a| a.groups.iter().any(|g| g == group))
        {
            account.credential = random_hex(16)?;
        }
        self.save(&accounts)
    }

    /// Replaces the password of an account and keeps its roles. The new
    /// credential ends every session of the old password.
    ///
    /// Roles and groups are those of the moment of the write, not of the
    /// moment the request came in: a change of them that happened while the
    /// password was hashed stays. An account that is gone by then stays gone.
    pub fn change_password(&self, name: &str, password: &str) -> Result<Account> {
        let password = hashed(password)?;
        let _one = self.one();
        let mut accounts = self.list()?;
        let account = accounts
            .iter_mut()
            .find(|a| a.name == name)
            .ok_or("no such account")?;
        account.password = password;
        account.credential = random_hex(16)?;
        account.changed = now();
        let account = account.clone();
        self.save(&accounts)?;
        Ok(account)
    }

    fn one(&self) -> std::sync::MutexGuard<'_, ()> {
        self.writer
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        let _one = self.one();
        let mut accounts = self.list()?;
        let before = accounts.len();
        accounts.retain(|a| a.name != name);
        self.save(&accounts)?;
        Ok(accounts.len() < before)
    }

    fn save(&self, accounts: &[Account]) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        Ok(file::replace(
            &self.path,
            &serde_json::to_vec_pretty(accounts)?,
            0o600,
        )?)
    }

    /// Returns the account when the password is right. An unknown name costs
    /// the same work as a known one.
    pub fn verify(&self, name: &str, password: &str) -> Result<Option<Account>> {
        let account = self.find(name)?;
        let password = if password.len() > MAX_PASSWORD {
            ""
        } else {
            password
        };
        let Some(account) = account else {
            derive(password, &[0; 16], COST)?;
            return Ok(None);
        };
        let stored = &account.password;
        let salt = unhex(&stored.salt).ok_or("invalid account file")?;
        let expected = unhex(&stored.hash).ok_or("invalid account file")?;
        let found = derive(password, &salt, (stored.n, stored.r, stored.p))?;
        let right = expected.len() == found.len() && memcmp::eq(&expected, &found);
        Ok(right.then_some(account))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Somebody who loses a right cannot get it back by changing their own
    /// password at the same moment: the password change takes a while, and
    /// what it writes must not be the roles from before.
    #[test]
    fn a_password_change_does_not_undo_a_change_of_roles_or_a_removal() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = std::sync::Arc::new(Accounts::open(&dir.path().join("admin")));
        let password = "synthetic-password-1";
        accounts
            .set("eve", &[Role::Editor, Role::Approver], password)
            .unwrap();
        accounts.set("mal", &[Role::Editor], password).unwrap();
        let racing = |name: &'static str| {
            let accounts = accounts.clone();
            std::thread::spawn(move || {
                for round in 0..6 {
                    let _ = accounts.change_password(name, &format!("synthetic-password-{round}x"));
                }
            })
        };
        let threads = [racing("eve"), racing("eve"), racing("mal"), racing("mal")];
        // In the middle of the password changes.
        std::thread::sleep(std::time::Duration::from_millis(250));
        assert!(accounts.set_roles("eve", &[Role::Viewer]).unwrap());
        assert!(accounts.remove("mal").unwrap());
        for thread in threads {
            thread.join().unwrap();
        }
        let eve = accounts.find("eve").unwrap().unwrap();
        assert_eq!(eve.roles, [Role::Viewer]);
        assert!(accounts.find("mal").unwrap().is_none());
        assert!(accounts.change_password("mal", password).is_err());
        assert!(accounts.find("mal").unwrap().is_none());
    }

    #[test]
    fn passwords_are_hashed_and_verified() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::open(&dir.path().join("admin"));
        assert!(accounts.list().unwrap().is_empty());
        let password = "synthetic-password-1";
        accounts.set("ada", &[Role::Editor], password).unwrap();
        accounts.set("ben", &[Role::Approver], password).unwrap();
        let text = fs::read_to_string(dir.path().join("admin/accounts.json")).unwrap();
        assert!(!text.contains(password));
        let list = accounts.list().unwrap();
        assert_ne!(list[0].password.hash, list[1].password.hash);
        let ada = accounts.verify("ada", password).unwrap().unwrap();
        assert!(ada.has(Role::Viewer) && ada.has(Role::Editor) && !ada.has(Role::Approver));
        assert!(accounts.verify("ada", "wrong").unwrap().is_none());
        assert!(accounts.verify("eve", password).unwrap().is_none());
        assert!(accounts.remove("ada").unwrap());
        assert!(!accounts.remove("ada").unwrap());
        assert!(accounts.verify("ada", password).unwrap().is_none());
    }

    #[test]
    fn weak_passwords_and_odd_names_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::open(dir.path());
        let password = "synthetic-password-1";
        for (name, password) in [
            ("", password),
            ("Ada", password),
            ("a b", password),
            ("<b>", password),
            ("ada", "short"),
        ] {
            assert!(accounts.set(name, &[], password).is_err());
        }
    }
}
