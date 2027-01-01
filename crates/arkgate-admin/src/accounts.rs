//! Local accounts. They are managed on the host with `arkgate account`. Only
//! there can the first account with the role admin come from, which then
//! manages accounts in the web UI.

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
    /// A name to show next to the account name. Never used to sign in.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display: String,
    /// A line of text for the other admins. Never used to sign in.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// A disabled account cannot sign in. Its sessions and tokens ended when
    /// it was disabled.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    /// The account may only change its password until it has.
    #[serde(default, skip_serializing_if = "is_false")]
    pub must_change: bool,
    /// Seconds since the epoch, or 0 when an older file did not record it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub created: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_sign_in: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub password_changed: u64,
    password: Hashed,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// An account to make, as the admin typed it.
pub struct Fresh<'a> {
    pub name: &'a str,
    pub roles: &'a [Role],
    pub groups: &'a [String],
    pub display: &'a str,
    pub note: &'a str,
    pub password: &'a str,
    pub must_change: bool,
}

/// What an edit that must not lock everybody out came to.
pub enum Edit {
    Done(Box<Account>),
    Missing,
    /// It would leave no enabled account that holds the role admin.
    LastAdmin,
}

/// Whether nobody could manage accounts any more.
fn locked_out(accounts: &[Account]) -> bool {
    !accounts
        .iter()
        .any(|a| !a.disabled && a.roles.contains(&Role::Admin))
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

/// What the API checks. The list is fixed.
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
    /// See and change the settings that the Settings page lists. A secret,
    /// and a file that holds one, show as "set": neither its path nor what it
    /// holds.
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
    fn blank(name: &str, password: Hashed, stamp: u64) -> Result<Self> {
        Ok(Self {
            name: name.into(),
            roles: Vec::new(),
            groups: Vec::new(),
            credential: random_hex(16)?,
            changed: stamp,
            display: String::new(),
            note: String::new(),
            disabled: false,
            must_change: false,
            created: stamp,
            last_sign_in: 0,
            password_changed: stamp,
            password,
        })
    }

    pub fn has(&self, role: Role) -> bool {
        role.granted_by(&self.roles)
    }
}

/// Says why a name cannot be the name of an account.
pub fn valid_name(name: &str) -> Result<()> {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-_".contains(c);
    if name.is_empty() || name.len() > 64 || !name.chars().all(allowed) {
        return Err("a name uses a-z, 0-9, dot, dash and underscore, at most 64".into());
    }
    Ok(())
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

/// A hold on the accounts file. The file lock ends first.
struct Writing<'a> {
    _file: fs::File,
    _process: std::sync::MutexGuard<'a, ()>,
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
        valid_name(name)?;
        // The slow part comes before the file is read, outside the lock.
        let password = hashed(password)?;
        let _one = self.one()?;
        let mut accounts = self.list()?;
        // A new password or new roles do not take an account out of its
        // groups.
        let old = accounts.iter().position(|a| a.name == name);
        let old = old.map(|at| accounts.remove(at));
        let stamp = now();
        let mut account = match old {
            Some(old) => old,
            None => Account::blank(name, password.clone(), stamp)?,
        };
        account.roles = roles.to_vec();
        account.credential = random_hex(16)?;
        account.changed = stamp;
        account.password = password;
        account.password_changed = stamp;
        account.must_change = false;
        accounts.push(account);
        accounts.sort_by(|a, b| a.name.cmp(&b.name));
        self.save(&accounts)
    }

    /// Replaces the roles of an account and keeps its password. The new
    /// credential ends its sessions, which hold the old roles on a page.
    pub fn set_roles(&self, name: &str, roles: &[Role]) -> Result<bool> {
        let _one = self.one()?;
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
        let _one = self.one()?;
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

    /// Takes the name of a group out of every account, and gives each of them
    /// a new credential. For a group that is removed or made: a name that
    /// no group holds must not come back with the permissions of a later
    /// group of the same name.
    pub fn drop_group(&self, group: &str) -> Result<usize> {
        let _one = self.one()?;
        let mut accounts = self.list()?;
        let mut touched = 0;
        for account in accounts
            .iter_mut()
            .filter(|a| a.groups.iter().any(|g| g == group))
        {
            account.groups.retain(|g| g != group);
            account.credential = random_hex(16)?;
            account.changed = now();
            touched += 1;
        }
        if touched > 0 {
            self.save(&accounts)?;
        }
        Ok(touched)
    }

    /// Ends the sessions of every account in a group, after the group changed.
    pub fn end_sessions_of(&self, group: &str) -> Result<()> {
        let _one = self.one()?;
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
        self.replace_password(name, password, false)
    }

    /// The same for an admin who sets a password for somebody else, who may
    /// then have to choose a new one at the next sign-in.
    pub fn replace_password(
        &self,
        name: &str,
        password: &str,
        must_change: bool,
    ) -> Result<Account> {
        let password = hashed(password)?;
        let _one = self.one()?;
        let mut accounts = self.list()?;
        let account = accounts
            .iter_mut()
            .find(|a| a.name == name)
            .ok_or("no such account")?;
        account.password = password;
        account.credential = random_hex(16)?;
        account.changed = now();
        account.password_changed = account.changed;
        account.must_change = must_change;
        let account = account.clone();
        self.save(&accounts)?;
        Ok(account)
    }

    /// Makes an account with a profile. `Ok(None)` when the name is taken.
    pub fn create(&self, new: &Fresh, most: usize) -> Result<Option<Account>> {
        let name = new.name;
        valid_name(name)?;
        let password = hashed(new.password)?;
        let _one = self.one()?;
        let mut accounts = self.list()?;
        if accounts.iter().any(|a| a.name == name) {
            return Ok(None);
        }
        if accounts.len() >= most {
            return Err(format!("There are at most {most} local accounts.").into());
        }
        let mut account = Account::blank(name, password, now())?;
        account.roles = new.roles.to_vec();
        account.groups = new.groups.to_vec();
        account.groups.sort();
        account.groups.dedup();
        account.display = new.display.into();
        account.note = new.note.into();
        account.must_change = new.must_change;
        accounts.push(account.clone());
        accounts.sort_by(|a, b| a.name.cmp(&b.name));
        self.save(&accounts)?;
        Ok(Some(account))
    }

    /// Changes one account under the lock. A change that would leave nobody
    /// who can manage accounts is not made.
    pub fn edit(
        &self,
        name: &str,
        change: impl FnOnce(&mut Account) -> Result<()>,
    ) -> Result<Edit> {
        let _one = self.one()?;
        let mut accounts = self.list()?;
        let was_open = !locked_out(&accounts);
        let Some(account) = accounts.iter_mut().find(|a| a.name == name) else {
            return Ok(Edit::Missing);
        };
        change(account)?;
        let account = account.clone();
        if was_open && locked_out(&accounts) {
            return Ok(Edit::LastAdmin);
        }
        self.save(&accounts)?;
        Ok(Edit::Done(Box::new(account)))
    }

    /// Removes an account unless it is the last that can manage accounts.
    pub fn remove_guarded(&self, name: &str) -> Result<Edit> {
        let _one = self.one()?;
        let mut accounts = self.list()?;
        let was_open = !locked_out(&accounts);
        let Some(at) = accounts.iter().position(|a| a.name == name) else {
            return Ok(Edit::Missing);
        };
        let gone = accounts.remove(at);
        if was_open && locked_out(&accounts) {
            return Ok(Edit::LastAdmin);
        }
        self.save(&accounts)?;
        Ok(Edit::Done(Box::new(gone)))
    }

    /// Notes a sign-in. A failure to write it does not stop the sign-in.
    pub fn signed_in(&self, name: &str) {
        let _ = self.edit(name, |account| {
            account.last_sign_in = now();
            Ok(())
        });
    }

    /// The right to change the file: the lock of this process, and a lock
    /// on a file for every other admin process that uses the directory. A
    /// change reads the file after it holds both, so it never writes back a
    /// list that another process or thread has changed since.
    fn one(&self) -> Result<Writing<'_>> {
        let process = self
            .writer
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let file = crate::cluster::lock_file(
            &self.path.with_extension("lock"),
            true,
            std::time::Duration::from_secs(20),
        )?;
        Ok(Writing {
            _file: file,
            _process: process,
        })
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        let _one = self.one()?;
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

    fn switch(off: bool) -> impl FnOnce(&mut Account) -> Result<()> {
        move |account| {
            account.disabled = off;
            Ok(())
        }
    }

    fn demote(account: &mut Account) -> Result<()> {
        account.roles = vec![Role::Editor];
        Ok(())
    }

    /// The last enabled admin stays, whichever way the change is asked for,
    /// and two admins that switch each other off at the same moment cannot
    /// both succeed.
    #[test]
    fn the_last_account_that_manages_accounts_stays_whatever_the_change() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = std::sync::Arc::new(Accounts::open(&dir.path().join("admin")));
        let password = "synthetic-password-1";
        accounts.set("root", &[Role::Admin], password).unwrap();
        accounts.set("view", &[Role::Viewer], password).unwrap();
        let last = |edit: Edit| matches!(edit, Edit::LastAdmin);
        assert!(last(accounts.edit("root", switch(true)).unwrap()));
        assert!(last(accounts.edit("root", demote).unwrap()));
        assert!(last(accounts.remove_guarded("root").unwrap()));
        let root = accounts.find("root").unwrap().unwrap();
        assert!(!root.disabled && root.roles == [Role::Admin]);
        // An account that is no admin changes freely.
        assert!(matches!(
            accounts.edit("view", switch(true)).unwrap(),
            Edit::Done(_)
        ));
        // A disabled admin does not count as one that stays.
        accounts.set("two", &[Role::Admin], password).unwrap();
        assert!(matches!(
            accounts.edit("two", switch(true)).unwrap(),
            Edit::Done(_)
        ));
        assert!(last(accounts.remove_guarded("root").unwrap()));
        assert!(matches!(
            accounts.edit("two", switch(false)).unwrap(),
            Edit::Done(_)
        ));
        for round in 0..20 {
            let (a, b) = (accounts.clone(), accounts.clone());
            let one = std::thread::spawn(move || a.edit("root", switch(true)));
            let two = std::thread::spawn(move || b.edit("two", switch(true)));
            let done = [one.join().unwrap().unwrap(), two.join().unwrap().unwrap()]
                .iter()
                .filter(|edit| matches!(edit, Edit::Done(_)))
                .count();
            assert_eq!(done, 1, "round {round}");
            let list = accounts.list().unwrap();
            assert_eq!(
                list.iter()
                    .filter(|a| !a.disabled && a.roles.contains(&Role::Admin))
                    .count(),
                1
            );
            for name in ["root", "two"] {
                accounts.edit(name, switch(false)).unwrap();
            }
        }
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
