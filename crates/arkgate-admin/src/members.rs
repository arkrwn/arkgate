//! Members: the part of the admin API that manages people. It builds on the
//! accounts, groups, sessions and tokens that exist and adds what a team
//! product needs around them: disable and enable, a profile, group
//! membership as its own operation, what an account may do and why, the
//! sessions and tokens of somebody else, and a reference of the roles. See
//!
//! Every endpoint checks the permission before it reads the body, validates
//! strictly, asks for the password of the admin, and writes the audit entry
//! before it changes anything. Nobody acts on their own account here, except
//! for their own profile text, and the last enabled account that can manage
//! accounts stays.

use super::{Answer, Api, Caller, Reply, Request, body, failed};
use crate::{
    Result,
    accounts::{Account, Edit, Fresh, MAX_PASSWORD, MIN_PASSWORD, Permission, Role, valid_name},
    cluster::Shared,
    groups::{Group, MAX_GROUPS},
    now, random_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;

type Done<T> = std::result::Result<T, Reply>;

/// Local accounts that the web UI can make.
pub(super) const MAX_ACCOUNTS: usize = 1000;
/// Identities of a sign-in provider that are remembered.
const MAX_REMOTES: usize = 2000;
const MAX_DISPLAY: usize = 64;
const MAX_NOTE: usize = 280;
/// Accounts that one request can add to a group or take out of it.
const MAX_NAMES: usize = 50;
/// Lines of the audit log that one member page shows.
const AUDIT_LINES: usize = 20;
/// Lines of the audit log that are looked through for them.
const AUDIT_LOOK: usize = 2000;

const LAST_ADMIN: &str = "This is the last enabled account that can manage accounts. \
Make another account an admin first.";
const SELF_ONLY_PROFILE: &str =
    "Another admin has to change your account. Your own password is in your profile.";

/// An identity that signed in through the sign-in provider. It has no
/// password here, and its roles and groups come from the provider at each
/// sign-in. The file only remembers the identity, so that an admin can see
/// it, write a note on it and disable it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Remote {
    pub name: String,
    #[serde(default)]
    pub display: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub disabled: bool,
    pub first_seen: u64,
    pub last_sign_in: u64,
    /// As of the last sign-in.
    #[serde(default)]
    pub roles: Vec<Role>,
    #[serde(default)]
    pub groups: Vec<String>,
}

/// The identities of the sign-in provider, as a table that every admin
/// process reads under its lock before it decides and changes only by
/// reading, changing and replacing it under that lock. This holds with and
/// without `shared-state`: one code path.
pub(super) struct Remotes {
    table: Shared<Vec<Remote>>,
}

fn decode(bytes: &[u8]) -> Result<Vec<Remote>> {
    Ok(serde_json::from_slice(bytes)?)
}

#[allow(clippy::ptr_arg)]
fn encode(entries: &Vec<Remote>) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec_pretty(entries)?)
}

impl Remotes {
    pub(super) fn open(state: &Path) -> Result<Self> {
        let table = Shared::open(state, "remote-members", 8 << 20, decode, encode);
        // A file that cannot be read stops the start.
        table.peek(|_| ())?;
        Ok(Self { table })
    }

    pub(super) fn list(&self) -> Result<Vec<Remote>> {
        self.table.peek(|entries| entries.clone())
    }

    pub(super) fn find(&self, name: &str) -> Result<Option<Remote>> {
        self.table
            .peek(|entries| entries.iter().find(|r| r.name == name).cloned())
    }

    /// Whether a session of this identity must end. A table that cannot be
    /// read counts as disabled.
    pub(super) fn is_disabled(&self, name: &str) -> bool {
        self.table
            .peek(|entries| entries.iter().any(|r| r.name == name && r.disabled))
            .unwrap_or(true)
    }

    /// Notes a sign-in. `Ok(false)` when the identity is disabled, and then
    /// nothing changes.
    pub(super) fn seen(&self, name: &str, roles: &[Role], groups: &[String]) -> Result<bool> {
        let stamp = now();
        let mut roles = roles.to_vec();
        roles.dedup();
        let mut groups = groups.to_vec();
        groups.truncate(MAX_GROUPS);
        let done = self.table.change(|next| {
            if let Some(found) = next.iter_mut().find(|r| r.name == name) {
                if found.disabled {
                    return (Ok(false), false);
                }
                found.last_sign_in = stamp;
                found.roles = roles;
                found.groups = groups;
                return (Ok(true), true);
            }
            if next.len() >= MAX_REMOTES {
                // The oldest identity without a note or a name goes.
                let oldest = next
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| !r.disabled && r.display.is_empty() && r.note.is_empty())
                    .min_by_key(|(_, r)| r.last_sign_in)
                    .map(|(at, _)| at);
                match oldest {
                    Some(at) => {
                        next.remove(at);
                    }
                    None => return (Err("too many identities of the sign-in provider"), false),
                }
            }
            next.push(Remote {
                name: name.into(),
                display: String::new(),
                note: String::new(),
                disabled: false,
                first_seen: stamp,
                last_sign_in: stamp,
                roles,
                groups,
            });
            (Ok(true), true)
        })?;
        Ok(done?)
    }

    fn edit(&self, name: &str, change: impl FnOnce(&mut Remote)) -> Result<Option<Remote>> {
        self.table.change(|next| {
            let Some(found) = next.iter_mut().find(|r| r.name == name) else {
                return (None, false);
            };
            change(found);
            (Some(found.clone()), true)
        })
    }
}

/// One person, local or from the sign-in provider.
enum Who {
    Local(Account),
    Remote(Remote),
}

/// The fields of every change to a member. Each action takes some of them
/// and refuses the rest.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    /// The password of the admin who asks.
    password: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    display: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    roles: Option<Vec<Role>>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    new_password: Option<String>,
    #[serde(default)]
    must_change: Option<bool>,
    #[serde(default)]
    id: Option<String>,
}

impl Change {
    /// The names of the fields that are set, besides the password.
    fn set(&self) -> Vec<&'static str> {
        let fields = [
            ("name", !self.name.is_empty()),
            ("display", self.display.is_some()),
            ("note", self.note.is_some()),
            ("roles", self.roles.is_some()),
            ("groups", self.groups.is_some()),
            ("new_password", self.new_password.is_some()),
            ("must_change", self.must_change.is_some()),
            ("id", self.id.is_some()),
        ];
        fields
            .into_iter()
            .filter(|(_, set)| *set)
            .map(|(name, _)| name)
            .collect()
    }

    /// An error when a field is set that this action does not take.
    fn only(&self, allowed: &[&str]) -> Done<()> {
        if self.set().iter().all(|field| allowed.contains(field)) {
            Ok(())
        } else {
            Err(Reply::error(422, "This change takes other fields."))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Names {
    password: String,
    names: Vec<String>,
}

pub(super) fn unavailable(error: Box<dyn std::error::Error + Send + Sync>) -> Reply {
    eprintln!("admin: the session table failed: {error}");
    Reply::error(
        503,
        "The sessions could not be changed. Try again in a moment.",
    )
}

fn invalid<T>(message: &str) -> Done<T> {
    Err(Reply::error(422, message))
}

/// Text for a profile: bounded, one line, and nothing that changes the
/// direction of the text around it.
fn text(value: &str, most: usize, what: &str) -> Done<String> {
    let value = value.trim();
    let bad = |c: char| {
        c.is_control()
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
    };
    if value.chars().count() > most || value.chars().any(bad) {
        return invalid(&format!(
            "{what} is at most {most} characters on one line, without control characters."
        ));
    }
    Ok(value.to_string())
}

/// A name in a path or a body that could name a member. Anything else is
/// not found, so a path cannot carry odd text into a message or a log.
fn member_name(name: &str) -> bool {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-_:".contains(c);
    !name.is_empty() && name.len() <= 80 && name.chars().all(allowed)
}

fn grant(known: &[Group], roles: &[Role], groups: &[String]) -> Vec<Permission> {
    let added: Vec<Permission> = known
        .iter()
        .filter(|group| groups.contains(&group.name))
        .flat_map(|group| group.permissions.clone())
        .collect();
    Permission::with(roles, &added)
}

/// Why an account holds each permission: every role and group that gives it.
fn reasons(known: &[Group], roles: &[Role], groups: &[String]) -> Vec<Value> {
    let mut rows = Vec::new();
    for permission in Permission::ALL {
        let mut sources = Vec::new();
        if permission == Permission::Read {
            sources.push(json!({"kind":"all","name":"every account"}));
        }
        for role in roles {
            if role.permissions().contains(&permission) {
                sources.push(json!({"kind":"role","name":role.to_string()}));
            }
        }
        for group in known.iter().filter(|g| groups.contains(&g.name)) {
            if group.permissions.contains(&permission) {
                sources.push(json!({"kind":"group","name":group.name}));
            }
        }
        if !sources.is_empty() {
            rows.push(json!({"permission":permission,"sources":sources}));
        }
    }
    rows
}

/// What each permission means and where it sits in the matrix of the web
/// UI. The match has no catch-all arm, so a new permission does not compile
/// until it is described here.
fn describe(permission: Permission) -> (&'static str, &'static str, bool) {
    match permission {
        Permission::Read => (
            "Read",
            "See the overview, events, analytics, policy, versions, proposals and the audit log. Every account has it.",
            false,
        ),
        Permission::Propose => (
            "Propose",
            "Check a policy and propose a change. A second person has to approve it.",
            true,
        ),
        Permission::Approve => (
            "Approve",
            "Approve or reject the change of somebody else. Nobody approves their own change.",
            true,
        ),
        Permission::Notify => (
            "Notify",
            "Create, change, test and remove webhooks and alerts.",
            true,
        ),
        Permission::Settings => (
            "Settings",
            "Read the settings of the process and change the ones that can be changed at run time. Lowering the days of history deletes stored data. Secrets are never shown.",
            true,
        ),
        Permission::Accounts => (
            "Accounts",
            "Create, change, disable and remove members and groups, and end their sessions and tokens. Only the built-in role admin holds it.",
            false,
        ),
    }
}

fn role_summary(role: Role) -> &'static str {
    match role {
        Role::Viewer => {
            "Reads the overview, events, analytics, policy, versions, proposals and the audit log."
        }
        Role::Editor => "Checks a policy and proposes a change. Cannot approve it.",
        Role::Approver => "Approves or rejects the change of somebody else. Cannot propose.",
        Role::Admin => {
            "Manages members, groups, webhooks and alerts, reads the settings and changes the ones that can be changed at run time. Neither proposes nor approves."
        }
    }
}

/// The areas of the matrix and the permission in each cell.
type Cells = [(&'static str, Option<Permission>); 4];
const MATRIX: [(&str, &str, Cells); 6] = [
    (
        "policy",
        "Policy and flows",
        [
            ("view", Some(Permission::Read)),
            ("propose", Some(Permission::Propose)),
            ("approve", Some(Permission::Approve)),
            ("manage", None),
        ],
    ),
    (
        "analytics",
        "Analytics and events",
        [
            ("view", Some(Permission::Read)),
            ("propose", None),
            ("approve", None),
            ("manage", None),
        ],
    ),
    (
        "audit",
        "Audit log",
        [
            ("view", Some(Permission::Read)),
            ("propose", None),
            ("approve", None),
            ("manage", None),
        ],
    ),
    (
        "notifications",
        "Webhooks and alerts",
        [
            ("view", None),
            ("propose", None),
            ("approve", None),
            ("manage", Some(Permission::Notify)),
        ],
    ),
    (
        "settings",
        "Process settings (read, and change at run time)",
        [
            ("view", Some(Permission::Settings)),
            ("propose", None),
            ("approve", None),
            ("manage", None),
        ],
    ),
    (
        "people",
        "Members and groups",
        [
            ("view", None),
            ("propose", None),
            ("approve", None),
            ("manage", Some(Permission::Accounts)),
        ],
    ),
];

fn method(who: &Who) -> &'static str {
    match who {
        Who::Local(_) => "password",
        Who::Remote(_) => "oidc",
    }
}

impl Api {
    /// The permission comes before the body, and only an account with a
    /// password of its own can change people.
    fn gate(&self, caller: &Caller<'_>) -> Done<()> {
        caller.needs(Permission::Accounts, "Only an admin can manage members.")?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change members.";
            return Err(Reply::error(403, message));
        }
        Ok(())
    }

    fn who(&self, name: &str) -> Done<Who> {
        if !member_name(name) {
            return Err(Reply::error(404, "Not found."));
        }
        if let Some(account) = self.accounts.find(name).map_err(failed)? {
            return Ok(Who::Local(account));
        }
        match self.remotes.find(name).map_err(failed)? {
            Some(remote) => Ok(Who::Remote(remote)),
            None => Err(Reply::error(404, "Not found.")),
        }
    }

    fn enabled_admins(&self, accounts: &[Account]) -> usize {
        accounts
            .iter()
            .filter(|a| !a.disabled && a.roles.contains(&Role::Admin))
            .count()
    }

    fn row(&self, known: &[Group], who: &Who, caller: &str) -> Value {
        let (name, display, roles, groups, disabled, last) = match who {
            Who::Local(a) => (
                &a.name,
                &a.display,
                &a.roles,
                &a.groups,
                a.disabled,
                a.last_sign_in,
            ),
            Who::Remote(r) => (
                &r.name,
                &r.display,
                &r.roles,
                &r.groups,
                r.disabled,
                r.last_sign_in,
            ),
        };
        let credential = match who {
            Who::Local(a) => a.credential.as_str(),
            Who::Remote(_) => "",
        };
        let open = self.sessions.of_other(name, credential, now()).len();
        json!({
            "name": name, "display": display, "method": method(who),
            "roles": roles, "groups": groups,
            "permissions": grant(known, roles, groups),
            "disabled": disabled, "last_sign_in": last, "sessions": open,
            "must_change": matches!(who, Who::Local(a) if a.must_change),
            "you": name == caller,
        })
    }

    pub(super) fn members_list(&self, caller: &Caller<'_>) -> Answer {
        caller.needs(Permission::Accounts, "Only an admin can see the members.")?;
        let known = self.groups.list().map_err(failed)?;
        let accounts = self.accounts.list().map_err(failed)?;
        let admins = self.enabled_admins(&accounts);
        let mut rows: Vec<Value> = accounts
            .into_iter()
            .map(|a| self.row(&known, &Who::Local(a), &caller.name))
            .collect();
        rows.extend(
            self.remotes
                .list()
                .map_err(failed)?
                .into_iter()
                .map(|r| self.row(&known, &Who::Remote(r), &caller.name)),
        );
        Ok(Reply::new(
            200,
            json!({"members": rows, "enabled_admins": admins,
                "limits": {"accounts": MAX_ACCOUNTS, "display": MAX_DISPLAY, "note": MAX_NOTE,
                    "groups": MAX_GROUPS, "names": MAX_NAMES,
                    "password": [MIN_PASSWORD, MAX_PASSWORD]}}),
        ))
    }

    pub(super) fn member_detail(&self, caller: &Caller<'_>, name: &str) -> Answer {
        caller.needs(Permission::Accounts, "Only an admin can see the members.")?;
        let who = self.who(name)?;
        let known = self.groups.list().map_err(failed)?;
        let accounts = self.accounts.list().map_err(failed)?;
        let last_admin = matches!(&who, Who::Local(a)
            if !a.disabled && a.roles.contains(&Role::Admin) && self.enabled_admins(&accounts) == 1);
        let (roles, groups) = match &who {
            Who::Local(a) => (&a.roles, &a.groups),
            Who::Remote(r) => (&r.roles, &r.groups),
        };
        let mut member = self.row(&known, &who, &caller.name);
        member["permissions"] = json!(reasons(&known, roles, groups));
        member["last_admin"] = json!(last_admin);
        match &who {
            Who::Local(a) => {
                member["note"] = json!(a.note);
                member["created"] = json!(a.created);
                member["password_changed"] = json!(a.password_changed);
                member["changed"] = json!(a.changed);
            }
            Who::Remote(r) => {
                member["note"] = json!(r.note);
                member["created"] = json!(r.first_seen);
            }
        }
        let (credential, tokens) = match &who {
            Who::Local(a) => (
                a.credential.as_str(),
                self.tokens_of(&a.name, &a.credential)?,
            ),
            Who::Remote(_) => ("", Vec::new()),
        };
        let sessions = self.sessions.of_other(name, credential, now());
        let audit: Vec<_> = self
            .journal
            .latest(AUDIT_LOOK)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.who == name || e.target == name)
            .take(AUDIT_LINES)
            .collect();
        Ok(Reply::new(
            200,
            json!({"member": member, "sessions": sessions, "tokens": tokens, "audit": audit}),
        ))
    }

    /// The roles and permissions as the server uses them.
    pub(super) fn roles_reference(&self) -> Answer {
        let roles: Vec<Value> = [Role::Viewer, Role::Editor, Role::Approver, Role::Admin]
            .into_iter()
            .map(|role| {
                json!({"name":role.to_string(),"summary":role_summary(role),
                    "permissions":Permission::of(&[role])})
            })
            .collect();
        let permissions: Vec<Value> = Permission::ALL
            .into_iter()
            .map(|p| {
                let (label, summary, assignable) = describe(p);
                json!({"id":p,"label":label,"summary":summary,"group":assignable})
            })
            .collect();
        let matrix: Vec<Value> = MATRIX
            .iter()
            .map(|(id, label, cells)| {
                let cells: serde_json::Map<String, Value> = cells
                    .iter()
                    .map(|(action, p)| ((*action).to_string(), json!(p)))
                    .collect();
                json!({"id":id,"label":label,"cells":cells})
            })
            .collect();
        Ok(Reply::new(
            200,
            json!({"roles":roles,"permissions":permissions,"matrix":matrix,
                "actions":["view","propose","approve","manage"]}),
        ))
    }

    /// The members of a group and what it gives.
    pub(super) fn group_detail(&self, caller: &Caller<'_>, name: &str) -> Answer {
        caller.needs(Permission::Accounts, "Only an admin can see the groups.")?;
        let role = Role::parse(name);
        let own = self
            .groups
            .list()
            .map_err(failed)?
            .into_iter()
            .find(|g| g.name == name);
        let (permissions, changed) = match (&role, &own) {
            (Some(role), _) => (Permission::of(&[*role]), 0),
            (None, Some(group)) => (group.permissions.clone(), group.changed),
            (None, None) => return Err(Reply::error(404, "Not found.")),
        };
        let in_group = |roles: &[Role], groups: &[String]| match role {
            Some(role) => roles.contains(&role),
            None => groups.iter().any(|g| g == name),
        };
        let mut members = Vec::new();
        for a in self.accounts.list().map_err(failed)? {
            if in_group(&a.roles, &a.groups) {
                members.push(json!({"name":a.name,"display":a.display,"method":"password","disabled":a.disabled}));
            }
        }
        for r in self.remotes.list().map_err(failed)? {
            if in_group(&r.roles, &r.groups) {
                members.push(json!({"name":r.name,"display":r.display,"method":"oidc","disabled":r.disabled}));
            }
        }
        Ok(Reply::new(
            200,
            json!({"name":name,"built_in":role.is_some(),"permissions":permissions,
                "changed":changed,"members":members}),
        ))
    }

    /// A password that is wrong is an entry in the log and a refusal.
    fn confirm(&self, caller: &Caller<'_>, password: &str, target: &str) -> Done<()> {
        if self.proves(caller, password)? {
            return Ok(());
        }
        self.journal
            .write(
                &caller.name,
                Some(caller.peer),
                "member-change-failed",
                target,
                "",
            )
            .map_err(failed)?;
        Err(Reply::error(403, "Your password is wrong."))
    }

    /// One rule for every change that the intent entry came before: when the
    /// change is then refused or fails (a guard, a table, a write), a second
    /// entry `change-refused` names the action and the reason, so the log
    /// never shows a change that did not happen without saying so.
    pub(super) fn refused_after(
        &self,
        caller: &Caller<'_>,
        action: &str,
        name: &str,
        reply: &Reply,
    ) {
        let why = reply.body["error"].as_str().unwrap_or("refused");
        let why = if reply.status >= 500 { "failed" } else { why };
        let detail = format!("{action}: {why}");
        // The log that cannot be written is already in the answer.
        let _ = self.write(caller, "change-refused", name, &detail);
    }

    /// `refused_after` for a result: an error is noted, and passed on.
    pub(super) fn after<T>(
        &self,
        caller: &Caller<'_>,
        action: &str,
        name: &str,
        result: Done<T>,
    ) -> Done<T> {
        if let Err(reply) = &result {
            self.refused_after(caller, action, name, reply);
        }
        result
    }

    /// The entry of intent of a member change, and a note that it was made.
    fn intent(
        &self,
        wrote: &std::cell::Cell<bool>,
        caller: &Caller<'_>,
        action: &str,
        name: &str,
        detail: &str,
    ) -> Done<()> {
        self.write(caller, action, name, detail)?;
        wrote.set(true);
        Ok(())
    }

    fn edit_local(
        &self,
        name: &str,
        change: impl FnOnce(&mut Account) -> Result<()>,
    ) -> Done<Account> {
        match self.accounts.edit(name, change).map_err(failed)? {
            Edit::Done(account) => Ok(*account),
            Edit::Missing => Err(Reply::error(404, "Not found.")),
            Edit::LastAdmin => Err(Reply::error(409, LAST_ADMIN)),
        }
    }

    fn known_groups(&self, groups: &[String]) -> Done<()> {
        let known = self.groups.list().map_err(failed)?;
        let unknown = |name: &String| !known.iter().any(|group| &group.name == name);
        if groups.len() > MAX_GROUPS || groups.iter().any(unknown) {
            return invalid("An account can only be in groups that exist.");
        }
        Ok(())
    }

    /// Ends every session of a member in the table that all processes use.
    /// A table that fails is an error, never "0 ended".
    fn end_all(&self, name: &str) -> Done<usize> {
        self.sessions.end_all_of(name).map_err(unavailable)
    }

    pub(super) fn write(
        &self,
        caller: &Caller<'_>,
        action: &str,
        target: &str,
        detail: &str,
    ) -> Done<()> {
        self.journal
            .write(&caller.name, Some(caller.peer), action, target, detail)
            .map_err(failed)
    }

    pub(super) fn members_create(&self, request: &Request, caller: &Caller<'_>) -> Answer {
        self.gate(caller)?;
        let change: Change = body(request)?;
        change.only(&[
            "name",
            "display",
            "note",
            "roles",
            "groups",
            "new_password",
            "must_change",
        ])?;
        let name = change.name.as_str();
        if valid_name(name).is_err() {
            return invalid("A name uses a-z, 0-9, dot, dash and underscore, at most 64.");
        }
        if name == caller.name {
            return Err(Reply::error(403, SELF_ONLY_PROFILE));
        }
        let (Some(roles), Some(password)) =
            (change.roles.as_deref(), change.new_password.as_deref())
        else {
            return invalid("A new member needs a name, roles and a password.");
        };
        if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&password.len()) {
            return invalid(&format!(
                "A password has {MIN_PASSWORD} to {MAX_PASSWORD} bytes."
            ));
        }
        let display = text(
            change.display.as_deref().unwrap_or(""),
            MAX_DISPLAY,
            "A display name",
        )?;
        let note = text(change.note.as_deref().unwrap_or(""), MAX_NOTE, "A note")?;
        let groups = change.groups.clone().unwrap_or_default();
        self.known_groups(&groups)?;
        let mut roles = roles.to_vec();
        roles.sort_by_key(|r| r.to_string());
        roles.dedup();
        if self.accounts.find(name).map_err(failed)?.is_some()
            || self.remotes.find(name).map_err(failed)?.is_some()
        {
            return Err(Reply::error(409, "A member with this name exists."));
        }
        self.confirm(caller, &change.password, name)?;
        let force = change.must_change.unwrap_or(false);
        let mut detail: Vec<String> = roles.iter().map(ToString::to_string).collect();
        detail.extend(groups.iter().map(|g| format!("group {g}")));
        if force {
            detail.push("must change the password at the first sign-in".into());
        }
        self.write(caller, "member-create", name, &detail.join(", "))?;
        let fresh = Fresh {
            name,
            roles: &roles,
            groups: &groups,
            display: &display,
            note: &note,
            password,
            must_change: force,
        };
        let made = match self.accounts.create(&fresh, MAX_ACCOUNTS) {
            Ok(Some(_)) => Ok(Reply::new(200, json!({}))),
            Ok(None) => Err(Reply::error(409, "A member with this name exists.")),
            Err(error) => invalid(&error.to_string()),
        };
        self.after(caller, "member-create", name, made)
    }

    pub(super) fn member_change(
        &self,
        request: &Request,
        caller: &Caller<'_>,
        name: &str,
        action: &str,
    ) -> Answer {
        let wrote = std::cell::Cell::new(false);
        let answer = self.member_changing(request, caller, name, action, &wrote);
        // The entry of intent is out: a refusal after it is noted too.
        if let (Err(reply), true) = (&answer, wrote.get()) {
            self.refused_after(caller, action, name, reply);
        }
        answer
    }

    fn member_changing(
        &self,
        request: &Request,
        caller: &Caller<'_>,
        name: &str,
        action: &str,
        wrote: &std::cell::Cell<bool>,
    ) -> Answer {
        self.gate(caller)?;
        let change: Change = body(request)?;
        if !member_name(name) {
            return Err(Reply::error(404, "Not found."));
        }
        // Nobody adds to their own rights or switches themselves off. Their
        // own profile text is theirs to write.
        if name == caller.name && action != "profile" {
            return Err(Reply::error(403, SELF_ONLY_PROFILE));
        }
        let who = self.who(name)?;
        let remote = matches!(who, Who::Remote(_));
        let local_only = || {
            Reply::error(
                409,
                "The sign-in provider decides this for an identity that it manages. Disable it instead.",
            )
        };
        match action {
            "profile" => {
                change.only(&["display", "note"])?;
                if change.display.is_none() && change.note.is_none() {
                    return invalid("Give a display name or a note.");
                }
                let display = change
                    .display
                    .as_deref()
                    .map(|d| text(d, MAX_DISPLAY, "A display name"));
                let note = change.note.as_deref().map(|n| text(n, MAX_NOTE, "A note"));
                let (display, note) = (display.transpose()?, note.transpose()?);
                self.confirm(caller, &change.password, name)?;
                let mut fields = Vec::new();
                if display.is_some() {
                    fields.push("display name");
                }
                if note.is_some() {
                    fields.push("note");
                }
                self.intent(wrote, caller, "member-profile", name, &fields.join(" and "))?;
                match who {
                    Who::Local(_) => {
                        self.edit_local(name, |a| {
                            if let Some(display) = display {
                                a.display = display;
                            }
                            if let Some(note) = note {
                                a.note = note;
                            }
                            Ok(())
                        })?;
                    }
                    Who::Remote(_) => {
                        self.remotes
                            .edit(name, |r| {
                                if let Some(display) = display {
                                    r.display = display;
                                }
                                if let Some(note) = note {
                                    r.note = note;
                                }
                            })
                            .map_err(failed)?;
                    }
                }
            }
            "disable" | "enable" => {
                change.only(&[])?;
                let disabled = match &who {
                    Who::Local(a) => a.disabled,
                    Who::Remote(r) => r.disabled,
                };
                if (action == "disable") == disabled {
                    let message = if disabled {
                        "This member is disabled already."
                    } else {
                        "This member is enabled already."
                    };
                    return Err(Reply::error(409, message));
                }
                self.confirm(caller, &change.password, name)?;
                self.intent(wrote, caller, &format!("member-{action}"), name, "")?;
                let off = action == "disable";
                match who {
                    Who::Local(_) => {
                        // A new credential ends the sessions and the tokens
                        // of the old one, also when the account comes back.
                        self.edit_local(name, |a| {
                            a.disabled = off;
                            a.credential = random_hex(16)?;
                            a.changed = now();
                            Ok(())
                        })?;
                    }
                    Who::Remote(_) => {
                        self.remotes
                            .edit(name, |r| r.disabled = off)
                            .map_err(failed)?;
                    }
                }
                if off {
                    self.end_all(name)?;
                }
            }
            "force-change" => {
                change.only(&[])?;
                if remote {
                    return Err(local_only());
                }
                self.confirm(caller, &change.password, name)?;
                self.intent(wrote, caller, "member-force-change", name, "")?;
                self.edit_local(name, |a| {
                    a.must_change = true;
                    a.credential = random_hex(16)?;
                    a.changed = now();
                    Ok(())
                })?;
                self.end_all(name)?;
            }
            "reset-password" => {
                change.only(&["new_password", "must_change"])?;
                if remote {
                    return Err(local_only());
                }
                let Some(new) = change.new_password.as_deref() else {
                    return invalid("Give the new password.");
                };
                if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&new.len()) {
                    return invalid(&format!(
                        "A password has {MIN_PASSWORD} to {MAX_PASSWORD} bytes."
                    ));
                }
                self.confirm(caller, &change.password, name)?;
                // Whoever sets a password for somebody else knows it, so the
                // person chooses another one unless the admin says no.
                let force = change.must_change.unwrap_or(true);
                let detail = if force {
                    "must change it at the next sign-in"
                } else {
                    ""
                };
                self.intent(wrote, caller, "member-reset-password", name, detail)?;
                self.accounts
                    .replace_password(name, new, force)
                    .map_err(|error| Reply::error(422, &error.to_string()))?;
                self.end_all(name)?;
            }
            "roles" => {
                change.only(&["roles", "groups"])?;
                if remote {
                    return Err(local_only());
                }
                let Some(roles) = change.roles.as_deref() else {
                    return invalid("Give the roles.");
                };
                let mut roles = roles.to_vec();
                roles.sort_by_key(|r| r.to_string());
                roles.dedup();
                if let Some(groups) = change.groups.as_deref() {
                    self.known_groups(groups)?;
                }
                if let Who::Local(a) = &who
                    && a.roles.contains(&Role::Admin)
                    && !roles.contains(&Role::Admin)
                    && !a.disabled
                {
                    // The guard below is the one that counts. This one gives
                    // the answer before the password is asked.
                    let accounts = self.accounts.list().map_err(failed)?;
                    if self.enabled_admins(&accounts) <= 1 {
                        return Err(Reply::error(409, LAST_ADMIN));
                    }
                }
                self.confirm(caller, &change.password, name)?;
                let mut detail: Vec<String> = roles.iter().map(ToString::to_string).collect();
                detail.extend(
                    change
                        .groups
                        .iter()
                        .flatten()
                        .map(|group| format!("group {group}")),
                );
                self.intent(wrote, caller, "member-roles", name, &detail.join(", "))?;
                let groups = change.groups.clone();
                self.edit_local(name, |a| {
                    a.roles = roles;
                    if let Some(mut groups) = groups {
                        groups.sort();
                        groups.dedup();
                        a.groups = groups;
                    }
                    a.credential = random_hex(16)?;
                    a.changed = now();
                    Ok(())
                })?;
                self.end_all(name)?;
            }
            "remove" => {
                change.only(&[])?;
                if remote {
                    return Err(local_only());
                }
                if let Who::Local(a) = &who
                    && !a.disabled
                    && a.roles.contains(&Role::Admin)
                {
                    let accounts = self.accounts.list().map_err(failed)?;
                    if self.enabled_admins(&accounts) <= 1 {
                        return Err(Reply::error(409, LAST_ADMIN));
                    }
                }
                self.confirm(caller, &change.password, name)?;
                self.intent(wrote, caller, "member-remove", name, "")?;
                match self.accounts.remove_guarded(name).map_err(failed)? {
                    Edit::Done(_) => {}
                    Edit::Missing => return Err(Reply::error(404, "Not found.")),
                    Edit::LastAdmin => return Err(Reply::error(409, LAST_ADMIN)),
                }
                self.end_all(name)?;
            }
            "end-sessions" => {
                change.only(&["id"])?;
                let session = change.id.as_deref();
                if let Some(id) = session
                    && !(id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(Reply::error(404, "Not found."));
                }
                self.confirm(caller, &change.password, name)?;
                let ended = match session {
                    Some(id) => {
                        self.intent(wrote, caller, "member-session-end", name, id)?;
                        if !self.sessions.end_one(name, id).map_err(unavailable)? {
                            return Err(Reply::error(404, "Not found."));
                        }
                        1
                    }
                    None => {
                        self.intent(wrote, caller, "member-sessions-end", name, "all")?;
                        self.end_all(name)?
                    }
                };
                return Ok(Reply::new(200, json!({"ended": ended})));
            }
            "revoke-token" => {
                change.only(&["id"])?;
                if remote {
                    return Err(local_only());
                }
                let Some(id) = change.id.as_deref() else {
                    return invalid("Give the token.");
                };
                if id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Reply::error(404, "Unknown token."));
                }
                self.confirm(caller, &change.password, name)?;
                self.revoke_token_of(caller, name, id, wrote)?;
            }
            _ => return Err(Reply::error(404, "Not found.")),
        }
        Ok(Reply::new(200, json!({})))
    }

    /// Takes accounts into a custom group or out of it, one request, one
    /// audit entry.
    pub(super) fn group_members(
        &self,
        request: &Request,
        caller: &Caller<'_>,
        group: &str,
        add: bool,
    ) -> Answer {
        self.gate(caller)?;
        let change: Names = body(request)?;
        if Role::parse(group).is_some() {
            let message = "A built-in group is a role. Change the roles of the member instead.";
            return Err(Reply::error(409, message));
        }
        let known = self.groups.list().map_err(failed)?;
        if !known.iter().any(|g| g.name == group) {
            return Err(Reply::error(404, "Not found."));
        }
        let mut names = change.names;
        names.sort();
        names.dedup();
        if names.is_empty() || names.len() > MAX_NAMES {
            return invalid(&format!("Give 1 to {MAX_NAMES} members."));
        }
        if names.iter().any(|n| valid_name(n).is_err()) {
            return Err(Reply::error(404, "Not found."));
        }
        if names.contains(&caller.name) {
            let message = "Another admin has to change the groups of your account.";
            return Err(Reply::error(403, message));
        }
        let accounts = self.accounts.list().map_err(failed)?;
        let mut touched = Vec::new();
        for name in &names {
            let Some(account) = accounts.iter().find(|a| &a.name == name) else {
                return Err(Reply::error(404, "Not found."));
            };
            let inside = account.groups.iter().any(|g| g == group);
            if inside != add {
                if add && account.groups.len() >= MAX_GROUPS {
                    return invalid(&format!("An account is in at most {MAX_GROUPS} groups."));
                }
                touched.push(name.clone());
            }
        }
        if touched.is_empty() {
            let message = if add {
                "They are all in this group already."
            } else {
                "None of them is in this group."
            };
            return Err(Reply::error(409, message));
        }
        self.confirm(caller, &change.password, group)?;
        let action = if add {
            "group-member-add"
        } else {
            "group-member-remove"
        };
        let mut detail = touched.join(", ");
        detail.truncate(400);
        self.write(caller, action, group, &detail)?;
        let done = self.group_members_edit(group, add, &touched);
        self.after(caller, action, group, done)?;
        Ok(Reply::new(200, json!({"changed": touched.len()})))
    }

    fn group_members_edit(&self, group: &str, add: bool, touched: &[String]) -> Done<()> {
        for name in touched {
            let result = self.accounts.edit(name, |a| {
                if add {
                    a.groups.push(group.to_string());
                    a.groups.sort();
                    a.groups.dedup();
                } else {
                    a.groups.retain(|g| g != group);
                }
                // The new credential ends its sessions, as new groups do.
                a.credential = random_hex(16)?;
                a.changed = now();
                Ok(())
            });
            result.map_err(failed)?;
            self.end_all(name)?;
        }
        Ok(())
    }
}
