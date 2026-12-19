//! Browser sessions and the limit on sign-in attempts. Both live in memory,
//! so a restart signs everybody out.

use crate::{
    Result,
    accounts::{Account, Role},
    random_hex,
};
use openssl::{memcmp, sha::sha256};
use serde::Serialize;
use std::{collections::HashMap, net::IpAddr, sync::Mutex};

/// A session ends after this many seconds without a request.
const IDLE: u64 = 30 * 60;
/// A session ends after this many seconds in any case.
const LIFETIME: u64 = 12 * 60 * 60;
const MAX_SESSIONS: usize = 1000;

struct Session {
    name: String,
    credential: String,
    roles: Option<Vec<Role>>,
    /// The groups that a sign-in provider gave, by name.
    groups: Vec<String>,
    csrf: String,
    /// Where the person signed in from.
    peer: Option<IpAddr>,
    created: u64,
    seen: u64,
}

/// A session as its owner sees it.
#[derive(Debug, Serialize)]
pub struct Open {
    /// The start of the hash of the token. Enough to name a session, and
    /// useless for anything else.
    pub id: String,
    pub peer: Option<IpAddr>,
    pub created: u64,
    pub seen: u64,
    /// The session that asked.
    pub current: bool,
}

impl Session {
    fn alive(&self, now: u64) -> bool {
        now < self.seen + IDLE
            && now < self.created + if self.roles.is_some() { IDLE } else { LIFETIME }
    }
}

#[derive(Default)]
pub struct Sessions {
    /// Keyed by the hash of the token, so memory never holds a usable one.
    entries: Mutex<HashMap<[u8; 32], Session>>,
}

pub struct Started {
    pub token: String,
    pub csrf: String,
}

pub struct Current {
    pub name: String,
    pub credential: String,
    pub roles: Option<Vec<Role>>,
    pub groups: Vec<String>,
    pub csrf: String,
}

impl Sessions {
    pub fn start(&self, account: &Account, peer: Option<IpAddr>, now: u64) -> Result<Started> {
        self.create(
            &account.name,
            &account.credential,
            None,
            Vec::new(),
            peer,
            now,
        )
    }

    pub(crate) fn create(
        &self,
        name: &str,
        credential: &str,
        roles: Option<Vec<Role>>,
        groups: Vec<String>,
        peer: Option<IpAddr>,
        now: u64,
    ) -> Result<Started> {
        let (token, csrf) = (random_hex(32)?, random_hex(32)?);
        let mut entries = self.entries.lock().map_err(|_| "session table failed")?;
        entries.retain(|_, s| s.alive(now));
        if entries.len() >= MAX_SESSIONS {
            return Err("too many sessions".into());
        }
        entries.insert(
            sha256(token.as_bytes()),
            Session {
                name: name.into(),
                roles,
                groups,
                credential: credential.into(),
                csrf: csrf.clone(),
                peer,
                created: now,
                seen: now,
            },
        );
        Ok(Started { token, csrf })
    }

    /// Finds a live session. A page that only refreshes itself passes false
    /// for `active`, so that an open tab does not keep a session alive.
    pub fn find(&self, token: &str, now: u64, active: bool) -> Option<Current> {
        let mut entries = self.entries.lock().ok()?;
        let session = entries.get_mut(&sha256(token.as_bytes()))?;
        if !session.alive(now) {
            return None;
        }
        if active {
            session.seen = now;
        }
        Some(Current {
            name: session.name.clone(),
            credential: session.credential.clone(),
            roles: session.roles.clone(),
            groups: session.groups.clone(),
            csrf: session.csrf.clone(),
        })
    }

    pub fn end(&self, token: &str) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(&sha256(token.as_bytes()));
        }
    }

    /// The live sessions of one account, newest first. `token` is the one
    /// that asks.
    pub fn of(&self, name: &str, credential: &str, token: &str, now: u64) -> Vec<Open> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mine = sha256(token.as_bytes());
        let own = |(_, s): &(&[u8; 32], &Session)| {
            s.name == name && s.credential == credential && s.alive(now)
        };
        let mut open: Vec<Open> = entries
            .iter()
            .filter(own)
            .map(|(key, session)| Open {
                id: crate::hex(&key[..8]),
                peer: session.peer,
                created: session.created,
                seen: session.seen,
                current: *key == mine,
            })
            .collect();
        open.sort_by_key(|session| std::cmp::Reverse(session.created));
        open
    }

    /// Ends one session of an account by the name that `of` gave it.
    pub fn end_one(&self, name: &str, id: &str) -> bool {
        let Ok(mut entries) = self.entries.lock() else {
            return false;
        };
        let found = entries
            .iter()
            .find(|(key, s)| s.name == name && same(&crate::hex(&key[..8]), id))
            .map(|(key, _)| *key);
        found.is_some_and(|key| entries.remove(&key).is_some())
    }

    /// Keeps one session over a change of the password, which ends the others.
    pub fn renew(&self, token: &str, credential: &str) {
        if let Ok(mut entries) = self.entries.lock()
            && let Some(session) = entries.get_mut(&sha256(token.as_bytes()))
        {
            session.credential = credential.into();
        }
    }
}

pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && memcmp::eq(a.as_bytes(), b.as_bytes())
}

/// Wrong passwords before the first pause.
const FREE_ATTEMPTS: u32 = 5;
const FIRST_PAUSE: u64 = 30;
const LONGEST_PAUSE: u64 = 15 * 60;
const MAX_TRACKED: usize = 4096;

#[derive(Default)]
struct Failures {
    count: u32,
    until: u64,
    last: u64,
}

/// Slows down password guessing per name and client address.
#[derive(Default)]
pub struct Attempts {
    entries: Mutex<HashMap<(String, IpAddr), Failures>>,
}

impl Attempts {
    /// Seconds to wait before the next attempt, or zero.
    pub fn wait(&self, name: &str, peer: IpAddr, now: u64) -> u64 {
        let Ok(entries) = self.entries.lock() else {
            return LONGEST_PAUSE;
        };
        match entries.get(&(name.to_owned(), peer)) {
            Some(failures) => failures.until.saturating_sub(now),
            // With a full table a new pair waits, so it is not a way around.
            None if entries.len() >= MAX_TRACKED => FIRST_PAUSE,
            None => 0,
        }
    }

    pub fn failed(&self, name: &str, peer: IpAddr, now: u64) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        entries.retain(|_, f| now < f.last + 2 * LONGEST_PAUSE);
        let failures = entries.entry((name.to_owned(), peer)).or_default();
        failures.count += 1;
        failures.last = now;
        if let Some(over) = failures.count.checked_sub(FREE_ATTEMPTS) {
            failures.until = now + (FIRST_PAUSE << over.min(10)).min(LONGEST_PAUSE);
        }
    }

    pub fn succeeded(&self, name: &str, peer: IpAddr) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(&(name.to_owned(), peer));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::Accounts;

    #[test]
    fn sessions_end_by_idle_time_lifetime_and_sign_out() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::open(dir.path());
        accounts.set("ada", &[], "synthetic-password-1").unwrap();
        let account = accounts.find("ada").unwrap().unwrap();
        let sessions = Sessions::default();
        let started = sessions.start(&account, None, 1000).unwrap();
        assert_eq!(
            sessions.find(&started.token, 1001, true).unwrap().name,
            "ada"
        );
        assert!(sessions.find("other", 1001, true).is_none());
        assert!(sessions.find(&started.token, 1001 + IDLE, true).is_none());
        assert!(
            sessions
                .find(&started.token, 1000 + IDLE - 1, false)
                .is_some()
        );
        assert!(sessions.find(&started.token, 1001 + IDLE, false).is_none());
        let mut now = 1000;
        while now + IDLE / 2 < 1000 + LIFETIME {
            now += IDLE / 2;
            assert!(sessions.find(&started.token, now, true).is_some());
        }
        assert!(
            sessions
                .find(&started.token, 1000 + LIFETIME, true)
                .is_none()
        );
        let second = sessions.start(&account, None, 1000).unwrap();
        sessions.end(&second.token);
        assert!(sessions.find(&second.token, 1001, true).is_none());
        // Its owner sees a session and can end it, nobody else can.
        let third = sessions.start(&account, None, 200_000).unwrap();
        let fourth = sessions.start(&account, None, 200_001).unwrap();
        let open = sessions.of("ada", &account.credential, &third.token, 200_002);
        assert_eq!(open.len(), 2);
        assert!(open[1].current && !open[0].current);
        assert!(
            sessions
                .of("ben", &account.credential, "", 200_002)
                .is_empty()
        );
        assert!(!sessions.end_one("ben", &open[0].id));
        assert!(sessions.end_one("ada", &open[0].id));
        assert!(sessions.find(&fourth.token, 200_002, true).is_none());
        assert!(sessions.find(&third.token, 200_002, true).is_some());
    }

    #[test]
    fn oidc_activity_cannot_extend_the_role_grant() {
        let sessions = Sessions::default();
        let s = sessions
            .create(
                "oidc:test",
                "",
                Some(vec![Role::Editor]),
                Vec::new(),
                None,
                10,
            )
            .unwrap();
        assert!(sessions.find(&s.token, 10 + IDLE - 1, true).is_some());
        assert!(sessions.find(&s.token, 10 + IDLE, true).is_none());
    }

    #[test]
    fn guessing_gets_slower_and_a_success_clears_it() {
        let attempts = Attempts::default();
        let (here, there) = ("127.0.0.1".parse().unwrap(), "10.0.0.1".parse().unwrap());
        for _ in 0..FREE_ATTEMPTS - 1 {
            attempts.failed("ada", here, 100);
        }
        assert_eq!(attempts.wait("ada", here, 100), 0);
        attempts.failed("ada", here, 100);
        assert_eq!(attempts.wait("ada", here, 100), FIRST_PAUSE);
        attempts.failed("ada", here, 200);
        assert_eq!(attempts.wait("ada", here, 200), 2 * FIRST_PAUSE);
        assert_eq!(attempts.wait("ada", there, 200), 0);
        for _ in 0..50 {
            attempts.failed("ada", here, 300);
        }
        assert_eq!(attempts.wait("ada", here, 300), LONGEST_PAUSE);
        attempts.succeeded("ada", here);
        assert_eq!(attempts.wait("ada", here, 300), 0);
    }
}
