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

/// Sessions that one account can have at the same time.
const MAX_PER_NAME: usize = 16;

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
    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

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
        // One account cannot take the places of all the others: past its
        // share, its own session that was used longest ago ends.
        let own = || entries.iter().filter(|(_, s)| s.name == name);
        if own().count() >= MAX_PER_NAME
            && let Some(oldest) = own().min_by_key(|(_, s)| s.seen).map(|(key, _)| *key)
        {
            entries.remove(&oldest);
        }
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
/// Wrong passwords from one address, for any names, before that address
/// pauses. Above what people behind one address need in half an hour.
const FREE_PER_ADDRESS: u32 = 20;
/// Names that one address can hold in the table.
const NAMES_PER_ADDRESS: usize = 32;

#[derive(Default)]
struct Failures {
    count: u32,
    until: u64,
    last: u64,
}

impl Failures {
    fn add(&mut self, free: u32, now: u64) {
        self.count = self.count.saturating_add(1);
        self.last = now;
        if let Some(over) = self.count.checked_sub(free) {
            self.until = now + (FIRST_PAUSE << over.min(10)).min(LONGEST_PAUSE);
        }
    }
}

#[derive(Default)]
struct Tracked {
    pairs: HashMap<(String, IpAddr), Failures>,
    addresses: HashMap<IpAddr, Failures>,
    /// Wrong passwords for a name from all addresses together.
    names: HashMap<String, Failures>,
    /// Where a name signed in with the right password, and when.
    known: HashMap<(String, IpAddr), u64>,
}

/// Wrong passwords for one name, from all addresses together, before the
/// name is slowed down for addresses that it never signed in from.
const FREE_PER_NAME: u32 = 20;
/// Seconds between two attempts for such a name: about 17,000 a day.
const NAME_PACE: u64 = 5;

/// Room for one more entry: the one that failed longest ago goes.
fn room<K: Clone + Eq + std::hash::Hash>(entries: &mut HashMap<K, Failures>) {
    if entries.len() >= MAX_TRACKED
        && let Some(oldest) = entries
            .iter()
            .min_by_key(|(_, f)| f.last)
            .map(|(k, _)| k.clone())
    {
        entries.remove(&oldest);
    }
}

/// An address as the limit sees it. Whoever has one IPv6 address has the
/// whole /64 around it, so that counts as one.
fn source(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(address) => {
            let mut parts = address.segments();
            parts[4..].fill(0);
            IpAddr::V6(parts.into())
        }
        other => other,
    }
}

/// Slows down password guessing: per name and client address, and per
/// address for all names together.
///
/// What one address does must not shut out another one. So a full table
/// drops its oldest entry and never makes a newcomer wait, and one address
/// can fill only a small part of it.
#[derive(Default)]
pub struct Attempts {
    entries: Mutex<Tracked>,
}

impl Attempts {
    /// Seconds to wait before the next attempt, or zero.
    ///
    /// Somebody who signed in from an address before is held only by the
    /// count of their own name at that address. Otherwise a neighbour at a
    /// shared address, or guesses for the name from elsewhere, would keep
    /// them out.
    pub fn wait(&self, name: &str, peer: IpAddr, now: u64) -> u64 {
        let peer = source(peer);
        let Ok(entries) = self.entries.lock() else {
            return LONGEST_PAUSE;
        };
        let left = |found: Option<&Failures>| found.map_or(0, |f| f.until.saturating_sub(now));
        let pair = (name.to_owned(), peer);
        let own = left(entries.pairs.get(&pair));
        if entries.known.contains_key(&pair) {
            return own;
        }
        own.max(left(entries.addresses.get(&peer)))
            .max(left(entries.names.get(name)))
    }

    pub fn failed(&self, name: &str, peer: IpAddr, now: u64) {
        let peer = source(peer);
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let fresh = |f: &Failures| now < f.last + 2 * LONGEST_PAUSE;
        entries.pairs.retain(|_, f| fresh(f));
        entries.addresses.retain(|_, f| fresh(f));
        entries.names.retain(|_, f| fresh(f));
        // Many addresses with a few guesses each are held by the name. An
        // address that is new to the table has free attempts of its own,
        // so the count per address alone would never end them.
        if !entries.names.contains_key(name) {
            room(&mut entries.names);
        }
        let named = entries.names.entry(name.to_owned()).or_default();
        named.count = named.count.saturating_add(1);
        named.last = now;
        if named.count >= FREE_PER_NAME {
            named.until = now + NAME_PACE;
        }
        if !entries.addresses.contains_key(&peer) {
            room(&mut entries.addresses);
        }
        entries
            .addresses
            .entry(peer)
            .or_default()
            .add(FREE_PER_ADDRESS, now);
        let key = (name.to_owned(), peer);
        if !entries.pairs.contains_key(&key) {
            // More names than this from one address are covered by the
            // limit of the address.
            let held = entries.pairs.keys().filter(|(_, p)| *p == peer).count();
            // A known place is held by this count alone, so it has one
            // in any case.
            if held >= NAMES_PER_ADDRESS && !entries.known.contains_key(&key) {
                return;
            }
            room(&mut entries.pairs);
        }
        entries
            .pairs
            .entry(key)
            .or_default()
            .add(FREE_ATTEMPTS, now);
    }

    /// A right password clears the count of its name. The count of the
    /// address stays, or one account would be a way to try many others.
    pub fn succeeded(&self, name: &str, peer: IpAddr, now: u64) {
        if let Ok(mut entries) = self.entries.lock() {
            let pair = (name.to_owned(), source(peer));
            entries.pairs.remove(&pair);
            if !entries.known.contains_key(&pair) && entries.known.len() >= MAX_TRACKED {
                let oldest = entries.known.iter().min_by_key(|(_, at)| **at);
                if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                    entries.known.remove(&oldest);
                }
            }
            entries.known.insert(pair, now);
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
        for _ in 0..10 {
            attempts.failed("ada", here, 300);
        }
        assert_eq!(attempts.wait("ada", here, 300), LONGEST_PAUSE);
        attempts.succeeded("ada", here, 300);
        assert_eq!(attempts.wait("ada", here, 300), 0);
    }

    #[test]
    fn one_account_has_a_share_of_the_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::open(dir.path());
        accounts.set("ada", &[], "synthetic-password-1").unwrap();
        accounts.set("ben", &[], "synthetic-password-1").unwrap();
        let (ada, ben) = (
            accounts.find("ada").unwrap().unwrap(),
            accounts.find("ben").unwrap().unwrap(),
        );
        let sessions = Sessions::default();
        let started: Vec<Started> = (0..MAX_PER_NAME as u64 + 4)
            .map(|n| sessions.start(&ada, None, 100 + n).unwrap())
            .collect();
        assert_eq!(sessions.entries.lock().unwrap().len(), MAX_PER_NAME);
        // The oldest four ended, the newest ones live.
        assert!(sessions.find(&started[3].token, 200, true).is_none());
        assert!(sessions.find(&started[4].token, 200, true).is_some());
        assert!(
            sessions
                .find(&started.last().unwrap().token, 200, true)
                .is_some()
        );
        sessions.start(&ben, None, 200).unwrap();
        assert_eq!(sessions.entries.lock().unwrap().len(), MAX_PER_NAME + 1);
    }

    /// Wrong passwords for many names from one address slow down that
    /// address, and nobody else: not another address, and not a name that
    /// the table has never seen.
    #[test]
    fn one_address_cannot_shut_out_the_others() {
        let attempts = Attempts::default();
        let flood: IpAddr = "198.51.100.7".parse().unwrap();
        let other: IpAddr = "192.0.2.1".parse().unwrap();
        for n in 0..FREE_PER_ADDRESS - 1 {
            attempts.failed(&format!("name{n}"), flood, 100);
        }
        assert_eq!(attempts.wait("fresh", flood, 100), 0);
        attempts.failed("last", flood, 100);
        assert_eq!(attempts.wait("fresh", flood, 100), FIRST_PAUSE);
        // The address goes on anyway, with far more names than the table holds.
        for n in 0..3 * MAX_TRACKED {
            attempts.failed(&format!("more{n}"), flood, 100);
        }
        assert_eq!(attempts.wait("fresh", flood, 100), LONGEST_PAUSE);
        assert_eq!(attempts.wait("ada", other, 100), 0);
        assert_eq!(attempts.wait("more1", other, 100), 0);
        let held = attempts.entries.lock().unwrap().pairs.len();
        assert_eq!(held, NAMES_PER_ADDRESS);
        // A success of one name does not clear the address.
        attempts.succeeded("name0", flood, 100);
        assert_eq!(attempts.wait("name1", flood, 100), LONGEST_PAUSE);
        // An IPv6 address is its /64, and a mapped IPv4 address is itself.
        let (a, b): (IpAddr, IpAddr) = (
            "2001:db8:1:2::1".parse().unwrap(),
            "2001:db8:1:2:ffff::9".parse().unwrap(),
        );
        for _ in 0..FREE_PER_ADDRESS {
            attempts.failed("x", a, 100);
        }
        assert!(attempts.wait("y", b, 100) > 0);
        assert_eq!(
            attempts.wait("y", "2001:db8:1:3::1".parse().unwrap(), 100),
            0
        );
        assert!(attempts.wait("y", "::ffff:198.51.100.7".parse().unwrap(), 100) > 0);
    }

    /// More addresses than the table holds, each with a few guesses for one
    /// name: the name slows them down, and its owner still gets in from
    /// where they signed in before.
    #[test]
    fn many_addresses_cannot_guess_one_name_without_end() {
        let attempts = Attempts::default();
        let home: IpAddr = "192.0.2.1".parse().unwrap();
        attempts.succeeded("ada", home, 50);
        let mut tried = 0;
        for n in 0..3 * MAX_TRACKED as u32 {
            let peer = IpAddr::V4((0x0a00_0000 + n).into());
            if attempts.wait("ada", peer, 100) == 0 {
                attempts.failed("ada", peer, 100);
                tried += 1;
            }
        }
        assert_eq!(tried, FREE_PER_NAME);
        let stranger: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(attempts.wait("ada", stranger, 100), NAME_PACE);
        assert_eq!(attempts.wait("ada", stranger, 100 + NAME_PACE), 0);
        assert_eq!(attempts.wait("ben", stranger, 100), 0);
        assert_eq!(attempts.wait("ada", home, 100), 0);
    }

    /// Somebody at a shared address who floods it does not keep out a
    /// person who signed in from there before. Their own wrong passwords
    /// still count.
    #[test]
    fn a_known_place_is_held_only_by_its_own_count() {
        let attempts = Attempts::default();
        let shared: IpAddr = "198.51.100.7".parse().unwrap();
        attempts.succeeded("ada", shared, 50);
        for n in 0..100 {
            attempts.failed(&format!("guess{n}"), shared, 100);
        }
        assert_eq!(attempts.wait("ben", shared, 100), LONGEST_PAUSE);
        assert_eq!(attempts.wait("ada", shared, 100), 0);
        for _ in 0..FREE_ATTEMPTS {
            attempts.failed("ada", shared, 100);
        }
        assert_eq!(attempts.wait("ada", shared, 100), FIRST_PAUSE);
    }

    /// Many addresses fill the table. The oldest entry goes, the table keeps
    /// its size, and a newcomer does not wait.
    #[test]
    fn a_full_table_drops_its_oldest_entry() {
        let attempts = Attempts::default();
        for n in 0..MAX_TRACKED as u32 + 100 {
            let peer = IpAddr::V4((0x0a00_0000 + n).into());
            attempts.failed("ada", peer, 100 + u64::from(n) / 100);
        }
        let entries = attempts.entries.lock().unwrap();
        assert_eq!(entries.pairs.len(), MAX_TRACKED);
        assert_eq!(entries.addresses.len(), MAX_TRACKED);
        assert!(
            !entries
                .addresses
                .contains_key(&IpAddr::V4(0x0a00_0000.into()))
        );
        drop(entries);
        assert_eq!(attempts.wait("ada", "192.0.2.1".parse().unwrap(), 200), 0);
    }
}
