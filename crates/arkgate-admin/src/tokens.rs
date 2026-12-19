//! Personal credentials for programs. Only local accounts have a durable
//! credential generation that we can recheck on every use.
use super::{Api, Caller, Reply, Request, body, failed};
use crate::{Result, hex, now, random_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Scope {
    #[default]
    Read,
    Write,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    name: String,
    expires: u64,
    #[serde(default)]
    scope: Scope,
}

#[derive(Clone, Deserialize, Serialize)]
struct Token {
    id: String,
    owner: String,
    credential: String,
    hash: String,
    grant: Grant,
    #[serde(skip)]
    usage: Arc<Mutex<Usage>>,
}

#[derive(Default)]
struct Usage {
    window: Option<(Instant, u32)>,
    used: Option<u64>,
    logged: Option<Instant>,
    denied: Option<Instant>,
}

impl Usage {
    fn admit(&mut self, at: Instant) -> bool {
        let (start, count) = self.window.get_or_insert((at, 0));
        if at.duration_since(*start) >= Duration::from_secs(60) {
            *start = at;
            *count = 0;
        }
        if *count >= 60 {
            return false;
        }
        *count += 1;
        true
    }
}

pub(super) struct Tokens {
    path: PathBuf,
    entries: Mutex<Vec<Token>>,
    writer: Mutex<()>,
}

fn digest(secret: &str) -> String {
    hex(&openssl::sha::sha256(secret.as_bytes()))
}

fn bearer(header: &str) -> Option<&str> {
    let (scheme, key) = header.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("Bearer")
        && key.len() == 64
        && key.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(key)
}

impl Tokens {
    pub(super) fn open(state: &Path) -> Result<Self> {
        let path = state.join("tokens.json");
        let entries = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path,
            entries: Mutex::new(entries),
            writer: Mutex::new(()),
        })
    }
    fn lock(&self) -> std::result::Result<std::sync::MutexGuard<'_, Vec<Token>>, Reply> {
        self.entries
            .lock()
            .map_err(|_| failed("token store unavailable"))
    }
}

impl Api {
    pub(super) fn access(
        &self,
        header: &str,
        peer: IpAddr,
        method: &str,
        path: &[&str],
    ) -> std::result::Result<Caller<'static>, Reply> {
        let invalid = || Reply::error(401, "Invalid or expired access token.");
        let hash = digest(bearer(header).ok_or_else(invalid)?);
        let item = self
            .tokens
            .lock()?
            .iter()
            .find(|t| t.hash == hash && t.grant.expires > now())
            .cloned()
            .ok_or_else(invalid)?;
        // Only other requests using this token can wait for its journal sync.
        let mut usage = item
            .usage
            .lock()
            .map_err(|_| failed("token usage unavailable"))?;
        let at = Instant::now();
        if !usage.admit(at) {
            return Err(Reply::error(429, "Access token rate limit reached."));
        }
        let account = self
            .accounts
            .find(&item.owner)
            .map_err(failed)?
            .filter(|a| a.credential == item.credential)
            .ok_or_else(invalid)?;
        let permitted = match (method, path) {
            ("MCP", ["mcp"]) => true,
            (
                "GET",
                [
                    "openapi.json" | "overview" | "events" | "policy" | "versions" | "proposals"
                    | "audit",
                ]
                | ["versions" | "proposals", _],
            )
            | ("POST", ["analytics"] | ["policy", "check"]) => true,
            ("POST", ["proposals"]) => item.grant.scope == Scope::Write,
            _ => false,
        };
        let (last, interval, action, detail) = if permitted {
            (&mut usage.logged, 3600, "token-use", path[0])
        } else {
            (&mut usage.denied, 60, "token-denied", "scope")
        };
        if last.is_none_or(|then| at.duration_since(then).as_secs() >= interval) {
            self.journal
                .write(&item.owner, Some(peer), action, &item.id, detail)
                .map_err(failed)?;
            *last = Some(at);
        }
        if !permitted {
            return Err(Reply::error(403, "Outside the access token scope."));
        }
        usage.used = Some(now());
        Ok(Caller {
            name: account.name,
            permissions: self.held(&account.roles, &account.groups)?,
            roles: account.roles,
            groups: account.groups,
            peer,
            token: "",
            csrf: String::new(),
            credential: None,
        })
    }

    pub(super) fn manage(
        &self,
        caller: &Caller<'_>,
        req: &Request,
        id: Option<&str>,
    ) -> super::Answer {
        let Some(credential) = &caller.credential else {
            return Err(Reply::error(403, "Access tokens require a local account."));
        };
        let mine = |t: &Token| t.owner == caller.name && &t.credential == credential;
        let time = now();
        if req.method == "GET" {
            let entries = self.tokens.lock()?.clone();
            let mut tokens = Vec::new();
            for t in entries.iter().filter(|t| mine(t) && t.grant.expires > time) {
                let used = t
                    .usage
                    .lock()
                    .map_err(|_| failed("token usage unavailable"))?
                    .used;
                tokens.push(
                    json!({"id":t.id, "name":t.grant.name, "scope":t.grant.scope,
                    "expires":t.grant.expires, "used":used}),
                );
            }
            return Ok(Reply::new(200, json!({"tokens":tokens})));
        }
        // Serialize durable updates without holding the lookup lock during I/O.
        let _writer = self
            .tokens
            .writer
            .lock()
            .map_err(|_| failed("token writer unavailable"))?;
        let accounts = self.accounts.list().map_err(failed)?;
        let current = |owner: &str, key: &str| {
            accounts
                .iter()
                .any(|a| a.name == owner && a.credential == key)
        };
        if !current(&caller.name, credential) {
            return Err(Reply::error(401, "Sign in again."));
        }
        let mut next = self.tokens.lock()?.clone();
        next.retain(|t| t.grant.expires > time && current(&t.owner, &t.credential));
        let log = |action, id: &str| {
            self.journal
                .write(&caller.name, Some(caller.peer), action, id, "")
                .map_err(failed)
        };
        let reply = if let Some(id) = id {
            let at = next
                .iter()
                .position(|t| mine(t) && t.id == id)
                .ok_or_else(|| Reply::error(404, "Unknown token."))?;
            log("token-revoke", id)?;
            next.remove(at);
            Reply::new(200, json!({}))
        } else {
            let grant: Grant = body(req)?;
            if grant.name.trim().is_empty()
                || grant.name.len() > 64
                || grant.name.chars().any(char::is_control)
                || grant.expires <= time
                || grant.expires > time + 365 * 86400
            {
                return Err(Reply::error(
                    422,
                    "Give a name of 1 to 64 bytes and an expiry in the next 365 days.",
                ));
            }
            if next.iter().filter(|t| mine(t)).count() >= 16 {
                return Err(Reply::error(422, "Revoke a token first. The limit is 16."));
            }
            let id = random_hex(16).map_err(failed)?;
            let key = random_hex(32).map_err(failed)?;
            log("token-create", &id)?;
            let reply = Reply::new(201, json!({"id":id,"token":key}));
            next.push(Token {
                id,
                owner: caller.name.clone(),
                credential: credential.clone(),
                hash: digest(&key),
                grant,
                usage: Default::default(),
            });
            reply
        };
        arkgate_state::file::replace(
            &self.tokens.path,
            &serde_json::to_vec(&next).map_err(failed)?,
            0o600,
        )
        .map_err(failed)?;
        *self.tokens.lock()? = next;
        Ok(reply)
    }
}

#[cfg(fuzzing)]
pub fn fuzz(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bearer(text);
    }
    let _ = serde_json::from_slice::<Grant>(data);
}

#[test]
fn limit_resets_after_one_minute() {
    let mut t = Usage::default();
    let at = Instant::now();
    for _ in 0..60 {
        assert!(t.admit(at));
    }
    assert!(!t.admit(at));
    assert!(t.admit(at + Duration::from_secs(60)));
}
