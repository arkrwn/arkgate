//! The admin API. This module knows nothing about sockets: it maps one
//! request to one reply, on a thread that may block.

use crate::{
    Result,
    accounts::{Accounts, MAX_PASSWORD, MIN_PASSWORD, Permission, Role},
    config::Config,
    fleet::Fleet,
    history::{History, Query},
    journal::Journal,
    now,
    policies::{Actor, Policies, Refusal},
    sessions::{Attempts, Sessions, same},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

#[path = "mcp.rs"]
pub(crate) mod mcp;
#[cfg(fuzzing)]
pub use mcp::fuzz as fuzz_mcp;

#[path = "tokens.rs"]
mod tokens;
#[cfg(fuzzing)]
pub use tokens::fuzz as fuzz_token;

pub const COOKIE: &str = "__Host-arkgate";

/// Password checks at one time. Each one takes 64 MiB and a fifth of a second.
const MAX_SIGN_INS: usize = 4;
/// Analytics questions that run or wait at the same time. They read one
/// after another, and each waiting one holds a thread.
const MAX_SEARCHES: usize = 8;

/// A place among a bounded number, given back when it goes out of scope.
struct Held<'a>(&'a AtomicUsize);

impl<'a> Held<'a> {
    fn take(count: &'a AtomicUsize, most: usize) -> Option<Self> {
        if count.fetch_add(1, Ordering::Relaxed) >= most {
            count.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(count))
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The parts of an HTTP request that the API looks at.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub peer: Option<IpAddr>,
    pub host: String,
    pub origin: Option<String>,
    pub content_type: String,
    pub cookie: String,
    pub authorization: Option<String>,
    pub csrf: String,
    /// The page refreshes itself and nobody touched it.
    pub background: bool,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
    pub cookie: Option<String>,
}

impl Reply {
    fn new(status: u16, body: Value) -> Self {
        Self {
            status,
            body,
            cookie: None,
        }
    }
    pub fn error(status: u16, message: &str) -> Self {
        Self::new(status, json!({ "error": message }))
    }
}

impl From<Refusal> for Reply {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Invalid(problems) => Self::new(
                422,
                json!({ "error": "The policy is not valid.", "problems": problems }),
            ),
            Refusal::Conflict(message) => Self::error(409, message),
            Refusal::Forbidden(message) => Self::error(403, message),
            Refusal::Missing => Self::error(404, "Not found."),
            Refusal::Failed(error) => {
                eprintln!("admin: {error}");
                Self::error(
                    500,
                    "The request failed. The log of the admin role says why.",
                )
            }
        }
    }
}

type Answer = std::result::Result<Reply, Reply>;

fn failed(error: impl std::fmt::Display) -> Reply {
    Refusal::Failed(error.to_string().into()).into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    name: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPassword {
    current: String,
    new: String,
}

/// A change of an account. `password` is the one of the person who asks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountChange {
    password: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    roles: Option<Vec<Role>>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    new_password: Option<String>,
}

/// A change of the days of history. Without `days` the file decides again.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retention {
    password: String,
    #[serde(default)]
    days: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupChange {
    password: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    permissions: Option<Vec<Permission>>,
}

/// A change of a webhook. `password` is the one of the person who asks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HookChange {
    #[serde(default)]
    password: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    events: Option<Vec<String>>,
    #[serde(default)]
    enabled: Option<bool>,
}

/// A change of an alert. `password` is the one of the person who asks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertBody {
    password: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    filters: Option<Value>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    minutes: Option<u64>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Propose {
    base: u64,
    summary: String,
    text: String,
    /// Left out, the upstreams of the active version stay.
    #[serde(default)]
    settings: Option<arkgate_state::Settings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    #[serde(default)]
    note: String,
}

/// The settings of the process as the Settings page shows them. A file with
/// a secret appears with its path, never with what it holds.
fn process(config: &Config) -> Value {
    let path = |path: &std::path::Path| path.display().to_string();
    let mut all = vec![
        ("state", path(&config.state)),
        ("store", path(&config.store)),
        ("files", path(&config.files)),
        ("bind", config.bind.to_string()),
        ("webhook-private", config.webhook_private.to_string()),
    ];
    let mut add = |name: &'static str, value: Option<String>| all.extend(value.map(|v| (name, v)));
    add("initial", config.initial.as_deref().map(path));
    add("public-key", config.public_key.as_deref().map(path));
    add("snapshot-token", config.snapshot_token.as_deref().map(path));
    add("any-address", config.any_address.then(|| "true".into()));
    for network in &config.upstream_networks {
        add("upstream-network", Some(network.to_string()));
    }
    for network in &config.webhook_networks {
        add("webhook-network", Some(network.to_string()));
    }
    add(
        "name",
        (!config.names.is_empty()).then(|| config.names.join(", ")),
    );
    let own = config.tls.as_ref().map(|tls| path(&tls.cert));
    add(
        "tls",
        Some(own.unwrap_or_else(|| "Self-signed, kept in the state directory".into())),
    );
    add("webhook-ca", config.webhook_ca.as_deref().map(path));
    if let Some(oidc) = &config.oidc {
        add("oidc issuer", Some(oidc.issuer.clone()));
        add("oidc client-id", Some(oidc.client_id.clone()));
        add("oidc redirect", Some(oidc.redirect.clone()));
        add("oidc claim", Some(oidc.claim.clone()));
        add("oidc secret", Some(path(&oidc.secret)));
    }
    if let Some(clickhouse) = &config.clickhouse {
        add("clickhouse url", Some(clickhouse.url.clone()));
        add("clickhouse user", Some(clickhouse.user.clone()));
        add(
            "clickhouse password-file",
            Some(path(&clickhouse.password_file)),
        );
    }
    for proxy in &config.proxies {
        let place = proxy.metrics.map(|addr| addr.to_string());
        add(
            "proxy",
            Some(format!(
                "{} at {}",
                proxy.name,
                place.or(proxy.find.clone()).unwrap_or_default()
            )),
        );
    }
    all.sort_by_key(|(name, _)| *name);
    all.iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect()
}

pub struct Api {
    pub(crate) oidc: Option<crate::oidc::Provider>,
    accounts: Accounts,
    tokens: tokens::Tokens,
    sessions: Sessions,
    attempts: Attempts,
    journal: Journal,
    policies: Policies,
    fleet: Fleet,
    pub(crate) history: Arc<History>,
    clickhouse: Option<(crate::clickhouse::Worker, crate::clickhouse::Queue)>,
    /// Where Analytics asks first, and when that failed last, in seconds.
    reads: Option<(crate::clickhouse::Settings, AtomicU64)>,
    pub(crate) hooks: Arc<crate::hooks::Hooks>,
    /// What the process file says, without the content of any secret.
    process: Value,
    pub(crate) groups: crate::groups::Groups,
    runtime: crate::runtime::Runtime,
    /// What the process file says, for a setting that can change here.
    file_history_days: u16,
    sign_ins: AtomicUsize,
    oidc_sign_ins: AtomicUsize,
    searches: AtomicUsize,
}

/// The signed-in person behind a request.
struct Caller<'a> {
    name: String,
    roles: Vec<Role>,
    /// Groups of the operator's own making.
    groups: Vec<String>,
    /// What the roles and the groups allow together.
    permissions: Vec<Permission>,
    /// The credential of a local account. An account of the sign-in provider
    /// has none.
    credential: Option<String>,
    peer: IpAddr,
    token: &'a str,
    csrf: String,
}

impl Caller<'_> {
    fn needs(&self, permission: Permission, message: &str) -> std::result::Result<(), Reply> {
        if self.permissions.contains(&permission) {
            Ok(())
        } else {
            Err(Reply::error(403, message))
        }
    }
    fn actor(&self) -> Actor<'_> {
        Actor {
            name: &self.name,
            peer: self.peer,
        }
    }
}

fn body<T: DeserializeOwned>(request: &Request) -> std::result::Result<T, Reply> {
    if request.content_type.split(';').next().map(str::trim) != Some("application/json") {
        return Err(Reply::error(415, "Send application/json."));
    }
    // The parser's message may quote the input, which may be a password.
    serde_json::from_slice(&request.body)
        .map_err(|_| Reply::error(400, "The request body has an unexpected form."))
}

fn token(cookies: &str) -> Option<&str> {
    let mut pairs = cookies.split(';').filter_map(|c| c.trim().split_once('='));
    pairs.find(|(name, _)| *name == COOKIE).map(|(_, v)| v)
}

impl Api {
    pub fn open(config: &Config, fleet: Fleet) -> Result<Self> {
        std::fs::create_dir_all(&config.state)?;
        let runtime = crate::runtime::Runtime::open(&config.state);
        let days = runtime.read()?.history_days;
        let days = days.unwrap_or(config.history_days);
        let history = Arc::new(History::open(&config.state, days.into())?);
        let journal = Journal::open(&config.state)?;
        let clickhouse = match &config.clickhouse {
            Some(settings) => {
                let queue = crate::clickhouse::Queue::new();
                let worker = crate::clickhouse::Worker::start(settings.clone(), queue.clone())?;
                Some((worker, queue))
            }
            None => None,
        };
        Ok(Self {
            oidc: config
                .oidc
                .clone()
                .map(crate::oidc::Provider::open)
                .transpose()?,
            tokens: tokens::Tokens::open(&config.state)?,
            accounts: Accounts::open(&config.state),
            sessions: Sessions::default(),
            attempts: Attempts::default(),
            policies: Policies::open(config, &journal)?,
            journal,
            fleet,
            history,
            process: process(config),
            clickhouse,
            reads: config
                .clickhouse
                .clone()
                .map(|settings| (settings, AtomicU64::new(0))),
            groups: crate::groups::Groups::open(&config.state),
            runtime,
            file_history_days: config.history_days,
            hooks: Arc::new(crate::hooks::Hooks::open(
                &config.state,
                crate::hooks::Receivers {
                    private: config.webhook_private,
                    networks: config.webhook_networks.clone(),
                    used: config.used(),
                },
                config.webhook_ca.as_deref(),
            )?),
            sign_ins: AtomicUsize::new(0),
            oidc_sign_ins: AtomicUsize::new(0),
            searches: AtomicUsize::new(0),
        })
    }

    /// The answer of ClickHouse, when it is set up and answers. After a
    /// failure the files answer for a while, so that a server that is away
    /// does not make every question wait for it.
    fn ask_clickhouse(&self, plan: &crate::history::Plan) -> Option<crate::history::Answer> {
        const PAUSE: u64 = 30;
        let (settings, failed) = self.reads.as_ref()?;
        let last = failed.load(Ordering::Relaxed);
        if last > 0 && now() < last + PAUSE {
            return None;
        }
        match (crate::history::sql::Reader { settings }).read(plan) {
            Ok(answer) => {
                if failed.swap(0, Ordering::Relaxed) > 0 {
                    eprintln!("admin: ClickHouse answers Analytics again");
                }
                Some(answer)
            }
            Err(error) => {
                if failed.swap(now().max(1), Ordering::Relaxed) == 0 {
                    eprintln!("admin: ClickHouse does not answer Analytics, the files do: {error}");
                }
                None
            }
        }
    }

    pub(crate) fn clickhouse_queue(&self) -> Option<crate::clickhouse::Queue> {
        self.clickhouse.as_ref().map(|(_, queue)| queue.clone())
    }

    /// The number of the active version.
    pub fn active_sequence(&self) -> u64 {
        self.policies.active_sequence()
    }

    pub fn has_accounts(&self) -> Result<bool> {
        Ok(!self.accounts.list()?.is_empty())
    }

    pub fn handle(&self, request: &Request) -> Reply {
        let reply = self.route(request).unwrap_or_else(|refused| refused);
        #[cfg(test)]
        crate::openapi::check(request, &reply);
        reply
    }

    fn route(&self, request: &Request) -> Answer {
        let Some(peer) = request.peer else {
            return Err(Reply::error(400, "The client address is not known."));
        };
        let rest = request.path.strip_prefix("/api/v1/").unwrap_or("");
        let parts: Vec<&str> = rest.split('/').collect();
        let caller = if let Some(header) = &request.authorization {
            self.access(header, peer, &request.method, &parts)?
        } else {
            let writes = request.method != "GET";
            // A page of another site cannot make a browser send this header
            // with our name in it.
            if writes && request.origin.as_deref() != Some(&format!("https://{}", request.host)) {
                return Err(Reply::error(403, "The request came from another site."));
            }
            let path = request.path.as_str();
            if (request.method.as_str(), path) == ("POST", "/api/v1/session") {
                return self.sign_in(request, peer);
            }
            // Everything below needs a session, also a path that does not exist.
            let caller = self.caller(request, peer)?;
            if writes && !same(&request.csrf, &caller.csrf) {
                return Err(Reply::error(403, "The request token is missing or old."));
            }
            caller
        };
        match (request.method.as_str(), parts.as_slice()) {
            ("GET", ["openapi.json"]) => Ok(Reply::new(200, crate::openapi::document())),
            ("GET" | "POST", ["tokens"]) => self.manage(&caller, request, None),
            ("DELETE", ["tokens", id]) => self.manage(&caller, request, Some(id)),
            ("GET", ["session"]) => Ok(Reply::new(
                200,
                json!({"name":caller.name,"roles":caller.roles,"csrf":caller.csrf,
                    "permissions":caller.permissions,"groups":caller.groups,
                    "local":caller.credential.is_some()}),
            )),
            ("GET", ["sessions"]) => {
                let credential = caller.credential.as_deref().unwrap_or("");
                let open = self
                    .sessions
                    .of(&caller.name, credential, caller.token, now());
                Ok(Reply::new(200, json!({ "sessions": open })))
            }
            ("DELETE", ["sessions", session]) => {
                if !self.sessions.end_one(&caller.name, session) {
                    return Err(Reply::error(404, "Not found."));
                }
                let name = &caller.name;
                let logged = self.journal.write(name, Some(peer), "session-end", "", "");
                logged.map_err(failed)?;
                Ok(Reply::new(200, json!({})))
            }
            ("POST", ["password"]) => self.change_password(request, &caller),
            ("GET", ["settings"]) => {
                caller.needs(Permission::Settings, "Only an admin can see the settings.")?;
                // The mappings of the sign-in provider are checked against the
                // groups of now, since a group can be made or removed later.
                let mut settings = self.process.as_array().cloned().unwrap_or_default();
                let days = self.runtime.read().map_err(failed)?.history_days;
                let file = self.file_history_days;
                let value = match days {
                    Some(days) => format!("{days} (set here, the file says {file})"),
                    None => file.to_string(),
                };
                let row = json!({"name": "history-days", "value": value, "days": days.unwrap_or(file), "changed": days.is_some()});
                settings.insert(0, row);
                let maps = self.oidc.as_ref().map_or(&[][..], |oidc| oidc.maps());
                let known = self.groups.list().map_err(failed)?;
                for map in maps {
                    let exists = crate::accounts::Role::parse(&map.group).is_some()
                        || known.iter().any(|group| group.name == map.group);
                    let note = if exists {
                        ""
                    } else {
                        " (no such group, gives nothing)"
                    };
                    let value = format!("{} gives {}{note}", map.claim, map.group);
                    settings.push(json!({"name": "oidc-group", "value": value}));
                }
                Ok(Reply::new(200, json!({ "settings": settings })))
            }
            ("POST", ["settings", "history-days"]) => self.change_retention(request, &caller),
            ("GET", ["accounts"]) => {
                caller.needs(Permission::Accounts, "Only an admin can see the accounts.")?;
                let accounts = self.accounts.list().map_err(failed)?;
                let accounts: Vec<Value> = accounts
                    .iter()
                    .map(|a| json!({"name": a.name, "roles": a.roles, "groups": a.groups, "changed": a.changed}))
                    .collect();
                Ok(Reply::new(200, json!({ "accounts": accounts })))
            }
            ("GET", ["groups"]) => {
                caller.needs(Permission::Accounts, "Only an admin can see the groups.")?;
                let built_in: Vec<Value> = [Role::Viewer, Role::Editor, Role::Approver, Role::Admin]
                    .iter()
                    .map(|role| json!({"name": role.to_string(), "permissions": Permission::of(&[*role])}))
                    .collect();
                let groups = self.groups.list().map_err(failed)?;
                Ok(Reply::new(
                    200,
                    json!({ "groups": groups, "built_in": built_in }),
                ))
            }
            ("POST", ["groups"]) => self.change_group(request, &caller, None, "create"),
            ("POST", ["groups", name, action @ ("change" | "remove")]) => {
                self.change_group(request, &caller, Some(name), action)
            }
            ("GET", ["webhooks"]) => {
                caller.needs(Permission::Notify, "Only an admin can see the webhooks.")?;
                Ok(Reply::new(200, self.hooks.list().map_err(failed)?))
            }
            ("POST", ["alerts"]) => self.change_alert(request, &caller, None, "create"),
            ("POST", ["alerts", id, action @ ("change" | "remove")]) => {
                self.change_alert(request, &caller, Some(id), action)
            }
            ("POST", ["webhooks"]) => self.change_hook(request, &caller, None, "create"),
            (
                "POST",
                [
                    "webhooks",
                    id,
                    action @ ("change" | "secret" | "remove" | "test"),
                ],
            ) => self.change_hook(request, &caller, Some(id), action),
            ("POST", ["accounts"]) => self.change_account(request, &caller, None, "create"),
            ("POST", ["accounts", name, action @ ("roles" | "password" | "remove")]) => {
                self.change_account(request, &caller, Some(name), action)
            }
            ("DELETE", ["session"]) => {
                self.sessions.end(caller.token);
                let name = &caller.name;
                let logged = self.journal.write(name, Some(peer), "sign-out", "", "");
                logged.map_err(failed)?;
                let mut reply = Reply::new(200, json!({}));
                reply.cookie = Some(cookie("", 0));
                Ok(reply)
            }
            ("GET", ["overview"]) => {
                let mut view = serde_json::to_value(self.fleet.overview(now())).map_err(failed)?;
                let active = self.policies.versions(1);
                view["active"] = json!(active.first());
                let waiting = self.policies.proposals(0);
                view["waiting"] = json!(waiting);
                if let Some((_, queue)) = &self.clickhouse {
                    view["clickhouse_dropped_total"] = json!(queue.dropped());
                }
                Ok(Reply::new(200, view))
            }
            ("GET", ["events"]) => Ok(Reply::new(200, json!({ "events": self.fleet.events() }))),
            // It changes nothing. A path or an address in a filter does not
            // belong into a URL, where logs and histories keep it.
            ("POST", ["analytics"]) => {
                let query: Query = body(request)?;
                let plan = self.history.plan(&query, now());
                let plan = plan.map_err(|mistake| Reply::error(422, &mistake))?;
                // Without a bound, somebody who may only read could pile up
                // questions until no thread is left for anybody else.
                let _held = Held::take(&self.searches, MAX_SEARCHES)
                    .ok_or_else(|| Reply::error(503, "Busy. Try again in a moment."))?;
                let answer = match self.ask_clickhouse(&plan) {
                    Some(answer) => answer,
                    None => {
                        let mut answer = self.history.read(&plan).map_err(failed)?;
                        answer.degraded = self.reads.is_some();
                        answer
                    }
                };
                let mut view = serde_json::to_value(&answer).map_err(failed)?;
                view["sampled"] = json!(answer.total > answer.stored);
                Ok(Reply::new(200, view))
            }
            ("GET", ["policy"]) => {
                let version = self.policies.active()?;
                let model = self.policies.check(&version.text).map(|c| c.policy).ok();
                // Says whether a proposal can carry upstreams, to everybody
                // who can read the policy.
                let networks: Vec<String> = self
                    .policies
                    .networks()
                    .iter()
                    .map(|n| n.to_string())
                    .collect();
                Ok(Reply::new(
                    200,
                    json!({ "version": version, "model": model, "upstream_networks": networks }),
                ))
            }
            ("POST", ["policy", "check"]) => {
                caller.needs(Permission::Propose, "Only an editor can check a policy.")?;
                let checked = self.policies.check(&body::<Check>(request)?.text)?;
                Ok(Reply::new(
                    200,
                    json!({ "hash": checked.hash, "model": checked.policy }),
                ))
            }
            ("GET", ["versions"]) => Ok(Reply::new(
                200,
                json!({ "versions": self.policies.versions(200) }),
            )),
            ("GET", ["versions", number]) => {
                let version = self.policies.version(id(number)?)?;
                Ok(Reply::new(200, json!({ "version": version })))
            }
            ("GET", ["proposals"]) => Ok(Reply::new(
                200,
                json!({ "proposals": self.policies.proposals(100) }),
            )),
            ("POST", ["proposals"]) => {
                caller.needs(Permission::Propose, "Only an editor can propose a change.")?;
                let change: Propose = body(request)?;
                let (actor, policies) = (caller.actor(), &self.policies);
                let Propose {
                    base,
                    summary,
                    text,
                    settings,
                } = change;
                let proposal =
                    policies.propose(actor, base, &summary, &text, settings, &self.journal)?;
                Ok(Reply::new(201, json!({ "proposal": proposal })))
            }
            ("GET", ["proposals", number]) => {
                let proposal = self.policies.proposal(id(number)?)?;
                let base = self.policies.version(proposal.base)?;
                Ok(Reply::new(
                    200,
                    json!({ "proposal": proposal, "base": base }),
                ))
            }
            ("POST", ["proposals", number, "approve"]) => {
                caller.needs(
                    Permission::Approve,
                    "Only an approver can approve a change.",
                )?;
                let note = body::<Decision>(request)?.note;
                let actor = caller.actor();
                let sequence = self
                    .policies
                    .approve(actor, id(number)?, &note, &self.journal)?;
                Ok(Reply::new(200, json!({ "sequence": sequence })))
            }
            ("POST", ["proposals", number, "reject"]) => {
                caller.needs(Permission::Approve, "Only an approver can reject a change.")?;
                let note = body::<Decision>(request)?.note;
                self.policies
                    .reject(caller.actor(), id(number)?, &note, &self.journal)?;
                Ok(Reply::new(200, json!({})))
            }
            ("POST", ["proposals", number, "withdraw"]) => {
                self.policies
                    .withdraw(caller.actor(), id(number)?, &self.journal)?;
                Ok(Reply::new(200, json!({})))
            }
            ("GET", ["audit"]) => {
                let entries = self.journal.latest(200).map_err(failed)?;
                Ok(Reply::new(200, json!({ "entries": entries })))
            }
            _ => Err(Reply::error(404, "Not found.")),
        }
    }

    pub(crate) fn oidc_return(&self, query: &str, cookies: &str, peer: IpAddr) -> Result<String> {
        let provider = self.oidc.as_ref().ok_or("OIDC disabled")?;
        let flow = provider.consume(query, cookies)?;
        let busy = self.oidc_sign_ins.fetch_add(1, Ordering::Relaxed) >= MAX_SIGN_INS;
        let result = if busy {
            Err("too many concurrent exchanges")
        } else {
            provider.finish(flow)
        };
        self.oidc_sign_ins.fetch_sub(1, Ordering::Relaxed);
        // A mapping to a group that does not exist gives nothing. Groups can
        // be made after the process started, so this is read at each sign-in.
        let result = result.and_then(|identity| self.known(identity));
        let (name, roles, groups, detail) = match result {
            Ok(identity) => identity,
            Err(reason) => {
                eprintln!("admin: OIDC sign-in failed: {reason}");
                self.journal
                    .write("oidc:unknown", Some(peer), "sign-in-failed", "", "")?;
                return Err("sign-in failed".into());
            }
        };
        let detail = match groups.as_slice() {
            [] => detail,
            groups => format!("{detail}, groups {}", groups.join(", ")),
        };
        self.journal
            .write(&name, Some(peer), "sign-in", "", &detail)?;
        let session = self
            .sessions
            .create(&name, "", Some(roles), groups, Some(peer), now())?;
        Ok(cookie(&session.token, 1800))
    }

    /// Keeps the groups of a sign-in that exist. A sign-in that is left
    /// with nothing is refused.
    fn known(
        &self,
        (name, roles, mut groups, detail): crate::oidc::Identity,
    ) -> std::result::Result<crate::oidc::Identity, &'static str> {
        let known = self.groups.list().map_err(|_| "groups unreadable")?;
        groups.retain(|group| known.iter().any(|one| &one.name == group));
        if roles.is_empty() && groups.is_empty() {
            return Err("only groups that do not exist matched");
        }
        Ok((name, roles, groups, detail))
    }

    fn caller<'a>(
        &self,
        request: &'a Request,
        peer: IpAddr,
    ) -> std::result::Result<Caller<'a>, Reply> {
        let refused = || Reply::error(401, "Sign in first.");
        let token = token(&request.cookie).ok_or_else(refused)?;
        let session = self.sessions.find(token, now(), !request.background);
        let session = session.ok_or_else(refused)?;
        // Read every time, so that a removed account or a changed role or
        // password counts from the next request on.
        let local = session.roles.is_none();
        let (roles, groups) = match session.roles {
            Some(roles) => (roles, session.groups),
            None => {
                let account = self.accounts.find(&session.name).map_err(failed)?;
                let account = account.filter(|a| a.credential == session.credential);
                // A session of an account that is gone or changed is over.
                // It must not keep its place in the table by asking again.
                if account.is_none() {
                    self.sessions.end(token);
                }
                let account = account.ok_or_else(refused)?;
                (account.roles, account.groups)
            }
        };
        Ok(Caller {
            name: session.name,
            permissions: self.held(&roles, &groups)?,
            roles,
            groups,
            credential: local.then_some(session.credential),
            peer,
            token,
            csrf: session.csrf,
        })
    }

    /// A person replaces their own password. It takes the current one, so a
    /// session that somebody else got hold of is not enough.
    fn change_password(&self, request: &Request, caller: &Caller) -> Answer {
        let NewPassword { current, new } = body(request)?;
        if caller.credential.is_none() {
            let message = "The sign-in provider manages the password of this account.";
            return Err(Reply::error(409, message));
        }
        if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&new.len()) {
            let message = format!("A password has {MIN_PASSWORD} to {MAX_PASSWORD} bytes.");
            return Err(Reply::error(422, &message));
        }
        if new == current {
            let message = "The new password is the same as the current one.";
            return Err(Reply::error(422, message));
        }
        let (name, peer) = (caller.name.as_str(), caller.peer);
        let write = |action| self.journal.write(name, Some(peer), action, "", "");
        if !self.proves(caller, &current)? {
            write("password-change-failed").map_err(failed)?;
            return Err(Reply::error(403, "The current password is wrong."));
        }
        let account = self.accounts.change_password(name, &new);
        let account = account.map_err(failed)?;
        self.sessions.renew(caller.token, &account.credential);
        write("password-change").map_err(failed)?;
        Ok(Reply::new(200, json!({})))
    }

    /// Whether the caller knows their own password. Guessing it here is as
    /// slow as at the sign-in, and a right one clears the count as there.
    fn proves(&self, caller: &Caller, password: &str) -> std::result::Result<bool, Reply> {
        // An account of the sign-in provider has no password here. Asking
        // must not count as a wrong password for its name.
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can do this.";
            return Err(Reply::error(403, message));
        }
        let account = self.check(&caller.name, password, caller.peer)?;
        Ok(account.is_some())
    }

    /// The account, if the password is right for the name.
    ///
    /// The attempt counts as a wrong password before the slow check
    /// starts. Otherwise requests at the same moment would all see no
    /// pause and each have a guess. A right password takes it back.
    fn check(
        &self,
        name: &str,
        password: &str,
        peer: IpAddr,
    ) -> std::result::Result<Option<crate::accounts::Account>, Reply> {
        if self.sign_ins.fetch_add(1, Ordering::Relaxed) >= MAX_SIGN_INS {
            self.sign_ins.fetch_sub(1, Ordering::Relaxed);
            return Err(Reply::error(503, "Busy. Try again in a moment."));
        }
        let reserved = self.attempts.attempt(name, peer, now());
        let checked = reserved.map(|reserved| (reserved, self.accounts.verify(name, password)));
        self.sign_ins.fetch_sub(1, Ordering::Relaxed);
        let (reserved, account) = checked.map_err(|wait| {
            let message = format!("Too many attempts. Try again in {wait} seconds.");
            Reply::error(429, &message)
        })?;
        let account = account.map_err(failed)?;
        if account.is_some() {
            self.attempts.succeeded(name, peer, now(), &reserved);
        }
        Ok(account)
    }

    /// An admin creates, changes or removes an alert. The webhooks that ask
    /// for alerts get its messages.
    fn change_alert(
        &self,
        request: &Request,
        caller: &Caller,
        id: Option<&str>,
        action: &str,
    ) -> Answer {
        caller.needs(Permission::Notify, "Only an admin can change alerts.")?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change alerts.";
            return Err(Reply::error(403, message));
        }
        let given: AlertBody = body(request)?;
        if id.is_some_and(|id| !self.hooks.has_alert(id)) {
            return Err(Reply::error(404, "Not found."));
        }
        let change = crate::hooks::AlertChange {
            name: given.name,
            filters: given.filters,
            limit: given.limit,
            minutes: given.minutes,
            enabled: given.enabled,
        };
        let parts = [
            change.name.is_some(),
            change.filters.is_some(),
            change.limit.is_some(),
            change.minutes.is_some(),
        ];
        let fits = match action {
            "create" => parts == [true; 4] && change.enabled.is_none(),
            "change" => parts.contains(&true) || change.enabled.is_some(),
            _ => parts == [false; 4] && change.enabled.is_none(),
        };
        if !fits {
            return Err(Reply::error(422, "This change takes other fields."));
        }
        let checked = self
            .hooks
            .check_alert(&change, action == "create", &self.history);
        checked.map_err(|message| Reply::error(422, &message))?;
        let write = |action: &str, target: &str, detail: &str| {
            self.journal
                .write(&caller.name, Some(caller.peer), action, target, detail)
        };
        if !self.proves(caller, &given.password)? {
            write("alert-change-failed", id.unwrap_or_default(), "").map_err(failed)?;
            return Err(Reply::error(403, "Your password is wrong."));
        }
        let name = change.name.clone().unwrap_or_default();
        match (action, id) {
            ("create", _) => {
                let id = crate::random_hex(8).map_err(failed)?;
                write("alert-create", &id, &name).map_err(failed)?;
                self.hooks
                    .create_alert(id.clone(), change)
                    .map_err(failed)?;
                Ok(Reply::new(201, json!({ "id": id })))
            }
            ("change", Some(id)) => {
                write("alert-change", id, &name).map_err(failed)?;
                self.hooks.change_alert(id, change).map_err(failed)?;
                Ok(Reply::new(200, json!({})))
            }
            (_, Some(id)) => {
                write("alert-remove", id, "").map_err(failed)?;
                self.hooks.remove_alert(id).map_err(failed)?;
                Ok(Reply::new(200, json!({})))
            }
            _ => Err(Reply::error(404, "Not found.")),
        }
    }

    /// An admin creates, changes, tests or removes a webhook. Like a change
    /// of an account it takes the password of the admin, since a webhook
    /// sends what happens here to another place.
    fn change_hook(
        &self,
        request: &Request,
        caller: &Caller,
        id: Option<&str>,
        action: &str,
    ) -> Answer {
        caller.needs(Permission::Notify, "Only an admin can change webhooks.")?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change webhooks.";
            return Err(Reply::error(403, message));
        }
        let given: HookChange = body(request)?;
        if id.is_some_and(|id| !self.hooks.has(id)) {
            return Err(Reply::error(404, "Not found."));
        }
        let change = crate::hooks::Change {
            name: given.name,
            url: given.url,
            events: given.events,
            enabled: given.enabled,
        };
        let whole = change.name.is_some() && change.url.is_some() && change.events.is_some();
        let empty = change.name.is_none() && change.url.is_none() && change.events.is_none();
        let fits = match action {
            "create" => whole && change.enabled.is_none(),
            "change" => !empty || change.enabled.is_some(),
            _ => empty && change.enabled.is_none(),
        };
        if !fits {
            return Err(Reply::error(422, "This change takes other fields."));
        }
        let invalid = |message: &str| Reply::error(422, message);
        self.hooks
            .check(&change, action == "create")
            .map_err(invalid)?;
        let write = |action: &str, target: &str, detail: &str| {
            self.journal
                .write(&caller.name, Some(caller.peer), action, target, detail)
        };
        // A test message says nothing that the receiver does not get anyway.
        if action != "test" && !self.proves(caller, &given.password)? {
            write("webhook-change-failed", id.unwrap_or_default(), "").map_err(failed)?;
            return Err(Reply::error(403, "Your password is wrong."));
        }
        // The address can hold a key of the receiver, so only the name of
        // the host is written down.
        let host = |url: &Option<String>| {
            let uri = url.as_deref().and_then(|u| u.parse::<http::Uri>().ok());
            uri.and_then(|u| u.host().map(str::to_string))
                .unwrap_or_default()
        };
        match (action, id) {
            ("create", _) => {
                let place = host(&change.url);
                let id = crate::random_hex(8).map_err(failed)?;
                write("webhook-create", &id, &place).map_err(failed)?;
                let (id, secret) = self.hooks.create_as(id, change).map_err(failed)?;
                Ok(Reply::new(201, json!({"id": id, "secret": secret})))
            }
            ("change", Some(id)) => {
                write("webhook-change", id, &host(&change.url)).map_err(failed)?;
                self.hooks.change(id, change).map_err(failed)?;
                Ok(Reply::new(200, json!({})))
            }
            ("secret", Some(id)) => {
                write("webhook-secret", id, "").map_err(failed)?;
                let secret = self.hooks.replace_secret(id).map_err(failed)?;
                Ok(Reply::new(200, json!({"secret": secret})))
            }
            ("remove", Some(id)) => {
                write("webhook-remove", id, "").map_err(failed)?;
                self.hooks.remove(id).map_err(failed)?;
                Ok(Reply::new(200, json!({})))
            }
            (_, Some(id)) => {
                write("webhook-test", id, "").map_err(failed)?;
                self.hooks.test(id, &caller.name).map_err(failed)?;
                Ok(Reply::new(202, json!({})))
            }
            _ => Err(Reply::error(404, "Not found.")),
        }
    }

    /// What an account with these roles and groups may do.
    pub(crate) fn held(
        &self,
        roles: &[Role],
        groups: &[String],
    ) -> std::result::Result<Vec<Permission>, Reply> {
        let added = self.groups.permissions(groups).map_err(failed)?;
        Ok(Permission::with(roles, &added))
    }

    /// An admin makes, changes or removes a group of their own making, with
    /// their password, as for an account.
    /// Sets for how many days requests stay in the history, or gives the
    /// setting back to the process file.
    fn change_retention(&self, request: &Request, caller: &Caller) -> Answer {
        caller.needs(
            Permission::Settings,
            "Only an admin can change the settings.",
        )?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change the settings.";
            return Err(Reply::error(403, message));
        }
        let change: Retention = body(request)?;
        if change.days.is_some_and(|days| !(1..=366).contains(&days)) {
            return Err(Reply::error(422, "The history keeps 1 to 366 days."));
        }
        let write = |action: &str, detail: &str| {
            let (who, peer) = (caller.name.as_str(), Some(caller.peer));
            self.journal
                .write(who, peer, action, "history-days", detail)
        };
        if !self.proves(caller, &change.password)? {
            write("settings-change-failed", "").map_err(failed)?;
            return Err(Reply::error(403, "Your password is wrong."));
        }
        let mut changed = self.runtime.read().map_err(failed)?;
        let file = self.file_history_days;
        let (before, after) = (
            changed.history_days.unwrap_or(file),
            change.days.unwrap_or(file),
        );
        let detail = match change.days {
            Some(_) => format!("{after} days (was {before})"),
            None => format!("{after} days from the file (was {before})"),
        };
        // The entry is written before the change, as for an account.
        write("settings-change", &detail).map_err(failed)?;
        changed.history_days = change.days;
        self.runtime.write(&changed).map_err(failed)?;
        self.history.keep_days(after.into());
        Ok(Reply::new(
            200,
            json!({"days": after, "changed": change.days.is_some()}),
        ))
    }

    fn change_group(
        &self,
        request: &Request,
        caller: &Caller,
        target: Option<&str>,
        action: &str,
    ) -> Answer {
        caller.needs(Permission::Accounts, "Only an admin can change groups.")?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change groups.";
            return Err(Reply::error(403, message));
        }
        let change: GroupChange = body(request)?;
        let name = target.unwrap_or(&change.name);
        let exists = self
            .groups
            .list()
            .map_err(failed)?
            .iter()
            .any(|g| g.name == name);
        let permissions = change.permissions.as_deref();
        match (action, permissions) {
            ("create", Some(_)) if exists => {
                return Err(Reply::error(409, "A group with this name exists."));
            }
            ("create" | "change", None) => {
                return Err(Reply::error(422, "A group needs a name and permissions."));
            }
            ("change" | "remove", _) if !exists => return Err(Reply::error(404, "Not found.")),
            ("remove", Some(_)) => {
                return Err(Reply::error(422, "This change takes other fields."));
            }
            _ => {}
        }
        if let Some(reason) = permissions.and_then(|held| crate::groups::refuse(name, held)) {
            return Err(Reply::error(422, reason));
        }
        // A change of a group is a change of what its members may do, and
        // nobody changes that for themselves.
        if caller.groups.iter().any(|group| group == name) {
            let message = "Another admin has to change a group that you are in.";
            return Err(Reply::error(403, message));
        }
        let members = self.accounts.list().map_err(failed)?;
        let used = members.iter().any(|a| a.groups.iter().any(|g| g == name));
        if action == "remove" && used {
            let message = "An account is still in this group. Take it out first.";
            return Err(Reply::error(409, message));
        }
        let who = caller.name.as_str();
        let write = |action: &str, detail: &str| {
            self.journal
                .write(who, Some(caller.peer), action, name, detail)
        };
        if !self.proves(caller, &change.password)? {
            write("group-change-failed", "").map_err(failed)?;
            return Err(Reply::error(403, "Your password is wrong."));
        }
        let listed = |held: &[Permission]| {
            let name = |p: &Permission| json!(p).as_str().unwrap_or("").to_string();
            let names: Vec<_> = held.iter().map(name).collect();
            names.join(", ")
        };
        let before = self.groups.list().map_err(failed)?;
        let before = before.iter().find(|group| group.name == name);
        let was = before.map(|group| format!(" (was {})", listed(&group.permissions)));
        // The entry is written before the change, as for an account.
        match permissions {
            Some(held) => {
                let entry = if exists {
                    "group-change"
                } else {
                    "group-create"
                };
                let detail = listed(held) + was.as_deref().unwrap_or("");
                write(entry, &detail).map_err(failed)?;
                let made = self.groups.set(name, held);
                made.map_err(|error| Reply::error(422, &error.to_string()))?;
                self.accounts.end_sessions_of(name).map_err(failed)?;
            }
            None => {
                write("group-remove", was.as_deref().unwrap_or("").trim()).map_err(failed)?;
                self.groups.remove(name).map_err(failed)?;
            }
        }
        Ok(Reply::new(200, json!({})))
    }

    /// An admin creates, changes or removes an account. Each change takes the
    /// password of the admin, so a session alone is not enough for it.
    fn change_account(
        &self,
        request: &Request,
        caller: &Caller,
        target: Option<&str>,
        action: &str,
    ) -> Answer {
        caller.needs(Permission::Accounts, "Only an admin can change accounts.")?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change accounts.";
            return Err(Reply::error(403, message));
        }
        let change: AccountChange = body(request)?;
        let name = target.unwrap_or(&change.name);
        // Nobody adds to their own rights, and so one admin always stays.
        if name == caller.name {
            let message =
                "Another admin has to change your account. Your own password is in your profile.";
            return Err(Reply::error(403, message));
        }
        let invalid = |message: &str| Err(Reply::error(422, message));
        let exists = self.accounts.find(name).map_err(failed)?.is_some();
        let roles = change.roles.as_deref();
        let new = change.new_password.as_deref();
        let groups = change.groups.as_deref();
        if groups.is_some() && !matches!(action, "create" | "roles") {
            return invalid("This change takes other fields.");
        }
        if let Some(groups) = groups {
            let known = self.groups.list().map_err(failed)?;
            let unknown = |name: &String| !known.iter().any(|group| &group.name == name);
            if groups.len() > crate::groups::MAX_GROUPS || groups.iter().any(unknown) {
                return invalid("An account can only be in groups that exist.");
            }
        }
        let password = format!("A password has {MIN_PASSWORD} to {MAX_PASSWORD} bytes.");
        match (action, roles, new) {
            ("create", Some(_), Some(new)) => {
                if exists {
                    return Err(Reply::error(409, "An account with this name exists."));
                }
                if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&new.len()) {
                    return invalid(&password);
                }
            }
            ("password", None, Some(new)) if exists => {
                if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&new.len()) {
                    return invalid(&password);
                }
            }
            ("roles", Some(_), None) | ("remove", None, None) if exists => {}
            ("create", ..) => return invalid("A new account needs a name, roles and a password."),
            _ if !exists => return Err(Reply::error(404, "Not found.")),
            _ => return invalid("This change takes other fields."),
        }
        let who = caller.name.as_str();
        let write = |action: &str, detail: &str| {
            self.journal
                .write(who, Some(caller.peer), action, name, detail)
        };
        if !self.proves(caller, &change.password)? {
            write("account-change-failed", "").map_err(failed)?;
            return Err(Reply::error(403, "Your password is wrong."));
        }
        let listed = |roles: &[Role]| {
            let mut names: Vec<_> = roles.iter().map(ToString::to_string).collect();
            names.extend(
                groups
                    .unwrap_or_default()
                    .iter()
                    .map(|group| format!("group {group}")),
            );
            names.join(", ")
        };
        // The entry is written before the change, as for a policy.
        match (action, roles, new) {
            ("create", Some(roles), Some(new)) => {
                write("account-create", &listed(roles)).map_err(failed)?;
                let made = self.accounts.set(name, roles, new);
                made.map_err(|error| Reply::error(422, &error.to_string()))?;
                if let Some(groups) = groups {
                    self.accounts.set_groups(name, groups).map_err(failed)?;
                }
            }
            ("roles", Some(roles), _) => {
                write("account-roles", &listed(roles)).map_err(failed)?;
                self.accounts.set_roles(name, roles).map_err(failed)?;
                if let Some(groups) = groups {
                    self.accounts.set_groups(name, groups).map_err(failed)?;
                }
            }
            ("password", _, Some(new)) => {
                write("account-password", "").map_err(failed)?;
                self.accounts.change_password(name, new).map_err(failed)?;
            }
            _ => {
                write("account-remove", "").map_err(failed)?;
                self.accounts.remove(name).map_err(failed)?;
            }
        }
        Ok(Reply::new(200, json!({})))
    }

    fn sign_in(&self, request: &Request, peer: IpAddr) -> Answer {
        let SignIn { name, password } = body(request)?;
        if name.len() > 64 {
            return Err(Reply::error(401, "The name or the password is wrong."));
        }
        let Some(account) = self.check(&name, &password, peer)? else {
            // People type passwords into the name field. Only a name that
            // exists goes into the log.
            let known = self.accounts.find(&name).map_err(failed)?.is_some();
            let who = if known { name.as_str() } else { "unknown" };
            let logged = self
                .journal
                .write(who, Some(peer), "sign-in-failed", "", "");
            logged.map_err(failed)?;
            return Err(Reply::error(401, "The name or the password is wrong."));
        };
        let logged = self.journal.write(&name, Some(peer), "sign-in", "", "");
        logged.map_err(failed)?;
        let started = self.sessions.start(&account, Some(peer), now());
        let started = started.map_err(failed)?;
        let mut reply = Reply::new(
            200,
            json!({"name":account.name,"roles":account.roles,"csrf":started.csrf,"local":true,
                "permissions":self.held(&account.roles, &account.groups)?,"groups":account.groups}),
        );
        reply.cookie = Some(cookie(&started.token, 12 * 60 * 60));
        Ok(reply)
    }
}

fn cookie(token: &str, seconds: u32) -> String {
    format!("{COOKIE}={token}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Strict")
}

fn id(text: &str) -> std::result::Result<u64, Reply> {
    text.parse().map_err(|_| Reply::error(404, "Not found."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_config::Format;
    use arkgate_state::Reader;
    use std::{fs, path::Path};

    const PASSWORD: &str = "synthetic-password-1";
    const FIRST: &str = "schema-version 1\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n";

    struct Admin {
        dir: tempfile::TempDir,
        api: Api,
    }

    struct Person {
        cookie: String,
        csrf: String,
    }

    fn config(dir: &Path) -> Config {
        config_with(dir, "")
    }

    fn config_with(dir: &Path, more: &str) -> Config {
        let text = "state \"admin\"\nstore \"store\"\nfiles \"files\"\ninitial \"policy.kdl\"\nbind \"127.0.0.1:443\"\n";
        fs::write(dir.join("admin.kdl"), format!("{text}{more}")).unwrap();
        Config::load(&dir.join("admin.kdl")).unwrap()
    }

    fn admin() -> Admin {
        admin_with("")
    }

    /// A ClickHouse that is away does not take Analytics with it: the files
    /// answer, and the answer says so.
    #[test]
    fn analytics_fall_back_to_the_files_when_clickhouse_is_away() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("policy.kdl"), FIRST).unwrap();
        fs::create_dir(dir.path().join("files")).unwrap();
        let secret = dir.path().join("ch.pass");
        fs::write(&secret, "synthetic").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        // A port that nothing listens on.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let more = format!(
            "clickhouse url=\"http://127.0.0.1:{port}/\" user=\"arkgate\" password-file=\"ch.pass\"\n"
        );
        let api = Api::open(&config_with(dir.path(), &more), Fleet::new(&[])).unwrap();
        api.accounts.set("cleo", &[Role::Viewer], PASSWORD).unwrap();
        let admin = Admin { dir, api };
        let cleo = admin.sign_in("cleo");
        let event = json!({"timestamp": now() - 5, "request_id": 1, "weight": 1.0, "replica": "a",
            "decision": "allow", "reasons": [], "shadow_reasons": [], "matched": []});
        admin.api.history.add(&[event], now());
        for _ in 0..2 {
            let reply = admin.send(&cleo, "POST", "analytics", json!({"last": 60}));
            assert_eq!(reply.status, 200);
            assert_eq!(reply.body["total"], 1);
            assert_eq!(reply.body["storage"], "files");
            assert_eq!(reply.body["degraded"], true);
        }
    }

    /// An admin role with more lines in its file.
    fn admin_with(more: &str) -> Admin {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("policy.kdl"), FIRST).unwrap();
        fs::create_dir(dir.path().join("files")).unwrap();
        let api = Api::open(&config_with(dir.path(), more), Fleet::new(&[])).unwrap();
        let set = |name, roles: &[Role]| api.accounts.set(name, roles, PASSWORD).unwrap();
        set("ada", &[Role::Editor, Role::Approver]);
        set("ben", &[Role::Approver]);
        set("cleo", &[Role::Viewer]);
        Admin { dir, api }
    }

    fn request(method: &str, path: &str, body: Value) -> Request {
        Request {
            method: method.into(),
            path: format!("/api/v1/{path}"),
            peer: Some("127.0.0.1".parse().unwrap()),
            host: "localhost".into(),
            origin: Some("https://localhost".into()),
            content_type: "application/json".into(),
            body: serde_json::to_vec(&body).unwrap(),
            ..Request::default()
        }
    }

    impl Admin {
        fn sign_in(&self, name: &str) -> Person {
            let body = json!({"name": name, "password": PASSWORD});
            let reply = self.api.handle(&request("POST", "session", body));
            assert_eq!(reply.status, 200);
            let cookie = reply.cookie.unwrap();
            for flag in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
                assert!(cookie.contains(flag));
            }
            Person {
                cookie: cookie.split(';').next().unwrap().into(),
                csrf: reply.body["csrf"].as_str().unwrap().into(),
            }
        }
        fn send(&self, who: &Person, method: &str, path: &str, body: Value) -> Reply {
            let mut request = request(method, path, body);
            request.cookie = who.cookie.clone();
            request.csrf = who.csrf.clone();
            self.api.handle(&request)
        }
        fn propose(&self, who: &Person, base: u64, text: &str) -> Reply {
            let body = json!({"base": base, "summary": "Change", "text": text});
            self.send(who, "POST", "proposals", body)
        }
        fn published(&self) -> arkgate_state::Release {
            let at = |name: &str| self.dir.path().join(name);
            let reader = Reader::open(&at("store"), &at("admin/signing.pub")).unwrap();
            reader.read().unwrap()
        }
    }

    const ENDPOINTS: [(&str, &str); 42] = [
        ("POST", "settings/history-days"),
        ("GET", "groups"),
        ("POST", "groups"),
        ("POST", "groups/oncall/change"),
        ("GET", "settings"),
        ("GET", "openapi.json"),
        ("GET", "tokens"),
        ("POST", "tokens"),
        ("DELETE", "tokens/id"),
        ("POST", "alerts"),
        ("POST", "alerts/id/change"),
        ("POST", "alerts/id/remove"),
        ("GET", "webhooks"),
        ("POST", "webhooks"),
        ("POST", "webhooks/id/change"),
        ("POST", "webhooks/id/secret"),
        ("POST", "webhooks/id/remove"),
        ("POST", "webhooks/id/test"),
        ("GET", "accounts"),
        ("POST", "accounts"),
        ("POST", "accounts/ben/roles"),
        ("POST", "accounts/ben/password"),
        ("POST", "accounts/ben/remove"),
        ("GET", "session"),
        ("DELETE", "session"),
        ("GET", "sessions"),
        ("DELETE", "sessions/0123456789abcdef"),
        ("POST", "password"),
        ("GET", "overview"),
        ("GET", "events"),
        ("POST", "analytics"),
        ("GET", "policy"),
        ("POST", "policy/check"),
        ("GET", "versions"),
        ("GET", "versions/1"),
        ("GET", "proposals"),
        ("POST", "proposals"),
        ("GET", "proposals/1"),
        ("POST", "proposals/1/approve"),
        ("POST", "proposals/1/reject"),
        ("POST", "proposals/1/withdraw"),
        ("GET", "audit"),
    ];

    #[test]
    fn an_admin_reads_the_settings_without_any_secret() {
        let admin = admin();
        let set = admin.api.accounts.set("root", &[Role::Admin], PASSWORD);
        set.unwrap();
        let (root, ada) = (admin.sign_in("root"), admin.sign_in("ada"));
        assert_eq!(admin.send(&ada, "GET", "settings", json!({})).status, 403);
        let reply = admin.send(&root, "GET", "settings", json!({}));
        assert_eq!(reply.status, 200);
        let all = reply.body["settings"].as_array().unwrap();
        let value = |name: &str| {
            let one = all.iter().find(|one| one["name"] == name);
            one.map(|one| one["value"].as_str().unwrap().to_string())
        };
        assert_eq!(value("history-days").as_deref(), Some("31"));
        assert!(value("state").unwrap().starts_with('/'));
        assert!(value("tls").unwrap().starts_with("Self-signed"));
        assert!(!reply.body.to_string().contains(PASSWORD));
    }

    #[test]
    fn the_days_of_history_change_with_a_password_and_outlive_a_start() {
        let admin = admin();
        admin
            .api
            .accounts
            .set("root", &[Role::Admin], PASSWORD)
            .unwrap();
        let (root, ada) = (admin.sign_in("root"), admin.sign_in("ada"));
        let set =
            |who: &Person, body: Value| admin.send(who, "POST", "settings/history-days", body);
        let shown = || admin.send(&root, "GET", "settings", json!({})).body["settings"][0].clone();
        assert_eq!(
            set(&ada, json!({"password": PASSWORD, "days": 7})).status,
            403
        );
        assert_eq!(
            set(&root, json!({"password": "wrong-password-1", "days": 7})).status,
            403
        );
        for days in [0, 367] {
            assert_eq!(
                set(&root, json!({"password": PASSWORD, "days": days})).status,
                422
            );
        }
        assert_eq!(
            set(&root, json!({"password": PASSWORD, "days": 7, "bind": 1})).status,
            400
        );
        assert_eq!(shown()["value"], "31");
        // Requests of ten days ago are there until the days go down.
        let now = now();
        let old = json!({"timestamp": now - 10 * 86_400, "decision": "allow", "path": "/old"});
        admin.api.history.add(&[old], now);
        let count = || {
            let reply = admin.send(&root, "POST", "analytics", json!({"last": 30 * 86_400}));
            reply.body["total"].clone()
        };
        assert_eq!(count(), 1);
        let reply = set(&root, json!({"password": PASSWORD, "days": 7}));
        assert_eq!(reply.body, json!({"days": 7, "changed": true}));
        assert_eq!(count(), 0);
        let row = shown();
        assert_eq!(row["value"], "7 (set here, the file says 31)");
        assert_eq!(
            (row["days"].as_u64(), row["changed"].as_bool()),
            (Some(7), Some(true))
        );

        let later = Api::open(&config(admin.dir.path()), Fleet::new(&[])).unwrap();
        assert_eq!(later.runtime.read().unwrap().history_days, Some(7));
        drop(later);
        let reply = set(&root, json!({"password": PASSWORD}));
        assert_eq!(reply.body, json!({"days": 31, "changed": false}));
        assert_eq!(shown()["value"], "31");
        let audit = admin
            .send(&root, "GET", "audit", json!({}))
            .body
            .to_string();
        for text in [
            "settings-change-failed",
            "7 days (was 31)",
            "31 days from the file (was 7)",
        ] {
            assert!(audit.contains(text), "{text}\n{audit}");
        }
    }

    #[test]
    fn every_endpoint_needs_a_session_and_every_write_its_token() {
        let admin = admin();
        let ada = admin.sign_in("ada");
        for (method, path) in ENDPOINTS.into_iter().chain([("GET", "no-such-thing")]) {
            let mut plain = request(method, path, json!({}));
            assert_eq!(admin.api.handle(&plain).status, 401, "{method} {path}");
            plain.cookie = format!("{COOKIE}={}", "0".repeat(64));
            assert_eq!(admin.api.handle(&plain).status, 401, "{method} {path}");
            if method != "GET" {
                plain.cookie = ada.cookie.clone();
                assert_eq!(admin.api.handle(&plain).status, 403, "{method} {path}");
                plain.csrf = ada.csrf.clone();
                for origin in [None, Some("https://example.com"), Some("http://localhost")] {
                    plain.origin = origin.map(str::to_owned);
                    assert_eq!(admin.api.handle(&plain).status, 403, "{method} {path}");
                }
            }
        }
        let spec = admin.send(&ada, "GET", "openapi.json", json!({}));
        assert_eq!(spec.body["openapi"], "3.1.0");
        // None of these attempts ended the session.
        assert_eq!(admin.send(&ada, "GET", "session", json!({})).status, 200);
        assert_eq!(admin.send(&ada, "DELETE", "session", json!({})).status, 200);
        assert_eq!(admin.send(&ada, "GET", "session", json!({})).status, 401);
    }

    #[test]
    fn mcp_never_executes_notifications_and_shares_api_permissions() {
        let a = admin();
        let ada = a.sign_in("ada");
        let key = |scope| {
            a.send(
                &ada,
                "POST",
                "tokens",
                json!({"scope":scope,"name":"client","expires":now()+600}),
            )
            .body["token"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let read = key("read");
        let write = key("write");
        let invoke = |key: &str, msg: Value| {
            let mut r = request("POST", "mcp", msg);
            r.authorization = Some(format!("Bearer {key}"));
            r.origin = None;
            a.api.mcp(r)
        };
        let mut call = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"propose","arguments":{"text":FIRST.replace("fail-closed","fail-open"),"base":1,"summary":"Update"}}});
        assert_eq!(invoke(&write, call.clone()).status, 202);
        call["id"] = json!(1);
        assert_eq!(invoke(&read, call.clone()).body["result"]["isError"], true);
        assert!(a.api.policies.proposals(100).is_empty());
        let response = invoke(&write, call.clone());
        assert_eq!(
            response.body["result"]["structuredContent"]["data"]["proposal"]["author"],
            "ada"
        );
        call["params"]["name"] = json!("approve");
        assert_eq!(invoke(&write, call).body["error"]["code"], -32602);
        assert_eq!(a.published().sequence, 1);
    }

    #[test]
    fn a_viewer_reads_events_but_cannot_propose_or_check() {
        let a = admin();
        let cleo = a.sign_in("cleo");
        let key = a
            .send(
                &cleo,
                "POST",
                "tokens",
                json!({"scope":"write","name":"client","expires":now()+600}),
            )
            .body["token"]
            .as_str()
            .unwrap()
            .to_string();
        let call = |id, name: &str, arguments: Value| {
            let mut r = request(
                "POST",
                "mcp",
                json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
                    "params":{"name":name,"arguments":arguments}}),
            );
            r.authorization = Some(format!("Bearer {key}"));
            r.origin = None;
            a.api.mcp(r)
        };
        // The viewer role may read everything.
        let events = call(1, "events", json!({}));
        assert_eq!(events.body["result"]["isError"], false, "{}", events.body);
        assert!(events.body["result"]["structuredContent"]["data"]["events"].is_array());
        // Proposing and checking a policy need the editor role, also over MCP.
        let next = FIRST.replace("fail-closed", "fail-open");
        for (id, name, arguments) in [
            (
                2,
                "propose",
                json!({"base":1,"summary":"Update","text":&next}),
            ),
            (3, "policy_check", json!({"text":&next})),
        ] {
            let reply = call(id, name, arguments);
            assert_eq!(reply.body["result"]["isError"], true, "{name}");
            let error = reply.body["result"]["structuredContent"]["data"]["error"]
                .as_str()
                .unwrap();
            assert!(error.contains("editor"), "{name}: {error}");
        }
        assert!(a.api.policies.proposals(100).is_empty());
        assert_eq!(a.propose(&cleo, 1, &next).status, 403);
        assert_eq!(
            a.send(&cleo, "POST", "policy/check", json!({"text":next}))
                .status,
            403
        );
        assert_eq!(a.send(&cleo, "GET", "events", json!({})).status, 200);
    }

    #[test]
    fn usage_is_sampled_and_old_credentials_are_pruned() {
        let a = admin();
        let issue = |who: &Person| {
            a.send(
                who,
                "POST",
                "tokens",
                json!({"name":"client","expires":now()+600}),
            )
            .body
        };
        let ada = a.sign_in("ada");
        let first = issue(&ada);
        let mut req = request("GET", "overview", json!({}));
        req.authorization = Some(format!("Bearer {}", first["token"].as_str().unwrap()));
        for _ in 0..50 {
            assert_eq!(a.api.handle(&req).status, 200);
        }
        let list = a.send(&ada, "GET", "tokens", json!({})).body;
        assert!(list["tokens"][0]["used"].is_u64());
        req.path = "/api/v1/tokens".into();
        for _ in 0..2 {
            assert_eq!(a.api.handle(&req).status, 403);
        }
        let log = a.api.journal.latest(100).unwrap();
        for action in ["token-use", "token-denied"] {
            assert_eq!(log.iter().filter(|e| e.action == action).count(), 1);
        }
        a.api.accounts.remove("ada").unwrap();
        issue(&a.sign_in("ben"));
        let file = fs::read_to_string(a.dir.path().join("admin/tokens.json")).unwrap();
        assert!(!file.contains(first["id"].as_str().unwrap()));
    }

    #[test]
    fn personal_access_is_scoped_audited_and_revocable() {
        let a = admin();
        let ada = a.sign_in("ada");
        let ben = a.sign_in("ben");
        let issue = |grant| a.send(&ada, "POST", "tokens", grant);
        let expiry = now() + 3600;
        assert_eq!(issue(json!({"name":"expired","expires":now()})).status, 422);
        let read = issue(json!({"name":"report","expires":expiry})).body;
        let key = read["token"].as_str().unwrap();
        let use_key = |api: &Api, secret: &str, method, path, body| {
            let mut r = request(method, path, body);
            r.origin = None;
            r.authorization = Some(format!("Bearer {secret}"));
            api.handle(&r).status
        };
        let again = Api::open(&config(a.dir.path()), Fleet::new(&[])).unwrap();
        assert_eq!(use_key(&again, key, "GET", "policy", json!({})), 200);
        assert_eq!(
            use_key(&a.api, key, "POST", "analytics", json!({"last":60})),
            200
        );
        assert_eq!(use_key(&a.api, key, "POST", "proposals", json!({})), 403);
        let write = issue(json!({"name":"ci","scope":"write","expires":expiry})).body;
        let writer = write["token"].as_str().unwrap();
        let proposal =
            json!({"base":1,"summary":"Change","text":FIRST.replace("fail-closed","fail-open")});
        assert_eq!(use_key(&a.api, writer, "POST", "proposals", proposal), 201);
        for path in [
            "proposals/1/approve",
            "proposals/1/reject",
            "tokens",
            "session",
            "password",
        ] {
            assert_eq!(use_key(&a.api, writer, "POST", path, json!({})), 403);
        }
        for (method, path) in [
            ("GET", "accounts"),
            ("POST", "accounts"),
            ("POST", "accounts/x/roles"),
            ("GET", "groups"),
            ("POST", "groups"),
            ("GET", "sessions"),
            ("DELETE", "sessions/id"),
            ("GET", "tokens"),
            ("DELETE", "tokens/id"),
        ] {
            assert_eq!(use_key(&a.api, writer, method, path, json!({})), 403);
        }
        let list = a.send(&ada, "GET", "tokens", json!({})).body;
        assert_eq!(list["tokens"].as_array().unwrap().len(), 2);
        assert_eq!(
            a.send(&ben, "GET", "tokens", json!({})).body["tokens"],
            json!([])
        );
        let path = format!("tokens/{}", read["id"].as_str().unwrap());
        assert_eq!(a.send(&ben, "DELETE", &path, json!({})).status, 404);
        assert_eq!(a.send(&ada, "DELETE", &path, json!({})).status, 200);
        assert_eq!(use_key(&a.api, key, "GET", "policy", json!({})), 401);
        let state = a.dir.path().join("admin");
        let log = fs::read_to_string(state.join("audit.jsonl")).unwrap();
        for action in ["token-use", "token-create", "token-denied", "token-revoke"] {
            assert!(log.contains(action));
        }
        for text in [
            log,
            list.to_string(),
            fs::read_to_string(state.join("tokens.json")).unwrap(),
        ] {
            assert!(!text.contains(writer) && !text.contains(key));
        }
        a.api.accounts.remove("ada").unwrap();
        assert_eq!(use_key(&a.api, writer, "GET", "policy", json!({})), 401);
    }

    #[test]
    fn a_change_needs_a_second_person_and_then_reaches_the_store() {
        let admin = admin();
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        assert_eq!(admin.published().sequence, 1);
        let next = FIRST.replace("fail-closed", "fail-open");
        let reply = admin.propose(&ada, 1, &next);
        assert_eq!(reply.status, 201, "{}", reply.body);
        assert_eq!(reply.body["proposal"]["id"], 1);
        // Ada is an approver too, and still cannot approve her own change.
        let approve = |who| admin.send(who, "POST", "proposals/1/approve", json!({"note": "ok"}));
        assert_eq!(approve(&ada).status, 403);
        assert_eq!(admin.published().sequence, 1);
        let reply = approve(&ben);
        assert_eq!((reply.status, &reply.body["sequence"]), (200, &json!(2)));
        let published = admin.published();
        assert_eq!(published.sequence, 2);
        assert_eq!(approve(&ben).status, 409);
        let active = admin.send(&ada, "GET", "policy", json!({})).body;
        assert_eq!(active["version"]["text"], next);
        assert_eq!(active["version"]["approver"], "ben");
        assert_eq!(active["version"]["hash"], published.hash);
        assert_eq!(active["model"]["routes"][0]["id"], "app");
        let audit = admin.send(&ada, "GET", "audit", json!({})).body;
        let actions: Vec<_> = audit["entries"].as_array().unwrap().iter().collect();
        let actions: Vec<_> = actions
            .iter()
            .map(|e| e["action"].as_str().unwrap())
            .collect();
        assert_eq!(
            actions,
            ["approve", "propose", "sign-in", "sign-in", "publish"]
        );
    }

    #[test]
    fn local_login_has_its_own_capacity_and_all_callers_can_read() {
        let admin = admin();
        admin
            .api
            .oidc_sign_ins
            .store(MAX_SIGN_INS, Ordering::Relaxed);
        let editor = admin.sign_in("ada");
        let mut req = request("GET", "session", json!({}));
        req.cookie = editor.cookie;
        let caller = admin.api.caller(&req, req.peer.unwrap()).unwrap();
        assert!(caller.needs(Permission::Read, "read").is_ok());
    }

    #[test]
    fn the_roles_give_the_permissions_of_the_decision_record() {
        use Permission::*;
        let table: [(Role, &[Permission]); 4] = [
            (Role::Viewer, &[Read]),
            (Role::Editor, &[Read, Propose]),
            (Role::Approver, &[Read, Approve]),
            (Role::Admin, &[Read, Notify, Settings, Accounts]),
        ];
        for (role, expected) in table {
            assert_eq!(Permission::of(&[role]), expected, "{role}");
        }
        assert_eq!(Permission::of(&[]), [Read]);
        let both = Permission::of(&[Role::Approver, Role::Editor]);
        assert_eq!(both, [Read, Propose, Approve]);

        let admin = admin();
        let ada = admin.sign_in("ada");
        let session = admin.send(&ada, "GET", "session", json!({})).body;
        assert_eq!(
            session["permissions"],
            json!(["read", "propose", "approve"])
        );
    }

    #[test]
    fn roles_limit_what_a_person_can_do() {
        let admin = admin();
        let [ada, ben, cleo] = ["ada", "ben", "cleo"].map(|name| admin.sign_in(name));
        let next = FIRST.replace("fail-closed", "fail-open");
        for who in [&ben, &cleo] {
            assert_eq!(admin.propose(who, 1, &next).status, 403);
            let check = admin.send(who, "POST", "policy/check", json!({"text": next}));
            assert_eq!(check.status, 403);
        }
        assert_eq!(admin.propose(&ada, 1, &next).status, 201);
        for action in ["approve", "reject", "withdraw"] {
            let path = format!("proposals/1/{action}");
            assert_eq!(admin.send(&cleo, "POST", &path, json!({})).status, 403);
        }
        for path in [
            "overview",
            "events",
            "policy",
            "versions",
            "proposals",
            "audit",
        ] {
            assert_eq!(admin.send(&cleo, "GET", path, json!({})).status, 200);
        }
        let ask = |query| admin.send(&cleo, "POST", "analytics", query);
        assert_eq!(ask(json!({"last": 60})).body["total"], 0);
        assert_eq!(ask(json!({"last": 60})).body["storage"], "files");
        assert_eq!(ask(json!({"last": 60})).body["degraded"], false);
        assert_eq!(ask(json!({"last": 60, "group": "body"})).status, 422);
        let trace = |id: &str| json!({"last": 60, "filters": [{"field": "trace", "op": "is", "values": [id]}]});
        assert_eq!(ask(trace("a3f09c1b7e24d5c8")).status, 200);
        let refused = ask(trace("a3f09c1b' OR 1=1 --"));
        assert_eq!(refused.status, 422);
        // The answer does not repeat what was sent.
        assert!(!refused.body.to_string().contains("OR 1=1"));
        assert_eq!(ask(json!({"last": 60, "surprise": 1})).status, 400);
        // A role that is taken away counts for a session that is open.
        let accounts = &admin.api.accounts;
        accounts.set("ben", &[], "another-password-2").unwrap();
        let reply = admin.send(&ben, "POST", "proposals/1/approve", json!({}));
        assert_eq!(reply.status, 401);
        accounts.remove("cleo").unwrap();
        let before = admin.api.sessions.count();
        assert_eq!(admin.send(&cleo, "GET", "policy", json!({})).status, 401);
        // The session of the removed account gave its place back.
        assert_eq!(admin.api.sessions.count(), before - 1);
    }

    #[test]
    fn a_wide_network_does_not_allow_loopback_or_link_local_upstreams() {
        let upstream = |address: &str| json!({"upstreams": [{"name": "app", "address": address}]});
        let wide = "upstream-network \"0.0.0.0/0\"\nupstream-network \"10.0.0.0/8\"\nupstream-network \"::/0\"\n";
        let admin = admin_with(wide);
        let ada = admin.sign_in("ada");
        let propose = |address: &str| {
            let body = json!({"base": 1, "summary": "Change", "text": FIRST, "settings": upstream(address)});
            admin.send(&ada, "POST", "proposals", body)
        };
        for refused in [
            "127.0.0.1:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[64:ff9b::7f00:1]:80",
            "169.254.169.254:80",
            "[::ffff:169.254.169.254]:80",
            "[fe80::1]:80",
            "[fd00:ec2::254]:80",
            "224.0.0.1:80",
            "255.255.255.255:80",
        ] {
            let reply = propose(refused);
            assert_eq!(reply.status, 422, "{refused}");
            assert_eq!(reply.body["problems"][0]["location"], "settings.upstreams");
            let message = reply.body["problems"][0]["message"].as_str().unwrap();
            assert!(
                message.contains("the upstream app has a "),
                "{refused}: {message}"
            );
        }
        assert_eq!(propose("[::ffff:10.0.0.5]:80").status, 201);
        // A network inside the range allows it, and the place where this
        // role listens is never an upstream.
        let near = "upstream-network \"127.0.0.0/8\"\nupstream-network \"192.0.2.0/24\"\nproxy name=\"far\" metrics=\"10.0.0.4:9000\"\nupstream-network \"10.0.0.0/8\"\n";
        let admin = admin_with(near);
        let ada = admin.sign_in("ada");
        let propose = |address: &str| {
            let body = json!({"base": 1, "summary": "Change", "text": FIRST, "settings": upstream(address)});
            admin.send(&ada, "POST", "proposals", body).status
        };
        assert_eq!(propose("10.0.0.4:9000"), 422);
        assert_eq!(propose("[::ffff:10.0.0.4]:9000"), 422);
        assert_eq!(propose("169.254.169.254:80"), 422);
        assert_eq!(propose("127.0.0.1:8080"), 201);
    }

    #[test]
    fn the_place_where_the_admin_role_listens_is_not_an_upstream() {
        let upstream = |address: &str| json!({"upstreams": [{"name": "app", "address": address}]});
        let networks = "upstream-network \"10.0.0.0/8\"\nupstream-network \"127.0.0.0/8\"\n";
        let open = |bind: &str| {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("policy.kdl"), FIRST).unwrap();
            fs::create_dir(dir.path().join("files")).unwrap();
            let text = format!(
                "state \"admin\"\nstore \"store\"\nfiles \"files\"\ninitial \"policy.kdl\"\nbind \"{bind}\"\n{networks}"
            );
            fs::write(dir.path().join("admin.kdl"), text).unwrap();
            let config = Config::load(&dir.path().join("admin.kdl")).unwrap();
            let api = Api::open(&config, Fleet::new(&[])).unwrap();
            let roles = [Role::Editor, Role::Approver];
            api.accounts.set("ada", &roles, PASSWORD).unwrap();
            Admin { dir, api }
        };
        let propose = |admin: &Admin, address: &str| {
            let ada = admin.sign_in("ada");
            let body = json!({"base": 1, "summary": "Change", "text": FIRST, "settings": upstream(address)});
            admin.send(&ada, "POST", "proposals", body)
        };
        // An address that every proxy reaches this role at.
        let far = open("10.0.0.2:443");
        for refused in ["10.0.0.2:443", "[::ffff:10.0.0.2]:443"] {
            let reply = propose(&far, refused);
            assert_eq!(reply.status, 422, "{refused}");
            let message = reply.body["problems"][0]["message"].as_str().unwrap();
            assert!(
                message.contains("an address that Arkgate uses"),
                "{message}"
            );
        }
        assert_eq!(propose(&far, "10.0.0.2:444").status, 201);
        // Loopback is another place on each host, so a proxy decides.
        let near = open("127.0.0.1:443");
        assert_eq!(propose(&near, "127.0.0.1:443").status, 201);
    }

    #[test]
    fn upstreams_change_through_a_proposal_inside_the_networks_of_the_file() {
        let upstream = |address: &str| json!({"upstreams": [{"name": "app", "address": address}]});
        let change = |text: &str, base: u64, settings: Value| {
            let mut body = json!({"base": base, "summary": "Change", "text": text});
            if !settings.is_null() {
                body["settings"] = settings;
            }
            body
        };
        // Without a network in the file no proposal carries upstreams.
        let closed = admin();
        let ada = closed.sign_in("ada");
        let reply = closed.send(
            &ada,
            "POST",
            "proposals",
            change(FIRST, 1, upstream("10.0.0.5:80")),
        );
        assert_eq!(reply.status, 422);
        assert_eq!(reply.body["problems"][0]["location"], "settings.upstreams");
        let shown = closed.send(&ada, "GET", "policy", json!({})).body;
        assert_eq!(shown["upstream_networks"], json!([]));

        let networks = "upstream-network \"10.0.0.0/8\"\n";
        let admin = admin_with(networks);
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        let propose = |text: &str, base, settings| {
            admin.send(&ada, "POST", "proposals", change(text, base, settings))
        };
        let approve = |id: u64| {
            let reply = admin.send(&ben, "POST", &format!("proposals/{id}/approve"), json!({}));
            assert_eq!(reply.status, 200, "{}", reply.body);
        };
        for refused in [
            upstream("192.0.2.1:80"),
            upstream("169.254.169.254:80"),
            upstream("10.0.0.5:0"),
            json!({"upstreams": [{"name": "app", "address": "10.0.0.5:80"}, {"name": "app", "address": "10.0.0.6:80"}]}),
        ] {
            assert_eq!(propose(FIRST, 1, refused.clone()).status, 422, "{refused}");
        }
        assert_eq!(
            propose(FIRST, 1, json!({"upstreams": [], "limits": 1})).status,
            400
        );

        // The same policy text with upstreams is a change.
        let reply = propose(FIRST, 1, upstream("10.0.0.5:80"));
        assert_eq!(reply.status, 201, "{}", reply.body);
        let first = &reply.body["proposal"]["settings"]["upstreams"][0];
        assert_eq!(
            first,
            &json!({"name": "app", "address": "10.0.0.5:80", "honeypot": false})
        );
        assert!(admin.published().settings.is_none());
        approve(1);
        let address = |admin: &Admin| {
            let settings = admin.published().settings;
            settings.map(|s| s.upstreams[0].address.to_string())
        };
        assert_eq!(address(&admin).as_deref(), Some("10.0.0.5:80"));
        let version = admin.send(&ada, "GET", "versions/2", json!({})).body;
        let first = &version["version"]["settings"]["upstreams"][0];
        assert_eq!(first["address"], "10.0.0.5:80");
        assert_eq!(propose(FIRST, 2, upstream("10.0.0.5:80")).status, 409);

        // A proposal without settings keeps those of the active version.
        let open = FIRST.replace("fail-closed", "fail-open");
        assert_eq!(propose(&open, 2, Value::Null).status, 201);
        approve(2);
        assert_eq!(address(&admin).as_deref(), Some("10.0.0.5:80"));
        assert_eq!(propose(&open, 3, upstream("10.0.0.6:80")).status, 201);
        approve(3);
        assert_eq!(address(&admin).as_deref(), Some("10.0.0.6:80"));

        // After a restart the active upstreams are still the base, and a
        // file without the network refuses what was proposed before.
        let later = Api::open(&config_with(admin.dir.path(), networks), Fleet::new(&[])).unwrap();
        assert_eq!(
            later
                .policies
                .active()
                .unwrap()
                .settings
                .unwrap()
                .upstreams
                .len(),
            1
        );
        drop(later);

        // An empty list takes the upstreams away.
        assert_eq!(propose(&open, 4, json!({"upstreams": []})).status, 201);
        approve(4);
        assert!(admin.published().settings.is_none());

        let audit = admin.send(&ben, "GET", "audit", json!({})).body.to_string();
        for text in [
            "version 2, upstreams: app new at 10.0.0.5:80",
            "version 4, upstreams: app 10.0.0.5:80 to 10.0.0.6:80",
            "version 5, upstreams: app removed from 10.0.0.6:80",
        ] {
            assert!(audit.contains(text), "{text}\n{audit}");
        }
        assert!(audit.contains("\"version 3\""), "{audit}");
    }

    #[test]
    fn old_invalid_and_unchanged_proposals_are_refused() {
        let admin = admin();
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        let reply = admin.propose(&ada, 1, "schema-version 1\nroute {\n");
        assert_eq!(reply.status, 422);
        assert!(reply.body["problems"][0]["line"].is_u64(), "{}", reply.body);
        let failing = format!(
            "{FIRST}test \"t\" {{\n    request method=\"GET\" path=\"/\"\n    expect \"block\"\n}}\n"
        );
        assert_eq!(admin.propose(&ada, 1, &failing).status, 422);
        let outside = FIRST.replace("upstream", "crs \"../admin/signing.pem\"\n    upstream");
        assert_eq!(admin.propose(&ada, 1, &outside).status, 422);
        assert_eq!(admin.propose(&ada, 1, FIRST).status, 409);
        let open = FIRST.replace("fail-closed", "fail-open");
        let moved = FIRST.replace("path-prefix=\"/\"", "path-prefix=\"/a\"");
        assert_eq!(admin.propose(&ada, 1, &open).status, 201);
        assert_eq!(admin.propose(&ada, 1, &moved).status, 201);
        let act = |id: u64, action: &str| {
            admin.send(&ben, "POST", &format!("proposals/{id}/{action}"), json!({}))
        };
        assert_eq!(act(1, "approve").status, 200);
        // The second one would undo the first without anybody noticing.
        assert_eq!(act(2, "approve").status, 409);
        assert_eq!(act(2, "withdraw").status, 403);
        assert_eq!(act(2, "reject").status, 200);
        assert_eq!(act(2, "approve").status, 409);
        assert_eq!(act(3, "approve").status, 404);
        assert_eq!(admin.propose(&ada, 1, &moved).status, 409);
        assert_eq!(admin.published().sequence, 2);
    }

    #[test]
    fn analytics_questions_have_a_bound() {
        let admin = admin();
        let ada = admin.sign_in("ada");
        let ask = || admin.send(&ada, "POST", "analytics", json!({"last": 60}));
        assert_eq!(ask().status, 200);
        admin.api.searches.store(MAX_SEARCHES, Ordering::Relaxed);
        let busy = ask();
        assert_eq!(busy.status, 503, "{}", busy.body);
        // A refused question gives its place back, and so does an answered one.
        assert_eq!(admin.api.searches.load(Ordering::Relaxed), MAX_SEARCHES);
        admin
            .api
            .searches
            .store(MAX_SEARCHES - 1, Ordering::Relaxed);
        assert_eq!(ask().status, 200);
        assert_eq!(admin.api.searches.load(Ordering::Relaxed), MAX_SEARCHES - 1);
    }

    /// Whoever may propose cannot fill the disk with proposals that they
    /// withdraw again: only the newest of their own are kept. What another
    /// person proposed, and what an approver rejected, stays.
    #[test]
    fn old_withdrawn_proposals_of_an_author_are_removed() {
        let admin = admin();
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        let text = |n: u32| FIRST.replace("path-prefix=\"/\"", &format!("path-prefix=\"/p{n}\""));
        // Number 1 is rejected, number 2 is withdrawn by another author.
        assert_eq!(admin.propose(&ada, 1, &text(1)).status, 201);
        assert_eq!(
            admin
                .send(&ben, "POST", "proposals/1/reject", json!({}))
                .status,
            200
        );
        let set = admin.api.accounts.set("dan", &[Role::Editor], PASSWORD);
        set.unwrap();
        let dan = admin.sign_in("dan");
        assert_eq!(admin.propose(&dan, 1, &text(2)).status, 201);
        assert_eq!(
            admin
                .send(&dan, "POST", "proposals/2/withdraw", json!({}))
                .status,
            200
        );
        // A file that is gone already does not stop a later decision.
        for round in 3..=9 {
            assert_eq!(admin.propose(&ada, 1, &text(round)).status, 201);
            if round == 4 {
                fs::remove_file(admin.dir.path().join("admin/proposals/00000003.json")).unwrap();
            }
            let path = format!("proposals/{round}/withdraw");
            assert_eq!(
                admin.send(&ada, "POST", &path, json!({})).status,
                200,
                "{round}"
            );
        }
        let get = |id: u32| {
            admin
                .send(&ada, "GET", &format!("proposals/{id}"), json!({}))
                .status
        };
        assert_eq!([get(1), get(2)], [200, 200]);
        assert_eq!([get(3), get(4), get(5)], [404, 404, 404]);
        assert_eq!([get(6), get(9)], [200, 200]);
        let files = fs::read_dir(admin.dir.path().join("admin/proposals")).unwrap();
        assert_eq!(files.count(), 6);
        // The numbers go on, and the audit log has every one.
        let reply = admin.propose(&ada, 1, &FIRST.replace("fail-closed", "fail-open"));
        assert_eq!(reply.body["proposal"]["id"], 10, "{}", reply.body);
        let audit = fs::read_to_string(admin.dir.path().join("admin/audit.jsonl")).unwrap();
        assert_eq!(audit.matches("\"withdraw\"").count(), 8, "{audit}");
    }

    #[test]
    fn a_referenced_file_that_changes_after_the_proposal_stops_it() {
        let admin = admin();
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        let schema = admin.dir.path().join("files/body.json");
        fs::write(&schema, r#"{"type":"object"}"#).unwrap();
        let next = FIRST.replace(
            "    on-engine-error",
            "    body content-type=\"application/json\" {\n        max-bytes 1024\n        max-inspect-time \"5ms\"\n        on-oversize \"block\" status=413\n        on-unparseable \"block\" status=400\n        schema \"body.json\"\n    }\n    on-engine-error",
        );
        let reply = admin.propose(&ada, 1, &next);
        assert_eq!(reply.status, 201, "{}", reply.body);
        fs::write(&schema, r#"{"type":"array"}"#).unwrap();
        let reply = admin.send(&ben, "POST", "proposals/1/approve", json!({}));
        assert_eq!(reply.status, 409);
        assert_eq!(admin.published().sequence, 1);
    }

    #[test]
    fn a_restart_keeps_versions_and_finishes_an_interrupted_approval() {
        let admin = admin();
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        let next = FIRST.replace("fail-closed", "fail-open");
        admin.propose(&ada, 1, &next);
        let file = admin.dir.path().join("admin/proposals/00000001.json");
        let pending = fs::read(&file).unwrap();
        admin.send(&ben, "POST", "proposals/1/approve", json!({}));
        // As after a crash between the publication and the bookkeeping.
        fs::write(&file, pending).unwrap();
        let versions = admin.dir.path().join("admin/versions");
        let text = fs::read_to_string(versions.join("00000002.json")).unwrap();
        let lost = text.replace("\"sequence\":2", "\"sequence\":3");
        fs::write(versions.join("00000003.json"), lost).unwrap();
        let config = config(admin.dir.path());
        let again = Api::open(&config, Fleet::new(&[])).unwrap();
        assert_eq!(again.policies.active_sequence(), 2);
        assert!(!versions.join("00000003.json").exists());
        let proposal = again.policies.proposal(1).unwrap();
        assert_eq!(proposal.decided_by.as_deref(), Some("ben"));
        assert_eq!(proposal.state, crate::policies::State::Approved);
        // An empty store next to known versions is a loss, not a first start.
        fs::remove_dir_all(admin.dir.path().join("store")).unwrap();
        assert!(Api::open(&config, Fleet::new(&[])).is_err());
    }

    #[test]
    fn an_older_store_is_refused_and_no_version_is_lost() {
        let admin = admin();
        let (ada, ben) = (admin.sign_in("ada"), admin.sign_in("ben"));
        let active = admin.dir.path().join("store/active.json");
        let first = fs::read(&active).unwrap();
        admin.propose(&ada, 1, &FIRST.replace("fail-closed", "fail-open"));
        admin.send(&ben, "POST", "proposals/1/approve", json!({}));
        let second = fs::read(&active).unwrap();
        let config = config(admin.dir.path());
        let open = || Api::open(&config, Fleet::new(&[]));
        let record = admin.dir.path().join("admin/versions/00000002.json");
        fs::write(&active, first).unwrap();
        let error = open().err().unwrap().to_string();
        assert!(error.contains("version 2 was published"), "{error}");
        assert!(record.exists());
        // With the right snapshot back it starts. A state directory from
        // before the number was kept gets it at the first start.
        fs::write(&active, second).unwrap();
        let published = admin.dir.path().join("admin/published");
        fs::remove_file(&published).unwrap();
        assert_eq!(open().unwrap().active_sequence(), 2);
        assert_eq!(fs::read_to_string(published).unwrap(), "2");
    }

    #[test]
    fn a_summary_cannot_change_the_direction_of_its_text() {
        let admin = admin();
        let ada = admin.sign_in("ada");
        let text = FIRST.replace("fail-closed", "fail-open");
        for summary in ["open \u{202e}esolc", "\u{2066}a", "a\nb"] {
            let body = json!({"base": 1, "summary": summary, "text": text});
            let reply = admin.send(&ada, "POST", "proposals", body);
            assert_eq!(reply.status, 409, "{summary:?}");
        }
    }

    /// A comment line must not hold a rule that only the parser sees: KDL
    /// ends a line at more characters than a page shows as a line break.
    #[test]
    fn a_policy_cannot_hide_a_line_or_reorder_its_text() {
        let admin = admin();
        let ada = admin.sign_in("ada");
        let ben = admin.sign_in("ben");
        let rule = "rule \"open\" { when { path prefix=\"/\" }; action \"block\" status=403 reason=\"X\" }";
        for sign in [
            "\u{000b}", "\u{000c}", "\r", "\u{0085}", "\u{2028}", "\u{2029}", "\u{202e}",
            "\u{2066}", "\u{200f}", "\u{061c}", "\u{feff}", "\u{0000}", "\u{001b}",
        ] {
            let text = format!("{FIRST}// keep the old limit{sign}{rule}\n");
            let body = json!({"base": 1, "summary": "a comment", "text": text});
            let reply = admin.send(&ada, "POST", "proposals", body.clone());
            assert_eq!(reply.status, 422, "{sign:?} {}", reply.body);
            assert!(
                reply
                    .body
                    .to_string()
                    .contains("is not allowed in a policy"),
                "{}",
                reply.body
            );
            let check = admin.send(&ada, "POST", "policy/check", json!({"text": body["text"]}));
            assert!(
                check
                    .body
                    .to_string()
                    .contains("is not allowed in a policy"),
                "{sign:?}"
            );
        }
        // Line breaks of both usual kinds and tabs stay fine.
        let text = FIRST.replace('\n', "\r\n") + "// a\tcomment\r\n";
        let body = json!({"base": 1, "summary": "line breaks", "text": text});
        assert_eq!(admin.send(&ada, "POST", "proposals", body).status, 201);
        for note in ["fine \u{202e}ton", "a\u{000b}b", "a\u{2028}b"] {
            let reply = admin.send(&ben, "POST", "proposals/1/reject", json!({"note": note}));
            assert_eq!(reply.status, 409, "{note:?}");
        }
        let reply = admin.send(
            &ben,
            "POST",
            "proposals/1/reject",
            json!({"note": "two\nlines"}),
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
    }

    #[test]
    fn wrong_passwords_are_logged_without_the_input_and_slowed_down() {
        let admin = admin();
        let attempt = |name: &str, password: &str| {
            let body = json!({"name": name, "password": password});
            admin.api.handle(&request("POST", "session", body)).status
        };
        assert_eq!(attempt("SYNTHETIC_SECRET", "x"), 401);
        for _ in 0..5 {
            assert_eq!(attempt("ada", "SYNTHETIC_SECRET"), 401);
        }
        assert_eq!(attempt("ada", PASSWORD), 429);
        assert_eq!(attempt("ben", PASSWORD), 200);
        let log = fs::read_to_string(admin.dir.path().join("admin/audit.jsonl")).unwrap();
        assert!(log.contains("sign-in-failed") && !log.contains("SYNTHETIC_SECRET"));
    }

    #[test]
    fn a_person_changes_their_password_and_ends_their_sessions() {
        let admin = admin();
        let (here, there, ben) = (
            admin.sign_in("ada"),
            admin.sign_in("ada"),
            admin.sign_in("ben"),
        );
        let list = |who: &Person| admin.send(who, "GET", "sessions", json!({})).body;
        let open = list(&here);
        let open = open["sessions"].as_array().unwrap();
        assert_eq!(open.len(), 2);
        assert_eq!(open.iter().filter(|s| s["current"] == true).count(), 1);
        // Nobody ends the session of somebody else.
        let other = open.iter().find(|s| s["current"] == false).unwrap();
        let path = format!("sessions/{}", other["id"].as_str().unwrap());
        assert_eq!(admin.send(&ben, "DELETE", &path, json!({})).status, 404);
        assert_eq!(admin.send(&here, "DELETE", &path, json!({})).status, 200);
        assert_eq!(admin.send(&there, "GET", "session", json!({})).status, 401);
        // The password needs the current one and ends every other session.
        let there = admin.sign_in("ada");
        let new = "another-synthetic-2";
        let change = |current: &str, new: &str| {
            let body = json!({"current": current, "new": new});
            admin.send(&here, "POST", "password", body).status
        };
        assert_eq!(change("wrong-password-12", new), 403);
        assert_eq!(change(PASSWORD, "short"), 422);
        assert_eq!(change(PASSWORD, PASSWORD), 422);
        assert_eq!(change(PASSWORD, new), 200);
        assert_eq!(admin.send(&here, "GET", "session", json!({})).status, 200);
        assert_eq!(admin.send(&there, "GET", "session", json!({})).status, 401);
        let old = json!({"name": "ada", "password": PASSWORD});
        assert_eq!(
            admin.api.handle(&request("POST", "session", old)).status,
            401
        );
        let fresh = json!({"name": "ada", "password": new});
        assert_eq!(
            admin.api.handle(&request("POST", "session", fresh)).status,
            200
        );
        // Roles stay, and the log has the actions without any password.
        assert_eq!(
            admin.send(&here, "GET", "session", json!({})).body["roles"],
            json!(["editor", "approver"])
        );
        let log = fs::read_to_string(admin.dir.path().join("admin/audit.jsonl")).unwrap();
        for action in ["session-end", "password-change-failed", "password-change"] {
            assert!(log.contains(&format!("\"{action}\"")), "{action}");
        }
        assert!(!log.contains(new) && !log.contains("wrong-password-12"));
    }

    #[test]
    fn groups_add_permissions_and_keep_the_rules_of_accounts() {
        let admin = admin();
        for name in ["root", "zoe"] {
            let set = admin.api.accounts.set(name, &[Role::Admin], PASSWORD);
            set.unwrap();
        }
        let [root, zoe, cleo] = ["root", "zoe", "cleo"].map(|name| admin.sign_in(name));
        let post = |who: &Person, path: &str, body: Value| admin.send(who, "POST", path, body);
        let get = |who: &Person, path: &str| admin.send(who, "GET", path, json!({}));
        let group =
            |held: Value| json!({"password": PASSWORD, "name": "oncall", "permissions": held});

        // Only an admin, only with the password, and never the power over
        // accounts.
        assert_eq!(post(&cleo, "groups", group(json!(["notify"]))).status, 403);
        let wrong =
            json!({"password": "wrong-password-1", "name": "oncall", "permissions": ["notify"]});
        assert_eq!(post(&root, "groups", wrong).status, 403);
        for held in [json!(["accounts"]), json!(["read"]), json!([])] {
            assert_eq!(post(&root, "groups", group(held)).status, 422);
        }
        let named = json!({"password": PASSWORD, "name": "admin", "permissions": ["notify"]});
        assert_eq!(post(&root, "groups", named).status, 422);
        assert_eq!(post(&root, "groups", group(json!(["notify"]))).status, 200);
        assert_eq!(post(&root, "groups", group(json!(["notify"]))).status, 409);
        let list = get(&root, "groups").body;
        assert_eq!(list["groups"][0]["permissions"], json!(["notify"]));
        let all = json!(["read", "notify", "settings", "accounts"]);
        assert_eq!(list["built_in"][3]["permissions"], all);

        // A viewer in the group may manage webhooks and nothing else of an
        // admin.
        assert_eq!(get(&cleo, "webhooks").status, 403);
        let unknown = json!({"password": PASSWORD, "roles": ["viewer"], "groups": ["nobody"]});
        assert_eq!(post(&root, "accounts/cleo/roles", unknown).status, 422);
        let joins = json!({"password": PASSWORD, "roles": ["viewer"], "groups": ["oncall"]});
        assert_eq!(post(&root, "accounts/cleo/roles", joins).status, 200);
        // New groups end the sessions.
        assert_eq!(get(&cleo, "session").status, 401);
        let cleo = admin.sign_in("cleo");
        let session = get(&cleo, "session").body;
        assert_eq!(session["permissions"], json!(["read", "notify"]));
        assert_eq!(session["groups"], json!(["oncall"]));
        assert_eq!(get(&cleo, "webhooks").status, 200);
        assert_eq!(get(&cleo, "accounts").status, 403);
        assert_eq!(get(&cleo, "settings").status, 403);

        // New roles alone and a new password keep the groups.
        let roles = json!({"password": PASSWORD, "roles": ["viewer"]});
        assert_eq!(post(&root, "accounts/cleo/roles", roles).status, 200);
        let reset = json!({"password": PASSWORD, "new_password": "synthetic-password-2"});
        assert_eq!(post(&root, "accounts/cleo/password", reset).status, 200);
        let accounts = get(&root, "accounts").body;
        let listed = accounts["accounts"].as_array().unwrap();
        let cleo = listed.iter().find(|a| a["name"] == "cleo").unwrap();
        assert_eq!(cleo["groups"], json!(["oncall"]));

        // A group in use is not removed, and nobody changes a group they
        // are in.
        let secret = json!({"password": PASSWORD});
        assert_eq!(
            post(&root, "groups/oncall/remove", secret.clone()).status,
            409
        );
        let joins = json!({"password": PASSWORD, "roles": ["admin"], "groups": ["oncall"]});
        assert_eq!(post(&root, "accounts/zoe/roles", joins).status, 200);
        assert_eq!(get(&zoe, "session").status, 401);
        let zoe = admin.sign_in("zoe");
        let wider = json!({"password": PASSWORD, "permissions": ["notify", "approve"]});
        assert_eq!(
            post(&zoe, "groups/oncall/change", wider.clone()).status,
            403
        );
        assert_eq!(
            post(&root, "groups/oncall/change", wider.clone()).status,
            200
        );
        // A changed group ends the sessions of its members.
        assert_eq!(get(&zoe, "session").status, 401);
        assert_eq!(post(&root, "groups/nobody/change", wider).status, 404);

        for name in ["cleo", "zoe"] {
            let leaves = json!({"password": PASSWORD, "roles": ["viewer"], "groups": []});
            let path = format!("accounts/{name}/roles");
            assert_eq!(post(&root, &path, leaves).status, 200);
        }
        assert_eq!(post(&root, "groups/oncall/remove", secret).status, 200);
        let entries = get(&root, "audit").body;
        let text = entries.to_string();
        for action in [
            "group-create",
            "group-change",
            "group-remove",
            "group-change-failed",
        ] {
            assert!(text.contains(&format!("\"{action}\"")), "{action}");
        }
        assert!(text.contains("notify, approve (was notify)"), "{text}");
        assert!(!text.contains(PASSWORD));
    }

    #[test]
    fn a_sign_in_provider_gives_groups_that_exist() {
        let admin = admin();
        let identity = |groups: &[&str]| {
            let groups = groups.iter().map(|group| group.to_string()).collect();
            ("oidc:test".to_string(), Vec::new(), groups, String::new())
        };
        assert!(admin.api.known(identity(&["oncall"])).is_err());
        admin
            .api
            .groups
            .set("oncall", &[Permission::Notify])
            .unwrap();
        let (name, roles, groups, _) = admin.api.known(identity(&["oncall", "nobody"])).unwrap();
        assert_eq!(groups, ["oncall"]);

        let sessions = &admin.api.sessions;
        let started = sessions
            .create(&name, "", Some(roles), groups, None, now())
            .unwrap();
        let who = Person {
            cookie: format!("{COOKIE}={}", started.token),
            csrf: started.csrf,
        };
        let session = admin.send(&who, "GET", "session", json!({})).body;
        assert_eq!(session["permissions"], json!(["read", "notify"]));
        assert_eq!(session["groups"], json!(["oncall"]));
        assert_eq!(session["local"], false);
        assert_eq!(admin.send(&who, "GET", "webhooks", json!({})).status, 200);
        assert_eq!(admin.send(&who, "GET", "accounts", json!({})).status, 403);

        // The group is read at every call, so a change counts at once.
        admin.api.groups.remove("oncall").unwrap();
        assert_eq!(admin.send(&who, "GET", "webhooks", json!({})).status, 403);
    }

    #[test]
    fn an_admin_manages_accounts_with_their_password() {
        let admin = admin();
        admin
            .api
            .accounts
            .set("root", &[Role::Admin], PASSWORD)
            .unwrap();
        admin
            .api
            .accounts
            .set("zoe", &[Role::Admin], PASSWORD)
            .unwrap();
        let (root, ada) = (admin.sign_in("root"), admin.sign_in("ada"));
        let post = |who: &Person, path: &str, body: Value| admin.send(who, "POST", path, body);
        let fresh = json!({"password": PASSWORD, "name": "dan", "roles": ["editor"],
            "new_password": "initial-synthetic-3"});
        // Neither an approver nor an admin with a wrong password gets through.
        assert_eq!(admin.send(&ada, "GET", "accounts", json!({})).status, 403);
        assert_eq!(post(&ada, "accounts", fresh.clone()).status, 403);
        let mut wrong = fresh.clone();
        wrong["password"] = json!("not-the-password-1");
        assert_eq!(post(&root, "accounts", wrong).status, 403);
        assert!(admin.api.accounts.find("dan").unwrap().is_none());
        assert_eq!(post(&root, "accounts", fresh.clone()).status, 200);
        assert_eq!(post(&root, "accounts", fresh).status, 409);
        let dan = Person {
            ..admin_sign_in(&admin, "dan", "initial-synthetic-3")
        };
        let next = FIRST.replace("fail-closed", "fail-open");
        assert_eq!(admin.propose(&dan, 1, &next).status, 201);
        // An admin as such neither proposes nor approves.
        assert_eq!(post(&root, "proposals/1/approve", json!({})).status, 403);
        // New roles end the sessions of the account.
        let roles = json!({"password": PASSWORD, "roles": ["viewer"]});
        assert_eq!(post(&root, "accounts/dan/roles", roles.clone()).status, 200);
        assert_eq!(admin.send(&dan, "GET", "session", json!({})).status, 401);
        let list = admin.send(&root, "GET", "accounts", json!({})).body;
        let listed = list["accounts"].as_array().unwrap();
        let dan = listed.iter().find(|a| a["name"] == "dan").unwrap();
        assert_eq!(dan["roles"], json!(["viewer"]));
        assert!(!list.to_string().contains("salt") && !list.to_string().contains("credential"));
        // Nobody changes their own account here, so an admin always stays.
        for action in ["roles", "remove"] {
            let body = if action == "roles" {
                roles.clone()
            } else {
                json!({"password": PASSWORD})
            };
            assert_eq!(
                post(&root, &format!("accounts/root/{action}"), body).status,
                403
            );
        }
        let reset = json!({"password": PASSWORD, "new_password": "second-synthetic-4"});
        assert_eq!(
            post(&root, "accounts/dan/password", reset.clone()).status,
            200
        );
        assert_eq!(post(&root, "accounts/nobody/password", reset).status, 404);
        let short = json!({"password": PASSWORD, "new_password": "short"});
        assert_eq!(post(&root, "accounts/dan/password", short).status, 422);
        let gone = json!({"password": PASSWORD});
        assert_eq!(post(&root, "accounts/zoe/remove", gone.clone()).status, 200);
        assert_eq!(post(&root, "accounts/dan/remove", gone).status, 200);
        assert!(admin.api.accounts.find("dan").unwrap().is_none());
        let log = fs::read_to_string(admin.dir.path().join("admin/audit.jsonl")).unwrap();
        for action in [
            "account-create",
            "account-roles",
            "account-password",
            "account-remove",
            "account-change-failed",
        ] {
            assert!(log.contains(&format!("\"{action}\"")), "{action}");
        }
        assert!(!log.contains("synthetic-3") && !log.contains("synthetic-4"));
    }

    #[test]
    fn an_admin_manages_webhooks_with_their_password() {
        let admin = admin();
        admin
            .api
            .accounts
            .set("root", &[Role::Admin], PASSWORD)
            .unwrap();
        let (root, ada) = (admin.sign_in("root"), admin.sign_in("ada"));
        let post = |who: &Person, path: &str, body: Value| admin.send(who, "POST", path, body);
        let fresh = json!({"password": PASSWORD, "name": "chat", "events": ["change"],
            "url": "https://hooks.example.com/in/SYNTHETIC_KEY"});
        assert_eq!(admin.send(&ada, "GET", "webhooks", json!({})).status, 403);
        assert_eq!(post(&ada, "webhooks", fresh.clone()).status, 403);
        let mut wrong = fresh.clone();
        wrong["password"] = json!("not-the-password-1");
        assert_eq!(post(&root, "webhooks", wrong).status, 403);
        let mut plain = fresh.clone();
        plain["url"] = json!("http://hooks.example.com/in");
        assert_eq!(post(&root, "webhooks", plain).status, 422);
        let made = post(&root, "webhooks", fresh);
        assert_eq!(made.status, 201);
        let (id, secret) = (
            made.body["id"].as_str().unwrap(),
            made.body["secret"].as_str().unwrap(),
        );
        assert_eq!(secret.len(), 64);
        let list = admin.send(&root, "GET", "webhooks", json!({})).body;
        assert_eq!(list["webhooks"][0]["name"], "chat");
        assert!(!list.to_string().contains(secret));
        let path = |action: &str| format!("webhooks/{id}/{action}");
        let off = json!({"password": PASSWORD, "enabled": false});
        assert_eq!(post(&root, &path("change"), off).status, 200);
        assert_eq!(
            post(&root, &path("change"), json!({"password": PASSWORD})).status,
            422
        );
        let next = post(&root, &path("secret"), json!({"password": PASSWORD}));
        assert_ne!(next.body["secret"], secret);
        assert_eq!(post(&root, &path("test"), json!({})).status, 202);
        assert_eq!(post(&ada, &path("test"), json!({})).status, 403);
        assert_eq!(post(&root, "webhooks/nothing/test", json!({})).status, 404);
        assert_eq!(post(&root, &path("remove"), json!({})).status, 403);
        assert_eq!(
            post(&root, &path("remove"), json!({"password": PASSWORD})).status,
            200
        );
        let log = fs::read_to_string(admin.dir.path().join("admin/audit.jsonl")).unwrap();
        for action in [
            "webhook-create",
            "webhook-change",
            "webhook-secret",
            "webhook-test",
            "webhook-remove",
        ] {
            assert!(log.contains(&format!("\"{action}\"")), "{action}");
        }
        // An alert has filters of the analytics, a limit and a period.
        let alert = json!({"password": PASSWORD, "name": "admin area", "limit": 3, "minutes": 5,
            "filters": [{"field": "path", "op": "starts_with", "values": ["/admin"]}]});
        assert_eq!(post(&ada, "alerts", alert.clone()).status, 403);
        for (key, value) in [
            ("minutes", json!(61)),
            ("limit", json!(0)),
            (
                "filters",
                json!([{"field": "nothing", "op": "is", "values": ["x"]}]),
            ),
        ] {
            let mut bad = alert.clone();
            bad[key] = value;
            assert_eq!(post(&root, "alerts", bad).status, 422, "{key}");
        }
        let made = post(&root, "alerts", alert);
        assert_eq!(made.status, 201);
        let list = admin.send(&root, "GET", "webhooks", json!({})).body;
        assert_eq!(list["alerts"][0]["name"], "admin area");
        let path = format!("alerts/{}/", made.body["id"].as_str().unwrap());
        let more = json!({"password": PASSWORD, "limit": 9});
        assert_eq!(post(&root, &format!("{path}change"), more).status, 200);
        let gone = json!({"password": PASSWORD});
        assert_eq!(
            post(&root, &format!("{path}remove"), gone.clone()).status,
            200
        );
        assert_eq!(post(&root, &format!("{path}remove"), gone).status, 404);
        // The path of the receiver can be a key and stays out of the log.
        assert!(log.contains("hooks.example.com") && !log.contains("SYNTHETIC_KEY"));
        assert!(!log.contains(secret));
    }

    fn admin_sign_in(admin: &Admin, name: &str, password: &str) -> Person {
        let body = json!({"name": name, "password": password});
        let reply = admin.api.handle(&request("POST", "session", body));
        assert_eq!(reply.status, 200);
        Person {
            cookie: reply.cookie.unwrap().split(';').next().unwrap().into(),
            csrf: reply.body["csrf"].as_str().unwrap().into(),
        }
    }

    #[test]
    fn the_first_policy_may_be_json() {
        let dir = tempfile::tempdir().unwrap();
        let policy = arkgate_config::formats::parse(Format::Kdl, FIRST).unwrap();
        fs::write(
            dir.path().join("policy.json"),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
        let mut config = config(dir.path());
        assert!(Api::open(&config, Fleet::new(&[])).is_err());
        config.initial = Some(dir.path().join("policy.json"));
        let api = Api::open(&config, Fleet::new(&[])).unwrap();
        assert!(api.policies.active().unwrap().text.contains("route"));
    }

    /// Requests at the same moment do not share one turn. With one wrong
    /// password left before the pause, only one of four is checked.
    #[test]
    fn sign_ins_at_the_same_moment_count_one_by_one() {
        let admin = admin();
        let wrong = || {
            let body = json!({"name": "ada", "password": "wrong-password-1"});
            admin.api.handle(&request("POST", "session", body)).status
        };
        for _ in 0..4 {
            assert_eq!(wrong(), 401);
        }
        let start = std::sync::Barrier::new(4);
        let replies: Vec<u16> = std::thread::scope(|scope| {
            let all: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        wrong()
                    })
                })
                .collect();
            all.into_iter().map(|one| one.join().unwrap()).collect()
        });
        let count = |status| replies.iter().filter(|s| **s == status).count();
        assert_eq!((count(401), count(429)), (1, 3), "{replies:?}");
    }

    /// A typo in a password confirmation is forgotten after the right
    /// password, as it is at the sign-in.
    #[test]
    fn a_right_confirmation_clears_the_wrong_ones() {
        let admin = admin();
        admin
            .api
            .accounts
            .set("root", &[Role::Admin], PASSWORD)
            .unwrap();
        let root = admin.sign_in("root");
        let set = |password: &str| {
            let body = json!({"password": password, "days": 7});
            admin
                .send(&root, "POST", "settings/history-days", body)
                .status
        };
        for _ in 0..3 {
            for _ in 0..4 {
                assert_eq!(set("wrong-password-1"), 403);
            }
            assert_eq!(set(PASSWORD), 200);
        }
    }

    /// An account of the sign-in provider has no password to confirm. It
    /// is refused, and that never counts as a wrong password.
    #[test]
    fn a_confirmation_without_a_password_of_its_own_is_not_an_attempt() {
        let admin = admin();
        let sessions = &admin.api.sessions;
        let started = sessions
            .create(
                "oidc:test",
                "",
                Some(vec![Role::Admin]),
                Vec::new(),
                None,
                now(),
            )
            .unwrap();
        let mut req = request("GET", "session", json!({}));
        req.cookie = format!("{COOKIE}={}", started.token);
        let caller = admin.api.caller(&req, req.peer.unwrap()).unwrap();
        for _ in 0..8 {
            let status = match admin.api.proves(&caller, PASSWORD) {
                Ok(right) => panic!("checked a password: {right}"),
                Err(reply) => reply.status,
            };
            assert_eq!(status, 403);
        }
    }
}
