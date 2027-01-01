//! Webhooks. The admin server tells other systems what happened: a change of
//! the policy, a proxy that stopped answering, a change of an account. A
//! thread of its own sends, so neither a proxy nor the web UI waits for a
//! receiver.

use crate::{
    Result,
    fleet::Replica,
    hex,
    history::{History, Query},
    journal::Entry,
    now, random_hex,
};
use arkgate_state::{address, deadline::Deadline};
use openssl::{
    hash::MessageDigest,
    pkey::PKey,
    sign::Signer,
    ssl::{SslConnector, SslMethod},
    x509::X509,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    net::{SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

/// What a webhook can ask for.
pub const KINDS: [&str; 4] = ["change", "proxy", "account", "alert"];
pub const MAX_ALERTS: usize = 16;
/// An alert counts the requests of at most this many minutes.
const MAX_MINUTES: u64 = 60;
pub const MAX_HOOKS: usize = 16;
const MAX_URL: usize = 2048;
/// Messages that wait, for all webhooks together. The oldest goes first.
const MAX_QUEUE: usize = 1000;
/// Deliveries that the web UI shows for one webhook.
const SHOWN: usize = 20;
/// Pauses after a failure. The last one repeats.
const PAUSES: [u64; 6] = [10, 30, 120, 600, 1800, 3600];
/// A message that could not be sent for this long is given up.
const GIVE_UP: u64 = 24 * 3600;
/// One delivery: the connection, the TLS handshake, the message and the
/// status of the answer together.
const TIMEOUT: Duration = Duration::from_secs(5);
/// What the account that set the address sees when the name was not found
/// and when no address of the answer is allowed. One text for both, so that
/// a webhook does not tell which names exist inside the network.
const UNREACHABLE: &str =
    "The address of the receiver was not found or is not allowed for webhooks.";
/// The longest that one address gets to accept the connection. Each one
/// gets a share of the time that is left, see `Deadline::connect_any`.
const CONNECT: Duration = Duration::from_millis(2500);
const LATE: &str = "The receiver did not answer in time.";
/// A proxy is reported after it did not answer for this long.
const DOWN_AFTER: u64 = 30;
/// Wrong passwords for one name in a quarter of an hour that are reported.
const WRONG: usize = 5;
const WRONG_WINDOW: u64 = 900;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Hook {
    id: String,
    name: String,
    url: String,
    /// Signs every message. The API gives it out once and never again.
    secret: String,
    events: Vec<String>,
    enabled: bool,
    created: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Message {
    id: String,
    hook: String,
    event: String,
    time: u64,
    body: String,
    tries: u32,
    next: u64,
}

#[derive(Clone, Debug, Serialize)]
struct Delivery {
    time: u64,
    id: String,
    event: String,
    /// The status that the receiver answered, if it answered.
    status: Option<u16>,
    error: String,
    tries: u32,
    /// Whether it is sent again.
    waits: bool,
}

/// Tells when more requests than a limit match filters in a period.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Alert {
    id: String,
    name: String,
    /// Filters as the analytics take them.
    filters: Value,
    limit: u64,
    minutes: u64,
    enabled: bool,
    created: u64,
    /// Whether the last count was over the limit, so that one message goes
    /// out when it starts and one when it ends.
    #[serde(default)]
    firing: bool,
    #[serde(default)]
    count: Option<u64>,
}

/// The fields of an alert that a person sets.
#[derive(Default)]
pub struct AlertChange {
    pub name: Option<String>,
    pub filters: Option<Value>,
    pub limit: Option<u64>,
    pub minutes: Option<u64>,
    pub enabled: Option<bool>,
}

#[derive(Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    alerts: Vec<Alert>,
    hooks: Vec<Hook>,
    queue: Vec<Message>,
    /// How far the audit log is read.
    cursor: Option<u64>,
}

#[derive(Default)]
struct Inner {
    stored: Stored,
    recent: HashMap<String, VecDeque<Delivery>>,
    /// Per proxy: since when it does not answer, whether that was reported,
    /// and whether it refused a policy.
    proxies: HashMap<String, (Option<u64>, bool, bool)>,
    active: Option<String>,
    wrong: HashMap<String, VecDeque<u64>>,
    /// Events that every destination that asked for their kind
    /// is still to get. Memory only, and handed on every round.
    outbox: Vec<(String, Value, u64)>,
}

/// What the process file says about the receivers of webhooks.
#[derive(Clone, Debug, Default)]
pub struct Receivers {
    /// Private addresses are allowed as receivers.
    pub private: bool,
    /// Networks whose addresses are receivers, loopback included when a
    /// network names it. One with a port counts for that port only.
    pub networks: Vec<crate::config::WebhookNetwork>,
    /// The sockets of the admin server itself, which are never a receiver.
    pub used: Vec<SocketAddr>,
}

impl Receivers {
    /// Whether a delivery may connect to this address and port.
    fn allows(&self, socket: SocketAddr) -> bool {
        let open =
            |one: &&crate::config::WebhookNetwork| one.port.is_none_or(|p| p == socket.port());
        let networks: Vec<ipnet::IpNet> = self
            .networks
            .iter()
            .filter(open)
            .map(|n| n.network)
            .collect();
        address::receiver(socket, self.private, &networks, &self.used)
    }
}

/// Looks a name up. The answer is checked and one of its addresses gets the
/// connection, so a name is looked up once for a delivery.
type Lookup = Box<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

pub struct Hooks {
    path: PathBuf,
    journal: PathBuf,
    inner: Mutex<Inner>,
    tls: SslConnector,
    receivers: Receivers,
    lookup: Lookup,
    started: Instant,
    /// Set when more than one admin process uses the state. Then only the
    /// leader collects and sends, and every change reads the file first.
    cluster: std::sync::OnceLock<std::sync::Arc<crate::cluster::Cluster>>,
    /// Where the events go besides the webhooks.
    sink: std::sync::OnceLock<std::sync::Weak<crate::destinations::Destinations>>,
}

/// The fields of a webhook that a person sets.
#[derive(Default)]
pub struct Change {
    pub name: Option<String>,
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
}

const PORT: &str = "The port of a webhook is a number from 1 to 65535.";

/// Host, port and path of a receiver. HTTPS only, and no credentials in it.
pub(crate) fn address(url: &str) -> std::result::Result<(String, u16, String), &'static str> {
    const BAD: &str =
        "A webhook needs an address that starts with https://, without a password in it.";
    if url.len() > MAX_URL || url.chars().any(|c| c.is_control() || c == ' ') {
        return Err(BAD);
    }
    let uri: http::Uri = url.parse().map_err(|_| BAD)?;
    let authority = uri.authority().ok_or(BAD)?;
    if uri.scheme_str() != Some("https") || authority.as_str().contains('@') {
        return Err(BAD);
    }
    let host = authority.host().trim_matches(['[', ']']);
    if host.is_empty() {
        return Err(BAD);
    }
    // What follows the host is a port from 1 to 65535 or nothing.
    let port = match authority.as_str()[authority.host().len()..].strip_prefix(':') {
        Some(digits) => {
            let number = digits.parse::<u16>().ok().filter(|port| *port > 0);
            // As a plain number, so not `0443` and not `+443`.
            let digit = digits.bytes().all(|b| b.is_ascii_digit());
            let plain = digits.len() <= 5 && digit && !digits.starts_with('0');
            number.filter(|_| plain).ok_or(PORT)?
        }
        None if authority.as_str().len() == authority.host().len() => 443,
        None => return Err(BAD),
    };
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    Ok((host.into(), port, path.into()))
}

fn checked(change: &Change) -> std::result::Result<(), &'static str> {
    let bad = |name: &String| {
        name.trim().is_empty() || name.len() > 64 || name.chars().any(char::is_control)
    };
    if change.name.as_ref().is_some_and(bad) {
        return Err("A webhook needs a name of 1 to 64 bytes.");
    }
    if let Some(url) = &change.url {
        address(url)?;
    }
    if let Some(events) = &change.events {
        let known = events.iter().all(|e| KINDS.contains(&e.as_str()));
        let mut once = events.clone();
        once.sort();
        once.dedup();
        if events.is_empty() || !known || once.len() != events.len() {
            return Err("Choose at least one of: change, proxy, account, alert.");
        }
    }
    Ok(())
}

/// The kind and the name of the event for an entry of the audit log.
fn named(action: &str) -> Option<(&'static str, &'static str)> {
    Some(match action {
        "propose" => ("change", "change.proposed"),
        "approve" => ("change", "change.approved"),
        "reject" => ("change", "change.rejected"),
        "withdraw" => ("change", "change.withdrawn"),
        "publish" => ("change", "change.published"),
        "publish-failed" => ("change", "change.publish_failed"),
        "account-create" | "member-create" => ("account", "account.created"),
        "account-roles" | "member-roles" => ("account", "account.roles_changed"),
        "account-password" | "member-reset-password" => ("account", "account.password_set"),
        "account-remove" | "member-remove" => ("account", "account.removed"),
        "password-change" => ("account", "account.password_changed"),
        "webhook-create" => ("account", "webhook.created"),
        "webhook-change" => ("account", "webhook.changed"),
        "webhook-secret" => ("account", "webhook.secret_replaced"),
        "webhook-remove" => ("account", "webhook.removed"),
        "alert-create" => ("account", "alert.created"),
        "alert-change" => ("account", "alert.changed"),
        "alert-remove" => ("account", "alert.removed"),
        "destination-create" => ("account", "destination.created"),
        "destination-change" => ("account", "destination.changed"),
        "destination-remove" => ("account", "destination.removed"),
        "destination-stream" => ("account", "destination.stream_changed"),
        _ => return None,
    })
}

/// `t=<time>,v1=<HMAC-SHA-256 of "<id>.<time>.<body>" in hex>`.
pub fn signature(secret: &str, id: &str, time: u64, body: &str) -> Result<String> {
    let key = PKey::hmac(secret.as_bytes())?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
    signer.update(format!("{id}.{time}.").as_bytes())?;
    signer.update(body.as_bytes())?;
    Ok(format!("t={time},v1={}", hex(&signer.sign_to_vec()?)))
}

impl Hooks {
    /// `ca` adds authorities for receivers inside the organisation.
    pub fn open(state: &Path, receivers: Receivers, ca: Option<&Path>) -> Result<Self> {
        let path = state.join("webhooks.json");
        let stored = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stored::default(),
            Err(e) => return Err(e.into()),
        };
        let mut tls = SslConnector::builder(SslMethod::tls())?;
        // Webhooks and model providers speak TLS 1.2 or newer, as the
        // export of traces does.
        tls.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))?;
        if let Some(file) = ca {
            for cert in X509::stack_from_pem(&std::fs::read(file)?)? {
                tls.cert_store_mut().add_cert(cert)?;
            }
        }
        Ok(Self {
            path,
            journal: state.join("audit.jsonl"),
            inner: Mutex::new(Inner {
                stored,
                ..Inner::default()
            }),
            tls: tls.build(),
            receivers,
            lookup: Box::new(|host, port| Ok((host, port).to_socket_addrs()?.collect())),
            started: Instant::now(),
            cluster: std::sync::OnceLock::new(),
            sink: std::sync::OnceLock::new(),
        })
    }

    /// Test only: the names that a lookup finds.
    #[cfg(test)]
    pub(crate) fn resolve_with(
        &mut self,
        lookup: impl Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) {
        self.lookup = Box::new(lookup);
    }

    /// Names the destinations that get the events too.
    pub(crate) fn forward_to(&self, sink: &std::sync::Arc<crate::destinations::Destinations>) {
        let _ = self.sink.set(std::sync::Arc::downgrade(sink));
    }

    /// Hands the events of this round to the destinations.
    pub(crate) fn forward(&self) {
        let events = match self.lock() {
            Ok(mut inner) => std::mem::take(&mut inner.outbox),
            Err(_) => return,
        };
        if events.is_empty() {
            return;
        }
        if let Some(sink) = self.sink.get().and_then(std::sync::Weak::upgrade) {
            sink.accept(events);
        }
    }

    /// Makes this the webhooks of a cluster of admin processes.
    pub fn share(&self, cluster: std::sync::Arc<crate::cluster::Cluster>) {
        let _ = self.cluster.set(cluster);
    }

    /// Reads the file again, after another admin process changed it. What
    /// this process remembers of its own deliveries stays.
    pub(crate) fn reload(&self) -> Result<()> {
        let stored = match std::fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stored::default(),
            Err(e) => return Err(e.into()),
        };
        self.lock()?.stored = stored;
        Ok(())
    }

    /// Whether this process does the background work. Alone it always does.
    fn leads(&self) -> bool {
        self.cluster.get().is_none_or(|cluster| cluster.leads())
    }

    /// The right to change the file, in a cluster.
    fn turn(&self) -> Result<Option<crate::cluster::Turn<'_>>> {
        match self.cluster.get() {
            Some(cluster) => Ok(Some(cluster.change(|| self.reload())?)),
            None => Ok(None),
        }
    }

    /// Reads what the others changed, in a cluster.
    fn catch_up(&self) -> Result<()> {
        match self.cluster.get() {
            Some(cluster) => cluster.refresh(|| self.reload()),
            None => Ok(()),
        }
    }

    fn save(&self, inner: &Inner) -> Result<()> {
        let bytes = serde_json::to_vec(&inner.stored)?;
        Ok(arkgate_state::file::replace(&self.path, &bytes, 0o600)?)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>> {
        Ok(self.inner.lock().map_err(|_| "webhooks failed")?)
    }

    /// What the web UI shows. The secret is not in it.
    pub fn list(&self) -> Result<Value> {
        let inner = self.lock()?;
        let hooks: Vec<Value> = inner
            .stored
            .hooks
            .iter()
            .map(|h| {
                let waiting = inner.stored.queue.iter().filter(|m| m.hook == h.id).count();
                json!({"id": h.id, "name": h.name, "url": h.url, "events": h.events,
                    "enabled": h.enabled, "created": h.created, "waiting": waiting,
                    "deliveries": inner.recent.get(&h.id)})
            })
            .collect();
        let alerts: Vec<Value> = inner
            .stored
            .alerts
            .iter()
            .map(|a| {
                json!({"id": a.id, "name": a.name, "filters": a.filters, "limit": a.limit,
                    "minutes": a.minutes, "enabled": a.enabled, "created": a.created,
                    "firing": a.firing, "count": a.count})
            })
            .collect();
        Ok(json!({ "webhooks": hooks, "alerts": alerts, "private": self.receivers.private }))
    }

    pub fn has(&self, id: &str) -> bool {
        self.lock()
            .is_ok_and(|inner| inner.stored.hooks.iter().any(|h| h.id == id))
    }

    /// Whether the fields are good, with words for the person if not.
    pub fn check(&self, change: &Change, new: bool) -> std::result::Result<(), &'static str> {
        checked(change)?;
        let full = self
            .lock()
            .is_ok_and(|inner| inner.stored.hooks.len() >= MAX_HOOKS);
        if new && full {
            return Err("Remove a webhook first. The limit is 16.");
        }
        Ok(())
    }

    /// Returns the id and the secret, which is shown this one time.
    pub fn create(&self, change: Change) -> Result<(String, String)> {
        self.create_as(random_hex(8)?, change)
    }

    /// The same with an id that the caller wrote down before.
    pub fn create_as(&self, id: String, change: Change) -> Result<(String, String)> {
        let secret = random_hex(32)?;
        let mut inner = self.lock()?;
        inner.stored.hooks.push(Hook {
            id: id.clone(),
            name: change.name.unwrap_or_default(),
            url: change.url.unwrap_or_default(),
            secret: secret.clone(),
            events: change.events.unwrap_or_default(),
            enabled: true,
            created: now(),
        });
        self.save(&inner)?;
        Ok((id, secret))
    }

    pub fn change(&self, id: &str, change: Change) -> Result<()> {
        let mut inner = self.lock()?;
        if let Some(hook) = inner.stored.hooks.iter_mut().find(|h| h.id == id) {
            hook.name = change.name.unwrap_or(std::mem::take(&mut hook.name));
            hook.url = change.url.unwrap_or(std::mem::take(&mut hook.url));
            hook.events = change.events.unwrap_or(std::mem::take(&mut hook.events));
            hook.enabled = change.enabled.unwrap_or(hook.enabled);
            if !hook.enabled {
                // What waited for a webhook that is switched off is not
                // sent later, when it may be old.
                inner.stored.queue.retain(|m| m.hook != id);
            }
        }
        self.save(&inner)
    }

    pub fn replace_secret(&self, id: &str) -> Result<String> {
        let secret = random_hex(32)?;
        let mut inner = self.lock()?;
        if let Some(hook) = inner.stored.hooks.iter_mut().find(|h| h.id == id) {
            hook.secret = secret.clone();
        }
        self.save(&inner)?;
        Ok(secret)
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let mut inner = self.lock()?;
        inner.stored.hooks.retain(|h| h.id != id);
        inner.stored.queue.retain(|m| m.hook != id);
        inner.recent.remove(id);
        self.save(&inner)
    }

    pub fn has_alert(&self, id: &str) -> bool {
        self.lock()
            .is_ok_and(|inner| inner.stored.alerts.iter().any(|a| a.id == id))
    }

    /// Whether the fields of an alert are good. The filters are tried on the
    /// history, which knows the fields.
    pub fn check_alert(
        &self,
        change: &AlertChange,
        new: bool,
        history: &History,
    ) -> std::result::Result<(), String> {
        let bad = |name: &String| {
            name.trim().is_empty() || name.len() > 64 || name.chars().any(char::is_control)
        };
        if change.name.as_ref().is_some_and(bad) {
            return Err("An alert needs a name of 1 to 64 bytes.".into());
        }
        if change.limit.is_some_and(|limit| limit == 0) {
            return Err("The limit is at least 1 request.".into());
        }
        if change
            .minutes
            .is_some_and(|m| !(1..=MAX_MINUTES).contains(&m))
        {
            return Err("The period is 1 to 60 minutes.".into());
        }
        if let Some(filters) = &change.filters {
            counted(history, filters, 1, now())?;
        }
        let full = self
            .lock()
            .is_ok_and(|inner| inner.stored.alerts.len() >= MAX_ALERTS);
        if new && full {
            return Err("Remove an alert first. The limit is 16.".into());
        }
        Ok(())
    }

    pub fn create_alert(&self, id: String, change: AlertChange) -> Result<()> {
        let mut inner = self.lock()?;
        inner.stored.alerts.push(Alert {
            id,
            name: change.name.unwrap_or_default(),
            filters: change.filters.unwrap_or_else(|| json!([])),
            limit: change.limit.unwrap_or(1),
            minutes: change.minutes.unwrap_or(5),
            enabled: true,
            created: now(),
            firing: false,
            count: None,
        });
        self.save(&inner)
    }

    pub fn change_alert(&self, id: &str, change: AlertChange) -> Result<()> {
        let mut inner = self.lock()?;
        if let Some(alert) = inner.stored.alerts.iter_mut().find(|a| a.id == id) {
            alert.name = change.name.unwrap_or(std::mem::take(&mut alert.name));
            alert.filters = change.filters.unwrap_or(alert.filters.take());
            alert.limit = change.limit.unwrap_or(alert.limit);
            alert.minutes = change.minutes.unwrap_or(alert.minutes);
            alert.enabled = change.enabled.unwrap_or(alert.enabled);
            // A changed alert starts again, without a message that it ended.
            (alert.firing, alert.count) = (false, None);
        }
        self.save(&inner)
    }

    pub fn remove_alert(&self, id: &str) -> Result<()> {
        let mut inner = self.lock()?;
        inner.stored.alerts.retain(|a| a.id != id);
        self.save(&inner)
    }

    /// Counts for every alert and tells when one starts or ends.
    pub fn judge(&self, history: &History, time: u64) -> Result<()> {
        self.catch_up()?;
        let alerts: Vec<Alert> = {
            let inner = self.lock()?;
            let on = inner.stored.alerts.iter().filter(|a| a.enabled);
            on.cloned().collect()
        };
        // Without the lock: the history reads files.
        let counts: Vec<(String, u64)> = alerts
            .iter()
            .filter_map(|a| {
                let count = counted(history, &a.filters, a.minutes, time).ok()?;
                Some((a.id.clone(), count))
            })
            .collect();
        let mut turn = self.turn()?;
        let mut inner = self.lock()?;
        let mut changed = false;
        for (id, count) in counts {
            let Some(alert) = inner.stored.alerts.iter_mut().find(|a| a.id == id) else {
                continue;
            };
            let over = count >= alert.limit;
            changed |= alert.count != Some(count);
            alert.count = Some(count);
            if over == alert.firing {
                continue;
            }
            alert.firing = over;
            let (event, words) = if over {
                ("alert.fired", "reached")
            } else {
                ("alert.ended", "is under")
            };
            let (limit, minutes) = (alert.limit, alert.minutes);
            let detail = format!(
                "{count} requests in {minutes} minutes. That {words} the limit of {limit}."
            );
            let event = json!({"event": event, "kind": "alert", "target": alert.name,
                "detail": detail, "count": count, "limit": limit, "minutes": minutes});
            enqueue(&mut inner, None, "alert", event, time)?;
            changed = true;
        }
        if changed {
            self.save(&inner)?;
        } else if let Some(turn) = &mut turn {
            turn.unchanged();
        }
        Ok(())
    }

    /// Puts a test message in the queue of one webhook.
    pub fn test(&self, id: &str, who: &str) -> Result<()> {
        let mut inner = self.lock()?;
        let event = json!({"event": "webhook.test", "kind": "test", "who": who,
            "detail": "A test message. Nothing happened."});
        enqueue(&mut inner, Some(id), "test", event, now())?;
        self.save(&inner)
    }

    /// Starts the thread that collects and sends.
    pub fn watch(
        self: std::sync::Arc<Self>,
        fleet: crate::fleet::Fleet,
        history: std::sync::Arc<History>,
    ) -> Result<()> {
        let run = move || {
            let mut round = 0u64;
            loop {
                if self.leads() {
                    // Alerts every half minute. A count reads files.
                    if round.is_multiple_of(15) {
                        let _ = self.judge(&history, now());
                    }
                    round += 1;
                    let _ = self.tick(&fleet.replicas(), now());
                    self.forward();
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        };
        std::thread::Builder::new()
            .name("webhooks".into())
            .spawn(run)?;
        Ok(())
    }

    /// One round: take in what happened, then send what is due.
    pub fn tick(&self, replicas: &[Replica], time: u64) -> Result<()> {
        let due = {
            let mut turn = self.turn()?;
            let mut inner = self.lock()?;
            let before = (inner.stored.queue.len(), inner.stored.cursor);
            let entries = self.unread(&mut inner)?;
            for entry in entries {
                take(&mut inner, &entry)?;
            }
            // The first answers after a start say nothing about a change.
            let settled = self.started.elapsed() >= Duration::from_secs(60);
            watch(&mut inner, replicas, time, settled)?;
            if before != (inner.stored.queue.len(), inner.stored.cursor) {
                self.save(&inner)?;
            } else if let Some(turn) = &mut turn {
                turn.unchanged();
            }
            // One message per webhook in a round, so the order stays and a
            // receiver that is down does not hold up the others for long.
            let mut seen = Vec::new();
            let mut due = Vec::new();
            for message in &inner.stored.queue {
                if seen.contains(&&message.hook) {
                    continue;
                }
                seen.push(&message.hook);
                let hook = inner.stored.hooks.iter().find(|h| h.id == message.hook);
                if let Some(hook) = hook.filter(|h| h.enabled && message.next <= time) {
                    due.push((hook.clone(), message.clone()));
                }
            }
            due
        };
        if due.is_empty() {
            return Ok(());
        }
        // Without the lock, so that the web UI does not wait for a receiver.
        let results: Vec<_> = due
            .iter()
            .map(|(hook, message)| {
                // A leader that was paused must not send after another one
                // took over.
                let _fence = match self.cluster.get() {
                    Some(cluster) => match cluster.fence() {
                        Some(fence) => Some(fence),
                        None => return Err("this process does not lead any more".to_string()),
                    },
                    None => None,
                };
                self.deliver(hook, message, now())
            })
            .collect();
        if !self.leads() {
            return Ok(());
        }
        let _turn = self.turn()?;
        let mut inner = self.lock()?;
        for ((hook, message), result) in due.into_iter().zip(results) {
            let tries = message.tries + 1;
            let old = time.saturating_sub(message.time) >= GIVE_UP;
            let done = result
                .as_ref()
                .is_ok_and(|status| (200..300).contains(status));
            // A test is sent once. Its sender looks at the answer.
            let waits = !done && !old && message.event != "webhook.test";
            let queue = &mut inner.stored.queue;
            if let Some(at) = queue.iter().position(|m| m.id == message.id) {
                if waits {
                    let pause = PAUSES[(tries as usize - 1).min(PAUSES.len() - 1)];
                    queue[at].tries = tries;
                    queue[at].next = time + pause;
                } else {
                    queue.remove(at);
                }
            }
            let (status, error) = match result {
                Ok(status) if done => (Some(status), String::new()),
                Ok(status) => (
                    Some(status),
                    "The receiver did not answer with success.".into(),
                ),
                Err(error) => (None, error),
            };
            let shown = inner.recent.entry(hook.id).or_default();
            shown.push_front(Delivery {
                time,
                id: message.id,
                event: message.event,
                status,
                error,
                tries,
                waits,
            });
            shown.truncate(SHOWN);
        }
        self.save(&inner)
    }

    /// The entries of the audit log since the last round.
    fn unread(&self, inner: &mut Inner) -> Result<Vec<Entry>> {
        let Ok(mut file) = File::open(&self.journal) else {
            return Ok(Vec::new());
        };
        let length = file.metadata()?.len();
        // What happened before the first start is not news.
        let from = inner
            .stored
            .cursor
            .filter(|at| *at <= length)
            .unwrap_or(length);
        file.seek(SeekFrom::Start(from))?;
        let mut bytes = Vec::new();
        file.take(1024 * 1024).read_to_end(&mut bytes)?;
        // A line that is still being written waits for the next round.
        let whole = bytes
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |at| at + 1);
        inner.stored.cursor = Some(from + whole as u64);
        Ok(bytes[..whole]
            .split(|b| *b == b'\n')
            .filter_map(|line| serde_json::from_slice(line).ok())
            .collect())
    }

    /// Sends one message and returns the status of the answer.
    fn deliver(
        &self,
        hook: &Hook,
        message: &Message,
        time: u64,
    ) -> std::result::Result<u16, String> {
        self.deliver_within(hook, message, time, TIMEOUT)
    }

    fn deliver_within(
        &self,
        hook: &Hook,
        message: &Message,
        time: u64,
        total: Duration,
    ) -> std::result::Result<u16, String> {
        // The clock starts before the connection is made. No part of the
        // delivery has time of its own.
        let deadline = Deadline::new(total);
        self.send(hook, message, time, &deadline)
            .map_err(|error| if deadline.late() { LATE.into() } else { error })
    }

    fn send(
        &self,
        hook: &Hook,
        message: &Message,
        time: u64,
        deadline: &Deadline,
    ) -> std::result::Result<u16, String> {
        let signed = signature(&hook.secret, &message.id, time, &message.body)
            .map_err(|_| "The message could not be signed.".to_string())?;
        let headers = [
            ("Arkgate-Id", message.id.as_str()),
            ("Arkgate-Event", message.event.as_str()),
            ("Arkgate-Signature", signed.as_str()),
        ];
        self.post(
            &hook.name,
            &hook.url,
            "arkgate-webhook",
            &headers,
            &message.body,
            deadline,
        )
    }

    /// One JSON POST to an HTTPS receiver, and the status of the answer.
    /// The rules are the same for everything that leaves the admin server
    /// through an address that a person typed: HTTPS only, the name is
    /// looked up once, an address that the process file does not allow gets
    /// no connection, no redirect is followed and one deadline covers the
    /// exchange. `label` names the receiver in the log of the operator. The
    /// texts of the errors never carry the address, a header or a part of
    /// the answer.
    pub(crate) fn post(
        &self,
        label: &str,
        url: &str,
        agent: &str,
        headers: &[(&str, &str)],
        body: &str,
        deadline: &Deadline,
    ) -> std::result::Result<u16, String> {
        let (host, port, path) = address(url).map_err(str::to_string)?;
        if headers
            .iter()
            .any(|(name, value)| name.chars().chain(value.chars()).any(|c| c.is_control()))
        {
            return Err("A header of the request is not valid.".into());
        }
        // The log of the operator tells the two cases apart. The account
        // that set the address gets one text for both.
        let found = (self.lookup)(&host, port).map_err(|_| {
            eprintln!("webhook {label:?}: the name of the receiver was not found");
            UNREACHABLE.to_string()
        })?;
        // Checked after the name is looked up, and the same address is used.
        let passes = |a: &&SocketAddr| self.receivers.allows(**a);
        let allowed: Vec<_> = found.iter().filter(passes).take(3).copied().collect();
        if allowed.is_empty() {
            eprintln!(
                "webhook {label:?}: the process file allows no address of the receiver, see webhook-private and webhook-network"
            );
            return Err(UNREACHABLE.into());
        }
        let socket = deadline
            .connect_any(&allowed, CONNECT)
            .map_err(|_| "The receiver did not accept a connection.".to_string())?;
        let failed = |_| "The connection to the receiver failed.".to_string();
        let mut stream = self
            .tls
            .connect(&host, socket)
            .map_err(|_| "The certificate of the receiver was not accepted.".to_string())?;
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {agent}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("Connection: close\r\n\r\n");
        request.push_str(body);
        stream.write_all(request.as_bytes()).map_err(failed)?;
        // Only the status matters. A redirect is an answer like any other.
        let mut head = Vec::new();
        let mut part = [0; 64];
        while !head.contains(&b'\n') && head.len() < 256 {
            match stream.read(&mut part) {
                Ok(count) if count > 0 => head.extend_from_slice(&part[..count]),
                _ => break,
            }
        }
        let line = String::from_utf8_lossy(&head);
        let mut words = line.split(' ');
        let status = match (
            words.next(),
            words.next().and_then(|w| w.trim().parse::<u16>().ok()),
        ) {
            (Some("HTTP/1.1" | "HTTP/1.0"), Some(status)) if (100..600).contains(&status) => status,
            _ => return Err("The receiver did not answer with HTTP.".into()),
        };
        Ok(status)
    }
}

impl Hooks {
    /// Posts a JSON body to an HTTPS receiver and reads one bounded JSON
    /// answer, for the model judgment. It has the protections
    /// of a webhook: the name is looked up once, the address that passes
    /// the allow-list gets the connection, a private address needs the
    /// process file, no redirect is followed and one deadline covers the
    /// whole exchange. The texts of the error never carry the URL, a header
    /// or a part of the answer.
    pub(crate) fn exchange(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
        deadline: &Deadline,
    ) -> std::result::Result<Value, String> {
        let (host, port, path) = address(url).map_err(str::to_string)?;
        if headers
            .iter()
            .any(|(name, value)| name.chars().chain(value.chars()).any(|c| c.is_control()))
        {
            return Err("A header of the request is not valid.".into());
        }
        let found = (self.lookup)(&host, port).map_err(|_| UNREACHABLE.to_string())?;
        let passes = |a: &&SocketAddr| self.receivers.allows(**a);
        let allowed: Vec<_> = found.iter().filter(passes).take(3).copied().collect();
        if allowed.is_empty() {
            return Err(UNREACHABLE.into());
        }
        let socket = deadline
            .connect_any(&allowed, CONNECT)
            .map_err(|_| "The provider did not accept a connection.".to_string())?;
        let mut stream = self
            .tls
            .connect(&host, socket)
            .map_err(|_| "The certificate of the provider was not accepted.".to_string())?;
        let authority = match (host.contains(':'), port) {
            (true, port) => format!("[{host}]:{port}"),
            (false, 443) => host.clone(),
            (false, port) => format!("{host}:{port}"),
        };
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: arkgate-judgment\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream
            .write_all(request.as_bytes())
            .map_err(|_| "The connection to the provider failed.".to_string())?;
        crate::provider_http::receive(&mut stream).map_err(|_| {
            if deadline.late() {
                LATE.to_string()
            } else {
                "The provider did not answer with a valid JSON response.".to_string()
            }
        })
    }
}

/// How many requests of the last minutes match the filters.
fn counted(
    history: &History,
    filters: &Value,
    minutes: u64,
    time: u64,
) -> std::result::Result<u64, String> {
    let wrong = |_| "The filters of the alert have an unexpected form.".to_string();
    let query = json!({"last": minutes * 60, "filters": filters, "rows": 0});
    let query: Query = serde_json::from_value(query).map_err(wrong)?;
    let answer = history.search(&query, time)?;
    Ok(answer.map_err(|error| error.to_string())?.total)
}

/// Puts one event in the queue of every webhook that asked for its kind, or
/// of the one that is named.
fn enqueue(
    inner: &mut Inner,
    only: Option<&str>,
    kind: &str,
    event: Value,
    time: u64,
) -> Result<()> {
    let hooks: Vec<(String, String)> = inner
        .stored
        .hooks
        .iter()
        .filter(|h| match only {
            Some(id) => h.id == id,
            None => h.enabled && h.events.iter().any(|e| e == kind),
        })
        .map(|h| (h.id.clone(), h.name.clone()))
        .collect();
    if only.is_none() {
        // The destinations take the event as it is. The ones
        // that wait for the next round are bounded like the queue.
        if inner.outbox.len() >= MAX_QUEUE {
            inner.outbox.remove(0);
        }
        inner.outbox.push((kind.to_string(), event.clone(), time));
    }
    for (hook, name) in hooks {
        let id = random_hex(16)?;
        let mut body = event.clone();
        body["id"] = json!(id);
        body["time"] = json!(time);
        body["webhook"] = json!(name);
        let queue = &mut inner.stored.queue;
        if queue.len() >= MAX_QUEUE {
            queue.remove(0);
        }
        queue.push(Message {
            id,
            hook,
            event: body["event"].as_str().unwrap_or_default().into(),
            time,
            body: body.to_string(),
            tries: 0,
            next: time,
        });
    }
    Ok(())
}

/// Turns an entry of the audit log into an event. The address of the person
/// is left out, since it can be personal data.
fn take(inner: &mut Inner, entry: &Entry) -> Result<()> {
    if entry.action == "sign-in-failed" {
        if inner.wrong.len() > 1000 {
            inner.wrong.clear();
        }
        let times = inner.wrong.entry(entry.who.clone()).or_default();
        times.push_back(entry.time);
        while times.front().is_some_and(|t| t + WRONG_WINDOW < entry.time) {
            times.pop_front();
        }
        if times.len() < WRONG {
            return Ok(());
        }
        // The next message needs as many again.
        times.clear();
        let event = json!({"event": "account.sign_in_failing", "kind": "account", "who": entry.who,
            "detail": "Five wrong passwords in a quarter of an hour."});
        return enqueue(inner, None, "account", event, entry.time);
    }
    let Some((kind, name)) = named(&entry.action) else {
        return Ok(());
    };
    let event = json!({"event": name, "kind": kind, "who": entry.who,
        "target": entry.target, "detail": entry.detail});
    enqueue(inner, None, kind, event, entry.time)
}

/// Compares the proxies with the round before.
fn watch(inner: &mut Inner, replicas: &[Replica], time: u64, settled: bool) -> Result<()> {
    let mut events = Vec::new();
    for replica in replicas {
        let known = inner.proxies.contains_key(&replica.name);
        let state = inner.proxies.entry(replica.name.clone()).or_default();
        let proxy = |event: &str, detail: &str| json!({"event": event, "kind": "proxy", "target": replica.name, "detail": detail});
        if replica.up {
            if state.1 {
                events.push(proxy("proxy.back", "The proxy answers again."));
            }
            (state.0, state.1) = (None, false);
        } else {
            let since = *state.0.get_or_insert(time);
            if settled && known && !state.1 && time.saturating_sub(since) >= DOWN_AFTER {
                state.1 = true;
                events.push(proxy("proxy.unreachable", "The proxy does not answer."));
            }
        }
        if replica.up && replica.reload_failing && !state.2 && known {
            let detail = "The proxy refused a new policy and kept the one it had.";
            events.push(proxy("proxy.policy_refused", detail));
        }
        state.2 = replica.up && replica.reload_failing;
    }
    inner
        .proxies
        .retain(|name, _| replicas.iter().any(|r| &r.name == name));
    // A version is active when every proxy answers and runs it.
    let first = replicas.first().map(|r| r.version.clone());
    let same = replicas
        .iter()
        .all(|r| r.up && Some(&r.version) == first.as_ref());
    if let Some(version) = first.filter(|v| same && !v.is_empty()) {
        if inner.active.as_ref().is_some_and(|old| old != &version) {
            let detail = "Every proxy runs this version.";
            events.push(json!({"event": "change.active", "kind": "change", "target": version, "detail": detail}));
        }
        inner.active = Some(version);
    }
    for event in events {
        let kind = event["kind"].as_str().unwrap_or_default().to_string();
        enqueue(inner, None, &kind, event, time)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slow::{self, Slow};
    use std::{io::BufRead, net::TcpListener, sync::mpsc};

    /// A process file that allows receivers on loopback, as the receivers
    /// of these tests are.
    fn local() -> Receivers {
        Receivers {
            private: true,
            networks: vec![network("127.0.0.0/8", None), network("::1/128", None)],
            used: Vec::new(),
        }
    }

    fn network(text: &str, port: Option<u16>) -> crate::config::WebhookNetwork {
        crate::config::WebhookNetwork {
            network: text.parse().unwrap(),
            port,
        }
    }

    /// Listeners at loopback addresses other than `127.0.0.1`, with what
    /// tells whether somebody connected to one of them. Linux has all of
    /// `127.0.0.0/8` and macOS only `127.0.0.1`, so `::1` is tried as well
    /// and at least one of the two must be there.
    fn elsewhere() -> (Vec<SocketAddr>, impl Fn() -> bool) {
        let bind = |ip: &str| TcpListener::bind((ip, 0)).ok();
        let listeners: Vec<TcpListener> =
            ["127.0.0.2", "::1"].into_iter().filter_map(bind).collect();
        assert!(!listeners.is_empty(), "no second loopback address");
        for listener in &listeners {
            listener.set_nonblocking(true).unwrap();
        }
        let at = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        (at, move || listeners.iter().any(|l| l.accept().is_ok()))
    }

    /// A listener that nothing may connect to. It tells whether somebody did.
    fn forbidden() -> (u16, impl Fn() -> bool) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        (port, move || listener.accept().is_ok())
    }

    /// The newest delivery of the first webhook, as the page shows it.
    fn latest(hooks: &Hooks) -> Value {
        hooks.list().unwrap()["webhooks"][0]["deliveries"][0].clone()
    }

    /// A receiver on loopback that answers each request with the next status.
    fn receiver(dir: &Path, answers: Vec<u16>) -> (u16, mpsc::Receiver<String>) {
        receiver_to(dir, answers, "https://example.com/".into())
    }

    fn receiver_to(
        dir: &Path,
        answers: Vec<u16>,
        location: String,
    ) -> (u16, mpsc::Receiver<String>) {
        let acceptor = slow::acceptor(dir);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (send, got) = mpsc::channel();
        std::thread::spawn(move || {
            for status in answers {
                let (socket, _) = listener.accept().unwrap();
                let mut stream = std::io::BufReader::new(acceptor.accept(socket).unwrap());
                let mut head = String::new();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).unwrap();
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                    head += &line;
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nLocation: {location}\r\n\r\n"
                );
                stream.get_mut().write_all(answer.as_bytes()).unwrap();
                send.send(head + &String::from_utf8(body).unwrap()).unwrap();
            }
        });
        (port, got)
    }

    fn entry(dir: &Path, who: &str, action: &str, target: &str) {
        let journal = crate::journal::Journal::open(dir).unwrap();
        journal
            .write(
                who,
                Some("203.0.113.9".parse().unwrap()),
                action,
                target,
                "why",
            )
            .unwrap();
    }

    fn hook(url: String, events: &[&str]) -> Change {
        Change {
            name: Some("chat".into()),
            url: Some(url),
            events: Some(events.iter().map(ToString::to_string).collect()),
            enabled: None,
        }
    }

    #[test]
    fn a_change_is_signed_sent_and_sent_again_after_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![500, 302, 200]);
        entry(dir.path(), "old", "approve", "1");
        let hooks = Hooks::open(dir.path(), local(), Some(&dir.path().join("ca.pem"))).unwrap();
        let url = format!("https://localhost:{port}/in?room=1");
        let (id, secret) = hooks.create(hook(url, &["change"])).unwrap();
        let time = now();
        // What the log held before the first round is not sent.
        hooks.tick(&[], time).unwrap();
        assert!(got.try_recv().is_err());
        entry(dir.path(), "ada", "propose", "2");
        entry(dir.path(), "ada", "sign-out", "");
        entry(dir.path(), "ada", "account-create", "dan");
        // An entry is due from its own second on, and that can be a later one.
        let time = now();
        hooks.tick(&[], time).unwrap();
        let first = got.recv().unwrap();
        assert!(first.starts_with("POST /in?room=1 HTTP/1.1\r\n"));
        let field = |text: &str, name: &str| {
            let line = text.lines().find(|l| l.starts_with(name)).unwrap();
            line[name.len() + 2..].to_string()
        };
        let body = first.lines().last().unwrap();
        let message: Value = serde_json::from_str(body).unwrap();
        assert_eq!(message["event"], "change.proposed");
        assert_eq!(
            (&message["who"], &message["target"]),
            (&json!("ada"), &json!("2"))
        );
        // The address of the person is not in the message.
        assert!(!body.contains("203.0.113.9") && !body.contains(&secret));
        let signed = field(&first, "Arkgate-Signature");
        let sent: u64 = signed[2..signed.find(',').unwrap()].parse().unwrap();
        let id_of = field(&first, "Arkgate-Id");
        assert_eq!(signed, signature(&secret, &id_of, sent, body).unwrap());
        assert_eq!(message["id"], id_of.as_str());
        // A failure and a redirect are both sent again, with the same id.
        let shown = |hooks: &Hooks| hooks.list().unwrap()["webhooks"][0].clone();
        assert_eq!(shown(&hooks)["waiting"], 1);
        assert_eq!(shown(&hooks)["deliveries"][0]["status"], 500);
        hooks.tick(&[], time + 5).unwrap();
        assert!(got.try_recv().is_err());
        hooks.tick(&[], time + 10).unwrap();
        assert_eq!(field(&got.recv().unwrap(), "Arkgate-Id"), id_of);
        // The queue is on disk, so a restart sends what waits.
        let again = Hooks::open(dir.path(), local(), Some(&dir.path().join("ca.pem"))).unwrap();
        again.tick(&[], time + 40).unwrap();
        assert_eq!(field(&got.recv().unwrap(), "Arkgate-Id"), id_of);
        assert_eq!(shown(&again)["waiting"], 0);
        assert_eq!(shown(&again)["deliveries"][0]["tries"], 3);
        assert!(!again.list().unwrap().to_string().contains(&secret));
        // A new secret signs from then on, and a removed webhook is gone.
        assert_ne!(again.replace_secret(&id).unwrap(), secret);
        again.remove(&id).unwrap();
        assert!(!again.has(&id));
    }

    #[test]
    fn private_receivers_and_bad_addresses_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200]);
        let hooks = Hooks::open(
            dir.path(),
            Receivers::default(),
            Some(&dir.path().join("ca.pem")),
        )
        .unwrap();
        let (id, _) = hooks
            .create(hook(format!("https://localhost:{port}/"), &["account"]))
            .unwrap();
        hooks.test(&id, "ada").unwrap();
        hooks.tick(&[], now()).unwrap();
        assert!(got.try_recv().is_err());
        assert_eq!(latest(&hooks)["error"], UNREACHABLE);
        for ip in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "224.0.0.1",
        ] {
            let socket = SocketAddr::new(ip.parse().unwrap(), 443);
            assert!(!address::receiver(socket, false, &[], &[]), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700::1111"] {
            let socket = SocketAddr::new(ip.parse().unwrap(), 443);
            assert!(address::receiver(socket, false, &[], &[]), "{ip}");
        }
        for url in [
            "http://example.com/",
            "https://user:pass@example.com/",
            "https:///x",
            "ftp://example.com",
            "https://exa mple.com/",
            "example.com",
            // A port is a number from 1 to 65535.
            "https://example.com:0/",
            "https://example.com:65536/",
            "https://example.com:99999/",
            "https://example.com:000000000443/x",
            "https://example.com:0443/x",
            "https://example.com:08/x",
            "https://[2001:db8::1]:0443/",
            "https://example.com:/",
            "https://[2001:db8::1]:0/",
            "https://[2001:db8::1]:65536/",
        ] {
            assert!(
                hooks.check(&hook(url.into(), &["change"]), true).is_err(),
                "{url}"
            );
        }
        for (url, port) in [
            ("https://example.com/x", 443),
            ("https://example.com:1/x", 1),
            ("https://example.com:65535/x", 65535),
            ("https://[2001:db8::1]/x", 443),
            ("https://[2001:db8::1]:8443/x", 8443),
        ] {
            assert_eq!(address(url).map(|found| found.1), Ok(port), "{url}");
        }
        assert!(
            hooks
                .check(&hook("https://example.com/x".into(), &["other"]), true)
                .is_err()
        );
        assert!(
            hooks
                .check(&hook("https://example.com/x".into(), &[]), true)
                .is_err()
        );
        assert!(
            hooks
                .check(&hook("https://example.com/x".into(), &["proxy"]), true)
                .is_ok()
        );
    }

    #[test]
    fn an_alert_tells_when_it_starts_and_when_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 31).unwrap();
        let hooks = Hooks::open(dir.path(), Receivers::default(), None).unwrap();
        hooks
            .create(hook("https://localhost:9/".into(), &["alert"]))
            .unwrap();
        let filters = json!([{"field": "path", "op": "starts_with", "values": ["/admin"]}]);
        let change = AlertChange {
            name: Some("admin area".into()),
            filters: Some(filters),
            limit: Some(3),
            minutes: Some(5),
            enabled: None,
        };
        assert!(hooks.check_alert(&change, true, &history).is_ok());
        hooks.create_alert("a1".into(), change).unwrap();
        let time = now();
        let request = |number: u64, path: &str, at: u64| {
            json!({"timestamp": at, "request_id": number, "weight": 1.0, "replica": "a",
                "method": "GET", "host": "example.com", "path": path, "status": 403,
                "client": "192.0.2.7", "route": "r", "decision": "block", "reasons": ["R"],
                "shadow_reasons": [], "matched": [], "engine_us": 100, "total_us": 2500})
        };
        let queued = || {
            let inner = hooks.lock().unwrap();
            let events: Vec<_> = inner.stored.queue.iter().map(|m| m.body.clone()).collect();
            events.join(" ")
        };
        history.add(
            &[request(1, "/admin/a", time), request(2, "/admin/b", time)],
            time,
        );
        history.add(&[request(3, "/shop", time)], time);
        hooks.judge(&history, time).unwrap();
        assert_eq!(queued(), "");
        history.add(&[request(4, "/admin/c", time)], time);
        hooks.judge(&history, time).unwrap();
        hooks.judge(&history, time + 30).unwrap();
        assert!(queued().contains("alert.fired") && queued().contains("3 requests in 5 minutes"));
        assert_eq!(queued().matches("alert.").count(), 1);
        assert_eq!(hooks.list().unwrap()["alerts"][0]["firing"], true);
        // The requests leave the period, and one message says so.
        hooks.judge(&history, time + 400).unwrap();
        assert_eq!(queued().matches("alert.ended").count(), 1);
        // The path of a request is not in a message, only the count.
        assert!(!queued().contains("/admin/a"));
    }

    #[test]
    fn proxies_and_wrong_passwords_become_events() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = Hooks::open(dir.path(), Receivers::default(), None).unwrap();
        // The receiver is never reached, so the messages stay in the queue.
        let url = "https://localhost:9/".to_string();
        hooks
            .create(hook(url, &["proxy", "change", "account"]))
            .unwrap();
        let replica = |up: bool, version: &str, failing: bool| Replica {
            name: "a".into(),
            up,
            version: version.into(),
            reload_failing: failing,
            ..Replica::default()
        };
        let queued = || {
            let inner = hooks.lock().unwrap();
            let events: Vec<_> = inner.stored.queue.iter().map(|m| m.event.clone()).collect();
            events.join(" ")
        };
        let mut inner = hooks.lock().unwrap();
        watch(&mut inner, &[replica(true, "1-aa", false)], 100, true).unwrap();
        watch(&mut inner, &[replica(false, "1-aa", false)], 110, true).unwrap();
        assert!(inner.stored.queue.is_empty());
        watch(&mut inner, &[replica(false, "1-aa", false)], 141, true).unwrap();
        watch(&mut inner, &[replica(false, "1-aa", false)], 150, true).unwrap();
        watch(&mut inner, &[replica(true, "1-aa", true)], 160, true).unwrap();
        watch(&mut inner, &[replica(true, "2-bb", false)], 170, true).unwrap();
        watch(&mut inner, &[replica(true, "2-bb", false)], 180, true).unwrap();
        for second in 0..7 {
            let failed = Entry {
                time: 200 + second,
                who: "ada".into(),
                peer: None,
                action: "sign-in-failed".into(),
                target: String::new(),
                detail: String::new(),
                contact: None,
                subject: None,
            };
            take(&mut inner, &failed).unwrap();
        }
        drop(inner);
        assert_eq!(
            queued(),
            "proxy.unreachable proxy.back proxy.policy_refused change.active account.sign_in_failing"
        );
    }

    /// Sends one test message to a receiver at `url` and returns what the
    /// page then shows.
    fn tried(hooks: &Hooks, url: String) -> Value {
        let (id, _) = hooks.create(hook(url, &["account"])).unwrap();
        hooks.test(&id, "ada").unwrap();
        hooks.tick(&[], now()).unwrap();
        latest(hooks)
    }

    #[test]
    fn the_private_setting_does_not_allow_loopback_or_the_role_itself() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let (port, got) = receiver(dir.path(), vec![200, 200]);
        let url = format!("https://localhost:{port}/");
        // `webhook-private` alone.
        let private = Receivers {
            private: true,
            ..Receivers::default()
        };
        let hooks = Hooks::open(dir.path(), private, Some(&ca)).unwrap();
        assert_eq!(tried(&hooks, url.clone())["error"], UNREACHABLE);
        assert!(got.try_recv().is_err());
        // A network of the file allows loopback, but not a socket that the
        // admin server uses itself.
        let other = tempfile::tempdir().unwrap();
        let mut own = local();
        // `localhost` is both loopback addresses.
        own.used = vec![
            SocketAddr::from(([127, 0, 0, 1], port)),
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
        ];
        let hooks = Hooks::open(other.path(), own, Some(&ca)).unwrap();
        assert_eq!(tried(&hooks, url.clone())["error"], UNREACHABLE);
        assert!(got.try_recv().is_err());
        let third = tempfile::tempdir().unwrap();
        let hooks = Hooks::open(third.path(), local(), Some(&ca)).unwrap();
        assert_eq!(tried(&hooks, url)["status"], 200);
        assert!(got.recv().is_ok());
    }

    #[test]
    fn a_name_that_is_not_found_reads_like_an_address_that_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut hooks = Hooks::open(dir.path(), Receivers::default(), None).unwrap();
        hooks.lookup = Box::new(|_, _| Err(std::io::ErrorKind::NotFound.into()));
        let missing = tried(&hooks, "https://missing.example/".into());
        hooks.lookup = Box::new(|_, port| Ok(vec![SocketAddr::from(([10, 0, 0, 1], port))]));
        let refused = tried(&hooks, "https://inside.example/".into());
        assert_eq!(missing["error"], UNREACHABLE);
        assert_eq!(refused["error"], UNREACHABLE);
        assert_eq!(missing["status"], refused["status"]);
        assert_eq!(missing["waits"], refused["waits"]);
    }

    #[test]
    fn a_name_is_looked_up_once_and_the_checked_address_gets_the_connection() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200]);
        let (other, reached) = forbidden();
        let mut hooks = Hooks::open(dir.path(), local(), Some(&dir.path().join("ca.pem"))).unwrap();
        // The first answer is the receiver. Every later answer is another
        // place, as a name does that changes between check and use.
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        hooks.lookup = Box::new(move |_, _| {
            let first = count.fetch_add(1, Ordering::SeqCst) == 0;
            let to = if first { port } else { other };
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], to))])
        });
        assert_eq!(tried(&hooks, "https://localhost/".into())["status"], 200);
        assert!(got.recv().is_ok());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert!(!reached());
    }

    #[test]
    fn an_address_that_is_refused_gets_no_connection_beside_one_that_passes() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200]);
        // Somebody listens at every address of the answer. Only one of
        // them is in the network of the file, and it is the last.
        let (refused, reached) = elsewhere();
        let only = Receivers {
            networks: vec![network("127.0.0.1/32", None)],
            ..Receivers::default()
        };
        let mut hooks = Hooks::open(dir.path(), only, Some(&dir.path().join("ca.pem"))).unwrap();
        hooks.lookup = Box::new(move |_, _| {
            let mut answer = refused.clone();
            answer.push(SocketAddr::from(([127, 0, 0, 1], port)));
            Ok(answer)
        });
        assert_eq!(tried(&hooks, "https://localhost/".into())["status"], 200);
        assert!(got.recv().is_ok());
        assert!(!reached());
    }

    #[test]
    fn a_network_with_a_port_is_for_receivers_at_that_port() {
        let rule = Receivers {
            private: false,
            networks: vec![
                network("127.0.0.0/8", Some(8443)),
                network("127.0.0.1/32", Some(9000)),
                network("192.0.2.0/24", None),
                network("169.254.169.254/32", Some(8443)),
            ],
            used: vec!["127.0.0.1:9000".parse().unwrap()],
        };
        for (socket, expected) in [
            ("127.0.0.1:8443", true),
            ("127.9.9.9:8443", true),
            ("127.0.0.1:8444", false),
            ("127.0.0.1:443", false),
            ("127.0.0.2:9000", false),
            // A socket of the admin server stays refused.
            ("127.0.0.1:9000", false),
            ("192.0.2.7:1", true),
            ("192.0.2.7:65535", true),
            ("169.254.169.254:8443", true),
            ("169.254.169.254:80", false),
            // The port of a network does not narrow the internet.
            ("1.1.1.1:8444", true),
            ("10.0.0.1:8443", false),
        ] {
            assert_eq!(rule.allows(socket.parse().unwrap()), expected, "{socket}");
        }
        // Through a delivery: the receiver at the port of the file gets the
        // message, and a listener at another port gets no connection.
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200]);
        let (other, reached) = forbidden();
        let one = Receivers {
            networks: vec![network("127.0.0.0/8", Some(port))],
            ..Receivers::default()
        };
        let mut hooks = Hooks::open(dir.path(), one, Some(&dir.path().join("ca.pem"))).unwrap();
        hooks.lookup = Box::new(|_, port| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]));
        let shown = tried(&hooks, format!("https://localhost:{other}/"));
        assert_eq!(shown["error"], UNREACHABLE);
        assert!(!reached());
        let (id, _) = hooks
            .create(hook(format!("https://localhost:{port}/"), &["account"]))
            .unwrap();
        hooks.test(&id, "ada").unwrap();
        hooks.tick(&[], now()).unwrap();
        assert!(got.recv().is_ok());
        assert!(!reached());
    }

    #[test]
    fn a_redirect_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (other, reached) = forbidden();
        let location = format!("https://127.0.0.1:{other}/");
        let (port, got) = receiver_to(dir.path(), vec![307], location);
        let hooks = Hooks::open(dir.path(), local(), Some(&dir.path().join("ca.pem"))).unwrap();
        let shown = tried(&hooks, format!("https://localhost:{port}/"));
        assert!(got.recv().is_ok());
        assert_eq!(shown["status"], 307);
        assert_eq!(shown["error"], "The receiver did not answer with success.");
        assert!(!reached());
    }

    /// A delivery ends at its deadline wherever the receiver turns slow.
    fn held(slow: Slow) {
        let dir = tempfile::tempdir().unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\n{}Content-Length: 0\r\n\r\n",
            slow::padding()
        );
        let peer = slow::peer(Some(slow::acceptor(dir.path())), slow, &head, b"");
        let hooks = Hooks::open(dir.path(), local(), Some(&dir.path().join("ca.pem"))).unwrap();
        let url = format!("https://localhost:{}/in", peer.port);
        let (id, _) = hooks.create(hook(url, &["change"])).unwrap();
        let hook = hooks.lock().unwrap().stored.hooks[0].clone();
        let message = Message {
            id: "1".into(),
            hook: id,
            event: "change".into(),
            time: 0,
            body: "{}".into(),
            tries: 0,
            next: 0,
        };
        let start = Instant::now();
        let result = hooks.deliver_within(&hook, &message, now(), slow::TOTAL);
        peer.held(start.elapsed());
        assert_eq!(result.unwrap_err(), LATE);
    }

    #[test]
    fn a_silent_receiver_ends_at_the_deadline() {
        held(Slow::Silent);
    }

    #[test]
    fn a_slow_handshake_ends_at_the_deadline() {
        held(Slow::Handshake);
    }

    #[test]
    fn a_slow_answer_ends_at_the_deadline() {
        held(Slow::Head);
    }
}
