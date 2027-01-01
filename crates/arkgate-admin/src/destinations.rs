//! Destinations: where the events and the audit log go besides the webhooks.
//!
//! Three kinds. A `slack` destination posts a chat message to an incoming
//! webhook of a chat service. A `collector` posts JSON to the HTTP event
//! collector of a SIEM, with one header that the operator names. A `syslog`
//! destination is declared in the process file (see `syslog.rs`) and only
//! referred to here by its name.
//!
//! A chat or a collector destination has a format, which is the body that
//! the service at the address reads: the text of Slack and its
//! look-alikes, Discord, a card of Microsoft Teams or a message of Telegram,
//! and JSON lines, a JSON array, Splunk HEC, the bulk form of Elasticsearch
//! and OpenSearch, Datadog, Loki, New Relic, PagerDuty or Opsgenie. Without
//! one a destination has the format that it had before formats existed.
//!
//! Each destination has a worker thread of its own, so a slow or a dead one
//! delays no other and never the web UI. What a destination gets:
//!
//! * the events of the kinds it asked for (`change`, `proxy`, `account`,
//!   `alert`), through a bounded queue on disk that keeps the order, with
//!   retries and growing pauses;
//! * when the stream says so, every entry of the audit log, read from the
//!   file of the log at a cursor that is kept on disk. A batch moves the
//!   cursor only after the destination took it, so a restart or a change of
//!   leader sends again what was not acknowledged (at least once) and never
//!   skips an entry.
//!
//! A destination that is down for longer than the cursor may lag (32 MiB of
//! the log) loses nothing silently: the cursor jumps forward, the entries
//! that were skipped are counted, and the gap is an event for that
//! destination and an entry of the audit log.
//!
//! In a cluster of admin processes only the leader sends and writes the
//! state, inside the fence. The configuration is a file that every process
//! changes under the change lock and reads again after another one did.

use crate::{
    Result,
    hooks::{Hooks, KINDS},
    journal::{Entry, MAX_LINE, closing_quote, legacy},
    now, random_hex,
    syslog::{self, Declared, Record},
};
use arkgate_state::deadline::Deadline;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

/// Destinations that the web UI can make.
pub const MAX_DESTINATIONS: usize = 16;
/// Events that wait for one destination. The oldest goes first.
const MAX_QUEUE: usize = 200;
/// Events or entries in one delivery.
const BATCH: usize = 50;
/// Bytes in one delivery to a collector.
const BATCH_BYTES: usize = 256 * 1024;
/// How far the cursor of the stream may lag behind the end of the log. At
/// that distance the cursor jumps to `KEEP_LAG` before the end.
pub const MAX_LAG: u64 = 32 << 20;
pub const KEEP_LAG: u64 = 8 << 20;
/// What one read of the log takes.
const READ: u64 = 256 * 1024;
/// Pauses after a failure. The last one repeats.
const PAUSES: [u64; 6] = [10, 30, 120, 600, 1800, 3600];
/// An event that could not be sent for this long is given up and counted.
const GIVE_UP: u64 = 24 * 3600;
const TIMEOUT: Duration = Duration::from_secs(5);
/// What a chat message holds.
const CHAT: usize = 3000;
const MAX_HEADER_VALUE: usize = 512;
pub const MAX_STREAM: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Slack,
    Collector,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Collector => "collector",
        }
    }
}

/// The body that the service at the address reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    /// `{"text": ...}`: Slack, Mattermost, Rocket.Chat and Google Chat.
    Slack,
    /// `{"content": ...}` with every mention switched off.
    Discord,
    /// An Adaptive Card for a workflow webhook of Microsoft Teams.
    Teams,
    /// `sendMessage` of the Bot API, as plain text for one chat.
    Telegram,
    /// One JSON object for each line.
    JsonLines,
    /// One JSON array of the objects.
    JsonArray,
    /// The event endpoint of the HTTP Event Collector of Splunk.
    SplunkHec,
    /// The `_bulk` endpoint of Elasticsearch and OpenSearch.
    ElasticBulk,
    /// The logs intake of Datadog, version 2.
    Datadog,
    /// The push endpoint of Loki.
    Loki,
    /// The Log API of New Relic.
    NewRelic,
    /// The Events API version 2 of PagerDuty. One request for each event,
    /// and the secret is the routing key in the body.
    Pagerduty,
    /// The Alert API of Opsgenie. One request for each event.
    Opsgenie,
}

/// The formats of each kind, the first one being the one without a choice.
pub const CHAT_FORMATS: [Format; 4] = [
    Format::Slack,
    Format::Discord,
    Format::Teams,
    Format::Telegram,
];
pub const COLLECTOR_FORMATS: [Format; 9] = [
    Format::JsonLines,
    Format::JsonArray,
    Format::SplunkHec,
    Format::ElasticBulk,
    Format::Datadog,
    Format::Loki,
    Format::NewRelic,
    Format::Pagerduty,
    Format::Opsgenie,
];

impl Format {
    pub fn word(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Teams => "teams",
            Self::Telegram => "telegram",
            Self::JsonLines => "json-lines",
            Self::JsonArray => "json-array",
            Self::SplunkHec => "splunk-hec",
            Self::ElasticBulk => "elastic-bulk",
            Self::Datadog => "datadog",
            Self::Loki => "loki",
            Self::NewRelic => "new-relic",
            Self::Pagerduty => "pagerduty",
            Self::Opsgenie => "opsgenie",
        }
    }

    fn of_kind(kind: Kind) -> &'static [Format] {
        match kind {
            Kind::Slack => &CHAT_FORMATS,
            Kind::Collector => &COLLECTOR_FORMATS,
        }
    }

    /// The format of a kind by its word.
    fn parse(kind: Kind, word: &str) -> Option<Self> {
        Self::of_kind(kind)
            .iter()
            .copied()
            .find(|format| format.word() == word)
    }

    /// The secret is a value in the body, so there is no header.
    fn keyed_in_body(self) -> bool {
        self == Self::Pagerduty
    }
}

/// The chat of a Telegram destination: the number of a chat, which is
/// negative for a group, or the public name of a channel.
fn channel_name(text: &str) -> std::result::Result<(), &'static str> {
    let number = text.strip_prefix('-').unwrap_or(text);
    let digits = (1..=20).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit());
    let name = text.strip_prefix('@').is_some_and(|name| {
        (5..=32).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    });
    if digits || name {
        Ok(())
    } else {
        Err("The chat is a number such as -1001234567890, or a channel name such as @name.")
    }
}

/// A destination that the web UI made. It has no `Debug` on purpose: the
/// address of a chat webhook and the value of the header are secrets.
#[derive(Clone, Serialize, Deserialize)]
struct Dest {
    id: String,
    name: String,
    kind: Kind,
    /// For a chat service the address is the secret. Shown never.
    url: String,
    /// Collector only: the name of the one header.
    #[serde(default)]
    header: String,
    /// Collector only: its value, the secret. Shown never. For PagerDuty
    /// it is the routing key, and there is no header.
    #[serde(default)]
    value: String,
    /// The body that the service reads. Without one it is the first format
    /// of the kind, which is what a destination had before there were more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<Format>,
    /// Telegram only: the chat that gets the message.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    channel: String,
    events: Vec<String>,
    enabled: bool,
    created: u64,
}

impl Dest {
    fn format(&self) -> Format {
        self.format.unwrap_or(Format::of_kind(self.kind)[0])
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Config {
    #[serde(default)]
    dests: Vec<Dest>,
    /// The ids of the destinations that get every entry of the audit log.
    #[serde(default)]
    stream: Vec<String>,
    /// When a test was asked for, by id.
    #[serde(default)]
    tests: BTreeMap<String, u64>,
    /// Where the log ended when a destination joined the stream, by id. The
    /// first read starts there, so an entry that came between the choice and
    /// the first round of the worker is not lost.
    #[serde(default)]
    starts: BTreeMap<String, u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    id: String,
    time: u64,
    /// A test is sent once.
    #[serde(default)]
    once: bool,
    event: Value,
}

#[derive(Default, Serialize, Deserialize)]
struct Stat {
    ok: Option<u64>,
    failed: Option<u64>,
    /// A fixed text, never the answer of the receiver and never a secret.
    failure: String,
    sent: u64,
    dropped: u64,
    gaps: u64,
    skipped: u64,
    tries: u32,
    next: u64,
    tested: u64,
    /// Where the stream has read the log up to, in bytes.
    cursor: Option<u64>,
    queue: Vec<Pending>,
}

#[derive(Default, Serialize, Deserialize)]
struct Runtime {
    stats: BTreeMap<String, Stat>,
}

#[derive(Default)]
struct Inner {
    config: Config,
    runtime: Runtime,
}

/// The fields of a destination that a person sets.
#[derive(Default)]
pub struct Change {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub url: Option<String>,
    pub header: Option<String>,
    pub value: Option<String>,
    pub format: Option<String>,
    pub channel: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
}

/// What one delivery carries, whatever the destination.
struct Item {
    id: String,
    time: u64,
    kind: String,
    name: String,
    who: String,
    target: String,
    detail: String,
    peer: Option<String>,
    /// For an entry of the audit log, the byte after its line. Zero otherwise.
    end: u64,
    /// The event as JSON, for a collector.
    json: Value,
}

pub struct Destinations {
    config_path: PathBuf,
    state_path: PathBuf,
    journal: PathBuf,
    writer: crate::journal::Journal,
    inner: Mutex<Inner>,
    declared: Vec<Declared>,
    hooks: Arc<Hooks>,
    cluster: OnceLock<Arc<crate::cluster::Cluster>>,
    workers: Mutex<HashSet<String>>,
    led: std::sync::atomic::AtomicBool,
}

/// The words of a failure that the page shows. They never carry a body, an
/// address or a secret.
const NOT_OK: &str = "The receiver did not answer with success.";

const DENIED_HEADERS: [&str; 33] = [
    "host",
    "content-length",
    "content-type",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "cookie",
    "set-cookie",
    "user-agent",
    "accept",
    "accept-encoding",
    "origin",
    "referer",
    "date",
    "via",
    "forwarded",
    "range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "max-forwards",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
    "x-real-ip",
    "http2-settings",
];

/// Whether a name may be the one header of a collector. The refusal says
/// why, in words for the person.
pub fn header_name(name: &str) -> std::result::Result<(), &'static str> {
    let lower = name.to_ascii_lowercase();
    let form = name.len() <= 64
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !form {
        return Err(
            "The header name has 1 to 64 letters, digits and hyphens and starts with a letter.",
        );
    }
    let denied = DENIED_HEADERS.contains(&lower.as_str())
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("proxy-")
        || lower.starts_with("sec-");
    if denied {
        return Err(
            "This header belongs to the connection and is set by Arkgate. Choose another name.",
        );
    }
    Ok(())
}

fn header_value(value: &str) -> std::result::Result<(), &'static str> {
    let printable = value.chars().all(|c| (' '..='~').contains(&c));
    if value.is_empty() || value.len() > MAX_HEADER_VALUE || !printable || value.trim() != value {
        return Err(
            "The header value has 1 to 512 printable characters, not starting or ending with a space.",
        );
    }
    Ok(())
}

/// The text of a chat message: `&`, `<` and `>` escaped, so that a name
/// cannot make a mention, a link or a mark-up of its own.
pub fn chat_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn host_of(url: &str) -> String {
    match crate::hooks::address(url) {
        Ok((host, 443, _)) => host,
        Ok((host, port, _)) => format!("{host}:{port}"),
        Err(_) => String::new(),
    }
}

/// The detail of an entry without the subject of the sign-in provider.
pub fn without_subject(detail: &str) -> String {
    const SUBJECT: &str = "claimed subject \"";
    if !detail.starts_with(SUBJECT) {
        return detail.to_string();
    }
    match closing_quote(detail, SUBJECT.len()) {
        Some(end) => format!("{SUBJECT}hidden\"{}", &detail[end + 1..]),
        None => format!("{SUBJECT}hidden\""),
    }
}

fn pause(tries: u32) -> u64 {
    PAUSES[(tries.max(1) as usize - 1).min(PAUSES.len() - 1)]
}

impl Destinations {
    pub fn open(
        state: &Path,
        declared: Vec<syslog::Settings>,
        hooks: Arc<Hooks>,
    ) -> Result<Arc<Self>> {
        let read = |name: &str| -> Result<Option<Vec<u8>>> {
            match std::fs::read(state.join(name)) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        };
        let config = match read("destinations.json")? {
            Some(bytes) => serde_json::from_slice(&bytes)?,
            None => Config::default(),
        };
        let runtime = match read("destination-state.json")? {
            Some(bytes) => serde_json::from_slice(&bytes)?,
            None => Runtime::default(),
        };
        let declared = declared
            .into_iter()
            .map(Declared::open)
            .collect::<Result<Vec<_>>>()?;
        Ok(Arc::new(Self {
            config_path: state.join("destinations.json"),
            state_path: state.join("destination-state.json"),
            journal: state.join("audit.jsonl"),
            writer: crate::journal::Journal::open(state)?,
            inner: Mutex::new(Inner { config, runtime }),
            declared,
            hooks,
            cluster: OnceLock::new(),
            workers: Mutex::new(HashSet::new()),
            led: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// Makes these the destinations of a cluster of admin processes.
    pub fn share(&self, cluster: Arc<crate::cluster::Cluster>) {
        let _ = self.cluster.set(cluster);
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>> {
        Ok(self.inner.lock().map_err(|_| "destinations failed")?)
    }

    fn leads(&self) -> bool {
        self.cluster.get().is_none_or(|cluster| cluster.leads())
    }

    /// Reads the configuration again, after another admin process changed it.
    pub(crate) fn reload(&self) -> Result<()> {
        let config = match std::fs::read(&self.config_path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(e) => return Err(e.into()),
        };
        self.lock()?.config = config;
        Ok(())
    }

    /// The state that the leader keeps, read by a process that does not lead.
    fn reload_state(&self) -> Result<()> {
        let runtime = match std::fs::read(&self.state_path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Runtime::default(),
            Err(e) => return Err(e.into()),
        };
        self.lock()?.runtime = runtime;
        Ok(())
    }

    fn save_config(&self, inner: &Inner) -> Result<()> {
        let bytes = serde_json::to_vec(&inner.config)?;
        Ok(arkgate_state::file::replace(
            &self.config_path,
            &bytes,
            0o600,
        )?)
    }

    fn save_state(&self, inner: &Inner) -> Result<()> {
        let bytes = serde_json::to_vec(&inner.runtime)?;
        Ok(arkgate_state::file::replace(
            &self.state_path,
            &bytes,
            0o600,
        )?)
    }

    /// The id of a declared destination, for the web UI.
    pub fn declared_id(name: &str) -> String {
        format!("syslog:{name}")
    }

    fn ids(&self, inner: &Inner) -> Vec<String> {
        let own = inner.config.dests.iter().map(|d| d.id.clone());
        let declared = self
            .declared
            .iter()
            .map(|d| Self::declared_id(&d.settings.name));
        own.chain(declared).collect()
    }

    pub fn has(&self, id: &str) -> bool {
        self.lock()
            .is_ok_and(|inner| self.ids(&inner).iter().any(|i| i == id))
    }

    /// Whether the id is one that the web UI may change or remove.
    pub fn is_own(&self, id: &str) -> bool {
        self.lock()
            .is_ok_and(|inner| inner.config.dests.iter().any(|d| d.id == id))
    }

    fn behind(&self, cursor: Option<u64>) -> Option<u64> {
        let length = std::fs::metadata(&self.journal).ok()?.len();
        cursor.map(|at| length.saturating_sub(at))
    }

    /// What the web UI shows. No secret is in it.
    pub fn list(&self) -> Result<Value> {
        if !self.leads() {
            self.reload_state()?;
        }
        let inner = self.lock()?;
        let state = |id: &str| {
            let empty = Stat::default();
            let stat = inner.runtime.stats.get(id).unwrap_or(&empty);
            let streamed = inner.config.stream.iter().any(|i| i == id);
            json!({"ok": stat.ok, "failed": stat.failed, "failure": stat.failure,
                "waiting": stat.queue.len(), "dropped": stat.dropped, "sent": stat.sent,
                "gaps": stat.gaps, "skipped": stat.skipped, "next": stat.next,
                "behind": if streamed { self.behind(stat.cursor) } else { None }})
        };
        let mut all: Vec<Value> = inner
            .config
            .dests
            .iter()
            .map(|d| {
                json!({"id": d.id, "name": d.name, "kind": d.kind.word(),
                    "format": d.format().word(), "channel": d.channel,
                    "where": host_of(&d.url), "header": d.header, "events": d.events,
                    "enabled": d.enabled, "created": d.created, "declared": false,
                    "stream": inner.config.stream.contains(&d.id), "state": state(&d.id)})
            })
            .collect();
        for one in &self.declared {
            let (s, id) = (&one.settings, Self::declared_id(&one.settings.name));
            all.push(json!({"id": id, "name": s.name, "kind": "syslog",
                "where": s.address, "events": s.kinds(), "enabled": true, "created": 0,
                "declared": true, "transport": s.transport, "form": s.form,
                "facility": s.facility, "app": s.app, "ca": s.ca.is_some(),
                "line": format!("syslog name=\"{}\" address=\"{}\"", s.name, s.address),
                "stream": inner.config.stream.contains(&id), "state": state(&id)}));
        }
        Ok(json!({"destinations": all, "stream": inner.config.stream,
            "limit": MAX_DESTINATIONS, "peer_to": self.declared.iter()
                .map(|d| Self::declared_id(&d.settings.name)).collect::<Vec<_>>()}))
    }

    /// Whether the fields are good, with words for the person if not.
    /// `id` is the destination that is changed, if one is.
    pub fn check(&self, change: &Change, id: Option<&str>) -> std::result::Result<(), String> {
        let inner = self.lock().map_err(|_| "Destinations are not available.")?;
        let current = id.and_then(|id| inner.config.dests.iter().find(|d| d.id == id));
        let kind = match (&change.kind, current) {
            (Some(text), None) => match text.as_str() {
                "slack" => Some(Kind::Slack),
                "collector" => Some(Kind::Collector),
                _ => return Err("A destination is of the kind slack or collector.".into()),
            },
            (None, Some(current)) => Some(current.kind),
            (Some(_), Some(_)) => return Err("The kind of a destination cannot change.".into()),
            (None, None) => None,
        };
        if let Some(name) = &change.name {
            let bad = name.trim().is_empty()
                || name.len() > 64
                || name.chars().any(char::is_control)
                || name.trim() != name;
            if bad {
                return Err("A destination needs a name of 1 to 64 bytes.".into());
            }
            let same = |other: &str| other.eq_ignore_ascii_case(name);
            let taken = inner
                .config
                .dests
                .iter()
                .filter(|d| Some(d.id.as_str()) != id)
                .any(|d| same(&d.name))
                || self.declared.iter().any(|d| same(&d.settings.name));
            if taken {
                return Err("Another destination has this name.".into());
            }
        }
        if let Some(url) = &change.url {
            crate::hooks::address(url).map_err(str::to_string)?;
        }
        if let Some(events) = &change.events {
            let known = events.iter().all(|e| KINDS.contains(&e.as_str()));
            let mut once = events.clone();
            once.sort();
            once.dedup();
            if !known || once.len() != events.len() {
                return Err("Choose from: change, proxy, account, alert.".into());
            }
        }
        if kind == Some(Kind::Slack) && (change.header.is_some() || change.value.is_some()) {
            return Err("A chat destination has no header.".into());
        }
        // The format that the destination has after the change.
        let format = match (&change.format, kind) {
            (Some(word), Some(kind)) => Some(Format::parse(kind, word).ok_or_else(|| {
                let words: Vec<&str> = Format::of_kind(kind).iter().map(|f| f.word()).collect();
                format!("The format of this kind is one of: {}.", words.join(", "))
            })?),
            (None, _) => current
                .map(Dest::format)
                .or(kind.map(|kind| Format::of_kind(kind)[0])),
            (Some(_), None) => None,
        };
        if let Some(chat) = &change.channel {
            if format != Some(Format::Telegram) {
                return Err("Only a Telegram destination has a chat.".into());
            }
            channel_name(chat).map_err(str::to_string)?;
        }
        if format == Some(Format::Telegram)
            && change.channel.is_none()
            && current.is_none_or(|current| current.channel.is_empty())
        {
            return Err("A Telegram destination needs the chat that gets the message.".into());
        }
        if format.is_some_and(Format::keyed_in_body) {
            if change.header.is_some() {
                return Err(
                    "A PagerDuty destination has no header. Its routing key is the value.".into(),
                );
            }
            // A value that was a header for another format is not a
            // routing key, so it is asked for again.
            let was = current.is_some_and(|current| current.format().keyed_in_body());
            if current.is_some() && !was && change.value.is_none() {
                return Err("Enter the routing key: the format changes.".into());
            }
        } else if let (Some(Kind::Collector), Some(current)) = (kind, current)
            && current.format().keyed_in_body()
            && (change.header.is_none() || change.value.is_none())
        {
            return Err("Enter the header name and its value: the format changes.".into());
        }
        // The secret header goes where the address goes. A new address or a
        // new header name asks for the value again, so the stored one is
        // never sent to a host that the person has not given it to.
        if let (Some(Kind::Collector), Some(current)) = (kind, current) {
            let url = change.url.as_ref().is_some_and(|url| url != &current.url);
            let name = change
                .header
                .as_ref()
                .is_some_and(|name| name != &current.header);
            if (url || name) && change.value.is_none() {
                return Err("The header value must be entered again, because the address or the header name changes.".into());
            }
        }
        if let Some(name) = &change.header {
            header_name(name).map_err(str::to_string)?;
        }
        if let Some(value) = &change.value {
            header_value(value).map_err(str::to_string)?;
        }
        if id.is_none() {
            if inner.config.dests.len() >= MAX_DESTINATIONS {
                return Err("Remove a destination first. The limit is 16.".into());
            }
            let collector = kind == Some(Kind::Collector);
            let keyed = format.is_some_and(Format::keyed_in_body);
            let whole = change.name.is_some()
                && change.url.is_some()
                && change.events.is_some()
                && (!collector || change.value.is_some())
                && (!collector || keyed || change.header.is_some());
            if !whole {
                return Err("This destination needs more fields.".into());
            }
        }
        Ok(())
    }

    pub fn create_as(&self, id: String, change: Change) -> Result<()> {
        let kind = if change.kind.as_deref() == Some("slack") {
            Kind::Slack
        } else {
            Kind::Collector
        };
        let format = change
            .format
            .as_deref()
            .and_then(|word| Format::parse(kind, word));
        let mut inner = self.lock()?;
        inner.config.dests.push(Dest {
            id,
            name: change.name.unwrap_or_default(),
            kind,
            url: change.url.unwrap_or_default(),
            header: change.header.unwrap_or_default(),
            value: change.value.unwrap_or_default(),
            // The first format of a kind is not written down, so that a
            // file without formats and one with them read the same.
            format: format.filter(|format| *format != Format::of_kind(kind)[0]),
            channel: change.channel.unwrap_or_default(),
            events: change.events.unwrap_or_default(),
            enabled: true,
            created: now(),
        });
        self.save_config(&inner)
    }

    pub fn change(&self, id: &str, change: Change) -> Result<()> {
        let change_off = change.enabled == Some(false);
        let mut inner = self.lock()?;
        if let Some(dest) = inner.config.dests.iter_mut().find(|d| d.id == id) {
            dest.name = change.name.unwrap_or(std::mem::take(&mut dest.name));
            dest.url = change.url.unwrap_or(std::mem::take(&mut dest.url));
            dest.header = change.header.unwrap_or(std::mem::take(&mut dest.header));
            dest.value = change.value.unwrap_or(std::mem::take(&mut dest.value));
            if let Some(format) = change
                .format
                .as_deref()
                .and_then(|word| Format::parse(dest.kind, word))
            {
                dest.format = Some(format).filter(|f| *f != Format::of_kind(dest.kind)[0]);
            }
            dest.channel = change.channel.unwrap_or(std::mem::take(&mut dest.channel));
            if dest.format() != Format::Telegram {
                dest.channel.clear();
            }
            if dest.format().keyed_in_body() {
                dest.header.clear();
            }
            dest.events = change.events.unwrap_or(std::mem::take(&mut dest.events));
            dest.enabled = change.enabled.unwrap_or(dest.enabled);
        }
        if change_off {
            // It starts at the end of the log when it comes back.
            inner.config.starts.remove(id);
        }
        self.save_config(&inner)
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let mut inner = self.lock()?;
        inner.config.dests.retain(|d| d.id != id);
        inner.config.stream.retain(|i| i != id);
        inner.config.tests.remove(id);
        self.save_config(&inner)
    }

    /// Asks for a test message. The leader sends it at its next round.
    pub fn test(&self, id: &str) -> Result<()> {
        let mut inner = self.lock()?;
        inner.config.tests.insert(id.to_string(), now().max(1));
        self.save_config(&inner)
    }

    /// Names the destinations that get every entry of the audit log.
    pub fn set_stream(&self, ids: Vec<String>) -> std::result::Result<(), String> {
        let mut inner = self.lock().map_err(|_| "Destinations are not available.")?;
        let known = self.ids(&inner);
        let mut once = ids.clone();
        once.sort();
        once.dedup();
        if ids.len() > MAX_STREAM
            || once.len() != ids.len()
            || !ids.iter().all(|i| known.contains(i))
        {
            return Err("The audit stream names destinations that exist, each once.".into());
        }
        let end = std::fs::metadata(&self.journal).map_or(0, |meta| meta.len());
        let joined: Vec<String> = ids
            .iter()
            .filter(|id| !inner.config.stream.contains(id))
            .cloned()
            .collect();
        inner.config.starts.retain(|id, _| ids.contains(id));
        for id in joined {
            inner.config.starts.insert(id, end);
        }
        inner.config.stream = ids;
        self.save_config(&inner)
            .map_err(|_| "The change could not be saved.".to_string())
    }

    /// Takes in what the webhooks heard: events that happened in this round.
    pub(crate) fn accept(&self, events: Vec<(String, Value, u64)>) {
        let Ok(mut inner) = self.lock() else { return };
        let mut changed = false;
        let wanted: Vec<(String, String, Vec<String>)> = {
            let own = inner
                .config
                .dests
                .iter()
                .filter(|d| d.enabled)
                .map(|d| (d.id.clone(), d.name.clone(), d.events.clone()));
            let declared = self.declared.iter().map(|d| {
                let s = &d.settings;
                (Self::declared_id(&s.name), s.name.clone(), s.kinds())
            });
            own.chain(declared).collect()
        };
        for (kind, event, time) in events {
            for (id, name, kinds) in &wanted {
                if !kinds.contains(&kind) {
                    continue;
                }
                let Ok(token) = random_hex(16) else { continue };
                let mut body = event.clone();
                body["id"] = json!(token);
                body["time"] = json!(time);
                body["destination"] = json!(name);
                push(
                    &mut inner,
                    id,
                    Pending {
                        id: token,
                        time,
                        once: false,
                        event: body,
                    },
                );
                changed = true;
            }
        }
        if changed {
            let _ = self.save_state(&inner);
        }
    }

    /// Starts the thread that keeps a worker for each destination.
    pub fn watch(self: Arc<Self>) -> Result<()> {
        let run = move || {
            loop {
                let _ = match self.cluster.get() {
                    Some(cluster) => cluster.refresh(|| self.reload()),
                    None => Ok(()),
                };
                let leading = self.leads();
                if leading && !self.led.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    // The state is the one that the leader before left.
                    let _ = self.reload_state();
                } else if !leading {
                    self.led.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                if leading {
                    self.ensure();
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        };
        std::thread::Builder::new()
            .name("destinations".into())
            .spawn(run)?;
        Ok(())
    }

    /// A worker for each destination, and no state for one that is gone.
    fn ensure(self: &Arc<Self>) {
        let Ok(mut inner) = self.lock() else { return };
        let ids = self.ids(&inner);
        let before = inner.runtime.stats.len();
        inner.runtime.stats.retain(|id, _| ids.contains(id));
        if inner.runtime.stats.len() != before {
            let _ = self.save_state(&inner);
        }
        drop(inner);
        let Ok(mut running) = self.workers.lock() else {
            return;
        };
        for id in ids {
            if !running.insert(id.clone()) {
                continue;
            }
            let key = id.clone();
            let this = self.clone();
            let name = format!("destination-{}", id.chars().take(24).collect::<String>());
            let started = std::thread::Builder::new().name(name).spawn(move || {
                while this.step(&id) {
                    std::thread::sleep(Duration::from_secs(1));
                }
                if let Ok(mut running) = this.workers.lock() {
                    running.remove(&id);
                }
            });
            if started.is_err() {
                // The next round tries this one again, and no other.
                running.remove(&key);
                break;
            }
        }
    }

    /// One round for one destination. False when it is gone.
    pub(crate) fn step(&self, id: &str) -> bool {
        if !self.leads() {
            return true;
        }
        let time = now();
        let Some(plan) = self.plan(id, time) else {
            return false;
        };
        if plan.events.is_empty() && plan.audit.is_none() {
            return true;
        }
        let _fence = match self.cluster.get() {
            Some(cluster) => match cluster.fence() {
                Some(fence) => Some(fence),
                None => return true,
            },
            None => None,
        };
        let mut failure = None;
        let mut sent = 0;
        let mut taken = 0;
        if !plan.events.is_empty() {
            let items: Vec<Item> = plan.events.iter().map(item_of_event).collect();
            match self.deliver(id, &items) {
                Ok(count) => {
                    sent += count as u64;
                    taken = count;
                }
                Err(text) => failure = Some(text),
            }
        }
        let mut cursor = None;
        if failure.is_none()
            && let Some((items, end)) = &plan.audit
        {
            if items.is_empty() {
                cursor = Some(*end);
            } else {
                match self.deliver(id, items) {
                    Ok(count) => {
                        sent += count as u64;
                        // Only to the end of the last item that went out.
                        cursor = Some(if count >= items.len() {
                            *end
                        } else {
                            items[count - 1].end
                        });
                    }
                    Err(text) => failure = Some(text),
                }
            }
        }
        if !self.leads() {
            return true;
        }
        let Ok(mut inner) = self.lock() else {
            return true;
        };
        let failure_seen = failure.is_some();
        let stat = inner.runtime.stats.entry(id.to_string()).or_default();
        let done = now();
        let delivered: HashSet<&str> = plan
            .events
            .iter()
            .take(taken)
            .map(|p| p.id.as_str())
            .collect();
        match failure {
            None => {
                stat.queue.retain(|p| !delivered.contains(p.id.as_str()));
                stat.sent += sent;
                stat.ok = Some(done);
                stat.failure.clear();
                stat.tries = 0;
                stat.next = 0;
            }
            Some(text) => {
                // A test is sent once, and the person looks at the answer.
                let once: HashSet<&str> = plan
                    .events
                    .iter()
                    .filter(|p| p.once)
                    .map(|p| p.id.as_str())
                    .collect();
                stat.queue.retain(|p| !once.contains(p.id.as_str()));
                stat.failed = Some(done);
                stat.failure = text;
                stat.tries += 1;
                stat.next = done + pause(stat.tries);
            }
        }
        let moved = cursor.is_some_and(|end| stat.cursor != Some(end));
        if let Some(end) = cursor {
            stat.cursor = Some(end);
        }
        let worked = moved || sent > 0 || taken > 0 || failure_seen || !plan.events.is_empty();
        if worked {
            let _ = self.save_state(&inner);
        }
        true
    }

    /// What this round sends. `None` when the destination is gone.
    fn plan(&self, id: &str, time: u64) -> Option<Plan> {
        let mut guard = self.lock().ok()?;
        let inner = &mut *guard;
        let own = inner.config.dests.iter().find(|d| d.id == id);
        let declared = self
            .declared
            .iter()
            .any(|d| Self::declared_id(&d.settings.name) == id);
        let enabled = match own {
            Some(dest) => dest.enabled,
            None if declared => true,
            None => return None,
        };
        let streamed = inner.config.stream.iter().any(|i| i == id);
        let asked = inner.config.tests.get(id).copied().unwrap_or(0);
        let start = inner.config.starts.get(id).copied();
        let name = own.map_or_else(
            || id.trim_start_matches("syslog:").to_string(),
            |d| d.name.clone(),
        );
        let stat = inner.runtime.stats.entry(id.to_string()).or_default();
        let mut plan = Plan {
            events: Vec::new(),
            audit: None,
        };
        let mut dirty = false;
        if asked > stat.tested {
            stat.tested = asked;
            let event = json!({"event": "destination.test", "kind": "test",
                "detail": "A test message. Nothing happened.", "destination": name});
            let token = random_hex(16).ok()?;
            let mut body = event;
            body["id"] = json!(token);
            body["time"] = json!(time);
            stat.queue.insert(
                0,
                Pending {
                    id: token,
                    time,
                    once: true,
                    event: body,
                },
            );
            dirty = true;
        }
        if !enabled {
            // What waited for a destination that is off is not sent later.
            dirty |= !stat.queue.is_empty();
            stat.queue.clear();
            // Off, it leaves the stream: it starts at the end when it is back.
            if stat.cursor.is_some() {
                stat.cursor = None;
                dirty = true;
            }
            stat.cursor = None;
        }
        let blocked = stat.next > time;
        // An event that waited for a day is given up and counted.
        let before = stat.queue.len();
        stat.queue
            .retain(|p| p.once || time.saturating_sub(p.time) < GIVE_UP);
        let old = before - stat.queue.len();
        stat.dropped += old as u64;
        dirty |= old > 0;
        let mut bytes = 0;
        for pending in &stat.queue {
            if blocked && !pending.once {
                break;
            }
            bytes += pending.event.to_string().len();
            if plan.events.len() >= BATCH || (bytes > BATCH_BYTES && !plan.events.is_empty()) {
                break;
            }
            plan.events.push(pending.clone());
        }
        if enabled && !blocked && plan.events.iter().all(|p| !p.once) {
            if streamed {
                let before = (stat.cursor, stat.gaps, stat.queue.len());
                plan.audit = self.read_stream(stat, id, declared, time, start);
                // An idle round changes nothing and writes nothing.
                dirty |= before != (stat.cursor, stat.gaps, stat.queue.len());
            } else if stat.cursor.is_some() {
                stat.cursor = None;
                dirty = true;
            }
        }
        if dirty {
            let _ = self.save_state(inner);
        }
        Some(plan)
    }

    /// The next entries of the audit log for a destination. A cursor that
    /// has to jump (the log was replaced, or the destination is further
    /// behind than `MAX_LAG`) makes a counted gap.
    fn read_stream(
        &self,
        stat: &mut Stat,
        id: &str,
        peer: bool,
        time: u64,
        start: Option<u64>,
    ) -> Option<(Vec<Item>, u64)> {
        let length = std::fs::metadata(&self.journal).ok()?.len();
        let Some(mut at) = stat.cursor.or(start) else {
            // What happened before the destination joined the stream is not news.
            stat.cursor = Some(length);
            return None;
        };
        let mut gap = None;
        if at > length {
            // The file is not the one that was read: it was replaced or cut.
            gap = Some((
                None,
                "The audit log is shorter than the stream had read. It was replaced or cut, so the stream starts at its beginning.",
            ));
            at = 0;
        } else if length - at > MAX_LAG {
            let to = skip_to(&self.journal, length - KEEP_LAG, length).ok()?;
            let lines = count_lines(&self.journal, at, to).unwrap_or(0);
            gap = Some((
                Some(lines),
                "The destination was too far behind the audit log. Entries were skipped.",
            ));
            at = to;
        }
        if let Some((skipped, why)) = gap {
            stat.cursor = Some(at);
            stat.gaps += 1;
            stat.skipped += skipped.unwrap_or(0);
            let token = random_hex(16).ok()?;
            let event = json!({"event": "stream.gap", "kind": "stream", "id": token, "time": time,
                "detail": why, "skipped": skipped, "destination": id});
            stat.queue.push(Pending {
                id: token,
                time,
                once: false,
                event,
            });
            if stat.queue.len() > MAX_QUEUE {
                stat.queue.remove(0);
                stat.dropped += 1;
            }
            let how = skipped.map_or_else(|| "unknown".to_string(), |n| n.to_string());
            let _ = self.writer.write(
                "arkgate",
                None,
                "stream-gap",
                id,
                &format!("entries skipped: {how}"),
            );
        }
        read_audit(&self.journal, at, peer).ok()
    }

    /// One delivery to one destination.
    fn deliver(&self, id: &str, items: &[Item]) -> std::result::Result<usize, String> {
        if let Some(one) = self
            .declared
            .iter()
            .find(|d| Self::declared_id(&d.settings.name) == id)
        {
            let records: Vec<String> = items
                .iter()
                .map(|item| {
                    let record = Record {
                        time: item.time,
                        kind: item.kind.clone(),
                        name: item.name.clone(),
                        who: item.who.clone(),
                        target: item.target.clone(),
                        detail: item.detail.clone(),
                        peer: item.peer.clone(),
                        id: item.id.clone(),
                    };
                    syslog::message(&one.settings, &record, std::process::id())
                })
                .collect();
            return one.send(&records).map(|()| items.len());
        }
        let dest = {
            let inner = self.lock().map_err(|_| "Destinations are not available.")?;
            inner
                .config
                .dests
                .iter()
                .find(|d| d.id == id)
                .cloned()
                .ok_or("The destination is gone.")?
        };
        let deadline = Deadline::new(TIMEOUT);
        let format = dest.format();
        let (body, count) = shaped(format, items, &dest.value, &dest.channel);
        // Opsgenie closes an alert at an address of its own, under the one
        // for new alerts.
        let closes = format == Format::Opsgenie
            && !dest.url.contains('?')
            && items.first().and_then(pair).is_some_and(|(_, over)| over);
        let (body, url) = match items.first().and_then(pair) {
            Some((key, true)) if closes => (
                json!({"source": "arkgate", "note": sentence(&items[0], 500)}).to_string(),
                format!(
                    "{}/{key}/close?identifierType=alias",
                    dest.url.trim_end_matches('/')
                ),
            ),
            _ => (body, dest.url.clone()),
        };
        let status = match dest.kind {
            Kind::Slack => self
                .hooks
                .post(&dest.name, &url, "arkgate-chat", &[], &body, &deadline),
            Kind::Collector => {
                let header = [(dest.header.as_str(), dest.value.as_str())];
                // The routing key of PagerDuty is in the body.
                let headers: &[(&str, &str)] = if format.keyed_in_body() { &[] } else { &header };
                self.hooks.post(
                    &dest.name,
                    &url,
                    "arkgate-collector",
                    headers,
                    &body,
                    &deadline,
                )
            }
        }?;
        if (200..300).contains(&status) {
            Ok(count)
        } else {
            Err(NOT_OK.into())
        }
    }
}

struct Plan {
    events: Vec<Pending>,
    /// The entries to send and where the cursor stands after them.
    audit: Option<(Vec<Item>, u64)>,
}

/// Puts an event in the queue of a destination. The oldest goes first when
/// the queue is full, and is counted.
fn push(inner: &mut Inner, id: &str, pending: Pending) {
    let stat = inner.runtime.stats.entry(id.to_string()).or_default();
    if stat.queue.len() >= MAX_QUEUE {
        stat.queue.remove(0);
        stat.dropped += 1;
    }
    stat.queue.push(pending);
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

fn item_of_event(pending: &Pending) -> Item {
    let event = &pending.event;
    Item {
        id: pending.id.clone(),
        time: pending.time,
        kind: text(event, "kind"),
        name: text(event, "event"),
        who: text(event, "who"),
        target: text(event, "target"),
        detail: text(event, "detail"),
        peer: None,
        end: 0,
        json: event.clone(),
    }
}

/// One entry of the audit log as a destination gets it: without the
/// contact and without the subject of the sign-in provider, and with the
/// address of the peer only when the destination is declared in the process
/// file.
fn item_of_entry(entry: &Entry, at: u64, end: u64, peer: bool) -> Item {
    let detail = without_subject(&entry.detail);
    let id = format!("audit-{at}");
    Item {
        json: json!({"id": id, "time": entry.time, "kind": "audit", "event": entry.action,
            "who": entry.who, "target": entry.target, "detail": detail}),
        id,
        time: entry.time,
        kind: "audit".into(),
        name: entry.action.clone(),
        who: entry.who.clone(),
        target: entry.target.clone(),
        detail,
        peer: peer.then(|| entry.peer.map(|ip| ip.to_string())).flatten(),
        end,
    }
}

/// What a service takes for a link with another text, `[text](address)`,
/// made plain: a zero width space between the two parts.
fn no_link(text: &str) -> String {
    text.replace("](", "]\u{200b}(")
}

/// One sentence for an item, for a service that shows a summary. Without
/// an escape: it goes into a JSON string of a field that is plain text.
fn sentence(item: &Item, most: usize) -> String {
    let part = |s: &str, most| syslog::clean(s, most);
    let line = if item.kind == "audit" {
        format!(
            "Audit log: {} did {} {}",
            part(&item.who, 80),
            part(&item.name, 64),
            part(&item.target, 120)
        )
    } else {
        format!(
            "Arkgate, {}: {} {}",
            part(&item.name, 64),
            part(&item.target, 120),
            part(&item.detail, 240)
        )
    };
    syslog::clean(line.trim_end(), most)
}

/// The body of one delivery in a format, and how many items it holds, at
/// least one. `secret` is the routing key of PagerDuty and `chat` the chat
/// of Telegram. Every value goes through the JSON writer, so a value cannot
/// leave its string.
fn shaped(format: Format, items: &[Item], secret: &str, chat: &str) -> (String, usize) {
    let millis = |item: &Item| item.time.saturating_mul(1000);
    match format {
        Format::Slack => {
            let (text, held) = chat_text(items, format, CHAT);
            (json!({ "text": text }).to_string(), held)
        }
        Format::Discord => {
            // Discord takes 2000 characters. No mention is resolved.
            let (text, held) = chat_text(items, format, 1800);
            let body = json!({"content": text, "allowed_mentions": {"parse": []}});
            (body.to_string(), held)
        }
        Format::Teams => {
            let (text, held) = chat_text(items, format, CHAT);
            let lines: Vec<Value> = text
                .lines()
                .map(|line| json!({"type": "TextBlock", "text": line, "wrap": true}))
                .collect();
            let body = json!({"type": "message", "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard", "version": "1.4", "body": lines}}]});
            (body.to_string(), held)
        }
        Format::Telegram => {
            // Without a parse mode the text is plain: no markup is read.
            let (text, held) = chat_text(items, format, CHAT);
            let body = json!({"chat_id": chat, "text": text,
                "link_preview_options": {"is_disabled": true}});
            (body.to_string(), held)
        }
        Format::JsonLines => collector_body(items),
        Format::JsonArray => batch(items, "[", ",", "]", |_, event| json_line(event)),
        Format::SplunkHec => batch(items, "", "\n", "", |item, event| {
            json_line(&json!({"time": item.time, "source": "arkgate",
                "sourcetype": "arkgate:event", "event": event}))
        }),
        Format::ElasticBulk => batch(items, "", "", "", |item, event| {
            let mut doc = event.clone();
            doc["@timestamp"] = json!(syslog::rfc3339(item.time));
            format!("{{\"create\":{{}}}}\n{}\n", json_line(&doc))
        }),
        Format::Datadog => batch(items, "[", ",", "]", |item, event| {
            json_line(&json!({"ddsource": "arkgate", "service": "arkgate",
                "ddtags": format!("kind:{}", tag(&item.kind)), "timestamp": millis(item),
                "message": sentence(item, 512), "arkgate": event}))
        }),
        Format::Loki => {
            let (values, held) = batch(items, "[", ",", "]", |item, event| {
                let nanos = format!("{}000000000", item.time);
                json_line(&json!([nanos, json_line(event)]))
            });
            let body = format!(
                "{{\"streams\":[{{\"stream\":{{\"job\":\"arkgate\",\"service_name\":\"arkgate\"}},\"values\":{values}}}]}}"
            );
            (body, held)
        }
        Format::NewRelic => {
            let (logs, held) = batch(items, "[", ",", "]", |item, event| {
                json_line(
                    &json!({"timestamp": millis(item), "message": sentence(item, 512),
                    "attributes": {"arkgate": event}}),
                )
            });
            let body = format!(
                "[{{\"common\":{{\"attributes\":{{\"service\":\"arkgate\",\"logtype\":\"arkgate\"}}}},\"logs\":{logs}}}]"
            );
            (body, held)
        }
        Format::Pagerduty => {
            let Some(item) = items.first() else {
                return (String::new(), 0);
            };
            let severity = match item.kind.as_str() {
                "alert" => "error",
                "proxy" => "warning",
                _ => "info",
            };
            // An alert that ended and a proxy that is back resolve what
            // their start opened: both carry the same key.
            let (key, over) = pair(item).unwrap_or((syslog::clean(&item.id, 200), false));
            let action = if over { "resolve" } else { "trigger" };
            let body = json!({"routing_key": secret, "event_action": action,
                "dedup_key": key,
                "payload": {"summary": sentence(item, 1000), "source": "arkgate",
                    "severity": severity, "timestamp": syslog::rfc3339(item.time),
                    "class": syslog::clean(&item.kind, 32), "custom_details": small(item)}});
            (body.to_string(), 1)
        }
        Format::Opsgenie => {
            let Some(item) = items.first() else {
                return (String::new(), 0);
            };
            let cut = |text: &str, most| syslog::clean(text, most);
            let alias = pair(item).map_or_else(|| cut(&item.id, 200), |(key, _)| key);
            let body = json!({"message": sentence(item, 130), "alias": alias,
                "description": cut(&item.detail, 2000), "source": "arkgate",
                "entity": cut(&item.target, 200), "tags": ["arkgate", tag(&item.kind)],
                "priority": if item.kind == "alert" { "P2" } else { "P4" },
                "details": {"event": cut(&item.name, 64), "who": cut(&item.who, 80),
                    "target": cut(&item.target, 200), "time": syslog::rfc3339(item.time)}});
            (body.to_string(), 1)
        }
    }
}

/// The key that an event shares with the event that ends it, and whether
/// this one is the end: an alert that fired and ended, a proxy that did not
/// answer and is back. The key is a hash of the name, so it is of a fixed
/// form whatever the name holds.
fn pair(item: &Item) -> Option<(String, bool)> {
    let (what, over) = match item.name.as_str() {
        "alert.fired" => ("alert", false),
        "alert.ended" => ("alert", true),
        "proxy.unreachable" => ("proxy", false),
        "proxy.back" => ("proxy", true),
        _ => return None,
    };
    let hash = openssl::sha::sha256(item.target.as_bytes());
    let hex: String = hash[..12].iter().map(|b| format!("{b:02x}")).collect();
    Some((format!("arkgate-{what}-{hex}"), over))
}

/// The kind of an item as a tag: letters, digits, `-` and `_`.
fn tag(kind: &str) -> String {
    let word: String = kind
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if word.is_empty() {
        "event".into()
    } else {
        word
    }
}

/// The event of an item as JSON, cut and marked when it alone is over the
/// size of a delivery.
fn small(item: &Item) -> Value {
    if item.json.to_string().len() + 4096 <= BATCH_BYTES {
        return item.json.clone();
    }
    cut(item)
}

/// What is sent of an event that alone is over the size of a delivery: its
/// fields, each of a bounded length, and a mark.
fn cut(item: &Item) -> Value {
    let part = |text: &str, most| syslog::clean(text, most);
    json!({"id": part(&item.id, 200), "time": item.time, "kind": part(&item.kind, 32),
        "event": part(&item.name, 64), "who": part(&item.who, 512),
        "target": part(&item.target, 512), "detail": part(&item.detail, 512), "cut": true})
}

/// Pieces of the items between `open` and `close` with `between` them, as
/// many as fit the size of a delivery, and at least one. A piece gets its
/// item and the event to hold. One that alone is over the size, which a
/// format that wraps the event can make of an event below it, is made again
/// with the event cut.
fn batch(
    items: &[Item],
    open: &str,
    between: &str,
    close: &str,
    piece: impl Fn(&Item, &Value) -> String,
) -> (String, usize) {
    let mut body = String::from(open);
    let mut count = 0;
    for item in items {
        let mut part = piece(item, &item.json);
        if open.len() + part.len() + close.len() > BATCH_BYTES {
            part = piece(item, &cut(item));
        }
        if count > 0 && body.len() + part.len() + between.len() + close.len() > BATCH_BYTES {
            break;
        }
        if count > 0 {
            body.push_str(between);
        }
        body.push_str(&part);
        count += 1;
    }
    body.push_str(close);
    (body, count)
}

/// The text of a chat message: fixed sentences, the values escaped for the
/// service. Also how many items it holds, at least one: the rest goes in
/// the next message.
fn chat_text(items: &[Item], format: Format, most: usize) -> (String, usize) {
    let mut text = String::new();
    let mut count = 0;
    for item in items {
        let part = |s: &str, most| {
            let clean = syslog::clean(s, most);
            match format {
                // The markup of Slack reads `&`, `<` and `>`.
                Format::Slack => no_mention(&chat_escape(&clean)),
                // Markdown: a link with another text is made plain.
                Format::Discord | Format::Teams => no_mention(&no_link(&clean)),
                // Plain text, where nothing is read as markup.
                _ => clean,
            }
        };
        let line = if item.kind == "audit" {
            format!(
                "Audit log: {} did {} {}",
                part(&item.who, 80),
                part(&item.name, 64),
                part(&item.target, 120)
            )
        } else {
            format!(
                "Arkgate, {}: {} {}",
                part(&item.name, 64),
                part(&item.target, 120),
                part(&item.detail, 240)
            )
        };
        let line = line.trim_end();
        if count > 0 && text.len() + line.len() + 1 > most {
            break;
        }
        if count > 0 {
            text.push('\n');
        }
        // A line is bounded by its parts, so this only cuts a surprise.
        let mut keep = line.len().min(most);
        while !line.is_char_boundary(keep) {
            keep -= 1;
        }
        text.push_str(&line[..keep]);
        count += 1;
    }
    (text, count)
}

/// A plain `@name` is a mention on some chat services. A zero width space
/// after the sign makes it text.
fn no_mention(text: &str) -> String {
    text.replace('@', "@\u{200b}")
}

/// One JSON value as one line. U+2028, U+2029 and U+0085 are escaped, so a
/// reader that splits lines on them keeps the line whole.
pub fn json_line(value: &impl serde::Serialize) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    text.replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
        .replace('\u{85}', "\\u0085")
}

/// The lines for a collector, and how many items they hold, at least one.
/// An item that alone is over the size is sent cut and marked.
fn collector_body(items: &[Item]) -> (String, usize) {
    let mut body = String::new();
    let mut count = 0;
    for item in items {
        let mut line = json_line(&item.json);
        if line.len() + 1 > BATCH_BYTES {
            line = json_line(&cut(item));
        }
        if count > 0 && body.len() + line.len() + 1 > BATCH_BYTES {
            break;
        }
        body.push_str(&line);
        body.push('\n');
        count += 1;
    }
    (body, count)
}

/// The entries of the log from a byte, at most one batch, and the byte after
/// the last line that was taken. A line that is not an entry is passed over.
fn read_audit(path: &Path, from: u64, peer: bool) -> std::io::Result<(Vec<Item>, u64)> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut bytes = Vec::new();
    file.take(READ).read_to_end(&mut bytes)?;
    // A line that is still being written waits for the next round.
    let whole = bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |at| at + 1);
    let mut items = Vec::new();
    let mut end = from;
    let mut at = 0;
    for line in bytes[..whole].split_inclusive(|b| *b == b'\n') {
        if items.len() >= BATCH {
            break;
        }
        let start = from + at as u64;
        at += line.len();
        end = from + at as u64;
        let body = &line[..line.len() - 1];
        if body.len() > MAX_LINE {
            continue;
        }
        if let Ok(entry) = serde_json::from_slice::<Entry>(body) {
            items.push(item_of_entry(&legacy(entry), start, end, peer));
        }
    }
    Ok((items, end))
}

/// The start of the first line at or after `from`.
fn skip_to(path: &Path, from: u64, length: u64) -> std::io::Result<u64> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut window = vec![0; 64 * 1024];
    let read = file.read(&mut window)?;
    Ok(window[..read]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(length, |at| from + at as u64 + 1))
}

/// The lines in a part of the file.
fn count_lines(path: &Path, from: u64, to: u64) -> std::io::Result<u64> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut left = to.saturating_sub(from);
    let mut buffer = vec![0; 64 * 1024];
    let mut lines = 0;
    while left > 0 {
        let want = usize::try_from(left.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = file.read(&mut buffer[..want])?;
        if read == 0 {
            break;
        }
        lines += buffer[..read].iter().filter(|b| **b == b'\n').count() as u64;
        left -= read as u64;
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::WebhookNetwork,
        hooks::Receivers,
        slow,
        syslog::{Form, Settings as SyslogSettings, Transport},
    };
    use std::{
        io::{BufRead, Write},
        net::{SocketAddr, TcpListener, UdpSocket},
        sync::mpsc,
    };

    /// A process file that allows receivers on loopback.
    fn local() -> Receivers {
        let network = |text: &str| WebhookNetwork {
            network: text.parse().unwrap(),
            port: None,
        };
        Receivers {
            private: true,
            networks: vec![network("127.0.0.0/8"), network("::1/128")],
            used: Vec::new(),
        }
    }

    /// One certificate authority for a directory, made on the first call.
    fn acceptor(dir: &Path) -> openssl::ssl::SslAcceptor {
        static MADE: Mutex<BTreeMap<PathBuf, openssl::ssl::SslAcceptor>> =
            Mutex::new(BTreeMap::new());
        let mut made = MADE.lock().unwrap();
        made.entry(dir.to_path_buf())
            .or_insert_with(|| slow::acceptor(dir))
            .clone()
    }

    fn make(dir: &Path, declared: Vec<SyslogSettings>) -> Arc<Destinations> {
        acceptor(dir);
        let hooks = Hooks::open(dir, local(), Some(&dir.join("ca.pem"))).unwrap();
        Destinations::open(dir, declared, Arc::new(hooks)).unwrap()
    }

    /// A receiver on loopback with TLS that answers each connection with the
    /// next status. It sends the request, head and body, to the channel.
    fn receiver(dir: &Path, answers: Vec<u16>) -> (u16, mpsc::Receiver<String>) {
        let acceptor = acceptor(dir);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (send, got) = mpsc::channel();
        std::thread::spawn(move || {
            for status in answers {
                let Ok((socket, _)) = listener.accept() else {
                    return;
                };
                let Ok(stream) = acceptor.accept(socket) else {
                    continue;
                };
                let mut stream = std::io::BufReader::new(stream);
                let mut head = String::new();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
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
                    "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nLocation: https://example.com/\r\n\r\n"
                );
                stream.get_mut().write_all(answer.as_bytes()).unwrap();
                send.send(head + "\r\n" + &String::from_utf8(body).unwrap())
                    .unwrap();
            }
        });
        (port, got)
    }

    fn collector(url: String) -> Change {
        Change {
            name: Some("siem".into()),
            kind: Some("collector".into()),
            url: Some(url),
            header: Some("Authorization".into()),
            value: Some("Splunk SYNTHETIC_VALUE".into()),
            events: Some(vec!["alert".into()]),
            enabled: None,
            format: None,
            channel: None,
        }
    }

    fn chat(url: String) -> Change {
        Change {
            name: Some("chat".into()),
            kind: Some("slack".into()),
            url: Some(url),
            header: None,
            value: None,
            events: Some(vec!["alert".into(), "change".into()]),
            enabled: None,
            format: None,
            channel: None,
        }
    }

    fn undelay(dests: &Destinations, id: &str) {
        let mut inner = dests.lock().unwrap();
        inner.runtime.stats.entry(id.into()).or_default().next = 0;
    }

    fn stat(dests: &Destinations, id: &str) -> Value {
        let list = dests.list().unwrap();
        let all = list["destinations"].as_array().unwrap();
        all.iter().find(|d| d["id"] == id).unwrap()["state"].clone()
    }

    /// The lines of the body that a collector got, as JSON.
    fn lines(request: &str) -> Vec<Value> {
        let body = request.split("\r\n\r\n").nth(1).unwrap();
        body.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn write(dir: &Path, who: &str, action: &str, target: &str) {
        let journal = crate::journal::Journal::open(dir).unwrap();
        let peer = Some("203.0.113.9".parse().unwrap());
        journal
            .write_with(
                who,
                peer,
                action,
                target,
                "",
                crate::journal::Private {
                    contact: Some("ada@example.org"),
                    subject: Some("SUBJECT-123"),
                },
            )
            .unwrap();
    }

    #[test]
    fn the_header_of_a_collector_is_checked_against_a_deny_list_and_a_form() {
        for good in [
            "Authorization",
            "X-Api-Key",
            "X-Splunk-Request-Channel",
            "a",
            "X-1",
        ] {
            assert!(header_name(good).is_ok(), "{good}");
        }
        for bad in [
            "Host",
            "host",
            "Content-Length",
            "content-type",
            "Transfer-Encoding",
            "Connection",
            "Cookie",
            "Set-Cookie",
            "Upgrade",
            "TE",
            "Trailer",
            "Expect",
            "Keep-Alive",
            "User-Agent",
            "Proxy-Authorization",
            "Proxy-Anything",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "Sec-Fetch-Mode",
            "Content-Encoding",
            "Range",
            "If-Match",
            "Via",
            "Forwarded",
            "",
            "1abc",
            "a b",
            "a:b",
            "a\r\nb",
            "a_b",
            "é",
            &"a".repeat(65),
        ] {
            assert!(header_name(bad).is_err(), "{bad:?}");
        }
        for bad in [
            "",
            " a",
            "a ",
            "a\r\nX: y",
            "a\u{7f}",
            "é",
            &"a".repeat(513),
        ] {
            assert!(header_value(bad).is_err(), "{bad:?}");
        }
        assert!(header_value("Splunk 0123-abcd").is_ok());
    }

    #[test]
    fn a_chat_message_has_its_values_escaped_and_cannot_mention_or_link() {
        assert_eq!(chat_escape("a & <b> c"), "a &amp; &lt;b&gt; c");
        let hostile = "<!channel> <@U1> <https://evil.example|click here> & \n *bold*";
        let item = Item {
            id: "1".into(),
            time: 1,
            kind: "account".into(),
            name: "account.created".into(),
            who: hostile.into(),
            target: hostile.into(),
            detail: hostile.into(),
            peer: None,
            end: 0,
            json: json!({}),
        };
        let (text, _) = chat_text(&[item], Format::Slack, CHAT);
        assert!(!text.contains('<') && !text.contains('>'), "{text}");
        assert!(text.contains("&lt;!channel&gt;") && text.contains("&amp;"));
        assert_eq!(text.lines().count(), 1, "a name cannot add a line");
        // A message is bounded.
        let many: Vec<Item> = (0..100)
            .map(|n| Item {
                id: n.to_string(),
                time: 1,
                kind: "audit".into(),
                name: "x".repeat(60),
                who: "w".repeat(80),
                target: "t".repeat(120),
                detail: String::new(),
                peer: None,
                end: 0,
                json: json!({}),
            })
            .collect();
        let (text, count) = chat_text(&many, Format::Slack, CHAT);
        assert!(text.len() <= CHAT && count > 0 && count < many.len());
    }

    /// A value that tries to leave a JSON string, a line, a link and a mention.
    const HOSTILE: &str = "x\"},{\"routing_key\":\"evil\"}]\n{\"create\":{}}\r\n@everyone [click](https://evil.example) <!channel>";

    fn item(name: &str, kind: &str, target: &str, time: u64) -> Item {
        Item {
            id: format!("e-{time}"),
            time,
            kind: kind.into(),
            name: name.into(),
            who: HOSTILE.into(),
            target: target.into(),
            detail: HOSTILE.into(),
            peer: None,
            end: 0,
            json: json!({"id": format!("e-{time}"), "time": time, "kind": kind, "event": name,
                "who": HOSTILE, "target": target, "detail": HOSTILE}),
        }
    }

    /// Three events with hostile values, at three times.
    fn three() -> Vec<Item> {
        vec![
            item("alert.fired", "alert", HOSTILE, 1_800_000_001),
            item("account.created", "change", "user", 1_800_000_002),
            item("proxy.unreachable", "proxy", "edge-1", 1_800_000_003),
        ]
    }

    #[test]
    fn every_format_is_a_body_that_its_service_reads() {
        let items = three();
        let parse = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        // The event as it went in, whatever its values hold.
        let same = |found: &Value, item: &Item| {
            assert_eq!(found, &item.json);
            assert_eq!(found["who"], HOSTILE);
        };

        let (body, held) = shaped(Format::Slack, &items, "", "");
        let message = parse(&body);
        assert_eq!(message.as_object().unwrap().len(), 1);
        assert_eq!(message["text"].as_str().unwrap().lines().count(), held);
        assert_eq!(held, 3);

        let (body, held) = shaped(Format::Discord, &items, "", "");
        let message = parse(&body);
        assert_eq!(held, 3);
        assert_eq!(message["allowed_mentions"], json!({"parse": []}));
        let content = message["content"].as_str().unwrap();
        assert!(content.chars().count() <= 2000);
        // A link with another text does not stay a link.
        assert!(!content.contains("](https://"), "{content}");

        let (body, held) = shaped(Format::Teams, &items, "", "");
        let message = parse(&body);
        assert_eq!(message["type"], "message");
        let card = &message["attachments"][0];
        assert_eq!(
            card["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        assert_eq!(card["content"]["type"], "AdaptiveCard");
        let blocks = card["content"]["body"].as_array().unwrap();
        assert_eq!(blocks.len(), held);
        assert!(
            blocks
                .iter()
                .all(|b| b["type"] == "TextBlock" && b["wrap"] == true)
        );

        let (body, held) = shaped(Format::Telegram, &items, "", "-1001234567890");
        let message = parse(&body);
        assert_eq!(held, 3);
        assert_eq!(message["chat_id"], "-1001234567890");
        // No parse mode: the text is plain, and no markup of a value is read.
        assert!(message.get("parse_mode").is_none());
        assert_eq!(message["link_preview_options"]["is_disabled"], true);
        assert!(message["text"].as_str().unwrap().len() <= CHAT);

        let (body, held) = shaped(Format::JsonLines, &items, "", "");
        assert_eq!((body.lines().count(), held), (3, 3));
        for line in body.lines() {
            assert_eq!(parse(line)["who"], HOSTILE);
        }

        let (body, held) = shaped(Format::JsonArray, &items, "", "");
        let list = parse(&body);
        assert_eq!((list.as_array().unwrap().len(), held), (3, 3));
        same(&list[0], &items[0]);

        let (body, held) = shaped(Format::SplunkHec, &items, "", "");
        assert_eq!((body.lines().count(), held), (3, 3));
        for (line, item) in body.lines().zip(&items) {
            let event = parse(line);
            assert_eq!(event["time"], item.time);
            assert_eq!(event["sourcetype"], "arkgate:event");
            same(&event["event"], item);
        }

        let (body, held) = shaped(Format::ElasticBulk, &items, "", "");
        assert!(body.ends_with('\n'));
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!((lines.len(), held), (6, 3));
        for (pair, item) in lines.chunks(2).zip(&items) {
            assert_eq!(pair[0], "{\"create\":{}}");
            let doc = parse(pair[1]);
            assert_eq!(doc["who"], HOSTILE);
            assert_eq!(doc["event"], item.name.as_str());
            assert_eq!(doc["@timestamp"], syslog::rfc3339(item.time));
        }

        let (body, held) = shaped(Format::Datadog, &items, "", "");
        let list = parse(&body);
        assert_eq!((list.as_array().unwrap().len(), held), (3, 3));
        assert_eq!(list[0]["ddsource"], "arkgate");
        assert_eq!(list[0]["ddtags"], "kind:alert");
        assert_eq!(list[0]["timestamp"], items[0].time * 1000);
        assert_eq!(list[0]["message"].as_str().unwrap().lines().count(), 1);
        same(&list[0]["arkgate"], &items[0]);

        let (body, held) = shaped(Format::Loki, &items, "", "");
        let push = parse(&body);
        assert_eq!(push["streams"].as_array().unwrap().len(), 1);
        assert_eq!(push["streams"][0]["stream"]["job"], "arkgate");
        let values = push["streams"][0]["values"].as_array().unwrap();
        assert_eq!((values.len(), held), (3, 3));
        for (value, item) in values.iter().zip(&items) {
            // Nanoseconds as a string, then the line as a string.
            assert_eq!(value[0], format!("{}000000000", item.time));
            same(&parse(value[1].as_str().unwrap()), item);
        }

        let (body, held) = shaped(Format::NewRelic, &items, "", "");
        let push = parse(&body);
        assert_eq!(push.as_array().unwrap().len(), 1);
        assert_eq!(push[0]["common"]["attributes"]["logtype"], "arkgate");
        let logs = push[0]["logs"].as_array().unwrap();
        assert_eq!((logs.len(), held), (3, 3));
        assert_eq!(logs[2]["timestamp"], items[2].time * 1000);
        same(&logs[2]["attributes"]["arkgate"], &items[2]);

        // One request for each event, and the first one of the list.
        let (body, held) = shaped(Format::Pagerduty, &items, "SYNTHETIC_ROUTING_KEY", "");
        let event = parse(&body);
        assert_eq!(held, 1);
        assert_eq!(event["routing_key"], "SYNTHETIC_ROUTING_KEY");
        assert_eq!(event["event_action"], "trigger");
        assert_eq!(event["payload"]["severity"], "error");
        assert_eq!(event["payload"]["source"], "arkgate");
        assert_eq!(
            event["payload"]["timestamp"],
            syslog::rfc3339(items[0].time)
        );
        assert!(event["payload"]["summary"].as_str().unwrap().len() <= 1024);
        same(&event["payload"]["custom_details"], &items[0]);
        assert_eq!(event.as_object().unwrap().len(), 4, "{event}");

        let (body, held) = shaped(Format::Opsgenie, &items, "", "");
        let alert = parse(&body);
        assert_eq!(held, 1);
        assert!(alert["message"].as_str().unwrap().chars().count() <= 130);
        assert_eq!(alert["priority"], "P2");
        assert_eq!(alert["tags"], json!(["arkgate", "alert"]));
        assert_eq!(alert["source"], "arkgate");

        // Nothing to send is no body, for the two that send one at a time.
        for format in [Format::Pagerduty, Format::Opsgenie] {
            assert_eq!(shaped(format, &[], "k", ""), (String::new(), 0));
        }
    }

    #[test]
    fn an_event_over_the_size_of_a_delivery_is_sent_cut_in_every_format() {
        // Over the size as it is, and over it only when a format wraps it: a
        // string that holds a JSON text doubles every quote in it.
        let with = |blob: String| {
            let mut large = item("alert.fired", "alert", "t", 1);
            large.id = "i".repeat(5000);
            large.json["blob"] = json!(blob);
            large
        };
        let over = || with("b".repeat(BATCH_BYTES));
        let wrapped = || with("\"".repeat(BATCH_BYTES / 2 - 8192));
        assert!(json_line(&wrapped().json).len() < BATCH_BYTES - 8192);
        for format in COLLECTOR_FORMATS.iter().chain(&CHAT_FORMATS) {
            for large in [&over as &dyn Fn() -> Item, &wrapped] {
                let (body, held) = shaped(*format, &[large(), large()], "k", "1");
                assert!(held >= 1, "{format:?}");
                assert!(body.len() <= BATCH_BYTES, "{format:?}: {}", body.len());
                // A body of JSON is JSON also after the cut.
                if !matches!(
                    format,
                    Format::JsonLines | Format::SplunkHec | Format::ElasticBulk
                ) {
                    assert!(serde_json::from_str::<Value>(&body).is_ok(), "{format:?}");
                }
            }
            // What is cut says so, and its fields are of a bounded length.
            let (body, _) = shaped(*format, &[over()], "k", "1");
            assert!(!body.contains(&"b".repeat(600)), "{format:?}");
            assert!(!body.contains(&"i".repeat(201)), "{format:?}");
            if COLLECTOR_FORMATS.contains(format) && *format != Format::Opsgenie {
                assert!(
                    body.contains("\"cut\":true") || body.contains("cut\\\":true"),
                    "{format:?}"
                );
            }
        }
    }

    #[test]
    fn a_batch_holds_what_fits_and_the_words_of_a_format_are_those_of_its_kind() {
        let many: Vec<Item> = (0..4000).map(|n| item("x.y", "change", "t", n)).collect();
        for format in [
            Format::JsonArray,
            Format::SplunkHec,
            Format::ElasticBulk,
            Format::Datadog,
            Format::Loki,
            Format::NewRelic,
        ] {
            let (body, held) = shaped(format, &many, "", "");
            assert!(held > 1 && held < many.len(), "{format:?}: {held}");
            assert!(
                body.len() <= BATCH_BYTES + 256,
                "{format:?}: {}",
                body.len()
            );
        }
        for format in CHAT_FORMATS {
            assert_eq!(Format::parse(Kind::Slack, format.word()), Some(format));
            assert_eq!(Format::parse(Kind::Collector, format.word()), None);
        }
        for format in COLLECTOR_FORMATS {
            assert_eq!(Format::parse(Kind::Collector, format.word()), Some(format));
            assert_eq!(Format::parse(Kind::Slack, format.word()), None);
            // The word is the one that the file and the API use.
            assert_eq!(json!(format), format.word());
        }
        assert_eq!(Format::parse(Kind::Collector, "Splunk-HEC"), None);
        assert_eq!(Format::parse(Kind::Collector, ""), None);
    }

    #[test]
    fn an_event_and_its_end_share_a_key_of_a_fixed_form() {
        let key = |name: &str, target: &str| pair(&item(name, "alert", target, 1));
        let (fired, over) = key("alert.fired", "many-blocks").unwrap();
        assert!(!over);
        assert_eq!(
            key("alert.ended", "many-blocks"),
            Some((fired.clone(), true))
        );
        // Another alert, and a proxy of the same name, have another key.
        assert_ne!(key("alert.fired", "other").unwrap().0, fired);
        let (down, over) = key("proxy.unreachable", "many-blocks").unwrap();
        assert!(!over && down != fired);
        assert_eq!(key("proxy.back", "many-blocks"), Some((down, true)));
        assert_eq!(key("account.created", "many-blocks"), None);
        // The key holds nothing of the name, whatever the name holds.
        let (hostile, _) = key("alert.fired", HOSTILE).unwrap();
        let hex = hostile.strip_prefix("arkgate-alert-").unwrap();
        assert!(hex.len() == 24 && hex.bytes().all(|b| b.is_ascii_hexdigit()));

        // PagerDuty resolves with the key that the start had.
        let event = |name: &str| {
            let (body, _) = shaped(Format::Pagerduty, &[item(name, "alert", "t", 1)], "k", "");
            serde_json::from_str::<Value>(&body).unwrap()
        };
        let (start, end) = (event("alert.fired"), event("alert.ended"));
        assert_eq!(start["event_action"], "trigger");
        assert_eq!(end["event_action"], "resolve");
        assert_eq!(start["dedup_key"], end["dedup_key"]);
        // An event without an end has a key of its own.
        let (body, _) = shaped(
            Format::Pagerduty,
            &[item("account.created", "change", "t", 1)],
            "k",
            "",
        );
        let other: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(other["event_action"], "trigger");
        assert_eq!(other["dedup_key"], "e-1");
        assert_eq!(other["payload"]["severity"], "info");
        // Opsgenie names the same alias for both.
        let alias = |name: &str| {
            let (body, _) = shaped(Format::Opsgenie, &[item(name, "proxy", "edge", 1)], "", "");
            serde_json::from_str::<Value>(&body).unwrap()["alias"].clone()
        };
        assert_eq!(alias("proxy.unreachable"), alias("proxy.back"));
        assert!(
            alias("proxy.back")
                .as_str()
                .unwrap()
                .starts_with("arkgate-proxy-")
        );
    }

    #[test]
    fn a_format_belongs_to_its_kind_and_asks_for_what_its_service_needs() {
        let dir = tempfile::tempdir().unwrap();
        let dests = make(dir.path(), Vec::new());
        let url = || "https://hooks.example.com/in".to_string();
        let with = |mut change: Change, format: &str| {
            change.format = Some(format.into());
            change
        };
        // Each kind takes its own formats and no other.
        for format in CHAT_FORMATS {
            let mut change = with(chat(url()), format.word());
            if format == Format::Telegram {
                change.channel = Some("@synthetic_channel".into());
            }
            assert_eq!(dests.check(&change, None), Ok(()), "{format:?}");
            let wrong = dests.check(&with(collector(url()), format.word()), None);
            assert!(
                wrong.unwrap_err().contains("one of: json-lines"),
                "{format:?}"
            );
        }
        for format in COLLECTOR_FORMATS {
            let mut change = with(collector(url()), format.word());
            if format == Format::Pagerduty {
                change.header = None;
            }
            assert_eq!(dests.check(&change, None), Ok(()), "{format:?}");
            let wrong = dests.check(&with(chat(url()), format.word()), None);
            assert!(wrong.unwrap_err().contains("one of: slack"), "{format:?}");
        }
        assert!(dests.check(&with(chat(url()), "irc"), None).is_err());

        // Telegram needs its chat, and only Telegram has one.
        let telegram = with(chat(url()), "telegram");
        let needs = dests.check(&telegram, None).unwrap_err();
        assert!(needs.contains("needs the chat"), "{needs}");
        let chat_of = |name: &str| {
            let mut change = with(chat(url()), "telegram");
            change.channel = Some(name.into());
            dests.check(&change, None)
        };
        for good in ["-1001234567890", "123456", "@synthetic_channel", "@abcde"] {
            assert_eq!(chat_of(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            "@abc",
            "@with space",
            "@name\"}",
            "--5",
            "12a",
            "name",
            "-",
            &"1".repeat(21),
            &format!("@{}", "n".repeat(33)),
        ] {
            assert!(chat_of(bad).is_err(), "{bad:?}");
        }
        let mut slack = chat(url());
        slack.channel = Some("-1001234567890".into());
        let only = dests.check(&slack, None).unwrap_err();
        assert!(only.contains("Only a Telegram destination"), "{only}");

        // The routing key of PagerDuty is the value, and there is no header.
        let pagerduty = with(collector(url()), "pagerduty");
        let no_header = dests.check(&pagerduty, None).unwrap_err();
        assert!(no_header.contains("has no header"), "{no_header}");
    }

    #[test]
    fn a_change_of_format_asks_again_for_what_the_new_format_keeps_secret() {
        let dir = tempfile::tempdir().unwrap();
        let dests = make(dir.path(), Vec::new());
        let url = "https://events.example.com/v2/enqueue".to_string();
        dests
            .create_as("c1".into(), collector(url.clone()))
            .unwrap();
        let alone = |change: &Change| dests.check(change, Some("c1"));
        let format = |word: &str| Change {
            format: Some(word.into()),
            ..Change::default()
        };
        // Between two formats that use the header, nothing is asked again.
        assert_eq!(alone(&format("splunk-hec")), Ok(()));
        // To PagerDuty: the value was a header value, so it is no routing key.
        let again = alone(&format("pagerduty")).unwrap_err();
        assert!(again.contains("Enter the routing key"), "{again}");
        let to = Change {
            value: Some("SYNTHETIC_ROUTING_KEY".into()),
            ..format("pagerduty")
        };
        assert_eq!(alone(&to), Ok(()));
        dests.change("c1", to).unwrap();
        let shown = dests.list().unwrap();
        let one = &shown["destinations"][0];
        assert_eq!(one["format"], "pagerduty");
        assert!(!shown.to_string().contains("SYNTHETIC_ROUTING_KEY"));
        // The file holds no header for it, and the format by its word.
        let file = std::fs::read_to_string(dir.path().join("destinations.json")).unwrap();
        let file: Value = serde_json::from_str(&file).unwrap();
        let text = file.to_string();
        assert!(text.contains("\"format\":\"pagerduty\""), "{text}");
        assert!(!text.contains("Authorization"), "{text}");
        // Back to a format with a header: both are asked for.
        let back = alone(&format("json-lines")).unwrap_err();
        assert!(
            back.contains("Enter the header name and its value"),
            "{back}"
        );
        let both = Change {
            header: Some("Authorization".into()),
            value: Some("Bearer SYNTHETIC_VALUE".into()),
            ..format("json-lines")
        };
        assert_eq!(alone(&both), Ok(()));
        dests.change("c1", both).unwrap();
        // The first format of a kind is not written down, so a file from
        // before formats and one from now read the same.
        let file = std::fs::read_to_string(dir.path().join("destinations.json")).unwrap();
        assert!(!file.contains("\"format\""), "{file}");
        assert_eq!(
            dests.list().unwrap()["destinations"][0]["format"],
            "json-lines"
        );
    }

    #[test]
    fn pagerduty_gets_its_key_in_the_body_and_opsgenie_closes_at_its_own_address() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![202, 202, 202, 200, 200]);
        let dests = make(dir.path(), Vec::new());
        let mut pager = collector(format!("https://localhost:{port}/v2/enqueue"));
        pager.name = Some("pager".into());
        pager.format = Some("pagerduty".into());
        pager.header = None;
        pager.value = Some("SYNTHETIC_ROUTING_KEY".into());
        dests.create_as("p1".into(), pager).unwrap();
        let event = |name: &str| json!({"event": name, "kind": "alert", "target": "many-blocks", "detail": "3 requests"});
        dests.accept(vec![
            ("alert".into(), event("alert.fired"), now()),
            ("alert".into(), event("alert.ended"), now()),
        ]);
        // One request for each event, in their order, and no header with the key.
        let mut bodies = Vec::new();
        for _ in 0..2 {
            assert!(dests.step("p1"));
            let request = got.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(
                request.starts_with("POST /v2/enqueue HTTP/1.1\r\n"),
                "{request}"
            );
            let (head, body) = request.split_once("\r\n\r\n").unwrap();
            assert!(!head.contains("SYNTHETIC_ROUTING_KEY") && !head.contains("Authorization"));
            bodies.push(serde_json::from_str::<Value>(body).unwrap());
        }
        assert_eq!(bodies[0]["routing_key"], "SYNTHETIC_ROUTING_KEY");
        assert_eq!(bodies[0]["event_action"], "trigger");
        assert_eq!(bodies[1]["event_action"], "resolve");
        assert_eq!(bodies[0]["dedup_key"], bodies[1]["dedup_key"]);
        assert_eq!(stat(&dests, "p1")["sent"], 2);

        // Opsgenie: a new alert at the address, and its end under it.
        let mut ops = collector(format!("https://localhost:{port}/v2/alerts/"));
        ops.name = Some("ops".into());
        ops.format = Some("opsgenie".into());
        ops.header = Some("Authorization".into());
        ops.value = Some("GenieKey SYNTHETIC_VALUE".into());
        dests.create_as("o1".into(), ops).unwrap();
        // The destination starts at the end of the log, so these are new.
        dests.accept(vec![
            ("alert".into(), event("alert.fired"), now()),
            ("alert".into(), event("alert.ended"), now()),
        ]);
        assert!(dests.step("p1"));
        let _ = got.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(dests.step("o1"));
        let open = got.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(open.starts_with("POST /v2/alerts/ HTTP/1.1\r\n"), "{open}");
        assert!(open.contains("\r\nAuthorization: GenieKey SYNTHETIC_VALUE\r\n"));
        let alert: Value = serde_json::from_str(open.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let alias = alert["alias"].as_str().unwrap().to_owned();
        assert!(dests.step("o1"));
        let close = got.recv_timeout(Duration::from_secs(10)).unwrap();
        let line = format!("POST /v2/alerts/{alias}/close?identifierType=alias HTTP/1.1\r\n");
        assert!(close.starts_with(&line), "{close}");
        let note: Value = serde_json::from_str(close.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(note["source"], "arkgate");
        assert!(note.get("alias").is_none());
        // No answer of the list holds a key.
        let shown = dests.list().unwrap().to_string();
        for secret in ["SYNTHETIC_ROUTING_KEY", "SYNTHETIC_VALUE"] {
            assert!(!shown.contains(secret), "{secret}");
        }
    }

    #[test]
    fn the_address_of_a_chat_or_collector_follows_the_rules_of_a_webhook() {
        let dir = tempfile::tempdir().unwrap();
        let dests = make(dir.path(), Vec::new());
        let refused = |url: &str| {
            dests.check(&chat(url.to_string()), None).is_err()
                && dests.check(&collector(url.to_string()), None).is_err()
        };
        for bad in [
            "http://hooks.example.com/in",
            "ftp://hooks.example.com/in",
            "https://user:pass@hooks.example.com/in",
            "https://hooks.example.com:0443/in",
            "https://hooks.example.com:0/in",
            "https://hooks .example.com/",
            "https://hooks.example.com/\r\nX: y",
            "//hooks.example.com/in",
            "hooks.example.com",
            "",
        ] {
            assert!(refused(bad), "{bad:?}");
        }
        assert!(!refused("https://hooks.example.com/in/SYNTHETIC_KEY"));
        assert!(
            dests
                .check(&collector("https://h.example/".into()), None)
                .is_ok()
        );
        // A collector needs its header and its value, a chat service has none.
        let mut bare = collector("https://h.example/".into());
        bare.header = None;
        assert!(dests.check(&bare, None).is_err());
        let mut odd = chat("https://h.example/".into());
        odd.header = Some("Authorization".into());
        assert!(dests.check(&odd, None).is_err());
        let mut host = collector("https://h.example/".into());
        host.header = Some("Host".into());
        assert!(dests.check(&host, None).is_err());
        // A kind is chosen once.
        let mut other = chat("https://h.example/".into());
        dests
            .create_as("d1".into(), chat("https://h.example/in".into()))
            .unwrap();
        assert!(dests.check(&other, None).is_err(), "the name is taken");
        other.name = Some("other".into());
        assert!(dests.check(&other, None).is_ok());
        let kind = Change {
            kind: Some("collector".into()),
            ..Change::default()
        };
        assert!(dests.check(&kind, Some("d1")).is_err());
    }

    #[test]
    fn a_private_address_a_redirect_and_a_name_that_resolves_inside_get_no_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![302, 200]);
        // The process file allows nothing: a receiver on loopback is refused.
        let closed = {
            let hooks = Hooks::open(
                dir.path(),
                Receivers::default(),
                Some(&dir.path().join("ca.pem")),
            )
            .unwrap();
            Destinations::open(dir.path(), Vec::new(), Arc::new(hooks)).unwrap()
        };
        closed
            .create_as("d1".into(), chat(format!("https://localhost:{port}/in")))
            .unwrap();
        closed.accept(vec![(
            "alert".into(),
            json!({"event": "alert.fired", "kind": "alert"}),
            now(),
        )]);
        assert!(closed.step("d1"));
        assert!(got.try_recv().is_err(), "nothing connected");
        let failure = stat(&closed, "d1")["failure"].as_str().unwrap().to_string();
        assert_eq!(
            failure,
            "The address of the receiver was not found or is not allowed for webhooks."
        );
        // A name that resolves to an internal address reads the same.
        let mut hooks = Hooks::open(dir.path(), Receivers::default(), None).unwrap();
        hooks.resolve_with(|_, port| Ok(vec![SocketAddr::from(([169, 254, 169, 254], port))]));
        let named = Destinations::open(dir.path(), Vec::new(), Arc::new(hooks)).unwrap();
        let id = "d2";
        named
            .create_as(id.into(), chat("https://metadata.example/in".into()))
            .unwrap();
        named.accept(vec![(
            "alert".into(),
            json!({"event": "alert.fired", "kind": "alert"}),
            now(),
        )]);
        assert!(named.step(id));
        assert_eq!(stat(&named, id)["failure"], failure.as_str());
        // A redirect is an answer and nothing follows it.
        let open = make(dir.path(), Vec::new());
        open.create_as("d3".into(), chat(format!("https://localhost:{port}/in")))
            .unwrap();
        open.accept(vec![(
            "alert".into(),
            json!({"event": "alert.fired", "kind": "alert"}),
            now(),
        )]);
        assert!(open.step("d3"));
        let first = got.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(first.starts_with("POST /in HTTP/1.1\r\n"));
        assert_eq!(stat(&open, "d3")["failure"], NOT_OK);
        assert!(got.try_recv().is_err(), "the redirect was not followed");
        assert_eq!(stat(&open, "d3")["waiting"], 1, "it is sent again");
        // The next try is after a pause, not at once.
        assert!(open.step("d3"));
        assert!(got.try_recv().is_err());
        undelay(&open, "d3");
        assert!(open.step("d3"));
        assert!(got.recv_timeout(Duration::from_secs(10)).is_ok());
        assert_eq!(stat(&open, "d3")["waiting"], 0);
    }

    #[test]
    fn a_collector_gets_json_lines_with_its_header_and_a_chat_gets_text() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200, 200]);
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "c1".into(),
                collector(format!("https://localhost:{port}/services/collector")),
            )
            .unwrap();
        dests
            .create_as(
                "s1".into(),
                chat(format!("https://localhost:{port}/T000/B000/SECRETPATH")),
            )
            .unwrap();
        let fired = json!({"event": "alert.fired", "kind": "alert", "target": "<admin>", "detail": "3 requests"});
        dests.accept(vec![
            ("alert".into(), fired.clone(), now()),
            ("alert".into(), fired, now()),
        ]);
        assert!(dests.step("c1"));
        let one = got.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(one.starts_with("POST /services/collector HTTP/1.1\r\n"));
        assert!(one.contains("\r\nAuthorization: Splunk SYNTHETIC_VALUE\r\n"));
        assert!(one.contains("\r\nContent-Type: application/json\r\n"));
        let parsed = lines(&one);
        assert_eq!(parsed.len(), 2, "two events wait, one request");
        assert_eq!(parsed[0]["event"], "alert.fired");
        assert_eq!(parsed[0]["destination"], "siem");
        assert!(dests.step("s1"));
        let two = got.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(two.starts_with("POST /T000/B000/SECRETPATH HTTP/1.1"));
        assert!(!two.contains("Authorization"));
        let message: Value = serde_json::from_str(two.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let text = message["text"].as_str().unwrap();
        assert!(text.contains("&lt;admin&gt;") && !text.contains('<'));
        assert_eq!(stat(&dests, "c1")["sent"], 2);
        assert!(stat(&dests, "c1")["ok"].as_u64().unwrap() > 0);
        // No answer of the list holds an address, a header value or a path.
        let shown = dests.list().unwrap().to_string();
        for secret in [
            "SYNTHETIC_VALUE",
            "SECRETPATH",
            "T000",
            "services/collector",
        ] {
            assert!(!shown.contains(secret), "{secret}");
        }
        assert!(shown.contains("localhost:"));
        // The file is the one place that holds them, and only the owner reads it.
        let mode = std::fs::metadata(dir.path().join("destinations.json")).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
            0o600
        );
        let state = std::fs::read_to_string(dir.path().join("destination-state.json")).unwrap();
        for secret in ["SYNTHETIC_VALUE", "SECRETPATH"] {
            assert!(!state.contains(secret), "{secret}");
        }
    }

    #[test]
    fn a_destination_that_is_down_keeps_its_place_in_the_log_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing listens at this port.
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "c1".into(),
                collector(format!("https://localhost:{dead}/in")),
            )
            .unwrap();
        write(dir.path(), "old", "propose", "0");
        dests.set_stream(vec!["c1".into()]).unwrap();
        // The first round sets the cursor at the end: before it is no news.
        assert!(dests.step("c1"));
        write(dir.path(), "ada", "propose", "1");
        write(dir.path(), "ada", "approve", "2");
        assert!(dests.step("c1"));
        let down = stat(&dests, "c1");
        assert_eq!(down["failure"], "The receiver did not accept a connection.");
        assert!(
            down["behind"].as_u64().unwrap() > 0,
            "the entries wait in the log"
        );
        // An entry that is written while it is down waits too.
        write(dir.path(), "ada", "withdraw", "3");
        // It comes back, at another place, and gets all three in order.
        let (port, got) = receiver(dir.path(), vec![200, 200]);
        dests
            .change(
                "c1",
                Change {
                    url: Some(format!("https://localhost:{port}/in")),
                    value: Some("Splunk SYNTHETIC_VALUE".into()),
                    ..Change::default()
                },
            )
            .unwrap();
        undelay(&dests, "c1");
        assert!(dests.step("c1"));
        let sent = lines(&got.recv_timeout(Duration::from_secs(10)).unwrap());
        let actions: Vec<_> = sent.iter().map(|e| e["event"].as_str().unwrap()).collect();
        assert_eq!(actions, ["propose", "approve", "withdraw"]);
        let ids: Vec<_> = sent
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_string())
            .collect();
        assert!(ids.windows(2).all(|w| w[0] != w[1]));
        assert_eq!(stat(&dests, "c1")["behind"], 0);
        // A restart continues where the cursor is: nothing is sent again.
        drop(dests);
        write(dir.path(), "ben", "reject", "4");
        let again = make(dir.path(), Vec::new());
        assert!(again.step("c1"));
        let next = lines(&got.recv_timeout(Duration::from_secs(10)).unwrap());
        assert_eq!(next.len(), 1);
        assert_eq!(next[0]["event"], "reject");
        // What a destination gets of an entry: no address, no contact, no subject.
        let text = serde_json::to_string(&next[0]).unwrap();
        for hidden in ["203.0.113.9", "ada@example.org", "SUBJECT-123"] {
            assert!(!text.contains(hidden), "{hidden}");
        }
    }

    #[test]
    fn a_destination_far_behind_gets_a_counted_gap_and_an_event_about_it() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200; 6]);
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "c1".into(),
                collector(format!("https://localhost:{port}/in")),
            )
            .unwrap();
        write(dir.path(), "old", "propose", "0");
        dests.set_stream(vec!["c1".into()]).unwrap();
        assert!(dests.step("c1"));
        // More than the lag that a cursor may have, in lines that are entries.
        let line = b"{\"time\":1,\"who\":\"a\",\"action\":\"x\"}\n";
        let count = (MAX_LAG as usize + (1 << 20)) / line.len();
        {
            let mut file = std::io::BufWriter::new(
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(dir.path().join("audit.jsonl"))
                    .unwrap(),
            );
            for _ in 0..count {
                file.write_all(line).unwrap();
            }
        }
        assert!(dests.step("c1"));
        let state = stat(&dests, "c1");
        assert_eq!(state["gaps"], 1);
        let skipped = state["skipped"].as_u64().unwrap();
        let kept = KEEP_LAG / line.len() as u64;
        let expected = count as u64 - kept;
        assert!(
            skipped.abs_diff(expected) < 4,
            "skipped {skipped}, about {expected}"
        );
        // The next entries came, and the gap is an event for this destination.
        let batch = lines(&got.recv_timeout(Duration::from_secs(10)).unwrap());
        assert_eq!(batch.len(), BATCH);
        assert!(dests.step("c1"));
        let gap = lines(&got.recv_timeout(Duration::from_secs(10)).unwrap());
        assert_eq!(gap[0]["event"], "stream.gap");
        assert_eq!(gap[0]["skipped"], skipped);
        // And it is an entry of the audit log.
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.lines().last().unwrap().contains("stream-gap"));
        // The lag is bounded: the cursor is within `KEEP_LAG` of the end.
        let behind = dests
            .behind(dests.lock().unwrap().runtime.stats["c1"].cursor)
            .unwrap();
        assert!(behind <= KEEP_LAG + 4096, "{behind}");
        // A log that was replaced by a shorter one starts again, with a gap.
        std::fs::write(dir.path().join("audit.jsonl"), b"").unwrap();
        write(dir.path(), "ada", "propose", "9");
        assert!(dests.step("c1"));
        assert_eq!(stat(&dests, "c1")["gaps"], 2);
        let mut found = false;
        while let Ok(request) = got.recv_timeout(Duration::from_secs(2)) {
            found |= lines(&request)
                .iter()
                .any(|e| e["event"] == "propose" && e["target"] == "9");
        }
        assert!(found, "the entry after the replaced log came");
    }

    #[test]
    fn the_queue_is_bounded_and_counts_what_it_drops() {
        let dir = tempfile::tempdir().unwrap();
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as("c1".into(), collector("https://h.example/in".into()))
            .unwrap();
        let event = json!({"event": "alert.fired", "kind": "alert"});
        let many: Vec<_> = (0..MAX_QUEUE + 30)
            .map(|_| ("alert".to_string(), event.clone(), now()))
            .collect();
        dests.accept(many);
        let state = stat(&dests, "c1");
        assert_eq!(state["waiting"], MAX_QUEUE);
        assert_eq!(state["dropped"], 30);
        // A kind that the destination did not ask for does not arrive.
        dests.accept(vec![("proxy".into(), event, now())]);
        assert_eq!(stat(&dests, "c1")["waiting"], MAX_QUEUE);
        // An event that waited for a day is given up and counted.
        dests.accept(vec![(
            "alert".into(),
            json!({"event": "e"}),
            now() - 2 * GIVE_UP,
        )]);
        let _ = dests.plan("c1", now());
        assert!(stat(&dests, "c1")["dropped"].as_u64().unwrap() >= 31);
    }

    #[test]
    fn a_test_is_sent_once_and_a_dead_destination_never_delays_another() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200]);
        // A receiver that accepts the connection and never answers.
        let quiet = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = quiet.local_addr().unwrap().port();
        let hold = std::thread::spawn(move || {
            let (socket, _) = quiet.accept().unwrap();
            std::thread::sleep(Duration::from_secs(7));
            drop(socket);
        });
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "slow".into(),
                Change {
                    name: Some("slow".into()),
                    ..collector(format!("https://localhost:{slow_port}/in"))
                },
            )
            .unwrap();
        dests
            .create_as("fast".into(), chat(format!("https://localhost:{port}/in")))
            .unwrap();
        dests.test("slow").unwrap();
        dests.test("fast").unwrap();
        let started = std::time::Instant::now();
        let slow_one = {
            let dests = dests.clone();
            std::thread::spawn(move || dests.step("slow"))
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(dests.step("fast"));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the fast one waited for the slow one"
        );
        let sent = got.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(sent.contains("A test message"));
        assert!(slow_one.join().unwrap());
        assert!(
            started.elapsed() >= Duration::from_secs(4),
            "the slow one ran to its deadline"
        );
        // A test is sent once: the failure is shown and nothing waits.
        let state = stat(&dests, "slow");
        assert_eq!(state["waiting"], 0);
        assert!(!state["failure"].as_str().unwrap().is_empty());
        assert!(state["next"].as_u64().unwrap() > now());
        assert_eq!(stat(&dests, "fast")["waiting"], 0);
        hold.join().unwrap();
    }

    #[test]
    fn the_events_of_the_webhooks_reach_a_destination_that_asked_for_the_kind() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = Arc::new(Hooks::open(dir.path(), local(), None).unwrap());
        let dests = Destinations::open(dir.path(), Vec::new(), hooks.clone()).unwrap();
        hooks.forward_to(&dests);
        dests
            .create_as("c1".into(), collector("https://h.example/in".into()))
            .unwrap();
        dests
            .create_as(
                "s1".into(),
                Change {
                    events: Some(vec!["proxy".into()]),
                    ..chat("https://h.example/in".into())
                },
            )
            .unwrap();
        hooks.tick(&[], now()).unwrap();
        write(dir.path(), "ada", "alert-create", "x");
        write(dir.path(), "ada", "propose", "2");
        hooks.tick(&[], now()).unwrap();
        hooks.forward();
        // `c1` asked for alerts only, `s1` for proxies only: the change was
        // for neither, and `alert-create` is an event of the account kind.
        assert_eq!(stat(&dests, "c1")["waiting"], 0);
        assert_eq!(stat(&dests, "s1")["waiting"], 0);
        dests
            .change(
                "c1",
                Change {
                    events: Some(vec!["change".into(), "account".into()]),
                    ..Change::default()
                },
            )
            .unwrap();
        write(dir.path(), "ada", "propose", "3");
        write(dir.path(), "ada", "destination-create", "d");
        hooks.tick(&[], now()).unwrap();
        hooks.forward();
        assert_eq!(stat(&dests, "c1")["waiting"], 2);
        assert_eq!(stat(&dests, "s1")["waiting"], 0);
    }

    fn syslog_settings(transport: Transport, address: &str) -> SyslogSettings {
        SyslogSettings {
            name: "siem".into(),
            address: address.into(),
            transport,
            ca: None,
            facility: "local0".into(),
            app: "arkgate".into(),
            form: Form::Json,
            events: "change,alert".into(),
        }
    }

    #[test]
    fn a_declared_syslog_destination_gets_events_and_the_stream_with_the_address_of_the_peer() {
        let dir = tempfile::tempdir().unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let address = receiver.local_addr().unwrap().to_string();
        let dests = make(dir.path(), vec![syslog_settings(Transport::Udp, &address)]);
        let id = Destinations::declared_id("siem");
        assert!(dests.has(&id) && !dests.is_own(&id));
        // It is read only: the list says so.
        let list = dests.list().unwrap();
        assert_eq!(list["destinations"][0]["declared"], true);
        assert_eq!(list["destinations"][0]["kind"], "syslog");
        write(dir.path(), "old", "propose", "0");
        dests.set_stream(vec![id.clone()]).unwrap();
        assert!(dests.step(&id));
        dests.accept(vec![(
            "alert".into(),
            json!({"event": "alert.fired", "kind": "alert", "target": "n", "detail": "d"}),
            now(),
        )]);
        dests.accept(vec![(
            "proxy".into(),
            json!({"event": "proxy.back", "kind": "proxy"}),
            now(),
        )]);
        write(dir.path(), "ada", "propose", "7");
        assert!(dests.step(&id));
        let mut got = Vec::new();
        for _ in 0..2 {
            let mut buffer = [0; 4096];
            let size = receiver.recv(&mut buffer).unwrap();
            got.push(String::from_utf8(buffer[..size].to_vec()).unwrap());
        }
        // The event, with severity warning, then the entry with the peer.
        assert!(got[0].starts_with("<132>1 "), "{}", got[0]);
        assert!(got[0].contains("alert.fired"));
        assert!(
            got[1].starts_with("<134>1 ") && got[1].contains("peer=\"203.0.113.9\""),
            "{}",
            got[1]
        );
        assert!(!got[1].contains("ada@example.org") && !got[1].contains("SUBJECT-123"));
        assert_eq!(stat(&dests, &id)["waiting"], 0);
        // A test goes to a declared destination too.
        dests.test(&id).unwrap();
        assert!(dests.step(&id));
        let mut buffer = [0; 4096];
        let size = receiver.recv(&mut buffer).unwrap();
        assert!(
            std::str::from_utf8(&buffer[..size])
                .unwrap()
                .contains("destination.test")
        );
    }

    #[test]
    fn an_entry_between_the_choice_and_the_first_round_is_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200]);
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "c1".into(),
                collector(format!("https://localhost:{port}/in")),
            )
            .unwrap();
        write(dir.path(), "before", "propose", "0");
        dests.set_stream(vec!["c1".into()]).unwrap();
        write(dir.path(), "after", "propose", "1");
        assert!(dests.step("c1"));
        let sent = lines(&got.recv_timeout(Duration::from_secs(10)).unwrap());
        assert_eq!(sent.len(), 1, "only what came after the choice");
        assert_eq!(sent[0]["who"], "after");
    }

    #[test]
    fn a_new_address_or_header_of_a_collector_asks_for_the_value_again() {
        let dir = tempfile::tempdir().unwrap();
        let (port_a, got_a) = receiver(dir.path(), vec![200]);
        let (port_b, got_b) = receiver(dir.path(), vec![200]);
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "c1".into(),
                collector(format!("https://localhost:{port_a}/in")),
            )
            .unwrap();
        let alone = |change: Change| dests.check(&change, Some("c1"));
        let url = format!("https://localhost:{port_b}/in");
        let refused = alone(Change {
            url: Some(url.clone()),
            ..Change::default()
        })
        .unwrap_err();
        assert!(refused.contains("entered again"), "{refused}");
        assert!(
            alone(Change {
                header: Some("X-Api-Key".into()),
                ..Change::default()
            })
            .is_err()
        );
        // The same address and header, or other fields, need no value.
        assert!(
            alone(Change {
                url: Some(format!("https://localhost:{port_a}/in")),
                header: Some("Authorization".into()),
                events: Some(vec!["alert".into()]),
                ..Change::default()
            })
            .is_ok()
        );
        assert!(
            alone(Change {
                name: Some("renamed".into()),
                ..Change::default()
            })
            .is_ok()
        );
        let both = Change {
            url: Some(url),
            value: Some("Splunk NEW_VALUE".into()),
            ..Change::default()
        };
        assert!(dests.check(&both, Some("c1")).is_ok());
        dests.change("c1", both).unwrap();
        dests.test("c1").unwrap();
        assert!(dests.step("c1"));
        let sent = got_b.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(sent.contains("Authorization: Splunk NEW_VALUE"), "{sent}");
        assert!(!sent.contains("SYNTHETIC_VALUE"));
        assert!(got_a.try_recv().is_err(), "the old host got nothing");
    }

    #[test]
    fn a_chat_that_cuts_a_message_gets_the_rest_in_the_next_one_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200; 20]);
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as("s1".into(), chat(format!("https://localhost:{port}/in")))
            .unwrap();
        write(dir.path(), "before", "propose", "0");
        dests.set_stream(vec!["s1".into()]).unwrap();
        for n in 0..50 {
            let target = format!("T{n:02}{}", "t".repeat(190));
            write(dir.path(), &"w".repeat(60), "propose", &target);
        }
        let mut seen = Vec::new();
        let mut messages = 0;
        for _ in 0..20 {
            assert!(dests.step("s1"));
            while let Ok(request) = got.try_recv() {
                messages += 1;
                let body = request.split("\r\n\r\n").nth(1).unwrap();
                let value: Value = serde_json::from_str(body).unwrap();
                let text = value["text"].as_str().unwrap();
                assert!(text.len() <= CHAT);
                seen.extend(
                    text.lines()
                        .map(|line| line[line.find('T').unwrap()..][..3].to_string()),
                );
            }
            if seen.len() >= 50 {
                break;
            }
        }
        let want: Vec<String> = (0..50).map(|n| format!("T{n:02}")).collect();
        assert_eq!(seen, want, "all of them, in order");
        assert!(messages > 1, "over several messages");
        assert_eq!(stat(&dests, "s1")["behind"], 0);
    }

    #[test]
    fn a_collector_batch_cut_by_size_leaves_the_rest_for_the_next_round() {
        let big = |n: usize, size: usize| Item {
            id: n.to_string(),
            time: 1,
            kind: "audit".into(),
            name: "x".into(),
            who: "w".into(),
            target: String::new(),
            detail: String::new(),
            peer: None,
            end: n as u64 + 1,
            json: json!({"n": n, "pad": "p".repeat(size)}),
        };
        let mut items: Vec<Item> = (0..49).map(|n| big(n, 6000)).collect();
        items.push(big(49, 1));
        let (body, count) = collector_body(&items);
        assert!(count < 50 && count > 1 && body.len() <= BATCH_BYTES);
        assert_eq!(body.lines().count(), count);
        let (rest, more) = collector_body(&items[count..]);
        assert_eq!(more, 50 - count);
        assert!(rest.lines().last().unwrap().contains("\"n\":49"));
        // An item that alone is too big is sent cut and marked, not kept back.
        let (one, held) = collector_body(&[big(0, 2 * BATCH_BYTES)]);
        assert_eq!(held, 1);
        assert!(one.len() < BATCH_BYTES && one.contains("\"cut\":true"));
    }

    #[test]
    fn events_cut_by_size_arrive_in_later_requests_and_none_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200; 6]);
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "c1".into(),
                collector(format!("https://localhost:{port}/in")),
            )
            .unwrap();
        let big = "d".repeat(100_000);
        let mut events = Vec::new();
        for n in 0..4 {
            events.push((
                "alert".to_string(),
                json!({"event": "alert.fired", "kind": "alert", "target": format!("n{n}"), "detail": big}),
                now(),
            ));
        }
        events.push((
            "alert".to_string(),
            json!({"event": "alert.fired", "kind": "alert", "target": "small"}),
            now(),
        ));
        dests.accept(events);
        let mut targets = Vec::new();
        for _ in 0..6 {
            assert!(dests.step("c1"));
            while let Ok(request) = got.try_recv() {
                targets.extend(
                    lines(&request)
                        .iter()
                        .map(|e| e["target"].as_str().unwrap().to_string()),
                );
            }
        }
        assert_eq!(targets.len(), 5, "{targets:?}");
        assert_eq!(
            targets.last().unwrap(),
            "small",
            "the small one arrives, after the big ones"
        );
        assert_eq!(stat(&dests, "c1")["waiting"], 0);
    }

    #[test]
    fn an_idle_stream_does_not_write_the_state_file() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as("c1".into(), collector("https://localhost:9/in".into()))
            .unwrap();
        write(dir.path(), "before", "propose", "0");
        dests.set_stream(vec!["c1".into()]).unwrap();
        assert!(dests.step("c1"));
        let file = dir.path().join("destination-state.json");
        let before = std::fs::metadata(&file).unwrap().ino();
        for _ in 0..4 {
            assert!(dests.step("c1"));
        }
        assert_eq!(
            std::fs::metadata(&file).unwrap().ino(),
            before,
            "an idle round replaced the file"
        );
    }

    #[test]
    fn a_destination_switched_off_starts_at_the_end_of_the_log_when_it_is_back() {
        let dir = tempfile::tempdir().unwrap();
        let (port, got) = receiver(dir.path(), vec![200; 3]);
        let dests = make(dir.path(), Vec::new());
        dests
            .create_as(
                "c1".into(),
                collector(format!("https://localhost:{port}/in")),
            )
            .unwrap();
        dests.set_stream(vec!["c1".into()]).unwrap();
        write(dir.path(), "a", "propose", "1");
        assert!(dests.step("c1"));
        assert_eq!(
            lines(&got.recv_timeout(Duration::from_secs(10)).unwrap())[0]["who"],
            "a"
        );
        dests
            .change(
                "c1",
                Change {
                    enabled: Some(false),
                    ..Change::default()
                },
            )
            .unwrap();
        assert!(dests.step("c1"));
        write(dir.path(), "b", "propose", "2");
        dests
            .change(
                "c1",
                Change {
                    enabled: Some(true),
                    ..Change::default()
                },
            )
            .unwrap();
        assert!(dests.step("c1"));
        write(dir.path(), "c", "propose", "3");
        assert!(dests.step("c1"));
        let sent = lines(&got.recv_timeout(Duration::from_secs(10)).unwrap());
        assert_eq!(sent.len(), 1, "what came while it was off is not replayed");
        assert_eq!(sent[0]["who"], "c");
    }

    #[test]
    fn a_line_separator_and_a_mention_are_made_harmless() {
        let line = json_line(&json!({"a": "x\u{2028}y\u{2029}z\u{85}w"}));
        assert!(!line.contains(['\u{2028}', '\u{2029}', '\u{85}']), "{line}");
        assert_eq!(line.lines().count(), 1);
        let back: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(back["a"], "x\u{2028}y\u{2029}z\u{85}w");
        let item = Item {
            id: "1".into(),
            time: 1,
            kind: "audit".into(),
            name: "@here".into(),
            who: "@channel and @ada".into(),
            target: "@all".into(),
            detail: String::new(),
            peer: None,
            end: 0,
            json: json!({}),
        };
        let (text, _) = chat_text(&[item], Format::Slack, CHAT);
        for word in ["@channel", "@here", "@all", "@ada"] {
            assert!(!text.contains(word), "{word} in {text}");
        }
        assert!(text.contains("@\u{200b}channel"));
    }

    #[test]
    fn the_stream_names_destinations_that_exist_each_once() {
        let dir = tempfile::tempdir().unwrap();
        let dests = make(
            dir.path(),
            vec![syslog_settings(Transport::Tcp, "127.0.0.1:9")],
        );
        dests
            .create_as("c1".into(), collector("https://h.example/in".into()))
            .unwrap();
        assert!(dests.set_stream(vec!["c1".into(), "c1".into()]).is_err());
        assert!(dests.set_stream(vec!["nothing".into()]).is_err());
        assert!(
            dests
                .set_stream(vec!["c1".into(), "syslog:siem".into()])
                .is_ok()
        );
        assert_eq!(
            dests.list().unwrap()["stream"],
            json!(["c1", "syslog:siem"])
        );
        // Removing a destination takes it off the stream.
        dests.remove("c1").unwrap();
        assert_eq!(dests.list().unwrap()["stream"], json!(["syslog:siem"]));
        assert!(!dests.step("c1"), "its worker ends");
    }

    #[test]
    fn what_a_destination_gets_of_an_entry_is_decided_in_one_place() {
        let entry = Entry {
            time: 5,
            who: "oidc:a".into(),
            peer: Some("203.0.113.9".parse().unwrap()),
            action: "sign-in".into(),
            target: String::new(),
            detail: "claimed subject \"s\\\"x\", groups ops".into(),
            contact: Some("a@b.example".into()),
            subject: Some("SUBJ-9".into()),
        };
        let web = item_of_entry(&entry, 10, 11, false);
        let declared = item_of_entry(&entry, 10, 11, true);
        assert_eq!(web.peer, None);
        assert_eq!(declared.peer.as_deref(), Some("203.0.113.9"));
        for item in [&web, &declared] {
            let all = format!("{} {} {}", item.detail, item.json, item.who);
            assert!(
                !all.contains("a@b.example") && !all.contains("s\\\\\\\"x"),
                "{all}"
            );
            assert!(item.detail.ends_with(", groups ops"), "{}", item.detail);
        }
        assert_eq!(web.id, "audit-10");
        assert_eq!(without_subject("plain"), "plain");
        assert_eq!(
            without_subject("claimed subject \"open"),
            "claimed subject \"hidden\""
        );
    }
}
