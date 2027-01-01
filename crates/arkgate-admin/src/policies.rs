//! Proposals, published versions and the step from one to the other.

use crate::{Result, config::Config, journal::Journal, now};
use arkgate_config::{ConfigError, Format, Policy, formats};
use arkgate_engine::CompiledPolicy;
use arkgate_policy::{PolicyError, compile, hash::policy_hash, selftest};
use arkgate_state::{Publisher, Settings, content_hash, file};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Largest policy text that is accepted.
pub const MAX_TEXT: usize = 512 * 1024;
const MAX_SUMMARY: usize = 200;
const MAX_NOTE: usize = 1000;
const MAX_PENDING: usize = 50;
/// Withdrawn proposals of one author that are kept. Each holds a whole
/// policy text on disk, and whoever may propose could fill the disk by
/// proposing and withdrawing. Only the author's own go, so nobody can push
/// out what another person proposed or what an approver rejected. The audit
/// log keeps the record of every one.
const MAX_WITHDRAWN: usize = if cfg!(test) { 4 } else { 50 };

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Pending,
    Approved,
    Rejected,
    Withdrawn,
}

/// A change that somebody wants to make. The text is always KDL.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proposal {
    pub id: u64,
    pub author: String,
    pub created: u64,
    pub summary: String,
    /// The version that was active when the change was written.
    pub base: u64,
    pub hash: String,
    pub state: State,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decided: Option<u64>,
    #[serde(default)]
    pub note: String,
    /// The upstreams of the proxies that become active with the policy.
    /// Missing when there are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

/// A policy that was published.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Version {
    pub sequence: u64,
    pub hash: String,
    pub summary: String,
    pub author: String,
    /// Missing for the first version, which comes from a file on the host.
    #[serde(default)]
    pub approver: Option<String>,
    pub published: u64,
    #[serde(default)]
    pub proposal: Option<u64>,
    /// The upstreams of the proxies that were published with the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Problem {
    pub location: String,
    pub message: String,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

#[derive(Debug)]
pub enum Refusal {
    /// The policy does not parse, compile or pass its own tests.
    Invalid(Vec<Problem>),
    /// The action does not fit the current state.
    Conflict(&'static str),
    /// The person may not do this.
    Forbidden(&'static str),
    Missing,
    Failed(Box<dyn std::error::Error + Send + Sync>),
}

impl<E: Into<Box<dyn std::error::Error + Send + Sync>>> From<E> for Refusal {
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
}

type Outcome<T> = std::result::Result<T, Refusal>;

pub struct Checked {
    pub hash: String,
    pub policy: Policy,
    compiled: CompiledPolicy,
}

impl Checked {
    /// The sequence flows of the policy as a proxy runs them.
    pub fn flows(&self) -> &[arkgate_engine::ir::Flow] {
        &self.compiled.flows
    }

    pub(crate) fn compiled(&self) -> &CompiledPolicy {
        &self.compiled
    }
}

/// Who asks for a change, for the audit log.
#[derive(Clone, Copy)]
pub struct Actor<'a> {
    pub name: &'a str,
    pub peer: IpAddr,
}

struct Inner {
    publisher: Publisher,
    /// Both lists are sorted by number and leave out the policy text.
    proposals: Vec<Proposal>,
    versions: Vec<Version>,
    /// Of each proposal file that was read, to read only those that another
    /// admin process changed.
    stamps: std::collections::HashMap<u64, (u64, i64, i64, u64)>,
}

pub struct Policies {
    files: PathBuf,
    /// Where an upstream in a proposal may point.
    networks: Vec<ipnet::IpNet>,
    /// The sockets of this admin server and of the proxies it watches.
    used: Vec<SocketAddr>,
    proposals: PathBuf,
    versions: PathBuf,
    /// Number of the last version that reached the store.
    published: PathBuf,
    inner: Mutex<Inner>,
}

fn numbered(dir: &Path, number: u64) -> PathBuf {
    dir.join(format!("{number:08}.json"))
}

fn read_all<T: DeserializeOwned>(dir: &Path) -> Result<Vec<T>> {
    fs::create_dir_all(dir)?;
    let mut paths: Vec<_> = fs::read_dir(dir)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<_>>()?;
    // A name with a leading dot is a write that did not finish.
    paths.retain(|p| p.extension().is_some_and(|e| e == "json"));
    paths.sort();
    paths
        .iter()
        .map(|path| Ok(serde_json::from_slice(&fs::read(path)?)?))
        .collect()
}

fn last_published(path: &Path) -> Result<Option<u64>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text.trim().parse()?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write<T: Serialize>(dir: &Path, number: u64, value: &T) -> Result<()> {
    let path = numbered(dir, number);
    Ok(file::replace(&path, &serde_json::to_vec(value)?, 0o600)?)
}

/// Control characters, and those that change the direction of the text around
/// them. With these a summary could read differently from what it says.
fn hidden(c: char) -> bool {
    c.is_control() || arkgate_config::kdl::misleading(c)
}

fn one_line(text: &str, limit: usize) -> bool {
    !text.trim().is_empty() && text.chars().count() <= limit && !text.contains(hidden)
}

/// The sockets that are never an upstream for this admin server: where it listens,
/// and the metrics of the proxies that its file names by address. A
/// loopback address is another place on each host, so a proxy decides about
/// its own.
pub fn used(config: &Config) -> Vec<SocketAddr> {
    let metrics = config.proxies.iter().filter_map(|proxy| proxy.metrics);
    let far = |socket: &SocketAddr| {
        let ip = socket.ip().to_canonical();
        !ip.is_loopback() && !ip.is_unspecified()
    };
    metrics.chain([config.bind]).filter(far).collect()
}

/// Why an upstream of a proposal is refused, if it is. The rule for the
/// address is the one that every proxy applies with its own networks.
pub fn refused(
    networks: &[ipnet::IpNet],
    used: &[SocketAddr],
    upstream: &arkgate_state::Upstream,
) -> Option<String> {
    let verdict = arkgate_state::address::upstream(upstream.address, networks, used);
    verdict.err().map(|refusal| refusal.explain(&upstream.name))
}

impl Policies {
    pub fn open(config: &Config, journal: &Journal) -> Result<Self> {
        let publisher = Publisher::open(
            &config.store,
            &config.state.join("signing.pem"),
            &config.state.join("signing.pub"),
        )?;
        if let Some(copy) = &config.public_key {
            if copy.starts_with(&config.store) {
                return Err("a key in the store would vouch for itself, use another place".into());
            }
            if let Some(parent) = copy.parent() {
                fs::create_dir_all(parent)?;
            }
            let key = fs::read(config.state.join("signing.pub"))?;
            file::replace(copy, &key, 0o644)?;
        }
        let dir = |name: &str| config.state.join(name);
        let mut proposals: Vec<Proposal> = read_all(&dir("proposals"))?;
        let mut versions: Vec<Version> = read_all(&dir("versions"))?;
        let active = publisher.active()?.map(|release| release.sequence);
        // The store is not trusted to say what was published. With an older
        // snapshot back in it, a version would disappear and its number would
        // be given to another policy.
        let published = last_published(&dir("published"))?;
        if let (Some(active), Some(published)) = (active, published)
            && active < published
        {
            return Err(format!(
                "the store holds version {active}, but version {published} was published, restore the store"
            )
            .into());
        }
        // A version is written before it is published. One that is newer
        // than the active snapshot never got that far.
        for lost in versions.extract_if(.., |v| active.is_none_or(|a| v.sequence > a)) {
            if active.is_none() {
                return Err("versions exist but the store is empty, restore the store".into());
            }
            fs::remove_file(numbered(&dir("versions"), lost.sequence))?;
        }
        if active.is_some() && versions.last().map(|v| v.sequence) != active {
            return Err("the active snapshot has no version record".into());
        }
        for proposal in &mut proposals {
            let version = versions.iter().find(|v| v.proposal == Some(proposal.id));
            if let Some(version) = version
                && proposal.state == State::Pending
            {
                proposal.state = State::Approved;
                proposal.decided_by = version.approver.clone();
                proposal.decided = Some(version.published);
                write(&dir("proposals"), proposal.id, proposal)?;
            }
        }
        proposals.iter_mut().for_each(|p| p.text.clear());
        versions.iter_mut().for_each(|v| v.text.clear());
        let policies = Self {
            files: config.files.clone(),
            networks: config.upstream_networks.clone(),
            used: used(config),
            proposals: dir("proposals"),
            versions: dir("versions"),
            published: dir("published"),
            inner: Mutex::new(Inner {
                publisher,
                proposals,
                versions,
                stamps: Default::default(),
            }),
        };
        // A stop between the two steps of a publication leaves the number behind.
        if let Some(active) = active
            && published != Some(active)
        {
            policies.mark(active)?;
        }
        if active.is_none() {
            let initial = config.initial.as_ref();
            policies.first(initial.ok_or("the store is empty, set `initial`")?, journal)?;
        }
        Ok(policies)
    }

    /// Reads the versions and the proposals again, after another admin
    /// process changed them. A version never changes once it is written, so
    /// only the new ones are read, and a proposal is read when its file is
    /// not the one that was read before.
    pub(crate) fn reload(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let mut inner = self.inner.lock().map_err(|_| "policy state failed")?;
        let numbers = |dir: &Path| -> Result<Vec<u64>> {
            let mut all = Vec::new();
            for entry in fs::read_dir(dir)? {
                let name = entry?.file_name();
                let number = name.to_str().and_then(|n| n.strip_suffix(".json"));
                all.extend(number.and_then(|n| n.parse::<u64>().ok()));
            }
            all.sort_unstable();
            Ok(all)
        };
        let mut versions = Vec::new();
        for number in numbers(&self.versions)? {
            match inner.versions.iter().find(|v| v.sequence == number) {
                Some(old) => versions.push(old.clone()),
                None => {
                    let mut one: Version =
                        serde_json::from_slice(&fs::read(numbered(&self.versions, number))?)?;
                    one.text.clear();
                    versions.push(one);
                }
            }
        }
        let mut proposals = Vec::new();
        let mut stamps = std::collections::HashMap::new();
        for number in numbers(&self.proposals)? {
            let path = numbered(&self.proposals, number);
            let meta = fs::metadata(&path)?;
            let stamp = (meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.len());
            let old = inner.proposals.iter().find(|p| p.id == number);
            match old {
                Some(old) if inner.stamps.get(&number) == Some(&stamp) => {
                    proposals.push(old.clone())
                }
                _ => {
                    let mut one: Proposal = serde_json::from_slice(&fs::read(&path)?)?;
                    one.text.clear();
                    proposals.push(one);
                }
            }
            stamps.insert(number, stamp);
        }
        inner.versions = versions;
        inner.proposals = proposals;
        inner.stamps = stamps;
        Ok(())
    }

    /// Publishes the initial file as version 1.
    fn first(&self, path: &Path, journal: &Journal) -> Result<()> {
        let extension = path.extension().and_then(|e| e.to_str());
        let format = Format::from_extension(extension.ok_or("missing extension")?)?;
        let mut text = fs::read_to_string(path)?;
        if format != Format::Kdl {
            text = formats::serialize(Format::Kdl, &formats::parse(format, &text)?)?;
        }
        let checked = self.check(&text).map_err(|refusal| match refusal {
            Refusal::Invalid(problems) => {
                let text = problems.iter().map(|p| {
                    let place = p.line.map(|l| format!("line {l}")).unwrap_or_default();
                    format!("{}{place}: {}", p.location, p.message)
                });
                let text: Vec<_> = text.collect();
                format!("the initial policy is not valid\n{}", text.join("\n")).into()
            }
            Refusal::Failed(error) => error,
            _ => "the initial policy was refused".into(),
        })?;
        let mut inner = self.inner.lock().map_err(|_| "policy state failed")?;
        journal.write("host", None, "publish", 1, "initial policy file")?;
        self.publish(
            &mut inner,
            &checked,
            Version {
                sequence: 1,
                hash: checked.hash.clone(),
                summary: "Initial policy file".into(),
                author: "host".into(),
                approver: None,
                published: now(),
                proposal: None,
                settings: None,
                text,
            },
        )
    }

    /// Refuses upstreams that no proxy could use or that point outside the
    /// networks of this admin server. Each proxy checks its own networks too.
    fn allowed(&self, settings: Option<&Settings>) -> Outcome<()> {
        let Some(settings) = settings else {
            return Ok(());
        };
        let problem = |message: String| {
            Refusal::Invalid(vec![Problem {
                location: "settings.upstreams".into(),
                message,
                line: None,
                column: None,
            }])
        };
        if let Some(reason) = settings.refuse() {
            return Err(problem(reason.into()));
        }
        if self.networks.is_empty() {
            let text = "this admin server allows no network for upstreams, see upstream-network";
            return Err(problem(text.into()));
        }
        for upstream in &settings.upstreams {
            refused(&self.networks, &self.used, upstream).map_or(Ok(()), |m| Err(problem(m)))?;
        }
        Ok(())
    }

    fn publish(&self, inner: &mut Inner, checked: &Checked, mut version: Version) -> Result<()> {
        write(&self.versions, version.sequence, &version)?;
        let settings = version.settings.as_ref();
        let publisher = &inner.publisher;
        let result = publisher.publish_with(version.sequence, &checked.compiled, settings);
        if let Err(error) = result {
            fs::remove_file(numbered(&self.versions, version.sequence))?;
            return Err(error);
        }
        let sequence = version.sequence;
        version.text.clear();
        inner.versions.push(version);
        // The version is active already. The next start repeats this step.
        if let Err(error) = self.mark(sequence) {
            eprintln!("admin: cannot record version {sequence} as published: {error}");
        }
        Ok(())
    }

    fn mark(&self, sequence: u64) -> Result<()> {
        let text = sequence.to_string();
        Ok(file::replace(&self.published, text.as_bytes(), 0o600)?)
    }

    /// Parses, compiles and tests a policy the way a proxy in file mode does.
    pub fn check(&self, text: &str) -> Outcome<Checked> {
        let problem = |message: String, line, column| {
            Refusal::Invalid(vec![Problem {
                location: String::new(),
                message,
                line,
                column,
            }])
        };
        if text.len() > MAX_TEXT {
            let message = format!("the policy is larger than {MAX_TEXT} bytes");
            return Err(problem(message, None, None));
        }
        let policy = formats::parse(Format::Kdl, text).map_err(|error| match error {
            ConfigError::Invalid {
                message,
                line,
                column,
            } => problem(message, line, column),
            other => problem(other.to_string(), None, None),
        })?;
        let compiled = compile::compile(&policy, &self.files).map_err(diagnostics)?;
        selftest::run(&compiled, &policy.tests, now()).map_err(diagnostics)?;
        Ok(Checked {
            hash: policy_hash(&compiled).map_err(diagnostics)?,
            policy,
            compiled,
        })
    }

    /// The networks in which a proposal may place an upstream.
    pub fn networks(&self) -> &[ipnet::IpNet] {
        &self.networks
    }

    pub fn active(&self) -> Outcome<Version> {
        let inner = self.inner.lock().map_err(|_| "policy state failed")?;
        let sequence = inner.versions.last().ok_or(Refusal::Missing)?.sequence;
        drop(inner);
        self.version(sequence)
    }

    /// Number of the active version.
    pub fn active_sequence(&self) -> u64 {
        let inner = self.inner.lock();
        inner.map_or(0, |i| i.versions.last().map_or(0, |v| v.sequence))
    }

    pub fn version(&self, sequence: u64) -> Outcome<Version> {
        let inner = self.inner.lock().map_err(|_| "policy state failed")?;
        if !inner.versions.iter().any(|v| v.sequence == sequence) {
            return Err(Refusal::Missing);
        }
        Ok(serde_json::from_slice(&fs::read(numbered(
            &self.versions,
            sequence,
        ))?)?)
    }

    /// The latest versions without their text, newest first.
    pub fn versions(&self, count: usize) -> Vec<Version> {
        let inner = self.inner.lock();
        inner.map_or_else(
            |_| Vec::new(),
            |i| i.versions.iter().rev().take(count).cloned().collect(),
        )
    }

    /// Every pending proposal and the latest others, newest first.
    pub fn proposals(&self, count: usize) -> Vec<Proposal> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        let decided = inner.proposals.len().saturating_sub(count);
        let kept = inner.proposals.iter().enumerate().rev();
        kept.filter(|(at, p)| *at >= decided || p.state == State::Pending)
            .map(|(_, p)| p.clone())
            .collect()
    }

    pub fn proposal(&self, id: u64) -> Outcome<Proposal> {
        let inner = self.inner.lock().map_err(|_| "policy state failed")?;
        if !inner.proposals.iter().any(|p| p.id == id) {
            return Err(Refusal::Missing);
        }
        Ok(serde_json::from_slice(&fs::read(numbered(
            &self.proposals,
            id,
        ))?)?)
    }

    pub fn propose(
        &self,
        actor: Actor,
        base: u64,
        summary: &str,
        text: &str,
        settings: Option<Settings>,
        journal: &Journal,
    ) -> Outcome<Proposal> {
        if !one_line(summary, MAX_SUMMARY) {
            return Err(Refusal::Conflict(
                "A summary is one line with at most 200 characters.",
            ));
        }
        let checked = self.check(text)?;
        let mut inner = self.inner.lock().map_err(|_| "policy state failed")?;
        let active = inner.versions.last().ok_or(Refusal::Missing)?;
        if active.sequence != base {
            return Err(Refusal::Conflict(
                "Another version became active in the meantime. Load it and make the change again.",
            ));
        }
        // Without settings in the request, those of the active version stay.
        // An empty list takes them away.
        let settings = match settings {
            Some(settings) => Some(settings).filter(|s| !s.upstreams.is_empty()),
            None => active.settings.clone(),
        };
        self.allowed(settings.as_ref())?;
        let hash = content_hash(&checked.compiled, settings.as_ref())?;
        let unchanged = active.hash == hash;
        if unchanged && self.text_of(base)? == text {
            return Err(Refusal::Conflict("This is the active policy already."));
        }
        let pending = inner.proposals.iter().filter(|p| p.state == State::Pending);
        if pending.count() >= MAX_PENDING {
            return Err(Refusal::Conflict(
                "Too many proposals are waiting. Decide on some of them first.",
            ));
        }
        let mut proposal = Proposal {
            id: inner.proposals.last().map_or(1, |p| p.id + 1),
            author: actor.name.into(),
            created: now(),
            summary: summary.trim().into(),
            base,
            hash,
            state: State::Pending,
            decided_by: None,
            decided: None,
            note: String::new(),
            settings,
            text: text.into(),
        };
        let (id, peer) = (proposal.id, Some(actor.peer));
        journal.write(actor.name, peer, "propose", id, &proposal.summary)?;
        if let Err(error) = write(&self.proposals, id, &proposal) {
            // The entry of intent is out: say that the change did not happen.
            let _ = journal.write(actor.name, peer, "change-refused", id, "propose: failed");
            return Err(error.into());
        }
        proposal.text.clear();
        inner.proposals.push(proposal.clone());
        Ok(proposal)
    }

    fn text_of(&self, sequence: u64) -> Result<String> {
        let bytes = fs::read(numbered(&self.versions, sequence))?;
        Ok(serde_json::from_slice::<Version>(&bytes)?.text)
    }

    /// Publishes a proposal. The approver is never its author.
    pub fn approve(&self, actor: Actor, id: u64, note: &str, journal: &Journal) -> Outcome<u64> {
        let proposal = self.proposal(id)?;
        if proposal.author == actor.name {
            return Err(Refusal::Forbidden(
                "Somebody else has to approve your own change.",
            ));
        }
        // Compiled again, because a file that the policy refers to may have
        // changed since the author and the approver looked at it.
        let checked = self.check(&proposal.text)?;
        let mut inner = self.inner.lock().map_err(|_| "policy state failed")?;
        let at = Self::pending(&inner, id)?;
        let active = inner.versions.last().map_or(0, |v| v.sequence);
        if proposal.base != active {
            return Err(Refusal::Conflict(
                "The change was written for an older version. Its author has to propose it again.",
            ));
        }
        let hash = content_hash(&checked.compiled, proposal.settings.as_ref())?;
        if hash != proposal.hash {
            return Err(Refusal::Conflict(
                "A file that the policy refers to has changed. Its author has to propose it again.",
            ));
        }
        // The networks of the file may have changed since the proposal.
        self.allowed(proposal.settings.as_ref())?;
        note_fits(note)?;
        let sequence = active + 1;
        let before = inner.versions.last().and_then(|v| v.settings.as_ref());
        let moved = moved(before, proposal.settings.as_ref());
        let detail = format!("version {sequence}{moved}");
        journal.write(actor.name, Some(actor.peer), "approve", id, &detail)?;
        let published = self.publish(
            &mut inner,
            &checked,
            Version {
                sequence,
                hash,
                summary: proposal.summary.clone(),
                author: proposal.author.clone(),
                approver: Some(actor.name.into()),
                published: now(),
                proposal: Some(id),
                settings: proposal.settings.clone(),
                text: proposal.text.clone(),
            },
        );
        if let Err(error) = published {
            journal.write(actor.name, Some(actor.peer), "publish-failed", id, "")?;
            return Err(error.into());
        }
        // The version is active now. Marking the proposal is tried twice, and
        // a failure after that is not a refusal: the log says what is true.
        let marked = self
            .decide(
                &mut inner,
                at,
                proposal.clone(),
                State::Approved,
                actor,
                note,
            )
            .or_else(|_| self.decide(&mut inner, at, proposal, State::Approved, actor, note));
        if marked.is_err() {
            let detail = format!("version {sequence} is active, the proposal could not be marked");
            let _ = journal.write(
                actor.name,
                Some(actor.peer),
                "approve-incomplete",
                id,
                &detail,
            );
            return Err(Refusal::Conflict(
                "The change is active as a new version, but its proposal could not be marked as approved. The audit log says so.",
            ));
        }
        Ok(sequence)
    }

    /// Turns a proposal down.
    pub fn reject(&self, actor: Actor, id: u64, note: &str, journal: &Journal) -> Outcome<()> {
        self.close(actor, id, note, State::Rejected, "reject", journal)
    }

    /// Takes back one's own proposal.
    pub fn withdraw(&self, actor: Actor, id: u64, journal: &Journal) -> Outcome<()> {
        if self.proposal(id)?.author != actor.name {
            return Err(Refusal::Forbidden("Only its author can withdraw a change."));
        }
        self.close(actor, id, "", State::Withdrawn, "withdraw", journal)
    }

    fn close(
        &self,
        actor: Actor,
        id: u64,
        note: &str,
        state: State,
        action: &str,
        journal: &Journal,
    ) -> Outcome<()> {
        let proposal = self.proposal(id)?;
        note_fits(note)?;
        let mut inner = self.inner.lock().map_err(|_| "policy state failed")?;
        let at = Self::pending(&inner, id)?;
        journal.write(actor.name, Some(actor.peer), action, id, note)?;
        let decided = self.decide(&mut inner, at, proposal, state, actor, note);
        if decided.is_err() {
            let detail = format!("{action}: failed");
            let _ = journal.write(actor.name, Some(actor.peer), "change-refused", id, &detail);
        }
        decided
    }

    fn pending(inner: &Inner, id: u64) -> Outcome<usize> {
        let at = inner.proposals.iter().position(|p| p.id == id);
        let at = at.ok_or(Refusal::Missing)?;
        if inner.proposals[at].state != State::Pending {
            return Err(Refusal::Conflict("This change was decided already."));
        }
        Ok(at)
    }

    fn decide(
        &self,
        inner: &mut Inner,
        at: usize,
        mut proposal: Proposal,
        state: State,
        actor: Actor,
        note: &str,
    ) -> Outcome<()> {
        proposal.state = state;
        proposal.decided_by = Some(actor.name.into());
        proposal.decided = Some(now());
        proposal.note = note.trim().into();
        write(&self.proposals, proposal.id, &proposal)?;
        proposal.text.clear();
        inner.proposals[at] = proposal;
        // The oldest go first. The newest proposal of all stays in any
        // case, since the next number is counted from it.
        let author = inner.proposals[at].author.clone();
        let own = |p: &Proposal| p.state == State::Withdrawn && p.author == author;
        while inner.proposals.iter().filter(|p| own(p)).count() > MAX_WITHDRAWN {
            let Some(oldest) = inner.proposals.iter().position(own) else {
                break;
            };
            if oldest + 1 == inner.proposals.len() {
                break;
            }
            // The decision above stands whatever happens to an old file. One
            // that cannot be removed comes back at the next start.
            let path = numbered(&self.proposals, inner.proposals[oldest].id);
            if let Err(error) = fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("admin: cannot remove {}: {error}", path.display());
            }
            inner.proposals.remove(oldest);
        }
        Ok(())
    }
}

fn note_fits(note: &str) -> Outcome<()> {
    if note.chars().count() > MAX_NOTE {
        return Err(Refusal::Conflict("A note has at most 1000 characters."));
    }
    // Lines are fine in a note. Characters that hide or reorder text are not.
    if note.contains(|c| c != '\n' && hidden(c)) {
        return Err(Refusal::Conflict(
            "A note has no control characters and none that change the direction of text.",
        ));
    }
    Ok(())
}

/// What an approval changes in the upstreams, for the audit log.
fn moved(before: Option<&Settings>, after: Option<&Settings>) -> String {
    fn list(settings: Option<&Settings>) -> &[arkgate_state::Upstream] {
        settings.map_or(&[], |s| &s.upstreams)
    }
    let (before, after) = (list(before), list(after));
    let kind = |honeypot| if honeypot { " (honeypot)" } else { "" };
    let mut changes = Vec::new();
    for new in after {
        let old = before
            .iter()
            .find(|u| u.name == new.name && u.honeypot == new.honeypot);
        let (name, kind) = (&new.name, kind(new.honeypot));
        match old {
            Some(old) if old.address == new.address => {}
            Some(old) => changes.push(format!("{name}{kind} {} to {}", old.address, new.address)),
            None => changes.push(format!("{name}{kind} new at {}", new.address)),
        }
    }
    for old in before {
        if !after
            .iter()
            .any(|u| u.name == old.name && u.honeypot == old.honeypot)
        {
            changes.push(format!(
                "{}{} removed from {}",
                old.name,
                kind(old.honeypot),
                old.address
            ));
        }
    }
    if changes.is_empty() {
        return String::new();
    }
    // The log line stays short. The version holds the whole list.
    let more = changes.len().saturating_sub(8);
    changes.truncate(8);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    format!(", upstreams: {}{more}", changes.join(", "))
}

fn diagnostics(error: PolicyError) -> Refusal {
    match error {
        PolicyError::Invalid(list) | PolicyError::TestsFailed(list) => Refusal::Invalid(
            list.into_iter()
                .map(|d| Problem {
                    location: d.location,
                    message: d.message,
                    line: None,
                    column: None,
                })
                .collect(),
        ),
        other => Refusal::Failed(other.into()),
    }
}
