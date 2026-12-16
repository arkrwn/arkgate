//! Proposals, published versions and the step from one to the other.

use crate::{Result, config::Config, journal::Journal, now};
use arkgate_config::{ConfigError, Format, Policy, formats};
use arkgate_engine::CompiledPolicy;
use arkgate_policy::{PolicyError, compile, hash::policy_hash, selftest};
use arkgate_state::{Publisher, file};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Largest policy text that is accepted.
pub const MAX_TEXT: usize = 512 * 1024;
const MAX_SUMMARY: usize = 200;
const MAX_NOTE: usize = 1000;
const MAX_PENDING: usize = 50;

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
}

pub struct Policies {
    files: PathBuf,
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
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn one_line(text: &str, limit: usize) -> bool {
    !text.trim().is_empty() && text.chars().count() <= limit && !text.contains(hidden)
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
            proposals: dir("proposals"),
            versions: dir("versions"),
            published: dir("published"),
            inner: Mutex::new(Inner {
                publisher,
                proposals,
                versions,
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
                text,
            },
        )
    }

    fn publish(&self, inner: &mut Inner, checked: &Checked, mut version: Version) -> Result<()> {
        write(&self.versions, version.sequence, &version)?;
        let result = inner.publisher.publish(version.sequence, &checked.compiled);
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
        let unchanged = active.hash == checked.hash;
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
            hash: checked.hash,
            state: State::Pending,
            decided_by: None,
            decided: None,
            note: String::new(),
            text: text.into(),
        };
        let (id, peer) = (proposal.id, Some(actor.peer));
        journal.write(actor.name, peer, "propose", id, &proposal.summary)?;
        write(&self.proposals, id, &proposal)?;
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
        if checked.hash != proposal.hash {
            return Err(Refusal::Conflict(
                "A file that the policy refers to has changed. Its author has to propose it again.",
            ));
        }
        note_fits(note)?;
        let sequence = active + 1;
        let detail = format!("version {sequence}");
        journal.write(actor.name, Some(actor.peer), "approve", id, &detail)?;
        let published = self.publish(
            &mut inner,
            &checked,
            Version {
                sequence,
                hash: checked.hash.clone(),
                summary: proposal.summary.clone(),
                author: proposal.author.clone(),
                approver: Some(actor.name.into()),
                published: now(),
                proposal: Some(id),
                text: proposal.text.clone(),
            },
        );
        if let Err(error) = published {
            journal.write(actor.name, Some(actor.peer), "publish-failed", id, "")?;
            return Err(error.into());
        }
        self.decide(&mut inner, at, proposal, State::Approved, actor, note)?;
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
        self.decide(&mut inner, at, proposal, state, actor, note)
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
        Ok(())
    }
}

fn note_fits(note: &str) -> Outcome<()> {
    if note.chars().count() > MAX_NOTE {
        return Err(Refusal::Conflict("A note has at most 1000 characters."));
    }
    Ok(())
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
